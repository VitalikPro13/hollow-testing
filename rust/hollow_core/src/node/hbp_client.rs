//! The HBP client (STORAGE_NODES_PLAN.md section 5, track S4): HTTPS to a storage node
//! (hollow-blobd). Reads verify every chunk against the blob's index before a byte reaches
//! the caller, and fall over to the next source at the first wrong one; writes carry this
//! device's pass (`storage_nodes::write_headers`). A friend's node is reached only at
//! public addresses, resolved once and pinned; redirects are never followed; every answer
//! is bounded in time and size. Errors name no endpoint, key or blob id: they reach
//! `hollow_log!` (source scan `logs_name_no_blob_id_pass_or_endpoint`).
//!
//! A server's storage boxes, other members' machines, are reached through [`AtBox`] alone:
//! nothing goes to one whose owner this person has not allowed, and what one says comes
//! back as [`BoxNo`].

// S5 (send side), S6 (fetch ladder) and S7 (placement) are the callers; until they land
// only the pusher and the tests reach most of this (on Windows the real-node tests, which
// reach the rest, do not build). [`AtBox`] waits for the server boxes' tracks (C12, C3, C4a, C4b).
#![cfg_attr(any(not(test), not(unix)), allow(dead_code))]

use std::collections::{HashMap, HashSet};
use std::future::Future;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

use base64::Engine;
use sha2::{Digest, Sha256};

use super::blob::{self, BlobError, BlobId, BlobIndex, BlobKey, BlobOpener, Fault, Geometry, NoncePrefix, Span, CHUNK_CIPHER, CHUNK_PLAIN};
use super::box_allowed::Allowed;
use super::hbp_auth;
use super::node_addr;
use super::node_offer::NodeAddr;
use super::pool_wire::{self, Absent, Freed, Have, HaveSaid, Order, OrderSaid, Place, PutScope, Refused, ScopeMade, ScopeMark, ScopeState, ShowLock, SignedNo, Statement, StatementBody, UploadTo, Why};
use super::storage_nodes::{self, FreshStatus, NodeFuture, NodeReply, NodeRequest, NodeTransport, PassOf, Signer, StatusFault};
use crate::identity::native_identity::NativeKeypair;
use crate::identity::roster::MAX_ROSTER_BYTES;

/// The node's single-PUT ceiling (hollow-blobd `SINGLE_PUT_MAX`); a node may say less.
pub(crate) const SINGLE_PUT_MAX: u64 = 95 * 1024 * 1024;
/// The largest part this client buffers; the node's parts are 16 whole chunks.
const MAX_PART: u64 = 64 * CHUNK_CIPHER;
/// An error or JSON answer is read up to this.
const MAX_SMALL_BODY: usize = 16 * 1024;
/// A /status body is read up to this (the node's is about 1 KiB).
const MAX_STATUS_BODY: usize = 64 * 1024;
/// An admin answer through [`NodeTransport`] (a served roster at most).
const MAX_ADMIN_BODY: usize = MAX_ROSTER_BYTES + 64 * 1024;
/// A node name's judged addresses are used this long before it is looked up again.
const PIN_TTL: Duration = Duration::from_secs(10 * 60);
/// Addresses kept from one lookup.
const MAX_ADDRS: usize = 16;
/// Sources one read tries.
pub(crate) const MAX_SOURCES: usize = 8;
/// Upload bodies are read from their source in pieces of this.
const PIECE: u64 = 1024 * 1024;
/// Pages of letters one [`AtBox::orders`] takes: 8 MiB, and four days of one key's limit.
const MAX_ORDER_PAGES: usize = 8;
/// How long a signed state that names the box's owner stands for reads and uploads there.
const OWNER_FRESH_MS: i64 = 24 * 60 * 60 * 1000;
/// How often a body that a server's box sends asks again whether its owner is still allowed.
const ASK_AGAIN: Duration = Duration::from_millis(500);
/// A box answers the erasing of many files only when they are gone.
const ERASE_WAIT: Duration = Duration::from_secs(4 * 60);
/// Nodes remembered in the RAM books (health, changed keys); only nodes we target.
const BOOK_CAP: usize = 256;
/// Why a friend's node was refused when its name resolves into a home network (private,
/// CGNAT, link-local, loopback): the friend's card and the owner's link say so honestly.
pub(crate) const HOME: &str = "home";

/// Time limits; [`Timeouts::default`] in production.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Timeouts {
    /// Name lookup, then TCP and TLS.
    pub connect: Duration,
    /// Status, HEAD, index, admin and every other small answer, from start to last byte;
    /// also how long a range read waits for its answer's head.
    pub small: Duration,
    /// A body read that moves nothing this long is stalled.
    pub idle: Duration,
    /// Bulk transfers end within `bulk_base` plus their length at `bulk_floor_bps`, the
    /// rate floor the node itself keeps for bodies; each chunk of a read must verify
    /// within `idle` plus its length at that floor after the one before.
    pub bulk_base: Duration,
    pub bulk_floor_bps: u64,
}

impl Default for Timeouts {
    fn default() -> Self {
        Timeouts {
            connect: Duration::from_secs(10),
            small: Duration::from_secs(20),
            idle: Duration::from_secs(30),
            bulk_base: Duration::from_secs(60),
            bulk_floor_bps: 64 * 1024,
        }
    }
}

impl Timeouts {
    fn bulk(&self, bytes: u64) -> Duration {
        self.bulk_base.saturating_add(Duration::from_secs(bytes / self.bulk_floor_bps.max(1)))
    }

    /// A small exchange that carries `bytes` in all.
    fn small_with(&self, bytes: u64) -> Duration {
        self.small.saturating_add(Duration::from_secs(bytes / self.bulk_floor_bps.max(1)))
    }

    /// What a request that erases files at the box gets on top of a small exchange.
    fn erasing(&self) -> Duration {
        self.bulk_base.saturating_add(ERASE_WAIT)
    }

    /// How long one chunk of `bytes` may take to arrive.
    fn chunk(&self, bytes: u64) -> Duration {
        self.idle.saturating_add(Duration::from_millis(bytes.saturating_mul(1000) / self.bulk_floor_bps.max(1)))
    }
}

// ── errors ──────────────────────────────────────────────────────────────────

/// Why a node request failed, in the kinds a caller acts on. Display names no endpoint,
/// key or blob id.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum HbpError {
    /// Not an address this client may contact (a friend's node on a private network, an
    /// endpoint not in canonical form), or the node answered with a redirect. Nothing
    /// further is sent there.
    Refused(&'static str),
    /// Name lookup, connect, TLS or a timeout: the node did not answer.
    Unreachable(&'static str),
    /// The node does not hold the blob (never had it, evicted, deleted): an honest "gone".
    Gone,
    /// The node served bytes that are not the blob's ([`Fault::Source`]): try another source.
    WrongBytes(BlobError),
    /// The blob reference itself is wrong ([`Fault::Ref`]): every source fails alike, so
    /// the caller strips it; no fall-over, no mark against the node.
    BadRef(BlobError),
    /// A /status not signed by the key we hold over our own challenge.
    BadStatus,
    /// The endpoint now answers for another node key than the one we trusted (Q12):
    /// refused for everything until the person trusts the new key.
    KeyChanged,
    /// The node refused a write: its HTTP status and error code.
    Denied { status: u16, code: String },
    /// An answer outside the protocol (oversize, a missing or doubled header, bad JSON).
    BadAnswer(&'static str),
    /// A server's box refused, in a word [`Refused`] knows. Never from our own node or a
    /// friend's; a caller of [`AtBox`] reads it as [`BoxNo`].
    Said(Refused),
    /// Our own side: the caller's sink or source, the RNG, signing.
    Local(String),
}

/// What a person reads when their box can't be reached or refuses, in the connect dialog and
/// in Settings: what happened and what to do. The technical word goes to the log
/// ([`HbpError::kind`]). `storage_box_words_test` reads every line here.
pub(crate) mod say {
    pub(crate) const SILENT: &str = "The storage box didn't answer. Check that it's running and that the address is right.";
    pub(crate) const SLOW: &str = "The storage box didn't answer in time. Check that it's running and that its port is open.";
    pub(crate) const NO_NAME: &str = "Hollow couldn't look up the box's address. Check the spelling and your internet connection.";
    pub(crate) const ADDRESS: &str = "That isn't a storage box address. Check it for typos.";
    pub(crate) const ELSEWHERE: &str = "That address points somewhere else. Enter the one the storage box itself answers at.";
    pub(crate) const HOME: &str = "This storage box is on a home network, so Hollow can't connect to it from here.";
    pub(crate) const NOT_A_BOX: &str = "Something answered at that address, but it isn't a storage box. Check the address and the port.";
    pub(crate) const BEHIND: &str = "The address works, but the storage box behind it doesn't answer. Check that it's running.";
    pub(crate) const UNPROVEN: &str = "The box at this address couldn't prove which box it is. Check the address, then try again.";
    pub(crate) const NEW_KEY: &str = "The box at this address has a different key now. Compare its fingerprint again.";
    pub(crate) const TOKEN: &str = "The box didn't accept that setup token. Copy it again as hollow-blobd printed it.";
    pub(crate) const TAKEN: &str = "Someone connected this storage box in the meantime. Enter its address again to check.";
    pub(crate) const BUSY: &str = "The storage box had too many tries and takes no more for now. Try again in an hour.";
    pub(crate) const SOON: &str = "The storage box was asked too often. Try again in a minute.";
    pub(crate) const TODAY: &str = "The storage box has reached its limit for today. Try again tomorrow.";
    pub(crate) const TROUBLE: &str = "The storage box has a problem of its own. Restart it, then try again.";
    pub(crate) const REFUSED: &str = "The storage box refused the request. Update Hollow and the box, then try again.";
    pub(crate) const DEVICES: &str = "The storage box can't take a device list this long. Remove devices you no longer use.";
    pub(crate) const NOT_YET: &str = "Hollow isn't ready to connect a storage box yet. Try again in a moment.";
    pub(crate) const NONE_SET: &str = "No storage box is connected.";
}

impl std::fmt::Display for HbpError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            HbpError::Refused("address") => f.write_str(say::ADDRESS),
            HbpError::Refused("redirect") => f.write_str(say::ELSEWHERE),
            HbpError::Refused(HOME) => f.write_str(say::HOME),
            HbpError::Refused(_) => f.write_str("Hollow didn't contact the storage box"),
            HbpError::Unreachable("timeout") => f.write_str(say::SLOW),
            HbpError::Unreachable("name") => f.write_str(say::NO_NAME),
            HbpError::Unreachable(_) => f.write_str(say::SILENT),
            HbpError::Gone => f.write_str("The storage box does not hold this file"),
            HbpError::WrongBytes(e) => write!(f, "The storage box served wrong bytes ({e:?})"),
            HbpError::BadRef(e) => write!(f, "The file's storage reference is wrong ({e:?})"),
            HbpError::BadStatus => f.write_str(say::UNPROVEN),
            HbpError::KeyChanged => f.write_str(say::NEW_KEY),
            HbpError::Denied { .. } | HbpError::Said(_) => f.write_str(say::REFUSED),
            HbpError::BadAnswer(_) => f.write_str(say::NOT_A_BOX),
            HbpError::Local(why) => write!(f, "The storage transfer failed here ({why})"),
        }
    }
}

impl HbpError {
    /// The kind alone, for a log line: never an endpoint, key or error text.
    pub(crate) fn kind(&self) -> String {
        match self {
            HbpError::Refused(why) => format!("refused ({why})"),
            HbpError::Unreachable(why) => format!("unreachable ({why})"),
            HbpError::Gone => "gone".into(),
            HbpError::WrongBytes(_) => "wrong bytes".into(),
            HbpError::BadRef(_) => "bad ref".into(),
            HbpError::BadStatus => "bad status".into(),
            HbpError::KeyChanged => "key changed".into(),
            HbpError::Denied { status, .. } => format!("denied {status}"),
            HbpError::BadAnswer(why) => format!("bad answer ({why})"),
            HbpError::Said(no) => format!("denied {}", no.status()),
            HbpError::Local(_) => "local".into(),
        }
    }

    /// Whether a read should go on to the next source.
    pub(crate) fn next_source(&self) -> bool {
        !matches!(self, HbpError::BadRef(_) | HbpError::Local(_))
    }

    /// The node no longer takes this device's writes: its roster removed the device, or
    /// the node was released. Mint nothing new for it; the pusher carries the roster.
    pub(crate) fn revoked(&self) -> bool {
        matches!(self, HbpError::Denied { status: 403, code } if matches!(code.as_str(), "not_counted" | "unclaimed" | "wrong_scope"))
    }

    fn from_blob(e: BlobError) -> HbpError {
        match e.fault() {
            Fault::Source => HbpError::WrongBytes(e),
            Fault::Ref => HbpError::BadRef(e),
            Fault::Local => HbpError::Local(format!("{e:?}")),
        }
    }
}

/// Why a node read as not answering, for the log (S9 ISSUE A had no trace of it).
fn status_failed(e: &HbpError) {
    let why = e.kind();
    hollow_log!("[HOLLOW-NODE] A storage node status failed: {why}");
}

/// The words a person reads for a failed request; its kind goes to the log.
fn request_failed(e: HbpError) -> String {
    let why = e.kind();
    hollow_log!("[HOLLOW-NODE] A storage node request failed: {why}");
    e.to_string()
}

fn transport_err(e: reqwest::Error) -> HbpError {
    // reqwest's own Display names the URL: only the kind leaves here, and storage files
    // never bind a reqwest error to a name a log line may format.
    if e.is_timeout() {
        HbpError::Unreachable("timeout")
    } else if e.is_redirect() {
        HbpError::Refused("redirect")
    } else if e.is_connect() {
        HbpError::Unreachable("connect")
    } else {
        HbpError::Unreachable("transport")
    }
}

/// The node's error code from a JSON error body, in its own alphabet or `?`.
pub(crate) fn error_code(body: &[u8]) -> String {
    serde_json::from_slice::<serde_json::Value>(body)
        .ok()
        .and_then(|v| v.get("error").and_then(|c| c.as_str()).map(str::to_string))
        .filter(|c| !c.is_empty() && c.len() <= 32 && c.bytes().all(|b| b.is_ascii_lowercase() || b == b'_'))
        .unwrap_or_else(|| "?".into())
}

// ── targets, writers, sources ───────────────────────────────────────────────

/// A node and whose it is: a friend's node is reached at public addresses only (Q7); our
/// own may live on the home network. Debug names no endpoint or key.
#[derive(Clone, PartialEq, Eq)]
pub(crate) struct NodeTarget {
    pub addr: NodeAddr,
    pub own: bool,
}

impl std::fmt::Debug for NodeTarget {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "NodeTarget(.., own: {})", self.own)
    }
}

impl NodeTarget {
    fn book_key(&self) -> String {
        format!("{}|{}", self.addr.endpoint, self.addr.key)
    }
}

/// Who writes: this device, its identity (the pass scope), and the roster digest it holds,
/// so a node that answers with another (`Hbp-Roster`) gets our roster pushed at once.
pub(crate) struct Writer {
    pub device: NativeKeypair,
    pub master: String,
    pub roster_digest: Option<String>,
}

/// A blob's ciphertext, read by offset (an upload, a part, a resend after a refusal).
pub(crate) trait CipherSource: Send + Sync {
    fn len(&self) -> u64;
    /// Fills `buf` from `offset`; a short source is an error.
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<(), String>;
}

impl CipherSource for Vec<u8> {
    fn len(&self) -> u64 {
        self.as_slice().len() as u64
    }
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<(), String> {
        let at = usize::try_from(offset).map_err(|_| "offset")?;
        let piece = self.get(at..at.saturating_add(buf.len())).filter(|p| p.len() == buf.len()).ok_or("short source")?;
        buf.copy_from_slice(piece);
        Ok(())
    }
}

/// What a reader needs of a blob reference (S5 builds it from a bound `BlobRef`).
pub(crate) struct BlobMaterial {
    pub id: BlobId,
    pub key: BlobKey,
    pub prefix: NoncePrefix,
    /// The true plaintext size the post committed to.
    pub size: u64,
}

/// A stored upload: new on this node, or one it already held (this device joined it).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Stored {
    New,
    Held,
}

/// What [`HbpClient::upload`] placed.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Uploaded {
    pub id: BlobId,
    pub stored: Stored,
    pub idx_len: usize,
}

/// A multipart upload in flight, as the node opened it; the caller may keep it to resume.
/// Debug names no upload id.
#[derive(Clone, PartialEq, Eq)]
pub(crate) struct Multipart {
    pub upload: String,
    pub part_size: u64,
    pub parts: u64,
}

impl std::fmt::Debug for Multipart {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Multipart(.., part_size: {}, parts: {})", self.part_size, self.parts)
    }
}

type ObsFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// What an upload tells its owner and asks of it (S7's placer; [`NoObserver`] elsewhere).
pub(crate) trait UploadObserver: Send + Sync {
    /// A multipart upload was opened: awaited before its first part, so the resume point
    /// is saved first. An error aborts the upload on the node.
    fn started<'a>(&'a self, _mp: &'a Multipart) -> ObsFuture<'a, Result<(), String>> {
        Box::pin(async { Ok(()) })
    }
    /// Part `n` (`bytes` long) was verified by the node.
    fn part_done(&self, _n: u64, _bytes: u64) {}
    /// Body bytes handed to the network so far in this request.
    fn sent(&self, _bytes: u64) {}
    /// Asked before every piece of a body and before every internal retry (C4).
    fn cancelled(&self) -> bool {
        false
    }
    /// Awaited before `n` body bytes go out (the call throttle).
    fn pace(&self, _n: u64) -> ObsFuture<'_, ()> {
        Box::pin(async {})
    }
    /// Awaited before a body's request opens (a part, or a single PUT's every try).
    fn before_body(&self) -> ObsFuture<'_, ()> {
        Box::pin(async {})
    }
    /// Awaited after a body of `bytes` landed (a part, or a single PUT), before anything
    /// else is sent.
    fn between_bodies(&self, _bytes: u64) -> ObsFuture<'_, ()> {
        Box::pin(async {})
    }
    /// Bytes a body is read and paced in.
    fn piece_size(&self) -> u64 {
        PIECE
    }
}

/// Nothing watches: every write before S7, and the tests.
pub(crate) struct NoObserver;

impl UploadObserver for NoObserver {}

const CANCELLED: &str = "cancelled";

/// What a read that found no good source tried.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct ReadFailure {
    /// One verdict per source tried, in order.
    pub tried: Vec<HbpError>,
    /// Plaintext bytes handed to the sink before the failure, every one verified.
    pub delivered: u64,
}

impl ReadFailure {
    /// Every source tried said it holds nothing.
    pub(crate) fn gone_everywhere(&self) -> bool {
        !self.tried.is_empty() && self.tried.iter().all(|e| *e == HbpError::Gone)
    }

    /// The reference is wrong whatever the source: strip it (plan 4.2 phase 1 rules).
    pub(crate) fn bad_ref(&self) -> bool {
        self.tried.iter().any(|e| matches!(e, HbpError::BadRef(_)))
    }
}

// ── health (RAM; what S8 shows) ─────────────────────────────────────────────

/// What this client last saw of a node, as plain data.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct NodeHealth {
    /// A /status the held key signed over our own challenge.
    pub answers: bool,
    /// The node said it takes writes.
    pub accepting: bool,
    /// Every probed blob is there at its length; `None` when nothing was probed.
    pub holds: Option<bool>,
    /// A signed status or a verified chunk came from it.
    pub reachable: bool,
    /// The endpoint answers for another key than the one we trusted.
    pub key_changed: bool,
    /// It answered our last /status with a refusal; no answer, or a proxy's word that the
    /// node behind it is down (5xx), is none.
    pub refused: bool,
    /// The /status asks in a row it left without an answer ([`silent`]).
    pub unanswered: u32,
    /// Local ms of the last time it did what was asked of it ([`note_worked`]); 0 = never.
    pub worked_ms: i64,
    /// Local ms of the last change.
    pub at_ms: i64,
}

fn book_insert<V>(book: &mut HashMap<String, (V, i64)>, k: String, v: V, at: i64) {
    if book.len() >= BOOK_CAP
        && !book.contains_key(&k)
        && let Some(oldest) = book.iter().min_by_key(|(_, (_, t))| *t).map(|(k, _)| k.clone())
    {
        book.remove(&oldest);
    }
    book.insert(k, (v, at));
}

fn health_book() -> &'static Mutex<HashMap<String, (NodeHealth, i64)>> {
    static BOOK: OnceLock<Mutex<HashMap<String, (NodeHealth, i64)>>> = OnceLock::new();
    BOOK.get_or_init(Default::default)
}

fn note_health(target: &NodeTarget, f: impl FnOnce(&mut NodeHealth)) {
    let now = super::types::now_ms();
    if let Ok(mut book) = health_book().lock() {
        let mut h = book.get(&target.book_key()).map(|(h, _)| h.clone()).unwrap_or_default();
        f(&mut h);
        h.at_ms = now;
        book_insert(&mut book, target.book_key(), h, now);
    }
}

/// What this client last saw of `target`.
pub(crate) fn health(target: &NodeTarget) -> Option<NodeHealth> {
    health_book().lock().ok()?.get(&target.book_key()).map(|(h, _)| h.clone())
}

/// The asks in a row without an answer that make a node silent. One alone may be a slow
/// answer, a connection it closed while idle, or this device changing networks.
pub(crate) const SILENT_ASKS: u32 = 2;

/// Whether `target` is silent: its last [`SILENT_ASKS`] status asks got no answer, however
/// young the last status is, and nothing it did for us came after them.
pub(crate) fn silent(target: &NodeTarget) -> bool {
    health(target).is_some_and(|h| h.unanswered >= SILENT_ASKS)
}

/// A /status ask `target` did not answer.
pub(crate) fn note_unanswered(target: &NodeTarget) {
    note_health(target, |h| {
        h.answers = false;
        h.reachable = false;
        h.refused = false;
        h.unanswered = h.unanswered.saturating_add(1);
    });
}

/// `target` answered a /status ask with a refusal.
fn note_refused(target: &NodeTarget) {
    note_health(target, |h| {
        h.answers = false;
        h.refused = true;
        h.unanswered = 0;
    });
}

/// `target` did what was asked of it: signed a status, took a write, served a right byte.
/// Whatever an earlier ask made of it is over.
pub(crate) fn note_worked(target: &NodeTarget) {
    note_health(target, |h| {
        if h.key_changed {
            return;
        }
        h.answers = true;
        h.reachable = true;
        h.refused = false;
        h.unanswered = 0;
        h.worked_ms = super::types::now_ms();
    });
}

/// Whether `target` answered and refused us, or answers for another key: asking again changes
/// nothing by itself. A node that did not answer at all is not that.
pub(crate) fn turned_away(target: &NodeTarget) -> bool {
    key_changed(target) || health(target).is_some_and(|h| h.refused)
}

fn home_book() -> &'static Mutex<HashMap<String, (bool, i64)>> {
    static BOOK: OnceLock<Mutex<HashMap<String, (bool, i64)>>> = OnceLock::new();
    BOOK.get_or_init(Default::default)
}

/// Whether this device's last lookup of `endpoint`'s name found an address no friend may
/// dial (`None` before one). Split-horizon DNS can answer differently elsewhere, so this
/// only warns: our own node is still dialled there, a friend's never.
pub(crate) fn resolves_home(endpoint: &str) -> Option<bool> {
    home_book().lock().ok()?.get(endpoint).map(|(home, _)| *home)
}

/// Friends cannot reach our own node at `addr`: a home network literal, or a name this
/// device last resolved to such an address (Settings warns, nothing blocks).
pub(crate) fn own_home_network(addr: &NodeAddr) -> bool {
    !super::blob_send::endpoint_public(addr) || resolves_home(&addr.endpoint) == Some(true)
}

fn status_book() -> &'static Mutex<HashMap<String, (serde_json::Value, i64)>> {
    static BOOK: OnceLock<Mutex<HashMap<String, (serde_json::Value, i64)>>> = OnceLock::new();
    BOOK.get_or_init(Default::default)
}

/// The body of the newest status `target`'s key signed for us, if it came within `max_age_ms`
/// (local clock): what S7's route reads of quota, limits and budgets.
pub(crate) fn fresh_status_body(target: &NodeTarget, max_age_ms: i64) -> Option<serde_json::Value> {
    let now = super::types::now_ms();
    let book = status_book().lock().ok()?;
    let (body, at) = book.get(&target.book_key())?;
    (now >= *at && now - at < max_age_ms && !key_changed(target)).then(|| body.clone())
}

#[cfg(test)]
pub(crate) fn note_status_for_test(target: &NodeTarget, body: serde_json::Value, at_ms: i64) {
    if let Ok(mut b) = status_book().lock() {
        book_insert(&mut b, target.book_key(), body, at_ms);
    }
}

fn changed_keys() -> &'static Mutex<HashMap<String, ((), i64)>> {
    static BOOK: OnceLock<Mutex<HashMap<String, ((), i64)>>> = OnceLock::new();
    BOOK.get_or_init(Default::default)
}

/// Whether `target`'s endpoint was seen answering for another key than the one it names.
pub(crate) fn key_changed(target: &NodeTarget) -> bool {
    changed_keys().lock().is_ok_and(|b| b.contains_key(&target.book_key()))
}

/// The person compared `target`'s key again and re-trusted it (Settings connect): the
/// mark goes for exactly this (endpoint, key); any other key there stays refused. Its old
/// reading goes too, so Settings reads "Checking" until a status lands, never a "not
/// answering" stamped now with nothing seen (S9 ISSUE A).
pub(crate) fn forget_key_changed(target: &NodeTarget) {
    if let Ok(mut b) = changed_keys().lock() {
        b.remove(&target.book_key());
    }
    if let Ok(mut b) = health_book().lock() {
        b.remove(&target.book_key());
    }
}

#[cfg(test)]
pub(crate) fn mark_key_changed_for_test(target: &NodeTarget) {
    mark_key_changed(target);
}

fn mark_key_changed(target: &NodeTarget) {
    if let Ok(mut b) = changed_keys().lock() {
        book_insert(&mut b, target.book_key(), (), super::types::now_ms());
    }
    note_health(target, |h| {
        h.key_changed = true;
        h.answers = false;
    });
}

// ── name lookup and pinning ─────────────────────────────────────────────────

pub(crate) type LookupFuture<'a> = Pin<Box<dyn Future<Output = std::io::Result<Vec<IpAddr>>> + Send + 'a>>;

/// Where a node name resolves; the system resolver in production.
pub(crate) trait Lookup: Send + Sync {
    fn lookup<'a>(&'a self, host: &'a str) -> LookupFuture<'a>;
}

#[cfg_attr(test, allow(dead_code))] // tests resolve through their own map
struct SystemLookup;

impl Lookup for SystemLookup {
    fn lookup<'a>(&'a self, host: &'a str) -> LookupFuture<'a> {
        Box::pin(async move { Ok(tokio::net::lookup_host((host, 0)).await?.map(|a| a.ip()).collect()) })
    }
}

/// The resolver reqwest gets: it refuses every name, so a connection reaches only the
/// judged addresses pinned for the endpoint's own host.
struct NoLookup;

impl reqwest::dns::Resolve for NoLookup {
    fn resolve(&self, _name: reqwest::dns::Name) -> reqwest::dns::Resolving {
        Box::pin(async { Err("names resolve only through the judged pin".into()) })
    }
}

/// The addresses a node's name may be reached at: for a friend's node, ALL of them
/// public or none (a name that also points into the friend's own network is refused
/// whole, as link previews do), so a rebinding answer gains nothing.
fn judge_addrs(ips: Vec<IpAddr>, friend: bool) -> Result<Vec<IpAddr>, HbpError> {
    if ips.is_empty() {
        return Err(HbpError::Unreachable("name"));
    }
    // Every answer is judged before any is dropped, so a private one past the cap counts.
    if friend && ips.iter().any(|ip| !node_addr::public_ip(*ip)) {
        return Err(HbpError::Refused(HOME));
    }
    let mut kept: Vec<IpAddr> = Vec::new();
    for ip in ips {
        if kept.len() < MAX_ADDRS && !kept.contains(&ip) {
            kept.push(ip);
        }
    }
    Ok(kept)
}

struct Pinned {
    client: reqwest::Client,
    at: Instant,
}

struct Inner {
    lookup: Arc<dyn Lookup>,
    timeouts: Timeouts,
    pins: Mutex<HashMap<(String, bool), Pinned>>,
    /// [`ServerBox::list_key`] -> whether its newest state named the one who lists it, and when.
    theirs: Mutex<HashMap<String, (bool, i64)>>,
    test: TestHooks,
    #[cfg(test)]
    let_in: Mutex<Option<BoxWord>>,
}

/// (server, person who runs the box, the box's key) -> whether requests may go there.
#[cfg(test)]
pub(crate) type BoxGate = Arc<dyn Fn(&str, &str, &str) -> bool + Send + Sync>;
/// [`BoxGate`] with the answer that nobody knows.
#[cfg(test)]
pub(crate) type BoxWord = Arc<dyn Fn(&str, &str, &str) -> Allowed + Send + Sync>;

/// Empty outside tests.
#[derive(Default)]
pub(crate) struct TestHooks {
    /// A root certificate the test node's TLS chains to.
    #[cfg(test)]
    pub root_pem: Vec<u8>,
    /// Judged address -> the loopback address a test node listens on (applied AFTER the
    /// judge, so what is judged is what production would dial).
    #[cfg(test)]
    pub remap: HashMap<IpAddr, IpAddr>,
}

impl TestHooks {
    fn dial(&self, ip: IpAddr) -> IpAddr {
        #[cfg(test)]
        if let Some(to) = self.remap.get(&ip) {
            return *to;
        }
        ip
    }

    fn roots(&self, b: reqwest::ClientBuilder) -> Result<reqwest::ClientBuilder, HbpError> {
        #[cfg(test)]
        if !self.root_pem.is_empty() {
            let root = reqwest::Certificate::from_pem(&self.root_pem).map_err(|_| HbpError::Local("test root".into()))?;
            return Ok(b.add_root_certificate(root));
        }
        Ok(b)
    }
}

/// The HBP client. Cheap to clone; one per process ([`shared`]).
#[derive(Clone)]
pub(crate) struct HbpClient {
    inner: Arc<Inner>,
}

/// The process's client.
#[cfg_attr(test, allow(dead_code))]
pub(crate) fn shared() -> HbpClient {
    static CLIENT: OnceLock<HbpClient> = OnceLock::new();
    CLIENT.get_or_init(HbpClient::new).clone()
}

/// Plugs the client into the roster pusher (`storage_nodes`), once, at node start (never
/// under `cfg(test)`: harness nodes reach no node).
#[cfg_attr(test, allow(dead_code))]
pub(crate) fn install() {
    storage_nodes::set_transport(Some(Arc::new(shared())));
}

/// One request as sent: path and query exactly as signed.
struct Req<'a> {
    method: reqwest::Method,
    path: &'a str,
    query: &'a str,
    headers: Vec<(String, String)>,
    body: Option<(reqwest::Body, u64)>,
    /// The whole exchange, last body byte included.
    timeout: Duration,
    /// Until the answer's head; a write's head comes only after its whole body went.
    head: Duration,
}

impl HbpClient {
    #[cfg_attr(test, allow(dead_code))]
    pub(crate) fn new() -> HbpClient {
        HbpClient::build(Arc::new(SystemLookup), Timeouts::default(), TestHooks::default())
    }

    fn build(lookup: Arc<dyn Lookup>, timeouts: Timeouts, test: TestHooks) -> HbpClient {
        let inner = Inner {
            lookup,
            timeouts,
            pins: Mutex::new(HashMap::new()),
            theirs: Mutex::new(HashMap::new()),
            test,
            #[cfg(test)]
            let_in: Mutex::new(None),
        };
        HbpClient { inner: Arc::new(inner) }
    }

    #[cfg(test)]
    pub(crate) fn for_test(lookup: Arc<dyn Lookup>, timeouts: Timeouts, test: TestHooks) -> HbpClient {
        HbpClient::build(lookup, timeouts, test)
    }

    /// The person compared `target`'s key and connected (Settings): its changed mark
    /// goes and a status it signs for us gives Settings a real reading at once.
    pub(crate) async fn trust_again(&self, target: &NodeTarget) {
        forget_key_changed(target);
        let _ = self.status(target).await;
    }

    /// Drops every pinned lookup, so the next request looks names up again.
    #[cfg(test)]
    pub(crate) fn forget_pins(&self) {
        if let Ok(mut p) = self.inner.pins.lock() {
            p.clear();
        }
    }

    fn timeouts(&self) -> Timeouts {
        self.inner.timeouts
    }

    /// The pinned client for `endpoint`: the endpoint judged in canonical form (a friend's
    /// public only), its name looked up once per [`PIN_TTL`] and every address judged
    /// before any connection; redirects off, no proxy (a proxy would resolve the name
    /// itself, past the judge), HTTPS only.
    async fn client_for(&self, endpoint: &str, own: bool) -> Result<reqwest::Client, HbpError> {
        let friend = !own;
        if node_addr::endpoint_canonical(endpoint, friend).as_deref() != Ok(endpoint) {
            return Err(HbpError::Refused("address"));
        }
        let key = (endpoint.to_string(), own);
        if let Ok(pins) = self.inner.pins.lock()
            && let Some(p) = pins.get(&key)
            && p.at.elapsed() < PIN_TTL
        {
            return Ok(p.client.clone());
        }
        let url = reqwest::Url::parse(endpoint).map_err(|_| HbpError::Refused("address"))?;
        let t = self.timeouts();
        let mut builder = reqwest::Client::builder()
            .user_agent("hollow-hbp/1")
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .https_only(true)
            .http1_only()
            // No client-wide read timeout: its timer runs from the request's start, so it
            // would cut every upload slower than `idle`. Body reads time out per read.
            .connect_timeout(t.connect)
            .pool_idle_timeout(Duration::from_secs(60))
            .pool_max_idle_per_host(4)
            .dns_resolver(Arc::new(NoLookup));
        if let Some(host) = url.domain() {
            let ips = tokio::time::timeout(t.connect, self.inner.lookup.lookup(host))
                .await
                .map_err(|_| HbpError::Unreachable("timeout"))?
                .map_err(|_| HbpError::Unreachable("name"))?;
            if !ips.is_empty()
                && let Ok(mut book) = home_book().lock()
            {
                let home = ips.iter().any(|ip| !node_addr::public_ip(*ip));
                book_insert(&mut book, endpoint.to_string(), home, super::types::now_ms());
            }
            let ips = judge_addrs(ips, friend)?;
            let addrs: Vec<SocketAddr> = ips.into_iter().map(|ip| SocketAddr::new(self.inner.test.dial(ip), 0)).collect();
            builder = builder.resolve_to_addrs(host, &addrs);
        }
        let client = self.inner.test.roots(builder)?.build().map_err(|_| HbpError::Local("client".into()))?;
        if let Ok(mut pins) = self.inner.pins.lock() {
            if pins.len() >= BOOK_CAP {
                pins.retain(|_, p| p.at.elapsed() < PIN_TTL);
            }
            if pins.len() >= BOOK_CAP {
                pins.clear();
            }
            pins.insert(key, Pinned { client: client.clone(), at: Instant::now() });
        }
        Ok(client)
    }

    /// Sends one request. A redirect is refused, never followed.
    async fn send(&self, endpoint: &str, own: bool, req: Req<'_>) -> Result<reqwest::Response, HbpError> {
        let client = self.client_for(endpoint, own).await?;
        let mut url = format!("{}{}", endpoint.trim_end_matches('/'), req.path);
        if !req.query.is_empty() {
            url.push('?');
            url.push_str(req.query);
        }
        let url = reqwest::Url::parse(&url).map_err(|_| HbpError::Local("url".into()))?;
        // The signed path and query are what the node reads; a parser that rewrote them
        // would make every signature fail, so refuse here instead.
        if url.path() != format!("{}{}", url_prefix(endpoint), req.path) || url.query().unwrap_or("") != req.query {
            return Err(HbpError::Local("path".into()));
        }
        let mut rb = client.request(req.method, url).timeout(req.timeout);
        for (k, v) in &req.headers {
            rb = rb.header(k.as_str(), v.as_str());
        }
        if let Some((body, len)) = req.body {
            rb = rb.header(reqwest::header::CONTENT_LENGTH, len).body(body);
        }
        let resp = tokio::time::timeout(req.head.min(req.timeout), rb.send())
            .await
            .map_err(|_| HbpError::Unreachable("timeout"))?
            .map_err(transport_err)?;
        if resp.status().is_redirection() {
            return Err(HbpError::Refused("redirect"));
        }
        Ok(resp)
    }

    // ── status ──────────────────────────────────────────────────────────────

    /// GET /status over a fresh challenge, judged against the key `target` names: a
    /// status that key did not sign over our challenge is refused; one signed by another
    /// key the body names marks the node changed (surfaced in [`health`]) and refuses
    /// every later request to it.
    pub(crate) async fn status(&self, target: &NodeTarget) -> Result<FreshStatus, HbpError> {
        if key_changed(target) {
            return Err(HbpError::KeyChanged);
        }
        if target.addr.key_bytes().is_none() {
            return Err(HbpError::BadStatus);
        }
        let challenge = storage_nodes::status_challenge().map_err(|_| HbpError::Local("rng".into()))?;
        let req = storage_nodes::status_request(&target.addr, &challenge, target.own);
        let sent = super::types::now_ms();
        let reply = self
            .send(
                &target.addr.endpoint,
                target.own,
                Req { method: reqwest::Method::GET, path: &req.path, query: &req.query, headers: Vec::new(), body: None, timeout: self.timeouts().small, head: self.timeouts().small },
            )
            .await;
        let reply = match reply {
            Ok(r) => into_reply(r, MAX_STATUS_BODY, self.timeouts().idle).await,
            Err(e) => Err(e),
        };
        let reply = match reply {
            Ok(r) => r,
            Err(e) => {
                note_unanswered(target);
                status_failed(&e);
                return Err(e);
            }
        };
        match storage_nodes::judge_status(&target.addr, &challenge, sent, super::types::now_ms(), &reply) {
            Ok(fresh) => {
                let accepting = fresh.body.get("accepting").and_then(|v| v.as_bool()).unwrap_or(false);
                if let Ok(mut b) = status_book().lock() {
                    book_insert(&mut b, target.book_key(), fresh.body.clone(), super::types::now_ms());
                }
                note_worked(target);
                note_health(target, |h| h.accepting = accepting);
                Ok(fresh)
            }
            Err(StatusFault::KeyChanged) => {
                mark_key_changed(target);
                Err(HbpError::KeyChanged)
            }
            Err(StatusFault::NotOk(code)) => {
                if code < 500 {
                    note_refused(target);
                } else {
                    note_unanswered(target);
                }
                let e = HbpError::Denied { status: code, code: error_code(&reply.body) };
                status_failed(&e);
                Err(e)
            }
            Err(_) => {
                note_refused(target);
                status_failed(&HbpError::BadStatus);
                Err(HbpError::BadStatus)
            }
        }
    }

    /// A fresh status is held for `target` (one is read when none is): every request to a
    /// node first proves it is still the node we trusted.
    async fn ensure_fresh(&self, target: &NodeTarget) -> Result<(), HbpError> {
        if key_changed(target) {
            return Err(HbpError::KeyChanged);
        }
        if storage_nodes::node_now_s(&target.addr).is_some() {
            return Ok(());
        }
        self.status(target).await.map(|_| ())
    }

    // ── reads (open) ────────────────────────────────────────────────────────

    /// HEAD /b/<id>: the ciphertext length the node holds, or `None` for an honest 404 (or 410,
    /// a later node's word for a blob that was removed).
    pub(crate) async fn head(&self, target: &NodeTarget, id: &BlobId) -> Result<Option<u64>, HbpError> {
        self.ensure_fresh(target).await?;
        let path = format!("/b/{}", id.hex());
        let resp = self
            .send(
                &target.addr.endpoint,
                target.own,
                Req { method: reqwest::Method::HEAD, path: &path, query: "", headers: Vec::new(), body: None, timeout: self.timeouts().small, head: self.timeouts().small },
            )
            .await?;
        match resp.status().as_u16() {
            200 => single_header(&resp, "content-length").and_then(decimal).map(Some).ok_or(HbpError::BadAnswer("length")),
            404 | 410 => Ok(None),
            s => Err(HbpError::Denied { status: s, code: "?".into() }),
        }
    }

    /// The blob's index from `target`, checked (shape, id, size, key commitment) into an
    /// opener; read only up to the larger accepted geometry's index plus one byte.
    pub(crate) async fn open(&self, target: &NodeTarget, m: &BlobMaterial) -> Result<BlobOpener, HbpError> {
        self.open_from(Src::Node(target), m).await
    }

    async fn open_from(&self, src: Src<'_>, m: &BlobMaterial) -> Result<BlobOpener, HbpError> {
        let geos = Geometry::accepted(m.size).map_err(HbpError::from_blob)?;
        let max = geos.iter().map(Geometry::index_len).max().unwrap_or(0) + 1;
        let path = format!("/b/{}.idx", m.id.hex());
        let resp = self.fetch(src, &path, Vec::new(), self.timeouts().small).await?;
        match resp.status().as_u16() {
            200 => {}
            404 | 410 => return Err(HbpError::Gone),
            s => return Err(HbpError::Denied { status: s, code: "?".into() }),
        }
        let bytes = match read_bounded(resp, max, self.timeouts().idle).await {
            Ok(b) => b,
            Err(HbpError::BadAnswer(_)) => return Err(HbpError::WrongBytes(BlobError::BadIndexLen)),
            Err(e) => return Err(e),
        };
        let opener = BlobOpener::new(&m.id, &m.key, &m.prefix, m.size, bytes).map_err(HbpError::from_blob)?;
        // Before the first chunk: a card reads the node's state as its download starts.
        note_worked(src.target());
        Ok(opener)
    }

    /// One open read. A server's box names its refusals, so there only an answer of 200 to
    /// 299 comes back from here.
    async fn fetch(&self, src: Src<'_>, path: &str, headers: Vec<(String, String)>, timeout: Duration) -> Result<reqwest::Response, HbpError> {
        let small = self.timeouts().small;
        match src {
            Src::Node(target) => {
                self.ensure_fresh(target).await?;
                let req = Req { method: reqwest::Method::GET, path, query: "", headers, body: None, timeout, head: small };
                self.send(&target.addr.endpoint, target.own, req).await
            }
            Src::Place(at, slot) => at.get(slot, reqwest::Method::GET, path, headers, timeout).await,
        }
    }

    /// Reads chunks `from..=span.last` of `span` from one source, each verified against
    /// the index before its plaintext (trimmed to the span) reaches `sink`. On failure:
    /// the chunk that failed (none of it was handed up) and why.
    #[allow(clippy::too_many_arguments)]
    async fn read_chunks(
        &self,
        src: Src<'_>,
        opener: &BlobOpener,
        id: &BlobId,
        span: &Span,
        from: u32,
        sink: &mut (dyn FnMut(&[u8]) -> Result<(), String> + Send),
        plain: &mut Sha256,
    ) -> Result<(), (u32, HbpError)> {
        let geo = opener.geometry();
        let t = self.timeouts();
        let cs = u64::from(from) * CHUNK_CIPHER;
        let ce = span.cipher_end;
        let want = ce - cs;
        let path = format!("/b/{}", id.hex());
        let whole = cs == 0 && ce == geo.cipher_len();
        let range = vec![("Range".into(), format!("bytes={}-{}", cs, ce - 1))];
        let resp = self.fetch(src, &path, range, t.bulk(want)).await.map_err(|e| (from, e))?;
        match resp.status().as_u16() {
            206 => {
                let range = single_header(&resp, "content-range").and_then(parse_content_range);
                if range != Some((cs, ce - 1, geo.cipher_len())) {
                    return Err((from, HbpError::WrongBytes(BlobError::BadCipherLen)));
                }
            }
            // A whole-blob answer stands for a range covering the whole blob only.
            200 if whole => {}
            404 | 410 => return Err((from, HbpError::Gone)),
            416 => return Err((from, HbpError::WrongBytes(BlobError::BadCipherLen))),
            200 => return Err((from, HbpError::BadAnswer("range ignored"))),
            s => return Err((from, HbpError::Denied { status: s, code: "?".into() })),
        }
        if let Some(len) = single_header(&resp, "content-length")
            && decimal(len) != Some(want)
        {
            return Err((from, HbpError::WrongBytes(BlobError::BadCipherLen)));
        }
        let mut resp = resp;
        let mut pending: Vec<u8> = Vec::new();
        for i in from..=span.last {
            let need = geo.chunk_cipher_len(i).ok_or((i, HbpError::Local("chunk".into())))? as usize;
            // A source that keeps a trickle going below the rate floor is left at this chunk.
            let deadline = Instant::now() + t.chunk(need as u64);
            while pending.len() < need {
                if !next_piece(&mut resp, &mut pending, t.idle, Some(deadline)).await.map_err(|e| (i, e))? {
                    return Err((i, HbpError::WrongBytes(BlobError::ShortInput)));
                }
            }
            let rest = pending.split_off(need);
            let pt = opener.open_chunk(i, &pending).map_err(|e| (i, HbpError::from_blob(e)))?;
            pending = rest;
            let keep = keep_of(span, i, &pt);
            if !keep.is_empty() {
                plain.update(keep);
                sink(keep).map_err(|e| (i, HbpError::Local(e)))?;
            }
            note_worked(src.target());
        }
        // Every chunk asked for verified; whatever else the connection carries is dropped
        // unread with it (a declared length past the range was refused above).
        Ok(())
    }

    /// Plaintext `start..end` of a blob, from the first of `sources` that serves it right:
    /// the index from the first source with a good one, then the chunks in order, each
    /// verified before `sink` sees it. A source that fails (gone, unreachable, a wrong
    /// byte) hands the read to the next one AT the chunk it failed on, so nothing is
    /// delivered twice and nothing unverified ever is. A wrong reference stops at once.
    /// Range bytes are provisional until a full read completes the file (plan 4.2).
    pub(crate) async fn read_range(
        &self,
        sources: &[NodeTarget],
        m: &BlobMaterial,
        start: u64,
        end: u64,
        sink: &mut (dyn FnMut(&[u8]) -> Result<(), String> + Send),
    ) -> Result<(), ReadFailure> {
        self.read(sources, m, Some((start, end)), sink).await.map(|_| ())
    }

    /// Plaintext `start..end` from one source with an index already verified by [`open`]
    /// (a fill reads many windows of one blob and fetches the index once). The same
    /// verification as `read_range`: no chunk reaches `sink` before it hashes to the index.
    ///
    /// [`open`]: HbpClient::open
    pub(crate) async fn read_span(
        &self,
        target: &NodeTarget,
        m: &BlobMaterial,
        opener: &BlobOpener,
        start: u64,
        end: u64,
        sink: &mut (dyn FnMut(&[u8]) -> Result<(), String> + Send),
    ) -> Result<(), ReadFailure> {
        self.span_from(Src::Node(target), m, opener, start, end, sink).await
    }

    async fn span_from(
        &self,
        src: Src<'_>,
        m: &BlobMaterial,
        opener: &BlobOpener,
        start: u64,
        end: u64,
        sink: &mut (dyn FnMut(&[u8]) -> Result<(), String> + Send),
    ) -> Result<(), ReadFailure> {
        let span = opener
            .geometry()
            .span(start, end)
            .map_err(|e| ReadFailure { tried: vec![HbpError::from_blob(e)], delivered: 0 })?;
        let mut plain = Sha256::new();
        self.read_chunks(src, opener, &m.id, &span, span.first, sink, &mut plain)
            .await
            .map_err(|(at, e)| ReadFailure { tried: vec![e], delivered: delivered_before(&span, at) })
    }

    /// The whole blob, as [`HbpClient::read_range`]; the plaintext SHA-256 for the file
    /// id's completion check.
    pub(crate) async fn read_all(
        &self,
        sources: &[NodeTarget],
        m: &BlobMaterial,
        sink: &mut (dyn FnMut(&[u8]) -> Result<(), String> + Send),
    ) -> Result<[u8; 32], ReadFailure> {
        self.read(sources, m, None, sink).await
    }

    async fn read(
        &self,
        sources: &[NodeTarget],
        m: &BlobMaterial,
        range: Option<(u64, u64)>,
        sink: &mut (dyn FnMut(&[u8]) -> Result<(), String> + Send),
    ) -> Result<[u8; 32], ReadFailure> {
        let mut fail = ReadFailure::default();
        let mut opener: Option<BlobOpener> = None;
        let mut span: Option<Span> = None;
        let mut next = 0u32;
        let mut plain = Sha256::new();
        for target in sources.iter().take(MAX_SOURCES) {
            if opener.is_none() {
                match self.open(target, m).await {
                    Ok(o) => {
                        let geo = o.geometry();
                        let s = match range {
                            Some((a, b)) => geo.span(a, b),
                            None => Ok(geo.full_span()),
                        };
                        match s {
                            Ok(s) => {
                                next = s.first;
                                span = Some(s);
                                opener = Some(o);
                            }
                            Err(e) => {
                                fail.tried.push(HbpError::from_blob(e));
                                return Err(fail);
                            }
                        }
                    }
                    Err(e) => {
                        let stop = !e.next_source();
                        fail.tried.push(e);
                        if stop {
                            return Err(fail);
                        }
                        continue;
                    }
                }
            }
            let (Some(o), Some(s)) = (opener.as_ref(), span.as_ref()) else { break };
            let before = next;
            match self.read_chunks(Src::Node(target), o, &m.id, s, next, sink, &mut plain).await {
                Ok(()) => return Ok(plain.finalize().into()),
                Err((at, e)) => {
                    next = at.max(before);
                    fail.delivered = delivered_before(s, next);
                    if matches!(e, HbpError::WrongBytes(_)) {
                        hollow_log!("[HOLLOW-NODE] A storage node served a chunk that does not verify; trying the next source");
                    }
                    let stop = !e.next_source();
                    fail.tried.push(e);
                    if stop {
                        return Err(fail);
                    }
                }
            }
        }
        Err(fail)
    }

    /// Status plus HEAD on up to three blobs it should hold: the verdict S8 shows.
    pub(crate) async fn probe_health(&self, target: &NodeTarget, expect: &[(BlobId, u64)]) -> NodeHealth {
        if self.status(target).await.is_ok() && !expect.is_empty() {
            let mut holds = Some(true);
            for (id, len) in expect.iter().take(3) {
                match self.head(target, id).await {
                    Ok(Some(l)) if l == *len => {}
                    // It went silent since its status: that says nothing of what it holds.
                    Err(HbpError::Unreachable(_)) | Err(HbpError::Denied { status: 500.., .. }) => {
                        note_unanswered(target);
                        holds = None;
                        break;
                    }
                    _ => holds = Some(false),
                }
            }
            if holds.is_some() {
                note_health(target, |h| h.holds = holds);
            }
        }
        health(target).unwrap_or(NodeHealth { key_changed: key_changed(target), ..Default::default() })
    }

    // ── writes (pass-signed) ────────────────────────────────────────────────

    /// One signed write. A refusal for the node's clock reads it again and sends once more
    /// (the body is made again from `body`).
    #[allow(clippy::too_many_arguments)]
    async fn signed(
        &self,
        target: &NodeTarget,
        w: &Writer,
        method: reqwest::Method,
        path: &str,
        query: &str,
        len: u64,
        extra: &[(String, String)],
        body: &(dyn Fn() -> Option<reqwest::Body> + Send + Sync),
        timeout: Duration,
        obs: &dyn UploadObserver,
    ) -> Result<(u16, Vec<u8>), HbpError> {
        // Phase 1 writes go to our own node only: a pass is never shown to a friend's.
        if !target.own {
            return Err(HbpError::Refused("not our node"));
        }
        let scope = hbp_auth::personal_scope(&w.master);
        for attempt in 0..2 {
            if obs.cancelled() {
                return Err(HbpError::Local(CANCELLED.into()));
            }
            self.ensure_fresh(target).await?;
            let mut headers = storage_nodes::write_headers(self, &w.device, &scope, &target.addr, target.own, method.as_str(), path, query, len)
                .await
                .map_err(|_| HbpError::Unreachable("clock"))?;
            headers.extend(extra.iter().cloned());
            let resp = self
                .send(
                    &target.addr.endpoint,
                    target.own,
                    Req { method: method.clone(), path, query, headers, body: body().map(|b| (b, len)), timeout, head: timeout },
                )
                .await?;
            if let (Some(ours), Some(theirs)) = (w.roster_digest.as_deref(), single_header(&resp, "hbp-roster")) {
                storage_nodes::note_node_digest(&w.device.peer_id(), &target.addr, theirs, ours);
            }
            let status = resp.status().as_u16();
            let body = read_bounded(resp, MAX_SMALL_BODY, self.timeouts().idle).await?;
            if attempt == 0 && status == 401 && error_code(&body) == "time" {
                storage_nodes::forget_clock(&target.addr);
                continue;
            }
            if (200..300).contains(&status) {
                note_worked(target);
            }
            return Ok((status, body));
        }
        Err(HbpError::Unreachable("clock"))
    }

    /// One signed write of an upload, to our own node or into a server's box.
    #[allow(clippy::too_many_arguments)]
    async fn signed_to(
        &self,
        to: To<'_>,
        method: reqwest::Method,
        path: &str,
        query: &str,
        len: u64,
        extra: &[(String, String)],
        body: &(dyn Fn() -> Option<reqwest::Body> + Send + Sync),
        timeout: Duration,
        obs: &dyn UploadObserver,
    ) -> Result<(u16, Vec<u8>), HbpError> {
        match to {
            To::Own(target, w) => self.signed(target, w, method, path, query, len, extra, body, timeout, obs).await,
            To::Place(at, pass, _) => {
                let ask = Ask { method, path, query, headers: extra.to_vec(), body, len, binding: None, timeout, head: timeout };
                let heard = at.said(Some(&Signer::Member(pass)), &ask, MAX_SMALL_BODY, obs).await?;
                if (200..300).contains(&heard.status) {
                    note_worked(&at.b.target);
                }
                Ok((heard.status, heard.body))
            }
        }
    }

    /// Places a blob on `target`: one PUT up to the node's single-PUT size, else multipart
    /// (resumable through `resume`). The node's file size limit is checked first, so a
    /// file it would refuse is never sent.
    pub(crate) async fn put(
        &self,
        target: &NodeTarget,
        w: &Writer,
        index: &BlobIndex,
        src: Arc<dyn CipherSource>,
        resume: &mut Option<Multipart>,
    ) -> Result<Stored, HbpError> {
        self.put_observed(target, w, index, src, resume, Arc::new(NoObserver)).await
    }

    /// [`HbpClient::put`] watched and paced by `obs` (S7's placer).
    pub(crate) async fn put_observed(
        &self,
        target: &NodeTarget,
        w: &Writer,
        index: &BlobIndex,
        src: Arc<dyn CipherSource>,
        resume: &mut Option<Multipart>,
        obs: Arc<dyn UploadObserver>,
    ) -> Result<Stored, HbpError> {
        let shape = blob::cipher_shape(src.len()).map_err(|_| HbpError::Local("not a blob".into()))?;
        if shape.chunks != index.chunks() {
            return Err(HbpError::Local("index and ciphertext differ".into()));
        }
        let fresh = self.status(target).await?;
        let limit = fresh.body.get("max_file_bytes").and_then(|v| v.as_u64());
        if limit.is_some_and(|l| shape.stored > l) {
            return Err(HbpError::Denied { status: 413, code: "file_limit".into() });
        }
        let single_max = fresh.body.get("single_put_max").and_then(|v| v.as_u64()).unwrap_or(SINGLE_PUT_MAX).min(SINGLE_PUT_MAX);
        if resume.is_none() && src.len() <= single_max {
            match self.put_single_observed(target, w, index, src.clone(), obs.clone()).await {
                Err(HbpError::Denied { status: 413, code }) if code == "use_multipart" => {}
                other => return other,
            }
        }
        self.put_multipart_observed(target, w, index, src, resume, obs).await
    }

    /// The send side's seam (S5/S7): place a sealed blob on `node`; the id is the index's.
    pub(crate) async fn upload(
        &self,
        node: &NodeAddr,
        own: bool,
        w: &Writer,
        index: &BlobIndex,
        src: Arc<dyn CipherSource>,
        resume: &mut Option<Multipart>,
    ) -> Result<Uploaded, HbpError> {
        let target = NodeTarget { addr: node.clone(), own };
        let stored = self.put(&target, w, index, src, resume).await?;
        Ok(Uploaded { id: index.id(), stored, idx_len: index.as_bytes().len() })
    }

    /// PUT /b/<id> with the index in `Hbp-Index`. A blob that left the node while the body
    /// streamed (409 `gone`) is sent once more as a fresh upload.
    async fn put_single_observed(
        &self,
        target: &NodeTarget,
        w: &Writer,
        index: &BlobIndex,
        src: Arc<dyn CipherSource>,
        obs: Arc<dyn UploadObserver>,
    ) -> Result<Stored, HbpError> {
        self.single_to(To::Own(target, w), index, src, obs).await
    }

    async fn single_to(&self, to: To<'_>, index: &BlobIndex, src: Arc<dyn CipherSource>, obs: Arc<dyn UploadObserver>) -> Result<Stored, HbpError> {
        let id = index.id();
        let len = src.len();
        let path = format!("/b/{}", id.hex());
        let query = to.query(None)?;
        let extra = vec![("Hbp-Index".to_string(), base64::engine::general_purpose::STANDARD.encode(index.as_bytes()))];
        let body = || Some(stream_body(src.clone(), 0, len, obs.clone()));
        for attempt in 0..2 {
            obs.before_body().await;
            let (status, answer) = self
                .signed_to(to, reqwest::Method::PUT, &path, &query, len, &extra, &body, self.timeouts().bulk(len), &*obs)
                .await
                .map_err(|e| cancel_wins(e, &*obs))?;
            match status {
                201 | 200 => {
                    to.answered(&answer, "stored")?;
                    obs.between_bodies(len).await;
                    return Ok(if status == 201 { Stored::New } else { Stored::Held });
                }
                409 if attempt == 0 && error_code(&answer) == "gone" => continue,
                s => return Err(HbpError::Denied { status: s, code: error_code(&answer) }),
            }
        }
        Err(HbpError::Denied { status: 409, code: "gone".into() })
    }

    /// Multipart: start (the index rides it), every part not yet verified, done. With
    /// `resume` set, the node's own count of missing parts decides what is sent; an
    /// upload the node let go (idle six hours, or two days old) starts over once.
    pub(crate) async fn put_multipart(
        &self,
        target: &NodeTarget,
        w: &Writer,
        index: &BlobIndex,
        src: Arc<dyn CipherSource>,
        resume: &mut Option<Multipart>,
    ) -> Result<Stored, HbpError> {
        self.put_multipart_observed(target, w, index, src, resume, Arc::new(NoObserver)).await
    }

    async fn put_multipart_observed(
        &self,
        target: &NodeTarget,
        w: &Writer,
        index: &BlobIndex,
        src: Arc<dyn CipherSource>,
        resume: &mut Option<Multipart>,
        obs: Arc<dyn UploadObserver>,
    ) -> Result<Stored, HbpError> {
        self.multipart_to(To::Own(target, w), index, src, resume, obs).await
    }

    async fn multipart_to(
        &self,
        to: To<'_>,
        index: &BlobIndex,
        src: Arc<dyn CipherSource>,
        resume: &mut Option<Multipart>,
        obs: Arc<dyn UploadObserver>,
    ) -> Result<Stored, HbpError> {
        let id = index.id();
        let len = src.len();
        let mut restarted = false;
        loop {
            let outcome: Result<(), HbpError> = async {
                // The parts the box took in this upload.
                let mut took: HashSet<u64> = HashSet::new();
                let mp = match resume.clone() {
                    Some(mp) => mp,
                    None => {
                        let mp = self.start_multipart(to, index, len, &*obs).await?;
                        // The resume point is saved before any part goes (F12b); if it
                        // cannot be, the node lets the upload go now, not after six hours.
                        if let Err(why) = obs.started(&mp).await {
                            let _ = match to {
                                To::Own(target, w) => self.abort_multipart(target, w, &id, &mp.upload).await,
                                To::Place(at, pass, _) => at.abort_to(pass, &id, &mp.upload).await,
                            };
                            return Err(HbpError::Local(why));
                        }
                        *resume = Some(mp.clone());
                        for n in 0..mp.parts {
                            self.put_part(to, &id, &mp, n, src.clone(), &obs).await?;
                            took.insert(n);
                        }
                        mp
                    }
                };
                // The node names at most 64 missing parts a round; the rounds are bounded.
                let mut rounds = mp.parts / 64 + 3;
                loop {
                    match self.finish_multipart(to, &id, &mp, &*obs).await? {
                        Finish::Stored => return Ok(()),
                        Finish::Missing(missing) if rounds > 0 => {
                            rounds -= 1;
                            for n in missing {
                                // An honest box took a part only once it had verified it.
                                // Another one could have the same 64 MiB sent for ever.
                                if !took.insert(n) && matches!(to, To::Place(..)) {
                                    return Err(HbpError::BadAnswer("missing"));
                                }
                                self.put_part(to, &id, &mp, n, src.clone(), &obs).await?;
                            }
                        }
                        Finish::Missing(_) => return Err(HbpError::BadAnswer("parts")),
                        Finish::Expired => return Err(HbpError::Gone),
                    }
                }
            }
            .await;
            match outcome.map_err(|e| cancel_wins(e, &*obs)) {
                Ok(()) => {
                    *resume = None;
                    return Ok(Stored::New);
                }
                // The node let the upload go: start over, once.
                Err(HbpError::Gone) if !restarted && !obs.cancelled() => {
                    restarted = true;
                    *resume = None;
                }
                Err(e) => return Err(e),
            }
        }
    }

    async fn start_multipart(&self, to: To<'_>, index: &BlobIndex, len: u64, obs: &dyn UploadObserver) -> Result<Multipart, HbpError> {
        let path = format!("/m/{}", index.id().hex());
        let query = to.query(Some(len))?;
        let idx = index.as_bytes().to_vec();
        let ilen = idx.len() as u64;
        let body = move || Some(reqwest::Body::from(idx.clone()));
        let (status, answer) =
            self.signed_to(to, reqwest::Method::POST, &path, &query, ilen, &[], &body, self.timeouts().bulk(ilen), obs).await?;
        if status != 201 {
            return Err(HbpError::Denied { status, code: error_code(&answer) });
        }
        let v: serde_json::Value = serde_json::from_slice(&answer).map_err(|_| HbpError::BadAnswer("json"))?;
        let upload = v.get("upload").and_then(|u| u.as_str()).filter(|u| is_lower_hex(u, 32)).ok_or(HbpError::BadAnswer("upload"))?;
        let part_size = v.get("part_size").and_then(|p| p.as_u64()).ok_or(HbpError::BadAnswer("part size"))?;
        let parts = v.get("parts").and_then(|p| p.as_u64()).ok_or(HbpError::BadAnswer("parts"))?;
        // Parts are whole chunks the client can buffer, and they must tile the blob.
        if part_size == 0 || !part_size.is_multiple_of(CHUNK_CIPHER) || part_size > MAX_PART || parts != len.div_ceil(part_size) {
            return Err(HbpError::BadAnswer("part size"));
        }
        Ok(Multipart { upload: upload.to_string(), part_size, parts })
    }

    #[allow(clippy::too_many_arguments)]
    async fn put_part(
        &self,
        to: To<'_>,
        id: &BlobId,
        mp: &Multipart,
        n: u64,
        src: Arc<dyn CipherSource>,
        obs: &Arc<dyn UploadObserver>,
    ) -> Result<(), HbpError> {
        let offset = n.checked_mul(mp.part_size).filter(|o| *o < src.len()).ok_or(HbpError::BadAnswer("part"))?;
        let plen = mp.part_size.min(src.len() - offset);
        let path = format!("/m/{}/{}/{n}", id.hex(), mp.upload);
        let body = || Some(stream_body(src.clone(), offset, plen, obs.clone()));
        obs.before_body().await;
        let (status, answer) =
            self.signed_to(to, reqwest::Method::PUT, &path, "", plen, &[], &body, self.timeouts().bulk(plen), &**obs).await?;
        match status {
            200 => {
                to.answered(&answer, "received")?;
                obs.part_done(n, plen);
                obs.between_bodies(plen).await;
                Ok(())
            }
            404 | 410 if matches!(error_code(&answer).as_str(), "no_upload" | "upload_expired") => Err(HbpError::Gone),
            s => Err(HbpError::Denied { status: s, code: error_code(&answer) }),
        }
    }

    async fn finish_multipart(&self, to: To<'_>, id: &BlobId, mp: &Multipart, obs: &dyn UploadObserver) -> Result<Finish, HbpError> {
        let path = format!("/m/{}/{}/done", id.hex(), mp.upload);
        let body = || -> Option<reqwest::Body> { None };
        let (status, answer) = self.signed_to(to, reqwest::Method::POST, &path, "", 0, &[], &body, self.timeouts().small, obs).await?;
        match status {
            201 => to.answered(&answer, "stored").map(|()| Finish::Stored),
            409 if error_code(&answer) == "parts_missing" => {
                let v: serde_json::Value = serde_json::from_slice(&answer).map_err(|_| HbpError::BadAnswer("json"))?;
                let missing: Vec<u64> = v
                    .get("missing")
                    .and_then(|m| m.as_array())
                    .ok_or(HbpError::BadAnswer("missing"))?
                    .iter()
                    .take(64)
                    .map(|n| n.as_u64().filter(|n| *n < mp.parts))
                    .collect::<Option<_>>()
                    .ok_or(HbpError::BadAnswer("missing"))?;
                if missing.is_empty() {
                    return Err(HbpError::BadAnswer("missing"));
                }
                Ok(Finish::Missing(missing))
            }
            404 | 410 if matches!(error_code(&answer).as_str(), "no_upload" | "upload_expired") => Ok(Finish::Expired),
            s => Err(HbpError::Denied { status: s, code: error_code(&answer) }),
        }
    }

    /// DELETE /b/<id>: whether the bytes went (`false`: other uploaders keep it).
    pub(crate) async fn delete(&self, target: &NodeTarget, w: &Writer, id: &BlobId) -> Result<bool, HbpError> {
        let path = format!("/b/{}", id.hex());
        let body = || -> Option<reqwest::Body> { None };
        let (status, answer) = self.signed(target, w, reqwest::Method::DELETE, &path, "", 0, &[], &body, self.timeouts().small, &NoObserver).await?;
        match status {
            200 => serde_json::from_slice::<serde_json::Value>(&answer)
                .ok()
                .and_then(|v| v.get("deleted").and_then(|d| d.as_bool()))
                .ok_or(HbpError::BadAnswer("json")),
            404 | 410 => Err(HbpError::Gone),
            s => Err(HbpError::Denied { status: s, code: error_code(&answer) }),
        }
    }
}

impl HbpClient {
    /// DELETE /m/<id>/<upload>: give up a multipart upload this device opened, so the node
    /// frees what it reserved now. `false`: the node holds no such upload (already gone).
    pub(crate) async fn abort_multipart(&self, target: &NodeTarget, w: &Writer, id: &BlobId, upload: &str) -> Result<bool, HbpError> {
        if !is_lower_hex(upload, 32) {
            return Err(HbpError::Local("upload".into()));
        }
        let path = format!("/m/{}/{upload}", id.hex());
        let body = || -> Option<reqwest::Body> { None };
        let (status, answer) = self.signed(target, w, reqwest::Method::DELETE, &path, "", 0, &[], &body, self.timeouts().small, &NoObserver).await?;
        match status {
            200 => Ok(true),
            404 | 410 => Ok(false),
            s => Err(HbpError::Denied { status: s, code: error_code(&answer) }),
        }
    }
}

/// A transfer that failed because its owner cancelled it reports that, whatever the
/// network said when the body stopped.
fn cancel_wins(e: HbpError, obs: &dyn UploadObserver) -> HbpError {
    if obs.cancelled() { HbpError::Local(CANCELLED.into()) } else { e }
}

enum Finish {
    Stored,
    Missing(Vec<u64>),
    Expired,
}

// ── a server's storage box ──────────────────────────────────────────────────

/// A member's storage box in one server, as its signed statement lists it. Debug names
/// nothing of it.
#[derive(Clone)]
pub(crate) struct ServerBox {
    target: NodeTarget,
    server: String,
    by: String,
    /// Our own master, as `box_allowed` knows us.
    me: String,
    scope: String,
    /// The scope's 64 hex digits in routes.
    h: String,
}

impl std::fmt::Debug for ServerBox {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "ServerBox(.., own: {})", self.target.own)
    }
}

impl ServerBox {
    /// The box that `listed` puts into `server`'s list; `me` = our master id, since only a
    /// box of our own may live on the home network. `None` unless it is a `node` statement
    /// that its person, his device and the box itself signed. Whether `dev` is a device of
    /// `by`, and whether the statement counts today, is the caller's question: `listed` comes
    /// out of a row of the list, for the door finds that row by person and key alone.
    pub(crate) fn new(server: &str, listed: &Statement, me: &str) -> Option<ServerBox> {
        let Ok(StatementBody::Node(body)) = listed.read() else { return None };
        if !listed.signed(server) || !listed.proved(server, &body) {
            return None;
        }
        ServerBox::of(server, &listed.by, NodeAddr { key: hex::encode(listed.key), endpoint: body.endpoint }, me)
    }

    /// Our own box before a statement lists it: only [`AtBox::put_scope`] brings the proof
    /// for one. `addr` = the box this person connected in Settings, never what somebody sent.
    pub(crate) fn mine(server: &str, addr: NodeAddr, me: &str) -> Option<ServerBox> {
        ServerBox::of(server, me, addr, me)
    }

    fn of(server: &str, by: &str, addr: NodeAddr, me: &str) -> Option<ServerBox> {
        let scope = pool_wire::server_scope(server)?;
        let h = pool_wire::scope_hex(&scope)?.to_string();
        // In our name. Whether it is ours, and not a removed device's, `box_allowed` judges
        // before anything goes there.
        let target = NodeTarget { addr, own: by == me };
        Some(ServerBox { target, server: server.to_string(), by: by.to_string(), me: me.to_string(), scope, h })
    }

    pub(crate) fn scope(&self) -> &str {
        &self.scope
    }

    /// The place of a post's files in this server; every read and upload names it.
    pub(crate) fn slot(&self, post_id: &str) -> Option<[u8; 16]> {
        pool_wire::post_slot(&self.scope, post_id)
    }

    fn place(&self, slot: [u8; 16]) -> Place {
        Place { scope: self.scope.clone(), slot }
    }

    fn list_key(&self) -> String {
        format!("{}|{}|{}", self.target.book_key(), self.h, self.by)
    }
}

/// What a box holds by its own unsigned word. Because of it an app shows the box links, a
/// roster and letters, and nothing else; proof is [`ScopeState::mark`] alone.
#[derive(Clone, PartialEq, Eq)]
pub(crate) struct Hint(ScopeMark);

impl Hint {
    pub(crate) fn unproven(&self) -> &ScopeMark {
        &self.0
    }
}

impl std::fmt::Debug for Hint {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Hint(..)")
    }
}

/// What a server's box said instead of doing it, or why there is no answer. The one list
/// every caller acts on. A word this version does not know is [`BoxNo::Other`]: never a
/// success, never "gone", never "not here".
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum BoxNo {
    /// Nothing more was sent: this person has not allowed the one who runs the box.
    NotAllowed,
    /// Nothing more was sent: this device could not read whether he is allowed. No word on the
    /// file or the box, so nothing moves on, ends or changes its state because of it: ask
    /// again in a minute.
    NotKnown,
    /// An upload for this place is running there: ciphertext bytes, `have` checked so far.
    Uploading { have: u64, size: u64 },
    /// Too many at once. No fault of the box, and no reason to rest it for other files:
    /// come back at a random moment within `secs`.
    Busy { secs: u32 },
    Gone(Why),
    /// No bytes, or no such server, here.
    NotFound,
    /// The box has not heard of the lock the pass or letter was signed under: show the links.
    UnknownLock,
    /// Dated more than a day ahead of the box's clock.
    PassTime,
    PassExpired,
    /// Everybody's older passes stopped, or this person's.
    PassEnded,
    /// No pass helps this device any more.
    DeviceEnded,
    /// The signed state names another person than the one who listed the box.
    NotTheirs,
    /// The box refused its OWNER in a word phase 1 has for his own pass, as
    /// [`HbpError::Denied`]. No staff can help with it: he makes that pass himself.
    Denied { status: u16, code: String },
    /// Any other refusal.
    Other(Refused),
    /// No answer, one outside the protocol, or a fault of our own: [`BoxNo::verdict`].
    Failed(HbpError),
}

/// Whose fault a [`BoxNo`] is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Verdict {
    /// The listed box did not answer, as far as this device can tell: without a network
    /// every box is silent.
    Silent,
    /// Too many at once. Neither silent nor a no.
    Busy,
    /// [`BoxNo::NotKnown`]: nobody's, and nothing follows from it.
    NotKnown,
    /// Something answered and did not do it.
    Refused,
    /// Nothing the box did: this person's choice, our disk, a wrong reference, an address
    /// this app does not go to.
    Ours,
}

impl BoxNo {
    fn of(no: Refused) -> BoxNo {
        match no {
            Refused::Busy { retry_s } => BoxNo::Busy { secs: retry_s },
            Refused::Absent(Absent::NotFound) => BoxNo::NotFound,
            Refused::Absent(Absent::Uploading { have, size }) => BoxNo::Uploading { have, size },
            Refused::Absent(Absent::Gone(why)) => BoxNo::Gone(why),
            Refused::UnknownLock => BoxNo::UnknownLock,
            Refused::PassTime => BoxNo::PassTime,
            Refused::PassExpired => BoxNo::PassExpired,
            Refused::PassEnded => BoxNo::PassEnded,
            Refused::DeviceEnded => BoxNo::DeviceEnded,
            no => BoxNo::Other(no),
        }
    }

    pub(crate) fn verdict(&self) -> Verdict {
        match self {
            BoxNo::Busy { .. } => Verdict::Busy,
            BoxNo::NotKnown => Verdict::NotKnown,
            // What a proxy says for a box that is off. Of a 503 the box itself has a word.
            BoxNo::Other(Refused::Other(502..=504))
            | BoxNo::Failed(HbpError::Unreachable(_) | HbpError::BadStatus | HbpError::KeyChanged | HbpError::Refused("redirect")) => Verdict::Silent,
            BoxNo::NotAllowed | BoxNo::Failed(HbpError::Refused(_) | HbpError::BadRef(_) | HbpError::Local(_)) => Verdict::Ours,
            BoxNo::Uploading { .. }
            | BoxNo::Gone(_)
            | BoxNo::NotFound
            | BoxNo::UnknownLock
            | BoxNo::PassTime
            | BoxNo::PassExpired
            | BoxNo::PassEnded
            | BoxNo::DeviceEnded
            | BoxNo::NotTheirs
            | BoxNo::Denied { .. }
            | BoxNo::Other(_)
            | BoxNo::Failed(_) => Verdict::Refused,
        }
    }

    /// The box has no owner any more, or another one.
    pub(crate) fn not_ours(&self) -> bool {
        matches!(self, BoxNo::NotTheirs) || matches!(self, BoxNo::Denied { status: 403, code } if matches!(code.as_str(), "unclaimed" | "wrong_scope") || (crate::node::server_nodes::mutant(116) && code == "not_counted"))
    }

    /// The box does not count this device of its owner. That is no word on whose box it is, and
    /// for a device linked while it was off it ends with the next roster it hears.
    pub(crate) fn not_counted(&self) -> bool {
        matches!(self, BoxNo::Denied { status: 403, code } if code == "not_counted")
    }

    /// A new pass from staff helps.
    pub(crate) fn wants_new_pass(&self) -> bool {
        matches!(self, BoxNo::PassTime | BoxNo::PassExpired | BoxNo::PassEnded)
    }

    /// The kind alone, for a log line.
    pub(crate) fn kind(&self) -> String {
        match self {
            BoxNo::NotAllowed => NOT_ALLOWED.into(),
            BoxNo::NotKnown => NOT_KNOWN.into(),
            BoxNo::Uploading { .. } => "uploading".into(),
            BoxNo::Busy { .. } => "busy".into(),
            BoxNo::Gone(why) => format!("gone ({})", why.name()),
            BoxNo::NotFound => "not found".into(),
            BoxNo::UnknownLock => "unknown lock".into(),
            BoxNo::PassTime => "pass time".into(),
            BoxNo::PassExpired => "pass expired".into(),
            BoxNo::PassEnded => "pass ended".into(),
            BoxNo::DeviceEnded => "device ended".into(),
            BoxNo::NotTheirs => NOT_THEIRS.into(),
            BoxNo::Denied { status, .. } => format!("denied {status}"),
            BoxNo::Other(no) => format!("denied {}", no.status()),
            BoxNo::Failed(e) => e.kind(),
        }
    }
}

const NOT_ALLOWED: &str = "not allowed";
const NOT_KNOWN: &str = "not known";
const NOT_THEIRS: &str = "not theirs";

fn passes(said: Allowed) -> Result<(), HbpError> {
    match said {
        Allowed::Yes => Ok(()),
        Allowed::NotKnown => Err(HbpError::Refused(NOT_KNOWN)),
        Allowed::No => Err(HbpError::Refused(NOT_ALLOWED)),
    }
}

/// Whether a refusal is about the pass, which the box's owner makes himself.
fn of_the_pass(no: Refused) -> bool {
    matches!(
        no,
        Refused::Other(_)
            | Refused::PassTime
            | Refused::PassExpired
            | Refused::WrongScope
            | Refused::BadPass
            | Refused::BadSignature
            | Refused::BodyHash
            | Refused::RequestTime
    )
}

impl From<HbpError> for BoxNo {
    fn from(e: HbpError) -> BoxNo {
        match e {
            HbpError::Refused(NOT_ALLOWED) => BoxNo::NotAllowed,
            HbpError::Refused(NOT_KNOWN) => BoxNo::NotKnown,
            HbpError::Refused(NOT_THEIRS) => BoxNo::NotTheirs,
            HbpError::Said(no) => BoxNo::of(no),
            // A status with a word no refusal of a server route has.
            HbpError::Denied { status, .. } => BoxNo::Other(Refused::Other(status)),
            // The box let an open upload go twice. That tells nothing of the file.
            HbpError::Gone => BoxNo::Other(Refused::Other(410)),
            e => BoxNo::Failed(e),
        }
    }
}

impl From<SignedNo> for HbpError {
    fn from(e: SignedNo) -> HbpError {
        match e {
            SignedNo::Wire(_) => HbpError::BadAnswer("json"),
            SignedNo::NotSigned | SignedNo::WrongScope => HbpError::BadStatus,
        }
    }
}

/// A read from a server's box that stopped.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct BrokeOff {
    pub why: BoxNo,
    /// Plaintext bytes handed to the sink before, every one verified.
    pub delivered: u64,
}

/// What [`AtBox::orders`] read.
pub(crate) struct OrdersRead {
    /// In the order the box took them. Nobody checked their signatures yet.
    pub unjudged: Vec<Result<Order, pool_wire::WireNo>>,
    /// The box does not know where the last read ended, so this one began at its first
    /// letter: it was set up anew, and whatever it held or was shown before no longer holds.
    pub anew: bool,
    /// Where the next read starts.
    pub next: pool_wire::Cursor,
    /// The box says there are more.
    pub more: bool,
}

/// Where a read goes.
#[derive(Clone, Copy)]
enum Src<'a> {
    Node(&'a NodeTarget),
    Place(&'a AtBox, [u8; 16]),
}

impl Src<'_> {
    fn target(&self) -> &NodeTarget {
        match self {
            Src::Node(target) => target,
            Src::Place(at, _) => &at.b.target,
        }
    }
}

/// Where an upload goes, and who signs it.
#[derive(Clone, Copy)]
enum To<'a> {
    Own(&'a NodeTarget, &'a Writer),
    Place(&'a AtBox, PassOf<'a>, [u8; 16]),
}

impl To<'_> {
    /// `size` = the blob's ciphertext length, where a multipart upload starts.
    fn query(&self, size: Option<u64>) -> Result<String, HbpError> {
        match self {
            To::Own(..) => Ok(size.map(|n| format!("size={n}")).unwrap_or_default()),
            To::Place(at, _, slot) => UploadTo::Server(at.b.place(*slot)).query(size).ok_or_else(|| HbpError::Local("place".into())),
        }
    }

    /// A member's box did what it was asked only if its answer says so in the word for it;
    /// our own node is taken by its status, as it always was.
    fn answered(&self, answer: &[u8], word: &'static str) -> Result<(), HbpError> {
        if matches!(self, To::Own(..)) || says(answer, word) { Ok(()) } else { Err(HbpError::BadAnswer(word)) }
    }
}

/// `{"stored":true}`, `{"aborted":true}`, or the parts there so far in `received`.
fn says(answer: &[u8], word: &str) -> bool {
    let v: serde_json::Value = serde_json::from_slice(answer).unwrap_or_default();
    let v = v.get(word);
    if word == "received" { v.and_then(|n| n.as_u64()).is_some_and(|n| n > 0) } else { v.and_then(|b| b.as_bool()) == Some(true) }
}

/// An upload's watcher that also cancels once the person takes his yes back: a body can be
/// under way for many minutes.
struct WhileAllowed {
    watcher: Arc<dyn UploadObserver>,
    client: HbpClient,
    b: ServerBox,
    /// What ended the upload. It stays ended: a yes read a moment later does not mend the
    /// body that was cut, and the cut would be taken for the box's silence.
    ended: OnceLock<HbpError>,
}

impl UploadObserver for WhileAllowed {
    fn started<'a>(&'a self, mp: &'a Multipart) -> ObsFuture<'a, Result<(), String>> {
        self.watcher.started(mp)
    }
    fn part_done(&self, n: u64, bytes: u64) {
        self.watcher.part_done(n, bytes);
    }
    fn sent(&self, bytes: u64) {
        self.watcher.sent(bytes);
    }
    fn cancelled(&self) -> bool {
        if self.watcher.cancelled() || self.ended.get().is_some() {
            return true;
        }
        let Err(why) = self.client.allowed(&self.b) else { return false };
        let _ = self.ended.set(why);
        true
    }
    fn pace(&self, n: u64) -> ObsFuture<'_, ()> {
        self.watcher.pace(n)
    }
    fn before_body(&self) -> ObsFuture<'_, ()> {
        self.watcher.before_body()
    }
    fn between_bodies(&self, bytes: u64) -> ObsFuture<'_, ()> {
        self.watcher.between_bodies(bytes)
    }
    fn piece_size(&self) -> u64 {
        self.watcher.piece_size()
    }
}

/// One request to a server's box: path and query exactly as signed.
struct Ask<'a> {
    method: reqwest::Method,
    path: &'a str,
    query: &'a str,
    headers: Vec<(String, String)>,
    body: &'a (dyn Fn() -> Option<reqwest::Body> + Send + Sync),
    len: u64,
    binding: Option<[u8; 32]>,
    timeout: Duration,
    /// Until the answer's head.
    head: Duration,
}

/// An answer of 200 to 299, or a refusal in a word only uploads have.
struct Heard {
    status: u16,
    body: Vec<u8>,
    /// `Hbp-Sig`, which a state has.
    sig: Option<String>,
}

fn no_body() -> Option<reqwest::Body> {
    None
}

/// Requests to one server's box. Each passes [`AtBox::door`].
pub(crate) struct AtBox {
    client: HbpClient,
    b: ServerBox,
    hint: Mutex<Option<Hint>>,
}

impl std::fmt::Debug for AtBox {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "AtBox({:?})", self.b)
    }
}

impl HbpClient {
    pub(crate) fn at(&self, b: &ServerBox) -> AtBox {
        AtBox { client: self.clone(), b: b.clone(), hint: Mutex::new(None) }
    }

    /// Takes the place of `node/box_allowed.rs` for this client.
    #[cfg(test)]
    pub(crate) fn let_boxes(&self, gate: BoxGate) {
        self.boxes_say(Arc::new(move |server: &str, by: &str, key: &str| if gate(server, by, key) { Allowed::Yes } else { Allowed::No }));
    }

    /// [`Self::let_boxes`] with all three answers.
    #[cfg(test)]
    pub(crate) fn boxes_say(&self, gate: BoxWord) {
        *self.inner.let_in.lock().unwrap() = Some(gate);
    }

    /// Whether this person lets his app talk to the one who runs this box, by what the last
    /// look said ([`super::box_allowed`]): the box sees the internet address of everyone who
    /// connects. Asked while a transfer runs, so it waits for nothing.
    fn allowed(&self, b: &ServerBox) -> Result<(), HbpError> {
        #[cfg(test)]
        if let Some(gate) = self.inner.let_in.lock().unwrap().as_ref() {
            return passes(gate(&b.server, &b.by, &b.target.addr.key));
        }
        passes(super::box_allowed::box_allowed(&b.me, &b.server, &b.by, &b.target.addr))
    }

    /// [`Self::allowed`] by a look no older than `max_age`.
    async fn allowed_now(&self, b: &ServerBox, max_age: Duration) -> Result<(), HbpError> {
        super::box_allowed::look(&b.me, &b.server, &b.by, &b.target.addr, max_age).await;
        self.allowed(b)
    }

    /// Whether the newest state of this box named the one who lists it; `None` when none
    /// came within a day.
    fn theirs(&self, b: &ServerBox) -> Option<bool> {
        let now = super::types::now_ms();
        let book = self.inner.theirs.lock().ok()?;
        let (theirs, at) = book.get(&b.list_key())?;
        (now >= *at && now - at < OWNER_FRESH_MS).then_some(*theirs)
    }

    fn note_theirs(&self, b: &ServerBox, theirs: bool, at_ms: i64) {
        if let Ok(mut book) = self.inner.theirs.lock() {
            book_insert(&mut book, b.list_key(), theirs, at_ms);
        }
    }

    /// As if the box had signed at `at_ms` that it belongs to the one who lists it.
    #[cfg(test)]
    pub(crate) fn note_theirs_for_test(&self, b: &ServerBox, at_ms: i64) {
        self.note_theirs(b, true, at_ms);
    }
}

impl AtBox {
    /// The newest `Hbp-Scope` an answer brought since this was made, a refusal's too.
    pub(crate) fn hint(&self) -> Option<Hint> {
        self.hint.lock().ok()?.clone()
    }

    /// The ONE way to a server's box, passed before every single request: the person who
    /// runs it is allowed (asked again once the status is read, which takes its time), and
    /// the address proved the listed key within the last minutes. The status that proves it
    /// passes here too.
    async fn door(&self) -> Result<&NodeTarget, HbpError> {
        self.client.allowed_now(&self.b, Duration::ZERO).await?;
        self.client.ensure_fresh(&self.b.target).await.map_err(|e| match e {
            HbpError::Denied { status: 503, code } if code == "busy" => HbpError::Said(Refused::Busy { retry_s: pool_wire::BUSY_S }),
            // Who refuses the status has not shown that he is the box. A proxy does it for
            // one that is off.
            HbpError::Denied { .. } => HbpError::BadStatus,
            e => e,
        })?;
        self.client.allowed_now(&self.b, super::box_allowed::LOOK_AGAIN).await?;
        Ok(&self.b.target)
    }

    /// Passed before the first read or upload, and before any pass of a member is shown: a
    /// signed state no older than a day names the person who lists the box. One that was
    /// given away takes nobody's yes along. It costs one small request a day for each box,
    /// server and start of the app. The owner's own requests need none: the first makes the
    /// scope a state tells of.
    async fn used(&self, signer: Option<&Signer<'_>>) -> Result<(), HbpError> {
        if let Some(s) = signer {
            self.may_sign(s)?;
        }
        if matches!(signer, Some(Signer::Owner(_))) {
            return Ok(());
        }
        match self.client.theirs(&self.b) {
            Some(true) => Ok(()),
            Some(false) => Err(HbpError::Refused(NOT_THEIRS)),
            None => self.state_of(None).await.map(drop),
        }
    }

    /// Waits for `f`, which reads what the box sends or sends it a file, and gives it up once
    /// the person takes his yes back. Dropping it ends the connection.
    async fn while_allowed<F: Future>(&self, f: F) -> Result<F::Output, HbpError> {
        let mut f = std::pin::pin!(f);
        loop {
            match tokio::time::timeout(ASK_AGAIN, f.as_mut()).await {
                Ok(out) => return Ok(out),
                Err(_) => self.client.allowed(&self.b)?,
            }
        }
    }

    /// A pass goes only where it belongs: another server's would tell this box of that
    /// membership, and the box owner's own pass is for his box alone.
    fn may_sign(&self, signer: &Signer<'_>) -> Result<(), HbpError> {
        match signer {
            Signer::Member(p) if p.pass.scope == self.b.scope && p.pass.sub == p.device.peer_id() => Ok(()),
            Signer::Member(_) => Err(HbpError::Local("pass".into())),
            Signer::Owner(w) if self.b.target.own && w.master == self.b.by => Ok(()),
            Signer::Owner(_) => Err(HbpError::Refused("not our node")),
        }
    }

    async fn ask(&self, signer: Option<&Signer<'_>>, a: &Ask<'_>) -> Result<reqwest::Response, HbpError> {
        if let Some(s) = signer {
            self.may_sign(s)?;
        }
        let target = self.door().await?;
        let mut headers = a.headers.clone();
        if let Some(s) = signer {
            let signed = storage_nodes::box_headers(s, &target.addr, a.method.as_str(), a.path, a.query, a.len, a.binding);
            headers.extend(signed.map_err(|_| HbpError::Local("clock".into()))?);
        }
        let body = (a.body)().map(|b| (b, a.len));
        let req = Req { method: a.method.clone(), path: a.path, query: a.query, headers, body, timeout: a.timeout, head: a.head };
        let resp = self.client.send(&target.addr.endpoint, target.own, req).await?;
        if let Some(mark) = single_header(&resp, "hbp-scope").and_then(ScopeMark::parse)
            && let Ok(mut hint) = self.hint.lock()
        {
            *hint = Some(Hint(mark));
        }
        if let Some(Signer::Owner(w)) = signer
            && let (Some(ours), Some(theirs)) = (w.roster_digest.as_deref(), single_header(&resp, "hbp-roster"))
        {
            storage_nodes::note_node_digest(&w.device.peer_id(), &target.addr, theirs, ours);
        }
        Ok(resp)
    }

    /// The body of an answer, however slowly it drips.
    async fn body_of(&self, resp: reqwest::Response, max: usize) -> Result<Vec<u8>, HbpError> {
        let t = self.client.timeouts();
        let read = tokio::time::timeout(t.small_with(max as u64), read_bounded(resp, max, t.idle));
        self.while_allowed(read).await?.map_err(|_| HbpError::Unreachable("slow"))?
    }

    /// The refusal in an answer outside 200 to 299, with its body for the words only
    /// uploads have. A body that is too long or never ends leaves the status to speak.
    async fn refusal(&self, resp: reqwest::Response) -> (Refused, Vec<u8>) {
        let status = resp.status().as_u16();
        let retry = single_header(&resp, "retry-after").map(str::to_string);
        let body = self.body_of(resp, MAX_SMALL_BODY).await.unwrap_or_default();
        (Refused::read(status, retry.as_deref(), &body).unwrap_or(Refused::Other(status)), body)
    }

    /// One request and its small answer. A refusal for the request's own time reads the
    /// box's clock again and sends once more.
    async fn said(&self, signer: Option<&Signer<'_>>, a: &Ask<'_>, max: usize, obs: &dyn UploadObserver) -> Result<Heard, HbpError> {
        let mut again = signer.is_some();
        loop {
            if obs.cancelled() {
                return Err(HbpError::Local(CANCELLED.into()));
            }
            let resp = self.ask(signer, a).await?;
            let status = resp.status().as_u16();
            let sig = single_header(&resp, "hbp-sig").map(str::to_string);
            if resp.status().is_success() {
                let body = self.body_of(resp, max).await?;
                // A refusal under the status of a success is somebody in between talking.
                if serde_json::from_slice::<serde_json::Value>(&body).is_ok_and(|v| v.get("error").is_some()) {
                    return Err(HbpError::BadAnswer("status"));
                }
                return Ok(Heard { status, body, sig });
            }
            match self.refusal(resp).await {
                (Refused::RequestTime, _) if again => {
                    again = false;
                    storage_nodes::forget_clock(&self.b.target.addr);
                }
                // The box tells its owner what is wrong with his pass in phase 1's words.
                (no, body) if matches!(signer, Some(Signer::Owner(_))) && of_the_pass(no) && error_code(&body) != "?" => {
                    return Err(HbpError::Denied { status, code: error_code(&body) });
                }
                (Refused::Other(_), body) => return Ok(Heard { status, body, sig: None }),
                (no, _) => return Err(HbpError::Said(no)),
            }
        }
    }

    /// One request of the server routes, read by `read` when the box says it is done. `max`
    /// bounds the answer, `work` = what the box may need beyond a small exchange.
    #[allow(clippy::too_many_arguments)]
    async fn json<T>(
        &self,
        signer: Option<&Signer<'_>>,
        method: reqwest::Method,
        path: &str,
        query: &str,
        body: Option<String>,
        max: usize,
        work: Duration,
        read: impl FnOnce(&Heard) -> Result<T, HbpError> + Send,
    ) -> Result<T, BoxNo> {
        self.used(signer).await?;
        self.answer(signer, method, path, query, body, max, work, read).await.map_err(|e| match e {
            HbpError::Denied { status, code } if matches!(signer, Some(Signer::Owner(_))) => BoxNo::Denied { status, code },
            e => e.into(),
        })
    }

    /// [`AtBox::json`] without asking whose box it is; for the state that tells it.
    #[allow(clippy::too_many_arguments)]
    async fn answer<T>(
        &self,
        signer: Option<&Signer<'_>>,
        method: reqwest::Method,
        path: &str,
        query: &str,
        body: Option<String>,
        max: usize,
        work: Duration,
        read: impl FnOnce(&Heard) -> Result<T, HbpError> + Send,
    ) -> Result<T, HbpError> {
        let bytes = body.map(String::into_bytes);
        let len = bytes.as_ref().map_or(0, |b| b.len() as u64);
        let binding = bytes.as_ref().map(|b| <[u8; 32]>::from(Sha256::digest(b)));
        let make = || bytes.clone().map(reqwest::Body::from);
        let timeout = self.client.timeouts().small_with(len + max as u64).saturating_add(work);
        let ask = Ask { method, path, query, headers: Vec::new(), body: &make, len, binding, timeout, head: timeout };
        let heard = self.said(signer, &ask, max, &NoObserver).await?;
        match heard.status {
            200 | 201 => {}
            202..300 => return Err(HbpError::BadAnswer("status")),
            s => return Err(HbpError::Said(Refused::Other(s))),
        }
        let out = read(&heard)?;
        note_worked(&self.b.target);
        Ok(out)
    }

    // ── reads by place ──────────────────────────────────────────────────────

    /// One open read of what this post has here; an answer of 200 to 299 or an error.
    async fn get(
        &self,
        slot: [u8; 16],
        method: reqwest::Method,
        path: &str,
        mut headers: Vec<(String, String)>,
        timeout: Duration,
    ) -> Result<reqwest::Response, HbpError> {
        self.used(None).await?;
        headers.push(("Hbp-Place".into(), self.b.place(slot).header().ok_or_else(|| HbpError::Local("place".into()))?));
        let head = self.client.timeouts().small;
        let ask = Ask { method, path, query: "", headers, body: &no_body, len: 0, binding: None, timeout, head };
        let resp = self.ask(None, &ask).await?;
        if resp.status().is_success() { Ok(resp) } else { Err(HbpError::Said(self.refusal(resp).await.0)) }
    }

    /// The ciphertext length held for this place. An answer to HEAD has no body, so a
    /// refusal is only a status here: [`AtBox::open`] and [`AtBox::have`] tell why.
    pub(crate) async fn head(&self, slot: [u8; 16], id: &BlobId) -> Result<u64, BoxNo> {
        let small = self.client.timeouts().small;
        let resp = self.get(slot, reqwest::Method::HEAD, &format!("/b/{}", id.hex()), Vec::new(), small).await?;
        let len = single_header(&resp, "content-length").and_then(decimal).filter(|_| resp.status().as_u16() == 200);
        len.ok_or(BoxNo::Failed(HbpError::BadAnswer("length")))
    }

    /// As [`HbpClient::open`].
    pub(crate) async fn open(&self, slot: [u8; 16], m: &BlobMaterial) -> Result<BlobOpener, BoxNo> {
        Ok(self.client.open_from(Src::Place(self, slot), m).await?)
    }

    /// As [`HbpClient::read_span`].
    pub(crate) async fn read_span(
        &self,
        slot: [u8; 16],
        m: &BlobMaterial,
        opener: &BlobOpener,
        start: u64,
        end: u64,
        sink: &mut (dyn FnMut(&[u8]) -> Result<(), String> + Send),
    ) -> Result<(), BrokeOff> {
        let mut handed = 0u64;
        let read = {
            let mut counted = |b: &[u8]| -> Result<(), String> {
                sink(b)?;
                handed += b.len() as u64;
                Ok(())
            };
            self.while_allowed(self.client.span_from(Src::Place(self, slot), m, opener, start, end, &mut counted)).await
        };
        match read {
            Ok(read) => read.map_err(|mut f| {
                let why = f.tried.pop().map_or(BoxNo::Failed(HbpError::Local("read".into())), BoxNo::from);
                BrokeOff { why, delivered: f.delivered }
            }),
            Err(e) => Err(BrokeOff { why: e.into(), delivered: handed }),
        }
    }

    /// Whether a file of `size` is small enough for [`AtBox::one`], padded or not.
    pub(crate) fn fits_one(size: u64) -> bool {
        Geometry::accepted(size).is_ok_and(|geos| geos.iter().all(|g| g.cipher_len() <= pool_wire::MAX_ONE_BYTES))
    }

    /// A small file whole, index and bytes in one answer: every chunk verified before any
    /// of it is handed up.
    pub(crate) async fn one(&self, slot: [u8; 16], m: &BlobMaterial) -> Result<Vec<u8>, BoxNo> {
        if !AtBox::fits_one(m.size) {
            return Err(BoxNo::Failed(HbpError::Local("too large for one answer".into())));
        }
        let geos = Geometry::accepted(m.size).map_err(HbpError::from_blob)?;
        let whole = |g: &Geometry| g.index_len() + g.cipher_len() as usize;
        let max = geos.iter().map(whole).max().unwrap_or(0);
        let t = self.client.timeouts();
        let resp = self.get(slot, reqwest::Method::GET, &format!("/b/{}.one", m.id.hex()), Vec::new(), t.bulk(max as u64)).await?;
        if resp.status().as_u16() != 200 {
            return Err(HbpError::BadAnswer("status").into());
        }
        let read = tokio::time::timeout(t.chunk(max as u64), read_bounded(resp, max, t.idle));
        let read = self.while_allowed(read).await?.map_err(|_| HbpError::Unreachable("slow"))?;
        let mut index = match read {
            Err(HbpError::BadAnswer(_)) => return Err(HbpError::WrongBytes(BlobError::BadCipherLen).into()),
            read => read?,
        };
        // The two lengths a reader takes differ, so the answer's own says where to cut.
        let cut = geos.iter().find(|g| whole(g) == index.len()).ok_or(HbpError::WrongBytes(BlobError::BadCipherLen))?;
        let bytes = index.split_off(cut.index_len());
        let opener = BlobOpener::new(&m.id, &m.key, &m.prefix, m.size, index).map_err(HbpError::from_blob)?;
        let span = opener.geometry().full_span();
        let mut out = Vec::with_capacity(m.size as usize);
        for (i, chunk) in (0u32..).zip(bytes.chunks(CHUNK_CIPHER as usize)) {
            let pt = opener.open_chunk(i, chunk).map_err(HbpError::from_blob)?;
            out.extend_from_slice(keep_of(&span, i, &pt));
        }
        note_worked(&self.b.target);
        Ok(out)
    }

    // ── questions ───────────────────────────────────────────────────────────

    /// What the box says about this server, signed by its listed key over a challenge of
    /// ours. Refused when it names another owner than the statement ([`AtBox::used`]). With
    /// a pass it tells `inside` too.
    pub(crate) async fn state(&self, pass: Option<PassOf<'_>>) -> Result<ScopeState, BoxNo> {
        if let Some(p) = pass {
            self.used(Some(&Signer::Member(p))).await?;
        }
        Ok(self.state_of(pass).await?)
    }

    async fn state_of(&self, pass: Option<PassOf<'_>>) -> Result<ScopeState, HbpError> {
        let key = self.b.target.addr.key_bytes().ok_or(HbpError::BadStatus)?;
        let c = storage_nodes::status_challenge().map_err(|_| HbpError::Local("rng".into()))?;
        let signer = pass.map(Signer::Member);
        let (path, query) = (format!("/s/{}/state", self.b.h), pool_wire::challenge_query(&c));
        let state = self
            .answer(signer.as_ref(), reqwest::Method::GET, &path, &query, None, pool_wire::MAX_SMALL_WIRE, Duration::ZERO, |heard| {
                let sig = heard.sig.as_deref().and_then(hbp_auth::lower_hex::<64>).ok_or(HbpError::BadStatus)?;
                Ok(ScopeState::read(&key, &c, &self.b.scope, &heard.body, &sig)?)
            })
            .await?;
        let theirs = Some(state.owner) == pool_wire::who(&self.b.server, &self.b.by);
        self.client.note_theirs(&self.b, theirs, super::types::now_ms());
        if theirs { Ok(state) } else { Err(HbpError::Refused(NOT_THEIRS)) }
    }

    /// What the box has of up to 256 files or letters, one for one in the order asked.
    pub(crate) async fn have(&self, pass: PassOf<'_>, ask: &Have) -> Result<HaveSaid, BoxNo> {
        let body = ask.encode().ok_or_else(|| HbpError::Local("question".into()))?;
        let path = format!("/s/{}/have", self.b.h);
        self.json(Some(&Signer::Member(pass)), reqwest::Method::POST, &path, "", Some(body), pool_wire::MAX_HAVE_WIRE, Duration::ZERO, |heard| {
            HaveSaid::read(&heard.body, ask).map_err(bad_json)
        })
        .await
    }

    /// One page of the letters the box took after `after`.
    async fn orders_page(&self, pass: PassOf<'_>, after: pool_wire::Cursor) -> Result<pool_wire::OrdersPage, BoxNo> {
        let path = format!("/s/{}/orders", self.b.h);
        self.json(Some(&Signer::Member(pass)), reqwest::Method::GET, &path, &after.query(), None, pool_wire::MAX_PAGE_WIRE, Duration::ZERO, |heard| {
            pool_wire::OrdersPage::read(after, &heard.body).map_err(bad_json)
        })
        .await
    }

    /// The letters the box took after `after`, at most [`MAX_ORDER_PAGES`] pages: a box can
    /// invent pages for ever. Starts over at the first letter when the box no longer knows
    /// `after`. What came before a failure counts; `next` goes on from there.
    pub(crate) async fn orders(&self, pass: PassOf<'_>, after: pool_wire::Cursor) -> Result<OrdersRead, BoxNo> {
        let mut read = OrdersRead { unjudged: Vec::new(), anew: false, next: after, more: true };
        for _ in 0..MAX_ORDER_PAGES {
            match self.orders_page(pass, read.next).await {
                Ok(page) => {
                    read.unjudged.extend(page.letters);
                    read.next = page.next;
                    read.more = page.more;
                    if !page.more {
                        break;
                    }
                }
                Err(BoxNo::Other(Refused::UnknownCursor)) if !read.anew && read.next != pool_wire::Cursor::START => {
                    read.anew = true;
                    read.next = pool_wire::Cursor::START;
                }
                Err(e) if read.unjudged.is_empty() => return Err(e),
                Err(_) => break,
            }
        }
        Ok(read)
    }

    // ── what members show and mark ──────────────────────────────────────────

    /// Shows the box links or a roster; they prove themselves, a pass only gives a better
    /// place in the queue. The answer is what it holds now.
    pub(crate) async fn show_lock(&self, pass: Option<PassOf<'_>>, show: &ShowLock) -> Result<Hint, BoxNo> {
        let body = show.encode().ok_or_else(|| HbpError::Local("links".into()))?;
        let signer = pass.map(Signer::Member);
        self.json(signer.as_ref(), reqwest::Method::POST, &format!("/s/{}/lock", self.b.h), "", Some(body), pool_wire::MAX_SMALL_WIRE, Duration::ZERO, |heard| {
            ScopeMark::read_answer(&heard.body).map(Hint).map_err(bad_json)
        })
        .await
    }

    /// Posts letters from the front, as many as one request takes. What became of each of
    /// those: the caller goes on behind them.
    pub(crate) async fn post_orders(&self, pass: Option<PassOf<'_>>, letters: &[Order]) -> Result<Vec<OrderSaid>, BoxNo> {
        let (body, sent) = pool_wire::post_orders(letters).ok_or_else(|| HbpError::Local("letters".into()))?;
        let signer = pass.map(Signer::Member);
        self.json(signer.as_ref(), reqwest::Method::POST, &format!("/s/{}/orders", self.b.h), "", Some(body), pool_wire::MAX_HAVE_WIRE, Duration::ZERO, |heard| {
            pool_wire::read_orders_answer(&heard.body, sent).map_err(bad_json)
        })
        .await
    }

    /// Says that the post's author deleted it: the place serves nobody any more. Signed by
    /// a device of the author, or by one of the box's owner. Done as well when the box has
    /// no such file there or let it go: nothing is left to mark.
    pub(crate) async fn mark(&self, signer: &Signer<'_>, slot: [u8; 16], id: &BlobId) -> Result<(), BoxNo> {
        let query = self.b.place(slot).query().ok_or_else(|| HbpError::Local("place".into()))?;
        let path = format!("/b/{}/mark", id.hex());
        let said = self
            .json(Some(signer), reqwest::Method::POST, &path, &query, None, pool_wire::MAX_SMALL_WIRE, Duration::ZERO, |heard| {
                pool_wire::read_marked(&heard.body).map_err(bad_json)
            })
            .await;
        if matches!(said, Err(BoxNo::NotFound | BoxNo::Gone(_))) { Ok(()) } else { said }
    }

    // ── uploads ─────────────────────────────────────────────────────────────

    /// Places a blob for a post, as [`HbpClient::put_observed`]. A file over the box's own
    /// limit ends as [`Refused::FileLimit`] before its first byte; the limit its statement
    /// gives this server is the caller's to judge.
    pub(crate) async fn put(
        &self,
        pass: PassOf<'_>,
        slot: [u8; 16],
        index: &BlobIndex,
        src: Arc<dyn CipherSource>,
        resume: &mut Option<Multipart>,
        obs: Arc<dyn UploadObserver>,
    ) -> Result<Stored, BoxNo> {
        let shape = blob::cipher_shape(src.len()).map_err(|_| HbpError::Local("not a blob".into()))?;
        if shape.chunks != index.chunks() {
            return Err(HbpError::Local("index and ciphertext differ".into()).into());
        }
        self.used(Some(&Signer::Member(pass))).await?;
        let status = fresh_status_body(self.door().await?, i64::MAX);
        let limit = |name: &str| status.as_ref().and_then(|s| s.get(name)).and_then(|v| v.as_u64());
        // The box holds everybody to it, its owner and the members of a server alike.
        if limit("max_file_bytes").is_some_and(|l| shape.stored > l) {
            return Err(BoxNo::Other(Refused::FileLimit));
        }
        let single_max = limit("single_put_max").map_or(SINGLE_PUT_MAX, |n| n.min(SINGLE_PUT_MAX));
        let watched = Arc::new(WhileAllowed { watcher: obs.clone(), client: self.client.clone(), b: self.b.clone(), ended: OnceLock::new() });
        // Asked all the while and not only before each piece: a body can wait for minutes for its
        // turn or for a slow line, and the door knows nothing it has not been asked for lately.
        let body = self.place(To::Place(self, pass, slot), single_max, index, src, resume, watched.clone());
        let end = match self.while_allowed(body).await {
            Err(no) if !obs.cancelled() => return Err(no.into()),
            Err(_) => Err(HbpError::Local(CANCELLED.into())),
            Ok(end) => end,
        };
        match (end, watched.ended.get()) {
            // Ended by the door, not by the one who watches.
            (Err(HbpError::Local(why)), Some(no)) if why == CANCELLED && !obs.cancelled() => Err(no.clone().into()),
            (end, _) => Ok(end?),
        }
    }

    async fn place(
        &self,
        to: To<'_>,
        single_max: u64,
        index: &BlobIndex,
        src: Arc<dyn CipherSource>,
        resume: &mut Option<Multipart>,
        obs: Arc<dyn UploadObserver>,
    ) -> Result<Stored, HbpError> {
        if resume.is_none() && src.len() <= single_max {
            match self.client.single_to(to, index, src.clone(), obs.clone()).await {
                Err(HbpError::Denied { status: 413, code }) if code == "use_multipart" => {}
                other => return other,
            }
        }
        self.client.multipart_to(to, index, src, resume, obs).await
    }

    /// Gives up an upload this device opened here. `false`: the box holds no such upload.
    pub(crate) async fn abort_upload(&self, pass: PassOf<'_>, id: &BlobId, upload: &str) -> Result<bool, BoxNo> {
        self.used(Some(&Signer::Member(pass))).await?;
        Ok(self.abort_to(pass, id, upload).await?)
    }

    async fn abort_to(&self, pass: PassOf<'_>, id: &BlobId, upload: &str) -> Result<bool, HbpError> {
        if !is_lower_hex(upload, 32) {
            return Err(HbpError::Local("upload".into()));
        }
        let small = self.client.timeouts().small;
        let path = format!("/m/{}/{upload}", id.hex());
        let ask = Ask { method: reqwest::Method::DELETE, path: &path, query: "", headers: Vec::new(), body: &no_body, len: 0, binding: None, timeout: small, head: small };
        let heard = self.said(Some(&Signer::Member(pass)), &ask, MAX_SMALL_BODY, &NoObserver).await?;
        match (heard.status, error_code(&heard.body).as_str()) {
            (200, _) if says(&heard.body, "aborted") => Ok(true),
            (200, _) => Err(HbpError::BadAnswer("aborted")),
            (404, "no_upload") | (410, "upload_expired") => Ok(false),
            (status, code) => Err(HbpError::Denied { status, code: code.into() }),
        }
    }

    // ── what the box's owner does ───────────────────────────────────────────

    /// Gives this server room on our own box, or changes its terms. The proof goes into the
    /// statement that lists the box.
    pub(crate) async fn put_scope(&self, w: &Writer, scope: &PutScope) -> Result<ScopeMade, BoxNo> {
        let key = self.b.target.addr.key_bytes().ok_or(HbpError::BadStatus)?;
        let body = scope.encode().filter(|_| scope.server == self.b.server).ok_or_else(|| HbpError::Local("scope".into()))?;
        let work = self.client.timeouts().erasing();
        self.json(Some(&Signer::Owner(w)), reqwest::Method::PUT, &format!("/s/{}", self.b.h), "", Some(body), pool_wire::MAX_SMALL_WIRE, work, |heard| {
            Ok(ScopeMade::read(&key, &self.b.server, &self.b.by, &heard.body)?)
        })
        .await
    }

    /// Takes the space made at `created` off our own box, its files with it.
    /// [`BoxNo::NotFound`] = the box has no such space: it is done, or a later one stands there.
    pub(crate) async fn drop_scope(&self, w: &Writer, created: i64) -> Result<Freed, BoxNo> {
        self.freed(w, reqwest::Method::DELETE, &format!("/s/{}", self.b.h), &pool_wire::created_query(created)).await
    }

    /// Erases on our own box what authors in this server deleted.
    pub(crate) async fn clear(&self, w: &Writer) -> Result<Freed, BoxNo> {
        self.freed(w, reqwest::Method::POST, &format!("/s/{}/clear", self.b.h), "").await
    }

    async fn freed(&self, w: &Writer, method: reqwest::Method, path: &str, query: &str) -> Result<Freed, BoxNo> {
        let work = self.client.timeouts().erasing();
        self.json(Some(&Signer::Owner(w)), method, path, query, None, pool_wire::MAX_SMALL_WIRE, work, |heard| Freed::read(&heard.body).map_err(bad_json)).await
    }
}

fn bad_json(_: pool_wire::WireNo) -> HbpError {
    HbpError::BadAnswer("json")
}

/// The roster pusher's requests (claim, roster push and pull, status) over this client.
impl NodeTransport for HbpClient {
    fn send(&self, req: NodeRequest) -> NodeFuture<'_> {
        Box::pin(async move {
            let method = reqwest::Method::from_bytes(req.method.as_bytes()).map_err(|_| "method".to_string())?;
            let len = req.body.len() as u64;
            let body = (!req.body.is_empty() || req.method == "POST").then(|| (reqwest::Body::from(req.body), len));
            let t = self.timeouts();
            let r = Req { method, path: &req.path, query: &req.query, headers: req.headers, body, timeout: t.small, head: t.small };
            let resp = HbpClient::send(self, &req.endpoint, req.own, r).await.map_err(request_failed)?;
            into_reply(resp, MAX_ADMIN_BODY, t.idle).await.map_err(request_failed)
        })
    }
}

// ── helpers ─────────────────────────────────────────────────────────────────

/// The endpoint's own path without its trailing slash ("" for a bare host).
fn url_prefix(endpoint: &str) -> String {
    reqwest::Url::parse(endpoint).map(|u| u.path().trim_end_matches('/').to_string()).unwrap_or_default()
}

/// A body of `len` bytes from `src` at `offset`, read in pieces off the async runtime,
/// each piece paced by `obs` and refused once it cancels.
fn stream_body(src: Arc<dyn CipherSource>, offset: u64, len: u64, obs: Arc<dyn UploadObserver>) -> reqwest::Body {
    let end = offset.saturating_add(len);
    let stream = futures_util::stream::unfold((src, offset, obs), move |(src, at, obs)| async move {
        if at >= end {
            return None;
        }
        if obs.cancelled() {
            return Some((Err(std::io::Error::other(CANCELLED)), (src, end, obs)));
        }
        let n = obs.piece_size().clamp(1, PIECE).min(end - at);
        obs.pace(n).await;
        let s = src.clone();
        let piece = tokio::task::spawn_blocking(move || {
            let mut buf = vec![0u8; n as usize];
            s.read_at(at, &mut buf).map(|_| buf)
        })
        .await
        .map_err(|_| "source task".to_string())
        .and_then(|r| r);
        if piece.is_ok() {
            obs.sent(at + n - offset);
        }
        let next = if piece.is_ok() { at + n } else { end };
        Some((piece.map_err(std::io::Error::other), (src, next, obs)))
    });
    reqwest::Body::wrap_stream(stream)
}

/// A response header present exactly once, as text.
fn single_header<'a>(resp: &'a reqwest::Response, name: &str) -> Option<&'a str> {
    let mut all = resp.headers().get_all(name).iter();
    let first = all.next()?;
    all.next().is_none().then(|| first.to_str().ok()).flatten()
}

/// Appends the body's next piece to `out`; `false` at its end. Nothing for `idle` is a
/// stall; past `deadline` the source is too slow, however steadily it trickles.
async fn next_piece(resp: &mut reqwest::Response, out: &mut Vec<u8>, idle: Duration, deadline: Option<Instant>) -> Result<bool, HbpError> {
    let (wait, why) = match deadline.map(|d| d.saturating_duration_since(Instant::now())) {
        Some(left) if left.is_zero() => return Err(HbpError::Unreachable("slow")),
        Some(left) if left < idle => (left, "slow"),
        _ => (idle, "timeout"),
    };
    match tokio::time::timeout(wait, resp.chunk()).await {
        Err(_) => Err(HbpError::Unreachable(why)),
        Ok(Err(e)) => Err(transport_err(e)),
        Ok(Ok(None)) => Ok(false),
        Ok(Ok(Some(piece))) => {
            out.extend_from_slice(&piece);
            Ok(true)
        }
    }
}

/// The body, refused whole past `max` bytes (by its declared length first).
async fn read_bounded(mut resp: reqwest::Response, max: usize, idle: Duration) -> Result<Vec<u8>, HbpError> {
    if resp.content_length().is_some_and(|l| l > max as u64) {
        return Err(HbpError::BadAnswer("too large"));
    }
    let mut out = Vec::new();
    while next_piece(&mut resp, &mut out, idle, None).await? {
        if out.len() > max {
            return Err(HbpError::BadAnswer("too large"));
        }
    }
    Ok(out)
}

async fn into_reply(resp: reqwest::Response, max: usize, idle: Duration) -> Result<NodeReply, HbpError> {
    let status = resp.status().as_u16();
    let headers = resp
        .headers()
        .iter()
        .filter_map(|(k, v)| v.to_str().ok().map(|v| (k.as_str().to_string(), v.to_string())))
        .collect();
    let body = read_bounded(resp, max, idle).await?;
    Ok(NodeReply { status, headers, body })
}

/// A decimal with no sign, space or leading zero, as the node writes them.
fn decimal(s: &str) -> Option<u64> {
    if s.is_empty() || s.len() > 20 || !s.bytes().all(|b| b.is_ascii_digit()) || (s.len() > 1 && s.starts_with('0')) {
        return None;
    }
    s.parse().ok()
}

fn is_lower_hex(s: &str, len: usize) -> bool {
    s.len() == len && s.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// `Content-Range: bytes a-b/len` (RFC 7233 4.2) for one satisfied range: `a <= b < len`.
pub(crate) fn parse_content_range(v: &str) -> Option<(u64, u64, u64)> {
    let (range, total) = v.strip_prefix("bytes ")?.split_once('/')?;
    let (a, b) = range.split_once('-')?;
    let (a, b, total) = (decimal(a)?, decimal(b)?, decimal(total)?);
    (a <= b && b < total).then_some((a, b, total))
}

/// Of chunk `i`'s plaintext, the part inside `span` (padding never is).
fn keep_of<'a>(span: &Span, i: u32, pt: &'a [u8]) -> &'a [u8] {
    let start = u64::from(span.first) * CHUNK_PLAIN + span.skip;
    let end = start + span.len;
    let base = u64::from(i) * CHUNK_PLAIN;
    let lo = start.saturating_sub(base).min(pt.len() as u64) as usize;
    let hi = end.saturating_sub(base).min(pt.len() as u64) as usize;
    pt.get(lo..hi.max(lo)).unwrap_or(&[])
}

/// Plaintext of `span` before chunk `next`.
fn delivered_before(span: &Span, next: u32) -> u64 {
    let start = u64::from(span.first) * CHUNK_PLAIN + span.skip;
    let upto = (u64::from(next) * CHUNK_PLAIN).max(start);
    upto.saturating_sub(start).min(span.len)
}

#[cfg(test)]
#[path = "hbp_client_scan.rs"]
mod scan;

#[cfg(test)]
#[path = "hbp_client_tests.rs"]
pub(crate) mod tests;
