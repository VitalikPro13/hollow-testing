//! Every signed or shared format of a server's storage boxes (sn-design DESIGN.md 2.2,
//! 2.4, 3, 5.1, 5.2, 7): scope, pass v2, orders, statements, slots, tickets, the two
//! headers, and the bodies, answers and refusals of the server routes. The app and hollow-blobd both compile this file. Pure: no tokio, no store,
//! no log.
//!
//! Whoever reads one of these formats elsewhere takes any spelling of the JSON and signs
//! or hashes the one of [`Json::text`]. A whole letter is at most 8 deep, and every
//! object key is 1 to 32 of a-z, 0-9 and `_`.
//!
//! What a signature here proves is WHO signed. Whether that key counts (the lock held,
//! a roster, `min`, a void) is asked by the caller, every time.
//!
//! `tests/pool_vectors.json` pins every byte, from an independent Python script.
#![allow(dead_code)]

use std::cell::Cell;
use std::collections::BTreeMap;

use base64::Engine;
use base64::engine::general_purpose::{STANDARD as B64, URL_SAFE_NO_PAD};
use ed25519_dalek::{Signer, SigningKey};
use serde::de::{DeserializeSeed, Deserializer, Error as _, MapAccess, SeqAccess, Visitor};
use sha2::{Digest, Sha256};

use super::hbp_auth::{HbpRequest, NONCE_LEN, lower_hex, lp, req_bytes, verify};
use crate::crypto::safety_number::pubkey_from_peer_id;
use crate::identity::native_identity::NativeKeypair;
use crate::identity::roster::MAX_ROSTER_BYTES;

// ------------------------------------------------------------------ limits

/// Every number in these formats: it stays exact in any JSON reader.
pub(crate) const MAX_INT: u64 = (1 << 53) - 1;
const DAY_S: i64 = 86_400;

// The pass (2.2).
pub(crate) const MAX_PASS2_WIRE: usize = 1024;
pub(crate) const PASS2_LIFE_S: i64 = 90 * DAY_S;
/// An app asks for a new pass from this age on.
pub(crate) const PASS2_RENEW_S: i64 = 45 * DAY_S;
/// How far ahead of the box's clock a pass may be dated. Not the window of a request: the
/// clock in a pass is a staff member's, and one that runs fast must not shut out everybody
/// it admits.
pub(crate) const PASS2_AHEAD_S: i64 = DAY_S;

// Orders (2.4, 2.6).
/// The body of a kind this version knows.
pub(crate) const MAX_ORDER_BODY: usize = 16 * 1024;
/// A whole letter of any kind. Larger than a known kind needs, so a letter of a later
/// version still reads and gives its id. Less than one post of letters holds.
pub(crate) const MAX_ORDER_WIRE: usize = 120 * 1024;
pub(crate) const MAX_ORDER_SLOTS: usize = 256;
pub(crate) const MAX_ORDER_ENTRIES: usize = 16;
/// How far ahead of the reader's clock an order or a statement may be dated.
pub(crate) const MAX_AHEAD_MS: i64 = 10 * 60 * 1000;
/// UTC days before today that [`orders_mark`] reaches back. Members keep a letter for as
/// long as the mark names it.
pub(crate) const ORDERS_NAMED_DAYS: i64 = 90;
pub(crate) const ORDERS_PER_KEY_DAY: u32 = 2_000;
/// Erasures a day without the owner's signature: this many slots or this share of the
/// scope's slots, whichever is more.
pub(crate) const ERASE_PER_DAY: u64 = 3_000;
pub(crate) const ERASE_PER_DAY_PERCENT: u64 = 5;

// Statements (3).
pub(crate) const MAX_STATEMENT_WIRE: usize = 2 * 1024;
pub(crate) const MAX_ENDPOINT: usize = 200;
pub(crate) const MAX_BOXES: usize = 16;
pub(crate) const MAX_BOXES_PER_PERSON: usize = 2;
pub(crate) const MAX_VERDICTS_PER_PERSON: usize = 64;
pub(crate) const MAX_VERDICTS_WAITING: usize = 64;

// Placing and fetching (5.1, 5.2).
/// The boxes one writer chooses among.
pub(crate) const WRITER_BOXES: usize = 4;
/// One ticket per 25 GB as the box's operator counts them (`BLOBD_QUOTA_GB`, GiB).
pub(crate) const TICKET_BYTES: u64 = 25 << 30;
pub(crate) const MAX_TICKETS: u8 = 64;
/// A box a device first saw less than this ago gets half its tickets there.
pub(crate) const YOUNG_BOX_S: i64 = DAY_S;
/// The largest blob `GET /b/<id>.one` answers, in ciphertext bytes.
pub(crate) const MAX_ONE_BYTES: u64 = 4 << 20;

const MAX_POST_ID: usize = 128;
const MAX_KIND: usize = 16;
/// Of a whole letter, its own braces counted.
const MAX_DEPTH: usize = 8;
const MAX_KEY: usize = 32;
/// JSON values in one letter, lists and objects counted. A small object takes a hundred
/// times its text in memory, and all of it before any signature is read.
pub(crate) const MAX_VALUES: usize = 4_096;

const SCOPE_PREFIX: &str = "server:";
const SCOPE_DOMAIN: &[u8] = b"hollow-hbp-server1";
const WHO_DOMAIN: &[u8] = b"hollow-who1";
const PASS_DOMAIN: &[u8] = b"hollow-pass2";
const ORDER_DOMAIN: &[u8] = b"hollow-node-order1";
const ORDER_ID_DOMAIN: &[u8] = b"hollow-node-order-id1";
const ORDERS_DOMAIN: &[u8] = b"hollow-node-orders1";
const LINK_DOMAIN: &[u8] = b"hollow-link-hash1";
const STATEMENT_DOMAIN: &[u8] = b"hollow-snode1";
const STATEMENT_ID_DOMAIN: &[u8] = b"hollow-snode-id1";
const STATEMENTS_DOMAIN: &[u8] = b"hollow-snodes1";
const PROOF_DOMAIN: &[u8] = b"hollow-snode-own1";
const SLOT_DOMAIN: &[u8] = b"hollow-hist-slot1";
const PLACE_DOMAIN: &[u8] = b"hollow-place1";

/// Why a text is not one of these formats.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum WireNo {
    Malformed,
    TooLarge,
    /// A pass of another class than the one asked for.
    Class,
    /// Well formed, of a kind this version does not know.
    UnknownKind,
    /// An order of a known kind that says more than this version reads. A box refuses it
    /// like [`WireNo::UnknownKind`]; an app keeps it, passes it on, and never shows it as a
    /// fault or as an order nobody can explain.
    Newer,
}

/// These types name people, devices, boxes and places, and none of that belongs in a log.
macro_rules! quiet {
    ($($t:ident),+) => {$(
        impl std::fmt::Debug for $t {
            fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str(concat!(stringify!($t), "(..)"))
            }
        }
    )+};
}
quiet!(Pass2, Order, OrderBody, Statement, StatementBody, NodeBody, Place, ScopeMark);

// ------------------------------------------------------------------ canonical JSON

/// A JSON value of these formats: no fractions, no negative numbers, no null, no key
/// twice. It has ONE text ([`Json::text`]), which is what gets signed.
#[derive(Clone, PartialEq, Eq)]
enum Json {
    Flag(bool),
    Int(u64),
    Text(String),
    List(Vec<Json>),
    Map(BTreeMap<String, Json>),
}

/// One JSON value and everything in it; each value takes one from the count.
#[derive(Clone, Copy)]
struct Values<'a>(&'a Cell<usize>);

impl<'de> DeserializeSeed<'de> for Values<'_> {
    type Value = Json;
    fn deserialize<D: Deserializer<'de>>(self, d: D) -> Result<Json, D::Error> {
        if self.0.get() == 0 {
            return Err(D::Error::custom("too many values"));
        }
        self.0.set(self.0.get() - 1);
        d.deserialize_any(self)
    }
}

impl<'de> Visitor<'de> for Values<'_> {
    type Value = Json;
    fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        f.write_str("a flag, a whole number, text, a list or an object")
    }
    fn visit_bool<E>(self, v: bool) -> Result<Json, E> {
        Ok(Json::Flag(v))
    }
    fn visit_u64<E: serde::de::Error>(self, v: u64) -> Result<Json, E> {
        if v > MAX_INT { Err(E::custom("a number past 2^53")) } else { Ok(Json::Int(v)) }
    }
    fn visit_str<E>(self, v: &str) -> Result<Json, E> {
        Ok(Json::Text(v.to_string()))
    }
    fn visit_seq<A: SeqAccess<'de>>(self, mut a: A) -> Result<Json, A::Error> {
        let mut out = Vec::new();
        while let Some(v) = a.next_element_seed(self)? {
            out.push(v);
        }
        Ok(Json::List(out))
    }
    fn visit_map<A: MapAccess<'de>>(self, mut a: A) -> Result<Json, A::Error> {
        let mut out = BTreeMap::new();
        while let Some(k) = a.next_key::<String>()? {
            if !key_shape(&k) {
                return Err(A::Error::custom("a key of another alphabet"));
            }
            let v = a.next_value_seed(self)?;
            if out.insert(k, v).is_some() {
                return Err(A::Error::custom("a key twice"));
            }
        }
        Ok(Json::Map(out))
    }
}

/// An alphabet every program sorts alike.
fn key_shape(k: &str) -> bool {
    (1..=MAX_KEY).contains(&k.len()) && k.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
}

impl Json {
    fn parse(raw: &[u8]) -> Result<Json, WireNo> {
        Json::parse_to(raw, MAX_DEPTH, MAX_VALUES)
    }

    fn parse_to(raw: &[u8], deep: usize, values: usize) -> Result<Json, WireNo> {
        // One more than allowed, so that running out is told apart from broken text.
        let left = Cell::new(values + 1);
        let mut d = serde_json::Deserializer::from_slice(raw);
        let v = Values(&left).deserialize(&mut d).and_then(|v| d.end().map(|()| v));
        if left.get() == 0 {
            return Err(WireNo::TooLarge);
        }
        v.ok().filter(|v| v.depth() <= deep).ok_or(WireNo::Malformed)
    }

    fn depth(&self) -> usize {
        match self {
            Json::List(v) => 1 + v.iter().map(Json::depth).max().unwrap_or(0),
            Json::Map(m) => 1 + m.values().map(Json::depth).max().unwrap_or(0),
            _ => 0,
        }
    }

    fn values(&self) -> usize {
        1 + match self {
            Json::List(v) => v.iter().map(Json::values).sum(),
            Json::Map(m) => m.values().map(Json::values).sum(),
            _ => 0,
        }
    }

    /// Keys in byte order, no spaces, characters escaped only where JSON demands it.
    fn text(&self) -> String {
        let mut out = String::new();
        self.write(&mut out);
        out
    }

    fn write(&self, out: &mut String) {
        let quoted = |out: &mut String, s: &str| out.push_str(&serde_json::Value::from(s).to_string());
        match self {
            Json::Flag(v) => out.push_str(if *v { "true" } else { "false" }),
            Json::Int(v) => out.push_str(&v.to_string()),
            Json::Text(s) => quoted(out, s),
            Json::List(v) => {
                for (i, x) in v.iter().enumerate() {
                    out.push(if i == 0 { '[' } else { ',' });
                    x.write(out);
                }
                out.push_str(if v.is_empty() { "[]" } else { "]" });
            }
            Json::Map(m) => {
                for (i, (k, x)) in m.iter().enumerate() {
                    out.push(if i == 0 { '{' } else { ',' });
                    quoted(out, k);
                    out.push(':');
                    x.write(out);
                }
                out.push_str(if m.is_empty() { "{}" } else { "}" });
            }
        }
    }

    fn hex(b: &[u8]) -> Json {
        Json::Text(hex::encode(b))
    }

    fn hex_list<const N: usize>(v: &[[u8; N]]) -> Json {
        Json::List(v.iter().map(|x| Json::hex(x)).collect())
    }

    fn map<const N: usize>(fields: [(&str, Json); N]) -> Json {
        Json::Map(fields.into_iter().map(|(k, v)| (k.to_string(), v)).collect())
    }
}

/// An object read field by field; [`Fields::end`] refuses whatever nobody asked for.
struct Fields(BTreeMap<String, Json>);

impl Fields {
    fn of(v: Json) -> Result<Fields, WireNo> {
        if let Json::Map(m) = v { Ok(Fields(m)) } else { Err(WireNo::Malformed) }
    }

    fn has(&self, k: &str) -> bool {
        self.0.contains_key(k)
    }

    fn take(&mut self, k: &str) -> Result<Json, WireNo> {
        self.0.remove(k).ok_or(WireNo::Malformed)
    }

    fn int(&mut self, k: &str) -> Result<u64, WireNo> {
        if let Json::Int(v) = self.take(k)? { Ok(v) } else { Err(WireNo::Malformed) }
    }

    /// A date or a time; [`MAX_INT`] fits an `i64`.
    fn time(&mut self, k: &str) -> Result<i64, WireNo> {
        self.int(k).map(|v| v as i64)
    }

    fn text(&mut self, k: &str) -> Result<String, WireNo> {
        if let Json::Text(v) = self.take(k)? { Ok(v) } else { Err(WireNo::Malformed) }
    }

    fn flag(&mut self, k: &str) -> Result<bool, WireNo> {
        if let Json::Flag(v) = self.take(k)? { Ok(v) } else { Err(WireNo::Malformed) }
    }

    fn list(&mut self, k: &str, most: usize) -> Result<Vec<Json>, WireNo> {
        match self.take(k)? {
            Json::List(v) if v.len() <= most => Ok(v),
            _ => Err(WireNo::Malformed),
        }
    }

    fn hex<const N: usize>(&mut self, k: &str) -> Result<[u8; N], WireNo> {
        lower_hex::<N>(&self.text(k)?).ok_or(WireNo::Malformed)
    }

    fn peer(&mut self, k: &str) -> Result<String, WireNo> {
        self.text(k).ok().filter(|id| peer_key(id).is_some()).ok_or(WireNo::Malformed)
    }

    /// At most `most` values, in rising order: one set has one text, so one id.
    fn hex_set<const N: usize>(&mut self, k: &str, most: usize) -> Result<Vec<[u8; N]>, WireNo> {
        let Json::List(v) = self.take(k)? else { return Err(WireNo::Malformed) };
        if v.len() > most {
            return Err(WireNo::Malformed);
        }
        let mut out: Vec<[u8; N]> = Vec::with_capacity(v.len());
        for x in v {
            let Json::Text(s) = x else { return Err(WireNo::Malformed) };
            let x = lower_hex::<N>(&s).ok_or(WireNo::Malformed)?;
            if out.last().is_some_and(|last| *last >= x) {
                return Err(WireNo::Malformed);
            }
            out.push(x);
        }
        Ok(out)
    }

    fn end(self) -> Result<(), WireNo> {
        if self.0.is_empty() { Ok(()) } else { Err(WireNo::Malformed) }
    }
}

// ------------------------------------------------------------------ names

/// The Ed25519 key a master or device id stands for. The length is judged before the
/// base58, whose cost grows with its square.
fn peer_key(id: &str) -> Option<[u8; 32]> {
    if id.len() > 64 { None } else { pubkey_from_peer_id(id) }
}

fn signed_by(id: &str, msg: &[u8], sig: &[u8; 64]) -> bool {
    peer_key(id).is_some_and(|k| verify(&k, msg, sig))
}

/// The id of a server, 32 or 40 lowercase hex: a meeting or a channel group is none.
fn server_shape(id: &str) -> bool {
    lower_hex::<16>(id).is_some() || lower_hex::<20>(id).is_some()
}

/// A server's scope: `"server:"` and 64 hex.
pub(crate) fn server_scope(server: &str) -> Option<String> {
    if !server_shape(server) {
        return None;
    }
    let mut m = SCOPE_DOMAIN.to_vec();
    lp(&mut m, server.as_bytes());
    Some(format!("{SCOPE_PREFIX}{}", hex::encode(Sha256::digest(&m))))
}

/// The 64 hex digits that stand for a server scope in routes and headers.
pub(crate) fn scope_hex(scope: &str) -> Option<&str> {
    scope.strip_prefix(SCOPE_PREFIX).filter(|h| lower_hex::<32>(h).is_some())
}

pub(crate) fn scope_of_hex(h: &str) -> Option<String> {
    lower_hex::<32>(h).map(|_| format!("{SCOPE_PREFIX}{h}"))
}

/// What a box knows a person by. It groups a person's devices and hides nothing: anybody
/// who knows both ids can compute it.
pub(crate) fn who(server: &str, master: &str) -> Option<[u8; 16]> {
    if !server_shape(server) || peer_key(master).is_none() {
        return None;
    }
    let mut m = WHO_DOMAIN.to_vec();
    lp(&mut m, server.as_bytes());
    lp(&mut m, master.as_bytes());
    Some(first(&m))
}

fn first<const N: usize>(m: &[u8]) -> [u8; N] {
    let mut out = [0; N];
    out.copy_from_slice(&Sha256::digest(m)[..N]);
    out
}

/// The key in a lock link's `change`: base64 of the protobuf form.
pub(crate) fn change_key(text: &str) -> Option<[u8; 32]> {
    let raw = B64.decode(text).ok()?;
    raw.strip_prefix(&[0x08, 0x01, 0x12, 0x20])?.try_into().ok()
}

/// The place of a post's blobs in a scope. The uploader's word, never proof that the
/// blob belongs to the post.
pub(crate) fn post_slot(scope: &str, post_id: &str) -> Option<[u8; 16]> {
    if scope_hex(scope).is_none() || post_id.is_empty() || post_id.len() > MAX_POST_ID {
        return None;
    }
    let mut m = SLOT_DOMAIN.to_vec();
    lp(&mut m, scope.as_bytes());
    m.extend_from_slice(b"post");
    lp(&mut m, post_id.as_bytes());
    Some(first(&m))
}

// ------------------------------------------------------------------ the pass

/// What a pass is for, matched exactly. `"speak"` (communities) and `"handoff"` are
/// reserved words: a box that meets one refuses it and never reads it as a member's.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Class {
    Member,
}

impl Class {
    pub(crate) fn name(self) -> &'static str {
        match self {
            Class::Member => "member",
        }
    }
}

/// A pass of version 2: the server's change key says this device may write. It names no
/// box, and without the device's key a copy is worth nothing.
#[derive(Clone, PartialEq, Eq)]
pub(crate) struct Pass2 {
    pub scope: String,
    pub who: [u8; 16],
    /// The device that signs each request.
    pub sub: String,
    pub class: Class,
    /// Member since, unix seconds.
    pub since: i64,
    pub iat: i64,
    pub exp: i64,
    /// The lock whose change key signed.
    pub ln: u64,
    pub sig: [u8; 64],
}

impl Pass2 {
    /// Signer and reader both ask it. A life over 90 days is no pass at all.
    fn well_formed(&self) -> bool {
        scope_hex(&self.scope).is_some()
            && peer_key(&self.sub).is_some()
            && self.ln <= MAX_INT
            && (0..=self.iat).contains(&self.since)
            && self.exp > self.iat
            && self.exp <= MAX_INT as i64
            && self.exp - self.iat <= PASS2_LIFE_S
    }

    /// "hollow-pass2" || lp(scope) || lp(who) || lp(sub) || lp(class) || since || iat || exp || ln.
    pub(crate) fn bytes(&self) -> Vec<u8> {
        let mut m = PASS_DOMAIN.to_vec();
        lp(&mut m, self.scope.as_bytes());
        lp(&mut m, hex::encode(self.who).as_bytes());
        lp(&mut m, self.sub.as_bytes());
        lp(&mut m, self.class.name().as_bytes());
        for t in [self.since, self.iat, self.exp] {
            m.extend_from_slice(&t.to_be_bytes());
        }
        m.extend_from_slice(&self.ln.to_be_bytes());
        m
    }

    /// What a request signature binds, and what a statement about this pass would name.
    pub(crate) fn hash(&self) -> [u8; 32] {
        Sha256::digest(self.bytes()).into()
    }

    /// The `Hbp-Pass` header.
    pub(crate) fn encode(&self) -> String {
        let text = Json::map([
            ("v", Json::Int(2)),
            ("scope", Json::Text(self.scope.clone())),
            ("who", Json::hex(&self.who)),
            ("sub", Json::Text(self.sub.clone())),
            ("class", Json::Text(self.class.name().to_string())),
            ("since", Json::Int(self.since as u64)),
            ("iat", Json::Int(self.iat as u64)),
            ("exp", Json::Int(self.exp as u64)),
            ("ln", Json::Int(self.ln)),
            ("sig", Json::hex(&self.sig)),
        ]);
        URL_SAFE_NO_PAD.encode(text.text())
    }

    /// The shape of a pass of class `want`; no signature is read.
    pub(crate) fn parse(wire: &str, want: Class) -> Result<Pass2, WireNo> {
        if wire.len() > MAX_PASS2_WIRE {
            return Err(WireNo::TooLarge);
        }
        let raw = URL_SAFE_NO_PAD.decode(wire).map_err(|_| WireNo::Malformed)?;
        let mut f = Fields::of(Json::parse(&raw)?)?;
        if f.int("v")? != 2 {
            return Err(WireNo::Malformed);
        }
        let class = f.text("class")?;
        let p = Pass2 {
            scope: f.text("scope")?,
            who: f.hex("who")?,
            sub: f.text("sub")?,
            class: want,
            since: f.time("since")?,
            iat: f.time("iat")?,
            exp: f.time("exp")?,
            ln: f.int("ln")?,
            sig: f.hex("sig")?,
        };
        f.end()?;
        if !p.well_formed() {
            return Err(WireNo::Malformed);
        }
        if class != want.name() { Err(WireNo::Class) } else { Ok(p) }
    }

    /// `since` later than `iat` (another device's clock ran ahead) counts as `iat`.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn mint(
        change: &NativeKeypair,
        ln: u64,
        scope: &str,
        who: [u8; 16],
        sub: &str,
        class: Class,
        since: i64,
        iat: i64,
        exp: i64,
    ) -> Option<Pass2> {
        let since = since.min(iat);
        let mut p = Pass2 { scope: scope.to_string(), who, sub: sub.to_string(), class, since, iat, exp, ln, sig: [0; 64] };
        if !p.well_formed() {
            return None;
        }
        p.sig = change.sign(&p.bytes());
        Some(p)
    }

    pub(crate) fn signed_by(&self, change: &[u8; 32]) -> bool {
        verify(change, &self.bytes(), &self.sig)
    }
}

/// Why a write with a pass of version 2 is refused, with the box's answer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum PassNo {
    Malformed,
    Class,
    WrongScope,
    BadRequestSignature,
    BodyMismatch,
    /// The box holds no link with this number.
    UnknownLock,
    BadPassSignature,
    NotYetValid,
    Expired,
    /// `min`, or a void of the person.
    Ended,
    /// A void of this device.
    DeviceEnded,
}

impl PassNo {
    pub(crate) fn answer(self) -> (u16, &'static str) {
        match self {
            PassNo::Malformed => (400, "bad_pass"),
            PassNo::Class => (403, "wrong_class"),
            PassNo::WrongScope => (403, "wrong_scope"),
            PassNo::BadRequestSignature => (401, "bad_signature"),
            PassNo::BodyMismatch => (400, "body_hash"),
            // The box may hold another lock of that number, somebody's private one: the
            // same links help.
            PassNo::UnknownLock | PassNo::BadPassSignature => (409, "unknown_lock"),
            PassNo::NotYetValid => (403, "pass_time"),
            PassNo::Expired => (401, "pass_expired"),
            PassNo::Ended => (403, "pass_ended"),
            PassNo::DeviceEnded => (403, "device_ended"),
        }
    }
}

/// Everything about a request with a pass that needs no list of orders: the pass's
/// shape, class and scope, the device's signature over the request, the lock's change
/// key, the pass's signature, and its times. Voids and `min` are the caller's next
/// question ([`PassNo::Ended`], [`PassNo::DeviceEnded`]).
///
/// The order carries meaning. `UnknownLock` and `BadPassSignature` are answered only to
/// the device the pass names, and `NotYetValid` and `Expired` only for a good pass.
pub(crate) fn judge_pass(
    req: &HbpRequest<'_>,
    node_key: &[u8; 32],
    scope: &str,
    class: Class,
    now_s: i64,
    key_of: impl Fn(u64) -> Option<[u8; 32]>,
) -> Result<Pass2, PassNo> {
    let pass = Pass2::parse(req.pass, class).map_err(|e| if e == WireNo::Class { PassNo::Class } else { PassNo::Malformed })?;
    if pass.scope != scope {
        return Err(PassNo::WrongScope);
    }
    let msg = req_bytes(
        node_key,
        req.method,
        req.path,
        req.query,
        req.content_length,
        req.body_binding.as_ref(),
        req.hbp_time,
        &req.nonce,
        &pass.hash(),
    );
    if !signed_by(&pass.sub, &msg, &req.sig) {
        return Err(PassNo::BadRequestSignature);
    }
    if req.body_binding != req.body_hash {
        return Err(PassNo::BodyMismatch);
    }
    let change = key_of(pass.ln).ok_or(PassNo::UnknownLock)?;
    if !pass.signed_by(&change) {
        return Err(PassNo::BadPassSignature);
    }
    if pass.iat > now_s.saturating_add(PASS2_AHEAD_S) {
        return Err(PassNo::NotYetValid);
    }
    if pass.exp <= now_s {
        return Err(PassNo::Expired);
    }
    Ok(pass)
}

/// The request signature of the pass's device, over the same bytes [`judge_pass`] reads.
#[allow(clippy::too_many_arguments)]
pub(crate) fn sign_request(
    device: &NativeKeypair,
    pass: &Pass2,
    node_key: &[u8; 32],
    method: &str,
    path: &str,
    query: &str,
    content_length: u64,
    body_binding: Option<&[u8; 32]>,
    hbp_time: i64,
    nonce: &[u8; NONCE_LEN],
) -> [u8; 64] {
    device.sign(&req_bytes(node_key, method, path, query, content_length, body_binding, hbp_time, nonce, &pass.hash()))
}

// ------------------------------------------------------------------ orders

/// What an order asks for. `card`, `drop`, `chan`, `erase_who` and `past` are reserved
/// for the history of messages.
#[derive(Clone, PartialEq, Eq)]
pub(crate) enum OrderBody {
    /// This person's passes under a lock below `ln` stop.
    VoidWho { who: [u8; 16], ln: u64 },
    /// Every pass of this device stops. `who` = whose it was, so that an app which never
    /// heard of the device knows whom to ask for a newer roster. `cut` = date (ms) of the
    /// newest recovery in the roster that shows the removal, 0 without one.
    VoidDev { dev: String, who: [u8; 16], cut: i64 },
    /// Everybody's passes under a lock below `ln` stop.
    Min { ln: u64 },
    /// `entries` = the removal entries it follows from; none is allowed, and nobody can
    /// explain such an order.
    Erase { slots: Vec<[u8; 16]>, entries: Vec<[u8; 32]> },
    RestoreSlots { slots: Vec<[u8; 16]> },
    /// Undoes every void of this device dated before, whichever staff device made it.
    RestoreDev { dev: String },
}

impl OrderBody {
    pub(crate) fn kind(&self) -> &'static str {
        match self {
            OrderBody::VoidWho { .. } | OrderBody::VoidDev { .. } => "void",
            OrderBody::Min { .. } => "min",
            OrderBody::Erase { .. } => "erase",
            OrderBody::RestoreSlots { .. } | OrderBody::RestoreDev { .. } => "restore",
        }
    }

    /// Whether `at` decides which order wins, and the owner's signature says anything. The
    /// others carry `at` 0 and never that signature, so every staff device makes the same
    /// order with the same id.
    pub(crate) fn dated(&self) -> bool {
        !matches!(self, OrderBody::VoidWho { .. } | OrderBody::Min { .. })
    }

    fn json(&self) -> Json {
        match self {
            OrderBody::VoidWho { who, ln } => Json::map([("who", Json::hex(who)), ("ln", Json::Int(*ln))]),
            OrderBody::VoidDev { dev, who, cut } => {
                Json::map([("dev", Json::Text(dev.clone())), ("who", Json::hex(who)), ("cut", Json::Int(*cut as u64))])
            }
            OrderBody::Min { ln } => Json::map([("ln", Json::Int(*ln))]),
            OrderBody::Erase { slots, entries } => {
                Json::map([("slots", Json::hex_list(slots)), ("entries", Json::hex_list(entries))])
            }
            OrderBody::RestoreSlots { slots } => Json::map([("slots", Json::hex_list(slots))]),
            OrderBody::RestoreDev { dev } => Json::map([("dev", Json::Text(dev.clone()))]),
        }
    }

    /// A field this version does not know makes the order [`WireNo::Newer`]: half an order
    /// carried out is worse than none.
    fn read(kind: &str, body: Json) -> Result<OrderBody, WireNo> {
        let mut f = Fields::of(body)?;
        let slots = |f: &mut Fields| {
            f.hex_set::<16>("slots", MAX_ORDER_SLOTS).and_then(|s| if s.is_empty() { Err(WireNo::Malformed) } else { Ok(s) })
        };
        let out = match kind {
            "void" if f.has("dev") => OrderBody::VoidDev { dev: f.peer("dev")?, who: f.hex("who")?, cut: f.time("cut")? },
            "void" => OrderBody::VoidWho { who: f.hex("who")?, ln: f.int("ln")? },
            "min" => OrderBody::Min { ln: f.int("ln")? },
            "erase" => OrderBody::Erase { slots: slots(&mut f)?, entries: f.hex_set("entries", MAX_ORDER_ENTRIES)? },
            "restore" if f.has("dev") => OrderBody::RestoreDev { dev: f.peer("dev")? },
            "restore" => OrderBody::RestoreSlots { slots: slots(&mut f)? },
            _ => return Err(WireNo::UnknownKind),
        };
        f.end().map_err(|_| WireNo::Newer)?;
        Ok(out)
    }
}

/// An order as it travels (a letter). It does not name its scope: the route or the
/// message it came in does, and every signature covers it. Everybody carries letters, so
/// every signature also covers who signed and whether the owner did: nobody can take the
/// owner's word off a letter, put one on, or put another name on it.
#[derive(Clone, PartialEq, Eq)]
pub(crate) struct Order {
    /// The lock whose change key signed.
    pub ln: u64,
    pub kind: String,
    pub at_ms: i64,
    /// Canonical JSON.
    pub body: String,
    /// The change key's signature.
    pub c: [u8; 64],
    /// The device that signed, and its signature.
    pub dev: String,
    pub d: [u8; 64],
    /// The owner's master signature.
    pub o: Option<[u8; 64]>,
}

fn kind_shape(k: &str) -> bool {
    (1..=MAX_KIND).contains(&k.len()) && k.bytes().all(|b| b.is_ascii_lowercase() || b == b'_')
}

impl Order {
    /// Lists in `body` are put in order here, so a caller cannot make a second id for
    /// the same order. `None` when any field has no shape a reader would take.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn sign(
        change: &NativeKeypair,
        device: &NativeKeypair,
        owner: Option<&NativeKeypair>,
        scope: &str,
        ln: u64,
        at_ms: i64,
        mut body: OrderBody,
    ) -> Option<Order> {
        if let OrderBody::Erase { slots, .. } | OrderBody::RestoreSlots { slots } = &mut body {
            slots.sort_unstable();
            slots.dedup();
        }
        if let OrderBody::Erase { entries, .. } = &mut body {
            entries.sort_unstable();
            entries.dedup();
        }
        let mut o = Order {
            ln,
            kind: body.kind().to_string(),
            at_ms,
            body: body.json().text(),
            c: [0; 64],
            dev: device.peer_id(),
            d: [0; 64],
            o: owner.map(|_| [0; 64]),
        };
        if scope_hex(scope).is_none() || at_ms < 0 || o.read().ok()? != body || Order::parse(o.encode().as_bytes()).is_err() {
            return None;
        }
        let raw = o.bytes(scope);
        o.c = change.sign(&raw);
        o.d = device.sign(&raw);
        o.o = owner.map(|k| k.sign(&raw));
        Some(o)
    }

    /// "hollow-node-order1" || lp(scope) || ln || lp(kind) || at || lp(dev) || own ||
    /// lp(body): what all three signatures cover. `own` = 1 when the letter has `o`, else 0.
    pub(crate) fn bytes(&self, scope: &str) -> Vec<u8> {
        let mut m = ORDER_DOMAIN.to_vec();
        lp(&mut m, scope.as_bytes());
        m.extend_from_slice(&self.ln.to_be_bytes());
        lp(&mut m, self.kind.as_bytes());
        m.extend_from_slice(&self.at_ms.to_be_bytes());
        lp(&mut m, self.dev.as_bytes());
        m.push(u8::from(self.o.is_some()));
        lp(&mut m, self.body.as_bytes());
        m
    }

    /// "hollow-node-order-id1" || lp(scope) || lp(kind) || at || own || lp(body), hashed.
    /// The same order under another lock or by another device has the same id, the owner's
    /// has one of its own.
    pub(crate) fn id(&self, scope: &str) -> [u8; 32] {
        let mut m = ORDER_ID_DOMAIN.to_vec();
        lp(&mut m, scope.as_bytes());
        lp(&mut m, self.kind.as_bytes());
        m.extend_from_slice(&self.at_ms.to_be_bytes());
        m.push(u8::from(self.o.is_some()));
        lp(&mut m, self.body.as_bytes());
        Sha256::digest(&m).into()
    }

    pub(crate) fn encode(&self) -> String {
        let mut m = BTreeMap::from([
            ("ln".to_string(), Json::Int(self.ln)),
            ("kind".to_string(), Json::Text(self.kind.clone())),
            ("at".to_string(), Json::Int(self.at_ms as u64)),
            // `body` is this file's own text; only a hand-built order could fail here,
            // and then the letter reads nowhere.
            ("body".to_string(), Json::parse(self.body.as_bytes()).unwrap_or(Json::Flag(false))),
            ("c".to_string(), Json::hex(&self.c)),
            ("dev".to_string(), Json::Text(self.dev.clone())),
            ("d".to_string(), Json::hex(&self.d)),
        ]);
        if let Some(o) = &self.o {
            m.insert("o".to_string(), Json::hex(o));
        }
        Json::Map(m).text()
    }

    /// The letter alone, of any kind: a later version's still gives its id and its
    /// bytes. [`Order::read`] says what it asks for.
    pub(crate) fn parse(raw: &[u8]) -> Result<Order, WireNo> {
        if raw.len() > MAX_ORDER_WIRE {
            return Err(WireNo::TooLarge);
        }
        let mut f = Fields::of(Json::parse(raw)?)?;
        let body = f.take("body")?;
        let o = Order {
            ln: f.int("ln")?,
            kind: f.text("kind")?,
            at_ms: f.time("at")?,
            body: body.text(),
            c: f.hex("c")?,
            dev: f.peer("dev")?,
            d: f.hex("d")?,
            o: if f.has("o") { Some(f.hex("o")?) } else { None },
        };
        f.end()?;
        if !kind_shape(&o.kind) || !matches!(body, Json::Map(_)) {
            return Err(WireNo::Malformed);
        }
        Ok(o)
    }

    pub(crate) fn read(&self) -> Result<OrderBody, WireNo> {
        let known = matches!(self.kind.as_str(), "void" | "min" | "erase" | "restore");
        if !known {
            return Err(WireNo::UnknownKind);
        }
        if self.body.len() > MAX_ORDER_BODY {
            return Err(WireNo::TooLarge);
        }
        let body = OrderBody::read(&self.kind, Json::parse(self.body.as_bytes())?)?;
        if body.dated() == (self.at_ms == 0) || (self.o.is_some() && !body.dated()) {
            return Err(WireNo::Malformed);
        }
        Ok(body)
    }

    /// Dated further ahead than a clock may be wrong.
    pub(crate) fn ahead(&self, now_ms: i64) -> bool {
        self.at_ms > now_ms.saturating_add(MAX_AHEAD_MS)
    }

    /// Which of two dated orders about one slot or device wins: the larger.
    pub(crate) fn rank(&self, scope: &str) -> (i64, [u8; 32]) {
        (self.at_ms, self.id(scope))
    }

    /// Every signature the letter carries holds: the change key's, the named device's, and
    /// the owner's (`owner` = a master id) where there is one. One that fails refuses the
    /// whole letter, in the box and in every app. After this, `o` being there IS the
    /// owner's word; whether `dev` may sign for anybody is the caller's question.
    pub(crate) fn signed(&self, scope: &str, change: &[u8; 32], owner: &str) -> bool {
        self.signatures(scope, change, owner) == [true; 3]
    }

    fn signatures(&self, scope: &str, change: &[u8; 32], owner: &str) -> [bool; 3] {
        let raw = self.bytes(scope);
        [
            verify(change, &raw, &self.c),
            signed_by(&self.dev, &raw, &self.d),
            self.o.is_none_or(|o| signed_by(owner, &raw, &o)),
        ]
    }
}

// ------------------------------------------------------------------ statements

/// `node`: a member's box and its terms. `gone`: staff took the box off the list.
/// `ok`: staff put it back.
#[derive(Clone, PartialEq, Eq)]
pub(crate) enum StatementBody {
    Node(NodeBody),
    Gone,
    Ok,
}

#[derive(Clone, PartialEq, Eq)]
pub(crate) struct NodeBody {
    /// Only its rough shape is judged here; before any request the app asks
    /// `node_addr::endpoint_canonical`, which a box does not have.
    pub endpoint: String,
    /// `false` = takes nothing new: `"retired"`, and any word of a later version, which
    /// must not make the box disappear from an older app.
    pub active: bool,
    pub quota: u64,
    /// Bytes, 0 = no limit but the quota.
    pub max_file: u64,
    /// 0 = until the space is needed.
    pub keep_days: u64,
    /// When the box made the scope, unix seconds, in its own clock.
    pub created: i64,
    /// The box's signature over [`proof_bytes`].
    pub proof: [u8; 64],
}

impl NodeBody {
    fn json(&self) -> Json {
        Json::map([
            ("endpoint", Json::Text(self.endpoint.clone())),
            ("state", Json::Text(if self.active { "active" } else { "retired" }.to_string())),
            ("quota", Json::Int(self.quota)),
            ("max_file", Json::Int(self.max_file)),
            ("keep_days", Json::Int(self.keep_days)),
            ("created", Json::Int(self.created as u64)),
            ("proof", Json::hex(&self.proof)),
        ])
    }

    /// Fields this version does not know are let be: a box that also keeps messages
    /// (`history`, `handoff` are reserved) is still a box for files.
    fn read(mut f: Fields) -> Result<NodeBody, WireNo> {
        let b = NodeBody {
            endpoint: f.text("endpoint")?,
            active: f.text("state")? == "active",
            quota: f.int("quota")?,
            max_file: f.int("max_file")?,
            keep_days: f.int("keep_days")?,
            created: f.time("created")?,
            proof: f.hex("proof")?,
        };
        let host = b.endpoint.strip_prefix("https://").unwrap_or("");
        let endpoint_ok = !host.is_empty() && b.endpoint.len() <= MAX_ENDPOINT && b.endpoint.bytes().all(|c| c.is_ascii_graphic());
        if !endpoint_ok || b.quota == 0 || b.created == 0 {
            return Err(WireNo::Malformed);
        }
        Ok(b)
    }
}

/// One signed line of a server's list of boxes. It does not name its server: the message
/// it came in does, and both signatures cover it.
#[derive(Clone, PartialEq, Eq)]
pub(crate) struct Statement {
    pub kind: String,
    /// The box's Ed25519 key.
    pub key: [u8; 32],
    pub at_ms: i64,
    /// Canonical JSON.
    pub body: String,
    /// The master that signed, and its device.
    pub by: String,
    pub dev: String,
    pub sig: [u8; 64],
    pub dsig: [u8; 64],
}

/// "hollow-snode-own1" || lp(server) || lp(by) || created: a box says whose it is, so
/// nobody lists somebody else's.
pub(crate) fn proof_bytes(server: &str, by: &str, created: i64) -> Vec<u8> {
    let mut m = PROOF_DOMAIN.to_vec();
    lp(&mut m, server.as_bytes());
    lp(&mut m, by.as_bytes());
    m.extend_from_slice(&created.to_be_bytes());
    m
}

impl Statement {
    /// `None` when any field has no shape a reader would take.
    pub(crate) fn sign(
        master: &NativeKeypair,
        device: &NativeKeypair,
        server: &str,
        key: [u8; 32],
        at_ms: i64,
        body: &StatementBody,
    ) -> Option<Statement> {
        let (kind, json) = match body {
            StatementBody::Node(b) => ("node", b.json()),
            StatementBody::Gone => ("gone", Json::map([])),
            StatementBody::Ok => ("ok", Json::map([])),
        };
        let mut s = Statement {
            kind: kind.to_string(),
            key,
            at_ms,
            body: json.text(),
            by: master.peer_id(),
            dev: device.peer_id(),
            sig: [0; 64],
            dsig: [0; 64],
        };
        if !server_shape(server) || at_ms < 0 || s.read().ok()? != *body || Statement::parse(s.encode().as_bytes()).is_err() {
            return None;
        }
        let raw = s.bytes(server);
        s.sig = master.sign(&raw);
        s.dsig = device.sign(&raw);
        Some(s)
    }

    /// "hollow-snode1" || lp(server) || lp(kind) || lp(key) || at || lp(by) || lp(dev) ||
    /// lp(body): both signatures cover who signed, so nobody puts his device under
    /// another's word.
    pub(crate) fn bytes(&self, server: &str) -> Vec<u8> {
        let mut m = STATEMENT_DOMAIN.to_vec();
        lp(&mut m, server.as_bytes());
        lp(&mut m, self.kind.as_bytes());
        lp(&mut m, &self.key);
        m.extend_from_slice(&self.at_ms.to_be_bytes());
        lp(&mut m, self.by.as_bytes());
        lp(&mut m, self.dev.as_bytes());
        lp(&mut m, self.body.as_bytes());
        m
    }

    /// Breaks a tie of `at`, the larger wins.
    pub(crate) fn id(&self, server: &str) -> [u8; 32] {
        let mut m = STATEMENT_ID_DOMAIN.to_vec();
        lp(&mut m, &self.bytes(server));
        Sha256::digest(&m).into()
    }

    pub(crate) fn encode(&self) -> String {
        Json::map([
            ("kind", Json::Text(self.kind.clone())),
            ("key", Json::hex(&self.key)),
            ("at", Json::Int(self.at_ms as u64)),
            ("body", Json::parse(self.body.as_bytes()).unwrap_or(Json::Flag(false))),
            ("by", Json::Text(self.by.clone())),
            ("dev", Json::Text(self.dev.clone())),
            ("sig", Json::hex(&self.sig)),
            ("dsig", Json::hex(&self.dsig)),
        ])
        .text()
    }

    pub(crate) fn parse(raw: &[u8]) -> Result<Statement, WireNo> {
        if raw.len() > MAX_STATEMENT_WIRE {
            return Err(WireNo::TooLarge);
        }
        let mut f = Fields::of(Json::parse(raw)?)?;
        let body = f.take("body")?;
        let s = Statement {
            kind: f.text("kind")?,
            key: f.hex("key")?,
            at_ms: f.time("at")?,
            body: body.text(),
            by: f.peer("by")?,
            dev: f.peer("dev")?,
            sig: f.hex("sig")?,
            dsig: f.hex("dsig")?,
        };
        f.end()?;
        if !kind_shape(&s.kind) || !matches!(body, Json::Map(_)) || s.at_ms == 0 {
            return Err(WireNo::Malformed);
        }
        Ok(s)
    }

    pub(crate) fn read(&self) -> Result<StatementBody, WireNo> {
        let f = Fields::of(Json::parse(self.body.as_bytes())?)?;
        match self.kind.as_str() {
            "node" => NodeBody::read(f).map(StatementBody::Node),
            // A removal that says more than this version reads still removes the box. What
            // puts one back has to be understood whole.
            "gone" => Ok(StatementBody::Gone),
            "ok" => f.end().map(|()| StatementBody::Ok),
            _ => Err(WireNo::UnknownKind),
        }
    }

    pub(crate) fn ahead(&self, now_ms: i64) -> bool {
        self.at_ms > now_ms.saturating_add(MAX_AHEAD_MS)
    }

    /// Master and device both signed. Whether `dev` is a device of `by`, and what `by`
    /// may say, is the caller's question.
    pub(crate) fn signed(&self, server: &str) -> bool {
        let raw = self.bytes(server);
        signed_by(&self.by, &raw, &self.sig) && signed_by(&self.dev, &raw, &self.dsig)
    }

    /// Whether the box itself says that it belongs to the one who lists it.
    pub(crate) fn proved(&self, server: &str, body: &NodeBody) -> bool {
        verify(&self.key, &proof_bytes(server, &self.by, body.created), &body.proof)
    }
}

// ------------------------------------------------------------------ marks: is my list yours?

fn mark(domain: &[u8], ids: &[[u8; 32]]) -> [u8; 8] {
    let mut ids = ids.to_vec();
    ids.sort_unstable();
    ids.dedup();
    let mut m = domain.to_vec();
    m.extend(ids.iter().flatten());
    first(&m)
}

/// The third part of `Hbp-Scope`, over (id, `at`) in any order. Box and app have to hand
/// in the same set, and both know it from the letters alone: every order they hold that is
/// signed by the change key of the link named in the SAME header. This function leaves out
/// what is dated more than [`ORDERS_NAMED_DAYS`] UTC days before today (`at` 0 never is).
///
/// `now_ms` is the BOX's time in both programs: an app has it from the box's last signed
/// status or state, so neither midnight nor a phone with a wrong date makes them differ.
/// An app leaves out every letter THIS box answered with `unknown_kind`, a known kind with
/// a later field as well, until the box's `features` change.
pub(crate) fn orders_mark(orders: &[([u8; 32], i64)], now_ms: i64) -> [u8; 8] {
    let day = |t: i64| t.div_euclid(DAY_S * 1000);
    let named = |at: i64| at == 0 || day(at) >= day(now_ms) - ORDERS_NAMED_DAYS;
    let ids: Vec<[u8; 32]> = orders.iter().filter(|(_, at)| named(*at)).map(|(id, _)| *id).collect();
    mark(ORDERS_DOMAIN, &ids)
}

/// `nd` in a sync request, over the ids of the statements that count, in any order.
pub(crate) fn statements_mark(ids: &[[u8; 32]]) -> [u8; 8] {
    mark(STATEMENTS_DOMAIN, ids)
}

/// What [`link_hash`] reads of a lock link (`join_lock::LockLink`, which this file cannot
/// name: its module needs more than a box has).
pub(crate) struct LinkFields<'a> {
    pub n: u64,
    pub door: &'a str,
    pub change: &'a str,
    /// On an owner's link: the owner's key, the founding nonce, the device's key.
    pub owner: Option<&'a str>,
    pub nonce: Option<&'a str>,
    pub dev: Option<&'a str>,
}

/// "hollow-link-hash1" || n || lp(door) || lp(change) || 0x00 for a successor, or
/// .. || 0x01 || lp(owner) || lp(nonce) || lp(device) for an owner's link, empty where it
/// has none. A moderator's and the owner's link for one lock differ, so box and member
/// have something to tell each other. Whoever shows a successor first is free in its
/// device proof, so that one is not in the hash: he could make everybody's differ.
pub(crate) fn link_hash(l: &LinkFields<'_>) -> [u8; 32] {
    let mut m = LINK_DOMAIN.to_vec();
    m.extend_from_slice(&l.n.to_be_bytes());
    lp(&mut m, l.door.as_bytes());
    lp(&mut m, l.change.as_bytes());
    m.push(u8::from(l.owner.is_some()));
    if let Some(owner) = l.owner {
        for x in [owner, l.nonce.unwrap_or(""), l.dev.unwrap_or("")] {
            lp(&mut m, x.as_bytes());
        }
    }
    Sha256::digest(&m).into()
}

/// The `Hbp-Scope` header: what the box holds. A hint, unsigned.
#[derive(Clone, PartialEq, Eq)]
pub(crate) struct ScopeMark {
    pub ln: u64,
    /// First 8 bytes of the newest link's [`link_hash`].
    pub link: [u8; 8],
    /// [`orders_mark`] over the orders signed by that link's change key.
    pub orders: [u8; 8],
}

impl ScopeMark {
    pub(crate) fn header(&self) -> String {
        format!("{}.{}.{}", self.ln, hex::encode(self.link), hex::encode(self.orders))
    }

    pub(crate) fn parse(h: &str) -> Option<ScopeMark> {
        let mut it = h.split('.');
        let (ln, link, orders) = (it.next()?, it.next()?, it.next()?);
        let m = ScopeMark { ln: ln.parse().ok()?, link: lower_hex(link)?, orders: lower_hex(orders)? };
        // Printed again it must be the same text: that refuses a sign, a leading zero
        // and anything after the end.
        (m.ln <= MAX_INT && m.header() == h).then_some(m)
    }
}

/// The `Hbp-Place` header of a read: which post in which server the reader has open. A
/// header and no query, since proxies write queries into their logs.
#[derive(Clone, PartialEq, Eq)]
pub(crate) struct Place {
    pub scope: String,
    pub slot: [u8; 16],
}

impl Place {
    pub(crate) fn header(&self) -> Option<String> {
        scope_hex(&self.scope).map(|h| format!("{h}.{}", hex::encode(self.slot)))
    }

    pub(crate) fn parse(h: &str) -> Option<Place> {
        let (scope, slot) = h.split_once('.')?;
        Some(Place { scope: scope_of_hex(scope)?, slot: lower_hex(slot)? })
    }
}

// ------------------------------------------------------------------ which box

/// Tickets from the box's OWN quota: a share relative to the others would move files
/// already placed whenever a box joins.
pub(crate) fn tickets(quota: u64, young: bool) -> u8 {
    let t = quota.div_ceil(TICKET_BYTES).clamp(1, u64::from(MAX_TICKETS)) as u8;
    if young { (t / 2).max(1) } else { t }
}

fn score(blob: &[u8; 32], node: &[u8; 16], tickets: u8) -> [u8; 32] {
    (0..tickets.max(1))
        .map(|i| {
            let mut h = Sha256::new();
            h.update(PLACE_DOMAIN);
            h.update(blob);
            h.update(node);
            h.update([i]);
            h.finalize().into()
        })
        .max()
        .unwrap_or_default()
}

/// The boxes for `blob`, best first, whatever order they came in. Between any two boxes
/// the answer never depends on a third.
pub(crate) fn place_order(blob: &[u8; 32], boxes: &[([u8; 16], u8)]) -> Vec<[u8; 16]> {
    let mut scored: Vec<_> = boxes.iter().map(|(node, t)| (score(blob, node, *t), *node)).collect();
    scored.sort_unstable_by(|a, b| b.cmp(a));
    scored.into_iter().map(|(_, node)| node).collect()
}

// ------------------------------------------------------------------ what a box says instead of the bytes

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Why {
    /// The box made room.
    Evicted,
    /// Its author deleted the post.
    Deleted,
    /// Staff removed the post.
    Removed,
    /// Gone, for a reason this version does not know. No box writes it.
    Other,
}

impl Why {
    pub(crate) fn name(self) -> &'static str {
        match self {
            Why::Evicted => "evicted",
            Why::Deleted => "deleted",
            Why::Removed => "removed",
            Why::Other => "other",
        }
    }

    pub(crate) fn of(name: &str) -> Option<Why> {
        [Why::Evicted, Why::Deleted, Why::Removed].into_iter().find(|w| w.name() == name)
    }
}

/// A read that brings no bytes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Absent {
    NotFound,
    /// An upload for this place is running. Ciphertext bytes, `have` checked so far.
    Uploading { have: u64, size: u64 },
    Gone(Why),
}

impl Absent {
    pub(crate) fn status(self) -> u16 {
        if matches!(self, Absent::Gone(_)) { 410 } else { 404 }
    }

    pub(crate) fn body(self) -> String {
        let error = |code: &str| ("error", Json::Text(code.to_string()));
        match self {
            Absent::NotFound => Json::map([error("not_found")]),
            Absent::Uploading { have, size } => Json::map([error("uploading"), ("have", Json::Int(have)), ("size", Json::Int(size))]),
            Absent::Gone(why) => Json::map([error("gone"), ("why", Json::Text(why.name().to_string()))]),
        }
        .text()
    }

    /// `None` = not one of the three. The caller treats that as a box in trouble, never
    /// as "not here".
    pub(crate) fn parse(status: u16, body: &[u8]) -> Option<Absent> {
        let mut f = Fields::of(Json::parse(body).ok()?).ok()?;
        let a = match (status, f.text("error").ok()?.as_str()) {
            (404, "not_found") => Absent::NotFound,
            (404, "uploading") => Absent::Uploading { have: f.int("have").ok()?, size: f.int("size").ok()? },
            (410, "gone") => Absent::Gone(f.text("why").ok().and_then(|w| Why::of(&w)).unwrap_or(Why::Other)),
            _ => return None,
        };
        let sane = !matches!(a, Absent::Uploading { have, size } if size == 0 || have > size);
        sane.then_some(a)
    }
}

// ------------------------------------------------------------------ the server routes (7)
//
// A request with a field this version does not know is refused: half a request carried
// out is worse than none. An answer with one is read all the same, so a newer box still
// serves an older app.

/// Blobs or orders in one question.
pub(crate) const MAX_HAVE: usize = 256;
/// The question, its answer, and the answer about letters.
pub(crate) const MAX_HAVE_WIRE: usize = 64 * 1024;
/// `join_lock::MAX_CHAIN`, which this file cannot name.
pub(crate) const MAX_LINKS: usize = 256;
/// One link; the longest this version's app writes has about 620 bytes.
pub(crate) const MAX_LINK_TEXT: usize = 1024;
/// The whole chain and the largest roster at once fit no single `/lock`: the roster goes
/// first, alone.
pub(crate) const MAX_LOCK_WIRE: usize = 320 * 1024;
/// Every chain and every roster that is allowed by itself fits.
pub(crate) const MAX_SCOPE_WIRE: usize = MAX_ROSTER_BYTES + MAX_LINKS * MAX_LINK_TEXT + 1024;
pub(crate) const MAX_ORDERS_WIRE: usize = 128 * 1024;
/// Each one costs up to three signature checks.
pub(crate) const MAX_LETTERS: usize = 64;
/// JSON values in one body, where [`MAX_VALUES`] is for one letter. No roster of its
/// largest size reaches 8,000, and 256 links have 3,100.
const MAX_BODY_VALUES: usize = 16_384;
/// 1 MiB of letters full of slots has about 30,000.
const MAX_PAGE_VALUES: usize = 65_536;
pub(crate) const MAX_PAGE_WIRE: usize = 1024 * 1024;
/// Bounds what a reader lays out in memory; 1 MiB of `0,0,0` would be half a million.
pub(crate) const MAX_PAGE_LETTERS: usize = 1024;
/// A state, a scope's answer, a lock's answer, a refusal.
pub(crate) const MAX_SMALL_WIRE: usize = 4 * 1024;
pub(crate) const CHALLENGE_LEN: usize = 16;
/// What a `busy` without a readable `Retry-After` means, and the longest an app lets
/// any box send it away.
pub(crate) const BUSY_S: u32 = 10;
pub(crate) const MAX_BUSY_S: u32 = 300;

const STATE_DOMAIN: &[u8] = b"hollow-hbp-state1";
/// A letter or a link may be [`MAX_DEPTH`] deep by itself and travels in a list in an
/// object.
const WRAPPED: usize = 2;
/// Room for the braces, names and numbers around a list of letters.
const AROUND_LETTERS: usize = 64;

quiet!(Carried, ScopeState, PutScope, ScopeMade, ShowLock, Have, OrdersPage, UploadTo);

/// Why something a box must have signed is not taken.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum SignedNo {
    Wire(WireNo),
    /// Not by this key, or not over what was asked.
    NotSigned,
    WrongScope,
}

impl From<WireNo> for SignedNo {
    fn from(e: WireNo) -> SignedNo {
        SignedNo::Wire(e)
    }
}

fn object(fields: Vec<(&str, Json)>) -> Json {
    Json::Map(fields.into_iter().map(|(k, v)| (k.to_string(), v)).collect())
}

fn read_body(raw: &[u8], most: usize) -> Result<Fields, WireNo> {
    read_wide(raw, most, MAX_BODY_VALUES)
}

fn read_wide(raw: &[u8], most: usize, values: usize) -> Result<Fields, WireNo> {
    if raw.len() > most {
        return Err(WireNo::TooLarge);
    }
    Fields::of(Json::parse_to(raw, MAX_DEPTH + WRAPPED, values)?)
}

// -- what is carried and judged elsewhere

/// A lock link or a roster in the JSON the app keeps it in, bounded and nothing more:
/// `join_lock` and `identity/roster.rs` judge them. Their signatures cover payloads of
/// their own, so writing the same JSON canonically breaks none, and a field of a later
/// version stays in the text.
#[derive(Clone, PartialEq, Eq)]
pub(crate) struct Carried(String);

impl Carried {
    pub(crate) fn link(raw: &[u8]) -> Result<Carried, WireNo> {
        Carried::read(raw, MAX_LINK_TEXT)
    }

    pub(crate) fn roster(raw: &[u8]) -> Result<Carried, WireNo> {
        Carried::read(raw, MAX_ROSTER_BYTES)
    }

    fn read(raw: &[u8], most: usize) -> Result<Carried, WireNo> {
        if raw.len() > most {
            return Err(WireNo::TooLarge);
        }
        Carried::of(Json::parse_to(raw, MAX_DEPTH, MAX_BODY_VALUES)?, most)
    }

    fn of(v: Json, most: usize) -> Result<Carried, WireNo> {
        if !matches!(v, Json::Map(_)) || v.depth() > MAX_DEPTH {
            return Err(WireNo::Malformed);
        }
        let text = v.text();
        if text.len() > most { Err(WireNo::TooLarge) } else { Ok(Carried(text)) }
    }

    /// What the judge parses.
    pub(crate) fn text(&self) -> &str {
        &self.0
    }

    fn json(&self) -> Json {
        Json::parse_to(self.0.as_bytes(), MAX_DEPTH, MAX_BODY_VALUES).unwrap_or(Json::Flag(false))
    }
}

fn links_json(links: &[Carried]) -> Json {
    Json::List(links.iter().map(Carried::json).collect())
}

fn links_of(f: &mut Fields) -> Result<Vec<Carried>, WireNo> {
    f.list("links", MAX_LINKS)?.into_iter().map(|l| Carried::of(l, MAX_LINK_TEXT)).collect()
}

// -- GET /s/<h>/state?c=

/// `c=<32 hex>`. The challenge is the asker's own and never left out: without one an old
/// state reads like today's.
pub(crate) fn challenge_query(c: &[u8; CHALLENGE_LEN]) -> String {
    format!("c={}", hex::encode(c))
}

pub(crate) fn read_challenge(query: &str) -> Option<[u8; CHALLENGE_LEN]> {
    lower_hex(query.strip_prefix("c=")?)
}

/// What holders of a pass see too.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Inside {
    /// How many people have something stored in this scope. A number and no list: every
    /// member could put a name to a `who`.
    pub writers: u64,
    /// Bytes taken in and sent out for this scope since midnight UTC by the box's clock.
    pub taken: u64,
    pub sent: u64,
}

/// What a box says about one scope, signed over the asker's challenge. The signature
/// covers the whole body as sent, [`Inside`] as well, so no byte of it is a proxy's word.
#[derive(Clone, PartialEq, Eq)]
pub(crate) struct ScopeState {
    pub scope: String,
    /// The box's clock, unix seconds.
    pub now: i64,
    /// The same three values as `Hbp-Scope`, here signed.
    pub mark: ScopeMark,
    /// [`who`] runs the box, in this server.
    pub owner: [u8; 16],
    pub quota: u64,
    /// Everything that takes space, `deleted` included. Above `quota` after the operator
    /// made the scope smaller.
    pub used: u64,
    /// The part of `used` whose authors deleted the posts.
    pub deleted: u64,
    /// Whether it takes uploads now.
    pub accepting: bool,
    /// When the box made the scope ([`ScopeMade`]), and its other two terms ([`PutScope`]):
    /// whoever runs the box sees all he would change, and which space it is.
    pub created: i64,
    pub max_file: u64,
    pub keep_days: u64,
    pub inside: Option<Inside>,
}

/// "hollow-hbp-state1" || lp(node key) || lp(challenge) || lp(body). The time stands in
/// the body alone, where `/status` has it beside the body.
pub(crate) fn state_bytes(node_key: &[u8; 32], c: &[u8; CHALLENGE_LEN], body: &[u8]) -> Vec<u8> {
    let mut m = STATE_DOMAIN.to_vec();
    for x in [&node_key[..], c, body] {
        lp(&mut m, x);
    }
    m
}

impl ScopeMark {
    fn fields(&self) -> [(&'static str, Json); 3] {
        [("ln", Json::Int(self.ln)), ("link", Json::hex(&self.link)), ("orders", Json::hex(&self.orders))]
    }

    fn of(f: &mut Fields) -> Result<ScopeMark, WireNo> {
        Ok(ScopeMark { ln: f.int("ln")?, link: f.hex("link")?, orders: f.hex("orders")? })
    }

    /// The answer of `POST /s/<h>/lock`: what the box holds now. Links and a roster it
    /// did not take are no error, the one who showed them sees it here.
    pub(crate) fn answer(&self) -> String {
        object(self.fields().into()).text()
    }

    pub(crate) fn read_answer(raw: &[u8]) -> Result<ScopeMark, WireNo> {
        ScopeMark::of(&mut read_body(raw, MAX_SMALL_WIRE)?)
    }
}

impl ScopeState {
    fn text(&self) -> String {
        let mut fields = vec![
            ("scope", Json::Text(self.scope.clone())),
            ("now", Json::Int(self.now as u64)),
            ("owner", Json::hex(&self.owner)),
            ("quota", Json::Int(self.quota)),
            ("used", Json::Int(self.used)),
            ("deleted", Json::Int(self.deleted)),
            ("accepting", Json::Flag(self.accepting)),
            ("created", Json::Int(self.created as u64)),
            ("max_file", Json::Int(self.max_file)),
            ("keep_days", Json::Int(self.keep_days)),
        ];
        fields.extend(self.mark.fields());
        if let Some(i) = &self.inside {
            let inside = [("writers", i.writers), ("taken", i.taken), ("sent", i.sent)];
            fields.push(("inside", Json::map(inside.map(|(k, v)| (k, Json::Int(v))))));
        }
        object(fields).text()
    }

    fn parse(raw: &[u8]) -> Result<ScopeState, WireNo> {
        let mut f = read_body(raw, MAX_SMALL_WIRE)?;
        let s = ScopeState {
            scope: f.text("scope")?,
            now: f.time("now")?,
            mark: ScopeMark::of(&mut f)?,
            owner: f.hex("owner")?,
            quota: f.int("quota")?,
            used: f.int("used")?,
            deleted: f.int("deleted")?,
            accepting: f.flag("accepting")?,
            created: f.time("created")?,
            max_file: f.int("max_file")?,
            keep_days: f.int("keep_days")?,
            inside: if f.has("inside") {
                let mut i = Fields::of(f.take("inside")?)?;
                Some(Inside { writers: i.int("writers")?, taken: i.int("taken")?, sent: i.int("sent")? })
            } else {
                None
            },
        };
        if scope_hex(&s.scope).is_none() || s.now == 0 || s.created == 0 || s.deleted > s.used {
            return Err(WireNo::Malformed);
        }
        Ok(s)
    }

    /// The body, and the signature for `Hbp-Sig`. `None` when no reader would take it.
    pub(crate) fn sign(&self, node: &SigningKey, c: &[u8; CHALLENGE_LEN]) -> Option<(String, [u8; 64])> {
        let body = self.text();
        if ScopeState::parse(body.as_bytes()).as_ref() != Ok(self) {
            return None;
        }
        let sig = node.sign(&state_bytes(&node.verifying_key().to_bytes(), c, body.as_bytes())).to_bytes();
        Some((body, sig))
    }

    /// The signature is judged over the bytes as they came, before any of them is read.
    pub(crate) fn read(
        node_key: &[u8; 32],
        my_challenge: &[u8; CHALLENGE_LEN],
        scope: &str,
        raw: &[u8],
        sig: &[u8; 64],
    ) -> Result<ScopeState, SignedNo> {
        if raw.len() > MAX_SMALL_WIRE {
            return Err(WireNo::TooLarge.into());
        }
        if !verify(node_key, &state_bytes(node_key, my_challenge, raw), sig) {
            return Err(SignedNo::NotSigned);
        }
        let s = ScopeState::parse(raw)?;
        if s.scope != scope { Err(SignedNo::WrongScope) } else { Ok(s) }
    }
}

// -- PUT /s/<h>

/// A server's place on a box, from the app of the box's owner: for the first time, with
/// other limits, or with a chain that replaces the held one (2.1, rule 3).
#[derive(Clone, PartialEq, Eq)]
pub(crate) struct PutScope {
    pub server: String,
    /// The SERVER owner's master id.
    pub owner: String,
    /// The chain from an owner's link to the newest, in its order.
    pub links: Vec<Carried>,
    /// The server owner's.
    pub roster: Carried,
    /// The space given.
    pub bytes: u64,
    /// Bytes, 0 = no limit but the space.
    pub max_file: u64,
    /// 0 = until the space is needed.
    pub keep_days: u64,
}

impl PutScope {
    /// `None` when no reader would take it.
    pub(crate) fn encode(&self) -> Option<String> {
        let text = Json::map([
            ("server", Json::Text(self.server.clone())),
            ("owner", Json::Text(self.owner.clone())),
            ("links", links_json(&self.links)),
            ("roster", self.roster.json()),
            ("bytes", Json::Int(self.bytes)),
            ("max_file", Json::Int(self.max_file)),
            ("keep_days", Json::Int(self.keep_days)),
        ])
        .text();
        (PutScope::parse(&server_scope(&self.server)?, text.as_bytes()).as_ref() == Ok(self)).then_some(text)
    }

    /// `scope` is the one the route names; the server in the body has to be that one.
    pub(crate) fn parse(scope: &str, raw: &[u8]) -> Result<PutScope, WireNo> {
        let mut f = read_body(raw, MAX_SCOPE_WIRE)?;
        let p = PutScope {
            server: f.text("server")?,
            owner: f.peer("owner")?,
            links: links_of(&mut f)?,
            roster: Carried::of(f.take("roster")?, MAX_ROSTER_BYTES)?,
            bytes: f.int("bytes")?,
            max_file: f.int("max_file")?,
            keep_days: f.int("keep_days")?,
        };
        f.end()?;
        if server_scope(&p.server).as_deref() != Some(scope) || p.links.is_empty() || p.bytes == 0 {
            return Err(WireNo::Malformed);
        }
        Ok(p)
    }
}

/// The answer: when the box made the scope, and its word that it belongs to the one who
/// asked. Both go into the `node` statement as they are ([`NodeBody`]).
#[derive(Clone, PartialEq, Eq)]
pub(crate) struct ScopeMade {
    pub created: i64,
    pub proof: [u8; 64],
}

impl ScopeMade {
    /// `by` is the master the box belongs to.
    pub(crate) fn sign(node: &SigningKey, server: &str, by: &str, created: i64) -> Option<ScopeMade> {
        let ok = server_shape(server) && peer_key(by).is_some() && (1..=MAX_INT as i64).contains(&created);
        ok.then(|| ScopeMade { created, proof: node.sign(&proof_bytes(server, by, created)).to_bytes() })
    }

    pub(crate) fn answer(&self) -> String {
        Json::map([("created", Json::Int(self.created as u64)), ("proof", Json::hex(&self.proof))]).text()
    }

    /// A proof nobody else would take is refused here, before it is signed into a
    /// statement.
    pub(crate) fn read(node_key: &[u8; 32], server: &str, by: &str, raw: &[u8]) -> Result<ScopeMade, SignedNo> {
        let mut f = read_body(raw, MAX_SMALL_WIRE)?;
        let m = ScopeMade { created: f.time("created")?, proof: f.hex("proof")? };
        if m.created == 0 {
            return Err(WireNo::Malformed.into());
        }
        if verify(node_key, &proof_bytes(server, by, m.created), &m.proof) { Ok(m) } else { Err(SignedNo::NotSigned) }
    }
}

// -- DELETE /s/<h>?created=

/// `created=<n>`, the date the space was made ([`ScopeMade`]). A server's name alone does not
/// say which space is meant: whoever left and came back gives another one.
pub(crate) fn created_query(created: i64) -> String {
    format!("created={created}")
}

pub(crate) fn read_created(query: &str) -> Option<i64> {
    let created = query.strip_prefix("created=")?.parse::<i64>().ok().filter(|n| (1..=MAX_INT as i64).contains(n))?;
    (created_query(created) == query).then_some(created)
}

// -- POST /s/<h>/lock

/// Links that lead on from what the box holds, in their order, a newer roster of the
/// server's owner, or both. From anybody: the content proves itself. 256 links are up to
/// 768 signature checks, so a box first looks at the numbers and at whether the first link
/// leads on from one it holds, and stops at the first that fails.
#[derive(Clone, PartialEq, Eq)]
pub(crate) struct ShowLock {
    pub links: Vec<Carried>,
    pub roster: Option<Carried>,
}

impl ShowLock {
    /// `None` when no reader would take it.
    pub(crate) fn encode(&self) -> Option<String> {
        let mut fields = vec![("links", links_json(&self.links))];
        if let Some(r) = &self.roster {
            fields.push(("roster", r.json()));
        }
        let text = object(fields).text();
        (ShowLock::parse(text.as_bytes()).as_ref() == Ok(self)).then_some(text)
    }

    pub(crate) fn parse(raw: &[u8]) -> Result<ShowLock, WireNo> {
        let mut f = read_body(raw, MAX_LOCK_WIRE)?;
        let links = links_of(&mut f)?;
        let roster = if f.has("roster") { Some(Carried::of(f.take("roster")?, MAX_ROSTER_BYTES)?) } else { None };
        f.end()?;
        if links.is_empty() && roster.is_none() { Err(WireNo::Malformed) } else { Ok(ShowLock { links, roster }) }
    }
}

// -- POST /s/<h>/have

/// What a holder of a pass asks about: its blobs in their places, or orders by id.
#[derive(Clone, PartialEq, Eq)]
pub(crate) enum Have {
    Blobs(Vec<([u8; 32], [u8; 16])>),
    Orders(Vec<[u8; 32]>),
}

/// One blob in one place.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Held {
    Here,
    Uploading { have: u64, size: u64 },
    Gone(Why),
    /// The box knows nothing of it: lost, for an author who placed it there.
    Unknown,
    /// A word of a later version: no reason to send the file again, and none to think it
    /// safe.
    Unclear,
}

/// One order. Because of `Hbp-Scope` an app sends whatever is not `Here`, so that the
/// order stands under the newest key too. A loss is closed by `Here` and by `Older`: if
/// every lock move opened it again, each kick would end everybody's pass.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum OrderHeld {
    /// Signed by the change key of the newest link.
    Here,
    /// Not that, but held and in force under another key, also one whose link aged out of
    /// the box's list.
    Older,
    Unknown,
}

impl OrderHeld {
    fn word(self) -> &'static str {
        match self {
            OrderHeld::Here => "here",
            OrderHeld::Older => "older",
            OrderHeld::Unknown => "unknown",
        }
    }
}

/// The answers, one for one in the order of the question.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum HaveSaid {
    Blobs(Vec<Held>),
    Orders(Vec<OrderHeld>),
}

impl Have {
    /// `None` for an empty list or one over [`MAX_HAVE`].
    pub(crate) fn encode(&self) -> Option<String> {
        let (name, list) = match self {
            Have::Blobs(v) => {
                ("blobs", v.iter().map(|(id, slot)| Json::map([("id", Json::hex(id)), ("slot", Json::hex(slot))])).collect())
            }
            Have::Orders(v) => ("orders", v.iter().map(|id| Json::hex(id)).collect()),
        };
        let text = Json::map([(name, Json::List(list))]).text();
        (Have::parse(text.as_bytes()).as_ref() == Ok(self)).then_some(text)
    }

    pub(crate) fn parse(raw: &[u8]) -> Result<Have, WireNo> {
        let mut f = read_body(raw, MAX_HAVE_WIRE)?;
        let (have, n) = if f.has("blobs") {
            let blob = |v: Json| {
                let mut b = Fields::of(v)?;
                let out = (b.hex("id")?, b.hex("slot")?);
                b.end().map(|()| out)
            };
            let v = f.list("blobs", MAX_HAVE)?.into_iter().map(blob).collect::<Result<Vec<_>, _>>()?;
            let n = v.len();
            (Have::Blobs(v), n)
        } else {
            let id = |v: Json| if let Json::Text(s) = v { lower_hex(&s).ok_or(WireNo::Malformed) } else { Err(WireNo::Malformed) };
            let v = f.list("orders", MAX_HAVE)?.into_iter().map(id).collect::<Result<Vec<_>, _>>()?;
            let n = v.len();
            (Have::Orders(v), n)
        };
        f.end()?;
        if n == 0 { Err(WireNo::Malformed) } else { Ok(have) }
    }

    fn len(&self) -> usize {
        match self {
            Have::Blobs(v) => v.len(),
            Have::Orders(v) => v.len(),
        }
    }
}

fn is(word: &str) -> (&'static str, Json) {
    ("is", Json::Text(word.to_string()))
}

impl HaveSaid {
    pub(crate) fn answer(&self) -> String {
        let (name, list) = match self {
            HaveSaid::Blobs(v) => {
                let one = |h: &Held| match h {
                    Held::Here => object(vec![is("here")]),
                    Held::Uploading { have, size } => {
                        object(vec![is("uploading"), ("have", Json::Int(*have)), ("size", Json::Int(*size))])
                    }
                    Held::Gone(why) => object(vec![is(why.name())]),
                    Held::Unknown => object(vec![is("unknown")]),
                    Held::Unclear => object(vec![is("unclear")]),
                };
                ("blobs", v.iter().map(one).collect())
            }
            HaveSaid::Orders(v) => {
                ("orders", v.iter().map(|h| object(vec![is(h.word())])).collect())
            }
        };
        Json::map([(name, Json::List(list))]).text()
    }

    /// Only an answer to exactly what was `asked`: one short or one over would tell of
    /// the wrong blob.
    pub(crate) fn read(raw: &[u8], asked: &Have) -> Result<HaveSaid, WireNo> {
        let mut f = read_body(raw, MAX_HAVE_WIRE)?;
        let name = if matches!(asked, Have::Blobs(_)) { "blobs" } else { "orders" };
        let list = f.list(name, MAX_HAVE)?;
        if list.len() != asked.len() {
            return Err(WireNo::Malformed);
        }
        let blob = |v: Json| {
            let mut f = Fields::of(v)?;
            Ok(match f.text("is")?.as_str() {
                "here" => Held::Here,
                "uploading" => match (f.int("have")?, f.int("size")?) {
                    (have, size) if size == 0 || have > size => return Err(WireNo::Malformed),
                    (have, size) => Held::Uploading { have, size },
                },
                "unknown" => Held::Unknown,
                word => Why::of(word).map_or(Held::Unclear, Held::Gone),
            })
        };
        // A word of a later version costs one letter sent for nothing.
        let order = |v: Json| {
            Fields::of(v)?.text("is").map(|word| match word.as_str() {
                "here" => OrderHeld::Here,
                "older" => OrderHeld::Older,
                _ => OrderHeld::Unknown,
            })
        };
        Ok(match asked {
            Have::Blobs(_) => HaveSaid::Blobs(list.into_iter().map(blob).collect::<Result<_, WireNo>>()?),
            Have::Orders(_) => HaveSaid::Orders(list.into_iter().map(order).collect::<Result<_, WireNo>>()?),
        })
    }
}

// -- POST /s/<h>/orders, GET /s/<h>/orders?after=

/// Letters gathered up to a number and a size.
struct Bundle {
    list: Vec<Json>,
    room: usize,
    values: usize,
    most: usize,
}

impl Bundle {
    fn new(bytes: usize, values: usize, most: usize) -> Bundle {
        Bundle { list: Vec::new(), room: bytes - AROUND_LETTERS, values: values - AROUND_LETTERS, most }
    }

    fn take(&mut self, o: &Order) -> bool {
        let text = o.encode();
        let (Some(room), true) = (self.room.checked_sub(text.len() + 1), self.list.len() < self.most) else { return false };
        let Ok(v) = Json::parse(text.as_bytes()) else { return false };
        let Some(values) = self.values.checked_sub(v.values()) else { return false };
        self.list.push(v);
        (self.room, self.values) = (room, values);
        true
    }
}

/// Each letter for itself, so one that does not read keeps no other from the box or
/// from a member.
fn letters_of(list: Vec<Json>) -> Vec<Result<Order, WireNo>> {
    list.into_iter().map(|v| Order::parse(v.text().as_bytes())).collect()
}

/// As many letters from the front as one body takes, and how many those are. `None` when
/// not even the first fits.
pub(crate) fn post_orders(letters: &[Order]) -> Option<(String, usize)> {
    let mut b = Bundle::new(MAX_ORDERS_WIRE, MAX_BODY_VALUES, MAX_LETTERS);
    let n = letters.iter().take_while(|o| b.take(o)).count();
    (n > 0).then(|| (Json::map([("orders", Json::List(b.list))]).text(), n))
}

pub(crate) fn read_orders(raw: &[u8]) -> Result<Vec<Result<Order, WireNo>>, WireNo> {
    let mut f = read_body(raw, MAX_ORDERS_WIRE)?;
    let list = f.list("orders", MAX_LETTERS)?;
    f.end()?;
    if list.is_empty() { Err(WireNo::Malformed) } else { Ok(letters_of(list)) }
}

/// What became of one letter.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum OrderSaid {
    /// Kept, whatever wins in the end. Also an order known only under another lock's key.
    Taken,
    Known,
    /// One of the plain refusals; `Other(0)` for a word this version does not know.
    Refused(Refused),
}

pub(crate) fn orders_answer(said: &[OrderSaid]) -> String {
    let one = |s: &OrderSaid| match s {
        OrderSaid::Taken => object(vec![is("taken")]),
        OrderSaid::Known => object(vec![is("known")]),
        OrderSaid::Refused(why) => object(vec![is("refused"), ("error", Json::Text(why.code().to_string()))]),
    };
    Json::map([("orders", Json::List(said.iter().map(one).collect()))]).text()
}

/// `asked` = how many letters were sent. What is neither taken nor known was refused,
/// whatever the word.
pub(crate) fn read_orders_answer(raw: &[u8], asked: usize) -> Result<Vec<OrderSaid>, WireNo> {
    let list = read_body(raw, MAX_HAVE_WIRE)?.list("orders", MAX_LETTERS)?;
    if list.len() != asked {
        return Err(WireNo::Malformed);
    }
    let one = |v: Json| {
        let mut f = Fields::of(v)?;
        Ok(match f.text("is")?.as_str() {
            "taken" => OrderSaid::Taken,
            "known" => OrderSaid::Known,
            _ => {
                let why = f.text("error").ok().and_then(|code| Refused::plain(None, &code));
                OrderSaid::Refused(why.unwrap_or(Refused::Other(0)))
            }
        })
    };
    list.into_iter().map(one).collect()
}

/// The letter a page ended with: `"0"` for none yet, or `<number>.<16 hex of its id>`. The
/// numbers are the box's own, from 1, and rise. The id is there for a box that was set up
/// anew or restored and counts up again: unless its letter with that number has that id it
/// answers [`Refused::UnknownCursor`], and the app starts from 0.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Cursor {
    pub number: u64,
    /// The first 8 bytes of the order's id, zeros for number 0.
    pub id: [u8; 8],
}

impl Cursor {
    pub(crate) const START: Cursor = Cursor { number: 0, id: [0; 8] };

    /// Of the letter with this number.
    pub(crate) fn of(number: u64, order_id: &[u8; 32]) -> Cursor {
        let mut id = [0; 8];
        id.copy_from_slice(&order_id[..8]);
        Cursor { number, id }
    }

    fn text(&self) -> String {
        if self.number == 0 { "0".to_string() } else { format!("{}.{}", self.number, hex::encode(self.id)) }
    }

    fn parse(text: &str) -> Option<Cursor> {
        if text == "0" {
            return Some(Cursor::START);
        }
        let (number, id) = text.split_once('.')?;
        let c = Cursor { number: number.parse().ok()?, id: lower_hex(id)? };
        (c.number <= MAX_INT && c.text() == text).then_some(c)
    }

    /// `after=0` or `after=<number>.<16 hex>`.
    pub(crate) fn query(&self) -> String {
        format!("after={}", self.text())
    }

    pub(crate) fn read_query(query: &str) -> Option<Cursor> {
        Cursor::parse(query.strip_prefix("after=")?)
    }
}

/// Letters in the order the box took them.
#[derive(Clone, PartialEq, Eq)]
pub(crate) struct OrdersPage {
    pub letters: Vec<Result<Order, WireNo>>,
    /// The `after` of the next question; on an empty page the one that was asked.
    pub next: Cursor,
    /// There is another page now.
    pub more: bool,
}

impl OrdersPage {
    /// The page behind `after`, cut where it is full. `letters` come with their rising
    /// numbers; one past the page is enough.
    pub(crate) fn write(scope: &str, after: Cursor, letters: impl IntoIterator<Item = (u64, Order)>) -> Option<String> {
        let (mut b, mut next, mut more) = (Bundle::new(MAX_PAGE_WIRE, MAX_PAGE_VALUES, MAX_PAGE_LETTERS), after, false);
        for (number, o) in letters {
            if number <= next.number || number > MAX_INT {
                return None;
            }
            if !b.take(&o) {
                more = true;
                break;
            }
            next = Cursor::of(number, &o.id(scope));
        }
        // A first letter that does not fit would be asked for without end.
        if more && b.list.is_empty() {
            return None;
        }
        Some(Json::map([("orders", Json::List(b.list)), ("next", Json::Text(next.text())), ("more", Json::Flag(more))]).text())
    }

    /// The answer to `after`. A page that leads nowhere is refused, or its reader would
    /// ask for ever.
    pub(crate) fn read(after: Cursor, raw: &[u8]) -> Result<OrdersPage, WireNo> {
        let mut f = read_wide(raw, MAX_PAGE_WIRE, MAX_PAGE_VALUES)?;
        let (list, next, more) = (f.list("orders", MAX_PAGE_LETTERS)?, f.text("next")?, f.flag("more")?);
        let next = Cursor::parse(&next).ok_or(WireNo::Malformed)?;
        let leads_on = if list.is_empty() { next == after && !more } else { next.number > after.number };
        if leads_on { Ok(OrdersPage { letters: letters_of(list), next, more }) } else { Err(WireNo::Malformed) }
    }
}

// -- PUT /b/<id>, POST /m/<id>, POST /b/<id>/mark: whose, in the query

/// Whose an upload will be. The query is signed with the request, and a pass or none goes
/// with it: a place takes a pass of its server, the rest one of the box's owner.
#[derive(Clone, PartialEq, Eq)]
pub(crate) enum UploadTo {
    /// The box owner's own files.
    Own,
    /// A piece of the owner's backup: a pin keeps it and no uploader entry.
    Backup,
    Server(Place),
}

/// Values of a query, in the one order there is.
const QUERY: [&str; 4] = ["s", "slot", "size", "k"];

fn write_query(values: [Option<String>; 4]) -> String {
    let named = QUERY.iter().zip(values).filter_map(|(k, v)| v.map(|v| format!("{k}={v}")));
    named.collect::<Vec<_>>().join("&")
}

fn query_value<'a>(query: &'a str, name: &str) -> Option<&'a str> {
    query.split('&').find_map(|p| p.strip_prefix(name)?.strip_prefix('='))
}

impl Place {
    /// `s=<64 hex>&slot=<32 hex>`, all of the query of a mark.
    pub(crate) fn query(&self) -> Option<String> {
        scope_hex(&self.scope).map(|h| write_query([Some(h.to_string()), Some(hex::encode(self.slot)), None, None]))
    }

    pub(crate) fn read_query(query: &str) -> Option<Place> {
        let (h, slot) = (query_value(query, "s")?, query_value(query, "slot")?);
        let p = Place { scope: scope_of_hex(h)?, slot: lower_hex(slot)? };
        (p.query().as_deref() == Some(query)).then_some(p)
    }
}

impl UploadTo {
    /// The query of an upload: with the blob's ciphertext length where a multipart starts,
    /// without it for a single PUT. Empty for a file of the owner's own in one piece.
    pub(crate) fn query(&self, size: Option<u64>) -> Option<String> {
        let (place, k) = match self {
            UploadTo::Own => (None, None),
            UploadTo::Backup => (None, Some("1".to_string())),
            UploadTo::Server(p) => (Some((scope_hex(&p.scope)?.to_string(), hex::encode(p.slot))), None),
        };
        let (s, slot) = place.unzip();
        Some(write_query([s, slot, size.map(|n| n.to_string()), k]))
    }

    /// Written again it must be the same text, which leaves each query one spelling.
    fn read(query: &str, sized: bool) -> Option<(UploadTo, u64)> {
        let to = match (query_value(query, "s"), query_value(query, "k")) {
            (Some(h), None) => UploadTo::Server(Place { scope: scope_of_hex(h)?, slot: lower_hex(query_value(query, "slot")?)? }),
            (None, Some(_)) => UploadTo::Backup,
            (None, None) => UploadTo::Own,
            _ => return None,
        };
        let size = if sized { Some(query_value(query, "size")?.parse().ok().filter(|n| *n <= MAX_INT)?) } else { None };
        (to.query(size).as_deref() == Some(query)).then_some((to, size.unwrap_or(0)))
    }

    /// Of `PUT /b/<id>`.
    pub(crate) fn read_put(query: &str) -> Option<UploadTo> {
        UploadTo::read(query, false).map(|(to, _)| to)
    }

    /// Of `POST /m/<id>`, with the blob's ciphertext length.
    pub(crate) fn read_start(query: &str) -> Option<(UploadTo, u64)> {
        UploadTo::read(query, true)
    }
}

// -- what DELETE /s/<h>, POST /s/<h>/clear and POST /b/<id>/mark did

/// What a box gave up: a whole scope, or what authors had deleted in it. The space is free
/// when this is answered.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Freed {
    /// As `used` and `deleted` in the state count them.
    pub bytes: u64,
    /// One for each place of a file.
    pub files: u64,
}

impl Freed {
    pub(crate) fn answer(&self) -> String {
        Json::map([("bytes", Json::Int(self.bytes)), ("files", Json::Int(self.files))]).text()
    }

    pub(crate) fn read(raw: &[u8]) -> Result<Freed, WireNo> {
        let mut f = read_body(raw, MAX_SMALL_WIRE)?;
        Ok(Freed { bytes: f.int("bytes")?, files: f.int("files")? })
    }
}

/// The answer to a mark that stands, now or since before: this place serves nobody any more.
/// Anything else a box can say about it is a refusal, [`Absent`] most of all: not found where
/// the asker has no file there, gone where it went for another reason. Either way there is
/// nothing left to mark.
pub(crate) fn marked_answer() -> String {
    Json::map([is(Why::Deleted.name())]).text()
}

pub(crate) fn read_marked(raw: &[u8]) -> Result<(), WireNo> {
    if read_body(raw, MAX_SMALL_WIRE)?.text("is")? == Why::Deleted.name() { Ok(()) } else { Err(WireNo::Malformed) }
}

// -- what a box says instead of doing it

macro_rules! refusals {
    ($($(#[$m:meta])* $name:ident = $status:literal $code:literal,)+) => {
        /// Every refusal of a server route an app may have to tell apart, with its status
        /// and its word. Words phase 1 has too mean the same and have the same status,
        /// but for `pass_expired`. What else a box answers reads as [`Refused::Other`].
        #[derive(Clone, Copy, Debug, PartialEq, Eq)]
        pub(crate) enum Refused {
            $($(#[$m])* $name,)+
            /// Too many readers or bodies at once: not broken, nothing wrong with the
            /// request. Seconds, for `Retry-After`.
            Busy { retry_s: u32 },
            /// No bytes, or no scope, of this name here.
            Absent(Absent),
            /// Refused, and no word this version knows: the status, 0 inside a list of
            /// answers. Never a success, and never "gone" or "not here".
            Other(u16),
        }

        impl Refused {
            #[cfg(test)]
            const PLAIN: &'static [Refused] = &[$(Refused::$name),+];

            fn row(self) -> Option<(u16, &'static str)> {
                match self {
                    $(Refused::$name => Some(($status, $code)),)+
                    _ => None,
                }
            }

            /// By its word, and its status where there is one.
            fn plain(status: Option<u16>, code: &str) -> Option<Refused> {
                $(if code == $code && status.is_none_or(|s| s == $status) {
                    return Some(Refused::$name);
                })+
                None
            }
        }
    };
}

refusals! {
    // The request.
    BadBody = 400 "body",
    BodyTooLarge = 413 "too_large",
    BodyHash = 400 "body_hash",
    BadPass = 400 "bad_pass",
    WrongClass = 403 "wrong_class",
    WrongScope = 403 "wrong_scope",
    BadSignature = 401 "bad_signature",
    /// The request's own time, judged by the box's clock: read that again, send once more.
    RequestTime = 401 "time",
    // The pass (2.2).
    PassTime = 403 "pass_time",
    PassExpired = 401 "pass_expired",
    /// `min`, or a void of the person: a new pass helps.
    PassEnded = 403 "pass_ended",
    /// A void of this device: no pass helps.
    DeviceEnded = 403 "device_ended",
    /// Signed under a lock the box has not heard of, or by another key than the one it
    /// holds for that number: show the links. For a letter too: `bad_signature` is for its
    /// `d` and `o`, never for its `c`.
    UnknownLock = 409 "unknown_lock",
    // Orders (2.4, 2.6).
    /// Signed under a lock that is not the newest here.
    OldLock = 409 "old_lock",
    /// `void` or `min` up to a lock the box does not have yet: show the links.
    LockAhead = 409 "lock_ahead",
    /// Dated more than ten minutes ahead of the box's clock.
    DateAhead = 400 "date_ahead",
    /// Also a known kind that says more than the box reads.
    UnknownKind = 400 "unknown_kind",
    DailyOrders = 429 "daily_orders",
    MarksFull = 507 "marks_full",
    /// The box has no such letter under that number ([`Cursor`]): start again from 0.
    UnknownCursor = 409 "unknown_cursor",
    // Making a scope (2.1, 7).
    BadLinks = 400 "bad_links",
    BadRoster = 400 "bad_roster",
    /// The server owner's roster has no recovery phrase yet.
    NoPhrase = 403 "no_phrase",
    RecoveryKey = 403 "recovery_key",
    // Room and limits.
    NoRoom = 507 "no_room",
    BackupFull = 507 "backup_full",
    OverQuota = 413 "over_quota",
    FileLimit = 413 "file_limit",
    DailyBytes = 429 "daily_bytes",
    DailyWrites = 429 "daily_writes",
    TooManyUploads = 429 "too_many_uploads",
    UploadsPending = 429 "uploads_pending",
    SlowDown = 429 "slow_down",
    TooManyRefused = 429 "too_many_refused",
}

impl From<PassNo> for Refused {
    fn from(e: PassNo) -> Refused {
        match e {
            PassNo::Malformed => Refused::BadPass,
            PassNo::Class => Refused::WrongClass,
            PassNo::WrongScope => Refused::WrongScope,
            PassNo::BadRequestSignature => Refused::BadSignature,
            PassNo::BodyMismatch => Refused::BodyHash,
            PassNo::UnknownLock | PassNo::BadPassSignature => Refused::UnknownLock,
            PassNo::NotYetValid => Refused::PassTime,
            PassNo::Expired => Refused::PassExpired,
            PassNo::Ended => Refused::PassEnded,
            PassNo::DeviceEnded => Refused::DeviceEnded,
        }
    }
}

/// Of a body or of one letter in it.
impl From<WireNo> for Refused {
    fn from(e: WireNo) -> Refused {
        match e {
            WireNo::Malformed => Refused::BadBody,
            WireNo::TooLarge => Refused::BodyTooLarge,
            WireNo::Class => Refused::WrongClass,
            WireNo::UnknownKind | WireNo::Newer => Refused::UnknownKind,
        }
    }
}

impl Refused {
    pub(crate) fn status(self) -> u16 {
        match self {
            Refused::Busy { .. } => 503,
            Refused::Absent(a) => a.status(),
            Refused::Other(s) if (400..600).contains(&s) => s,
            _ => self.row().map_or(500, |(status, _)| status),
        }
    }

    fn code(self) -> &'static str {
        match self {
            Refused::Busy { .. } => "busy",
            _ => self.row().map_or("refused", |(_, code)| code),
        }
    }

    pub(crate) fn body(self) -> String {
        match self {
            Refused::Absent(a) => a.body(),
            _ => Json::map([("error", Json::Text(self.code().to_string()))]).text(),
        }
    }

    /// The `Retry-After` header.
    pub(crate) fn retry_after(self) -> Option<String> {
        if let Refused::Busy { retry_s } = self { Some(retry_s.clamp(1, MAX_BUSY_S).to_string()) } else { None }
    }

    /// `None` only for an answer that is no refusal at all (200 to 299). Word and status
    /// have to fit each other, or somebody in between is talking.
    pub(crate) fn read(status: u16, retry_after: Option<&str>, body: &[u8]) -> Option<Refused> {
        if (200..300).contains(&status) {
            return None;
        }
        if let Some(a) = (body.len() <= MAX_SMALL_WIRE).then(|| Absent::parse(status, body)).flatten() {
            return Some(Refused::Absent(a));
        }
        let code = read_body(body, MAX_SMALL_WIRE).and_then(|mut f| f.text("error")).unwrap_or_default();
        if (status, code.as_str()) == (503, "busy") {
            let asked = retry_after.filter(|t| t.bytes().all(|b| b.is_ascii_digit())).and_then(|t| t.parse().ok());
            return Some(Refused::Busy { retry_s: asked.unwrap_or(BUSY_S).clamp(1, MAX_BUSY_S) });
        }
        Some(Refused::plain(Some(status), &code).unwrap_or(Refused::Other(status)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::Value;

    fn vectors() -> Value {
        serde_json::from_str(include_str!("../../tests/pool_vectors.json")).unwrap()
    }

    fn s<'a>(v: &'a Value, k: &str) -> &'a str {
        v[k].as_str().unwrap_or_else(|| panic!("{k} is no text"))
    }

    fn n(v: &Value, k: &str) -> u64 {
        v[k].as_u64().unwrap_or_else(|| panic!("{k} is no number"))
    }

    fn list<'a>(v: &'a Value, k: &str) -> &'a [Value] {
        let l = v[k].as_array().unwrap_or_else(|| panic!("{k} is no list"));
        assert!(!l.is_empty(), "{k} is empty");
        l
    }

    fn hx<const N: usize>(t: &str) -> [u8; N] {
        lower_hex::<N>(t).unwrap_or_else(|| panic!("{t} is not {N} bytes"))
    }

    fn key(v: &Value, name: &str) -> NativeKeypair {
        NativeKeypair::from_secret_bytes(&hx(s(&v["seeds"], name)))
    }

    fn why(name: &str) -> WireNo {
        match name {
            "malformed" => WireNo::Malformed,
            "too_large" => WireNo::TooLarge,
            "class" => WireNo::Class,
            "unknown_kind" => WireNo::UnknownKind,
            "newer" => WireNo::Newer,
            _ => panic!("{name}"),
        }
    }

    // -- the vectors --

    #[test]
    fn pool_names_match_the_vectors() {
        let v = vectors();
        for c in list(&v, "scopes") {
            let scope = server_scope(s(c, "server")).unwrap();
            assert_eq!(scope, s(c, "scope"));
            assert_eq!(scope_of_hex(scope_hex(&scope).unwrap()).unwrap(), scope);
        }
        for bad in list(&v, "bad_servers") {
            let bad = bad.as_str().unwrap();
            assert_eq!(server_scope(bad), None, "{bad:?}");
            assert_eq!(who(bad, &key(&v, "anna").peer_id()), None, "{bad:?}");
        }
        for c in list(&v, "whos") {
            assert_eq!(hex::encode(who(s(c, "server"), s(c, "master")).unwrap()), s(c, "who"));
        }
        assert_eq!(who(s(&v, "server"), "nobody"), None);
        let scope = s(&v, "scope");
        for c in list(&v, "slots") {
            assert_eq!(hex::encode(post_slot(scope, s(c, "post")).unwrap()), s(c, "slot"));
        }
        for bad in list(&v, "bad_posts") {
            assert_eq!(post_slot(scope, bad.as_str().unwrap()), None);
        }
        assert_eq!(post_slot(&scope["server:".len()..], "m1"), None, "a bare hash is no scope");
        let k = &v["change_key"];
        assert_eq!(change_key(s(k, "text")).unwrap(), hx(s(k, "key")));
        for bad in list(k, "bad") {
            assert_eq!(change_key(bad.as_str().unwrap()), None, "{bad}");
        }
    }

    #[test]
    fn pool_passes_match_the_vectors() {
        let v = vectors();
        let change = key(&v, "change");
        for c in list(&v, "passes") {
            let p = Pass2::mint(
                &change,
                n(c, "ln"),
                s(c, "scope"),
                hx(s(c, "who")),
                s(c, "sub"),
                Class::Member,
                n(c, "since") as i64,
                n(c, "iat") as i64,
                n(c, "exp") as i64,
            )
            .unwrap();
            assert_eq!(hex::encode(p.bytes()), s(c, "bytes"));
            assert_eq!(hex::encode(p.hash()), s(c, "hash"));
            assert_eq!(hex::encode(p.sig), s(c, "sig"));
            assert_eq!(p.encode(), s(c, "wire"));
            assert!(p.encode().len() <= MAX_PASS2_WIRE);
            assert!(Pass2::parse(s(c, "wire"), Class::Member) == Ok(p.clone()));
            assert!(p.signed_by(&change.public_key_bytes()));
            assert!(!p.signed_by(&key(&v, "staff").public_key_bytes()));
        }
    }

    #[test]
    fn pool_bad_passes_are_refused() {
        for c in list(&vectors(), "bad_passes") {
            assert_eq!(Pass2::parse(s(c, "wire"), Class::Member).err(), Some(why(s(c, "why"))), "{}", s(c, "name"));
        }
    }

    fn order(v: &Value, name: &str) -> Order {
        let c = list(v, "orders").iter().find(|c| s(c, "name") == name);
        Order::parse(s(c.unwrap_or_else(|| panic!("{name}")), "wire").as_bytes()).unwrap()
    }

    #[test]
    fn pool_orders_match_the_vectors() {
        let v = vectors();
        let (change, dev, staff) = (key(&v, "change"), key(&v, "staff_dev"), key(&v, "staff"));
        for c in list(&v, "orders") {
            let (name, scope) = (s(c, "name"), s(c, "scope"));
            let o = Order::parse(s(c, "wire").as_bytes()).unwrap_or_else(|e| panic!("{name}: {e:?}"));
            assert_eq!((o.ln, o.kind.as_str(), o.at_ms as u64), (n(c, "ln"), s(c, "kind"), n(c, "at")), "{name}");
            assert_eq!(o.body, s(c, "body"), "{name}");
            assert_eq!(hex::encode(o.bytes(scope)), s(c, "bytes"), "{name}");
            assert_eq!(hex::encode(o.id(scope)), s(c, "id"), "{name}");
            assert_eq!(o.encode(), s(c, "wire"), "{name}");
            let owner = c["o"].as_bool().unwrap();
            assert_eq!(o.o.is_some(), owner, "{name}");
            assert!(o.signed(scope, &change.public_key_bytes(), &staff.peer_id()), "{name}");
            assert_eq!(o.signed(scope, &change.public_key_bytes(), &dev.peer_id()), !owner, "{name}: another's owner signature");
            if s(c, "read") != "ok" {
                assert_eq!(o.read().err(), Some(why(s(c, "read"))), "{name}");
                continue;
            }
            let body = o.read().unwrap();
            let again = Order::sign(&change, &dev, owner.then_some(&staff), scope, o.ln, o.at_ms, body).unwrap();
            assert_eq!(again.encode(), s(c, "wire"), "{name}: signed here");
        }
    }

    /// Well-formed letters and statements with a signature that is wrong, swapped or
    /// somebody else's.
    #[test]
    fn pool_a_letter_counts_only_whole() {
        let v = vectors();
        let (scope, server) = (s(&v, "scope"), s(&v, "server"));
        let (change, owner) = (key(&v, "change").public_key_bytes(), key(&v, "staff").peer_id());
        for c in list(&v["wrong_signatures"], "orders") {
            let o = Order::parse(s(c, "wire").as_bytes()).unwrap();
            assert!(o.read().is_ok(), "{}: only a signature is wrong", s(c, "name"));
            let want = ["c", "d", "o"].map(|k| c[k].as_bool().unwrap_or(true));
            assert_eq!(o.signatures(scope, &change, &owner), want, "{}", s(c, "name"));
            assert_eq!(o.signed(scope, &change, &owner), want == [true; 3], "{}", s(c, "name"));
        }
        for c in list(&v["wrong_signatures"], "statements") {
            let x = Statement::parse(s(c, "wire").as_bytes()).unwrap();
            let (sig, dsig) = (c["sig"].as_bool().unwrap(), c["dsig"].as_bool().unwrap());
            let raw = x.bytes(server);
            assert_eq!((signed_by(&x.by, &raw, &x.sig), signed_by(&x.dev, &raw, &x.dsig)), (sig, dsig), "{}", s(c, "name"));
            assert_eq!(x.signed(server), sig && dsig, "{}", s(c, "name"));
            if let (StatementBody::Node(b), Some(proof)) = (x.read().unwrap(), c["proof"].as_bool()) {
                assert_eq!(x.proved(server, &b), proof, "{}", s(c, "name"));
            }
        }
    }

    #[test]
    fn pool_another_spelling_is_the_same_letter() {
        let v = vectors();
        let (all, server) = (&v["other_spellings"], s(&v, "server"));
        let written = |k: &str, name: &str| list(&v, k).iter().find(|c| s(c, "name") == name).unwrap().clone();
        for c in list(all, "orders") {
            let (o, as_signed) = (Order::parse(s(c, "wire").as_bytes()).unwrap(), written("orders", s(c, "name")));
            assert_eq!((hex::encode(o.id(s(&as_signed, "scope"))).as_str(), o.encode().as_str()), (s(&as_signed, "id"), s(&as_signed, "wire")));
        }
        for c in list(all, "statements") {
            let (x, as_signed) = (Statement::parse(s(c, "wire").as_bytes()).unwrap(), written("statements", s(c, "name")));
            assert_eq!((hex::encode(x.id(server)).as_str(), x.encode().as_str()), (s(&as_signed, "id"), s(&as_signed, "wire")));
        }
        for c in list(all, "passes") {
            let (p, as_signed) = (Pass2::parse(s(c, "wire"), Class::Member).unwrap(), written("passes", s(c, "name")));
            assert_eq!((hex::encode(p.hash()).as_str(), p.encode().as_str()), (s(&as_signed, "hash"), s(&as_signed, "wire")));
        }
    }

    #[test]
    fn pool_json_has_one_text_and_one_reading() {
        let v = vectors();
        for c in list(&v["json"], "good") {
            let raw = hex::decode(s(c, "hex")).unwrap();
            let x = Json::parse(&raw).unwrap_or_else(|e| panic!("{}: {e:?}", s(c, "is")));
            assert_eq!(x.text(), s(c, "is"));
            assert!(Json::parse(x.text().as_bytes()) == Ok(x));
        }
        for bad in list(&v["json"], "bad") {
            let raw = hex::decode(bad.as_str().unwrap()).unwrap();
            assert_eq!(Json::parse(&raw).err(), Some(WireNo::Malformed), "{}", String::from_utf8_lossy(&raw));
        }
    }

    #[test]
    fn pool_bad_orders_are_refused() {
        for c in list(&vectors(), "bad_orders") {
            let mut wire = s(c, "wire").to_string();
            if let Some(pad) = c["spaces"].as_u64() {
                wire.insert_str(wire.len() - 1, &" ".repeat(pad as usize));
            }
            let got = Order::parse(wire.as_bytes()).and_then(|o| o.read());
            assert_eq!(got.err(), Some(why(s(c, "why"))), "{}", s(c, "name"));
        }
    }

    #[test]
    fn pool_statements_match_the_vectors() {
        let v = vectors();
        let server = s(&v, "server");
        let mut ids = Vec::new();
        for c in list(&v, "statements") {
            let name = s(c, "name");
            let st = Statement::parse(s(c, "wire").as_bytes()).unwrap();
            assert_eq!(st.body, s(c, "body"), "{name}");
            assert_eq!(hex::encode(st.bytes(server)), s(c, "bytes"), "{name}");
            assert_eq!(hex::encode(st.id(server)), s(c, "id"), "{name}");
            assert_eq!(st.encode(), s(c, "wire"), "{name}");
            assert!(st.signed(server), "{name}");
            ids.push(st.id(server));
            match st.read() {
                Err(e) => assert_eq!(e, why(s(c, "read")), "{name}"),
                Ok(body) => {
                    assert_eq!(s(c, "read"), "ok", "{name}");
                    if let StatementBody::Node(b) = &body {
                        assert!(st.proved(server, b), "{name}");
                        assert_eq!(b.active, !["node_retired", "node_in_a_later_state"].contains(&name));
                    }
                    let (by, dev) = (s(c, "by"), format!("{}_dev", s(c, "by")));
                    if !["node_of_a_later_version", "node_in_a_later_state", "gone_that_says_more"].contains(&name) {
                        let again = Statement::sign(&key(&v, by), &key(&v, &dev), server, st.key, st.at_ms, &body).unwrap();
                        assert_eq!(again.encode(), s(c, "wire"), "{name}: signed here");
                    }
                }
            }
        }
        assert_eq!(hex::encode(statements_mark(&ids)), s(&v, "statements_mark"));
        ids.reverse();
        ids.push(ids[0]);
        assert_eq!(hex::encode(statements_mark(&ids)), s(&v, "statements_mark"), "neither order nor a repeat counts");
        let p = &v["proof"];
        assert_eq!(hex::encode(proof_bytes(server, s(p, "by"), n(p, "created") as i64)), s(p, "bytes"));
    }

    #[test]
    fn pool_bad_statements_are_refused() {
        for c in list(&vectors(), "bad_statements") {
            let letter = Statement::parse(s(c, "wire").as_bytes());
            // A kind nobody here can read is still judged as a letter.
            assert!(letter.is_err() || s(c, "name") != "a_later_kind_with_a_list_for_a_body");
            let got = letter.and_then(|x| x.read());
            assert_eq!(got.err(), Some(why(s(c, "why"))), "{}", s(c, "name"));
        }
    }

    fn fields(l: &Value) -> LinkFields<'_> {
        let dev = &l["dev"];
        LinkFields {
            n: n(l, "n"),
            door: s(l, "door"),
            change: s(l, "change"),
            owner: l["owner"].as_str(),
            nonce: l["nonce"].as_str(),
            dev: dev.is_object().then(|| s(dev, "device")),
        }
    }

    #[test]
    fn pool_headers_match_the_vectors() {
        let v = vectors();
        for c in list(&v, "links") {
            assert_eq!(hex::encode(link_hash(&fields(&c["link"]))), s(c, "hash"), "{}", s(c, "name"));
        }
        let of = |name: &str| s(list(&v, "links").iter().find(|c| s(c, "name") == name).unwrap(), "hash");
        assert_eq!(of("with_a_device"), of("with_another_device"), "whoever shows a link first cannot make it look new");
        assert_eq!(of("with_a_device"), of("bare"));
        assert_eq!(of("of_an_owner_without_a_nonce"), of("of_an_owner_with_an_empty_nonce"), "one signed text");
        assert_ne!(of("with_a_device"), of("of_an_owner_without_a_nonce"), "a moderator's and the owner's");
        assert_ne!(of("of_an_owner_without_a_device"), of("of_an_owner_without_a_nonce"), "two devices of the owner");
        let h = &v["headers"];
        for c in list(h, "place") {
            let p = Place::parse(s(c, "header")).unwrap();
            assert_eq!((p.scope.as_str(), hex::encode(p.slot).as_str()), (s(c, "scope"), s(c, "slot")));
            assert_eq!(p.header().unwrap(), s(c, "header"));
        }
        for bad in list(h, "bad_places") {
            assert!(Place::parse(bad.as_str().unwrap()).is_none(), "{bad}");
        }
        for c in list(h, "marks") {
            let rows = c["orders"].as_array().unwrap().iter();
            let orders: Vec<([u8; 32], i64)> = rows.map(|o| (hx(o[0].as_str().unwrap()), o[1].as_i64().unwrap())).collect();
            assert_eq!(hex::encode(orders_mark(&orders, n(c, "now") as i64)), s(c, "mark"), "{c}");
        }
        for c in list(h, "scope") {
            let m = ScopeMark::parse(s(c, "header")).unwrap();
            assert_eq!((m.ln, hex::encode(m.link), hex::encode(m.orders)), (n(c, "ln"), s(c, "link").into(), s(c, "orders").into()));
            assert_eq!(m.header(), s(c, "header"));
        }
        for bad in list(h, "bad_scopes") {
            assert!(ScopeMark::parse(bad.as_str().unwrap()).is_none(), "{bad}");
        }
    }

    #[test]
    fn pool_placement_matches_the_vectors() {
        let v = vectors();
        let p = &v["placement"];
        for c in list(p, "tickets") {
            assert_eq!(u64::from(tickets(n(c, "quota"), c["young"].as_bool().unwrap())), n(c, "tickets"), "{c}");
        }
        let boxes = |tickets: &str| -> Vec<([u8; 16], u8)> {
            list(p, "boxes").iter().map(|b| (hx(s(b, "id")), n(b, tickets) as u8)).collect()
        };
        let ids = |v: &Value| -> Vec<[u8; 16]> { v.as_array().unwrap().iter().map(|x| hx(x.as_str().unwrap())).collect() };
        let (settled, first_day) = (boxes("tickets"), boxes("tickets_young"));
        for c in list(p, "orders") {
            let blob = hx(s(c, "blob"));
            for ((node, t), want) in settled.iter().zip(list(c, "scores")) {
                assert_eq!(hex::encode(score(&blob, node, *t)), want.as_str().unwrap());
            }
            assert_eq!(place_order(&blob, &settled), ids(&c["order"]));
            assert_eq!(place_order(&blob, &first_day), ids(&c["order_first_day"]));
            assert_eq!(place_order(&blob, &settled[..3]), ids(&c["order_without_the_large_one"]));
            let turned: Vec<_> = settled.iter().rev().copied().collect();
            assert_eq!(place_order(&blob, &turned), ids(&c["order"]), "the order they came in does not count");
            // The large box joining moves nothing among the others.
            let large = settled[3].0;
            let others: Vec<_> = ids(&c["order"]).into_iter().filter(|i| *i != large).collect();
            assert_eq!(others, ids(&c["order_without_the_large_one"]));
        }
    }

    #[test]
    fn pool_answers_match_the_vectors() {
        let v = vectors();
        for c in list(&v, "answers") {
            let a = Absent::parse(n(c, "status") as u16, s(c, "body").as_bytes()).unwrap();
            let is = match a {
                Absent::NotFound => "not_found",
                Absent::Uploading { have, size } => {
                    assert_eq!((have, size), (n(c, "have"), n(c, "size")));
                    "uploading"
                }
                Absent::Gone(why) => why.name(),
            };
            assert_eq!(is, s(c, "is"));
            if c["later"].is_null() {
                assert_eq!((u64::from(a.status()), a.body().as_str()), (n(c, "status"), s(c, "body")));
            }
        }
        for c in list(&v, "bad_answers") {
            assert_eq!(Absent::parse(n(c, "status") as u16, s(c, "body").as_bytes()), None, "{c}");
        }
    }

    // -- the rules a table of texts cannot show --

    const NOW: i64 = 1_800_000_000;

    struct Asked {
        pass: String,
        sig: [u8; 64],
        path: &'static str,
        binding: Option<[u8; 32]>,
        hash: Option<[u8; 32]>,
    }

    fn judged(v: &Value, a: &Asked, now: i64, held: Option<&NativeKeypair>) -> Result<Pass2, PassNo> {
        let req = HbpRequest {
            method: "PUT",
            path: a.path,
            query: "s=1",
            content_length: 9,
            body_binding: a.binding,
            body_hash: a.hash,
            hbp_time: NOW,
            nonce: [4; NONCE_LEN],
            pass: &a.pass,
            sig: a.sig,
        };
        let node = key(v, "node").public_key_bytes();
        judge_pass(&req, &node, s(v, "scope"), Class::Member, now, |ln| held.filter(|_| ln == 8).map(|k| k.public_key_bytes()))
    }

    fn asked(v: &Value, p: &Pass2, by: &NativeKeypair) -> Asked {
        let node = key(v, "node").public_key_bytes();
        let sig = sign_request(by, p, &node, "PUT", "/b/x", "s=1", 9, None, NOW, &[4; NONCE_LEN]);
        Asked { pass: p.encode(), sig, path: "/b/x", binding: None, hash: None }
    }

    fn pass(v: &Value, ln: u64, iat: i64, exp: i64) -> Pass2 {
        let who = who(s(v, "server"), &key(v, "anna").peer_id()).unwrap();
        Pass2::mint(&key(v, "change"), ln, s(v, "scope"), who, &key(v, "anna_dev").peer_id(), Class::Member, 0, iat, exp).unwrap()
    }

    #[test]
    fn pool_the_request_of_the_vectors_is_taken() {
        let v = vectors();
        let r = &v["request"];
        let node = key(&v, "node").public_key_bytes();
        let p = Pass2::parse(s(r, "pass"), Class::Member).unwrap();
        let body: [u8; 32] = hx(s(r, "body_hash"));
        let (nonce, time) = (hx(s(r, "nonce")), n(r, "time") as i64);
        let raw = req_bytes(&node, s(r, "method"), s(r, "path"), s(r, "query"), n(r, "length"), Some(&body), time, &nonce, &p.hash());
        assert_eq!(hex::encode(raw), s(r, "bytes"));
        let sig = sign_request(&key(&v, "anna_dev"), &p, &node, s(r, "method"), s(r, "path"), s(r, "query"), n(r, "length"), Some(&body), time, &nonce);
        assert_eq!(hex::encode(sig), s(r, "sig"));
        let req = HbpRequest {
            method: s(r, "method"),
            path: s(r, "path"),
            query: s(r, "query"),
            content_length: n(r, "length"),
            body_binding: Some(body),
            body_hash: Some(body),
            hbp_time: time,
            nonce,
            pass: s(r, "pass"),
            sig,
        };
        let change = key(&v, "change").public_key_bytes();
        let judge = |scope: &str| judge_pass(&req, &node, scope, Class::Member, NOW, |ln| (ln == 8).then_some(change)).err();
        assert_eq!(judge(s(&v, "scope")), None);
        assert_eq!(judge(&server_scope(&"ab12".repeat(8)).unwrap()), Some(PassNo::WrongScope));
    }

    #[test]
    fn pool_a_pass_needs_its_device_its_lock_and_its_days() {
        let v = vectors();
        let (change, dev, other) = (key(&v, "change"), key(&v, "anna_dev"), key(&v, "staff_dev"));
        let p = pass(&v, 8, NOW, NOW + 60);
        let good = asked(&v, &p, &dev);
        assert!(judged(&v, &good, NOW, Some(&change)) == Ok(p.clone()));

        let no = |a: &Asked, now, held| judged(&v, a, now, held).err();
        assert_eq!(no(&asked(&v, &p, &other), NOW, Some(&change)), Some(PassNo::BadRequestSignature), "a copied pass");
        assert_eq!(no(&Asked { path: "/b/y", ..asked(&v, &p, &dev) }, NOW, Some(&change)), Some(PassNo::BadRequestSignature));
        assert_eq!(no(&good, NOW, None), Some(PassNo::UnknownLock));
        assert_eq!(no(&good, NOW, Some(&other)), Some(PassNo::BadPassSignature), "signed by another key than lock 8's");
        assert_eq!(no(&good, NOW + 59, Some(&change)), None);
        assert_eq!(no(&good, NOW + 60, Some(&change)), Some(PassNo::Expired));
        let early = |ahead| no(&asked(&v, &pass(&v, 8, NOW + ahead, NOW + ahead + 60), &dev), NOW, Some(&change));
        assert_eq!(early(PASS2_AHEAD_S), None, "a staff member's clock may run fast");
        assert_eq!(early(PASS2_AHEAD_S + 1), Some(PassNo::NotYetValid));
        assert_eq!(no(&Asked { hash: Some([1; 32]), ..asked(&v, &p, &dev) }, NOW, Some(&change)), Some(PassNo::BodyMismatch));

        // Who is told what: a stranger never learns which locks a box holds, and only a
        // pass that was good once is called expired.
        assert_eq!(no(&asked(&v, &p, &other), NOW, None), Some(PassNo::BadRequestSignature));
        assert_eq!(no(&good, NOW + 60, Some(&other)), Some(PassNo::BadPassSignature));
        assert_eq!(PassNo::UnknownLock.answer(), (409, "unknown_lock"));
        assert_eq!(PassNo::Expired.answer(), (401, "pass_expired"));
        assert_eq!(PassNo::Ended.answer(), (403, "pass_ended"));
        assert_eq!(PassNo::DeviceEnded.answer(), (403, "device_ended"));
    }

    #[test]
    fn pool_judged_passes_match_the_vectors() {
        let v = vectors();
        let r = &v["judged_passes"];
        let (node, body) = (key(&v, "node").public_key_bytes(), hx(s(r, "body_hash")));
        for c in list(r, "cases") {
            let req = HbpRequest {
                method: s(r, "method"),
                path: s(r, "path"),
                query: s(r, "query"),
                content_length: n(r, "length"),
                body_binding: Some(body),
                body_hash: Some(body),
                hbp_time: n(r, "time") as i64,
                nonce: hx(s(r, "nonce")),
                pass: s(c, "pass"),
                sig: hx(s(c, "sig")),
            };
            let held = |ln| c["held"].as_str().filter(|_| ln == 8).map(hx);
            let got = judge_pass(&req, &node, s(&v, "scope"), Class::Member, n(c, "now") as i64, held).err();
            let want = c["why"].as_str().map(|w| match w {
                "expired" => PassNo::Expired,
                "not_yet" => PassNo::NotYetValid,
                "unknown_lock" => PassNo::UnknownLock,
                "pass_signature" => PassNo::BadPassSignature,
                "request_signature" => PassNo::BadRequestSignature,
                "scope" => PassNo::WrongScope,
                _ => panic!("{w}"),
            });
            assert_eq!(got, want, "{}", s(c, "name"));
            if let Some(e) = got {
                assert_eq!(e.answer(), (n(c, "status") as u16, s(c, "error")), "{}", s(c, "name"));
            }
        }
    }

    #[test]
    fn pool_the_two_pass_versions_never_read_each_other() {
        use super::super::hbp_auth::{Refusal, encode_pass, mint_personal_pass, parse_pass};
        let v = vectors();
        for c in list(&v, "passes") {
            assert_eq!(parse_pass(s(c, "wire")), Err(Refusal::Malformed));
        }
        let old = mint_personal_pass(&key(&v, "device"), &[7; 32], s(&v, "scope"), NOW, NOW + 60, [9; NONCE_LEN]);
        assert_eq!(Pass2::parse(&encode_pass(&old), Class::Member).err(), Some(WireNo::Malformed));
    }

    #[test]
    fn pool_nothing_is_signed_that_no_reader_would_take() {
        let v = vectors();
        let (change, dev, scope, server) = (key(&v, "change"), key(&v, "staff_dev"), s(&v, "scope"), s(&v, "server"));
        let mint = |ln, scope: &str, sub: &str, since, iat, exp| {
            Pass2::mint(&change, ln, scope, [1; 16], sub, Class::Member, since, iat, exp)
        };
        let sub = dev.peer_id();
        assert!(mint(8, scope, &sub, NOW, NOW, NOW + PASS2_LIFE_S).is_some());
        assert!(mint(8, scope, &sub, NOW, NOW, NOW + PASS2_LIFE_S + 1).is_none());
        assert!(mint(8, scope, &sub, NOW, NOW, NOW).is_none());
        assert!(mint(8, scope, "nobody", NOW, NOW, NOW + 1).is_none());
        assert!(mint(8, &scope[7..], &sub, NOW, NOW, NOW + 1).is_none());
        assert!(mint(MAX_INT + 1, scope, &sub, NOW, NOW, NOW + 1).is_none());
        assert!(mint(8, scope, &sub, -1, NOW, NOW + 1).is_none());
        assert!(mint(8, scope, &sub, -9, -5, 1).is_none());
        assert_eq!(mint(8, scope, &sub, NOW + 50, NOW, NOW + 1).unwrap().since, NOW, "another clock ran ahead");

        let order = |scope: &str, ln, at, body| Order::sign(&change, &dev, None, scope, ln, at, body);
        let erase = |slots: Vec<[u8; 16]>, entries| OrderBody::Erase { slots, entries };
        assert!(order(scope, 8, 5, erase(vec![[1; 16]], vec![])).is_some());
        assert!(order(scope, 8, 0, erase(vec![[1; 16]], vec![])).is_none(), "no date");
        assert!(order(scope, 8, -5, erase(vec![[1; 16]], vec![])).is_none());
        assert!(order(scope, 8, 5, erase(vec![], vec![])).is_none());
        assert!(order(scope, 8, 5, erase((0..=255u8).map(|i| [i; 16]).collect(), vec![])).is_some());
        assert!(order(scope, 8, 5, erase((0..=256u16).map(|i| [i.to_be_bytes(); 8].concat().try_into().unwrap()).collect(), vec![])).is_none());
        assert!(order(scope, 8, 5, erase(vec![[1; 16]], (0..17).map(|i| [i; 32]).collect())).is_none());
        assert!(order(scope, 8, 5, OrderBody::Min { ln: 8 }).is_none(), "min carries no date");
        assert!(order(scope, MAX_INT + 1, 0, OrderBody::Min { ln: 8 }).is_none());
        assert!(order(scope, 8, 0, OrderBody::Min { ln: MAX_INT + 1 }).is_none());
        assert!(order(scope, 8, 5, OrderBody::VoidDev { dev: "nobody".into(), who: [1; 16], cut: 0 }).is_none());
        assert!(order(scope, 8, 5, OrderBody::VoidDev { dev: dev.peer_id(), who: [1; 16], cut: -1 }).is_none());
        assert!(order(&scope[7..], 8, 0, OrderBody::Min { ln: 8 }).is_none());
        let owners = |at, body| Order::sign(&change, &dev, Some(&key(&v, "staff")), scope, 8, at, body);
        assert!(owners(5, erase(vec![[1; 16]], vec![])).is_some());
        assert!(owners(0, OrderBody::Min { ln: 8 }).is_none(), "the owner's word means nothing there");
        assert!(owners(0, OrderBody::VoidWho { who: [1; 16], ln: 8 }).is_none());

        let node = |endpoint: String, quota| {
            StatementBody::Node(NodeBody { endpoint, active: true, quota, max_file: 0, keep_days: 0, created: NOW, proof: [1; 64] })
        };
        let state = |server: &str, at, b| Statement::sign(&key(&v, "anna"), &dev, server, [7; 32], at, &b);
        assert!(state(server, 5, node("https://a.b/".into(), 1)).is_some());
        assert!(state(server, 0, node("https://a.b/".into(), 1)).is_none());
        assert!(state(server, -5, StatementBody::Gone).is_none());
        assert!(state("conf:x", 5, StatementBody::Gone).is_none());
        assert!(state(server, 5, node("http://a.b/".into(), 1)).is_none());
        assert!(state(server, 5, node("https://a.b/".into(), 0)).is_none());
        assert!(state(server, 5, node(format!("https://{}/", "a".repeat(MAX_ENDPOINT - 9)), 1)).is_some());
        assert!(state(server, 5, node(format!("https://{}/", "a".repeat(MAX_ENDPOINT - 8)), 1)).is_none());
    }

    #[test]
    fn pool_one_set_of_slots_has_one_id() {
        let v = vectors();
        let (change, scope) = (key(&v, "change"), s(&v, "scope"));
        let make = |dev: &str, ln, slots: &[u8]| {
            let body = OrderBody::Erase { slots: slots.iter().map(|i| [*i; 16]).collect(), entries: vec![[9; 32], [2; 32], [9; 32]] };
            Order::sign(&change, &key(&v, dev), None, scope, ln, 5, body).unwrap()
        };
        let (a, b) = (make("staff_dev", 8, &[3, 1, 2]), make("anna_dev", 9, &[2, 3, 1, 3]));
        assert_eq!(a.id(scope), b.id(scope), "two staff devices, two locks, one order");
        assert_ne!(a.bytes(scope), b.bytes(scope), "but the lock is signed");
        assert_ne!(a.id(scope), a.id(&server_scope(&"ab12".repeat(8)).unwrap()), "an order belongs to one scope");
        assert_ne!(a.id(scope), make("staff_dev", 8, &[3, 1]).id(scope));
        // Equal dates: the larger id wins, whichever came first.
        let c = make("staff_dev", 8, &[7]);
        assert_eq!(a.rank(scope) > c.rank(scope), a.id(scope) > c.id(scope));
    }

    #[test]
    fn pool_every_signature_covers_every_field() {
        let v = vectors();
        let (scope, server) = (s(&v, "scope"), s(&v, "server"));
        let change = key(&v, "change").public_key_bytes();
        let good = order(&v, "restore_slots_by_the_owner");
        let staff = key(&v, "staff").peer_id();
        let all = |o: &Order, sc: &str| o.signatures(sc, &change, &staff);
        assert_eq!(all(&good, scope), [true; 3]);
        assert_eq!(all(&good, &server_scope(&"ab12".repeat(8)).unwrap()), [false; 3], "another server's");
        for o in [
            Order { ln: 9, ..good.clone() },
            Order { kind: "erase".into(), ..good.clone() },
            Order { at_ms: good.at_ms + 1, ..good.clone() },
            Order { body: "{}".into(), ..good.clone() },
        ] {
            assert_eq!(all(&o, scope), [false; 3]);
        }
        assert_eq!(all(&Order { dev: staff.clone(), ..good.clone() }, scope), [false; 3], "somebody else's name on it");
        let bare = Order { o: None, ..good.clone() };
        assert_eq!(all(&bare, scope)[..2], [false; 2], "without the owner's word it is no order at all");
        assert_ne!(bare.id(scope), good.id(scope), "and nobody takes it for the same");

        let good = Statement::parse(s(&list(&v, "statements")[0], "wire").as_bytes()).unwrap();
        assert!(good.signed(server));
        for (what, x) in [
            ("kind", Statement { kind: "gone".into(), ..good.clone() }),
            ("key", Statement { key: [7; 32], ..good.clone() }),
            ("at", Statement { at_ms: good.at_ms + 1, ..good.clone() }),
            ("body", Statement { body: "{}".into(), ..good.clone() }),
            ("by", Statement { by: staff.clone(), ..good.clone() }),
            ("dev", Statement { dev: staff.clone(), ..good.clone() }),
            ("sig", Statement { sig: good.dsig, ..good.clone() }),
            ("dsig", Statement { dsig: good.sig, ..good.clone() }),
        ] {
            assert!(!x.signed(server), "{what}");
        }
        assert!(!good.signed(&"ab12".repeat(8)), "another server's");
        assert_ne!(good.id(server), Statement { dev: staff.clone(), ..good.clone() }.id(server));
        assert_ne!(good.id(server), Statement { by: staff.clone(), ..good.clone() }.id(server));

        // The proof is the box's own word about one person, one server, one date.
        let StatementBody::Node(b) = good.read().unwrap() else { panic!() };
        assert!(good.proved(server, &b));
        assert!(!good.proved(&"ab12".repeat(8), &b));
        assert!(!Statement { by: staff, ..good.clone() }.proved(server, &b));
        assert!(!Statement { key: [7; 32], ..good.clone() }.proved(server, &b));
        assert!(!good.proved(server, &NodeBody { created: b.created + 1, ..b.clone() }));
    }

    #[test]
    fn pool_a_date_may_run_ten_minutes_ahead() {
        let v = vectors();
        let o = Order::parse(s(&list(&v, "orders")[4], "wire").as_bytes()).unwrap();
        let st = Statement::parse(s(&list(&v, "statements")[0], "wire").as_bytes()).unwrap();
        for (ahead, at) in [(o.ahead(o.at_ms - MAX_AHEAD_MS), "order"), (st.ahead(st.at_ms - MAX_AHEAD_MS), "statement")] {
            assert!(!ahead, "{at}");
        }
        assert!(o.ahead(o.at_ms - MAX_AHEAD_MS - 1));
        assert!(st.ahead(st.at_ms - MAX_AHEAD_MS - 1));
    }

    #[test]
    fn pool_no_input_panics() {
        let v = vectors();
        let mut texts: Vec<String> = Vec::new();
        for k in ["passes", "orders", "statements", "bad_orders", "bad_statements"] {
            texts.extend(list(&v, k).iter().map(|c| s(c, "wire").to_string()).filter(|w| w.len() < 2_000));
        }
        let all = |b: &[u8]| {
            let t = String::from_utf8_lossy(b);
            let _ = Pass2::parse(&t, Class::Member);
            let _ = Pass2::parse(&URL_SAFE_NO_PAD.encode(b), Class::Member);
            let _ = Order::parse(b).map(|o| o.read().map(|_| o.encode()));
            let _ = Statement::parse(b).map(|x| x.read().map(|_| x.encode()));
            let _ = (Place::parse(&t), ScopeMark::parse(&t), Absent::parse(404, b), Absent::parse(410, b));
        };
        for t in &texts {
            let b = t.as_bytes();
            for i in (0..b.len()).step_by(7) {
                all(&b[..i]);
                let mut x = b.to_vec();
                x[i] ^= 1 << (i % 8);
                all(&x);
            }
        }
        all("[".repeat(100_000).as_bytes());
        assert!(!format!("{:?}", Pass2::parse(s(&list(&v, "passes")[0], "wire"), Class::Member)).contains("12D3"));
    }

    // -- the server routes --

    /// A text of the vectors, with the blanks a size case asks for.
    fn padded(c: &Value, k: &str) -> String {
        let mut text = s(c, k).to_string();
        if let Some(pad) = c["spaces"].as_u64() {
            text.insert_str(text.len() - 1, &" ".repeat(pad as usize));
        }
        text
    }

    fn box_key(v: &Value) -> SigningKey {
        SigningKey::from_bytes(&hx(s(&v["seeds"], "node")))
    }

    fn challenge(v: &Value) -> [u8; CHALLENGE_LEN] {
        hx(s(&v["state_question"], "challenge"))
    }

    fn read_state(v: &Value, c: &Value) -> Result<ScopeState, SignedNo> {
        ScopeState::read(&key(v, "node").public_key_bytes(), &challenge(v), s(v, "scope"), s(c, "body").as_bytes(), &hx(s(c, "sig")))
    }

    #[test]
    fn pool_states_match_the_vectors() {
        let v = vectors();
        for c in list(&v, "states") {
            let name = s(c, "name");
            let st = read_state(&v, c).unwrap_or_else(|e| panic!("{name}: {e:?}"));
            let said: Value = serde_json::from_str(s(c, "body")).unwrap();
            assert_eq!((st.scope.as_str(), st.now as u64, st.mark.ln), (s(&said, "scope"), n(&said, "now"), n(&said, "ln")), "{name}");
            assert_eq!(st.mark.header(), format!("{}.{}.{}", said["ln"], s(&said, "link"), s(&said, "orders")), "{name}");
            assert_eq!(hex::encode(st.owner), s(&said, "owner"), "{name}");
            assert_eq!([st.quota, st.used, st.deleted], ["quota", "used", "deleted"].map(|k| n(&said, k)), "{name}");
            assert_eq!(st.accepting, said["accepting"].as_bool().unwrap(), "{name}");
            assert_eq!([st.created as u64, st.max_file, st.keep_days], ["created", "max_file", "keep_days"].map(|k| n(&said, k)), "{name}");
            let inside = st.inside.map(|i| serde_json::json!({"writers": i.writers, "taken": i.taken, "sent": i.sent}));
            assert_eq!(inside.unwrap_or(Value::Null), c["inside"], "{name}");
            if c["later"].is_null() {
                let (body, sig) = st.sign(&box_key(&v), &challenge(&v)).unwrap();
                assert_eq!((body.as_str(), hex::encode(sig).as_str()), (s(c, "body"), s(c, "sig")), "{name}: signed here");
            }
        }
        let q = &v["state_question"];
        let body = s(&list(&v, "states")[0], "body");
        assert_eq!(hex::encode(state_bytes(&key(&v, "node").public_key_bytes(), &challenge(&v), body.as_bytes())), s(q, "bytes"));
    }

    #[test]
    fn pool_bad_states_are_refused() {
        let v = vectors();
        for c in list(&v, "bad_states") {
            let want = match s(c, "why") {
                "scope" => SignedNo::WrongScope,
                "not_signed" => SignedNo::NotSigned,
                e => SignedNo::Wire(why(e)),
            };
            assert_eq!(read_state(&v, c).err(), Some(want), "{}", s(c, "name"));
        }
    }

    #[test]
    fn pool_a_state_answers_one_question_of_one_asker() {
        let v = vectors();
        let c = &list(&v, "states")[1];
        let (node, ch, scope) = (key(&v, "node").public_key_bytes(), challenge(&v), s(&v, "scope"));
        let (body, sig): (&str, [u8; 64]) = (s(c, "body"), hx(s(c, "sig")));
        let read = |node: &[u8; 32], ch: &[u8; CHALLENGE_LEN], body: &str| ScopeState::read(node, ch, scope, body.as_bytes(), &sig).err();
        assert_eq!(read(&node, &ch, body), None);
        let mut old = ch;
        old[15] ^= 1;
        assert_eq!(read(&node, &old, body), Some(SignedNo::NotSigned), "an answer to an older question");
        assert_eq!(read(&key(&v, "staff").public_key_bytes(), &ch, body), Some(SignedNo::NotSigned), "another box");
        let more = body.replace("\"writers\":12", "\"writers\":13");
        assert_ne!(more, body);
        assert_eq!(read(&node, &ch, &more), Some(SignedNo::NotSigned), "what holders of a pass see is signed too");
        let plain = ScopeState { inside: None, ..read_state(&v, c).unwrap() }.text();
        assert_eq!(read(&node, &ch, &plain), Some(SignedNo::NotSigned), "nor can it be cut out");
        // A `/status` is never a state, whatever its body says.
        let status = super::super::hbp_auth::sign_status(&box_key(&v), &ch, 0, body.as_bytes());
        assert_eq!(ScopeState::read(&node, &ch, scope, body.as_bytes(), &status).err(), Some(SignedNo::NotSigned));
    }

    /// Reads a text as `route` does and, where it can, writes it again. The second part =
    /// the words of an answer.
    fn read_route(v: &Value, route: &str, wire: &str, asked: usize) -> Result<(Option<String>, Vec<String>), SignedNo> {
        let (raw, server) = (wire.as_bytes(), s(v, "server"));
        let words = |w: Vec<&str>| w.into_iter().map(String::from).collect();
        Ok(match route {
            "have" => (Have::parse(raw)?.encode(), vec![]),
            "put" => (PutScope::parse(s(v, "scope"), raw)?.encode(), vec![]),
            "lock" => (ShowLock::parse(raw)?.encode(), vec![]),
            "orders" => {
                let good: Option<Vec<Order>> = read_orders(raw)?.into_iter().map(Result::ok).collect();
                let again = good.and_then(|l| post_orders(&l).filter(|(_, n)| *n == l.len())).map(|(text, _)| text);
                (again, vec![])
            }
            "made" => {
                let m = ScopeMade::read(&key(v, "node").public_key_bytes(), server, &key(v, "anna").peer_id(), raw)?;
                (Some(m.answer()), vec![])
            }
            "mark" => (Some(ScopeMark::read_answer(raw)?.answer()), vec![]),
            "have_blobs" => {
                let said = HaveSaid::read(raw, &Have::Blobs(vec![([1; 32], [2; 16]); asked]))?;
                let HaveSaid::Blobs(held) = &said else { panic!() };
                let word = |h: &Held| match h {
                    Held::Here => "here",
                    Held::Uploading { have: 5, size: 9 } => "uploading",
                    Held::Uploading { .. } => "other progress",
                    Held::Gone(why) => why.name(),
                    Held::Unknown => "unknown",
                    Held::Unclear => "unclear",
                };
                (Some(said.answer()), words(held.iter().map(word).collect()))
            }
            "have_orders" => {
                let said = HaveSaid::read(raw, &Have::Orders(vec![[1; 32]; asked]))?;
                let HaveSaid::Orders(held) = &said else { panic!() };
                (Some(said.answer()), words(held.iter().map(|h| h.word()).collect()))
            }
            "said" => {
                let said = read_orders_answer(raw, asked)?;
                let word = |o: &OrderSaid| match o {
                    OrderSaid::Taken => "taken",
                    OrderSaid::Known => "known",
                    OrderSaid::Refused(why) => why.code(),
                };
                (Some(orders_answer(&said)), words(said.iter().map(word).collect()))
            }
            "page" => {
                let after = Cursor { number: 7, id: [0xab; 8] };
                let p = OrdersPage::read(after, raw)?;
                let first = p.next.number.saturating_sub(p.letters.len() as u64) + 1;
                let letters: Option<Vec<Order>> = p.letters.into_iter().map(Result::ok).collect();
                let again = letters.filter(|_| !p.more).and_then(|l| OrdersPage::write(s(v, "scope"), after, (first..).zip(l)));
                (again, vec![])
            }
            "freed" => (Some(Freed::read(raw)?.answer()), vec![]),
            "marked" => (read_marked(raw).map(|()| Some(marked_answer()))?, vec![]),
            _ => panic!("{route}"),
        })
    }

    #[test]
    fn pool_route_bodies_match_the_vectors() {
        let v = vectors();
        for c in list(&v, "bodies") {
            let (route, wire) = (s(c, "route"), s(c, "wire"));
            let name = format!("{route} {}", s(c, "name"));
            let want: Vec<String> = c["says"].as_array().into_iter().flatten().map(|w| w.as_str().unwrap().to_string()).collect();
            let (again, says) = read_route(&v, route, wire, want.len()).unwrap_or_else(|e| panic!("{name}: {e:?}"));
            assert_eq!(says, want, "{name}");
            if let Some(reads) = c["reads"].as_array() {
                let got: Vec<_> = read_orders(wire.as_bytes()).unwrap().iter().map(Result::is_ok).collect();
                assert_eq!(got, reads.iter().map(|r| r.as_bool().unwrap()).collect::<Vec<_>>(), "{name}");
            } else if c["later"].is_null() && s(c, "name") != "two_letters_and_more" {
                assert_eq!(again.as_deref(), Some(wire), "{name}: written here");
            }
        }
    }

    #[test]
    fn pool_bad_route_bodies_are_refused() {
        let v = vectors();
        for c in list(&v, "bad_bodies") {
            let want = if s(c, "why") == "not_signed" { SignedNo::NotSigned } else { SignedNo::Wire(why(s(c, "why"))) };
            let asked = c["asked"].as_u64().unwrap_or(1) as usize;
            let got = read_route(&v, s(c, "route"), &padded(c, "wire"), asked);
            assert_eq!(got.err(), Some(want), "{} {}", s(c, "route"), s(c, "name"));
        }
    }

    #[test]
    fn pool_what_is_put_and_asked_is_what_the_body_says() {
        let v = vectors();
        let find = |route: &str, name: &str| {
            let c = list(&v, "bodies").iter().find(|c| s(c, "route") == route && s(c, "name") == name);
            s(c.unwrap(), "wire").to_string()
        };
        let wire = find("put", "a_scope_with_limits");
        let p = PutScope::parse(s(&v, "scope"), wire.as_bytes()).unwrap();
        assert_eq!((p.server.as_str(), p.owner), (s(&v, "server"), key(&v, "staff").peer_id()));
        assert_eq!((p.bytes, p.max_file, p.keep_days, p.links.len()), (100 << 30, 1 << 31, 365, 1));
        assert!(PutScope::parse(&server_scope(&"ab12".repeat(8)).unwrap(), wire.as_bytes()).is_err(), "another route");

        let ask: Value = serde_json::from_str(&find("have", "one_blob")).unwrap();
        let (id, slot) = (s(&ask["blobs"][0], "id"), s(&ask["blobs"][0], "slot"));
        assert!(Have::parse(ask.to_string().as_bytes()) == Ok(Have::Blobs(vec![(hx(id), hx(slot))])));
        let page = OrdersPage::read(Cursor::START, find("page", "two_letters_and_more").as_bytes()).unwrap();
        let last = page.letters[1].as_ref().unwrap().id(s(&v, "scope"));
        assert_eq!((page.next, page.more, page.letters.len()), (Cursor::of(9, &last), true, 2));
        let later = ShowLock::parse(find("lock", "a_link_of_a_later_version").as_bytes()).unwrap();
        assert!(later.links[0].text().contains("\"ck\":"), "what the judge has to refuse or read stays in the text");
    }

    #[test]
    fn pool_refusals_read_as_what_they_are() {
        let v = vectors();
        let r = &v["refusals"];
        let mut seen = Vec::new();
        for c in list(r, "plain") {
            let (status, body) = (n(c, "status") as u16, s(c, "body"));
            let got = Refused::read(status, None, body.as_bytes()).unwrap();
            assert_eq!((got.status(), got.code(), got.body().as_str()), (status, s(c, "code"), body));
            assert!(got.row().is_some(), "{c}");
            assert_eq!(got.retry_after(), None);
            seen.push(got);
        }
        assert!(Refused::PLAIN.iter().all(|p| seen.contains(p)) && seen.len() == Refused::PLAIN.len(), "one row each");
        for c in list(r, "busy") {
            let got = Refused::read(503, c["header"].as_str(), b"{\"error\":\"busy\"}");
            assert_eq!(got, Some(Refused::Busy { retry_s: n(c, "retry_s") as u32 }), "{c}");
        }
        for (secs, header) in [(0, "1"), (7, "7"), (4000, "300")] {
            let busy = Refused::Busy { retry_s: secs };
            assert_eq!((busy.status(), busy.body().as_str()), (503, "{\"error\":\"busy\"}"));
            assert_eq!(busy.retry_after().as_deref(), Some(header));
        }
        for c in list(&v, "answers") {
            let (status, body) = (n(c, "status") as u16, s(c, "body"));
            let got = Refused::read(status, None, body.as_bytes()).unwrap();
            assert_eq!(got, Refused::Absent(Absent::parse(status, body.as_bytes()).unwrap()));
            assert!(got.status() == status && (got.body() == body || !c["later"].is_null()), "{c}");
        }
        for c in list(r, "other").iter().chain(list(&v, "bad_answers")) {
            let status = n(c, "status") as u16;
            let want = if status == 200 { None } else { Some(Refused::Other(status)) };
            assert_eq!(Refused::read(status, Some("5"), s(c, "body").as_bytes()), want, "{c}");
        }
        for c in list(r, "more_said") {
            assert_eq!(Refused::read(n(c, "status") as u16, None, s(c, "body").as_bytes()).unwrap().code(), s(c, "code"));
        }
        for c in list(r, "no_refusal") {
            assert_eq!(Refused::read(n(c, "status") as u16, None, s(c, "body").as_bytes()), None, "{c}");
        }
        // Written by mistake it is still a refusal.
        for status in [0, 200, 302, 399, 600] {
            assert_eq!((Refused::Other(status).status(), Refused::Other(status).body().as_str()), (500, "{\"error\":\"refused\"}"));
        }
        assert_eq!(Refused::Other(418).status(), 418);
    }

    #[test]
    fn pool_a_refused_pass_or_letter_has_one_answer() {
        for e in [
            PassNo::Malformed,
            PassNo::Class,
            PassNo::WrongScope,
            PassNo::BadRequestSignature,
            PassNo::BodyMismatch,
            PassNo::UnknownLock,
            PassNo::BadPassSignature,
            PassNo::NotYetValid,
            PassNo::Expired,
            PassNo::Ended,
            PassNo::DeviceEnded,
        ] {
            assert_eq!(Refused::from(e).row(), Some(e.answer()), "{e:?}");
        }
        assert_eq!(PassNo::BadPassSignature.answer(), PassNo::UnknownLock.answer(), "another lock of this number: the links help");
        for (e, code) in [
            (WireNo::Malformed, "body"),
            (WireNo::TooLarge, "too_large"),
            (WireNo::Class, "wrong_class"),
            (WireNo::UnknownKind, "unknown_kind"),
            (WireNo::Newer, "unknown_kind"),
        ] {
            assert_eq!(Refused::from(e).code(), code);
        }
    }

    #[test]
    fn pool_queries_match_the_vectors() {
        let v = vectors();
        let q = &v["queries"];
        for c in list(q, "challenge") {
            assert_eq!(read_challenge(s(c, "query")), Some(hx(s(c, "c"))));
            assert_eq!(challenge_query(&hx(s(c, "c"))), s(c, "query"));
        }
        for c in list(q, "after") {
            let cursor = Cursor { number: n(c, "number"), id: hx(s(c, "id")) };
            assert_eq!(Cursor::read_query(s(c, "query")), Some(cursor));
            assert_eq!(cursor.query(), s(c, "query"));
        }
        for c in list(q, "drop") {
            let created = n(c, "created") as i64;
            assert_eq!((created_query(created).as_str(), read_created(s(c, "query"))), (s(c, "query"), Some(created)));
        }
        for bad in list(q, "bad_drops") {
            assert_eq!(read_created(bad.as_str().unwrap()), None, "{bad}");
        }
        for bad in list(q, "bad_challenges") {
            assert_eq!(read_challenge(bad.as_str().unwrap()), None, "{bad}");
        }
        for bad in list(q, "bad_afters") {
            assert_eq!(Cursor::read_query(bad.as_str().unwrap()), None, "{bad}");
        }
    }

    #[test]
    fn pool_an_upload_says_in_one_way_whose_it_is() {
        let v = vectors();
        let q = &v["queries"];
        let place = |c: &Value| Place { scope: s(c, "scope").to_string(), slot: hx(s(c, "slot")) };
        for c in list(q, "uploads") {
            let (query, size) = (s(c, "query"), c["size"].as_u64());
            let to = match s(c, "to") {
                "own" => UploadTo::Own,
                "backup" => UploadTo::Backup,
                _ => UploadTo::Server(place(c)),
            };
            assert_eq!(to.query(size).as_deref(), Some(query));
            assert_eq!(c["sized"].as_bool(), Some(size.is_some()));
            assert!(UploadTo::read_start(query) == size.map(|n| (to.clone(), n)), "{query}");
            assert!(UploadTo::read_put(query) == size.is_none().then_some(to), "{query}");
        }
        for bad in list(q, "bad_uploads") {
            let bad = bad.as_str().unwrap();
            assert!(UploadTo::read_start(bad).is_none() && UploadTo::read_put(bad).is_none(), "{bad}");
        }
        let mark = &q["mark"];
        assert_eq!(place(mark).query().as_deref(), Some(s(mark, "query")));
        assert!(Place::read_query(s(mark, "query")) == Some(place(mark)));
        for bad in list(q, "bad_marks") {
            assert!(Place::read_query(bad.as_str().unwrap()).is_none(), "{bad}");
        }
        let personal = Place { scope: "personal:".to_string() + &"ab".repeat(32), slot: [0; 16] };
        assert!(personal.query().is_none() && UploadTo::Server(personal).query(None).is_none(), "a place is always a server's");
    }

    fn carried(v: &Value) -> Carried {
        Carried::link(v.to_string().as_bytes()).unwrap()
    }

    /// A chain and a roster the app's own code made, through a body and back.
    #[test]
    fn pool_links_and_rosters_travel_whole() {
        use crate::identity::roster::{Roster, r_pub_of, removal_verifies, sign_consent, sign_recovery, sign_removal, sign_vouch};
        let v = vectors();
        let source = include_str!("join_lock.rs");
        assert!(source.contains(&format!("pub(crate) const MAX_CHAIN: usize = {MAX_LINKS};")), "one bound for a chain");
        for name in ["PINNED_CHAIN", "PINNED_DEVICE_CHAIN"] {
            let start = format!("const {name}: &str = r#\"");
            let chain = source.split_once(&start).unwrap().1.split_once("\"#;").unwrap().0;
            let chain: Vec<Value> = serde_json::from_str(chain).unwrap();
            let shown = ShowLock { links: chain.iter().map(carried).collect(), roster: None };
            let back = ShowLock::parse(shown.encode().unwrap().as_bytes()).unwrap();
            let links: Vec<Value> = back.links.iter().map(|l| serde_json::from_str(l.text()).unwrap()).collect();
            assert!(chain.len() == 2 && links == chain, "{name}");
        }

        let (master, dev, lost, phrase) = (key(&v, "staff"), key(&v, "staff_dev"), key(&v, "anna_dev"), key(&v, "device"));
        let m = master.peer_id();
        let recovery = sign_recovery(&master, &phrase, 1_700_000_000_000, &[dev.peer_id()], true);
        let mut r = Roster { r_pub: r_pub_of(&phrase), recoveries: vec![recovery], ..Roster::new(&m) };
        let base = r.base();
        r.consents = vec![sign_consent(&dev, &m), sign_consent(&lost, &m)];
        r.vouches = vec![sign_vouch(&dev, &m, &base, &lost.peer_id())];
        r.removals = vec![sign_removal(&dev, &m, &base, &lost.peer_id(), &[])];
        let roster = Carried::roster(&serde_json::to_vec(&r).unwrap()).unwrap();
        let shown = ShowLock { links: vec![], roster: Some(roster) };
        let back = ShowLock::parse(shown.encode().unwrap().as_bytes()).unwrap().roster.unwrap();
        let back: Roster = serde_json::from_str(back.text()).unwrap();
        assert!(back == r && removal_verifies(&m, &back.removals[0]), "no signature breaks on the way");
    }

    #[test]
    fn pool_everything_allowed_by_itself_fits_its_body() {
        let v = vectors();
        let of_len = |n: usize| format!("{{\"z\":\"{}\"}}", "z".repeat(n - 8));
        assert!(Carried::link(of_len(MAX_LINK_TEXT + 1).as_bytes()).err() == Some(WireNo::TooLarge));
        assert!(Carried::roster(of_len(MAX_ROSTER_BYTES + 1).as_bytes()).err() == Some(WireNo::TooLarge));
        let blanks = format!("{{{}}}", " ".repeat(MAX_LINK_TEXT));
        assert!(Carried::link(blanks.as_bytes()).err() == Some(WireNo::TooLarge), "judged before it is parsed");
        let link = Carried::link(of_len(MAX_LINK_TEXT).as_bytes()).unwrap();
        let roster = Carried::roster(of_len(MAX_ROSTER_BYTES).as_bytes()).unwrap();
        let mut p = PutScope {
            server: s(&v, "server").into(),
            owner: key(&v, "staff").peer_id(),
            links: vec![link.clone(); MAX_LINKS],
            roster: roster.clone(),
            bytes: MAX_INT,
            max_file: MAX_INT,
            keep_days: MAX_INT,
        };
        assert!(p.encode().is_some());
        p.links.push(link.clone());
        assert!(p.encode().is_none());
        assert!(ShowLock { links: vec![link.clone(); MAX_LINKS], roster: None }.encode().is_some());
        assert!(ShowLock { links: vec![], roster: Some(roster.clone()) }.encode().is_some());
        assert!(ShowLock { links: vec![link; MAX_LINKS], roster: Some(roster) }.encode().is_none(), "two calls");
        assert!(Have::Blobs(vec![([255; 32], [255; 16]); MAX_HAVE]).encode().is_some());
        assert!(Have::Blobs(vec![([255; 32], [255; 16]); MAX_HAVE + 1]).encode().is_none());
        assert!(Have::Orders(vec![]).encode().is_none());
        let held = HaveSaid::Blobs(vec![Held::Uploading { have: MAX_INT, size: MAX_INT }; MAX_HAVE]);
        assert!(HaveSaid::read(held.answer().as_bytes(), &Have::Blobs(vec![([0; 32], [0; 16]); MAX_HAVE])) == Ok(held));
        let said = vec![OrderSaid::Refused(Refused::TooManyRefused); MAX_LETTERS];
        assert_eq!(read_orders_answer(orders_answer(&said).as_bytes(), MAX_LETTERS), Ok(said));

        // The largest letter that reads can also be posted and paged.
        let small = order(&v, "card_of_a_later_version");
        let room = MAX_ORDER_WIRE - Order { body: "{\"z\":\"\"}".into(), ..small.clone() }.encode().len();
        let of_room = |n: usize| Order { body: format!("{{\"z\":\"{}\"}}", "z".repeat(n)), ..small.clone() };
        let (fits, over) = (of_room(room), of_room(room + 1));
        assert!(Order::parse(fits.encode().as_bytes()) == Ok(fits.clone()));
        assert_eq!(Order::parse(over.encode().as_bytes()).err(), Some(WireNo::TooLarge));
        assert_eq!(read_orders(post_orders(std::slice::from_ref(&fits)).unwrap().0.as_bytes()), Ok(vec![Ok(fits.clone())]));
        assert!(OrdersPage::write(s(&v, "scope"), Cursor::START, [(1, fits)]).is_some());
    }

    /// Each slot adds 35 bytes.
    fn letter(v: &Value, at: i64, slots: usize) -> Order {
        let slots = (0..slots).map(|i| first(format!("{i}").as_bytes())).collect();
        let body = OrderBody::Erase { slots, entries: vec![] };
        Order::sign(&key(v, "change"), &key(v, "staff_dev"), None, s(v, "scope"), 8, at, body).unwrap()
    }

    #[test]
    fn pool_letters_go_in_portions_and_none_is_left_out() {
        let v = vectors();
        let large: Vec<Order> = (1..=30).map(|at| letter(&v, at, MAX_ORDER_SLOTS)).collect();
        let (mut left, mut posts) = (&large[..], 0);
        while !left.is_empty() {
            let (text, n) = post_orders(left).unwrap();
            let read = read_orders(text.as_bytes()).unwrap();
            assert!(read.len() == n && read.iter().zip(left).all(|(a, b)| a.as_ref() == Ok(b)));
            left = &left[n..];
            posts += 1;
        }
        assert_eq!(posts, 3, "9.3 KiB each");
        let small = letter(&v, 1, 1);
        assert_eq!(post_orders(&vec![small.clone(); MAX_LETTERS + 9]).unwrap().1, MAX_LETTERS);
        assert!(post_orders(&[]).is_none());
        // Letters of a later kind, short and full of values: the reader's count holds them back too.
        let full = order(&v, "a_letter_of_4096_values");
        let (text, n) = post_orders(&vec![full.clone(); 9]).unwrap();
        assert!(n == 3 && read_orders(text.as_bytes()) == Ok(vec![Ok(full); 3]), "{n}");

        // Pages, over the same letters eight times and with gaps in the numbers.
        let all: Vec<(u64, Order)> = large.iter().cycle().take(240).enumerate().map(|(i, o)| (3 * i as u64 + 5, o.clone())).collect();
        let scope = s(&v, "scope");
        let (mut after, mut got, mut pages) = (Cursor::START, Vec::new(), 0);
        loop {
            let rest = all.iter().filter(|(i, _)| *i > after.number).cloned();
            let page = OrdersPage::read(after, OrdersPage::write(scope, after, rest).unwrap().as_bytes()).unwrap();
            got.extend(page.letters.into_iter().map(Result::unwrap));
            (after, pages) = (page.next, pages + 1);
            if !page.more {
                break;
            }
        }
        assert!(pages == 3 && after == Cursor::of(all[239].0, &all[239].1.id(scope)) && got.iter().eq(all.iter().map(|(_, o)| o)), "{pages} pages");
        let many = (1u64..).map(|i| (i, small.clone())).take(MAX_PAGE_LETTERS + 1);
        let page = OrdersPage::read(Cursor::START, OrdersPage::write(scope, Cursor::START, many).unwrap().as_bytes()).unwrap();
        let five = Cursor { number: 5, id: [5; 8] };
        assert_eq!((page.letters.len(), page.more), (MAX_PAGE_LETTERS, true), "by number before by size");
        assert!(OrdersPage::write(scope, five, [(5, small.clone())]).is_none(), "a number that was given out");
        assert!(OrdersPage::write(scope, five, [(7, small.clone()), (6, small.clone())]).is_none());
        assert!(OrdersPage::write(scope, five, [(MAX_INT + 1, small.clone())]).is_none());
        let huge = Order { body: format!("{{\"z\":\"{}\"}}", "z".repeat(MAX_PAGE_WIRE)), ..small };
        assert!(OrdersPage::write(scope, five, [(6, huge)]).is_none(), "asked for without end");
    }

    #[test]
    fn pool_a_box_signs_no_state_and_no_scope_nobody_would_take() {
        let v = vectors();
        let (node, ch) = (box_key(&v), challenge(&v));
        let good = read_state(&v, &list(&v, "states")[1]).unwrap();
        assert!(good.sign(&node, &ch).is_some());
        for (what, bad) in [
            ("no time", ScopeState { now: 0, ..good.clone() }),
            ("before 1970", ScopeState { now: -1, ..good.clone() }),
            ("made at no time", ScopeState { created: 0, ..good.clone() }),
            ("made before 1970", ScopeState { created: -1, ..good.clone() }),
            ("largest file", ScopeState { max_file: MAX_INT + 1, ..good.clone() }),
            ("days", ScopeState { keep_days: MAX_INT + 1, ..good.clone() }),
            ("deleted", ScopeState { deleted: good.used + 1, ..good.clone() }),
            ("used", ScopeState { used: MAX_INT + 1, ..good.clone() }),
            ("scope", ScopeState { scope: good.scope[7..].into(), ..good.clone() }),
        ] {
            assert!(bad.sign(&node, &ch).is_none(), "{what}");
        }
        let (server, anna) = (s(&v, "server"), key(&v, "anna").peer_id());
        assert!(ScopeMade::sign(&node, server, &anna, NOW).is_some());
        assert!(ScopeMade::sign(&node, server, &anna, 0).is_none());
        assert!(ScopeMade::sign(&node, server, &anna, MAX_INT as i64 + 1).is_none());
        assert!(ScopeMade::sign(&node, server, "nobody", NOW).is_none());
        assert!(ScopeMade::sign(&node, "conf:x", &anna, NOW).is_none());
    }

    #[test]
    fn pool_no_route_body_panics() {
        let v = vectors();
        let all = |b: &[u8]| {
            let t = String::from_utf8_lossy(b);
            for route in ["have", "put", "lock", "orders", "made", "mark", "have_blobs", "have_orders", "said", "page"] {
                let _ = read_route(&v, route, &t, 1);
            }
            let _ = (ScopeState::parse(b), read_challenge(&t), Cursor::read_query(&t), read_created(&t));
            for status in [200, 404, 410, 503] {
                let _ = Refused::read(status, Some(&t), b);
            }
        };
        for c in list(&v, "bodies").iter().filter(|c| s(c, "wire").len() < 3_000) {
            let b = s(c, "wire").as_bytes();
            for i in (0..b.len()).step_by(23) {
                all(&b[..i]);
                let mut x = b.to_vec();
                x[i] ^= 1 << (i % 8);
                all(&x);
            }
        }
        all("[".repeat(60_000).as_bytes());
        let put = list(&v, "bodies").iter().find(|c| s(c, "route") == "put").unwrap();
        let p = PutScope::parse(s(&v, "scope"), s(put, "wire").as_bytes());
        assert!(p.is_ok() && !format!("{p:?}").contains("12D3"), "nobody's id in a log");
    }

    /// The other direction: what Rust makes from inputs the script never saw. Written to
    /// `POOL_KAT_OUT` when that is set; `pool_kat.py check` then rebuilds every byte.
    #[test]
    fn pool_what_rust_writes_reads_back() {
        let v = vectors();
        let mut runs = Vec::new();
        for r in 0u8..12 {
            let seed = |tag: &str| -> [u8; 32] { Sha256::digest(format!("{tag}{r}")).into() };
            let pick = |tag: &str| u64::from_be_bytes(seed(tag)[..8].try_into().unwrap());
            let names = ["person", "device", "change", "node"];
            let [person, device, change, node] = names.map(|t| NativeKeypair::from_secret_bytes(&seed(t)));
            let server = hex::encode(seed("server"))[..if r % 2 == 0 { 40 } else { 32 }].to_string();
            let scope = server_scope(&server).unwrap();
            let who = who(&server, &person.peer_id()).unwrap();
            let post = format!("m1{}", hex::encode(&seed("post")[..28]));
            let (since, iat) = ((pick("since") % 1_700_000_000) as i64, 1_700_000_000 + (pick("iat") % 200_000_000) as i64);
            let exp = iat + 1 + (pick("exp") % PASS2_LIFE_S as u64) as i64;
            let ln = pick("ln") >> 11;
            let p = Pass2::mint(&change, ln, &scope, who, &device.peer_id(), Class::Member, since, iat, exp).unwrap();
            assert!(Pass2::parse(&p.encode(), Class::Member) == Ok(p.clone()));
            let slots = |many: usize| (0..many).map(|i| first(format!("slot{r}{i}").as_bytes())).collect::<Vec<[u8; 16]>>();
            let entries = (0..usize::from(r)).map(|i| first(format!("entry{r}{i}").as_bytes())).collect();
            let at = 1 + (pick("at") >> 12) as i64;
            let orders: Vec<_> = [
                (0, OrderBody::VoidWho { who, ln: pick("n") >> 11 }),
                (at, OrderBody::VoidDev { dev: device.peer_id(), who, cut: (pick("cut") >> 11) as i64 }),
                (0, OrderBody::Min { ln }),
                (at, OrderBody::Erase { slots: slots(1 + 23 * usize::from(r)), entries }),
                (at, OrderBody::RestoreSlots { slots: slots(3) }),
                (at, OrderBody::RestoreDev { dev: person.peer_id() }),
            ]
            .into_iter()
            .map(|(at, body)| {
                let owner = r % 3 == 0 && body.dated();
                let o = Order::sign(&change, &device, owner.then_some(&person), &scope, ln, at, body.clone()).unwrap();
                let back = Order::parse(o.encode().as_bytes()).unwrap();
                assert!(back == o && back.read().is_ok());
                (o, owner)
            })
            .collect();
            let now = (pick("now") >> 12) as i64;
            let dated: Vec<([u8; 32], i64)> = orders.iter().map(|(o, _)| (o.id(&scope), o.at_ms)).collect();
            let created = 1 + (pick("created") >> 12) as i64;
            let statements: Vec<_> = [
                StatementBody::Node(NodeBody {
                    endpoint: format!("https://box{r}.example.org:8443/a/"),
                    active: r % 2 == 0,
                    quota: 1 + (pick("quota") >> 12),
                    max_file: pick("max") >> 11,
                    keep_days: pick("keep") % 400,
                    created,
                    proof: node.sign(&proof_bytes(&server, &person.peer_id(), created)),
                }),
                StatementBody::Gone,
                StatementBody::Ok,
            ]
            .into_iter()
            .map(|body| {
                let x = Statement::sign(&person, &device, &server, node.public_key_bytes(), at, &body).unwrap();
                assert!(Statement::parse(x.encode().as_bytes()) == Ok(x.clone()) && x.signed(&server));
                x
            })
            .collect();
            let mut link = list(&v, "links")[usize::from(r) % 5]["link"].clone();
            link["n"] = ln.into();
            let boxes: Vec<_> = (0..1 + usize::from(r) % 6)
                .map(|i| {
                    let (quota, young) = (pick(&format!("quota{i}")) >> 22, i % 3 == 0);
                    (first::<16>(format!("box{r}{i}").as_bytes()), quota, young, tickets(quota, young))
                })
                .collect();
            let blob = seed("blob");
            let order = place_order(&blob, &boxes.iter().map(|b| (b.0, b.3)).collect::<Vec<_>>());
            let roster = crate::identity::roster::Roster {
                consents: vec![crate::identity::roster::sign_consent(&device, &person.peer_id())],
                ..crate::identity::roster::Roster::new(&person.peer_id())
            };
            let roster = Carried::roster(&serde_json::to_vec(&roster).unwrap()).unwrap();
            let node_key = SigningKey::from_bytes(&seed("node"));
            let c: [u8; CHALLENGE_LEN] = first(format!("c{r}").as_bytes());
            let used = pick("used") >> 11;
            let state = ScopeState {
                scope: scope.clone(),
                now: iat,
                mark: ScopeMark { ln, link: first(b"link"), orders: orders_mark(&dated, now) },
                owner: who,
                quota: pick("quota") >> 11,
                used,
                deleted: pick("deleted") % (used + 1),
                accepting: r % 2 == 1,
                created,
                max_file: pick("max") >> 11,
                keep_days: pick("keep") % 400,
                inside: (r % 3 == 0).then(|| Inside { writers: pick("writers") % 500, taken: pick("taken") >> 11, sent: pick("sent") >> 11 }),
            };
            let (state_text, state_sig) = state.sign(&node_key, &c).unwrap();
            assert!(ScopeState::read(&node.public_key_bytes(), &c, &scope, state_text.as_bytes(), &state_sig) == Ok(state.clone()));
            let blobs: Vec<([u8; 32], [u8; 16])> =
                (0..1 + 20 * usize::from(r)).map(|i| (seed(&format!("b{i}")), first(format!("s{r}{i}").as_bytes()))).collect();
            let put = PutScope {
                server: server.clone(),
                owner: person.peer_id(),
                links: vec![carried(&link)],
                roster: roster.clone(),
                bytes: 1 + (pick("bytes") >> 12),
                max_file: pick("max") >> 11,
                keep_days: pick("keep") % 400,
            };
            let place = Place { scope: scope.clone(), slot: post_slot(&scope, &post).unwrap() };
            let letters: Vec<Order> = orders.iter().map(|(o, _)| o.clone()).collect();
            let (post_text, sent) = post_orders(&letters).unwrap();
            assert_eq!(sent, letters.len());
            let next = ln.min(MAX_INT - 6) + 6;
            let page = OrdersPage::write(&scope, Cursor::START, (next - 5..).zip(letters.iter().cloned())).unwrap();
            let routes = serde_json::json!({
                "state": {"now": state.now, "ln": ln, "link": hex::encode(state.mark.link), "orders": hex::encode(state.mark.orders),
                          "quota": state.quota, "used": used, "deleted": state.deleted, "accepting": state.accepting,
                          "inside": state.inside.map(|i| serde_json::json!({"writers": i.writers, "taken": i.taken, "sent": i.sent})),
                          "c": hex::encode(c), "body": state_text, "sig": hex::encode(state_sig)},
                "blobs": blobs.iter().map(|(i, s)| [hex::encode(i), hex::encode(s)]).collect::<Vec<_>>(),
                "have_blobs": Have::Blobs(blobs.clone()).encode().unwrap(),
                "have_orders": Have::Orders(letters.iter().map(|o| o.id(&scope)).collect()).encode().unwrap(),
                "created": created,
                "made": ScopeMade::sign(&node_key, &server, &person.peer_id(), created).unwrap().answer(),
                "roster": serde_json::from_str::<Value>(roster.text()).unwrap(),
                "bytes": put.bytes, "max_file": put.max_file, "keep_days": put.keep_days, "put": put.encode().unwrap(),
                "lock": ShowLock { links: vec![carried(&link)], roster: Some(roster) }.encode().unwrap(),
                "post": post_text, "next": next, "page": page,
                "queries": [
                    UploadTo::Own.query(Some(put.bytes)).unwrap(),
                    UploadTo::Backup.query(Some(put.bytes)).unwrap(),
                    UploadTo::Server(place.clone()).query(Some(put.bytes)).unwrap(),
                    place.query().unwrap(),
                    created_query(created),
                ],
                "freed": Freed { bytes: used, files: put.keep_days }.answer(),
            });
            runs.push(serde_json::json!({
                "seeds": {"person": hex::encode(seed("person")), "device": hex::encode(seed("device")),
                          "change": hex::encode(seed("change")), "node": hex::encode(seed("node"))},
                "server": server, "scope": scope, "who": hex::encode(who),
                "post": post, "slot": hex::encode(post_slot(&scope, &post).unwrap()),
                "pass": {"since": since, "iat": iat, "exp": exp, "ln": ln, "wire": p.encode()},
                "orders": orders.iter().map(|(o, owner)| serde_json::json!({
                    "ln": o.ln, "kind": o.kind, "at": o.at_ms, "body": o.body, "o": owner,
                    "wire": o.encode(), "id": hex::encode(o.id(&scope)),
                })).collect::<Vec<_>>(),
                "now": now, "orders_mark": hex::encode(orders_mark(&dated, now)),
                "statements": statements.iter().map(|x| serde_json::json!({
                    "kind": x.kind, "at": x.at_ms, "body": x.body, "wire": x.encode(), "id": hex::encode(x.id(&server)),
                })).collect::<Vec<_>>(),
                "statements_mark": hex::encode(statements_mark(&statements.iter().map(|x| x.id(&server)).collect::<Vec<_>>())),
                "link_hash": hex::encode(link_hash(&fields(&link))), "link": link,
                "boxes": boxes.iter().map(|b| serde_json::json!({
                    "id": hex::encode(b.0), "quota": b.1, "young": b.2, "tickets": b.3,
                })).collect::<Vec<_>>(),
                "blob": hex::encode(blob), "order": order.iter().map(hex::encode).collect::<Vec<_>>(),
                "routes": routes,
            }));
        }
        if let Some(out) = std::env::var_os("POOL_KAT_OUT") {
            std::fs::write(out, serde_json::json!({ "runs": runs }).to_string()).unwrap();
        }
    }
}
