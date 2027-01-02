//! Who may use a server's space on the box: the server's lock, a chain of signed keys that
//! starts at its owner, the owner's roster, and what the orders under those keys ended
//! (`orders.rs`). All of it proves itself, so anybody may show it.
//!
//! What a link is and when it follows another are `join_lock.rs`'s rules and the relay's. They
//! stand here once more because that module needs more than a box has; the chain it pins with
//! the relay is read by the tests here too. Which links a box takes is its own question: it
//! hears of a lock late or never, and from people who want it to hear something else.

// Handlers answer refusals as finished responses; boxing them buys nothing here.
#![allow(clippy::result_large_err)]

use std::collections::HashMap;
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};

use axum::extract::{Path, Request, State};
use axum::http::StatusCode;
use axum::response::Response;
use base64::Engine;
use base64::engine::general_purpose::{STANDARD as B64, URL_SAFE_NO_PAD};
use rusqlite::{Connection, OptionalExtension, params};
use serde::Deserialize;
use tokio::sync::OwnedSemaphorePermit;

use crate::Node;
use crate::crdt::anchor::{derive_server_id, is_genesis_id};
use crate::http::{Ctx, Shared, db, no, raw_json, refused, store_err};
use crate::identity::native_identity::NativeKeypair;
use crate::identity::roster::{Authority, Roster};
use crate::node::hbp_auth::HbpRequest;
use crate::node::pool_wire::{
    Absent, BUSY_S, Carried, Class, LinkFields, MAX_INT, MAX_LINKS, MAX_LOCK_WIRE, Pass2, PassNo, PutScope, Refused, ScopeMark, ShowLock,
    change_key, judge_pass, link_hash, orders_mark,
};
use crate::orders::{self, Ends};
use crate::servers::{For, ServerAuthority, rights, route, scope_key, scope_name, shown_body, turn_of};
use crate::store::{StoreErr, forget_people};

/// How far an owner's link may lie above what the box is sure of (`join_lock::RESET_STEP`).
const RESET_STEP: u64 = 1 << 20;
/// No honest lock gets above this number (`join_lock::FROZEN_FROM`).
const FROZEN_FROM: u64 = MAX_INT - RESET_STEP;
const LINK_DOMAIN: &str = "hollow-lock1";
const DEV_DOMAIN: &str = "hollow-lock-dev1";
const DAY: i64 = 86_400;
/// A link that was followed by another is kept this long: a day longer than any pass lives.
pub(crate) const LINK_DAYS: i64 = 91;
/// Links held at once. Only the owner's own links can add up to so many.
const MAX_HELD: usize = 1024;
/// Seconds between two rosters that change something, for strangers and for the holders of
/// a pass each.
const MERGE_EVERY_S: i64 = 10;
/// Steps in which letters of false keys go in one turn of their server: whoever waits behind
/// them gets his.
const FALL_STEPS: usize = 8;
/// How long a request with new letters waits for the old ones to go before it is told to come again.
const FALL_WAIT: Duration = Duration::from_secs(10);

// ------------------------------------------------------------------ one link

#[derive(Clone, Deserialize)]
struct Dev {
    device: String,
    master: String,
    sig: String,
}

/// `join_lock::LockLink`.
#[derive(Clone, Deserialize)]
pub(crate) struct Link {
    n: u64,
    door: String,
    change: String,
    sig: String,
    #[serde(default)]
    owner: Option<String>,
    #[serde(default)]
    nonce: Option<String>,
    #[serde(default)]
    dev: Option<Dev>,
}

/// The protobuf form of a key as a link carries it.
fn key_bytes(text: &str) -> Option<Vec<u8>> {
    change_key(text)?;
    B64.decode(text).ok()
}

fn signed_by(key: &str, payload: &str, sig: &str) -> bool {
    let (Some(key), Ok(sig)) = (key_bytes(key), B64.decode(sig)) else { return false };
    NativeKeypair::verify_peer_signature(&key, &sig, payload.as_bytes()).unwrap_or(false)
}

fn peer_id_of(key: &str) -> Option<String> {
    NativeKeypair::peer_id_from_pubkey_protobuf(&key_bytes(key)?)
}

fn peer_id_shape(id: &str) -> bool {
    (40..=64).contains(&id.len()) && id.bytes().all(|b| b.is_ascii_alphanumeric() && !matches!(b, b'0' | b'O' | b'I' | b'l'))
}

impl Link {
    fn is_base(&self) -> bool {
        self.owner.is_some()
    }

    fn same_lock(&self, other: &Link) -> bool {
        self.n == other.n && self.door == other.door && self.change == other.change
    }

    fn payload(&self, server: &str) -> String {
        let head = format!("{LINK_DOMAIN}\n{server}\n{}\n{}\n{}\n", self.n, self.door, self.change);
        match &self.owner {
            Some(owner) => format!("{head}base\n{owner}\n{}", self.nonce.as_deref().unwrap_or("")),
            None => format!("{head}next"),
        }
    }

    /// Every field in the one shape a link has, before any signature is read.
    fn well_formed(&self) -> bool {
        let sig = |s: &str| s.len() == 88 && B64.decode(s).is_ok();
        self.n <= MAX_INT
            && URL_SAFE_NO_PAD.decode(&self.door).is_ok_and(|k| k.len() == 32)
            && change_key(&self.change).is_some()
            && sig(&self.sig)
            && self.owner.as_deref().is_none_or(|o| change_key(o).is_some())
            && self.nonce.as_deref().is_none_or(|n| n.len() <= 64 && n.bytes().all(|b| b.is_ascii_hexdigit()))
            && (self.owner.is_some() || self.nonce.is_none())
            && self.dev.as_ref().is_none_or(|d| change_key(&d.device).is_some() && peer_id_shape(&d.master) && sig(&d.sig))
    }

    fn proven_by(&self, server: &str, dev: &Dev) -> bool {
        signed_by(&dev.device, &format!("{DEV_DOMAIN}\n{}\n{}", dev.master, self.payload(server)), &dev.sig)
    }

    /// The device an owner's link names. Whether it made the link is [`Link::of_owner`]'s question.
    fn names_device(&self) -> Option<String> {
        peer_id_of(&self.dev.as_ref()?.device)
    }

    /// Whether this is `owner`'s own link for `server`, with the proof of the device that made it.
    /// One without that proof could be any holder of the master key's.
    fn of_owner(&self, server: &str, owner: &str) -> bool {
        let (Some(key), Some(dev)) = (self.owner.as_deref(), self.dev.as_ref()) else { return false };
        self.well_formed()
            && peer_id_of(key).as_deref() == Some(owner)
            && (crate::mutant(1) || !is_genesis_id(server) || self.nonce.as_deref().is_some_and(|n| derive_server_id(owner, n) == server))
            && (crate::mutant(2) || dev.master == owner)
            && (crate::mutant(3) || self.proven_by(server, dev))
            && (crate::mutant(4) || signed_by(key, &self.payload(server), &self.sig))
    }

    /// Whether `prev`'s change key made this its successor. One without a device's proof is as
    /// good (a quiet server still has links from before them), one with a wrong proof is none.
    fn extends(&self, server: &str, prev: &Link) -> bool {
        !self.is_base()
            && self.well_formed()
            && prev.n.checked_add(1) == Some(self.n)
            && (crate::mutant(5) || self.dev.as_ref().is_none_or(|d| self.proven_by(server, d)))
            && (crate::mutant(6) || signed_by(&prev.change, &self.payload(server), &self.sig))
    }

    fn hash(&self) -> [u8; 32] {
        link_hash(&LinkFields {
            n: self.n,
            door: &self.door,
            change: &self.change,
            owner: self.owner.as_deref(),
            nonce: self.nonce.as_deref(),
            dev: self.dev.as_ref().map(|d| d.device.as_str()),
        })
    }
}

/// A link as somebody shows it: its shape is good, nothing else is known yet.
struct Shown {
    link: Link,
    text: String,
    key: [u8; 32],
}

fn read_link(text: &str) -> Option<Shown> {
    let link: Link = serde_json::from_str(text).ok()?;
    let key = change_key(&link.change)?;
    link.well_formed().then(|| Shown { link, text: text.to_string(), key })
}

/// Links in their order: each is the next number, or an owner's with a higher one.
fn read_links(links: &[Carried]) -> Result<Vec<Shown>, Refused> {
    let shown: Vec<Shown> = links.iter().map(|l| read_link(l.text())).collect::<Option<_>>().ok_or(Refused::BadLinks)?;
    let follows = |w: &[Shown]| if w[1].link.is_base() { w[1].link.n > w[0].link.n } else { w[0].link.n.checked_add(1) == Some(w[1].link.n) };
    if shown.windows(2).all(follows) { Ok(shown) } else { Err(Refused::BadLinks) }
}

// ------------------------------------------------------------------ the links a box holds

#[derive(Clone)]
struct Held {
    link: Link,
    text: String,
    /// The change key.
    key: [u8; 32],
    /// The device behind the owner's link that this one is or stands on.
    base: String,
    /// When a newer link came.
    replaced_at: Option<i64>,
}

/// The links held, in rising order. The last is the lock.
#[derive(Clone, Default)]
pub(crate) struct Chain {
    held: Vec<Held>,
    /// The highest number that grew too old for the list, 0 = none yet.
    aged: u64,
}

/// What links are judged against.
struct Root<'a> {
    server: &'a str,
    owner: &'a str,
    /// The owner's devices by his newest roster here.
    devices: &'a Authority,
}

/// What a shown chain makes of the held one.
struct Taken {
    chain: Chain,
    fell: Fell,
    changed: bool,
}

/// Some = every key of a lock above this number that is not in the chain was proven false, those
/// too that the list had no room for any more: what such a key signed is told from the letters.
type Fell = Option<u64>;

impl Chain {
    fn newest(&self) -> Option<&Held> {
        self.held.last()
    }

    fn at(&self, n: u64) -> Option<usize> {
        self.held.binary_search_by_key(&n, |h| h.link.n).ok()
    }

    fn holds(&self, link: &Link) -> bool {
        self.at(link.n).is_some_and(|i| self.held[i].link.same_lock(link))
    }

    /// The change key of lock `n`, while passes under it are good here.
    fn key(&self, n: u64, now: i64) -> Option<[u8; 32]> {
        let h = &self.held[self.at(n)?];
        (crate::mutant(7) || h.replaced_at.is_none_or(|t| !old(t, now))).then_some(h.key)
    }

    /// The highest link behind which stands a device the owner still counts.
    fn counted(&self, devices: &Authority) -> Option<u64> {
        self.held.iter().rev().find(|h| devices.counts(&h.base)).map(|h| h.link.n)
    }

    /// The highest lock the owner signed himself, by a device he still counts. What stands on
    /// such a link is as good as the link where the box holds every number between. Where the list
    /// had no room for some, that would make a thief's links sure and refuse the owner's next one.
    fn signed(&self, devices: &Authority) -> Option<u64> {
        self.held.iter().rev().find(|h| (crate::mutant(8) || h.link.is_base()) && devices.counts(&h.base)).map(|h| h.link.n)
    }

    /// The highest number the box is sure of: of the owner's own link, or failing that, what it
    /// was sure of for 91 days.
    fn solid(&self, devices: &Authority) -> u64 {
        self.signed(devices)
            .unwrap_or_else(|| if self.aged > 0 && !crate::mutant(9) { self.aged } else { self.held.first().map_or(0, |h| if crate::mutant(10) { 0 } else { h.link.n.saturating_sub(1) }) })
    }

    /// Lets go of the links whose time is over, below the highest counted one alone: above it, or
    /// where none is counted, they may be a removed phone's, and time makes nobody sure of those.
    /// What they signed stays.
    fn age(&mut self, devices: &Authority, now: i64) -> bool {
        let sure = self.counted(devices).unwrap_or(0);
        let n = self.held.iter().take_while(|h| (crate::mutant(11) && h.replaced_at.is_some() || h.link.n < sure) && h.replaced_at.is_some_and(|t| crate::mutant(12) || old(t, now))).count();
        for h in self.held.drain(..n) {
            self.aged = self.aged.max(h.link.n);
        }
        n > 0
    }

    /// Puts a link on top. Where that is one too many the second goes and the first stays: a
    /// thousand links come from a thief, and the one from before him is what tells the owner's
    /// next one from his.
    fn push(&mut self, s: &Shown, base: String, now: i64) {
        if let Some(h) = self.held.last_mut() {
            h.replaced_at.get_or_insert(now);
        }
        self.held.push(Held { link: s.link.clone(), text: s.text.clone(), key: s.key, base, replaced_at: None });
        if !crate::mutant(13) && self.held.len() > MAX_HELD {
            self.held.remove(if crate::mutant(14) { 0 } else { 1 });
        }
    }

    /// Whether a chain that ends at lock `n` is an older view of this one: the box had a lock
    /// below `n` and never saw `n` itself, and is sure of one above. That is what an app knows
    /// whose owner folded several locks into one link since. Somebody's own branch has no such
    /// gap, for each of its locks was signed with the one before, and a server that begins its
    /// locks over begins below all of them.
    fn is_past(&self, n: u64, devices: &Authority) -> bool {
        let had_lower = self.held.first().is_some_and(|h| h.link.n < n) || (!crate::mutant(19) && self.aged > 0 && self.aged < n);
        !crate::mutant(15) && (had_lower || crate::mutant(16)) && (self.at(n).is_none() || crate::mutant(17)) && (self.signed(devices).is_some_and(|sure| sure > n) || crate::mutant(18))
    }

    /// Whether a link may come next by its number and, for an owner's, by the device it names.
    /// No signature is read, and [`Chain::holds`] said no to this lock.
    fn leads(&self, link: &Link, devices: &Authority) -> bool {
        if !crate::mutant(20) && link.n > FROZEN_FROM {
            return false;
        }
        if !link.is_base() {
            return self.newest().is_some_and(|h| h.link.n + 1 == link.n);
        }
        let solid = self.solid(devices);
        link.names_device().is_some_and(|d| crate::mutant(21) || devices.counts(&d))
            && (crate::mutant(22) || link.n <= solid.saturating_add(RESET_STEP))
            && (crate::mutant(23) || link.n > solid || self.at(link.n).is_some() || self.newest().is_none_or(|h| link.n > h.link.n))
    }

    /// An owner's link for a lock that is held: it takes that one's place, and what stands above
    /// stands on it from now on. Not where a counted owner's link stands already.
    fn sign_over(&mut self, s: &Shown, at: &Root<'_>) -> Result<bool, Refused> {
        let Some(i) = self.at(s.link.n).filter(|_| s.link.is_base() && self.holds(&s.link)) else { return Ok(false) };
        let old = &self.held[i];
        let Some(device) = s.link.names_device().filter(|d| crate::mutant(24) || at.devices.counts(d)) else { return Ok(false) };
        if (!crate::mutant(25) && old.link.is_base() && at.devices.counts(&old.base)) || s.link.n > self.solid(at.devices).saturating_add(RESET_STEP) {
            return Ok(false);
        }
        if !s.link.of_owner(at.server, at.owner) {
            return Err(Refused::BadLinks);
        }
        let above = self.held[i + 1..].iter().take_while(|h| !h.link.is_base()).count();
        for h in &mut self.held[i..=i + if crate::mutant(26) { 0 } else { above }] {
            h.base = device.clone();
        }
        (self.held[i].link, self.held[i].text) = (s.link.clone(), s.text.clone());
        Ok(true)
    }

    /// The next link, every signature read.
    fn take(&mut self, s: &Shown, at: &Root<'_>, now: i64, fell: &mut Fell) -> Option<()> {
        if !self.leads(&s.link, at.devices) {
            return None;
        }
        if !s.link.is_base() {
            let top = self.newest()?;
            let on_top = self.held.iter().rev().take_while(|h| !h.link.is_base()).count();
            if (!crate::mutant(27) && on_top >= MAX_LINKS) || !s.link.extends(at.server, &top.link) {
                return None;
            }
            let base = top.base.clone();
            self.push(s, base, now);
            return Some(());
        }
        let device = s.link.names_device().filter(|_| s.link.of_owner(at.server, at.owner))?;
        let top = self.newest().map_or(0, |h| h.link.n);
        if self.newest().is_some_and(|h| h.link.n >= s.link.n) {
            // Somebody showed the box links that the owner never had above him. Where they
            // branched off it cannot tell, so all goes down to the next link that is surely his.
            let sure = self.held.iter().rposition(|h| h.link.n < s.link.n && (crate::mutant(28) || (h.link.is_base() && at.devices.counts(&h.base))));
            self.held.truncate(sure.map_or(0, |i| i + 1));
            let from = self.newest().map_or(self.aged, |h| h.link.n);
            let from = if crate::mutant(29) { top - 1 } else { from };
            if !crate::mutant(30) {
                *fell = Some(fell.map_or(from, |f| f.min(from)));
            }
        }
        self.push(s, device, now);
        Some(())
    }
}

fn old(replaced_at: i64, now: i64) -> bool {
    replaced_at.saturating_add(LINK_DAYS * DAY) <= now
}

/// What anybody may show (D 2.1, rules 1 and 2): links that lead on from the held ones, whole
/// or not at all. What the box holds already is passed over, and so is what it forgot below an
/// owner's link that it can take.
fn take_links(held: &Chain, shown: &[Shown], at: &Root<'_>, now: i64) -> Result<Taken, Refused> {
    let mut chain = held.clone();
    let mut changed = chain.age(at.devices, now);
    let known = shown.iter().rposition(|s| chain.holds(&s.link)).map_or(0, |i| i + 1);
    let (below, tail) = shown.split_at(known);
    for s in below {
        changed |= chain.sign_over(s, at)?;
    }
    let mut fell = None;
    if !tail.is_empty() {
        let first = tail.iter().enumerate().position(|(i, s)| (i == 0 || s.link.is_base()) && chain.leads(&s.link, at.devices));
        for s in &tail[first.ok_or(Refused::BadLinks)?..] {
            chain.take(s, at, now, &mut fell).ok_or(Refused::BadLinks)?;
        }
        changed = true;
    }
    Ok(Taken { chain, fell, changed })
}

/// A whole chain from an owner's link on, every signature read. Whether the owner still counts
/// the devices behind it is not asked.
fn whole_chain(shown: &[Shown], server: &str, owner: &str, now: i64) -> Option<Chain> {
    let mut chain = Chain::default();
    for s in shown {
        if !crate::mutant(31) && s.link.n > FROZEN_FROM {
            return None;
        }
        let base = if s.link.is_base() {
            s.link.names_device().filter(|_| s.link.of_owner(server, owner))?
        } else {
            let top = chain.newest()?;
            s.link.extends(server, &top.link).then(|| top.base.clone())?
        };
        chain.push(s, base, now);
    }
    (!chain.held.is_empty()).then_some(chain)
}

/// What the box's owner brings (D 2.1, rule 3): any chain that is whole. His app sends the one
/// it knows with every change of the space, and it may be behind: a chain whose lock is held, or
/// that leads on from it, goes by the rules for everybody, and one the box is past changes
/// nothing. What is left replaces what nobody else could end.
fn replace_links(held: &Chain, shown: &[Shown], at: &Root<'_>, now: i64) -> Result<Taken, Refused> {
    let mut chain = whole_chain(shown, at.server, at.owner, now).ok_or(Refused::BadLinks)?;
    if let (false, Ok(t)) = (crate::mutant(32), take_links(held, shown, at, now)) {
        return Ok(t);
    }
    if chain.newest().is_some_and(|h| held.is_past(h.link.n, at.devices)) {
        return Ok(Taken { chain: held.clone(), fell: None, changed: false });
    }
    let below = shown[0].link.n.saturating_sub(1);
    if crate::mutant(33) || !shown.iter().any(|s| held.holds(&s.link)) {
        // Also where the server began its locks over at a lower number.
        return Ok(Taken { chain, fell: if crate::mutant(34) { None } else { Some(held.aged.min(below)) }, changed: true });
    }
    // Both chains go through one lock: what the box holds below the new one is honest.
    let mut all: Vec<Held> = held.held.iter().filter(|h| h.link.n <= below).cloned().collect();
    all.iter_mut().for_each(|h| h.replaced_at = h.replaced_at.or(Some(now)));
    all.append(&mut chain.held);
    Ok(Taken { chain: Chain { held: all, aged: held.aged }, fell: if crate::mutant(35) { None } else { Some(held.aged.max(below)) }, changed: true })
}

// ------------------------------------------------------------------ the owner's devices

/// The server owner's roster, and whom it counts.
struct Devices {
    roster: Roster,
    /// As the index has it: it is judged anew only when it changed.
    text: String,
    counted: Authority,
}

fn ms(s: i64) -> i64 {
    s.saturating_mul(1000)
}

/// A roster somebody shows, its statements checked. Judged by its numbers first, so junk costs
/// no more signatures than an honest one.
fn read_roster(text: &str, owner: &str, now: i64) -> Result<Roster, Refused> {
    let r: Roster = serde_json::from_str(text).map_err(|_| Refused::BadRoster)?;
    if (!crate::mutant(36) && r.master != owner) || (!crate::mutant(37) && !r.within_caps()) {
        return Err(Refused::BadRoster);
    }
    Ok(r.verified(ms(now)))
}

/// The first roster of a scope pins the recovery key, so it must have one.
fn first_roster(text: &str, owner: &str, now: i64) -> Result<Roster, Refused> {
    let r = read_roster(text, owner, now)?;
    if !crate::mutant(38) && (r.r_pub.is_empty() || r.recoveries.is_empty()) { Err(Refused::NoPhrase) } else { Ok(r) }
}

/// The held roster with what `text` adds; `None` = nothing that counts. The digest leaves out
/// what anybody with the master key can go on inventing, so that is nothing either.
fn merge_roster(held: &Roster, text: &str, now: i64) -> Result<Option<Roster>, Refused> {
    let shown = read_roster(text, &held.master, now)?;
    if !crate::mutant(39) && !shown.r_pub.is_empty() && shown.r_pub != held.r_pub {
        return Err(Refused::RecoveryKey);
    }
    let merged = held.merged(&shown);
    Ok((merged.digest() != held.digest()).then_some(merged))
}

// ------------------------------------------------------------------ one server

/// What the box knows of one server's rights: a copy of its index.
pub(crate) struct Scope {
    server: String,
    /// The server owner's master id.
    pub(crate) owner: String,
    devices: Arc<Devices>,
    chain: Chain,
    ends: Ends,
    /// Id and date of each order under the newest key ([`ScopeMark::orders`]).
    named: Vec<([u8; 32], i64)>,
    /// The mark over them, for one day.
    marked: Mutex<Option<(i64, [u8; 8])>>,
}

impl Scope {
    fn root(&self) -> Root<'_> {
        Root { server: &self.server, owner: &self.owner, devices: &self.devices.counted }
    }

    /// Number and change key of the newest lock.
    pub(crate) fn lock(&self) -> Option<(u64, [u8; 32])> {
        self.chain.newest().map(|h| (h.link.n, h.key))
    }

    /// Whether the server's owner counts this device of his now.
    pub(crate) fn owner_counts(&self, device: &str) -> bool {
        self.devices.counted.counts(device)
    }
}

/// What a request changes of a scope.
pub(crate) struct Change {
    chain: Chain,
    fell: Fell,
    roster: Option<Roster>,
}

/// What became of a `/lock`: what to write, and what to answer if not the state.
pub(crate) struct ShownLock {
    pub change: Option<Change>,
    pub refused: Option<Refused>,
}

/// The authority over servers that programs run.
pub(crate) struct ServerRights {
    /// A scope the index could not tell about stands here without its rights, and nobody gets in.
    scopes: RwLock<HashMap<String, Option<Arc<Scope>>>>,
    /// When each scope last took a roster from a stranger, and from a holder of a pass.
    merged_at: Mutex<HashMap<String, [i64; 2]>>,
    /// Whether the box takes `erase` and `restore` (`removal1`).
    pub(crate) removal: bool,
}

impl ServerRights {
    pub(crate) fn new(removal: bool) -> ServerRights {
        ServerRights { scopes: Default::default(), merged_at: Default::default(), removal }
    }

    fn get(&self, scope: &str) -> Option<Option<Arc<Scope>>> {
        self.scopes.read().unwrap_or_else(|e| e.into_inner()).get(scope).cloned()
    }

    /// The scope, or what to say where there is none, or none that could be read.
    pub(crate) fn scope(&self, scope: &str) -> Result<Arc<Scope>, Refused> {
        match self.get(scope) {
            Some(Some(s)) => Ok(s),
            Some(None) => Err(Refused::Other(500)),
            None => Err(Refused::Absent(Absent::NotFound)),
        }
    }

    fn unread(&self, scope: &str) -> bool {
        matches!(self.get(scope), Some(None))
    }

    /// Takes the turn for a roster that changes something.
    fn merge_turn(&self, scope: &str, member: bool, now: i64) -> bool {
        let mut all = self.merged_at.lock().unwrap_or_else(|e| e.into_inner());
        let last = &mut all.entry(scope.to_string()).or_insert([i64::MIN; 2])[usize::from(member && !crate::mutant(40))];
        // A clock set back does not close the door until it is where it was.
        let free = now < *last || now.saturating_sub(*last) >= MERGE_EVERY_S;
        if free {
            *last = now;
        }
        free
    }

    /// Every check of a `/lock`, and nothing changed. The roster comes first, since it says whose
    /// links count, and it is kept where the links are refused.
    pub(crate) fn show(&self, scope: &str, show: &ShowLock, member: bool, now: i64) -> Result<ShownLock, Refused> {
        let held = self.scope(scope)?;
        let roster = match &show.roster {
            Some(r) if r.text() != held.devices.text => merge_roster(&held.devices.roster, r.text(), now)?,
            _ => None,
        };
        if !crate::mutant(41) && roster.is_some() && !self.merge_turn(scope, member, now) {
            return Err(Refused::SlowDown);
        }
        let newer = roster.as_ref().map(Roster::authority);
        let mut root = held.root();
        if let Some(a) = &newer {
            root.devices = a;
        }
        let took = read_links(&show.links).and_then(|shown| take_links(&held.chain, &shown, &root, now));
        let (took, refused) = match took {
            Ok(t) => (t, None),
            Err(e) if crate::mutant(42) => return Err(e),
            Err(e) => (Taken { chain: held.chain.clone(), fell: None, changed: false }, Some(e)),
        };
        let change = (took.changed || roster.is_some()).then_some(Change { chain: took.chain, fell: took.fell, roster });
        Ok(ShownLock { change, refused })
    }

    /// What a `PUT /s` makes of the scope.
    fn put(&self, scope: &str, put: &PutScope, now: i64) -> Result<Change, Refused> {
        let shown = read_links(&put.links)?;
        let Some(held) = self.get(scope) else {
            let roster = first_roster(put.roster.text(), &put.owner, now)?;
            let chain = whole_chain(&shown, &put.server, &put.owner, now).ok_or(Refused::BadLinks)?;
            return Ok(Change { chain, fell: None, roster: Some(roster) });
        };
        // What it holds cannot be read, so nothing can be judged against it.
        let held = held.ok_or(Refused::Other(500))?;
        if held.owner != put.owner {
            return Err(Refused::BadLinks);
        }
        let roster = merge_roster(&held.devices.roster, put.roster.text(), now)?.unwrap_or_else(|| held.devices.roster.clone());
        let devices = roster.authority();
        let t = replace_links(&held.chain, &shown, &Root { devices: &devices, ..held.root() }, now)?;
        Ok(Change { chain: t.chain, fell: t.fell, roster: Some(roster) })
    }

    /// Links whose time is over, for the housekeeping.
    fn aged(&self, scope: &str, now: i64) -> Option<Change> {
        let held = self.scope(scope).ok()?;
        let mut chain = held.chain.clone();
        chain.age(&held.devices.counted, now).then_some(Change { chain, fell: None, roster: None })
    }

    fn read(&self, db: &Connection, scope: &str) -> Result<Option<Scope>, StoreErr> {
        let h = scope_key(scope).ok_or(StoreErr::NoScope)?;
        let row: Option<(String, String, String, i64)> = db
            .query_row("SELECT server, owner, roster, aged FROM scopes WHERE h = ?1 AND closing = 0", [h.as_slice()], |r| {
                Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?))
            })
            .optional()?;
        let Some((server, owner, text, aged)) = row else { return Ok(None) };
        let bad = || StoreErr::Db("a server's rights".into());
        let devices = match self.get(scope).flatten() {
            Some(s) if s.devices.text == text && s.owner == owner => s.devices.clone(),
            _ => {
                let roster: Roster = serde_json::from_str(&text).map_err(|_| bad())?;
                let roster = roster.reverified();
                if roster.master != owner || roster.r_pub.is_empty() {
                    return Err(bad());
                }
                Arc::new(Devices { counted: roster.authority(), roster, text })
            }
        };
        let mut q = db.prepare("SELECT link, base_device, replaced_at FROM links WHERE h = ?1 ORDER BY n")?;
        let rows = q.query_map([h.as_slice()], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?, r.get::<_, Option<i64>>(2)?)))?;
        let mut held = Vec::new();
        for row in rows {
            let (text, base, replaced_at) = row?;
            let Shown { link, text, key } = read_link(&text).ok_or_else(bad)?;
            held.push(Held { link, text, key, base, replaced_at });
        }
        let newest = held.last().ok_or_else(bad)?.key;
        Ok(Some(Scope {
            server,
            owner,
            devices,
            chain: Chain { held, aged: aged as u64 },
            ends: Ends::read(db, &h)?,
            named: orders::under_key(db, &h, &newest)?,
            marked: Mutex::new(None),
        }))
    }
}

/// Writes a change, in the caller's transaction.
fn write(tx: &Connection, h: &[u8; 32], c: &Change) -> Result<(), StoreErr> {
    tx.execute("DELETE FROM links WHERE h = ?1", [h.as_slice()])?;
    for l in &c.chain.held {
        tx.execute(
            "INSERT INTO links(h, n, link, base_device, replaced_at) VALUES(?1, ?2, ?3, ?4, ?5)",
            params![h.as_slice(), l.link.n as i64, l.text, l.base, l.replaced_at],
        )?;
    }
    tx.execute("UPDATE scopes SET aged = ?2 WHERE h = ?1", params![h.as_slice(), c.chain.aged as i64])?;
    if let Some(r) = &c.roster {
        let text = serde_json::to_string(r).map_err(|_| StoreErr::Db("roster".into()))?;
        tx.execute("UPDATE scopes SET roster = ?2 WHERE h = ?1", params![h.as_slice(), text])?;
    }
    if let Some(from) = c.fell {
        orders::fell(tx, h, from, |n, key| !crate::mutant(44) && c.chain.at(n).is_some_and(|i| c.chain.held[i].key == *key))?;
        // The people he invented under those locks use up nobody's day.
if !crate::mutant(45) {
        forget_people(tx, h)?;
}

    }
    Ok(())
}

impl ServerAuthority for ServerRights {
    fn judge(&self, scope: &str, node_key: &[u8; 32], req: &HbpRequest<'_>, _what: For, now_s: i64) -> Result<Pass2, PassNo> {
        let held = self.scope(scope).ok();
        let pass = judge_pass(req, node_key, scope, Class::Member, now_s, |n| held.as_ref()?.chain.key(n, now_s))?;
        let held = held.ok_or(PassNo::UnknownLock)?;
        if !crate::mutant(43) {
            held.ends.judge(&pass)?;
        }
        Ok(pass)
    }

    fn admit(&self, scope: &str, put: &PutScope, now_s: i64) -> Result<(), Refused> {
        self.put(scope, put, now_s).map(|_| ())
    }

    /// Judges once more what [`ServerRights::admit`] let through, which costs the box's owner's
    /// rare request a few milliseconds and nobody a word about it.
    fn install(&self, tx: &Connection, scope: &str, put: &PutScope, now_s: i64) -> Result<(), StoreErr> {
        let h = scope_key(scope).ok_or(StoreErr::NoScope)?;
        let change = self.put(scope, put, now_s).map_err(|_| StoreErr::NoScope)?;
        write(tx, &h, &change)
    }

    fn load(&self, db: &Connection, scope: &str) -> Result<(), StoreErr> {
        let read = self.read(db, scope);
        let mut all = self.scopes.write().unwrap_or_else(|e| e.into_inner());
        match read {
            Ok(Some(s)) => all.insert(scope.to_string(), Some(Arc::new(s))),
            Ok(None) => {
                self.merged_at.lock().unwrap_or_else(|e| e.into_inner()).remove(scope);
                all.remove(scope)
            }
            Err(e) => {
                all.insert(scope.to_string(), None);
                return Err(e);
            }
        };
        Ok(())
    }

    fn mark(&self, scope: &str, now_s: i64) -> Option<ScopeMark> {
        let s = self.scope(scope).ok()?;
        let top = &s.chain.newest()?.link;
        let mut link = [0; 8];
        link.copy_from_slice(&top.hash()[..8]);
        let (day, mut marked) = (now_s.div_euclid(DAY), s.marked.lock().unwrap_or_else(|e| e.into_inner()));
        let orders = match *marked {
            Some((d, mark)) if d == day => mark,
            _ => orders_mark(&s.named, ms(now_s)),
        };
        *marked = Some((day, orders));
        Some(ScopeMark { ln: top.n, link, orders })
    }

    fn rights(&self) -> Option<&ServerRights> {
        Some(self)
    }
}

// ------------------------------------------------------------------ /s/<h>/lock

/// `POST /s/<h>/lock`, from anybody: links that lead on from the held ones, a newer roster of
/// the server's owner, or both.
pub(crate) async fn lock(State(node): State<Shared>, Path(h): Path<String>, ctx: Ctx, req: Request) -> Response {
    match lock_as(&node, &h, &ctx, req).await {
        Ok(r) | Err(r) => r,
    }
}

async fn lock_as(node: &Shared, h: &str, ctx: &Ctx, req: Request) -> Result<Response, Response> {
    let (scope, key) = route(node, h)?;
    let (raw, member) = shown_body(node, ctx, req, &scope, MAX_LOCK_WIRE).await?;
    let show = ShowLock::parse(&raw).map_err(|e| refused(node, no(e.into())))?;
    // Judged and written in one turn, which goes along with the write.
    let turn = turn_of(node, &key).await?;
    let now = (node.clock)() as i64;
    let (n, name) = (node.clone(), scope.clone());
    let judged = off_the_loop(move || rights(&n).map(|r| r.show(&name, &show, member, now))).await?;
    let ShownLock { change, refused: why } = judged?.map_err(|e| refused(node, no(e)))?;
    match change {
        Some(change) => {
            write_change(node, &scope, key, change, turn).await?;
            if crate::mutant(48) {
                fall_some(node, key).await.map_err(|e| store_err(&e))?;
            }
        }
        None => drop(turn),
    }
    if let Some(e) = why {
        return Err(refused(node, no(e)));
    }
    let mark = rights(node)?.mark(&scope, now).ok_or_else(|| no(Refused::Absent(Absent::NotFound)))?;
    Ok(raw_json(StatusCode::OK, mark.answer()))
}

/// Signatures by the hundred are checked where nobody waits for the thread.
pub(crate) async fn off_the_loop<T: Send + 'static>(f: impl FnOnce() -> T + Send + 'static) -> Result<T, Response> {
    tokio::task::spawn_blocking(f).await.map_err(|_| no(Refused::Other(500)))
}

async fn write_change(node: &Shared, scope: &str, key: [u8; 32], change: Change, turn: OwnedSemaphorePermit) -> Result<(), Response> {
    let (n, scope) = (node.clone(), scope.to_string());
    let done = db(node, move |s| {
        let _turn = turn;
        let at = n.servers.as_deref().ok_or(StoreErr::NoScope)?;
        // The operator's command may have ended it since the links were judged.
        if !crate::mutant(46) && !s.has_scope(&key)? {
            return Err(StoreErr::NoScope);
        }
        s.change(|tx| write(tx, &key, &change))?;
        at.load(s.index(), &scope)?;
        if !crate::mutant(47) && change.fell.is_some() {
            go_on_falling(&n, key);
        }
        Ok(())
    });
    done.await.map_err(|e| refused(node, store_err(&e)))
}

/// A turn's worth of taking away what false keys signed; `true` = there may be more. The caller
/// has the server's turn. Since the commit that took the links none of it ends a pass, closes a
/// post or takes a file away (`STANDS` in `orders.rs`, `Store::removed`, `Store::erase_step`),
/// also after a restart, and with the last of them what they had closed comes back.
async fn fall_some(node: &Shared, key: [u8; 32]) -> Result<bool, StoreErr> {
    for _ in 0..FALL_STEPS {
        if !db(node, move |s| orders::fall_step(s, &key)).await? {
            return Ok(false);
        }
    }
    Ok(true)
}

/// Takes all of it away, turn by turn, so that links, letters and the box's owner get theirs in
/// between.
async fn let_fall(node: &Shared, key: [u8; 32]) -> Result<(), StoreErr> {
    loop {
        let _turn = node.server_turns.take(&key).await;
        if !fall_some(node, key).await? {
            return Ok(());
        }
    }
}

/// The same behind the request that took the links. What a stop of the box leaves is the
/// housekeeping's.
pub(crate) fn go_on_falling(node: &Shared, key: [u8; 32]) {
    let node = node.clone();
    tokio::spawn(async move {
        if let Err(e) = let_fall(&node, key).await {
            crate::info!("what a false key signed could not be taken away yet: {}", e.describe());
        }
    });
}

/// A server's turn for new letters: with none of a false key left, or one under a key that came
/// back would go with the old ones, and a post would be judged by letters that hold no more.
pub(crate) async fn settled_turn(node: &Shared, key: [u8; 32]) -> Result<OwnedSemaphorePermit, Response> {
    let begun = Instant::now();
    loop {
        let turn = turn_of(node, &key).await?;
        if crate::mutant(49) || !fall_some(node, key).await.map_err(|e| store_err(&e))? {
            return Ok(turn);
        }
        drop(turn);
        if begun.elapsed() >= FALL_WAIT {
            return Err(refused(node, no(Refused::Busy { retry_s: BUSY_S })));
        }
    }
}

/// The housekeeping: servers that could not be read are tried again, links grow old, and what a
/// stop left of false keys goes.
pub(crate) async fn tidy(node: &Shared) -> Result<(), StoreErr> {
    if rights(node).is_err() {
        return Ok(());
    }
    let all = db(node, |s| s.scopes()).await?;
    for h in &all {
        let (h, turn) = (*h, node.server_turns.take(h).await);
        let (n, now) = (node.clone(), (node.clock)() as i64);
        let done = db(node, move |s| {
            let _turn = turn;
            let (Some(at), name) = (rights_of(&n), scope_name(&h)) else { return Ok(()) };
            if !crate::mutant(50) && at.unread(&name) {
                return at.load(s.index(), &name);
            }
            let Some(change) = at.aged(&name, now).filter(|_| !crate::mutant(51)).filter(|_| s.has_scope(&h).unwrap_or(false)) else { return Ok(()) };
            s.change(|tx| write(tx, &h, &change))?;
            at.load(s.index(), &name)
        });
        if let Err(e) = done.await {
            crate::info!("one server could not be looked after: {}", e.describe());
        }
    }
    // Last, for it can take minutes, and it keeps no other server waiting for the above.
    for h in all.into_iter().filter(|_| !crate::mutant(52)) {
        if let Err(e) = let_fall(node, h).await {
            crate::info!("what a false key signed could not be taken away yet: {}", e.describe());
        }
    }
    Ok(())
}

pub(crate) fn rights_of(node: &Node) -> Option<&ServerRights> {
    node.servers.as_deref()?.rights()
}

/// What a test wants to know that no answer says.
#[cfg(test)]
impl ServerRights {
    /// The number and the base's device of each link held, and the highest that grew old.
    pub(crate) fn links(&self, scope: &str) -> (Vec<(u64, String)>, u64) {
        let s = self.scope(scope).unwrap();
        (s.chain.held.iter().map(|h| (h.link.n, h.base.clone())).collect(), s.chain.aged)
    }

    pub(crate) fn solid(&self, scope: &str) -> u64 {
        let s = self.scope(scope).unwrap();
        s.chain.solid(&s.devices.counted)
    }
}

/// The first link stays: it is what the owner's next one is measured by when the others prove to
/// be a thief's.
#[cfg(test)]
#[test]
fn so_many_links_are_held_and_the_first_of_them_stays() {
    let shown = |n: u64| {
        let link = Link { n, door: String::new(), change: String::new(), sig: String::new(), owner: Some(String::new()), nonce: None, dev: None };
        Shown { link, text: String::new(), key: [0; 32] }
    };
    let mut chain = Chain::default();
    for n in 1..=MAX_HELD as u64 + 3 {
        chain.push(&shown(n), "phone".into(), 0);
    }
    assert_eq!((chain.held.len(), chain.held[0].link.n, chain.held[1].link.n, chain.aged), (1024, 1, 5, 0));
}

/// A chain's verdict by itself, for the vector that `join_lock.rs` and the relay pin.
#[cfg(test)]
pub(crate) fn chain_is_whole(server: &str, owner: &str, links: &[String]) -> bool {
    let shown: Option<Vec<Shown>> = links.iter().map(|l| read_link(l)).collect();
    shown.is_some_and(|s| whole_chain(&s, server, owner, 0).is_some())
}
