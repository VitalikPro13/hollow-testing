//! Our pass for a server's storage boxes (`pool_wire::Pass2`): asked of a staff device on
//! screen, which answers by itself, and given to other members where we are staff.
//!
//! A pass is asked for only while something waits that an allowed box would take
//! ([`want`]), so nobody tells staff of a file he keeps from every box.

use std::collections::HashMap;

use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use super::hbp_client::BoxNo;
use super::join_lock::{self, LockLink};
use super::pool_wire::{self, Class, Pass2};
use super::server_nodes::{admits, due, list, tell, tip, with_book, Around};
use super::types::{now_ms, HavenMessage};
use crate::crdt::member_right::member_right;
use crate::crdt::server_state::ServerState;
use crate::identity::native_identity::NativeKeypair;
use crate::storage::messages::server_boxes::PassRow;
use crate::storage::MessageStore;

const MINUTE: i64 = 60_000;
/// One staff device is asked, and one member's device is answered, this often at most.
const EVERY: i64 = 60 * MINUTE;
/// How long the next staff device waits for the answer of the one asked before it.
const PATIENCE: i64 = MINUTE;
/// How old an ask may be, by the asker's clock, when it is answered.
const ASK_GOOD_FOR: i64 = 10 * MINUTE;
/// A file that waits says so again within this time, or nobody wants a pass any more.
const WANTED_FOR: i64 = 60 * MINUTE;
/// A box that ended this device's rights is left alone so long: staff may put it right.
const ENDED_FOR: i64 = 24 * 60 * MINUTE;

struct Open {
    to: String,
    nonce: u64,
    at: i64,
}

#[derive(Default)]
pub(crate) struct Book {
    /// Server -> when somebody last wanted a pass for it.
    wanted: HashMap<String, i64>,
    /// The one ask under way per server.
    open: HashMap<String, Open>,
    /// (server, staff device) -> when we asked it.
    asked: HashMap<(String, String), i64>,
    /// (server, member's device) -> when we gave it one.
    given: HashMap<(String, String), i64>,
}

impl Book {
    #[cfg(test)]
    pub(super) fn age_for_test(&mut self, ms: i64) {
        self.wanted.values_mut().chain(self.asked.values_mut()).chain(self.given.values_mut()).for_each(|at| *at -= ms);
        self.open.values_mut().for_each(|o| o.at -= ms);
    }
}

/// Something of ours waits that a box this person allows in `server` would take. Say it
/// again as long as it waits; the next tick asks if we hold no good pass.
#[allow(dead_code)] // for track C3
pub(crate) fn want(device: &str, server: &str) {
    with_book(device, |b| b.passes.wanted.insert(server.to_owned(), now_ms()));
}

/// This device's pass for `server` while it is good, by our own clock.
pub(crate) fn usable(store: &MessageStore, server: &str, device: &str) -> Option<Pass2> {
    let row = store.pool_pass(server, device).ok()??;
    let p = Pass2::parse(&row.pass, Class::Member).ok()?;
    (p.sub == device && Some(&p.scope) == pool_wire::server_scope(server).as_ref() && p.exp > now_ms() / 1000).then_some(p)
}

/// What a box's refusal asks of the one who showed the pass.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum After {
    /// Show the box the links we hold; if it says the same again, the pass is of no use:
    /// [`drop_pass`].
    ShowLinks,
    /// The pass is gone and another is asked for, of another staff device if there is one.
    NewPass,
    /// No pass helps this device at this box: leave it alone, and say so on the page.
    LeaveBox,
    /// Nothing to do with the pass.
    Keep,
}

/// What `no`, the answer of the box with the key `node_key` (64 hex), means for our pass.
#[allow(dead_code)] // for tracks C3 and C4a
pub(crate) fn heard(store: &MessageStore, server: &str, device: &str, node_key: &str, no: &BoxNo) -> After {
    match no {
        BoxNo::UnknownLock => After::ShowLinks,
        no if no.wants_new_pass() => {
            drop_pass(store, server, device);
            After::NewPass
        }
        BoxNo::DeviceEnded => {
            let _ = store.save_setting(&ended_key(server, device, node_key), &now_ms().to_string());
            After::LeaveBox
        }
        _ => After::Keep,
    }
}

/// Our pass is of no use; the next tick asks for another.
#[allow(dead_code)] // for tracks C3 and C4a
pub(crate) fn drop_pass(store: &MessageStore, server: &str, device: &str) {
    if store.pool_pass_drop(server, device).is_ok() {
        want(device, server);
    }
}

/// Whether this box said within the last day that this device's rights ended.
#[allow(dead_code)] // for tracks C3 and U1
pub(crate) fn device_ended(store: &MessageStore, server: &str, device: &str, node_key: &str) -> bool {
    let at = store.load_setting(&ended_key(server, device, node_key)).ok().flatten().and_then(|v| v.parse::<i64>().ok());
    at.is_some_and(|at| (0..ENDED_FOR).contains(&(now_ms() - at)))
}

fn ended_key(server: &str, device: &str, node_key: &str) -> String {
    format!("box_device_ended:{server}:{device}:{node_key}")
}

/// The newest lock with its change key, where this device holds both and the relay shows no
/// newer one: a staff device that missed a kick would sign for the one who was kicked.
pub(super) fn newest_change(state: &ServerState, server: &str, me: &str, device: &NativeKeypair, shown: Option<&LockLink>) -> Option<(u64, Zeroizing<[u8; 32]>)> {
    if !list::lock_is_current(state, shown) || !member_right(state, me, 0)?.staff {
        return None;
    }
    let link = state.join_lock.chain().last()?.clone();
    let key = join_lock::grant_key(me, &device.peer_id());
    let secret = state.join_lock.grants_for(&link.change, &key).into_iter().find_map(|g| join_lock::open_grant(server, &link.change, &key, device, g))?;
    Some((link.n, secret))
}

/// A pass for `device` of the member `master`; `None` where we may or can not give one.
fn mint(around: &Around<'_>, server: &str, master: &str, device: &str) -> Option<Pass2> {
    let state = around.server_states.get(server)?;
    let (ln, change) = newest_change(state, server, around.local_master, around.device, tip(&around.device.peer_id(), server).as_ref())?;
    mint_under(state, server, ln, &NativeKeypair::from_secret_bytes(&change), master, device)
}

/// A staff device's own pass under the newest lock, kept for its other requests too.
pub(super) fn of_staff(store: &MessageStore, state: &ServerState, server: &str, ln: u64, change: &NativeKeypair, master: &str, device: &str) -> Option<Pass2> {
    let good = |p: &Pass2| p.ln == ln && now_ms() / 1000 - p.iat < pool_wire::PASS2_RENEW_S;
    if let Some(held) = usable(store, server, device).filter(good) {
        return Some(held);
    }
    let p = mint_under(state, server, ln, change, master, device)?;
    keep(store, server, device, &p);
    Some(p)
}

fn mint_under(state: &ServerState, server: &str, ln: u64, change: &NativeKeypair, master: &str, device: &str) -> Option<Pass2> {
    let right = member_right(state, master, 0)?;
    let iat = now_ms() / 1000;
    let since = i64::try_from(right.since_ms / 1000).ok()?;
    let (scope, who) = (pool_wire::server_scope(server)?, pool_wire::who(server, master)?);
    Pass2::mint(change, ln, &scope, who, device, Class::Member, since, iat, iat + pool_wire::PASS2_LIFE_S)
}

/// A member's device asks for a pass. `sealed_ms` = when it asked. Silence is the answer to
/// whoever gets none: the reasons are ours.
pub(super) async fn on_ask(around: &Around<'_>, from: &str, server: &str, nonce: u64, sealed_ms: i64) {
    let now = now_ms();
    if super::ws_client::backgrounded() || now - sealed_ms > ASK_GOOD_FOR {
        return;
    }
    // Never for a bare master key, a revoked device or one its roster does not count: who
    // brings a message is only its sealer.
    let Some(master) = super::door_room::speaks_for(from) else { return };
    let Some(store) = around.store() else { return };
    if !super::node_offer::counted_for(&store, &master, from) {
        return;
    }
    let me = around.device.peer_id();
    let Some(pass) = mint(around, server, &master, from) else { return };
    if with_book(&me, |b| due(&mut b.passes.given, (server.to_owned(), from.to_owned()), now, EVERY)) {
        tell(around, from, &HavenMessage::StoragePassGrant { server: server.to_owned(), nonce, pass: pass.encode() });
    }
}

/// A pass, taken only as the answer to an ask of ours that is still open.
pub(super) async fn on_grant(around: &Around<'_>, from: &str, server: &str, nonce: u64, pass: &str) {
    let me = around.device.peer_id();
    let asked = with_book(&me, |b| b.passes.open.get(server).is_some_and(|o| o.to == from && o.nonce == nonce && now_ms() - o.at < EVERY));
    let (true, Some(state)) = (asked, around.server_states.get(server)) else { return };
    let Ok(p) = Pass2::parse(pass, Class::Member) else { return };
    if !for_us(state, server, around.local_master, &me, &p) {
        hollow_log!("[HOLLOW-SECURITY] {from} answered our ask for a storage pass with one that is not ours");
        return;
    }
    if let Some(store) = around.store() {
        keep(&store, server, &me, &p);
    }
}

/// Whether `p` lets this device of ours into `server`, as far as we can tell. Under a lock
/// newer than ours the box judges alone: whoever gave it just moved the lock, and would not
/// give another for an hour.
fn for_us(state: &ServerState, server: &str, master: &str, device: &str, p: &Pass2) -> bool {
    let chain = state.join_lock.chain();
    let newest = chain.last().map_or(0, |l| l.n);
    let signed = p.ln > newest || chain.iter().find(|l| l.n == p.ln).and_then(|l| pool_wire::change_key(&l.change)).is_some_and(|k| p.signed_by(&k));
    p.sub == device
        && Some(&p.scope) == pool_wire::server_scope(server).as_ref()
        && Some(p.who) == pool_wire::who(server, master)
        && p.exp > now_ms() / 1000
        && signed
}

fn keep(store: &MessageStore, server: &str, device: &str, p: &Pass2) {
    let row = PassRow { pass: p.encode(), ln: p.ln, exp_s: p.exp };
    match store.pool_pass_set(server, device, &row, now_ms()) {
        Ok(()) => with_book(device, |b| {
            b.passes.open.remove(server);
            b.passes.wanted.remove(server);
        }),
        Err(why) => hollow_log!("[HOLLOW-STORAGE] a storage pass was not kept: {why}"),
    }
}

/// The timer's part: one ask at a time per server, to the next staff device online.
pub(super) fn tick(around: &Around<'_>) {
    let (me, now) = (around.device.peer_id(), now_ms());
    let wanted: Vec<String> = with_book(&me, |b| {
        b.passes.wanted.retain(|_, at| now - *at < WANTED_FOR);
        b.passes.wanted.keys().cloned().collect()
    });
    if wanted.is_empty() {
        return;
    }
    let Some(store) = around.store() else { return };
    for server in wanted {
        let held = usable(&store, &server, &me);
        if held.is_some_and(|p| now / 1000 - p.iat < pool_wire::PASS2_RENEW_S) {
            with_book(&me, |b| b.passes.wanted.remove(&server));
            continue;
        }
        if with_book(&me, |b| b.passes.open.get(&server).is_some_and(|o| now - o.at < PATIENCE)) {
            continue;
        }
        // Staff needs nobody: the same key is in our own hand.
        if let Some(p) = mint(around, &server, around.local_master, &me) {
            keep(&store, &server, &me, &p);
            continue;
        }
        ask(around, &server, now);
    }
}

fn ask(around: &Around<'_>, server: &str, now: i64) {
    let me = around.device.peer_id();
    let Some(state) = around.server_states.get(server) else { return };
    let mut staff: Vec<&String> = around
        .ws_room_peers
        .get(server)
        .into_iter()
        .flatten()
        .filter(|d| **d != me && admits(around.server_states, server, d))
        .filter(|d| super::door_room::speaks_for(d).and_then(|m| member_right(state, &m, 0)).is_some_and(|r| r.staff))
        .collect();
    // Not everybody's first ask to the same device.
    staff.sort_by_key(|d| <[u8; 32]>::from(Sha256::digest(format!("{me}{d}"))));
    let Some(to) = staff.into_iter().find(|d| with_book(&me, |b| due(&mut b.passes.asked, (server.to_owned(), (*d).clone()), now, EVERY))) else { return };
    let mut n = [0u8; 8];
    if getrandom::fill(&mut n).is_err() {
        return;
    }
    let nonce = u64::from_le_bytes(n);
    with_book(&me, |b| b.passes.open.insert(server.to_owned(), Open { to: to.clone(), nonce, at: now }));
    tell(around, to, &HavenMessage::StoragePassAsk { server: server.to_owned(), nonce });
}
