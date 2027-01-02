//! Whose storage box this app talks to. Whoever runs a box sees the internet address of
//! everybody who connects, so the yes belongs to (server, person who runs the box), never
//! to "storage in this server".
//!
//! [`box_allowed`] is asked before every request and, while a body runs, about twice a
//! second: it reads memory alone and never waits for the store or the event loop.
//! [`look`] brings that memory up to date off the loop, and every request awaits one first,
//! so an ended friendship, a "Don't use" or a box that left the list stops the next request
//! at once and a body under way within about a second. A block is read live.
//!
//! What was not read, or cannot be read again, is no yes, and no "no" of this person either
//! ([`Allowed::NotKnown`]). Only a running node of this process is known here ([`open`]);
//! the push fetch never opens one, so it reaches no box.

use std::collections::HashMap;
use std::sync::{Mutex, OnceLock, PoisonError};
use std::time::{Duration, Instant};

use tokio::sync::mpsc;

use super::age_gate::{self, Platform};
use super::ice_privacy;
use super::node_offer::{self, NodeAddr};
use super::pool_wire::{Statement, StatementBody};
use super::types::NetworkEvent;
use crate::storage::messages::server_boxes::{BoxAnswer, EVERYBODY};
use crate::storage::MessageStore;

/// A verdict older than this is read again in the background.
pub(crate) const LOOK_AGAIN: Duration = Duration::from_secs(1);
/// And one the store did not answer again for this long says nothing any more. A reading
/// that failed says nothing at once.
const GOOD_FOR: Duration = Duration::from_secs(10);
/// Boxes remembered; the one read longest ago goes first and is simply read again.
const BOOK_CAP: usize = 256;

/// Undo proofs: `HOLLOW_MUT=n` switches rule n off.
pub(crate) fn mutant(n: u32) -> bool {
    static M: OnceLock<u32> = OnceLock::new();
    *M.get_or_init(|| std::env::var("HOLLOW_MUT").ok().and_then(|v| v.parse().ok()).unwrap_or(0)) == n
}

/// `sql` without the line of a rule that is off.
pub(crate) fn sql_without(sql: &str, lines: &[(u32, &str)]) -> String {
    lines.iter().filter(|(n, _)| mutant(*n)).fold(sql.to_owned(), |s, (_, line)| {
        assert!(s.contains(line), "no such line");
        s.replace(line, "")
    })
}

/// The answer about one box. Ordered: where several are asked, the strictest counts.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum Allowed {
    Yes,
    /// This device could not say. Nothing goes to the box now and nothing else changes: the
    /// same question in a minute can be a yes, so no file moves on and no row its state.
    NotKnown,
    /// The person's word, or how things stand.
    No,
}

/// What the store says about one box. Every field is a question of its own, so that the
/// table of answers stands in one place ([`decide`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Facts {
    /// It is this person's own box, at this address ([`ours`]). Our master key under a
    /// statement is not enough: a removed device holds it too.
    pub own: bool,
    /// Somebody else's box, in this device's list of a server that still stands, retired or
    /// not.
    pub listed: bool,
    /// The age gate hides the server on this device.
    pub hidden: bool,
    pub blocked: bool,
    /// "Don't use" for this person here.
    pub no: bool,
    /// A yes to this person here.
    pub yes: bool,
    /// "Allow all boxes in this server".
    pub all: bool,
    /// The verdict calls use (`ice_privacy::relay_only`): whether he may not see our address.
    pub relay_only: bool,
}

/// The one table. A no to a person stands before a yes to everybody, and a yes to him
/// before the switches for calls. Our own box needs no list: our app makes the server's
/// space on it first and takes it away after the box has left.
pub(crate) fn decide(f: &Facts) -> bool {
    if (f.blocked && !crate::node::box_allowed::mutant(1)) || (f.hidden && !crate::node::box_allowed::mutant(2)) || (f.no && !crate::node::box_allowed::mutant(3)) {
        return false;
    }
    (f.own && !crate::node::box_allowed::mutant(4)) || ((f.listed || crate::node::box_allowed::mutant(5)) && ((f.yes && !crate::node::box_allowed::mutant(6)) || (f.all && !crate::node::box_allowed::mutant(7)) || !f.relay_only || crate::node::box_allowed::mutant(8)))
}

/// One running node of this process.
#[derive(Clone)]
struct Node {
    master: String,
    db_path: String,
    db_pass: String,
    /// Closes some time after the node has ended: who passes its events on holds it until the
    /// next one. Until then the store is still read anew, so a yes stays this person's.
    events: mpsc::WeakSender<NetworkEvent>,
    runtime: tokio::runtime::Handle,
}

impl Node {
    fn runs(&self) -> bool {
        crate::node::box_allowed::mutant(14) || self.events.upgrade().is_some_and(|tx| !tx.is_closed())
    }
}

/// (our device, server, person who runs the box, the box's key, its address).
type Key = (String, String, String, String, String);

fn key_of(device: String, server: &str, by: &str, addr: &NodeAddr) -> Key {
    (device, server.to_owned(), by.to_owned(), addr.key.clone(), addr.endpoint.clone())
}

struct Seen {
    facts: Option<Facts>,
    /// When the reading began: a change after that may be missing.
    began: Instant,
    /// A reading runs in the background.
    looking: bool,
}

#[derive(Default)]
struct Book {
    /// By device. One in the app; the harness runs several nodes in a process.
    nodes: HashMap<String, Node>,
    seen: HashMap<Key, Seen>,
}

fn book() -> std::sync::MutexGuard<'static, Book> {
    static BOOK: OnceLock<Mutex<Book>> = OnceLock::new();
    BOOK.get_or_init(Default::default).lock().unwrap_or_else(PoisonError::into_inner)
}

/// The event loop's timer: this node runs, and its boxes are judged by its store. Costs
/// nothing once it is known.
pub(crate) fn open(device: &str, local_master: &str, events: &mpsc::Sender<NetworkEvent>, db_path: &str, db_passphrase: &str) {
    let Ok(runtime) = tokio::runtime::Handle::try_current() else { return };
    let mut b = book();
    if b.nodes.get(device).is_some_and(|n| n.master == local_master && n.db_path == db_path && n.events.upgrade().is_some_and(|tx| tx.same_channel(events))) {
        return;
    }
    b.seen.retain(|k, _| k.0 != device);
    let node = Node {
        master: local_master.to_owned(),
        db_path: db_path.to_owned(),
        db_pass: db_passphrase.to_owned(),
        events: events.downgrade(),
        runtime,
    };
    b.nodes.insert(device.to_owned(), node);
}

/// Our running nodes of `me`; those seen to have ended are dropped.
fn nodes_of(b: &mut Book, me: &str) -> Vec<(String, Node)> {
    b.nodes.retain(|_, n| n.runs());
    b.nodes.iter().filter(|(_, n)| n.master == me).map(|(d, n)| (d.clone(), n.clone())).collect()
}

/// Whether this app may talk to `by`'s box at `addr` in `server` now. `me` = our master.
/// Where several nodes of one identity share a process (tests), all of them have to agree.
pub(crate) fn box_allowed(me: &str, server: &str, by: &str, addr: &NodeAddr) -> Allowed {
    // Live, without waiting: while somebody writes the list, the last reading stands.
    if super::blocklist::holds_now(by) == Some(true) && !crate::node::box_allowed::mutant(10) {
        return Allowed::No;
    }
    let mut again = Vec::new();
    let mut said = None;
    {
        let mut b = book();
        for (device, node) in nodes_of(&mut b, me) {
            let key = key_of(device, server, by, addr);
            let Some(seen) = b.seen.get_mut(&key) else {
                said = said.max(Some(if crate::node::box_allowed::mutant(12) { Allowed::Yes } else { Allowed::NotKnown }));
                continue;
            };
            let age = seen.began.elapsed();
            if age >= LOOK_AGAIN && !seen.looking && !crate::node::box_allowed::mutant(11) {
                seen.looking = true;
                again.push((key, node));
            }
            said = said.max(Some(match seen.facts.filter(|_| age < GOOD_FOR || crate::node::box_allowed::mutant(9)) {
                None if crate::node::box_allowed::mutant(15) => Allowed::No,
                None => Allowed::NotKnown,
                Some(f) if decide(&f) => Allowed::Yes,
                Some(_) => Allowed::No,
            }));
        }
    }
    for (key, node) in again {
        let platform = Platform::current();
        let runtime = node.runtime.clone();
        drop(runtime.spawn_blocking(move || read(&key, &node, platform)));
    }
    said.unwrap_or(if crate::node::box_allowed::mutant(13) { Allowed::No } else { Allowed::NotKnown })
}

/// Reads the verdict afresh unless one no older than `max_age` is held. Every request waits
/// for one of its own, so nothing that changed before it is missed.
pub(crate) async fn look(me: &str, server: &str, by: &str, addr: &NodeAddr, max_age: Duration) {
    let platform = Platform::current();
    let due: Vec<(Key, Node)> = {
        let mut b = book();
        nodes_of(&mut b, me)
            .into_iter()
            .map(|(device, node)| (key_of(device, server, by, addr), node))
            .filter(|(key, _)| b.seen.get(key).is_none_or(|s| s.facts.is_none() || s.began.elapsed() >= max_age))
            .collect()
    };
    for (key, node) in due {
        let _ = tokio::task::spawn_blocking(move || read(&key, &node, platform)).await;
    }
}

fn read(key: &Key, node: &Node, platform: Platform) {
    let began = Instant::now();
    let (_, server, by, node_key, endpoint) = key;
    let addr = NodeAddr { key: node_key.clone(), endpoint: endpoint.clone() };
    // A lease on a wiped store would make an empty one.
    let store = (super::media_budget::store_alive(&node.db_path) || crate::node::box_allowed::mutant(28)).then(|| MessageStore::lease(&node.db_path, &node.db_pass).ok()).flatten();
    let facts = store.and_then(|s| s.in_one_read(|| facts(&s, &node.master, server, by, &addr, platform)));
    let mut b = book();
    // The node ended, or another took its place, while this one read.
    if !b.nodes.get(&key.0).is_some_and(|n| n.master == node.master && n.db_path == node.db_path) {
        return;
    }
    if let Some(held) = b.seen.get_mut(key) {
        held.looking = false;
        // A reading that began later knows better.
        if held.began <= began && (facts.is_some() || !crate::node::box_allowed::mutant(16)) {
            (held.facts, held.began) = (facts, began);
        }
        return;
    }
    if b.seen.len() >= BOOK_CAP
        && let Some(oldest) = b.seen.iter().min_by_key(|(_, s)| s.began).map(|(k, _)| k.clone())
    {
        b.seen.remove(&oldest);
    }
    b.seen.insert(key.clone(), Seen { facts, began, looking: false });
}

/// Whether the box at `addr`, listed in our name, is this person's: the one connected in
/// Settings, or one a device that still counts as ours listed here (it may have changed in
/// Settings since, and the server's space is still on it). Key AND address: a removed device
/// can copy our box's key and proof into a statement with an address of its own.
fn ours(store: &MessageStore, me: &str, server: &str, addr: &NodeAddr) -> Option<bool> {
    let set = node_offer::own_node(store, me);
    if set.as_ref() == Some(addr) || (crate::node::box_allowed::mutant(20) && set.is_some_and(|n| n.key == addr.key)) {
        return Some(true);
    }
    if crate::node::box_allowed::mutant(21) {
        return Some(false);
    }
    let Some(text) = store.server_box_own_text(server, &addr.key, me).ok()? else { return Some(false) };
    let Ok(st) = Statement::parse(text.as_bytes()) else { return Some(false) };
    let here = matches!(st.read(), Ok(StatementBody::Node(b)) if b.endpoint == addr.endpoint || crate::node::box_allowed::mutant(22));
    Some(here && st.by == me && hex::encode(st.key) == addr.key && (st.signed(server) || crate::node::box_allowed::mutant(23)) && (node_offer::counted_for(store, me, &st.dev) || crate::node::box_allowed::mutant(24)))
}

/// What `store` says now; `None` when any part of it could not be read. Inside one read
/// ([`MessageStore::in_one_read`]): some of what it asks takes a failed read for "none".
fn facts(store: &MessageStore, me: &str, server: &str, by: &str, addr: &NodeAddr, platform: Platform) -> Option<Facts> {
    let to_him = store.box_choice(server, by).ok()?.map(|c| c.answer);
    let to_all = store.box_choice(server, EVERYBODY).ok()?.map(|c| c.answer);
    let on = |key: &str| store.load_setting(key).ok().map(|v| v.as_deref() == Some("true"));
    // From the store like all the rest: the list in memory stays empty for a whole run when
    // the one read that fills it failed.
    let blocked = store.load_blocked_peers().ok()?.iter().any(|m| m == by && !crate::node::box_allowed::mutant(27));
    // By the person's row and not by `ice_privacy::relay_only_in`, which judges a leg to a
    // device: a master id whose roster we hold is no device, so every friend would be a
    // stranger there.
    let friend = if crate::node::box_allowed::mutant(17) { !ice_privacy::relay_only_in(store, me, by) } else { store.get_friend_status(by).ok()?.as_deref() == Some("accepted") };
    let own = by == me && (crate::node::box_allowed::mutant(19) || ours(store, me, server, addr)?);
    // `None` = we hold no such server.
    let deleted = store.server_deleted(server).ok()?;
    // A server we left or that was deleted is hidden from nobody: our app still has to take its
    // space off our box.
    let left = own && deleted != Some(false) && !crate::node::box_allowed::mutant(18);
    Some(Facts {
        own,
        // A box in our name that is not ours is in nobody's list, whatever this person
        // allowed for everybody: the client would show it our own pass and look for it in
        // the home network.
        listed: (by != me || crate::node::box_allowed::mutant(25)) && (deleted != Some(true) || crate::node::box_allowed::mutant(26)) && store.server_box_listed(server, &addr.key, by).ok()?,
        hidden: !left && age_gate::server_hidden_verdict(store, platform, server)?,
        blocked,
        no: to_him == Some(BoxAnswer::No),
        yes: to_him == Some(BoxAnswer::Yes),
        all: to_all == Some(BoxAnswer::Yes),
        relay_only: ice_privacy::relay_only(on(ice_privacy::ALWAYS_RELAY_KEY)?, on(ice_privacy::DIRECT_NON_FRIENDS_KEY)?, friend, blocked),
    })
}

/// As if the process had just started.
#[cfg(test)]
pub(crate) fn reset_for_test() {
    *book() = Book::default();
}

/// Makes every verdict `by` older, as if that time had passed since it was read.
#[cfg(test)]
pub(crate) fn age_for_test(by: Duration) {
    for s in book().seen.values_mut() {
        s.began = s.began.checked_sub(by).expect("the test machine runs longer than that");
    }
}

/// The node of `device` can no longer read its store.
#[cfg(test)]
pub(crate) fn lose_store_for_test(device: &str) {
    if let Some(n) = book().nodes.get_mut(device) {
        n.db_path = "/nowhere/at/all.db".into();
    }
}
