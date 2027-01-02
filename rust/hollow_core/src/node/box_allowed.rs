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
//! What was not read, or cannot be read again, is a no. Only a running node of this process
//! is known here ([`open`]); the push fetch never opens one, so it reaches no box.

use std::collections::HashMap;
use std::sync::{Mutex, OnceLock, PoisonError};
use std::time::{Duration, Instant};

use tokio::sync::mpsc;

use super::age_gate::{self, Platform};
use super::ice_privacy;
use super::types::NetworkEvent;
use crate::storage::messages::server_boxes::{BoxAnswer, EVERYBODY};
use crate::storage::MessageStore;

/// A verdict older than this is read again in the background.
pub(crate) const LOOK_AGAIN: Duration = Duration::from_secs(1);
/// And one the store did not answer again for this long is a no. An answer that failed is
/// one at once.
const GOOD_FOR: Duration = Duration::from_secs(10);
/// Boxes remembered; the one read longest ago goes first and is simply read again.
const BOOK_CAP: usize = 256;

/// What the store says about one box. Every field is a question of its own, so that the
/// table of answers stands in one place ([`decide`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Facts {
    /// The person who runs the box is this one.
    pub own: bool,
    /// The box is in this device's list of the server, retired or not.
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
    if f.blocked || f.hidden || f.no {
        return false;
    }
    f.own || (f.listed && (f.yes || f.all || !f.relay_only))
}

/// One running node of this process.
#[derive(Clone)]
struct Node {
    master: String,
    db_path: String,
    db_pass: String,
    /// Closed once the node has ended.
    events: mpsc::WeakSender<NetworkEvent>,
    runtime: tokio::runtime::Handle,
}

impl Node {
    fn runs(&self) -> bool {
        self.events.upgrade().is_some_and(|tx| !tx.is_closed())
    }
}

/// (our device, server, person who runs the box, the box's key).
type Key = (String, String, String, String);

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

/// Our running nodes of `me`, those that ended dropped.
fn nodes_of(b: &mut Book, me: &str) -> Vec<(String, Node)> {
    b.nodes.retain(|_, n| n.runs());
    b.nodes.iter().filter(|(_, n)| n.master == me).map(|(d, n)| (d.clone(), n.clone())).collect()
}

/// Whether this app may talk to `by`'s box `node_key` in `server` now. `me` = our master.
/// Where several nodes of one identity share a process (tests), all of them have to agree.
pub(crate) fn box_allowed(me: &str, server: &str, by: &str, node_key: &str) -> bool {
    let mut again = Vec::new();
    let mut yes = false;
    {
        let mut b = book();
        for (device, node) in nodes_of(&mut b, me) {
            let key: Key = (device, server.to_owned(), by.to_owned(), node_key.to_owned());
            let Some(seen) = b.seen.get_mut(&key) else {
                yes = false;
                break;
            };
            let age = seen.began.elapsed();
            if age >= LOOK_AGAIN && !seen.looking {
                seen.looking = true;
                again.push((key, node));
            }
            // The block list is asked live; while somebody writes it, the last reading stands.
            let blocked = super::blocklist::holds_now(by) == Some(true);
            yes = age < GOOD_FOR && seen.facts.is_some_and(|f| decide(&Facts { blocked: f.blocked || blocked, ..f }));
            if !yes {
                break;
            }
        }
    }
    for (key, node) in again {
        let platform = Platform::current();
        let runtime = node.runtime.clone();
        drop(runtime.spawn_blocking(move || read(&key, &node, platform)));
    }
    yes
}

/// Reads the verdict afresh unless one no older than `max_age` is held. Every request waits
/// for one of its own, so nothing that changed before it is missed.
pub(crate) async fn look(me: &str, server: &str, by: &str, node_key: &str, max_age: Duration) {
    let platform = Platform::current();
    let due: Vec<(Key, Node)> = {
        let mut b = book();
        nodes_of(&mut b, me)
            .into_iter()
            .map(|(device, node)| ((device, server.to_owned(), by.to_owned(), node_key.to_owned()), node))
            .filter(|(key, _)| b.seen.get(key).is_none_or(|s| s.facts.is_none() || s.began.elapsed() >= max_age))
            .collect()
    };
    for (key, node) in due {
        let _ = tokio::task::spawn_blocking(move || read(&key, &node, platform)).await;
    }
}

fn read(key: &Key, node: &Node, platform: Platform) {
    let began = Instant::now();
    let (_, server, by, node_key) = key;
    let facts = MessageStore::lease(&node.db_path, &node.db_pass).ok().and_then(|s| facts(&s, &node.master, server, by, node_key, platform));
    let mut b = book();
    // The node ended, or another took its place, while this one read.
    if !b.nodes.get(&key.0).is_some_and(|n| n.master == node.master && n.db_path == node.db_path) {
        return;
    }
    if let Some(held) = b.seen.get_mut(key) {
        held.looking = false;
        // A reading that began later knows better.
        if held.began <= began {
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

/// What `store` says now; `None` when any part of it could not be read.
fn facts(store: &MessageStore, me: &str, server: &str, by: &str, node_key: &str, platform: Platform) -> Option<Facts> {
    let own = by == me;
    let to_him = store.box_choice(server, by).ok()?.map(|c| c.answer);
    let to_all = store.box_choice(server, EVERYBODY).ok()?.map(|c| c.answer);
    let on = |key: &str| store.load_setting(key).ok().map(|v| v.as_deref() == Some("true"));
    let blocked = super::blocklist::is_blocked(by);
    // By the person's row and not by `ice_privacy::relay_only_in`, which judges a leg to a
    // device: a master id whose roster we hold is no device, so every friend would be a
    // stranger there.
    let friend = store.get_friend_status(by).ok()?.as_deref() == Some("accepted");
    // A server we left is hidden from nobody: our app still has to take its space off our box.
    let left = own && store.load_server_state(server).ok()?.is_none();
    Some(Facts {
        own,
        listed: store.server_box_listed(server, node_key, by).ok()?,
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
