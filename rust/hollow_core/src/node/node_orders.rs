//! Staff's orders to a server's storage boxes (`pool_wire::Order`): what a box should have,
//! made from facts ([`facts`]) and never signed again for somebody else, and the letters every
//! member carries, because the first app to reach a box that was off may be anybody's
//! ([`visit`]).
//!
//! The event loop only looks at memory ([`tick`]). What is due runs in one task per server and
//! one per box, each with the store for a moment at a time. An app that is not sure of the
//! server orders and carries nothing: its newest lock has to be the relay's, and no recovery
//! of its owner may be open.

pub(crate) mod facts;
pub(crate) mod visit;

use std::collections::hash_map::DefaultHasher;
use std::collections::{BTreeSet, HashMap, HashSet};
use std::hash::{Hash, Hasher};
use std::sync::Arc;

use sha2::{Digest, Sha256};

use self::facts::{Staff, Want};
use super::hbp_client::Hint;
use super::join_lock::LockLink;
use super::pool_wire::{self, LinkFields, Order, OrderBody, WireNo};
use super::server_nodes::own::{in_store, state_of, No};
use super::server_nodes::{due, hand, list, others_online, random_below, tell, tip, with_book, written, Around, Hand, ROOM};
use super::types::{now_ms, HavenMessage};
use super::{pool_pass, roster_book};
use crate::crdt::member_right::member_right;
use crate::crdt::server_state::ServerState;
use crate::identity::native_identity::NativeKeypair;
use crate::storage::messages::server_boxes::{OrderKnown, OrderRow, BOX_SHOWN, ORDERS_KEEP_MS};
use crate::storage::MessageStore;

/// Letters in one message. Bytes cut it earlier: eight of the longest would be 960 KiB.
pub(crate) const MESSAGE_ORDERS: usize = 8;

const SECOND: i64 = 1_000;
const MINUTE: i64 = 60 * SECOND;
const HOUR: i64 = 60 * MINUTE;
/// A server with a box is looked at this often although nothing changed.
const LOOK_EVERY: i64 = 5 * MINUTE;
/// A staff device asks each box this often what it holds and what others ordered.
const STAFF_EVERY: i64 = HOUR;
/// After a box did not answer: 1, 5, 30 minutes, then hourly, each plus up to half.
const WAITS: [i64; 4] = [MINUTE, 5 * MINUTE, 30 * MINUTE, HOUR];
/// Members go to a box at a moment of their own after a change, spread so that about this much
/// lies between two of them, since the first one brings all there is.
const APART: i64 = 2 * SECOND;
const SPREAD: std::ops::RangeInclusive<i64> = MINUTE..=30 * MINUTE;
/// Each staff device lets those before it go first for so long: two ticks.
const TURN: i64 = MINUTE;
/// Letters for boxes this app never asked about, as for one it may not talk to, are signed
/// anew after a move of the lock for the newest losses alone.
const UNASKED: usize = 32;
/// Letters of one person looked at in ten minutes: each costs up to three signatures.
const JUDGED_PER_PERSON: u32 = 512;
const JUDGED_IN: i64 = 10 * MINUTE;
/// Letters under a lock that this device has not heard of yet wait for it in memory.
const EARLY: usize = 64;
const EARLY_PER_PERSON: usize = 16;
const EARLY_FOR: i64 = 10 * MINUTE;
/// What one member who asks gets of our letters, how often, and all who ask in an hour.
const ANSWER_BYTES: usize = 512 * 1024;
const ANSWER_EVERY: i64 = 10 * MINUTE;
const ANSWERS_AN_HOUR: usize = 16 * 1024 * 1024;

/// Undo proofs: `HOLLOW_MUT=n` switches rule n off.
pub(crate) fn mutant(n: u32) -> bool {
    static M: std::sync::OnceLock<u32> = std::sync::OnceLock::new();
    *M.get_or_init(|| std::env::var("HOLLOW_MUT").ok().and_then(|v| v.parse().ok()).unwrap_or(0)) == n
}

/// One box as this run of the app knows it.
#[derive(Default)]
struct Look {
    /// When to go there next; `None` = there is no reason.
    due: Option<i64>,
    /// For which links and letters that was set.
    for_what: String,
    misses: usize,
    busy: bool,
    /// The header we would expect, by our last visit, and the last other one we heeded.
    ours: Option<String>,
    hinted: Option<String>,
    /// Letters this box does not know, with the `features` it had when it said so.
    unknown: (u64, BTreeSet<[u8; 32]>),
}

struct Early {
    server: String,
    person: String,
    text: String,
    at: i64,
}

#[derive(Default)]
pub(crate) struct Book {
    /// What each server was last looked at for, and when it is looked at again anyway.
    signal: HashMap<String, u64>,
    next: HashMap<String, i64>,
    busy: HashSet<String>,
    /// When a member last finished a sync of it with us.
    synced: HashMap<String, i64>,
    looks: HashMap<(String, String), Look>,
    compared: HashMap<String, HashMap<String, u64>>,
    early: Vec<Early>,
    judged: HashMap<String, (i64, u32)>,
    given: HashMap<(String, String), i64>,
    given_bytes: (i64, usize),
    /// New letters, for the members online at the next tick.
    to_tell: Vec<(String, String)>,
    /// The newest lock a box of the server signed for, where it is above ours.
    above: HashMap<String, u64>,
}

impl Book {
    /// The next tick looks at `server` again.
    pub(super) fn wake(&mut self, server: &str) {
        self.next.remove(server);
    }

    /// He answered anew whose boxes his app talks to.
    pub(super) fn allowed_anew(&mut self, server: &str) {
        self.looks.iter_mut().filter(|((s, _), _)| s == server).for_each(|(_, l)| {
            l.for_what.clear();
            l.misses = 0;
        });
        self.wake(server);
    }

    fn may_judge(&mut self, person: &str, now: i64) -> bool {
        self.judged.retain(|_, (began, _)| now - *began < JUDGED_IN);
        let (_, n) = self.judged.entry(person.to_owned()).or_insert((now, 0));
        *n += 1;
        *n <= JUDGED_PER_PERSON
    }

    #[cfg(test)]
    pub(super) fn age_for_test(&mut self, ms: i64) {
        self.next.values_mut().chain(self.given.values_mut()).chain(self.synced.values_mut()).for_each(|at| *at -= ms);
        self.looks.values_mut().filter_map(|l| l.due.as_mut()).for_each(|at| *at -= ms);
        self.judged.values_mut().for_each(|(at, _)| *at -= ms);
        self.early.iter_mut().for_each(|e| e.at -= ms);
        self.given_bytes.0 -= ms;
    }
}

/// A member finished a sync of `server` with us: what it knew of the server and of its
/// members' devices is here.
pub(crate) fn note_synced(device: &str, server: &str) {
    with_book(device, |b| b.orders.synced.insert(server.to_owned(), now_ms()));
}

// ── letters ─────────────────────────────────────────────────────────────────

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Took {
    Stored,
    Known,
    /// Under a lock above our newest: it is judged once we hold that one.
    Early,
    /// Nothing is kept. The reason is for the log and the tests.
    No(&'static str),
}

/// Judges one letter and keeps it if a box may still take it: whole by [`Order::signed`] under
/// our newest lock, dated neither ahead nor beyond any mark. One of a later kind is kept and
/// passed on like the others.
pub(crate) fn take(store: &MessageStore, state: &ServerState, server: &str, text: &str, now: i64) -> Result<Took, String> {
    let (Some(scope), Ok(o)) = (pool_wire::server_scope(server), Order::parse(text.as_bytes())) else { return Ok(Took::No("shape")) };
    let body = match o.read() {
        Ok(body) => Some(body),
        Err(WireNo::UnknownKind | WireNo::Newer) => None,
        Err(_) => return Ok(Took::No("shape")),
    };
    let Some(link) = state.join_lock.chain().pop() else { return Ok(Took::No("no lock")) };
    if o.ln > link.n {
        return Ok(Took::Early);
    }
    if o.ln < link.n && !crate::node::node_orders::mutant(21) {
        return Ok(Took::No("old lock"));
    }
    if !crate::node::node_orders::mutant(19) && (o.ahead(now) || o.at_ms != 0 && o.at_ms < now - ORDERS_KEEP_MS) {
        return Ok(Took::No("date"));
    }
    if matches!(body, Some(OrderBody::VoidWho { ln, .. } | OrderBody::Min { ln }) if ln > o.ln && !crate::node::node_orders::mutant(20)) {
        return Ok(Took::No("lock ahead"));
    }
    let (Some(change), Some(owner)) = (pool_wire::change_key(&link.change), state.current_owner()) else { return Ok(Took::No("no lock")) };
    let (id, key) = (hex::encode(o.id(&scope)), hex::encode(change));
    let held = store.node_order_known(server, &id, &key)?;
    if held.is_some_and(|k| k > OrderKnown::Stray) {
        return Ok(Took::Known);
    }
    if !o.signed(&scope, &change, &owner) && !crate::node::node_orders::mutant(18) {
        return Ok(Took::No("signature"));
    }
    // A phone the owner removed keeps his master key: the box refuses these too.
    if o.o.is_some() && !crate::node::node_orders::mutant(23) && !super::node_offer::counted_for(store, &owner, &o.dev) {
        return Ok(Took::No("the owner's device"));
    }
    let known = if facts::of_staff(store, state, &o.dev) || crate::node::node_orders::mutant(22) { OrderKnown::Checked } else { OrderKnown::Stray };
    if held == Some(known) {
        return Ok(Took::Known);
    }
    let row = OrderRow { id, change_key: key, kind: o.kind.clone(), at_ms: o.at_ms, dev: o.dev.clone(), text: o.encode(), known };
    Ok(if store.node_order_put(server, &row, now)? { Took::Stored } else { Took::No("full") })
}

/// Letters from a member, each judged by itself. Links beside them are left alone: ours come
/// with the server's state, and somebody's private lock must not make his letters good.
pub(super) async fn on_orders(around: &Around<'_>, from: &str, server: &str, _links: &[&str], orders: &[&str]) {
    let (Some(state), false) = (around.server_states.get(server), orders.is_empty()) else { return };
    let Some(store) = around.store() else { return };
    let texts = orders.iter().map(|t| (*t).to_owned()).collect();
    judge(&store, state, &around.device.peer_id(), server, &super::resolver::resolve(from), texts);
}

fn judge(store: &MessageStore, state: &ServerState, me: &str, server: &str, person: &str, texts: Vec<String>) {
    let now = now_ms();
    let (mut stored, mut refused) = (false, std::collections::BTreeMap::<&'static str, u32>::new());
    for text in texts {
        if !with_book(me, |b| b.orders.may_judge(person, now)) {
            *refused.entry("too many").or_default() += 1;
            break;
        }
        match take(store, state, server, &text, now) {
            Ok(Took::Stored) => stored = true,
            Ok(Took::Known) => {}
            Ok(Took::Early) => with_book(me, |b| {
                let held = &mut b.orders.early;
                if !crate::node::node_orders::mutant(24) && held.len() < EARLY && held.iter().filter(|e| e.person == person).count() < EARLY_PER_PERSON {
                    held.push(Early { server: server.to_owned(), person: person.to_owned(), text, at: now });
                }
            }),
            Ok(Took::No(why)) => *refused.entry(why).or_default() += 1,
            Err(_) => *refused.entry("store").or_default() += 1,
        }
    }
    if !refused.is_empty() {
        hollow_log!("[HOLLOW-SECURITY] Orders to storage boxes from {person} were not taken: {refused:?}");
    }
    if stored {
        with_book(me, |b| b.orders.wake(server));
    }
}

/// The letters we hold for `server`, for a member who asks for our list: those of staff first,
/// then the newest, as many as fit what one asker and one hour get.
pub(super) fn answer(store: &MessageStore, device: &str, asker: &str, server: &str) -> Vec<HavenMessage> {
    let mut letters = store.node_orders(server).unwrap_or_default();
    if letters.is_empty() {
        return Vec::new();
    }
    let now = now_ms();
    let room = with_book(device, |b| {
        let b = &mut b.orders;
        if !(0..HOUR).contains(&(now - b.given_bytes.0)) {
            b.given_bytes = (now, 0);
        }
        let room = ANSWERS_AN_HOUR.saturating_sub(b.given_bytes.1).min(if crate::node::node_orders::mutant(25) { usize::MAX } else { ANSWER_BYTES });
        if crate::node::node_orders::mutant(26) || room > 0 && due(&mut b.given, (server.to_owned(), asker.to_owned()), now, ANSWER_EVERY) { room } else { 0 }
    });
    // What ends passes without a date is in no order of age.
    letters.sort_by_key(|r| std::cmp::Reverse((r.known, r.at_ms == 0, r.at_ms)));
    let mut bytes = 0;
    letters.retain(|r| {
        let fits = bytes + r.text.len() <= room;
        bytes += if fits { r.text.len() } else { 0 };
        fits
    });
    with_book(device, |b| b.orders.given_bytes.1 += bytes);
    messages(server, Vec::new(), letters.into_iter().map(|r| r.text).collect())
}

/// `links`, then `orders`, in as few messages as hold them and in that order, so whoever
/// reads along has each letter's link before the letter.
pub(crate) fn messages(server: &str, links: Vec<String>, orders: Vec<String>) -> Vec<HavenMessage> {
    let mut out: Vec<(Vec<String>, Vec<String>)> = Vec::new();
    let mut room = 0;
    let texts = links.into_iter().map(|t| (true, t)).chain(orders.into_iter().map(|t| (false, t)));
    for (link, text) in texts {
        let bytes = written(&text);
        if bytes > ROOM {
            continue;
        }
        let fits = bytes <= room
            && out.last().is_some_and(|(l, o)| if link { l.len() < super::pool_wire::MAX_LINKS } else { o.len() < MESSAGE_ORDERS });
        if !fits {
            out.push(Default::default());
            room = ROOM;
        }
        if let Some((l, o)) = out.last_mut() {
            if link { l.push(text) } else { o.push(text) }
        }
        room -= bytes;
    }
    out.into_iter().map(|(links, orders)| HavenMessage::NodeOrders { server: server.to_owned(), links: links.into(), orders: orders.into() }).collect()
}

// ── the timer ───────────────────────────────────────────────────────────────

/// Starts what is due for the boxes of `servers`. Memory alone, but for letters that waited.
pub(super) fn tick(around: &Around<'_>, servers: &[String]) {
    let (me, now) = (around.device.peer_id(), now_ms());
    let (Some(hand), Ok(runtime)) = (hand(&me), tokio::runtime::Handle::try_current()) else { return };
    let rosters = roster_book::changes();
    for server in servers {
        let Some(state) = around.server_states.get(server) else { continue };
        if !may_act(state, around.local_master, tip(&me, server).as_ref()) {
            continue;
        }
        let Some(link) = state.join_lock.chain().pop() else { continue };
        retry_early(around, &me, server, state, link.n, now);
        let mut h = DefaultHasher::new();
        (link.n, &link.sig, rosters, state.members.len(), state.join_lock.rotation_due()).hash(&mut h);
        let signal = h.finish();
        let go = with_book(&me, |b| {
            let b = &mut b.orders;
            let go = !b.busy.contains(server) && (b.signal.get(server) != Some(&signal) || b.next.get(server).is_none_or(|at| *at <= now));
            if go {
                b.signal.insert(server.clone(), signal);
                b.next.insert(server.clone(), now + LOOK_EVERY);
                b.busy.insert(server.clone());
            }
            go
        });
        if go {
            let others = others_online(around, server);
            let staff = others.iter().filter(|d| **d < me && member_right(state, &super::resolver::resolve(d), 0).is_some_and(|r| r.staff)).count();
            drop(runtime.spawn(look(hand.clone(), server.clone(), staff as i64, others.len() as i64)));
        }
    }
    let mut news: HashMap<String, Vec<String>> = HashMap::new();
    for (server, text) in with_book(&me, |b| std::mem::take(&mut b.orders.to_tell)) {
        news.entry(server).or_default().push(text);
    }
    for (server, texts) in news {
        for msg in messages(&server, Vec::new(), texts) {
            for device in others_online(around, &server) {
                tell(around, &device, &msg);
            }
        }
    }
}

/// Whether this app knows the server well enough to order or carry anything.
fn may_act(state: &ServerState, me: &str, shown: Option<&LockLink>) -> bool {
    !state.is_deleted() && !state.in_recovery() && member_right(state, me, 0).is_some() && list::lock_is_current(state, shown)
}

fn retry_early(around: &Around<'_>, me: &str, server: &str, state: &ServerState, newest: u64, now: i64) {
    let ready: Vec<Early> = with_book(me, |b| {
        let held = &mut b.orders.early;
        held.retain(|e| now - e.at < EARLY_FOR);
        let now_ours = |e: &mut Early| e.server == server && Order::parse(e.text.as_bytes()).is_ok_and(|o| o.ln <= newest);
        held.extract_if(.., now_ours).collect()
    });
    if let (false, Some(store)) = (ready.is_empty(), around.store()) {
        for e in ready {
            judge(&store, state, me, server, &e.person, vec![e.text]);
        }
    }
}

/// What one look at a server found to do.
#[derive(Default)]
struct Plan {
    /// Letters made just now.
    tell: Vec<String>,
    visits: Vec<visit::Visit>,
    next: Option<i64>,
}

async fn look(hand: Arc<Hand>, server: String, place: i64, online: i64) {
    let me = hand.device.peer_id();
    let of = server.clone();
    let found = in_store(&hand, move |h, s| plan(h, s, &of, place, online)).await;
    let visits = with_book(&me, |b| {
        b.orders.busy.remove(&server);
        let Ok(plan) = found else {
            // The store or the relay is not that far yet: at the next tick again.
            b.orders.wake(&server);
            return Vec::new();
        };
        b.orders.to_tell.extend(plan.tell.into_iter().map(|t| (server.clone(), t)));
        if let (Some(at), Some(next)) = (plan.next, b.orders.next.get_mut(&server)) {
            *next = at.min(*next);
        }
        plan.visits
    });
    for v in visits {
        let (hand, server) = (hand.clone(), server.clone());
        drop(tokio::spawn(async move { visit::go(&hand, &server, v).await }));
    }
}

/// This device as staff of `state`, if it holds the change key of the newest lock.
pub(super) fn staff_of<'a>(h: &'a Hand, store: &'a MessageStore, state: &'a ServerState, server: &'a str, now: i64, place: i64) -> Option<Staff<'a>> {
    let device = h.device.peer_id();
    let (ln, change) = pool_pass::newest_change(state, server, &h.me, &h.device, tip(&device, server).as_ref())?;
    Some(Staff {
        store,
        server,
        scope: pool_wire::server_scope(server)?,
        state,
        me: &h.me,
        master: &h.master,
        device: &h.device,
        ln,
        change: NativeKeypair::from_secret_bytes(&change),
        now_ms: now,
        synced_ms: with_book(&device, |b| b.orders.synced.get(server).copied().unwrap_or(0)),
        wait_ms: place * TURN,
    })
}

/// The server as the store has it, where this app may act on it.
fn sure_of(h: &Hand, store: &MessageStore, server: &str) -> Result<ServerState, No> {
    let state = state_of(store, server)?.ok_or("not_member")?;
    if may_act(&state, &h.me, tip(&h.device.peer_id(), server).as_ref()) { Ok(state) } else { Err("not_ready") }
}

fn plan(h: &Hand, store: &MessageStore, server: &str, place: i64, online: i64) -> Result<Plan, No> {
    let (me, now) = (h.device.peer_id(), now_ms());
    let state = sure_of(h, store, server)?;
    let link = state.join_lock.chain().pop().ok_or("not_ready")?;
    let key = hex::encode(pool_wire::change_key(&link.change).ok_or("not_ready")?);
    store.node_orders_only(server, &key).map_err(|_| "store")?;
    let boxes: Vec<(String, list::Listed)> =
        list::listed(store, server).map_err(|_| "store")?.into_iter().map(|l| (hex::encode(l.statement.key), l)).collect();
    let mut plan = Plan::default();
    if boxes.is_empty() {
        return Ok(plan);
    }

    let staff = staff_of(h, store, &state, server, now, place);
    let mut wants: Vec<Want> = Vec::new();
    // Per box, the orders it was asked about and whether it has them.
    let mut told: HashMap<String, HashMap<String, bool>> = HashMap::new();
    if let Some(s) = &staff {
        for r in store.node_orders(server).map_err(|_| "store")?.iter().filter(|r| r.known != OrderKnown::Made) {
            if let Ok(o) = Order::parse(r.text.as_bytes()) {
                facts::hear(store, &state, server, &o, true, now).map_err(|_| "store")?;
            }
        }
        let mut compared = with_book(&me, |b| b.orders.compared.remove(server)).unwrap_or_default();
        let found = facts::derive(s, &mut compared);
        with_book(&me, |b| b.orders.compared.insert(server.to_owned(), compared));
        let found = found.map_err(|why| {
            hollow_log!("[HOLLOW-STORAGE] what a server's storage boxes should know was not worked out: {why}");
            "store"
        })?;
        (wants, plan.next) = (found.orders, found.again_at);
        let (ids, numbers) = facts::still(s, &wants).map_err(|_| "store")?;
        let keys: Vec<String> = boxes.iter().map(|(k, _)| k.clone()).collect();
        store.pool_losses_only(server, &keys, &ids, &numbers).map_err(|_| "store")?;
        for key in keys {
            let rows = store.pool_losses(server, &key).map_err(|_| "store")?;
            told.insert(key, rows.into_iter().map(|l| (l.order_id, l.closed)).collect());
        }
        let known: Vec<HashMap<String, bool>> = told.values().cloned().collect();
        let unheard = facts::unheard(&wants, &known, UNASKED);
        for w in wants.iter().filter(|w| unheard.contains(&w.id) || crate::node::node_orders::mutant(27)) {
            if store.node_order_known(server, &w.id, &key).map_err(|_| "store")?.is_some_and(|k| k > OrderKnown::Stray) {
                continue;
            }
            // Somebody else's letter says the same in the time before our turn.
            let turn = w.since_ms + s.wait_ms;
            if now < turn {
                plan.next = Some(plan.next.map_or(turn, |at| at.min(turn)));
                continue;
            }
            if store.node_order_put(server, &row_of(&w.order, &w.id, &key, OrderKnown::Made), now).map_err(|_| "store")? {
                if !crate::node::node_orders::mutant(28) {
                    plan.tell.push(w.order.encode());
                }
            }
        }
    } else if member_right(&state, &h.me, 0).is_some_and(|r| !r.staff) {
        store.orders_unwatch(server).map_err(|_| "store")?;
    }

    let letters = store.node_orders(server).map_err(|_| "store")?;
    let what = ours(&link, &letters);
    for (key, listed) in boxes {
        let shown = store.load_setting(&format!("{BOX_SHOWN}{server}:{key}")).map_err(|_| "store")?;
        if shown.is_none() && letters.is_empty() && staff.is_none() {
            // It was made with the links of its time, and nothing is to be told. Going there to
            // say so would only show our address.
            store.save_setting(&format!("{BOX_SHOWN}{server}:{key}"), &what).map_err(|_| "store")?;
            continue;
        }
        let open = staff.is_some() && wants.iter().any(|w| told.get(&key).and_then(|b| b.get(&w.id)) != Some(&true));
        let news = open || shown.as_ref() != Some(&what);
        let wait = if staff.is_some() { 0 } else { random_below((online * APART).clamp(*SPREAD.start(), *SPREAD.end())) };
        let go = with_book(&me, |b| {
            let l = b.orders.looks.entry((server.to_owned(), key.clone())).or_default();
            if news && l.for_what != what {
                (l.for_what, l.misses, l.hinted) = (what.clone(), 0, None);
                l.due = Some(l.due.map_or(now + wait, |at| at.min(now + wait)));
            } else if staff.is_some() && l.due.is_none() {
                l.due = Some(now);
            }
            let go = !l.busy && l.due.is_some_and(|at| at <= now);
            if go {
                (l.busy, l.for_what) = (true, what.clone());
            }
            if let (false, Some(at)) = (go, l.due) {
                plan.next = Some(plan.next.map_or(at, |next| next.min(at)));
            }
            go
        });
        if go {
            let orders = wants.iter().map(|w| w.order.clone()).collect();
            plan.visits.push(visit::Visit { key, listed, what: what.clone(), staff: staff.is_some(), orders });
        }
    }
    Ok(plan)
}

pub(super) fn row_of(o: &Order, id: &str, change_key: &str, known: OrderKnown) -> OrderRow {
    OrderRow { id: id.to_owned(), change_key: change_key.to_owned(), kind: o.kind.clone(), at_ms: o.at_ms, dev: o.dev.clone(), text: o.encode(), known }
}

pub(super) fn hash_of(l: &LockLink) -> [u8; 32] {
    pool_wire::link_hash(&LinkFields {
        n: l.n,
        door: &l.door,
        change: &l.change,
        owner: l.owner.as_deref(),
        nonce: l.nonce.as_deref(),
        dev: l.dev.as_ref().map(|d| d.device.as_str()),
    })
}

/// What we have for a box: the newest link and the letters under it.
fn ours(link: &LockLink, letters: &[OrderRow]) -> String {
    let mut ids: Vec<&str> = letters.iter().map(|r| r.id.as_str()).collect();
    ids.sort_unstable();
    let mut m = Sha256::new();
    m.update(hash_of(link));
    ids.iter().for_each(|id| m.update(id.as_bytes()));
    hex::encode(&m.finalize()[..16])
}

/// An answer of a box brought `hint`. Is that not what we left there, we go and look within a
/// minute, once per header and set of ours: it is unsigned, so nothing else follows from it.
#[allow(dead_code)] // for tracks C3 and C4b
pub(crate) fn hinted(device: &str, server: &str, node_key: &str, hint: &Hint) {
    let header = hint.unproven().header();
    with_book(device, |b| {
        let b = &mut b.orders;
        let Some(l) = b.looks.get_mut(&(server.to_owned(), node_key.to_owned())) else { return };
        if l.ours.as_ref() == Some(&header) || (l.hinted.as_ref() == Some(&header) && !crate::node::node_orders::mutant(31)) {
            return;
        }
        let at = now_ms() + random_below(MINUTE);
        l.hinted = Some(header);
        l.due = Some(l.due.map_or(at, |due| due.min(at)));
        if let Some(next) = b.next.get_mut(server) {
            *next = at.min(*next);
        }
    });
}

/// When this app goes to the box next.
#[cfg(test)]
pub(crate) fn due_for_test(device: &str, server: &str, node_key: &str) -> Option<i64> {
    with_book(device, |b| b.orders.looks.get(&(server.to_owned(), node_key.to_owned()))?.due)
}

/// The newest lock a box of `server` signed for where it is above the relay's: somebody's
/// private branch. The owner's app has to make its next lock one higher, which the box takes.
#[allow(dead_code)] // the lock keeper's, see the handoff of this track
pub(crate) fn lock_above(device: &str, server: &str) -> Option<u64> {
    with_book(device, |b| b.orders.above.get(server).copied())
}

/// The orders about members' devices that nobody can explain, for owner and admins.
#[allow(dead_code)] // for U1's page
pub(crate) fn unexplained(device: &str, server: &str) -> Result<Vec<facts::Unexplained>, No> {
    let hand = hand(device).ok_or("not_running")?;
    let store = hand.store().ok_or("store")?;
    let state = state_of(&store, server)?.ok_or("not_member")?;
    let synced = with_book(device, |b| b.orders.synced.get(server).copied().unwrap_or(0));
    facts::unexplained(&store, &state, now_ms(), synced).map_err(|_| "store")
}

/// "Undo" on one of them. Words of a refusal: `not_running`, `store`, `not_ready`,
/// `not_allowed`, `owner_only` (the owner's own signature is on it), `no_order`.
#[allow(dead_code)] // for U1's page
pub(crate) fn undo(device: &str, server: &str, about: &str) -> Result<(), No> {
    let hand = hand(device).ok_or("not_running")?;
    let store = hand.store().ok_or("store")?;
    let state = sure_of(&hand, &store, server)?;
    facts::undo(&store, &state, &hand.me, about, now_ms())?;
    with_book(device, |b| b.orders.wake(server));
    Ok(())
}
