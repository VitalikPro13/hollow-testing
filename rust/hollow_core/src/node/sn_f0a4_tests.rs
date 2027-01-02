//! Server storage boxes, base of the app: the tables, who has a right, whose box this app
//! talks to, and the messages between members. Nothing judges a statement or a letter yet,
//! so these tests stand at the doors: what gets in, how large it may be, and that an app of
//! 0.16 drops every new message without a phone ringing.

use std::collections::{HashMap, HashSet};
use std::time::Duration;

use tokio::sync::mpsc;

use super::age_gate::{self, Platform};
use super::box_allowed::{self, box_allowed, decide, look, Facts};
use super::node_offer::tests::{self as off, Ident};
use super::olm_lane::{carried_json, NoSession};
use super::server_nodes::{self, Around, MAX_MESSAGE};
use super::types::{HavenMessage, Lane, MessageEnvelope, NetworkEvent};
use super::ws_client::WsCommand;
use super::{blocklist, ice_privacy, node_orders, pool_care, pool_wire};
use crate::crdt::hlc::HlcTimestamp;
use crate::crdt::member_right::{member_right, Right};
use crate::crdt::operations::{CrdtPayload, JoinAsk, MemberRole};
use crate::crdt::server_state::ServerState;
use crate::crdt::testkeys::keys;
use crate::storage::messages::server_boxes::{
    BoxAnswer, BoxChoice, OrderKnown, OrderRow, PassRow, StatementPut, StatementRow, StatementState, EVERYBODY, MAX_CHOICES, MAX_LOSSES, MAX_NODES_PER_PERSON,
    MAX_ORDERS_BYTES, MAX_SEEN_PER_PERSON, MAX_STATEMENTS, ORDERS_KEEP_MS,
};
use crate::storage::MessageStore;

const SERVER: &str = "5e1f5e1f5e1f5e1f5e1f5e1f5e1f5e1f5e1f5e1f";
const KEY: &str = "ab01ab01ab01ab01ab01ab01ab01ab01ab01ab01ab01ab01ab01ab01ab01ab01";
const DAY: i64 = 86_400_000;

fn memory() -> MessageStore {
    MessageStore::open(":memory:", &"ab".repeat(32)).unwrap()
}

// ── who has a right ─────────────────────────────────────────────────────────

/// A server of `keys(1)` with the members `keys(2)` and `keys(3)`.
fn server() -> (ServerState, [String; 3]) {
    let (kp, owner, pk) = keys(1);
    let (mut state, _) = ServerState::found("S".into(), owner.clone(), kp, pk);
    let sid = state.server_id.clone();
    for n in [2, 3] {
        let ask = JoinAsk::sign(&sid, 1, &keys(n).0);
        state
            .author_checked(CrdtPayload::MemberAdded { peer_id: keys(n).1, display_name: "m".into(), follow: None, ask: Some(ask) })
            .expect("the owner admits");
    }
    (state, [owner, keys(2).1, keys(3).1])
}

fn give_role(state: &mut ServerState, master: &str, role: MemberRole) {
    let at = HlcTimestamp { physical_ms: u64::MAX / 2, counter: 0, actor: master.to_owned() };
    let rank = role.priority();
    state.roles.insert(master.to_owned(), crate::crdt::admin_lww::AdminLwwReg::new(role, at, rank));
}

#[test]
fn sn_f0a4_a_right_is_a_present_members_since_he_came() {
    let _g = off::guard();
    let (mut state, [owner, ann, ben]) = server();
    let of = |s: &ServerState, who: &str| member_right(s, who, 0);
    let since = |s: &ServerState, who: &str| s.member_since(who).unwrap();
    assert_eq!(of(&state, &owner), Some(Right { since_ms: since(&state, &owner), staff: true }));
    assert_eq!(of(&state, &ann), Some(Right { since_ms: since(&state, &ann), staff: false }));
    assert!(since(&state, &ann) > 0);
    for (role, staff) in [(MemberRole::Moderator, true), (MemberRole::Admin, true), (MemberRole::Member, false)] {
        give_role(&mut state, &ann, role.clone());
        assert_eq!(of(&state, &ann).map(|r| r.staff), Some(staff), "{role:?}");
    }
    assert_eq!(of(&state, &keys(9).1), None, "a stranger");

    let mut unknown = state.clone();
    unknown.member_record.remove(&ben);
    assert_eq!(of(&unknown, &ben), None, "nobody knows since when");

    give_role(&mut state, &ben, MemberRole::Moderator);
    state.author_checked(CrdtPayload::MemberRemoved { peer_id: ben.clone(), seen: None }).expect("the owner kicks");
    assert_eq!(of(&state, &ben), None, "a kicked moderator has no right left, whatever his role says");

    let mut gone = state.clone();
    gone.deleted = true;
    assert_eq!(of(&gone, &owner), None, "a deleted server");
    let legacy = ServerState::new("0123456789abcdef0123456789abcdef".into(), "old".into(), owner.clone());
    assert!(legacy.member_since(&owner).is_some(), "premise: it has a record");
    assert_eq!(of(&legacy, &owner), None, "which proves nothing without an anchor");
}

/// A device id resolves to its master in most questions; the record behind a pass and a
/// statement is the master's alone.
#[test]
fn sn_f0a4_a_device_has_no_right_of_its_own() {
    let _g = off::guard();
    let (state, [_, ann, _]) = server();
    let device = off::kp(77).peer_id();
    super::resolver::update(&device, &ann);
    assert_eq!(super::resolver::resolve(&device), ann, "premise: the device is hers");
    assert_eq!(member_right(&state, &device, 0), None);
}

// ── whose box ───────────────────────────────────────────────────────────────

const NOBODY: Facts = Facts { own: false, listed: false, hidden: false, blocked: false, no: false, yes: false, all: false, relay_only: true };

/// The whole table, all 256 rows, against the rules said one by one in the order the person
/// reads them.
#[test]
#[allow(clippy::if_same_then_else)]
fn sn_f0a4_the_table_of_answers() {
    for bits in 0..256u32 {
        let on = |n: u32| bits & (1 << n) != 0;
        let f = Facts { own: on(0), listed: on(1), hidden: on(2), blocked: on(3), no: on(4), yes: on(5), all: on(6), relay_only: on(7) };
        let want = if f.hidden {
            false
        } else if f.blocked {
            false
        } else if f.no {
            false
        } else if f.own {
            true
        } else if !f.listed {
            false
        } else if f.yes {
            true
        } else if f.all {
            true
        } else {
            !f.relay_only
        };
        assert_eq!(decide(&f), want, "{f:?}");
    }
    assert!(!decide(&NOBODY));
}

struct Mine {
    w: off::World,
    db: String,
    tx: mpsc::Sender<NetworkEvent>,
    rx: Option<mpsc::Receiver<NetworkEvent>>,
    _g: std::sync::MutexGuard<'static, ()>,
}

impl Mine {
    /// This device, one friend (`friend()`), and a stranger (`stranger()`), each with a box
    /// in the list of [`SERVER`], and ours as well.
    fn new() -> Mine {
        let g = off::guard();
        box_allowed::reset_for_test();
        let w = off::world(Ident::new(30, 1), &[&Ident::new(10, 1)]);
        let db = w._tmp.path().join("node_offer.db").to_string_lossy().into_owned();
        let (tx, rx) = mpsc::channel(16);
        let m = Mine { w, db, tx, rx: Some(rx), _g: g };
        for by in [m.me(), m.friend(), m.stranger()] {
            assert_eq!(m.w.store.server_statement_put(SERVER, &listed(&by, KEY), 1).unwrap(), StatementPut::Stored);
        }
        m.open();
        m
    }

    fn open(&self) {
        box_allowed::open(&self.w.me.dev(0), &self.me(), &self.tx, &self.db, &"ab".repeat(32));
    }
    fn me(&self) -> String {
        self.w.me.master()
    }
    fn friend(&self) -> String {
        Ident::new(10, 1).master()
    }
    fn stranger(&self) -> String {
        Ident::new(50, 1).master()
    }

    fn say(&self, person: &str, answer: BoxAnswer) {
        self.w.store.box_choice_set(SERVER, &BoxChoice { person: person.into(), answer, until_ms: 0 }, 1).unwrap();
    }

    /// As a request asks: a look, then the question.
    async fn asks(&self, by: &str) -> bool {
        self.asks_key(by, KEY).await
    }
    async fn asks_key(&self, by: &str, key: &str) -> bool {
        look(&self.me(), SERVER, by, key, Duration::ZERO).await;
        self.now(by, key)
    }
    /// As a running body asks.
    fn now(&self, by: &str, key: &str) -> bool {
        box_allowed(&self.me(), SERVER, by, key)
    }
}

impl Drop for Mine {
    fn drop(&mut self) {
        box_allowed::reset_for_test();
    }
}

fn listed(by: &str, key: &str) -> StatementRow {
    StatementRow {
        kind: "node".into(),
        node_key: key.into(),
        by: by.into(),
        at_ms: 5,
        id: format!("{by}{key}").chars().take(64).collect(),
        text: "{}".into(),
        state: StatementState::Counts,
        own: false,
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[allow(clippy::await_holding_lock)]
async fn sn_f0a4_whose_box_this_app_talks_to() {
    let m = Mine::new();
    let (me, friend, stranger) = (m.me(), m.friend(), m.stranger());
    assert!(m.asks(&me).await, "our own");
    assert!(m.asks(&friend).await, "a friend's, at once");
    assert!(!m.asks(&stranger).await, "a stranger's waits for a yes");

    m.say(&stranger, BoxAnswer::Later);
    assert!(!m.asks(&stranger).await, "not now is no yes");
    m.say(&stranger, BoxAnswer::Yes);
    assert!(m.asks(&stranger).await, "allowed here");
    m.w.store.box_choice_clear(SERVER, &stranger).unwrap();
    assert!(!m.asks(&stranger).await);

    m.say(EVERYBODY, BoxAnswer::Yes);
    assert!(m.asks(&stranger).await, "all boxes of this server");
    m.say(&stranger, BoxAnswer::No);
    assert!(!m.asks(&stranger).await, "but not this person's");
    m.say(EVERYBODY, BoxAnswer::No);
    m.say(&friend, BoxAnswer::No);
    assert!(!m.asks(&friend).await, "Don't use, a friend as well");
    m.say(&friend, BoxAnswer::Later);
    assert!(m.asks(&friend).await);
    m.w.store.box_choice_clear(SERVER, &stranger).unwrap();

    let set = |key: &str, on: bool| m.w.store.save_setting(key, if on { "true" } else { "false" }).unwrap();
    set(ice_privacy::DIRECT_NON_FRIENDS_KEY, true);
    assert!(m.asks(&stranger).await, "direct with everybody means boxes too");
    set(ice_privacy::ALWAYS_RELAY_KEY, true);
    assert!(!m.asks(&stranger).await && !m.asks(&friend).await, "always relay: nobody without a yes");
    assert!(m.asks(&me).await, "our own stays");
    m.say(&friend, BoxAnswer::Yes);
    assert!(m.asks(&friend).await, "a yes to him is a yes");
}

/// The yes is for this person's box in this server: not for another key he never listed,
/// nor for one that left the list, nor for another server.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[allow(clippy::await_holding_lock)]
async fn sn_f0a4_only_a_box_in_the_list() {
    let m = Mine::new();
    let friend = m.friend();
    let other = KEY.replace("ab", "cd");
    assert!(!m.asks_key(&friend, &other).await, "a box he never listed");
    let row = listed(&friend, &other);
    for (state, yes) in [(StatementState::Held, false), (StatementState::Waits, false), (StatementState::Mine, true), (StatementState::Counts, true)] {
        m.w.store.server_statement_drop(SERVER, &row.id).unwrap();
        m.w.store.server_statement_put(SERVER, &StatementRow { state, ..row.clone() }, 1).unwrap();
        assert_eq!(m.asks_key(&friend, &other).await, yes, "{state:?}");
    }
    m.w.store.server_statement_put(SERVER, &StatementRow { kind: "gone".into(), id: "9".repeat(64), ..listed(&friend, &KEY.replace("ab", "ef")) }, 1).unwrap();
    assert!(!m.asks_key(&friend, &KEY.replace("ab", "ef")).await, "only a box is listed, not what is said about one");

    look(&m.me(), "another", &friend, KEY, Duration::ZERO).await;
    assert!(!box_allowed(&m.me(), "another", &friend, KEY), "another server");
    assert!(!box_allowed(&friend, SERVER, &friend, KEY), "nobody else's app asks here");

    m.w.store.server_statement_drop(SERVER, &listed(&m.me(), KEY).id).unwrap();
    assert!(m.asks(&m.me()).await, "ours is reached before it is listed and after it left");
}

/// A server the age gate hides on this phone sends no request, to our own box neither; one
/// we left is no longer hidden, and its space on our box still has to go.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[allow(clippy::await_holding_lock)]
async fn sn_f0a4_a_hidden_server_reaches_no_box() {
    let m = Mine::new();
    let (me, friend) = (m.me(), m.friend());
    let (state, _) = server();
    m.w.store.save_server_state(SERVER, &serde_json::to_string(&state).unwrap()).unwrap();
    age_gate::init_settled(&m.w.store, std::iter::empty());
    assert!(m.asks(&friend).await, "a computer hides none");
    let _phone = age_gate::phone_process_for_test(Platform::Ios);
    assert!(!m.asks(&friend).await && !m.asks(&me).await, "hidden here");
    age_gate::note_settled(&m.w.store, SERVER);
    assert!(m.asks(&friend).await && m.asks(&me).await, "not an 18+ server after all");

    m.w.store.conn_for_test().execute("DELETE FROM servers", []).unwrap();
    assert!(!m.asks(&friend).await, "no server, no list");
    assert!(m.asks(&me).await, "our box is still ours to tidy");
}

/// A body under way hears of a block at once and of everything else within a second or two,
/// without the question ever waiting.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[allow(clippy::await_holding_lock)]
async fn sn_f0a4_a_no_reaches_a_body_under_way() {
    let m = Mine::new();
    let (friend, stranger) = (m.friend(), m.stranger());
    m.say(&stranger, BoxAnswer::Yes);
    assert!(m.asks(&friend).await && m.asks(&stranger).await);
    blocklist::block(&stranger);
    assert!(!m.now(&stranger, KEY), "blocked, and nobody looked again");
    blocklist::unblock(&stranger);

    m.w.store.remove_friend(&friend).unwrap();
    assert!(m.now(&friend, KEY), "premise: the question reads memory alone");
    box_allowed::age_for_test(box_allowed::LOOK_AGAIN);
    for _ in 0..500 {
        if !m.now(&friend, KEY) {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(!m.now(&friend, KEY), "the friendship ended");
    assert!(!m.asks(&friend).await);
}

/// What this process does not know is a no: nobody looked, the last look is too old, the
/// store does not answer, the node has ended or never ran, as in a push fetch.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[allow(clippy::await_holding_lock)]
async fn sn_f0a4_what_is_not_known_is_a_no() {
    let mut m = Mine::new();
    let friend = m.friend();
    assert!(!m.now(&friend, KEY), "nobody looked yet");
    assert!(m.asks(&friend).await, "premise");

    box_allowed::age_for_test(Duration::from_secs(10));
    assert!(!m.now(&friend, KEY), "too old, whatever it said");
    assert!(m.asks(&friend).await);

    box_allowed::lose_store_for_test(&m.w.me.dev(0));
    assert!(!m.asks(&friend).await, "a store that does not open");
    m.open();
    assert!(m.asks(&friend).await, "and the next tick puts it right");

    drop(m.rx.take());
    assert!(!m.now(&friend, KEY) && !m.asks(&friend).await, "the node has ended");

    box_allowed::reset_for_test();
    assert!(!m.asks(&friend).await, "a process in which no node runs");
}

/// The push fetch runs in a process, or beside a node, that may hold a yes: so it names
/// nothing that leads to a box.
#[test]
fn sn_f0a4_the_push_fetch_reaches_no_box() {
    for (file, source) in [("fetch.rs", include_str!("fetch.rs")), ("fetch_keep.rs", include_str!("fetch_keep.rs")), ("push_enrich.rs", include_str!("../push_enrich.rs"))] {
        for word in ["box_allowed", "hbp_client", "pool_care", "server_nodes", "pool_pass"] {
            assert!(!source.contains(word), "{file} names {word}");
        }
    }
    let callers: Vec<&str> = include_str!("pool_care.rs").lines().filter(|l| l.contains("box_allowed::open(")).collect();
    assert_eq!(callers.len(), 1, "the event loop's timer alone opens it");
    assert!(!include_str!("swarm.rs").contains("box_allowed::open("));
}

// ── the tables ──────────────────────────────────────────────────────────────

fn hex64(n: usize) -> String {
    format!("{n:064x}")
}

fn said(kind: &str, by: &str, n: usize, state: StatementState) -> StatementRow {
    StatementRow { kind: kind.into(), node_key: hex64(n), by: by.into(), at_ms: n as i64 + 1, id: hex64(n + 1_000_000), text: format!("{kind} {n}"), state, own: false }
}

#[test]
fn sn_f0a4_the_newer_statement_stays() {
    let s = memory();
    let row = |at_ms: i64, id: usize| StatementRow { at_ms, id: hex64(id), ..said("node", "ann", 1, StatementState::Counts) };
    let put = |r: &StatementRow| s.server_statement_put(SERVER, r, 1).unwrap();
    assert_eq!(put(&row(5, 5)), StatementPut::Stored);
    assert_eq!(put(&row(5, 5)), StatementPut::Older, "the same again");
    assert_eq!(put(&row(4, 9)), StatementPut::Older);
    assert_eq!(put(&row(5, 4)), StatementPut::Older, "at one time the higher id, on every device");
    assert_eq!(put(&row(5, 6)), StatementPut::Stored);
    assert_eq!(put(&StatementRow { state: StatementState::Held, ..row(6, 1) }), StatementPut::Stored);
    let held = s.server_statements(SERVER).unwrap();
    assert_eq!(held, [StatementRow { state: StatementState::Held, ..row(6, 1) }]);
    assert!(s.server_statements_counting(SERVER).unwrap().is_empty());
    assert!(s.server_statement_mark(SERVER, &hex64(1), StatementState::Counts).unwrap());
    assert_eq!(s.server_statements_counting(SERVER).unwrap(), [hex64(1)]);
    assert!(s.server_statements("other").unwrap().is_empty());
    assert!(s.server_statement_put(SERVER, &StatementRow { text: "x".repeat(pool_wire::MAX_STATEMENT_WIRE + 1), ..row(9, 9) }, 1).is_err());
}

/// A flood of statements costs its maker: his own older boxes, his own verdicts refused,
/// his own waiting ones first.
#[test]
fn sn_f0a4_a_flood_of_statements_costs_its_maker() {
    let s = memory();
    let put = |r: &StatementRow, now: i64| s.server_statement_put(SERVER, r, now).unwrap();
    assert_eq!(put(&said("node", "ann", 1, StatementState::Counts), 1), StatementPut::Stored);
    for n in 10..10 + MAX_NODES_PER_PERSON + 3 {
        put(&said("node", "troll", n, StatementState::Held), 2);
    }
    let of = |who: &str, kind: &str| s.server_statements(SERVER).unwrap().into_iter().filter(|r| r.by == who && r.kind == kind).map(|r| r.at_ms).collect::<Vec<_>>();
    assert_eq!(of("troll", "node").len(), MAX_NODES_PER_PERSON);
    assert!(of("troll", "node").iter().all(|at| *at > 13), "his newest stay");
    assert_eq!(of("ann", "node").len(), 1);

    for n in 0..pool_wire::MAX_VERDICTS_PER_PERSON {
        assert_eq!(put(&said("gone", "mod", 100 + n, StatementState::Counts), 3), StatementPut::Stored);
    }
    assert_eq!(put(&said("gone", "mod", 900, StatementState::Counts), 3), StatementPut::Full, "never the oldest out: a removed box would come back");
    let again = StatementRow { at_ms: 9_999, id: hex64(7), ..said("gone", "mod", 100, StatementState::Counts) };
    assert_eq!(put(&again, 3), StatementPut::Stored, "a newer word on a box he already judged");
    assert_eq!(put(&said("ok", "ann", 901, StatementState::Counts), 3), StatementPut::Stored);

    assert_eq!(put(&said("gone", "eve", 950, StatementState::Waits), 4), StatementPut::Stored);
    for n in 0..pool_wire::MAX_VERDICTS_WAITING {
        put(&said("gone", "late", 1_000 + n, StatementState::Waits), 5 + n as i64);
    }
    assert_eq!(of("late", "gone").len(), pool_wire::MAX_VERDICTS_WAITING - 1, "the one who sent most pays");
    assert_eq!(of("eve", "gone").len(), 1, "hers still waits");
}

/// A full table: what counts nowhere goes first, from whoever has the most.
#[test]
fn sn_f0a4_a_full_list_keeps_who_was_there() {
    let s = memory();
    let put = |r: &StatementRow, now: i64| s.server_statement_put(SERVER, r, now).unwrap();
    assert_eq!(put(&said("node", "ann", 1, StatementState::Counts), 1), StatementPut::Stored);
    s.in_one_write(|| {
        for n in 0..MAX_STATEMENTS as usize - 1 {
            assert_eq!(put(&said("node", &format!("p{}", n / MAX_NODES_PER_PERSON), 10 + n, StatementState::Held), 2), StatementPut::Stored);
        }
        Ok(())
    })
    .unwrap();
    assert_eq!(put(&said("node", "zoe", 90_000, StatementState::Held), 3), StatementPut::Stored);
    let held = s.server_statements(SERVER).unwrap();
    assert_eq!(held.len(), MAX_STATEMENTS as usize);
    let of = |who: &str| held.iter().filter(|r| r.by == who).count();
    assert_eq!((of("ann"), of("zoe")), (1, 1), "one newcomer pays nothing for a flood");
}

fn letter(id: usize, dev: &str, len: usize, known: OrderKnown) -> OrderRow {
    OrderRow { id: hex64(id), change_key: hex64(1), kind: "erase".into(), at_ms: 1_000, dev: dev.into(), text: "x".repeat(len), known }
}

#[test]
fn sn_f0a4_orders_are_kept_and_bounded() {
    let s = memory();
    let put = |r: &OrderRow, now: i64| s.node_order_put(SERVER, r, now).unwrap();
    let mine = letter(1, "me", 10, OrderKnown::Made);
    assert!(put(&mine, 1));
    assert!(put(&OrderRow { text: "forged".into(), known: OrderKnown::Seen, ..mine.clone() }, 2));
    assert!(put(&OrderRow { change_key: hex64(2), known: OrderKnown::Checked, ..mine.clone() }, 3), "the same order under another key");
    let held = s.node_orders(SERVER).unwrap();
    assert_eq!(held[0], mine, "a copy from somebody does not make ours one we only saw");
    assert_eq!(held.len(), 2);

    // A flood by one device falls on itself; what was checked stays.
    let big = pool_wire::MAX_ORDER_WIRE;
    assert!(put(&letter(5, "ann", 100, OrderKnown::Seen), 4));
    for n in 0..(MAX_ORDERS_BYTES as usize / big) + 5 {
        put(&letter(100 + n, "rogue", big, OrderKnown::Seen), 5 + n as i64);
    }
    let held = s.node_orders(SERVER).unwrap();
    assert!(held.iter().map(|r| r.text.len() as i64).sum::<i64>() <= MAX_ORDERS_BYTES);
    assert!(held.contains(&mine) && held.iter().any(|r| r.dev == "ann"));
    assert!(!put(&letter(999, "rogue", big, OrderKnown::Seen), 999), "and he hears that it was not kept");
    assert!(s.node_order_put(SERVER, &letter(1_000, "me", big + 1, OrderKnown::Made), 1).is_err());

    // Dated letters go once no mark can name them; those without a date end with their lock.
    let undated = OrderRow { at_ms: 0, ..letter(7, "me", 5, OrderKnown::Made) };
    assert!(put(&undated, 1));
    s.node_orders_prune(1_000 + ORDERS_KEEP_MS).unwrap();
    assert!(s.node_orders(SERVER).unwrap().contains(&mine), "on its last day");
    s.node_orders_prune(1_001 + ORDERS_KEEP_MS).unwrap();
    assert_eq!(s.node_orders(SERVER).unwrap(), [undated.clone()]);
    const { assert!(ORDERS_KEEP_MS > pool_wire::ORDERS_NAMED_DAYS * DAY, "kept longer than any mark names them") };
    assert!(s.node_order_drop(SERVER, &undated.id, &undated.change_key).unwrap());
}

#[test]
fn sn_f0a4_an_open_loss_is_never_forgotten() {
    let s = memory();
    let open = |n: usize, now: i64| s.pool_loss_open(SERVER, KEY, &format!("dev:{n}"), &hex64(n), now).unwrap();
    assert!(open(1, 1));
    assert!(!s.pool_loss_close(SERVER, KEY, &hex64(2), 2).unwrap(), "another order closes nothing");
    assert!(!s.pool_loss_close(SERVER, "other box", &hex64(1), 2).unwrap(), "nor another box");
    assert!(s.pool_loss_close(SERVER, KEY, &hex64(1), 2).unwrap());
    assert!(s.pool_losses(SERVER, KEY).unwrap()[0].closed);
    assert!(open(1, 3));
    let held = s.pool_losses(SERVER, KEY).unwrap();
    assert_eq!((held.len(), held[0].closed, held[0].since_ms), (1, false, 1), "open again, since the same day");
    assert!(s.pool_loss_open(SERVER, KEY, "no order yet", "", 1).unwrap());
    assert!(!s.pool_loss_close(SERVER, KEY, "", 2).unwrap(), "a loss without an order is closed by none");

    s.in_one_write(|| {
        for n in 2..MAX_LOSSES as usize {
            assert!(open(n, 4));
        }
        Ok(())
    })
    .unwrap();
    assert!(!open(50_000, 5), "full of open ones: said, not swallowed");
    assert!(open(3, 6), "one that is held opens all the same");
    assert!(s.pool_loss_close(SERVER, KEY, &hex64(7), 7).unwrap());
    assert!(open(50_000, 8), "a closed one makes room");
    assert!(!s.pool_losses(SERVER, KEY).unwrap().iter().any(|l| l.subject == "dev:7"));
}

#[test]
fn sn_f0a4_a_removal_is_noted_once() {
    let s = memory();
    let pair = |p: &str, d: &str| (p.to_owned(), d.to_owned());
    assert!(!s.removed_seen_begun(SERVER).unwrap());
    assert!(s.removed_seen_add("other", "ann", "old phone", 1).unwrap(), "another server");
    assert!(s.removed_seen_begin(SERVER, &[pair("ann", "old phone")], 1).unwrap());
    assert!(!s.removed_seen_begin(SERVER, &[pair("ben", "tablet")], 2).unwrap(), "the present state is taken once");
    assert!(s.removed_seen_begun(SERVER).unwrap());
    assert!(!s.removed_seen_add(SERVER, "ann", "old phone", 3).unwrap(), "seen before we watched");
    assert!(s.removed_seen_add(SERVER, "ben", "tablet", 3).unwrap(), "new, so a loss");
    assert!(!s.removed_seen_add(SERVER, "ben", "tablet", 4).unwrap());
    assert!(s.removed_seen_add(SERVER, "", "x", 4).is_err());
    for n in 0..MAX_SEEN_PER_PERSON + 5 {
        s.removed_seen_add(SERVER, "many", &format!("d{n}"), 10 + n).unwrap();
    }
    let many = s.removed_seen(SERVER, "many").unwrap();
    assert!(many.len() == MAX_SEEN_PER_PERSON as usize && many.contains(&format!("d{}", MAX_SEEN_PER_PERSON + 4)) && !many.contains("d0"));
    assert_eq!(s.removed_seen(SERVER, "ben").unwrap(), HashSet::from(["tablet".to_owned()]));
}

#[test]
fn sn_f0a4_an_answer_is_never_lost_to_a_later_one() {
    let s = memory();
    let set = |person: &str, answer: BoxAnswer, now: i64| s.box_choice_set(SERVER, &BoxChoice { person: person.into(), answer, until_ms: 77 }, now);
    set("ann", BoxAnswer::No, 1).unwrap();
    set("ben", BoxAnswer::Later, 2).unwrap();
    assert_eq!(s.box_choice(SERVER, "ben").unwrap().unwrap().until_ms, 77);
    assert_eq!(s.box_choice(SERVER, "ann").unwrap().unwrap().until_ms, 0, "only a Not now has a date");
    s.in_one_write(|| {
        for n in 2..MAX_CHOICES {
            set(&format!("p{n}"), BoxAnswer::Yes, 3)?;
        }
        Ok(())
    })
    .unwrap();
    set("new", BoxAnswer::No, 4).unwrap();
    assert!(s.box_choice(SERVER, "ben").unwrap().is_none(), "the Not now made room");
    assert!(set("newer", BoxAnswer::Yes, 5).is_err(), "no yes or no does");
    set("ann", BoxAnswer::Yes, 6).unwrap();
    assert_eq!(s.box_choice(SERVER, "ann").unwrap().unwrap().answer, BoxAnswer::Yes);
    s.conn_for_test().execute("UPDATE box_choices SET answer = 'sometimes' WHERE person = 'ann'", []).unwrap();
    assert_eq!(s.box_choice(SERVER, "ann").unwrap().unwrap().answer, BoxAnswer::No, "a later version's word is no yes");
}

/// One of everything, for `server`.
fn fill(s: &MessageStore, server: &str) {
    for r in [said("node", "ann", 1, StatementState::Counts), StatementRow { own: true, ..said("node", "me", 2, StatementState::Counts) }, StatementRow { own: true, ..said("gone", "me", 1, StatementState::Counts) }] {
        assert_eq!(s.server_statement_put(server, &r, 1).unwrap(), StatementPut::Stored);
    }
    assert!(s.node_order_put(server, &letter(1, "me", 5, OrderKnown::Made), 1).unwrap());
    assert!(s.pool_loss_open(server, KEY, "min", &hex64(1), 1).unwrap());
    assert!(s.removed_seen_begin(server, &[("ann".into(), "phone".into())], 1).unwrap());
    s.pool_pass_set(server, "dev", &PassRow { pass: "p".into(), ln: 7, exp_s: 9 }, 1).unwrap();
    for (person, answer) in [("ann", BoxAnswer::Yes), ("ben", BoxAnswer::No), (EVERYBODY, BoxAnswer::Yes)] {
        s.box_choice_set(server, &BoxChoice { person: person.into(), answer, until_ms: 0 }, 1).unwrap();
    }
}

const TABLES: [&str; 6] = ["server_nodes", "node_orders", "pool_losses", "removed_seen", "pool_passes", "box_choices"];

fn rows(s: &MessageStore, server: &str) -> [i64; 6] {
    TABLES.map(|t| s.conn_for_test().query_row(&format!("SELECT COUNT(*) FROM {t} WHERE server = ?1"), [server], |r| r.get(0)).unwrap())
}

#[test]
fn sn_f0a4_what_goes_with_a_server() {
    for deleted in [false, true] {
        let s = memory();
        fill(&s, SERVER);
        fill(&s, "stays");
        assert_eq!(rows(&s, SERVER), [3, 1, 1, 2, 1, 3], "premise");
        if deleted { s.server_boxes_forget(SERVER).unwrap() } else { s.delete_server_state(SERVER).unwrap() }
        assert_eq!(rows(&s, SERVER), [1, 0, 0, 0, 0, 1]);
        let left = s.server_statements(SERVER).unwrap();
        assert!(left[0].own && left[0].kind == "node", "our own box still holds the server's space");
        assert_eq!(s.box_choices(SERVER).unwrap()[0].person, "ben", "a no is not taken back by leaving");
        assert!(s.server_statement_drop(SERVER, &left[0].id).unwrap());
        assert_eq!(rows(&s, "stays"), [3, 1, 1, 2, 1, 3]);
    }
}

/// A backup and a linked device get the list, the losses and the person's answers; a pass
/// and the letters this device made never leave it. A new device on this machine keeps all
/// but the old one's pass.
#[test]
fn sn_f0a4_what_travels_to_another_device() {
    let s = memory();
    fill(&s, SERVER);
    s.forget_device_secrets().unwrap();
    assert_eq!(rows(&s, SERVER), [3, 1, 1, 2, 0, 3], "after a phrase restore here");
    s.pool_pass_set(SERVER, "dev", &PassRow { pass: "p".into(), ln: 7, exp_s: 9 }, 1).unwrap();
    s.scrub_device_secrets().unwrap();
    assert_eq!(rows(&s, SERVER), [3, 0, 1, 2, 0, 3], "in a copy");
}

#[test]
fn sn_f0a4_a_pass_is_one_devices() {
    let s = memory();
    let pass = |ln: u64| PassRow { pass: format!("pass {ln}"), ln, exp_s: 9 };
    s.pool_pass_set(SERVER, "dev", &pass(7), 1).unwrap();
    s.pool_pass_set(SERVER, "dev", &pass(8), 2).unwrap();
    assert_eq!(s.pool_pass(SERVER, "dev").unwrap(), Some(pass(8)), "the newest alone");
    assert_eq!(s.pool_pass(SERVER, "other").unwrap(), None);
    assert!(!format!("{:?}", pass(8)).contains("pass 8"), "never in a log");
    assert!(s.pool_pass_set(SERVER, "dev", &PassRow { pass: "x".repeat(pool_wire::MAX_PASS2_WIRE + 1), ..pass(9) }, 3).is_err());
    s.pool_pass_drop(SERVER, "dev").unwrap();
    assert_eq!(s.pool_pass(SERVER, "dev").unwrap(), None);
}

/// A box whose owner gave space to servers is full for a file that fitted before, not too
/// small for it.
#[test]
fn sn_f0a4_space_given_away_reads_as_full() {
    use super::blob_send::StatusFacts;
    let now = StatusFacts { accepting: true, quota_bytes: 1 << 20, max_file_bytes: None, byte_caps: vec![] };
    let size = 5 << 20;
    assert_eq!(now.clone().remembering(1 << 30, size), StatusFacts { accepting: false, quota_bytes: 1 << 30, ..now.clone() });
    for (had, size) in [(1 << 30, 1_000), (2 << 20, size), (0, size)] {
        assert_eq!(now.clone().remembering(had, size), now, "had {had}, {size} bytes");
    }
}

// ── the messages ────────────────────────────────────────────────────────────

struct Loop {
    device: crate::identity::native_identity::NativeKeypair,
    states: HashMap<String, ServerState>,
    tx: mpsc::Sender<NetworkEvent>,
    ws: mpsc::UnboundedSender<WsCommand>,
    heard: mpsc::UnboundedReceiver<WsCommand>,
    rooms: HashMap<String, HashSet<String>>,
    sid: String,
    people: [String; 3],
}

impl Loop {
    fn new() -> Loop {
        let (state, people) = server();
        let sid = state.server_id.clone();
        let (ws, heard) = mpsc::unbounded_channel();
        Loop { device: keys(1).0, states: HashMap::from([(sid.clone(), state)]), tx: mpsc::channel(8).0, ws, heard, rooms: HashMap::new(), sid, people }
    }

    fn around(&self) -> Around<'_> {
        Around {
            device: &self.device,
            local_master: &self.people[0],
            server_states: &self.states,
            event_tx: &self.tx,
            ws_cmd_tx: &self.ws,
            ws_room_peers: &self.rooms,
            db_path: ":memory:",
            db_passphrase: "",
        }
    }

    async fn hears(&self, from: &str, msg: HavenMessage) -> bool {
        server_nodes::on_message(&self.around(), from, 1, msg).await
    }
}

fn six(server: &str) -> [HavenMessage; 6] {
    let server = server.to_owned();
    let texts = || vec!["{\"at\":1}".to_owned()];
    [
        HavenMessage::StoragePassAsk { server: server.clone(), nonce: 1 },
        HavenMessage::StoragePassGrant { server: server.clone(), nonce: 1, pass: "cA".into() },
        HavenMessage::ServerNodesAsk { server: server.clone(), nonce: 1 },
        HavenMessage::ServerNodesPage { server: server.clone(), nonce: Some(1), statements: texts().into(), more: false },
        HavenMessage::NodeOrders { server: server.clone(), links: texts().into(), orders: texts().into() },
        HavenMessage::NodeReach { server, node: "0a".repeat(16), ok: false, why: "silent".into() },
    ]
}

/// A new message goes to a member's device and is heard from one alone.
#[tokio::test]
#[allow(clippy::await_holding_lock)]
async fn sn_f0a4_only_members_speak_about_boxes() {
    let _g = off::guard();
    let mut l = Loop::new();
    let (sid, ann, ben, eve) = (l.sid.clone(), l.people[1].clone(), l.people[2].clone(), keys(9).1);
    l.states.get_mut(&sid).unwrap().author_checked(CrdtPayload::MemberRemoved { peer_id: ben.clone(), seen: None }).expect("kicked");
    let meeting = super::conference::conf_server_id("room");
    l.states.insert(meeting.clone(), l.states[&sid].clone());
    for msg in six(&sid) {
        let kind = msg.wire_kind();
        assert!(l.hears(&ann, msg.clone()).await, "{kind}");
        for (from, who) in [(&ben, "kicked"), (&eve, "a stranger")] {
            assert!(!l.hears(from, msg.clone()).await, "{kind} from {who}");
            assert!(!server_nodes::tell(&l.around(), from, &msg), "{kind} to {who}");
        }
        assert!(server_nodes::tell(&l.around(), &ann, &msg), "{kind}");
    }
    for elsewhere in ["", "not ours", meeting.as_str()] {
        for msg in six(elsewhere) {
            assert!(!server_nodes::tell(&l.around(), &ann, &msg) && !l.hears(&ann, msg).await, "{elsewhere:?}");
        }
    }
    // Quiet, and lost for a device that cannot be reached now: nothing waits for a phone.
    let mut sent = 0;
    while let Ok(cmd) = l.heard.try_recv() {
        let WsCommand::Carry { device, no_session, .. } = cmd else { panic!("only carried") };
        assert_eq!((device, no_session), (ann.clone(), NoSession::DropQuiet));
        sent += 1;
    }
    assert_eq!(sent, 6);

    let nd = "0123456789abcdef";
    assert!(server_nodes::on_digest(&l.around(), &ann, &sid, Some(nd)));
    for (from, server, nd) in [(&eve, sid.as_str(), Some(nd)), (&ann, "not ours", Some(nd)), (&ann, sid.as_str(), None), (&ann, sid.as_str(), Some("0123")), (&ann, sid.as_str(), Some("0123456789abcdeg"))] {
        assert!(!server_nodes::on_digest(&l.around(), from, server, nd), "{server} {nd:?}");
    }
}

/// Larger or longer than we would ever send: not heard at all.
#[tokio::test]
#[allow(clippy::await_holding_lock)]
async fn sn_f0a4_a_message_about_boxes_has_a_size() {
    let _g = off::guard();
    let l = Loop::new();
    let (sid, ann) = (l.sid.clone(), l.people[1].clone());
    let grant = |len: usize| HavenMessage::StoragePassGrant { server: sid.clone(), nonce: 1, pass: "a".repeat(len) };
    assert!(l.hears(&ann, grant(pool_wire::MAX_PASS2_WIRE)).await && !l.hears(&ann, grant(pool_wire::MAX_PASS2_WIRE + 1)).await);
    let page = |one: usize| HavenMessage::ServerNodesPage { server: sid.clone(), nonce: None, statements: vec!["a".repeat(one); 4].into(), more: false };
    assert!(l.hears(&ann, page(MAX_MESSAGE / 4)).await && !l.hears(&ann, page(MAX_MESSAGE / 4 + 1)).await);
    let orders = |one: usize| HavenMessage::NodeOrders { server: sid.clone(), links: vec!["a".repeat(one)].into(), orders: vec!["a".repeat(one)].into() };
    assert!(l.hears(&ann, orders(MAX_MESSAGE / 2)).await && !l.hears(&ann, orders(MAX_MESSAGE / 2 + 1)).await);
    let reach = |node: String, why: &str| HavenMessage::NodeReach { server: sid.clone(), node, ok: false, why: why.into() };
    assert!(l.hears(&ann, reach("0a".repeat(16), "")).await);
    for (node, why) in [("0a".repeat(15), ""), ("0A".repeat(16), ""), ("0a".repeat(16), "Not A Word"), ("0a".repeat(16), &*"a".repeat(33))] {
        assert!(!l.hears(&ann, reach(node.clone(), why)).await, "{node} {why}");
    }
}

/// One odd text costs itself alone, in whichever list; so does a list past its number.
#[test]
fn sn_f0a4_a_bad_text_never_costs_its_neighbours() {
    let odd = serde_json::json!(["one", 5, null, {"later": 1}, ["x"], "two"]);
    let page: HavenMessage = serde_json::from_value(serde_json::json!({"type": "server_nodes_page", "server": "s", "statements": odd, "later": {"a": 1}})).unwrap();
    let HavenMessage::ServerNodesPage { statements, nonce: None, more: false, .. } = page else { panic!("a page") };
    assert_eq!((statements.kept, statements.odd), (vec!["one".to_owned(), "two".to_owned()], 4));
    let orders: HavenMessage = serde_json::from_value(serde_json::json!({"type": "node_orders", "server": "s", "links": odd, "orders": vec!["x"; 20]})).unwrap();
    let HavenMessage::NodeOrders { links, orders, .. } = orders else { panic!("orders") };
    assert_eq!((links.kept.len(), orders.kept.len(), orders.odd), (2, node_orders::MESSAGE_ORDERS, 12));
    // Every field can be missing: a later version may leave one out.
    for msg in six("s") {
        let bare = serde_json::json!({ "type": msg.wire_kind() });
        assert!(serde_json::from_value::<HavenMessage>(bare).is_ok(), "{}", msg.wire_kind());
    }
}

/// Lists are cut by what they weigh as they travel, never by number alone; nothing is lost
/// on the way, and a letter never comes before its link.
#[test]
fn sn_f0a4_orders_fill_a_message_by_bytes() {
    // Nothing weighs more than quotes: each is two bytes once it is a string in JSON.
    let heavy: Vec<String> = (0..9).map(|n| format!("{n}{}", "\"".repeat(pool_wire::MAX_ORDER_WIRE - 1))).collect();
    let links: Vec<String> = (0..300).map(|n| format!("link {n} {}", "l".repeat(900))).collect();
    let sent = node_orders::messages("s", links.clone(), heavy.clone());
    let (mut got_links, mut got_orders) = (Vec::new(), Vec::new());
    for msg in &sent {
        let json = carried_json(msg).unwrap();
        assert!(json.len() <= MAX_MESSAGE, "{} bytes", json.len());
        let MessageEnvelope::Carried { msg, .. } = serde_json::from_str(&json).unwrap() else { panic!("carried") };
        let HavenMessage::NodeOrders { links, orders, .. } = *msg else { panic!("orders") };
        assert!(got_orders.is_empty() || links.kept.is_empty(), "links first");
        assert_eq!(links.odd + orders.odd, 0);
        got_links.extend(links.kept);
        got_orders.extend(orders.kept);
    }
    assert_eq!((got_links, got_orders), (links, heavy));

    let small = node_orders::messages("s", Vec::new(), vec!["{}".into(); 17]);
    let lens: Vec<usize> = small.iter().map(|m| if let HavenMessage::NodeOrders { orders, .. } = m { orders.kept.len() } else { 0 }).collect();
    assert_eq!(lens, [8, 8, 1]);
    let links = node_orders::messages("s", vec!["{}".into(); 257], Vec::new());
    assert_eq!(links.len(), 2, "256 links at most");
    assert!(node_orders::messages("s", Vec::new(), Vec::new()).is_empty());

    let statements: Vec<String> = (0..130).map(|n| format!("{n}{}", "\"".repeat(pool_wire::MAX_STATEMENT_WIRE - 4))).collect();
    let pages = server_nodes::pages("s", Some(4), statements.clone());
    let mut got = Vec::new();
    for (i, page) in pages.iter().enumerate() {
        assert!(carried_json(page).unwrap().len() <= MAX_MESSAGE);
        let HavenMessage::ServerNodesPage { statements, more, nonce: Some(4), .. } = page else { panic!("a page") };
        assert!(statements.kept.len() <= server_nodes::PAGE_STATEMENTS);
        assert_eq!(*more, i + 1 < pages.len());
        got.extend(statements.kept.clone());
    }
    assert_eq!(got, statements);
}

/// Every `type` an app of 0.16 reads, in an envelope or as a message.
const KNOWN_TO_016: &[&str] = &[
    "age_gate_sync", "auto_dl_pref", "call_accept", "call_answered_elsewhere", "call_audio_state", "call_busy", "call_end", "call_ice", "call_invite",
    "call_media_restart", "call_recording_state", "call_reject", "call_screen_answer", "call_screen_ice", "call_screen_offer", "call_screen_state",
    "call_screen_watch", "call_sdp_answer", "call_sdp_offer", "call_sig", "call_video_state", "carried", "ch", "ch_hint", "ch_sync", "ch_sync_req",
    "conf_chat", "conf_ended", "conf_join_denied", "conf_join_req", "conf_kicked", "conf_lobby", "crdt_op", "delete", "destroy_identity",
    "device_kind", "dm", "dm_sib_sync", "dm_sib_sync_req", "dm_sync", "dm_sync_req", "door_ask", "door_grant", "edit", "emote_assets",
    "emote_request", "encrypted", "file_hdr", "file_req", "file_unavail", "friend_accept", "friend_card", "friend_list_request", "friend_list_sync",
    "friend_reject", "friend_remove", "friend_request", "fwd_attach", "fwd_detach", "fwd_egress_answer", "fwd_egress_offer", "fwd_error",
    "fwd_ingest_answer", "fwd_ingest_offer", "fwd_stream_auth", "fwd_stream_register", "fwd_stream_unregister", "identity_destroyed", "join_rejected",
    "join_request", "join_resolved", "join_sealed", "join_withdrawn", "key_bundle", "key_request", "link_declined", "link_pake", "link_pake_reply",
    "link_sealed", "link_snapshot_ack", "lp_set", "meeting_sealed", "member_kick", "mls_commit", "mls_commit_catchup", "mls_epoch_probe", "mls_kp",
    "mls_kp_ack", "mls_kp_forward", "mls_kp_req", "mls_msg", "mls_update_turn", "mls_update_turn_commit", "mls_update_turn_declined", "mls_welcome",
    "node_book", "node_choice", "node_health", "node_offer", "notif_hint", "overlay_look_answer", "overlay_look_ask", "peer_exchange",
    "personal_emote_sync", "profile_card", "profile_relay", "profile_request", "profile_request_for", "profile_update", "reaction", "read_markers",
    "recovery_hello", "recovery_sealed", "recovery_shard_received", "recovery_stop", "recovery_transfer_plan", "recovery_welcome", "roster_notice",
    "roster_sync", "rtc_answer", "rtc_ice", "rtc_offer", "session_ack", "settled_ask", "settled_out", "shard_ack", "shard_delete", "shard_migrate",
    "shard_req", "shard_resp", "shard_store", "shared_servers", "sib_server_announce", "sibling_call_state", "sibling_state_sync_request",
    "srv_profile", "srv_snapshot", "srv_typing", "status_update", "sync_request", "sync_response", "typing", "unreaction", "vault_manifest",
    "vc_audio_state", "vc_camera_state", "vc_fwd_want", "vc_ice", "vc_join", "vc_leave", "vc_leg_restart", "vc_move", "vc_recording_state",
    "vc_reneg_answer", "vc_reneg_offer", "vc_screen_answer", "vc_screen_assign", "vc_screen_feed_state", "vc_screen_ice", "vc_screen_offer",
    "vc_screen_state", "vc_screen_watch", "vc_sdp_answer", "vc_sdp_offer",
];

/// What an app of 0.16 makes of a carried message: nothing, when it does not know its type.
fn read_by_016(json: &str) -> Option<String> {
    let v: serde_json::Value = serde_json::from_str(json).ok()?;
    let msg = v.get("msg")?;
    let kind = msg.get("type")?.as_str()?;
    KNOWN_TO_016.contains(&kind).then(|| kind.to_owned())
}

/// An app of 0.16 drops all six. Its push fetch shows a banner for an envelope it cannot
/// read, so none may wait at the relay for a phone that is away: live only, sent quiet, and
/// kept by no fetch.
#[test]
fn sn_f0a4_an_app_of_016_drops_them_and_no_phone_rings() {
    let old = carried_json(&HavenMessage::NodeHealth { note: Default::default() }).unwrap();
    assert_eq!(read_by_016(&old).as_deref(), Some("node_health"), "premise: it reads what it knows");
    for msg in six("s") {
        let kind = msg.wire_kind();
        assert_eq!(read_by_016(&carried_json(&msg).unwrap()), None, "{kind}");
        assert_eq!(msg.lane(), Lane::Carried, "{kind}: never readable by the relay");
        assert!(msg.live_only(), "{kind}");
        assert_eq!(msg.server_scope().as_deref(), Some("s"), "{kind}: nothing leaves for a refused server");
        assert!(!super::fetch_keep::durable(&msg), "{kind}");
        let answers = matches!(msg, HavenMessage::StoragePassGrant { .. } | HavenMessage::ServerNodesPage { .. });
        let carried = MessageEnvelope::Carried { at_ms: 1, msg: Box::new(msg) };
        assert!(carried.live_only(), "{kind}");
        assert_eq!(carried.answers_an_ask(), answers, "{kind}");
    }
}

/// `nd` beside `rl`: an older app reads past it, and without a statement there is none.
#[test]
fn sn_f0a4_a_sync_without_a_box_looks_as_before() {
    #[derive(serde::Deserialize)]
    struct Ask016 {
        server_id: String,
        state_vector_json: String,
    }
    let ask = serde_json::json!({"type": "sync_request", "server_id": "s", "state_vector_json": "{}"});
    let answer = serde_json::json!({"type": "sync_response", "server_id": "s", "ops_json": "[]"});
    for old in [&ask, &answer] {
        let read: HavenMessage = serde_json::from_value(old.clone()).unwrap();
        assert_eq!(serde_json::to_value(&read).unwrap(), *old);
    }
    let mut new = ask;
    new["nd"] = "0123456789abcdef".into();
    let read: HavenMessage = serde_json::from_value(new.clone()).unwrap();
    assert!(matches!(&read, HavenMessage::SyncRequest { nd: Some(nd), rl: None, .. } if nd == "0123456789abcdef"));
    assert_eq!(serde_json::to_value(&read).unwrap(), new);
    let old: Ask016 = serde_json::from_value(new).unwrap();
    assert_eq!((old.server_id.as_str(), old.state_vector_json.as_str()), ("s", "{}"));
}

/// Our ask names the list once it has a counting statement, and only what counts for all.
#[test]
fn sn_f0a4_an_ask_names_the_list() {
    let _g = off::guard();
    let w = off::world(Ident::new(30, 1), &[]);
    let db = w._tmp.path().join("node_offer.db").to_string_lossy().into_owned();
    let (state, [_, ann, _]) = server();
    let sid = state.server_id.clone();
    let mut sync = super::op_sync::OpSync::default();
    sync.set_store(&db, &"ab".repeat(32), &w.me.master());
    let mut nd = || match sync.ask(&state, &[], &ann, None, None) {
        HavenMessage::SyncRequest { nd, .. } => nd,
        _ => panic!("an ask"),
    };
    assert_eq!(nd(), None, "no box, no field");
    for (n, state) in [(1, StatementState::Mine), (2, StatementState::Waits), (3, StatementState::Held)] {
        w.store.server_statement_put(&sid, &said("node", &format!("p{n}"), n, state), 1).unwrap();
    }
    assert_eq!(nd(), None, "what only this device counts is nobody else's business");
    w.store.server_statement_put(&sid, &said("node", "p4", 4, StatementState::Counts), 1).unwrap();
    let one = nd().expect("a counting statement");
    assert!(one.len() == 16 && one.bytes().all(|b| b.is_ascii_hexdigit()));
    w.store.server_statement_put(&sid, &said("gone", "p5", 5, StatementState::Counts), 1).unwrap();
    let two = nd().unwrap();
    assert_ne!(one, two);
    assert_eq!(server_nodes::wire_digest(&db, &"ab".repeat(32), &sid), Some(two));
}

/// The hourly tidying: a deleted server's rows, and letters no mark names.
#[test]
fn sn_f0a4_the_timer_tidies_up() {
    let _g = off::guard();
    let w = off::world(Ident::new(30, 1), &[]);
    let db = w._tmp.path().join("node_offer.db").to_string_lossy().into_owned();
    fill(&w.store, SERVER);
    fill(&w.store, "stays");
    pool_care::tidy(&db, &"ab".repeat(32), &[SERVER.to_owned()]);
    assert_eq!(rows(&w.store, SERVER), [1, 0, 0, 0, 0, 1]);
    assert_eq!(rows(&w.store, "stays"), [3, 0, 1, 2, 1, 3], "its letter is from 1970");
}

// ── review ──────────────────────────────────────────────────────────────────

/// A removed phone still holds the master key, so it can sign a box of its own under our
/// name. The list refused it (`Held`, no box of a device we count): our app must not talk to it as to our own box.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[allow(clippy::await_holding_lock)]
async fn sn_f0a4_rv_a_box_under_our_name_is_not_yet_our_box() {
    let m = Mine::new();
    let (me, other) = (m.me(), KEY.replace("ab", "cd"));
    let row = StatementRow { state: StatementState::Held, own: false, ..listed(&me, &other) };
    assert_eq!(m.w.store.server_statement_put(SERVER, &row, 1).unwrap(), StatementPut::Stored);
    assert!(!m.asks_key(&me, &other).await, "a refused statement in our name opens the door");
}

/// The owner deleted the server. Its state stays as a shell and its rows until the hourly
/// tidying, but nobody's box there may hear from us any more.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[allow(clippy::await_holding_lock)]
async fn sn_f0a4_rv_a_deleted_server_reaches_no_box() {
    let m = Mine::new();
    let friend = m.friend();
    let (mut state, _) = server();
    let save = |s: &ServerState| m.w.store.save_server_state(SERVER, &serde_json::to_string(s).unwrap()).unwrap();
    save(&state);
    assert!(m.asks(&friend).await, "premise");
    state.deleted = true;
    save(&state);
    assert!(!m.asks(&friend).await, "a deleted server");
}

/// The block list in memory is filled once, at the start, and stays empty when that read
/// fails. The store says he is blocked, and everything else is read from there.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[allow(clippy::await_holding_lock)]
async fn sn_f0a4_rv_a_block_the_start_did_not_read_is_a_no() {
    let m = Mine::new();
    let friend = m.friend();
    m.w.store.block_peer(&friend).unwrap();
    assert!(blocklist::holds_now(&friend) == Some(false), "premise: the list in memory missed it");
    assert!(!m.asks(&friend).await);
}

/// An order's id does not cover its signatures, so anybody can send a broken copy of it
/// first. That copy must not keep the honest one out.
#[test]
fn sn_f0a4_rv_a_broken_copy_keeps_no_honest_letter_out() {
    let s = memory();
    let honest = OrderRow { change_key: String::new(), ..letter(1, "staff", 20, OrderKnown::Seen) };
    let broken = OrderRow { text: "the same order, signatures broken".into(), ..honest.clone() };
    s.node_order_put(SERVER, &broken, 1).unwrap();
    s.node_order_put(SERVER, &honest, 2).unwrap();
    assert!(s.node_orders(SERVER).unwrap().iter().any(|r| r.text == honest.text), "the honest letter was dropped as known");
}

/// A letter nobody checked names its device by its own word, so a flood in somebody else's
/// name must not be charged to her.
#[test]
fn sn_f0a4_rv_a_flood_in_her_name_costs_her_nothing() {
    let s = memory();
    let big = pool_wire::MAX_ORDER_WIRE;
    for n in 0..MAX_ORDERS_BYTES as usize / big {
        s.node_order_put(SERVER, &letter(100 + n, "ann", big, OrderKnown::Seen), 1 + n as i64).unwrap();
    }
    let hers = letter(1, "ann", big, OrderKnown::Seen);
    assert!(s.node_order_put(SERVER, &hers, 9_000).unwrap(), "refused, because of letters she never wrote");
}

/// `nd` goes to members alone: a sync ask can also go to a device that is none (a re-entry
/// asks the friends who named the server).
#[test]
fn sn_f0a4_rv_an_ask_to_a_stranger_names_no_list() {
    let _g = off::guard();
    let w = off::world(Ident::new(30, 1), &[]);
    let db = w._tmp.path().join("node_offer.db").to_string_lossy().into_owned();
    let (state, _) = server();
    w.store.server_statement_put(&state.server_id, &said("node", "p4", 4, StatementState::Counts), 1).unwrap();
    let mut sync = super::op_sync::OpSync::default();
    sync.set_store(&db, &"ab".repeat(32), &w.me.master());
    let HavenMessage::SyncRequest { nd, .. } = sync.ask(&state, &[], &keys(9).1, None, None) else { panic!("an ask") };
    assert_eq!(nd, None);
}
