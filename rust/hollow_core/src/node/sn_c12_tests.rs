//! Server storage boxes: the list and the passes, over several devices with a store, a
//! server state and a book of their own. Messages go from device to device by hand, so
//! nothing here waits; clocks are moved instead. Whole nodes are in
//! `sn_c12_harness_tests.rs`.

use std::collections::{BTreeMap, HashMap, HashSet};

use base64::Engine;
use ed25519_dalek::SigningKey;
use tokio::sync::mpsc;

use super::hbp_client::BoxNo;
use super::join_lock::{self, NewLock};
use super::lock_keeper::LockKeeper;
use super::node_offer::tests::{guard, now, Ident};
use super::pool_pass::{self, After};
use super::pool_wire::{self, Class, NodeBody, Pass2, Refused, ScopeMade, Statement, StatementBody};
use super::roster_book;
use super::server_nodes::list::{self, Devices, Judge, Took};
use super::server_nodes::{self, Around};
use super::types::{HavenMessage, MessageEnvelope, NetworkEvent};
use super::ws_client::WsCommand;
use crate::crdt::hlc::HlcTimestamp;
use crate::crdt::operations::{CrdtPayload, JoinAsk, JoinSecret, MemberRole};
use crate::crdt::server_state::ServerState;
use crate::identity::native_identity::NativeKeypair;
use crate::identity::roster::Roster;
use crate::storage::messages::server_boxes::{BoxAnswer, PassRow, StatementState as State, MAX_NODES_PER_PERSON};
use crate::storage::MessageStore;

const PASS: &str = "abababababababababababababababababababababababababababababababab";
const MIN: i64 = 60_000;
const HOUR: i64 = 60 * MIN;
/// The people of most tests: the server's owner, a moderator, two members.
const OWNER: usize = 0;
const MODERATOR: usize = 1;
const ANN: usize = 2;
const BEN: usize = 3;

struct Phone {
    who: usize,
    device: NativeKeypair,
    m: NativeKeypair,
    master: String,
    db: String,
    store: MessageStore,
    states: HashMap<String, ServerState>,
    rooms: HashMap<String, HashSet<String>>,
    locks: LockKeeper,
    ws: mpsc::UnboundedSender<WsCommand>,
    out: mpsc::UnboundedReceiver<WsCommand>,
    tx: mpsc::Sender<NetworkEvent>,
    _rx: mpsc::Receiver<NetworkEvent>,
    _dir: crate::test_tmp::TestDir,
}

impl Phone {
    fn id(&self) -> String {
        self.device.peer_id()
    }

    fn around(&self) -> Around<'_> {
        Around {
            device: &self.device,
            local_master: &self.master,
            server_states: &self.states,
            event_tx: &self.tx,
            ws_cmd_tx: &self.ws,
            ws_room_peers: &self.rooms,
            db_path: &self.db,
            db_passphrase: PASS,
        }
    }

    fn tick(&self) {
        server_nodes::tick(&self.around(), &self.locks, &self.m);
    }
}

fn pk(kp: &NativeKeypair) -> String {
    base64::engine::general_purpose::STANDARD.encode(kp.public_key_protobuf())
}

struct Net {
    ids: Vec<Ident>,
    rosters: Vec<Roster>,
    sid: String,
    /// The server as its owner has it.
    state: ServerState,
    lock: NewLock,
    /// Who gets the change key of the next lock.
    staff: Vec<usize>,
    phones: Vec<Phone>,
    /// (from, to, kind) of every message that went.
    went: Vec<(usize, String, String)>,
    _g: std::sync::MutexGuard<'static, ()>,
}

impl Net {
    /// `people` identities of two devices each, and a phone for the first device of the
    /// first `phones` of them. The second one is a moderator.
    fn new(people: usize, phones: usize) -> Net {
        let g = guard();
        server_nodes::reset_for_test();
        let ids: Vec<Ident> = (0..people).map(|i| Ident::new(10 + 5 * i as u8, 2)).collect();
        let rosters: Vec<Roster> = ids.iter().map(Ident::roster).collect();
        for i in &ids {
            for d in &i.d {
                super::resolver::update(&d.peer_id(), &i.master());
            }
        }
        let owner = &ids[OWNER];
        let (mut state, _) = ServerState::found("S".into(), owner.master(), owner.m.clone(), pk(&owner.m));
        let sid = state.server_id.clone();
        for i in &ids[1..] {
            let ask = JoinAsk::sign(&sid, 1, &i.m);
            let add = CrdtPayload::MemberAdded { peer_id: i.master(), display_name: "m".into(), follow: None, ask: Some(ask) };
            state.author_checked(add).expect("the owner admits");
        }
        let lock = join_lock::mint_owner_base(&sid, 1, &owner.m, state.founding_nonce().as_deref(), &owner.d[0]).unwrap();
        let mut net = Net { ids, rosters, sid, state, lock, staff: vec![OWNER], phones: Vec::new(), went: Vec::new(), _g: g };
        if people > MODERATOR {
            net.role(MODERATOR, MemberRole::Moderator);
            net.staff.push(MODERATOR);
        }
        net.fold_lock();
        for who in 0..phones {
            net.phone(who, 0);
        }
        net.everybody_online();
        net
    }

    fn phone(&mut self, who: usize, dev: usize) -> usize {
        let dir = crate::test_tmp::tempdir().unwrap();
        let db = dir.path().join("c12.db").to_string_lossy().into_owned();
        let store = MessageStore::open(&db, PASS).unwrap();
        let (device, m, master) = (self.ids[who].d[dev].clone(), self.ids[who].m.clone(), self.ids[who].master());
        for r in &self.rosters {
            roster_book::merge_for_test(&store, r, &master, &device.peer_id());
        }
        let (ws, out) = mpsc::unbounded_channel();
        let (tx, rx) = mpsc::channel(64);
        self.phones.push(Phone {
            who, device, m, master, db, store, states: HashMap::new(), rooms: HashMap::new(), locks: LockKeeper::default(), ws, out, tx, _rx: rx, _dir: dir,
        });
        let at = self.phones.len() - 1;
        self.hears_of_server(at);
        self.reads_lock(at);
        at
    }

    fn role(&mut self, who: usize, role: MemberRole) {
        let at = HlcTimestamp { physical_ms: u64::MAX / 2, counter: self.went.len() as u32, actor: self.ids[OWNER].master() };
        let rank = role.priority();
        self.state.roles.insert(self.ids[who].master(), crate::crdt::admin_lww::AdminLwwReg::new(role, at, rank));
    }

    fn fold_lock(&mut self) {
        let grants: BTreeMap<String, String> = self
            .staff
            .iter()
            .filter_map(|w| join_lock::seal_grant(&self.sid, &self.lock.link.change, &self.ids[*w].master(), &self.ids[*w].dev(0), &self.lock.change))
            .collect();
        let door = Some(JoinSecret(hex::encode(self.lock.door.as_slice())));
        let op = self.state.create_op(CrdtPayload::JoinLock { link: self.lock.link.clone(), door, grants });
        let _ = self.state.apply_op(&op);
        assert_eq!(self.state.join_lock.chain().last().map(|l| l.n), Some(self.lock.link.n), "setup: the lock folds in");
    }

    /// The owner's app moves the lock; no phone has heard of it yet.
    fn move_lock(&mut self) {
        let owner = &self.ids[OWNER];
        self.lock = join_lock::mint_successor(&self.sid, &self.lock.link, &self.lock.change, &owner.master(), &owner.d[0]).unwrap();
        self.fold_lock();
    }

    /// Phone `at` has the server as the owner has it now.
    fn hears_of_server(&mut self, at: usize) {
        let mut s = self.state.clone();
        let m = &self.ids[self.phones[at].who].m;
        s.set_signer(m.clone(), pk(m));
        self.phones[at].states.insert(self.sid.clone(), s);
    }

    /// Phone `at` sees what the relay shows now.
    fn reads_lock(&mut self, at: usize) {
        let chain = self.state.join_lock.chain();
        let (sid, p) = (&self.sid, &mut self.phones[at]);
        let _ = p.locks.on_chain(sid, chain, None, &p.states[sid]);
        server_nodes::note_tip(&p.id(), sid, p.locks.relay_tip(sid));
    }

    fn all_hear(&mut self) {
        for at in 0..self.phones.len() {
            self.hears_of_server(at);
            self.reads_lock(at);
        }
    }

    fn online(&mut self, who: &[usize]) {
        let ids: HashSet<String> = who.iter().map(|p| self.phones[*p].id()).collect();
        for (i, p) in self.phones.iter_mut().enumerate() {
            let seen = if who.contains(&i) { ids.clone() } else { HashSet::new() };
            p.rooms = HashMap::from([(self.sid.clone(), seen)]);
        }
    }

    fn everybody_online(&mut self) {
        self.online(&(0..self.phones.len()).collect::<Vec<_>>());
    }

    /// Delivers what the phones said until nobody says anything more.
    async fn pump(&mut self) {
        loop {
            let mut post = Vec::new();
            for (i, p) in self.phones.iter_mut().enumerate() {
                while let Ok(cmd) = p.out.try_recv() {
                    if let WsCommand::Carry { device, json, .. } = cmd {
                        post.push((i, device, json));
                    }
                }
            }
            if post.is_empty() {
                return;
            }
            for (from, to, json) in post {
                let kind = serde_json::from_str::<serde_json::Value>(&json).unwrap()["msg"]["type"].as_str().unwrap().to_owned();
                self.went.push((from, to.clone(), kind));
                let Ok(MessageEnvelope::Carried { msg, at_ms }) = serde_json::from_str(&json) else { panic!("{json}") };
                let Some(hears) = self.phones.iter().find(|p| p.id() == to && p.rooms[&self.sid].contains(&to)) else { continue };
                server_nodes::on_message(&hears.around(), &self.phones[from].id(), at_ms, *msg).await;
            }
        }
    }

    /// One tick on every phone, and what comes of it.
    async fn tick(&mut self) {
        self.phones.iter().for_each(Phone::tick);
        self.pump().await;
    }

    fn sent(&self, kind: &str) -> usize {
        self.went.iter().filter(|(.., k)| k == kind).count()
    }

    fn lists_at(&self, who: usize, dev: usize, seed: u8, created: i64, at_ms: i64, active: bool) -> String {
        let (i, key) = (&self.ids[who], SigningKey::from_bytes(&[seed; 32]));
        let proof = ScopeMade::sign(&key, &self.sid, &i.master(), created).unwrap().proof;
        let body = NodeBody { endpoint: format!("https://box{seed}.example.com/"), active, quota: 1 << 30, max_file: 0, keep_days: 0, created, proof };
        self.signed(who, dev, seed, at_ms, &StatementBody::Node(body))
    }

    fn lists(&self, who: usize, seed: u8) -> String {
        self.lists_at(who, 0, seed, now() / 1000, now(), true)
    }

    fn signed(&self, who: usize, dev: usize, seed: u8, at_ms: i64, body: &StatementBody) -> String {
        let i = &self.ids[who];
        Statement::sign(&i.m, &i.d[dev], &self.sid, key(seed), at_ms, body).unwrap().encode()
    }

    /// What phone `at` makes of a statement, with its list worked out after it.
    fn take(&self, at: usize, text: &str) -> Took {
        let p = &self.phones[at];
        let took = list::take(&self.judge(at), &mut Devices::new(&p.store), text).unwrap();
        self.settle(at);
        took
    }

    fn judge(&self, at: usize) -> Judge<'_> {
        let p = &self.phones[at];
        let state = &p.states[&self.sid];
        let current = list::lock_is_current(state, server_nodes::tip(&p.id(), &self.sid).as_ref());
        Judge { store: &p.store, server: &self.sid, state, me: &p.master, current, now_ms: now() }
    }

    fn settle(&self, at: usize) -> list::Settled {
        list::settle(&self.judge(at), &mut Devices::new(&self.phones[at].store)).unwrap()
    }

    /// The seeds of the boxes in the list of phone `at`.
    fn list(&self, at: usize) -> Vec<u8> {
        let mut seeds: Vec<u8> = list::listed(&self.phones[at].store, &self.sid).unwrap().iter().map(|l| seed_of(&l.statement.key)).collect();
        seeds.sort_unstable();
        seeds
    }

    fn state(&self, at: usize, seed: u8, kind: &str) -> Option<State> {
        let key = hex::encode(key(seed));
        self.phones[at].store.server_statements(&self.sid).unwrap().into_iter().find(|r| r.kind == kind && r.node_key == key).map(|r| r.state)
    }

    fn nd(&self, at: usize) -> Option<String> {
        server_nodes::digest(&self.phones[at].store, &self.sid)
    }

    async fn syncs(&mut self, asker: usize, answerer: usize) {
        let nd = self.nd(answerer);
        server_nodes::on_digest(&self.phones[asker].around(), &self.phones[answerer].id(), &self.sid, nd.as_deref());
        self.pump().await;
    }

    async fn keep_state(&self, at: usize) {
        let p = &self.phones[at];
        let rows = super::crdt_store::CrdtStore::open(p.db.clone(), PASS.into()).unwrap();
        rows.save_state(self.sid.clone(), serde_json::to_string(&p.states[&self.sid]).unwrap());
        rows.committed().await;
    }

    /// `who` left and came back: her first stay ends now and the next one begins half an hour
    /// later.
    fn left_and_came_back(&mut self, who: usize) {
        let spans = self.state.member_record.get_mut(&self.ids[who].master()).unwrap();
        let mut next = spans.last().unwrap().clone();
        spans.last_mut().unwrap().until_ms = now() as u64;
        next.from_ms = (now() + 1_800_000) as u64;
        spans.push(next);
    }

    /// The server goes on without `who`, and its record says since when.
    fn is_out(&mut self, who: usize) {
        let master = self.ids[who].master();
        self.state.members.remove(&master);
        self.state.member_record.get_mut(&master).unwrap().last_mut().unwrap().until_ms = now() as u64;
    }

    /// The person taps "Leave" on phone `at`.
    fn taps_leave(&self, at: usize) {
        let p = &self.phones[at];
        p.store.own_boxes_left(&self.sid, &p.master, now()).unwrap();
    }

    /// Phone `at` has the server no more, and its leave book says since when if `noted`.
    async fn loses_server(&mut self, at: usize, noted: bool) {
        let sid = self.sid.clone();
        let p = &mut self.phones[at];
        p.states.remove(&sid);
        let rows = super::crdt_store::CrdtStore::open(p.db.clone(), PASS.into()).unwrap();
        rows.delete_server(sid.clone());
        rows.committed().await;
        if !noted {
            return;
        }
        let end = HlcTimestamp { physical_ms: now() as u64, counter: 0, actor: p.master.clone() };
        super::leave_book::LeaveBook::load(&p.db, PASS).note_removed(&sid, &end, None, &p.id(), None);
        // The book is saved by a thread of its own.
        for _ in 0..500 {
            if super::leave_book::ended_ms(&p.store, &sid).is_ok_and(|at| at == Some(end.physical_ms as i64)) {
                return;
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        panic!("setup: the leave is on record");
    }

    fn remove_device(&mut self, who: usize, dev: usize, by: usize) {
        let mut r = self.rosters[who].clone();
        self.ids[who].remove(&mut r, by, dev);
        self.rosters[who] = r;
    }

    fn hears_roster(&self, at: usize, who: usize) {
        let p = &self.phones[at];
        roster_book::merge_for_test(&p.store, &self.rosters[who], &p.master, &p.id());
    }
}

fn key(seed: u8) -> [u8; 32] {
    SigningKey::from_bytes(&[seed; 32]).verifying_key().to_bytes()
}

fn seed_of(k: &[u8; 32]) -> u8 {
    (0..=255).find(|s| key(*s) == *k).expect("a box of these tests")
}

// ── the list ────────────────────────────────────────────────────────────────

/// A new box reaches the members online at once. Who was away learns of it from anybody by
/// `nd`, and asks the same device once in ten minutes.
#[tokio::test]
#[allow(clippy::await_holding_lock)]
async fn sn_c12_a_box_is_heard_of_by_everybody() {
    let mut n = Net::new(4, 4);
    n.online(&[OWNER, MODERATOR, ANN]);
    n.tick().await;
    assert!(n.went.is_empty(), "a server without a box: {:?}", n.went);

    let text = n.lists(ANN, 1);
    assert_eq!(n.take(ANN, &text), Took::Stored);
    let (ann, me) = (n.phones[ANN].id(), n.phones[ANN].master.clone());
    server_nodes::with_book(&ann, |b| b.said(&n.sid, &me, Some(text)));
    n.tick().await;
    assert_eq!([n.list(OWNER), n.list(MODERATOR), n.list(ANN), n.list(BEN)], [vec![1], vec![1], vec![1], vec![]]);

    n.everybody_online();
    n.syncs(BEN, MODERATOR).await;
    assert_eq!(n.list(BEN), [1], "from somebody who only heard of it himself");
    assert_eq!(n.nd(BEN), n.nd(ANN));

    let asks = n.sent("server_nodes_ask");
    n.take(MODERATOR, &n.lists(MODERATOR, 2));
    n.syncs(BEN, MODERATOR).await;
    assert_eq!((n.sent("server_nodes_ask"), n.list(BEN)), (asks, vec![1]), "not twice in ten minutes");
    server_nodes::age_for_test(&n.phones[BEN].id(), 10 * MIN);
    server_nodes::age_for_test(&n.phones[MODERATOR].id(), 10 * MIN);
    n.syncs(BEN, MODERATOR).await;
    assert_eq!((n.sent("server_nodes_ask"), n.list(BEN)), (asks + 1, vec![1, 2]));
    n.syncs(BEN, MODERATOR).await;
    assert_eq!(n.sent("server_nodes_ask"), asks + 1, "equal lists ask nothing");
}

/// A sync that says nothing of a list opens no ask; the next one that does brings it.
#[tokio::test]
#[allow(clippy::await_holding_lock)]
async fn sn_c12_a_joiner_gets_the_list_from_the_follow_up() {
    let mut n = Net::new(4, 4);
    n.take(OWNER, &n.lists(OWNER, 1));
    let (sid, owner) = (n.sid.clone(), n.phones[OWNER].id());
    assert!(!server_nodes::on_digest(&n.phones[BEN].around(), &owner, &sid, None));
    n.pump().await;
    assert!(n.went.is_empty() && n.list(BEN).is_empty());
    n.syncs(BEN, OWNER).await;
    assert_eq!(n.list(BEN), [1]);
}

/// A page nobody asked for under that nonce is dropped whole.
#[tokio::test]
#[allow(clippy::await_holding_lock)]
async fn sn_c12_a_page_answers_our_own_ask() {
    let n = Net::new(4, 4);
    let page = HavenMessage::ServerNodesPage { server: n.sid.clone(), nonce: Some(7), statements: vec![n.lists(ANN, 1)].into(), more: false };
    server_nodes::on_message(&n.phones[BEN].around(), &n.phones[ANN].id(), now(), page).await;
    assert!(n.list(BEN).is_empty());
}

/// Whoever was in the background, alone or offline asks once when he meets somebody, also
/// with an equal list: letters have no `nd`.
#[tokio::test]
#[allow(clippy::await_holding_lock)]
async fn sn_c12_back_from_away_asks_once() {
    let mut n = Net::new(4, 2);
    let text = n.lists(OWNER, 1);
    n.take(OWNER, &text);
    n.take(MODERATOR, &text);
    n.tick().await;
    assert_eq!(n.sent("server_nodes_ask"), 2, "each at its start");
    server_nodes::age_for_test(&n.phones[OWNER].id(), HOUR);
    server_nodes::age_for_test(&n.phones[MODERATOR].id(), HOUR);
    n.tick().await;
    assert_eq!(n.sent("server_nodes_ask"), 2, "once, whatever time passes");
    n.online(&[OWNER]);
    n.tick().await;
    n.everybody_online();
    n.tick().await;
    n.tick().await;
    assert_eq!(n.sent("server_nodes_ask"), 4, "each was alone meanwhile");
}

/// What is no statement of a member's own box never gets in, each for its own reason.
#[test]
fn sn_c12_every_statement_is_judged() {
    let n = Net::new(4, 1);
    let s = now() / 1000;
    let take = |text: &str| n.take(OWNER, text);
    assert_eq!(take("{}"), Took::No("shape"));
    assert_eq!(take(&n.lists_at(ANN, 0, 1, s, now() + 11 * MIN, true)), Took::No("date"));
    assert_eq!(take(&n.lists_at(ANN, 0, 1, 5, now(), true)), Took::No("made before"), "1970");
    assert_eq!(take(&n.lists_at(ANN, 0, 1, s - 3_600, now(), true)), Took::No("made before"), "before she came");

    let mut st = Statement::parse(n.lists(ANN, 1).as_bytes()).unwrap();
    st.sig[0] ^= 1;
    assert_eq!(take(&st.encode()), Took::No("signature"));
    let mut st = Statement::parse(n.lists(ANN, 1).as_bytes()).unwrap();
    st.dsig[0] ^= 1;
    assert_eq!(take(&st.encode()), Took::No("signature"));

    let body = |endpoint: &str, server: &str, by: usize| {
        let proof = ScopeMade::sign(&SigningKey::from_bytes(&[1; 32]), server, &n.ids[by].master(), s).unwrap().proof;
        StatementBody::Node(NodeBody { endpoint: endpoint.into(), active: true, quota: 5, max_file: 0, keep_days: 0, created: s, proof })
    };
    let good = "https://box.example.com/";
    assert_eq!(take(&n.signed(ANN, 0, 1, now(), &body("https://192.168.1.5/", &n.sid, ANN))), Took::No("address"));
    assert_eq!(take(&n.signed(ANN, 0, 1, now(), &body(good, &n.sid, BEN))), Took::No("proof"), "Ben's box");
    assert_eq!(take(&n.signed(ANN, 0, 1, now(), &body(good, &"5e1f".repeat(10), ANN))), Took::No("proof"), "another server's");
    let elsewhere = Statement::sign(&n.ids[ANN].m, &n.ids[ANN].d[0], &"5e1f".repeat(10), key(1), now(), &body(good, &n.sid, ANN)).unwrap();
    assert_eq!(take(&elsewhere.encode()), Took::No("signature"), "signed for another server");

    // A stranger with a roster we hold, and Ann's word by a device that is not hers.
    let mut gone = n;
    let ask = gone.lists(BEN, 3);
    gone.state.author_checked(CrdtPayload::MemberRemoved { peer_id: gone.ids[BEN].master(), seen: None }).unwrap();
    gone.hears_of_server(OWNER);
    assert_eq!(gone.take(OWNER, &ask), Took::No("no member"));
    let (ann, ben) = (&gone.ids[ANN], &gone.ids[BEN]);
    let foreign = Statement::sign(&ann.m, &ben.d[0], &gone.sid, key(1), now(), &StatementBody::Gone).unwrap();
    assert_eq!(gone.take(OWNER, &foreign.encode()), Took::No("device"));
    assert!(gone.phones[OWNER].store.server_statements(&gone.sid).unwrap().is_empty());
    let one = gone.lists(ANN, 1);
    assert_eq!((gone.take(OWNER, &one), gone.take(OWNER, &one)), (Took::Stored, Took::Known), "premise: an honest one");
}

/// The list holds the first 16 boxes by date, two of one person, and is the same whatever
/// the order the statements came in.
#[test]
fn sn_c12_every_device_shows_one_list() {
    let n = Net::new(12, 3);
    let s = now() / 1000;
    // Two boxes of each of 11 people, three of the last, all made in the order of their seeds.
    let mut all: Vec<String> = (0..23u8).map(|b| n.lists_at(usize::from(b / 2).min(10), 0, 100 + b, s + i64::from(b), now() + i64::from(b), true)).collect();
    all.push(n.lists_at(11, 0, 123, s + 30, now(), false));
    for (at, step) in [(0, 1), (1, 7), (2, 5)] {
        for i in 0..all.len() {
            assert_eq!(n.take(at, &all[(i * step) % all.len()]), Took::Stored);
        }
    }
    let want: Vec<u8> = (100..116).chain([123]).collect();
    for at in 0..3 {
        // The phone's own box stays in its own list, which does not change what it tells.
        let listed = |s: &u8| n.state(at, *s, "node") == Some(State::Counts);
        assert_eq!((100..124).filter(listed).collect::<Vec<u8>>(), want, "{at}");
    }
    assert_eq!(n.nd(0), n.nd(1));
    assert_eq!(n.nd(0), n.nd(2));
    assert_eq!(n.state(0, 122, "node"), Some(State::Held), "a third box of one person");

    // Number 117 belongs to the ninth person, whom only this phone said yes to.
    assert_eq!(n.state(0, 117, "node"), Some(State::Held));
    server_nodes::answer(&n.phones[0].id(), &n.phones[0].store, &n.sid, &n.ids[8].master(), Some(BoxAnswer::Yes), 0).unwrap();
    n.settle(0);
    assert_eq!(n.state(0, 117, "node"), Some(State::Mine), "what he allowed stays in his own list");
    assert!(n.list(0).contains(&117));
    assert_eq!(n.nd(0), n.nd(1), "and is nobody else's business");
}

/// A thousand statements of one member leave eight rows, and everybody else's box where it was.
#[tokio::test]
#[allow(clippy::await_holding_lock)]
async fn sn_c12_a_flood_costs_its_maker() {
    let n = Net::new(4, 1);
    n.take(OWNER, &n.lists(BEN, 1));
    let (s, sid) = (now() / 1000, n.sid.clone());
    let ann = n.ids[ANN].dev(0);
    let flood: Vec<String> = (10..250u8).map(|b| n.lists_at(ANN, 0, b, s - 300, now() + i64::from(b), true)).collect();
    for part in flood.chunks(64) {
        let page = HavenMessage::ServerNodesPage { server: sid.clone(), nonce: None, statements: part.to_vec().into(), more: false };
        server_nodes::on_message(&n.phones[OWNER].around(), &ann, now(), page).await;
    }
    let rows = n.phones[OWNER].store.server_statements(&sid).unwrap();
    assert_eq!(rows.iter().filter(|r| r.by == n.ids[ANN].master()).count(), MAX_NODES_PER_PERSON);
    assert!(n.list(OWNER).contains(&1), "Ben's is there, though hers claim to be older");
    assert_eq!(n.list(OWNER).len(), 3);

    // And he is not heard without end: what is judged costs signatures.
    let bad: Vec<String> = (0..64).map(|_| "{}".to_owned()).collect();
    for _ in 0..16 {
        let page = HavenMessage::ServerNodesPage { server: sid.clone(), nonce: None, statements: bad.clone().into(), more: false };
        server_nodes::on_message(&n.phones[OWNER].around(), &ann, now(), page).await;
    }
    let ends = n.lists_at(ANN, 0, 249, s, now() + 5 * MIN, false);
    let late = || HavenMessage::ServerNodesPage { server: sid.clone(), nonce: None, statements: vec![ends.clone()].into(), more: false };
    let active = || list::every(&n.phones[OWNER].store, &sid).unwrap().into_iter().find(|l| l.statement.key == key(249)).map(|l| l.body.active);
    server_nodes::on_message(&n.phones[OWNER].around(), &ann, now(), late()).await;
    assert_eq!(active(), Some(true), "her share of ten minutes is used up");
    server_nodes::age_for_test(&n.phones[OWNER].id(), 10 * MIN);
    server_nodes::on_message(&n.phones[OWNER].around(), &ann, now(), late()).await;
    assert_eq!(active(), Some(false));
}

/// A removed phone keeps the master key. Its word is not kept at all, its older word gives
/// way to an honest one of any date, and its boxes leave the list with the roster.
#[test]
fn sn_c12_a_removed_phones_word_gives_way() {
    let mut n = Net::new(4, 1);
    let s = now() / 1000;
    let (thief, honest) = (n.lists_at(ANN, 1, 1, s, now() + 5 * MIN, true), n.lists_at(ANN, 0, 1, s, now(), true));
    assert_eq!(n.take(OWNER, &thief), Took::Stored);
    assert_eq!(n.take(OWNER, &honest), Took::Known, "premise: the newer one holds");
    assert_eq!(n.list(OWNER), [1]);

    n.remove_device(ANN, 1, 0);
    n.hears_roster(OWNER, ANN);
    assert_eq!(n.state(OWNER, 1, "node"), Some(State::Held), "in the step that took the roster");
    assert_eq!(n.take(OWNER, &honest), Took::Stored);
    assert_eq!(n.list(OWNER), [1]);
    assert_eq!(n.take(OWNER, &n.lists_at(ANN, 1, 1, s, now() + 6 * MIN, true)), Took::No("device"));
    assert_eq!(n.list(OWNER), [1], "and nothing pushed the honest one out");
}

/// A kicked member's box leaves the list with the very write of the state.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[allow(clippy::await_holding_lock)]
async fn sn_c12_a_kick_takes_the_box_along() {
    let mut n = Net::new(4, 1);
    n.take(OWNER, &n.lists(ANN, 1));
    n.take(OWNER, &n.lists(BEN, 2));
    n.keep_state(OWNER).await;
    assert_eq!(n.list(OWNER), [1, 2], "premise");
    n.state.author_checked(CrdtPayload::MemberRemoved { peer_id: n.ids[ANN].master(), seen: None }).unwrap();
    n.hears_of_server(OWNER);
    n.keep_state(OWNER).await;
    assert_eq!(n.list(OWNER), [2]);
    n.settle(OWNER);
    assert_eq!(n.list(OWNER), [2]);
}

/// A moderator takes a box off the list and steps down: it stays off, also for a device that
/// comes later, because staff repeats it. Its owner cannot put it back; staff can.
#[tokio::test]
#[allow(clippy::await_holding_lock)]
async fn sn_c12_a_removed_box_stays_removed() {
    let mut n = Net::new(4, 3);
    n.take(MODERATOR, &n.lists(ANN, 1));
    n.syncs(OWNER, MODERATOR).await;
    n.syncs(ANN, MODERATOR).await;
    for p in 0..3 {
        server_nodes::age_for_test(&n.phones[p].id(), HOUR);
    }
    assert_eq!(n.take(MODERATOR, &n.signed(MODERATOR, 0, 1, now(), &StatementBody::Gone)), Took::Stored);
    n.syncs(OWNER, MODERATOR).await;
    n.syncs(ANN, MODERATOR).await;
    for at in 0..3 {
        assert_eq!((n.list(at), n.state(at, 1, "node")), (vec![], Some(State::Removed)), "{at}");
    }
    assert_eq!(n.take(ANN, &n.signed(ANN, 0, 1, now() + 5, &StatementBody::Ok)), Took::No("no right"), "her own box");
    assert_eq!(n.take(OWNER, &n.signed(BEN, 0, 1, now() + 5, &StatementBody::Ok)), Took::No("no right"), "a plain member");

    n.role(MODERATOR, MemberRole::Member);
    n.all_hear();
    for at in 0..3 {
        n.settle(at);
        assert!(n.list(at).is_empty(), "{at}: judged once");
    }
    n.tick().await;
    server_nodes::age_for_test(&n.phones[OWNER].id(), 10 * MIN);
    n.tick().await;
    let ben = n.phone(BEN, 0);
    n.everybody_online();
    for p in 0..4 {
        server_nodes::age_for_test(&n.phones[p].id(), HOUR);
    }
    n.syncs(ben, OWNER).await;
    assert_eq!((n.list(ben), n.state(ben, 1, "node")), (vec![], Some(State::Removed)), "who never knew the moderator");
    let by: Vec<String> = n.phones[ben].store.server_statements(&n.sid).unwrap().into_iter().filter(|r| r.kind == "gone").map(|r| r.by).collect();
    assert_eq!(by, [n.ids[OWNER].master()], "in the owner's name");

    assert_eq!(n.take(ben, &n.signed(OWNER, 0, 1, now() + 9, &StatementBody::Ok)), Took::Stored);
    assert_eq!(n.list(ben), [1], "the owner puts it back");
}

/// A `gone` of a moderator who was demoted reaches a device that has not heard of it: it
/// waits while the relay shows a newer lock, and is refused once that is known. What he said
/// before the demotion stays in force meanwhile.
#[test]
fn sn_c12_a_late_verdict_waits_for_the_lock() {
    let mut n = Net::new(4, 2);
    n.take(OWNER, &n.lists(ANN, 1));
    n.take(OWNER, &n.lists(BEN, 2));
    assert_eq!(n.take(OWNER, &n.signed(MODERATOR, 0, 2, now(), &StatementBody::Gone)), Took::Stored);
    n.role(MODERATOR, MemberRole::Member);
    n.staff = vec![OWNER];
    n.move_lock();
    n.reads_lock(OWNER);

    assert_eq!(n.take(OWNER, &n.signed(MODERATOR, 0, 1, now() + 1, &StatementBody::Gone)), Took::Stored);
    assert_eq!((n.state(OWNER, 1, "gone"), n.list(OWNER)), (Some(State::Waits), vec![1]), "nothing follows from it yet");
    assert_eq!(n.take(OWNER, &n.signed(MODERATOR, 0, 2, now() + 1, &StatementBody::Gone)), Took::No("waits behind another"));
    assert_eq!(n.state(OWNER, 2, "node"), Some(State::Removed), "his word from before stands");

    n.hears_of_server(OWNER);
    n.settle(OWNER);
    assert_eq!((n.state(OWNER, 1, "gone"), n.list(OWNER)), (None, vec![1]));
    assert_eq!(n.state(OWNER, 2, "node"), Some(State::Removed));
}

/// A verdict that waited is taken once the lock is known and its signer may say it.
#[test]
fn sn_c12_what_waited_is_judged() {
    let mut n = Net::new(4, 1);
    n.take(OWNER, &n.lists(ANN, 1));
    let old = n.phones[OWNER].states[&n.sid].clone();
    n.move_lock();
    n.reads_lock(OWNER);
    let sid = n.sid.clone();
    n.phones[OWNER].states.insert(sid, old);
    assert_eq!(n.take(OWNER, &n.signed(MODERATOR, 0, 1, now(), &StatementBody::Gone)), Took::Stored);
    assert_eq!(n.state(OWNER, 1, "gone"), Some(State::Waits));
    assert_eq!(n.list(OWNER), [1]);
    n.hears_of_server(OWNER);
    n.settle(OWNER);
    assert_eq!(n.state(OWNER, 1, "gone"), Some(State::Counts));
    assert!(n.list(OWNER).is_empty());
}

/// Our own box that is no longer ours leaves a memory, or the members would hand our old
/// word back to us.
#[test]
fn sn_c12_a_box_that_went_does_not_come_back() {
    let n = Net::new(4, 1);
    let (s, text) = (now() / 1000, n.lists(OWNER, 1));
    n.take(OWNER, &text);
    let me = n.ids[OWNER].master();
    list::forget_own(&n.phones[OWNER].store, &n.sid, &hex::encode(key(1)), &me, now()).unwrap();
    assert!(n.list(OWNER).is_empty() && n.state(OWNER, 1, "node").is_none());
    assert_eq!(n.take(OWNER, &text), Took::Known);
    assert!(n.list(OWNER).is_empty());
    assert!(list::told(&n.phones[OWNER].store, &n.sid).unwrap().is_empty(), "the memory is nobody else's");
    assert_eq!(n.take(OWNER, &n.lists_at(OWNER, 0, 1, s, now() + MIN, true)), Took::Stored, "a later word of ours counts");
    assert_eq!(n.list(OWNER), [1]);
}

/// The page: staff sees what is beyond the list, and only boxes of people one may kick can
/// be taken off. A device that is behind takes nothing off.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[allow(clippy::await_holding_lock)]
async fn sn_c12_staff_removes_and_puts_back() {
    let mut n = Net::new(4, 3);
    for at in [MODERATOR, ANN] {
        n.take(at, &n.lists(OWNER, 1));
        n.take(at, &n.lists(BEN, 2));
        n.keep_state(at).await;
        n.phones[at].tick();
    }
    let (mods, ann, ben_box, owners) = (n.phones[MODERATOR].id(), n.phones[ANN].id(), hex::encode(key(2)), hex::encode(key(1)));
    let lines = server_nodes::lines(&n.phones[MODERATOR].store, &n.state, &n.ids[MODERATOR].master()).unwrap();
    assert_eq!(lines.iter().map(|l| (l.key == ben_box, l.may_remove)).collect::<HashSet<_>>(), HashSet::from([(true, true), (false, false)]));
    assert_eq!(server_nodes::judge_box(&mods, &n.sid, &owners, false), Err("not_allowed"));
    assert_eq!(server_nodes::judge_box(&ann, &n.sid, &ben_box, false), Err("not_allowed"));
    assert_eq!(server_nodes::judge_box(&mods, &n.sid, &ben_box, false), Ok(()));
    assert_eq!(n.list(MODERATOR), [1]);
    assert_eq!(server_nodes::judge_box(&mods, &n.sid, &ben_box, true), Ok(()));
    assert_eq!(n.list(MODERATOR), [1, 2]);
    n.move_lock();
    n.reads_lock(MODERATOR);
    assert_eq!(server_nodes::judge_box(&mods, &n.sid, &ben_box, false), Err("not_ready"));
}

/// The author is asked about the first box he said nothing about, and not again before the
/// day he named.
#[test]
fn sn_c12_whom_to_ask_about() {
    let n = Net::new(4, 1);
    let (s, p, me) = (now() / 1000, &n.phones[OWNER], n.ids[OWNER].master());
    n.take(OWNER, &n.lists_at(OWNER, 0, 1, s, now(), true));
    n.take(OWNER, &n.lists_at(ANN, 0, 2, s + 1, now(), true));
    n.take(OWNER, &n.lists_at(BEN, 0, 3, s + 2, now(), true));
    let (ann, ben) = (n.ids[ANN].master(), n.ids[BEN].master());
    let due = |at: i64| server_nodes::ask_due(&p.store, &n.sid, &me, at).unwrap();
    let say = |who: &str, a: Option<BoxAnswer>, until: i64| server_nodes::answer(&p.id(), &p.store, &n.sid, who, a, until).unwrap();
    assert_eq!(due(0), Some(ann.clone()));
    say(&ann, Some(BoxAnswer::Later), 100);
    assert_eq!((due(99), due(100)), (Some(ben.clone()), Some(ann.clone())));
    say(&ann, Some(BoxAnswer::No), 0);
    say(&ben, Some(BoxAnswer::Yes), 0);
    assert_eq!(due(i64::MAX), None);
    say(&ben, None, 0);
    assert_eq!(due(0), Some(ben));
    say("", Some(BoxAnswer::Yes), 0);
    assert_eq!(due(0), None, "all boxes");
}

/// Two staff devices hold what one said who left that rank. The first whose moment comes says
/// all of it in one message, and the other has nothing left to say.
#[tokio::test]
#[allow(clippy::await_holding_lock)]
async fn sn_c12_one_staff_device_repeats_for_all() {
    let mut n = Net::new(5, 5);
    let other = 4;
    n.role(other, MemberRole::Moderator);
    n.all_hear();
    let said: Vec<String> = [(ANN, 1), (BEN, 2), (BEN, 3)]
        .into_iter()
        .flat_map(|(who, seed)| [n.lists(who, seed), n.signed(MODERATOR, 0, seed, now(), &StatementBody::Gone)])
        .collect();
    for at in 0..5 {
        for text in &said {
            assert_eq!(n.take(at, text), Took::Stored);
        }
    }
    n.tick().await;
    n.role(MODERATOR, MemberRole::Member);
    n.all_hear();
    let before = n.sent("server_nodes_page");
    n.tick().await;
    n.tick().await;
    assert_eq!(n.sent("server_nodes_page"), before, "each waits for a moment of its own");
    server_nodes::age_for_test(&n.phones[OWNER].id(), 10 * MIN);
    n.tick().await;
    assert_eq!(n.sent("server_nodes_page"), before + 4, "three verdicts, one message to each of the others");
    server_nodes::age_for_test(&n.phones[other].id(), 10 * MIN);
    n.tick().await;
    assert_eq!(n.sent("server_nodes_page"), before + 4, "nothing is missing any more");
    let by = |at: usize| n.phones[at].store.server_statements(&n.sid).unwrap().into_iter().filter(|r| r.kind == "gone" && r.state == State::Counts).map(|r| r.by).collect::<Vec<_>>();
    assert_eq!(by(other), vec![n.ids[OWNER].master(); 3]);
    assert!((0..5).all(|at| n.list(at).is_empty()));
}

/// A box that changed hands keeps the row of the one who had it. He has no say in whether staff
/// may take it off, and may judge it himself if he is staff.
#[test]
fn sn_c12_a_box_that_changed_hands_can_be_removed() {
    let n = Net::new(4, 1);
    let (s, t) = (now() / 1000, now());
    let gone = n.signed(MODERATOR, 0, 1, t, &StatementBody::Gone);
    assert_eq!(n.take(OWNER, &n.lists_at(OWNER, 0, 1, s, t, true)), Took::Stored);
    assert_eq!(n.take(OWNER, &n.lists_at(ANN, 0, 1, s, t, true)), Took::Stored);
    assert_eq!(n.take(OWNER, &gone), Took::No("no right"), "premise: the owner still lists it");
    assert_eq!(n.take(OWNER, &n.lists_at(OWNER, 0, 1, s, t + 1, false)), Took::Stored);
    assert_eq!(n.take(OWNER, &gone), Took::Stored);
    assert_eq!(n.state(OWNER, 1, "gone"), Some(State::Counts));
    assert!(n.list(OWNER).is_empty());
    assert_eq!(n.take(OWNER, &n.signed(OWNER, 0, 1, t + 2, &StatementBody::Ok)), Took::Stored, "his box no more");

    assert_eq!(n.take(OWNER, &n.lists_at(OWNER, 0, 2, s, t, false)), Took::Stored);
    assert_eq!(n.take(OWNER, &n.signed(MODERATOR, 0, 2, t, &StatementBody::Gone)), Took::No("no right"), "a retired box nobody else has is his");
}

/// What a page brings first counts for what comes after it in the same page.
#[test]
fn sn_c12_one_page_is_judged_in_its_order() {
    let n = Net::new(4, 1);
    let (s, t, j) = (now() / 1000, now(), n.judge(OWNER));
    let mut page = Devices::new(&n.phones[OWNER].store);
    let mut take = |text: &str| list::take(&j, &mut page, text).unwrap();
    let (listed, gone) = (n.lists_at(ANN, 0, 1, s, t, true), n.signed(MODERATOR, 0, 1, t, &StatementBody::Gone));
    assert_eq!(take(&gone), Took::No("unknown box"));
    assert_eq!((take(&listed), take(&listed)), (Took::Stored, Took::Known));
    assert_eq!((take(&gone), take(&gone)), (Took::Stored, Took::Known));
    assert_eq!(take(&n.lists_at(ANN, 0, 1, s, t + 1, false)), Took::Stored);
    n.settle(OWNER);
    assert_eq!((n.state(OWNER, 1, "node"), n.state(OWNER, 1, "gone")), (Some(State::Removed), Some(State::Counts)));
}

/// After a lost connection the lock this device saw last may be an old one: a verdict waits
/// until the relay shows its newest again.
#[test]
fn sn_c12_a_lost_connection_shows_no_lock() {
    let mut n = Net::new(4, 1);
    n.take(OWNER, &n.lists(ANN, 1));
    server_nodes::forget_tips(&n.phones[OWNER].id());
    assert_eq!(n.take(OWNER, &n.signed(MODERATOR, 0, 1, now(), &StatementBody::Gone)), Took::Stored);
    assert_eq!((n.state(OWNER, 1, "gone"), n.list(OWNER)), (Some(State::Waits), vec![1]));
    n.reads_lock(OWNER);
    n.settle(OWNER);
    assert_eq!((n.state(OWNER, 1, "gone"), n.list(OWNER)), (Some(State::Counts), vec![]));
}

/// A page that comes before the first tick makes nobody forget the other servers.
#[tokio::test]
#[allow(clippy::await_holding_lock)]
async fn sn_c12_an_early_page_hides_no_other_server() {
    let n = Net::new(4, 1);
    let (p, other) = (&n.phones[OWNER], "0a1b".repeat(10));
    n.take(OWNER, &n.lists(OWNER, 1));
    let row = p.store.server_statements(&n.sid).unwrap().remove(0);
    p.store.server_statement_put(&other, &row, now()).unwrap();
    let page = HavenMessage::ServerNodesPage { server: n.sid.clone(), nonce: None, statements: vec![n.lists(ANN, 2)].into(), more: false };
    server_nodes::on_message(&p.around(), &n.ids[ANN].dev(0), now(), page).await;
    assert_eq!(n.list(OWNER), [1, 2], "premise: it was taken");
    p.tick();
    assert!(server_nodes::knows_for_test(&p.id(), &n.sid) && server_nodes::knows_for_test(&p.id(), &other));
}

/// One device is answered once a minute, however often it asks.
#[tokio::test]
#[allow(clippy::await_holding_lock)]
async fn sn_c12_an_asker_is_answered_once_a_minute() {
    let mut n = Net::new(4, 1);
    n.take(OWNER, &n.lists(OWNER, 1));
    let (ann, sid) = (n.ids[ANN].dev(0), n.sid.clone());
    for (nonce, want) in [(1, 1), (2, 1), (3, 2)] {
        if nonce == 3 {
            server_nodes::age_for_test(&n.phones[OWNER].id(), MIN);
        }
        server_nodes::on_message(&n.phones[OWNER].around(), &ann, now(), HavenMessage::ServerNodesAsk { server: sid.clone(), nonce }).await;
        n.pump().await;
        assert_eq!(n.sent("server_nodes_page"), want, "{nonce}");
    }
}

/// A list that lost a box to a save that was overtaken is mended by either of two: the answer
/// of a member, though it brings nothing new, or the next tick after his list was seen to differ.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[allow(clippy::await_holding_lock)]
async fn sn_c12_a_list_that_differs_is_worked_out_again() {
    let mut n = Net::new(4, 2);
    let text = n.lists(ANN, 1);
    n.take(OWNER, &text);
    n.take(MODERATOR, &text);
    n.tick().await;
    let (sid, id) = (n.sid.clone(), n.phones[OWNER].store.server_statements(&n.sid).unwrap().remove(0).id);
    let loses = |n: &Net| assert!(n.phones[OWNER].store.server_statement_mark(&sid, &id, State::Held).unwrap() && n.list(OWNER).is_empty());
    loses(&n);
    n.tick().await;
    assert!(n.list(OWNER).is_empty(), "premise: a tick alone sees no reason");
    for at in [OWNER, MODERATOR] {
        server_nodes::age_for_test(&n.phones[at].id(), HOUR);
    }
    let asks = n.sent("server_nodes_ask");
    n.syncs(OWNER, MODERATOR).await;
    assert_eq!((n.sent("server_nodes_ask"), n.list(OWNER)), (asks + 1, vec![1]), "by the answer");

    loses(&n);
    n.syncs(OWNER, MODERATOR).await;
    assert_eq!((n.sent("server_nodes_ask"), n.list(OWNER)), (asks + 1, vec![]), "premise: asked a moment ago");
    n.tick().await;
    assert_eq!(n.list(OWNER), [1], "by the next tick");
}

/// Each roster that is saved looks for its person's boxes, and a joiner saves thousands.
#[test]
fn sn_c12_boxes_of_a_person_are_found_by_an_index() {
    let n = Net::new(4, 1);
    let sql = "EXPLAIN QUERY PLAN SELECT rowid, text FROM server_nodes WHERE by_master = 'x' AND kind = 'node' AND state <> 'held'";
    let plan: String = n.phones[OWNER].store.conn_for_test().query_row(sql, [], |r| r.get(3)).unwrap();
    assert!(plan.contains("idx_server_nodes_by"), "{plan}");
}

// ── our own box, its dates and devices ──────────────────────────────────────

#[test]
fn sn_c12_the_smaller_limit_counts() {
    use super::server_nodes::own::smaller;
    assert_eq!([smaller(0, 0), smaller(0, 7), smaller(7, 0), smaller(3, 7), smaller(7, 3)], [0, 7, 7, 3, 3]);
}

/// What the row of our own box knew beside its statement is over with the next one: that may be
/// about another space, or from another stay.
#[test]
fn sn_c12_a_newer_word_starts_our_row_anew() {
    use crate::storage::messages::server_boxes::OwnBox;
    let n = Net::new(4, 3);
    let (store, me, key) = (&n.phones[ANN].store, &n.phones[ANN].master, hex::encode(key(1)));
    let s = now() / 1000;
    n.take(ANN, &n.lists_at(ANN, 0, 1, s, now() - MIN, true));
    store.own_box_made(&n.sid, me, &key, 7).unwrap();
    store.own_box_over(&n.sid, me, &key, 8, 10).unwrap();
    store.own_boxes_left(&n.sid, me, 9).unwrap();
    assert_eq!(store.own_boxes(&n.sid, me).unwrap()[&key], OwnBox { made_s: 7, over_ms: 8, seen_ms: 10, left_ms: 9 });
    assert_eq!(n.take(ANN, &n.lists_at(ANN, 0, 1, s, now(), true)), Took::Stored);
    assert_eq!(store.own_boxes(&n.sid, me).unwrap()[&key], OwnBox::default());
}

// ── passes ──────────────────────────────────────────────────────────────────

fn pass_of(n: &Net, at: usize) -> Option<Pass2> {
    let p = &n.phones[at];
    pool_pass::usable(&p.store, &n.sid, &p.id())
}

/// Nobody asks for a pass without something to upload. Then one staff device on screen
/// gives one that names this person and device, under the newest lock, once an hour.
#[tokio::test]
#[allow(clippy::await_holding_lock)]
async fn sn_c12_a_pass_comes_from_staff() {
    let mut n = Net::new(4, 4);
    n.online(&[MODERATOR, ANN, BEN]);
    n.tick().await;
    assert!(n.went.is_empty());

    let ann = n.phones[ANN].id();
    pool_pass::want(&ann, &n.sid);
    n.tick().await;
    assert_eq!((n.sent("storage_pass_ask"), n.sent("storage_pass_grant")), (1, 1), "{:?}", n.went);
    let p = pass_of(&n, ANN).expect("a pass");
    assert_eq!((&p.sub, Some(p.who), p.ln), (&ann, pool_wire::who(&n.sid, &n.ids[ANN].master()), 1));
    assert!(p.signed_by(&pool_wire::change_key(&n.lock.link.change).unwrap()));
    assert_eq!(p.exp - p.iat, pool_wire::PASS2_LIFE_S);
    assert_eq!(p.since as u64, n.state.member_since(&n.ids[ANN].master()).unwrap() / 1000);

    pool_pass::want(&ann, &n.sid);
    n.tick().await;
    assert_eq!(n.sent("storage_pass_ask"), 1, "the one she has is good");
    // Lost, and wanted again: neither she asks nor he answers twice in an hour.
    pool_pass::drop_pass(&n.phones[ANN].store, &n.sid, &ann);
    n.tick().await;
    assert_eq!(n.sent("storage_pass_ask"), 1);
    server_nodes::age_for_test(&ann, HOUR);
    pool_pass::want(&ann, &n.sid);
    n.tick().await;
    assert_eq!((n.sent("storage_pass_ask"), n.sent("storage_pass_grant")), (2, 1), "he gave one within the hour");
    server_nodes::age_for_test(&ann, HOUR);
    server_nodes::age_for_test(&n.phones[MODERATOR].id(), HOUR);
    pool_pass::want(&ann, &n.sid);
    n.tick().await;
    assert!(pass_of(&n, ANN).is_some());

    // Staff needs to ask nobody.
    let asks = n.sent("storage_pass_ask");
    pool_pass::want(&n.phones[MODERATOR].id(), &n.sid);
    n.tick().await;
    assert!(pass_of(&n, MODERATOR).is_some() && n.sent("storage_pass_ask") == asks);
}

/// The kicked one asks a staff device that has not heard of the kick but sees the new lock:
/// silence. So is the answer of one that is not staff, and of one that is not on screen.
#[tokio::test]
#[allow(clippy::await_holding_lock)]
async fn sn_c12_staff_that_is_behind_gives_no_pass() {
    let mut n = Net::new(4, 4);
    let sid = n.sid.clone();
    let ask = |nonce| HavenMessage::StoragePassAsk { server: sid.clone(), nonce };
    let ann = n.ids[ANN].dev(0);
    server_nodes::on_message(&n.phones[BEN].around(), &ann, now(), ask(1)).await;
    n.pump().await;
    assert!(n.went.is_empty(), "Ben is no staff");

    n.state.author_checked(CrdtPayload::MemberRemoved { peer_id: n.ids[ANN].master(), seen: None }).unwrap();
    n.move_lock();
    n.reads_lock(MODERATOR);
    server_nodes::on_message(&n.phones[MODERATOR].around(), &ann, now(), ask(2)).await;
    n.pump().await;
    assert!(n.went.is_empty(), "one op behind: {:?}", n.went);

    n.all_hear();
    server_nodes::on_message(&n.phones[MODERATOR].around(), &ann, now(), ask(3)).await;
    n.pump().await;
    assert!(n.went.is_empty(), "no member any more");
    let ben = n.ids[BEN].dev(0);
    server_nodes::on_message(&n.phones[MODERATOR].around(), &ben, now() - 11 * MIN, ask(4)).await;
    let away = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(true));
    super::ws_client::with_test_away(away, server_nodes::on_message(&n.phones[MODERATOR].around(), &ben, now(), ask(5))).await;
    n.pump().await;
    assert!(n.went.is_empty(), "an old ask, and a phone in a pocket");
    server_nodes::on_message(&n.phones[MODERATOR].around(), &ben, now(), ask(6)).await;
    n.pump().await;
    assert_eq!(n.sent("storage_pass_grant"), 1, "premise: Ben gets one");
}

/// A removed device of a member, and the bare master key, get none.
#[tokio::test]
#[allow(clippy::await_holding_lock)]
async fn sn_c12_a_device_that_does_not_count_gets_no_pass() {
    let mut n = Net::new(4, 2);
    n.remove_device(ANN, 1, 0);
    n.hears_roster(OWNER, ANN);
    let sid = n.sid.clone();
    for from in [n.ids[ANN].dev(1), n.ids[ANN].master()] {
        server_nodes::on_message(&n.phones[OWNER].around(), &from, now(), HavenMessage::StoragePassAsk { server: sid.clone(), nonce: 1 }).await;
    }
    n.pump().await;
    assert!(n.went.is_empty(), "{:?}", n.went);
}

/// A pass is taken only as the answer to our own ask, from the device asked, and only if it
/// is ours.
#[tokio::test]
#[allow(clippy::await_holding_lock)]
async fn sn_c12_only_our_own_pass_is_taken() {
    let mut n = Net::new(4, 4);
    n.online(&[MODERATOR, ANN]);
    let (ann, moderator, sid) = (n.phones[ANN].id(), n.phones[MODERATOR].id(), n.sid.clone());
    let scope = pool_wire::server_scope(&sid).unwrap();
    let t = now() / 1000;
    let mint = |key: &[u8; 32], who: usize, sub: &str, ln: u64| {
        let who = pool_wire::who(&sid, &n.ids[who].master()).unwrap();
        Pass2::mint(&NativeKeypair::from_secret_bytes(key), ln, &scope, who, sub, Class::Member, t, t, t + 1000).unwrap().encode()
    };
    let (good, bad): (String, Vec<String>) = (
        mint(&n.lock.change, ANN, &ann, 1),
        vec![mint(&n.lock.change, BEN, &ann, 1), mint(&n.lock.change, ANN, &moderator, 1), mint(&[9; 32], ANN, &ann, 1), mint(&[9; 32], ANN, &ann, 0)],
    );
    let grant = |nonce: u64, pass: &str| HavenMessage::StoragePassGrant { server: sid.clone(), nonce, pass: pass.into() };
    server_nodes::on_message(&n.phones[ANN].around(), &moderator, now(), grant(0, &good)).await;
    assert!(pass_of(&n, ANN).is_none(), "nobody asked");

    pool_pass::want(&ann, &sid);
    n.phones[ANN].tick();
    let Ok(WsCommand::Carry { json, .. }) = n.phones[ANN].out.try_recv() else { panic!("an ask") };
    let nonce = serde_json::from_str::<serde_json::Value>(&json).unwrap()["msg"]["nonce"].as_u64().unwrap();
    for pass in &bad {
        server_nodes::on_message(&n.phones[ANN].around(), &moderator, now(), grant(nonce, pass)).await;
    }
    server_nodes::on_message(&n.phones[ANN].around(), &moderator, now(), grant(nonce ^ 1, &good)).await;
    server_nodes::on_message(&n.phones[ANN].around(), &n.ids[BEN].dev(0), now(), grant(nonce, &good)).await;
    assert!(pass_of(&n, ANN).is_none());
    server_nodes::on_message(&n.phones[ANN].around(), &moderator, now(), grant(nonce, &good)).await;
    assert!(pass_of(&n, ANN).is_some());
}

/// From day 45 the next upload asks for a new one; the old one serves until it comes. What a
/// box refuses says what becomes of it.
#[tokio::test]
#[allow(clippy::await_holding_lock)]
async fn sn_c12_a_pass_ages_and_ends() {
    let mut n = Net::new(4, 4);
    n.online(&[MODERATOR, ANN]);
    let ann = n.phones[ANN].id();
    let day = 86_400;
    let held = |n: &Net, age_days: i64| {
        let iat = now() / 1000 - age_days * day;
        let (scope, who) = (pool_wire::server_scope(&n.sid).unwrap(), pool_wire::who(&n.sid, &n.ids[ANN].master()).unwrap());
        let p = Pass2::mint(&NativeKeypair::from_secret_bytes(&n.lock.change), 1, &scope, who, &ann, Class::Member, iat, iat, iat + 90 * day).unwrap();
        n.phones[ANN].store.pool_pass_set(&n.sid, &ann, &PassRow { pass: p.encode(), ln: 1, exp_s: p.exp }, 1).unwrap();
    };
    held(&n, 44);
    pool_pass::want(&ann, &n.sid);
    n.tick().await;
    assert!(n.went.is_empty());
    held(&n, 46);
    pool_pass::want(&ann, &n.sid);
    n.phones[ANN].tick();
    assert!(pass_of(&n, ANN).is_some(), "still good while the new one is on its way");
    n.pump().await;
    assert!(now() / 1000 - pass_of(&n, ANN).unwrap().iat < 100, "a new one");
    held(&n, 91);
    assert!(pass_of(&n, ANN).is_none(), "over");

    let (store, sid, node) = (&n.phones[ANN].store, &n.sid, "ab".repeat(32));
    let heard = |no: BoxNo| pool_pass::heard(store, sid, &ann, &node, &no);
    held(&n, 1);
    assert_eq!(heard(BoxNo::UnknownLock), After::ShowLinks);
    assert_eq!(heard(BoxNo::Busy { secs: 3 }), After::Keep);
    assert_eq!(heard(BoxNo::Other(Refused::NoRoom)), After::Keep);
    assert!(pass_of(&n, ANN).is_some());
    assert!(!pool_pass::device_ended(store, sid, &ann, &node));
    assert_eq!(heard(BoxNo::DeviceEnded), After::LeaveBox);
    assert!(pool_pass::device_ended(store, sid, &ann, &node) && !pool_pass::device_ended(store, sid, &ann, &"cd".repeat(32)), "this box alone");
    for no in [BoxNo::PassTime, BoxNo::PassExpired, BoxNo::PassEnded] {
        held(&n, 1);
        assert_eq!(heard(no), After::NewPass);
        assert!(pass_of(&n, ANN).is_none());
    }
}

// ── against the real program ────────────────────────────────────────────────

#[cfg(unix)]
mod real_box {
    use super::super::blobd_fixture::Blobd;
    use super::super::node_offer::{self, NodeAddr, OwnBody};
    use super::super::server_nodes::own::{self, Terms};
    use super::super::{box_allowed, hbp_client, node_offer_wire, storage_nodes};
    use super::*;

    const TERMS: Terms = Terms { bytes: 64 << 20, max_file: 0, keep_days: 0 };

    async fn with_a_box(max_file: Option<u64>) -> (Net, Blobd, NodeAddr) {
        connected(Net::new(4, 3), Blobd::start_for_servers(|c| c.max_file_bytes = max_file).await).await
    }

    /// Ann runs the box and has it connected in Settings.
    async fn connected(n: Net, b: Blobd) -> (Net, Blobd, NodeAddr) {
        box_allowed::reset_for_test();
        let p = &n.phones[ANN];
        let addr = b.claim(&p.device, &n.rosters[ANN]).await;
        let set = node_offer::sign_own(&p.device, &p.master, OwnBody::Node { endpoint: addr.endpoint.clone(), key: addr.key.clone(), removed: false }, now() - 1_000);
        node_offer::ingest_own(&p.store, &p.master, &p.id(), &set, now());
        node_offer_wire::set_connect_client(&p.id(), Some(b.client()));
        box_allowed::open(&p.id(), &p.master, &p.tx, &p.db, PASS);
        n.keep_state(ANN).await;
        p.tick();
        (n, b, addr)
    }

    fn done(n: &Net) {
        node_offer_wire::set_connect_client(&n.phones[ANN].id(), None);
        storage_nodes::set_transport(None);
        box_allowed::reset_for_test();
    }

    fn mine(n: &Net) -> Vec<NodeBody> {
        list::every(&n.phones[ANN].store, &n.sid).unwrap().into_iter().map(|l| l.body).collect()
    }

    /// The space is made with the links and the owner's roster, and then the box is listed
    /// with the smaller of the two limits. Everybody takes it, and a member's pass opens it.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    #[allow(clippy::await_holding_lock)]
    async fn sn_c12_box_is_given_and_listed() {
        let (mut n, b, addr) = with_a_box(Some(5 << 20)).await;
        let ann = n.phones[ANN].id();
        own::place(&ann, &n.sid, TERMS).await.unwrap();
        let listed = mine(&n);
        assert_eq!(listed.len(), 1);
        assert_eq!((listed[0].max_file, listed[0].quota, &listed[0].endpoint), (5 << 20, TERMS.bytes, &addr.endpoint));
        n.tick().await;
        for at in [OWNER, MODERATOR] {
            let l = list::listed(&n.phones[at].store, &n.sid).unwrap();
            assert_eq!(l.iter().map(|l| hex::encode(l.statement.key)).collect::<Vec<_>>(), [addr.key.clone()], "{at}");
        }

        own::place(&ann, &n.sid, Terms { max_file: 1 << 20, ..TERMS }).await.unwrap();
        let again = mine(&n);
        assert_eq!((again[0].max_file, again[0].created), (1 << 20, listed[0].created), "other terms, the same space");

        // The moderator's own pass, at the box, which has the lock from the links.
        let m = &n.phones[MODERATOR];
        pool_pass::want(&m.id(), &n.sid);
        m.tick();
        let pass = pass_of(&n, MODERATOR).expect("staff makes its own");
        let client = b.client();
        client.let_boxes(std::sync::Arc::new(|_: &str, _: &str, _: &str| true));
        let st = list::listed(&m.store, &n.sid).unwrap().remove(0).statement;
        let at = client.at(&hbp_client::ServerBox::new(&n.sid, &st, &m.master).unwrap());
        let state = at.state(Some(storage_nodes::PassOf { device: &m.device, pass: &pass })).await.unwrap();
        assert!(state.inside.is_some() && state.mark.ln == 1, "let in");
        done(&n);
    }

    /// Why a box is not listed, in the words the page knows.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    #[allow(clippy::await_holding_lock)]
    async fn sn_c12_box_is_kept_out_for_a_reason() {
        let (n, _b, addr) = connected(Net::new(10, 3), Blobd::start_for_servers(|_| ()).await).await;
        let (ann, s, old) = (n.phones[ANN].id(), now() / 1000, "a-server-of-old");
        let state = ServerState::new(old.into(), "S".into(), n.ids[ANN].master());
        let rows = super::super::crdt_store::CrdtStore::open(n.phones[ANN].db.clone(), PASS.into()).unwrap();
        rows.save_state(old.into(), serde_json::to_string(&state).unwrap());
        rows.committed().await;
        assert_eq!(own::place(&ann, old, TERMS).await, Err("no_anchor"));
        assert_eq!(own::place(&ann, &"0a1b".repeat(10), TERMS).await, Err("not_member"));

        for (i, who) in (0..10).filter(|who| ![ANN, 9].contains(who)).enumerate() {
            for seed in [2 * i as u8, 2 * i as u8 + 1] {
                assert_eq!(n.take(ANN, &n.lists_at(who, 0, 100 + seed, s, now(), true)), Took::Stored);
            }
        }
        assert_eq!(own::place(&ann, &n.sid, TERMS).await, Err("full"));
        for seed in [121, 122] {
            n.take(ANN, &n.lists(ANN, seed));
        }
        assert_eq!(own::place(&ann, &n.sid, TERMS).await, Err("too_many"));

        let p = &n.phones[ANN];
        let home = OwnBody::Node { endpoint: "https://192.168.1.5/".into(), key: addr.key.clone(), removed: false };
        node_offer::ingest_own(&p.store, &p.master, &p.id(), &node_offer::sign_own(&p.device, &p.master, home, now()), now());
        assert_eq!(own::place(&ann, &n.sid, TERMS).await, Err("home_only"));
        done(&n);
    }

    /// Staff took the box off the list. Its owner cannot put it back by giving the space anew.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    #[allow(clippy::await_holding_lock)]
    async fn sn_c12_box_that_staff_removed_is_not_given_again() {
        let (n, _b, addr) = with_a_box(None).await;
        let ann = n.phones[ANN].id();
        own::place(&ann, &n.sid, TERMS).await.unwrap();
        let i = &n.ids[MODERATOR];
        let gone = Statement::sign(&i.m, &i.d[0], &n.sid, addr.key_bytes().unwrap(), now(), &StatementBody::Gone).unwrap();
        assert_eq!(n.take(ANN, &gone.encode()), Took::Stored);
        assert_eq!(own::place(&ann, &n.sid, TERMS).await, Err("removed"));
        done(&n);
    }

    /// A box whose program serves no servers yet says so before anything else is asked of it.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    #[allow(clippy::await_holding_lock)]
    async fn sn_c12_box_of_an_older_program_has_to_be_updated() {
        let (n, _b, _) = connected(Net::new(4, 3), Blobd::start(|_| ()).await).await;
        assert_eq!(own::place(&n.phones[ANN].id(), &n.sid, TERMS).await, Err("update_box"));
        done(&n);
    }

    /// One request about a server at a time: two would sign two lists.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    #[allow(clippy::await_holding_lock)]
    async fn sn_c12_box_is_given_once_at_a_time() {
        let (n, _b, _) = with_a_box(None).await;
        let ann = n.phones[ANN].id();
        let both = tokio::join!(own::place(&ann, &n.sid, TERMS), own::place(&ann, &n.sid, TERMS));
        assert_eq!(both, (Ok(()), Err("busy")));
        assert_eq!(own::place(&ann, &n.sid, TERMS).await, Ok(()), "and then again");
        done(&n);
    }

    /// An app that missed a lock move never shows the box its older chain.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    #[allow(clippy::await_holding_lock)]
    async fn sn_c12_box_never_hears_an_older_chain() {
        let (mut n, b, _) = with_a_box(None).await;
        let ann = n.phones[ANN].id();
        let old = n.phones[ANN].states[&n.sid].clone();
        let old_lock = n.state.join_lock.chain();
        n.move_lock();
        n.all_hear();
        n.keep_state(ANN).await;
        own::place(&ann, &n.sid, TERMS).await.unwrap();

        // Back one lock, on the device and, for its keeper, at the relay.
        let sid = n.sid.clone();
        n.phones[ANN].states.insert(sid.clone(), old);
        n.keep_state(ANN).await;
        server_nodes::note_tip(&ann, &sid, old_lock.last());
        assert_eq!(own::place(&ann, &sid, TERMS).await, Err("not_ready"));
        let client = b.client();
        client.let_boxes(std::sync::Arc::new(|_: &str, _: &str, _: &str| true));
        let st = list::every(&n.phones[ANN].store, &sid).unwrap().remove(0).statement;
        let state = client.at(&hbp_client::ServerBox::new(&sid, &st, &n.ids[OWNER].master()).unwrap()).state(None).await.unwrap();
        assert_eq!(state.mark.ln, 2, "the newer lock is still there");
        done(&n);
    }

    /// After we left, the space goes and our row with it, but only once that stood for an hour.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    #[allow(clippy::await_holding_lock)]
    async fn sn_c12_box_is_taken_back_after_we_left() {
        let (mut n, _b, _) = with_a_box(None).await;
        let ann = n.phones[ANN].id();
        own::place(&ann, &n.sid, TERMS).await.unwrap();
        let sid = n.sid.clone();
        n.taps_leave(ANN);
        n.loses_server(ANN, true).await;
        assert_eq!(mine(&n).len(), 1, "premise: our row outlives the server");

        // The first look sees that the server is over, a second one within the hour does nothing.
        for _ in 0..2 {
            server_nodes::with_book(&ann, |b| b.own.look_again_for_test());
            n.phones[ANN].tick();
            tokio::time::sleep(std::time::Duration::from_millis(300)).await;
            assert_eq!(mine(&n).len(), 1, "not at once");
        }
        server_nodes::age_for_test(&ann, HOUR);
        n.phones[ANN].tick();
        for _ in 0..500 {
            if mine(&n).is_empty() {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
        assert!(mine(&n).is_empty(), "done");
        let b2 = node_offer_wire::connect_client(&ann).unwrap();
        b2.let_boxes(std::sync::Arc::new(|_: &str, _: &str, _: &str| true));
        let addr = node_offer::own_node(&n.phones[ANN].store, &n.phones[ANN].master).unwrap();
        let at = b2.at(&hbp_client::ServerBox::mine(&sid, addr, &n.phones[ANN].master).unwrap());
        assert_eq!(at.state(None).await.err(), Some(BoxNo::NotFound), "and its space");
        done(&n);
    }

    /// A box released by its operator is ours no more: the members hear that it takes nothing
    /// new, and nothing brings our old word back.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    #[allow(clippy::await_holding_lock)]
    async fn sn_c12_box_given_away_leaves_our_list() {
        let (n, b, _) = with_a_box(None).await;
        let ann = n.phones[ANN].id();
        own::place(&ann, &n.sid, TERMS).await.unwrap();
        let before = list::told(&n.phones[ANN].store, &n.sid).unwrap().remove(0);
        {
            let store = b.node.store.lock().unwrap();
            hollow_blobd::release_owner(&store, &b.node.node_pub).unwrap();
        }
        b.node.reload_authority_if_changed().await;
        assert_eq!(own::place(&ann, &n.sid, TERMS).await, Err("not_yours"));
        assert!(mine(&n).is_empty());
        assert_eq!(n.take(ANN, &before), Took::Known);
        assert!(mine(&n).is_empty());
        done(&n);
    }

    /// Whoever comes back after a leave gives the space anew: the old one is from before.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    #[allow(clippy::await_holding_lock)]
    async fn sn_c12_box_of_an_earlier_stay_is_made_anew() {
        let (mut n, b, _) = with_a_box(None).await;
        let ann = n.phones[ANN].id();
        own::place(&ann, &n.sid, TERMS).await.unwrap();
        let first = mine(&n).remove(0);
        // She came back half an hour later, by every clock.
        let master = n.ids[ANN].master();
        b.advance(1_800);
        n.left_and_came_back(ANN);
        n.all_hear();
        n.keep_state(ANN).await;
        assert!(!list::made_since(&n.state, &master, first.created, now()), "premise");
        own::place(&ann, &n.sid, TERMS).await.unwrap();
        assert!(list::made_since(&n.state, &master, mine(&n).remove(0).created, now()));
        done(&n);
    }
}

// ── review: what one device of hers does to the work of another ─────────────

/// A save of the state that was still on its way when a box was taken lacks its owner. The
/// next one has her again, and so has the list once a member is asked.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[allow(clippy::await_holding_lock)]
async fn sn_c12_rv_an_older_save_hides_no_box_for_good() {
    let mut n = Net::new(4, 2);
    let text = n.lists(ANN, 1);
    n.take(OWNER, &text);
    n.take(MODERATOR, &text);
    n.tick().await;
    assert_eq!(n.list(OWNER), [1], "premise");
    let (sid, ann) = (n.sid.clone(), n.ids[ANN].master());
    {
        let p = &n.phones[OWNER];
        let newest = p.states[&sid].clone();
        let mut older = newest.clone();
        older.members.remove(&ann);
        let rows = super::crdt_store::CrdtStore::open(p.db.clone(), PASS.into()).unwrap();
        for state in [older, newest] {
            rows.save_state(sid.clone(), serde_json::to_string(&state).unwrap());
            rows.committed().await;
        }
    }
    for at in [OWNER, MODERATOR] {
        server_nodes::age_for_test(&n.phones[at].id(), HOUR);
    }
    n.syncs(OWNER, MODERATOR).await;
    n.tick().await;
    assert_eq!(n.list(OWNER), [1], "she was a member all the time");
}

#[cfg(unix)]
mod rv_two_devices {
    use std::sync::Arc;
    use std::time::Duration;

    use super::super::blobd_fixture::Blobd;
    use super::super::hbp_client::{HbpClient, ServerBox};
    use super::super::node_offer::{self, NodeAddr, OwnBody};
    use super::super::server_nodes::own::{self, Terms};
    use super::super::{box_allowed, node_offer_wire};
    use super::*;

    const SMALL: Terms = Terms { bytes: 16 << 20, max_file: 0, keep_days: 0 };
    const LARGE: Terms = Terms { bytes: 32 << 20, max_file: 0, keep_days: 0 };

    /// Phone `at` has the box connected in Settings and may talk to it.
    async fn connect(n: &Net, at: usize, b: &Blobd, addr: &NodeAddr) {
        let p = &n.phones[at];
        let body = OwnBody::Node { endpoint: addr.endpoint.clone(), key: addr.key.clone(), removed: false };
        let set = node_offer::sign_own(&p.device, &p.master, body, now() - 1_000);
        node_offer::ingest_own(&p.store, &p.master, &p.id(), &set, now());
        node_offer_wire::set_connect_client(&p.id(), Some(b.client()));
        box_allowed::open(&p.id(), &p.master, &p.tx, &p.db, PASS);
        n.keep_state(at).await;
    }

    /// Ann's box, her first device, and her second one (the number that comes back). The box
    /// counts the second device only if `both`.
    async fn ann_twice(both: bool) -> (Net, Blobd, NodeAddr, usize) {
        let mut n = Net::new(4, 3);
        box_allowed::reset_for_test();
        let second = n.phone(ANN, 1);
        n.everybody_online();
        let b = Blobd::start_for_servers(|_| ()).await;
        let i = &n.ids[ANN];
        let roster = if both { n.rosters[ANN].clone() } else { Roster::genesis(&i.m, &i.r, &i.d[0], i.at) };
        let addr = b.claim(&n.phones[ANN].device, &roster).await;
        connect(&n, ANN, &b, &addr).await;
        connect(&n, second, &b, &addr).await;
        n.phones[ANN].tick();
        (n, b, addr, second)
    }

    /// Only phone `at` is asked whether its app may talk to a box. Devices of one person share
    /// this process, and where their Settings differ all of them would have to agree.
    fn asks_alone(n: &Net, at: usize) {
        let p = &n.phones[at];
        box_allowed::reset_for_test();
        box_allowed::open(&p.id(), &p.master, &p.tx, &p.db, PASS);
    }

    fn done(n: &Net) {
        for p in &n.phones {
            node_offer_wire::set_connect_client(&p.id(), None);
        }
        box_allowed::reset_for_test();
    }

    fn watcher(b: &Blobd) -> HbpClient {
        let c = b.client();
        c.let_boxes(Arc::new(|_: &str, _: &str, _: &str| true));
        c
    }

    /// The space the server has on the box, `None` = none.
    async fn space(n: &Net, c: &HbpClient, addr: &NodeAddr) -> Option<u64> {
        let b = ServerBox::mine(&n.sid, addr.clone(), &n.ids[ANN].master()).unwrap();
        c.at(&b).state(None).await.ok().map(|s| s.quota)
    }

    /// Watches the space for three seconds; the first value that is not `want`.
    async fn stays(n: &Net, c: &HbpClient, addr: &NodeAddr, want: u64) -> Result<(), Option<u64>> {
        for _ in 0..30 {
            let is = space(n, c, addr).await;
            if is != Some(want) {
                return Err(is);
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        Ok(())
    }

    fn listed_at(n: &Net, at: usize) -> Vec<NodeBody> {
        list::listed(&n.phones[at].store, &n.sid).unwrap().into_iter().map(|l| l.body).collect()
    }

    /// She gives more space on one device while the other one is away. That one comes back and
    /// looks after the box: it must not make the space small again, which erases files.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    #[allow(clippy::await_holding_lock)]
    async fn sn_c12_rv_box_keeps_the_newer_terms() {
        let (mut n, b, addr, second) = ann_twice(true).await;
        let (ann, sid, c) = (n.phones[ANN].id(), n.sid.clone(), watcher(&b));
        own::place(&ann, &sid, SMALL).await.unwrap();
        n.tick().await;
        assert_eq!(listed_at(&n, second).iter().map(|l| l.quota).collect::<Vec<_>>(), [SMALL.bytes], "premise");

        n.online(&[OWNER, MODERATOR, ANN]);
        own::place(&ann, &sid, LARGE).await.unwrap();
        assert_eq!(space(&n, &c, &addr).await, Some(LARGE.bytes), "premise");
        n.phones[second].tick();
        assert_eq!(stays(&n, &c, &addr, LARGE.bytes).await, Ok(()), "by the device that missed the change");
        done(&n);
    }

    /// A phone that was removed had listed her box with next to no space. Her other device
    /// lists it again in its own name, but takes no terms from that word.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    #[allow(clippy::await_holding_lock)]
    async fn sn_c12_rv_box_takes_no_terms_from_a_removed_phone() {
        let (mut n, b, addr, _) = ann_twice(true).await;
        let (ann, sid, c) = (n.phones[ANN].id(), n.sid.clone(), watcher(&b));
        own::place(&ann, &sid, LARGE).await.unwrap();
        let body = NodeBody { quota: 1, ..listed_at(&n, ANN).remove(0) };
        let (i, key) = (&n.ids[ANN], addr.key_bytes().unwrap());
        let word = Statement::sign(&i.m, &i.d[1], &sid, key, now() + 5 * MIN, &StatementBody::Node(body)).unwrap();
        assert_eq!(n.take(ANN, &word.encode()), Took::Stored, "premise: the phone still counts");
        n.remove_device(ANN, 1, 0);
        n.hears_roster(ANN, ANN);

        for _ in 0..2 {
            server_nodes::age_for_test(&ann, 25 * HOUR);
            n.phones[ANN].tick();
            assert_eq!(stays(&n, &c, &addr, LARGE.bytes).await, Ok(()));
        }
        done(&n);
    }

    /// She left, came back and gave the space anew on one device. The other one only knows of
    /// the leave: the space of the later stay is not its to take.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    #[allow(clippy::await_holding_lock)]
    async fn sn_c12_rv_box_of_a_later_stay_is_not_taken_back() {
        let (mut n, b, addr, second) = ann_twice(true).await;
        let (ann, sid, c) = (n.phones[ANN].id(), n.sid.clone(), watcher(&b));
        own::place(&ann, &sid, SMALL).await.unwrap();
        n.tick().await;
        let first = listed_at(&n, second).remove(0).created;

        // By every clock half an hour later.
        b.advance(1_800);
        n.left_and_came_back(ANN);
        n.all_hear();
        n.taps_leave(second);
        n.loses_server(second, true).await;
        n.online(&[OWNER, MODERATOR, ANN]);
        n.keep_state(ANN).await;
        own::place(&ann, &sid, SMALL).await.unwrap();
        assert_ne!(listed_at(&n, ANN).remove(0).created, first, "premise: a new space");

        let other = n.phones[second].id();
        for _ in 0..3 {
            n.phones[second].tick();
            tokio::time::sleep(Duration::from_millis(300)).await;
            server_nodes::age_for_test(&other, HOUR);
        }
        assert_eq!(stays(&n, &c, &addr, SMALL.bytes).await, Ok(()), "by the device that knows only of the leave");
        assert_eq!(rows(&n, second), 1, "nor does it forget that there is one");
        done(&n);
    }

    /// The box has not heard of her new device yet and refuses it. That is no word on whose
    /// box it is: the members go on using it.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    #[allow(clippy::await_holding_lock)]
    async fn sn_c12_rv_box_that_does_not_know_a_new_device_stays_listed() {
        let (mut n, _b, _, second) = ann_twice(false).await;
        let (ann, sid) = (n.phones[ANN].id(), n.sid.clone());
        own::place(&ann, &sid, SMALL).await.unwrap();
        n.tick().await;
        let active = |n: &Net, at: usize| listed_at(n, at).iter().map(|l| l.active).collect::<Vec<_>>();
        assert_eq!((active(&n, OWNER), active(&n, second)), (vec![true], vec![true]), "premise");

        assert!(own::place(&n.phones[second].id(), &sid, SMALL).await.is_err(), "premise: it is refused");
        n.tick().await;
        assert_eq!((active(&n, OWNER), active(&n, ANN), active(&n, second)), (vec![true], vec![true], vec![true]));
        done(&n);
    }

    // ── what the timer and a device that is behind may do ───────────────────

    /// By all it knows so much later: a tick, and time for what it started.
    async fn later(n: &Net, at: usize, ms: i64) {
        server_nodes::age_for_test(&n.phones[at].id(), ms);
        n.phones[at].tick();
        tokio::time::sleep(Duration::from_millis(400)).await;
    }

    async fn soon(mut done: impl AsyncFnMut() -> bool) -> bool {
        for _ in 0..250 {
            if done().await {
                return true;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        false
    }

    fn quotas(n: &Net, at: usize) -> Vec<u64> {
        listed_at(n, at).iter().map(|l| l.quota).collect()
    }

    /// Our rows of boxes of hers on phone `at`, in the list or not.
    fn rows(n: &Net, at: usize) -> usize {
        list::every(&n.phones[at].store, &n.sid).unwrap().len()
    }

    /// Ann leaves the server on phone `at`.
    async fn leaves(n: &mut Net, at: usize) {
        n.taps_leave(at);
        n.loses_server(at, true).await;
    }

    /// Phone `at` looks after the box, asks a member about what it found, and looks again.
    async fn looks_and_asks(n: &mut Net, at: usize) {
        later(n, at, 25 * HOUR).await;
        // What he says can be news, and then there is something new to ask about.
        for _ in 0..3 {
            // Whoever answered a moment ago answers once more.
            n.phones.iter().filter(|p| p.id() != n.phones[at].id()).for_each(|p| server_nodes::age_for_test(&p.id(), HOUR));
            n.phones[at].tick();
            n.pump().await;
            later(n, at, HOUR).await;
        }
    }

    fn owner_of_box(n: &Net) -> super::super::hbp_client::Writer {
        let p = &n.phones[ANN];
        super::super::hbp_client::Writer { device: p.device.clone(), master: p.master.clone(), roster_digest: None }
    }

    /// The box loses the space it made at `created`; no app hears of it.
    async fn box_loses(n: &Net, c: &HbpClient, addr: &NodeAddr, created: i64) {
        let b = ServerBox::mine(&n.sid, addr.clone(), &n.ids[ANN].master()).unwrap();
        c.at(&b).drop_scope(&owner_of_box(n), created).await.unwrap();
        assert_eq!(space(n, c, addr).await, None, "premise");
    }

    /// Phone `at` hears that the recovery of the server's owner is open.
    fn hears_of_recovery(n: &mut Net, at: usize) {
        let open = crate::crdt::hold::Recovery {
            trigger_ms: 1,
            base: None,
            base_op: None,
            pre: Arc::new(n.state.clone()),
            removals: Default::default(),
            leaves: None,
            shell: None,
            round: None,
            floor_b: None,
            dropped: Vec::new(),
            kept: Default::default(),
            owner_at: None,
            known: Default::default(),
        };
        let sid = n.sid.clone();
        n.phones[at].states.get_mut(&sid).unwrap().recovery = Some(Arc::new(open));
    }

    /// Nobody changes the terms of a space he did not see. A device that missed a change says
    /// so instead of sending its own, until the page has asked the box.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    #[allow(clippy::await_holding_lock)]
    async fn sn_c12_box_hears_only_who_saw_its_space() {
        let (mut n, b, addr, second) = ann_twice(true).await;
        let (ann, other, sid, c) = (n.phones[ANN].id(), n.phones[second].id(), n.sid.clone(), watcher(&b));
        assert_eq!(own::space(&ann, &sid).await, Ok((None, 0)));
        own::place(&ann, &sid, SMALL).await.unwrap();
        n.tick().await;
        n.online(&[OWNER, MODERATOR, ANN]);
        own::place(&ann, &sid, LARGE).await.unwrap();
        for _ in 0..2 {
            assert_eq!(own::place(&other, &sid, SMALL).await, Err("changed"));
        }
        assert_eq!(space(&n, &c, &addr).await, Some(LARGE.bytes));
        assert_eq!(own::space(&other, &sid).await, Ok((Some(own::Space { created: listed_at(&n, ANN).remove(0).created, terms: LARGE, used: 0, deleted: 0 }), 0)));
        assert_eq!(own::place(&other, &sid, SMALL).await, Ok(()), "now he saw what he makes smaller");
        assert_eq!(space(&n, &c, &addr).await, Some(SMALL.bytes));
        assert_eq!(own::place(&ann, &sid, LARGE).await, Err("changed"), "and now the first one is behind");
        // Each of the terms alone: fewer days erase files too.
        for terms in [Terms { keep_days: 30, ..SMALL }, Terms { max_file: 1 << 20, ..SMALL }] {
            for phone in [&ann, &other] {
                own::space(phone, &sid).await.unwrap();
            }
            own::place(&other, &sid, terms).await.unwrap();
            assert_eq!(own::place(&ann, &sid, LARGE).await, Err("changed"), "{terms:?}");
            assert_eq!(own::space(&ann, &sid).await.unwrap().0.unwrap().terms, terms);
        }
        done(&n);
    }

    /// The box gives more than the list says, and the word about it reached nobody. The list
    /// follows the box, but only after a member was asked whether he has that word.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    #[allow(clippy::await_holding_lock)]
    async fn sn_c12_box_says_its_space_and_the_list_follows() {
        let (mut n, b, addr, second) = ann_twice(true).await;
        let (ann, sid, c) = (n.phones[ANN].id(), n.sid.clone(), watcher(&b));
        own::place(&ann, &sid, SMALL).await.unwrap();
        n.tick().await;
        own::place(&ann, &sid, LARGE).await.unwrap();

        n.online(&[second]);
        for _ in 0..3 {
            later(&n, second, HOUR).await;
        }
        assert_eq!(quotas(&n, second), [SMALL.bytes], "nobody was there to ask");
        n.online(&[OWNER, second]);
        for _ in 0..4 {
            later(&n, second, HOUR).await;
            n.pump().await;
        }
        assert_eq!((quotas(&n, second), quotas(&n, OWNER)), (vec![LARGE.bytes], vec![LARGE.bytes]));
        assert_eq!(space(&n, &c, &addr).await, Some(LARGE.bytes));
        done(&n);
    }

    /// The box has another address since, by Settings: the list gets it, and a device whose
    /// Settings are behind does not bring the old one back.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    #[allow(clippy::await_holding_lock)]
    async fn sn_c12_box_that_moved_is_listed_where_it_is() {
        let (mut n, b, addr, second) = ann_twice(true).await;
        own::place(&n.phones[ANN].id(), &n.sid, SMALL).await.unwrap();
        n.tick().await;
        tokio::time::sleep(Duration::from_millis(5)).await;
        let there = format!("https://own.test:{}/", b.port);
        {
            let p = &n.phones[ANN];
            let body = OwnBody::Node { endpoint: there.clone(), key: addr.key.clone(), removed: false };
            node_offer::ingest_own(&p.store, &p.master, &p.id(), &node_offer::sign_own(&p.device, &p.master, body, now()), now());
            assert_eq!(node_offer::own_node(&p.store, &p.master).map(|a| a.endpoint).as_ref(), Some(&there), "premise");
        }
        asks_alone(&n, ANN);
        looks_and_asks(&mut n, ANN).await;
        n.tick().await;
        let addresses = |n: &Net, at: usize| listed_at(n, at).into_iter().map(|l| l.endpoint).collect::<Vec<_>>();
        for at in [ANN, OWNER, second] {
            assert_eq!(addresses(&n, at), [there.as_str()], "{at}");
        }
        for _ in 0..2 {
            asks_alone(&n, second);
            later(&n, second, 25 * HOUR).await;
            n.pump().await;
        }
        assert_eq!((addresses(&n, second), addresses(&n, OWNER)), (vec![there.clone()], vec![there]));
        done(&n);
    }

    /// When the device that listed our box is removed, another signs for it. It takes no terms
    /// from that word, and only the box connected in Settings becomes its own: the thief may
    /// have listed one of his.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    #[allow(clippy::await_holding_lock)]
    async fn sn_c12_another_device_signs_our_box_again() {
        let (mut n, _b, addr, second) = ann_twice(true).await;
        let (other, sid) = (n.phones[second].id(), n.sid.clone());
        n.phones[second].tick();
        own::place(&other, &sid, Terms { max_file: 1 << 20, keep_days: 7, ..SMALL }).await.unwrap();
        n.tick().await;
        let (i, body) = (&n.ids[ANN], NodeBody { quota: 1, ..listed_at(&n, ANN).remove(0) });
        let word = Statement::sign(&i.m, &i.d[1], &sid, addr.key_bytes().unwrap(), now() + MIN, &StatementBody::Node(body)).unwrap();
        assert_eq!(n.take(ANN, &word.encode()), Took::Stored);
        assert_eq!(n.take(ANN, &n.lists_at(ANN, 1, 2, now() / 1000, now(), true)), Took::Stored);
        assert_eq!(listed_at(&n, ANN).len(), 2, "premise");

        n.remove_device(ANN, 1, 0);
        n.hears_roster(ANN, ANN);
        assert!(listed_at(&n, ANN).is_empty());
        looks_and_asks(&mut n, ANN).await;
        assert!(soon(async || !listed_at(&n, ANN).is_empty()).await, "ours again");
        later(&n, ANN, HOUR).await;
        assert_eq!(listed_at(&n, ANN).len(), 1, "and the other one stays out");
        let l = listed_at(&n, ANN).remove(0);
        assert_eq!((l.endpoint, l.quota, l.max_file, l.keep_days), (addr.endpoint, SMALL.bytes, 1 << 20, 7), "all as the box has it");
        done(&n);
    }

    /// The timer shows the box the newest lock and leaves the space as it is.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    #[allow(clippy::await_holding_lock)]
    async fn sn_c12_box_hears_the_newest_lock_from_the_timer() {
        let (mut n, b, addr, _) = ann_twice(true).await;
        let c = watcher(&b);
        own::place(&n.phones[ANN].id(), &n.sid, SMALL).await.unwrap();
        n.move_lock();
        n.all_hear();
        n.keep_state(ANN).await;
        later(&n, ANN, 25 * HOUR).await;
        let b = ServerBox::mine(&n.sid, addr.clone(), &n.ids[ANN].master()).unwrap();
        assert!(soon(async || c.at(&b).state(None).await.is_ok_and(|s| s.mark.ln == 2)).await);
        assert_eq!(space(&n, &c, &addr).await, Some(SMALL.bytes));
        done(&n);
    }

    /// A box that lost the space gets it again with the terms of the list. A look before the
    /// relay has shown its lock could not do it, and is not used up either.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    #[allow(clippy::await_holding_lock)]
    async fn sn_c12_box_that_lost_the_space_gets_it_again() {
        let (mut n, b, addr, _) = ann_twice(true).await;
        let c = watcher(&b);
        own::place(&n.phones[ANN].id(), &n.sid, SMALL).await.unwrap();
        let w = super::super::hbp_client::Writer { device: n.phones[ANN].device.clone(), master: n.phones[ANN].master.clone(), roster_digest: None };
        let at = ServerBox::mine(&n.sid, addr.clone(), &w.master).unwrap();
        c.at(&at).drop_scope(&w, listed_at(&n, ANN).remove(0).created).await.unwrap();
        assert_eq!(space(&n, &c, &addr).await, None, "premise");

        n.pump().await;
        let asks = n.sent("server_nodes_ask");
        let locks = std::mem::take(&mut n.phones[ANN].locks);
        later(&n, ANN, HOUR).await;
        n.phones[ANN].tick();
        n.pump().await;
        assert_eq!(n.sent("server_nodes_ask"), asks, "the relay shows no lock yet");
        n.phones[ANN].locks = locks;
        later(&n, ANN, 0).await;
        n.phones[ANN].tick();
        n.pump().await;
        assert_eq!((n.sent("server_nodes_ask"), space(&n, &c, &addr).await), (asks + 1, None), "at the next tick, and a member is asked first");
        looks_and_asks(&mut n, ANN).await;
        assert!(soon(async || space(&n, &c, &addr).await == Some(SMALL.bytes)).await, "after a member was asked");
        done(&n);
    }

    /// While the recovery of the server's owner is open, nobody can tell who is a member, and a
    /// member whose beginning is on no record is one. No space goes because of either.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    #[allow(clippy::await_holding_lock)]
    async fn sn_c12_box_stays_while_nobody_can_tell() {
        let (mut n, b, addr, _) = ann_twice(true).await;
        let (c, sid, master) = (watcher(&b), n.sid.clone(), n.ids[ANN].master());
        own::place(&n.phones[ANN].id(), &sid, SMALL).await.unwrap();
        let she = n.state.members.remove(&master).unwrap();
        n.hears_of_server(ANN);
        n.keep_state(ANN).await;
        hears_of_recovery(&mut n, ANN);
        for _ in 0..3 {
            later(&n, ANN, 2 * HOUR).await;
        }
        assert_eq!((space(&n, &c, &addr).await, rows(&n, ANN)), (Some(SMALL.bytes), 1), "a recovery is open");
        assert_eq!(own::place(&n.phones[ANN].id(), &sid, LARGE).await, Err("on_hold"), "and the page says so");

        n.state.members.insert(master.clone(), she);
        let record = n.state.member_record.remove(&master);
        n.hears_of_server(ANN);
        n.keep_state(ANN).await;
        for _ in 0..3 {
            later(&n, ANN, 2 * HOUR).await;
        }
        assert_eq!((space(&n, &c, &addr).await, rows(&n, ANN)), (Some(SMALL.bytes), 1), "a member, since nobody knows when");

        n.state.member_record.extend(record.map(|r| (master.clone(), r)));
        n.state.members.remove(&master);
        n.hears_of_server(ANN);
        n.keep_state(ANN).await;
        for _ in 0..3 {
            later(&n, ANN, 2 * HOUR).await;
        }
        assert_eq!((space(&n, &c, &addr).await, rows(&n, ANN)), (Some(SMALL.bytes), 1), "no member, and no record of an end");

        n.taps_leave(ANN);
        n.is_out(ANN);
        n.hears_of_server(ANN);
        n.keep_state(ANN).await;
        later(&n, ANN, 2 * HOUR).await;
        assert_eq!(space(&n, &c, &addr).await, Some(SMALL.bytes), "not at once");
        later(&n, ANN, HOUR).await;
        assert!(soon(async || space(&n, &c, &addr).await.is_none() && rows(&n, ANN) == 0).await, "she is out");
        done(&n);
    }

    /// The hour counts while the app runs. A night of sleep is none of it: whoever wakes may
    /// not have heard yet that we came back.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    #[allow(clippy::await_holding_lock)]
    async fn sn_c12_box_waits_an_hour_of_running() {
        let (mut n, b, addr, _) = ann_twice(true).await;
        let (c, ann) = (watcher(&b), n.phones[ANN].id());
        own::place(&ann, &n.sid, SMALL).await.unwrap();
        leaves(&mut n, ANN).await;
        later(&n, ANN, HOUR).await;
        for _ in 0..3 {
            server_nodes::with_book(&ann, |b| b.own.sleep_for_test(8 * HOUR));
            n.phones[ANN].tick();
            tokio::time::sleep(Duration::from_millis(400)).await;
        }
        later(&n, ANN, 6 * MIN).await;
        assert_eq!((space(&n, &c, &addr).await, rows(&n, ANN)), (Some(SMALL.bytes), 1));
        later(&n, ANN, HOUR).await;
        assert!(soon(async || space(&n, &c, &addr).await.is_none()).await);
        done(&n);
    }

    /// Whoever left his only server and started the app again has no server at all, and the
    /// space still goes.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    #[allow(clippy::await_holding_lock)]
    async fn sn_c12_box_goes_after_the_only_server_too() {
        let (mut n, b, addr, _) = ann_twice(true).await;
        let c = watcher(&b);
        own::place(&n.phones[ANN].id(), &n.sid, SMALL).await.unwrap();
        leaves(&mut n, ANN).await;
        server_nodes::reset_for_test();
        later(&n, ANN, 0).await;
        later(&n, ANN, HOUR).await;
        assert!(soon(async || space(&n, &c, &addr).await.is_none()).await);
        done(&n);
    }

    /// What was found a moment ago is asked once more right before the request. She came back,
    /// or the store does not say: nothing goes.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    #[allow(clippy::await_holding_lock)]
    async fn sn_c12_box_is_asked_about_once_more() {
        let (mut n, b, addr, _) = ann_twice(true).await;
        let (c, sid, ann) = (watcher(&b), n.sid.clone(), n.phones[ANN].id());
        own::place(&ann, &sid, SMALL).await.unwrap();
        let state = n.phones[ANN].states[&sid].clone();
        leaves(&mut n, ANN).await;
        n.phones[ANN].tick();
        n.phones[ANN].states.insert(sid.clone(), state.clone());
        n.keep_state(ANN).await;
        n.phones[ANN].states.remove(&sid);
        n.phones[ANN].tick();
        assert_eq!(own::take_back_for_test(&ann, &sid).await, Ok(()));
        assert_eq!((space(&n, &c, &addr).await, rows(&n, ANN)), (Some(SMALL.bytes), 1), "a state the loop could not load");
        n.phones[ANN].states.insert(sid.clone(), state);
        n.phones[ANN].tick();
        assert_eq!(own::take_back_for_test(&ann, &sid).await, Ok(()));
        assert_eq!((space(&n, &c, &addr).await, rows(&n, ANN)), (Some(SMALL.bytes), 1), "she is back");

        n.phones[ANN].states.remove(&sid);
        let store = super::super::crdt_store::CrdtStore::open(n.phones[ANN].db.clone(), PASS.into()).unwrap();
        store.save_state(sid.clone(), "{".into());
        store.committed().await;
        n.phones[ANN].tick();
        // Whoever asks the store first says so: the gate before the box, or the record.
        assert!(own::take_back_for_test(&ann, &sid).await.is_err());
        assert_eq!((space(&n, &c, &addr).await, rows(&n, ANN)), (Some(SMALL.bytes), 1), "a state that does not read");

        leaves(&mut n, ANN).await;
        n.phones[ANN].tick();
        assert_eq!(own::take_back_for_test(&ann, &sid).await, Ok(()));
        assert_eq!((space(&n, &c, &addr).await, rows(&n, ANN)), (None, 0), "premise: else it goes");
        done(&n);
    }

    /// The space of an earlier stay is in nobody's list, so the timer takes it off the box.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    #[allow(clippy::await_holding_lock)]
    async fn sn_c12_box_of_an_earlier_stay_goes() {
        let (mut n, b, addr, _) = ann_twice(true).await;
        let c = watcher(&b);
        own::place(&n.phones[ANN].id(), &n.sid, SMALL).await.unwrap();
        n.taps_leave(ANN);
        n.left_and_came_back(ANN);
        n.hears_of_server(ANN);
        n.keep_state(ANN).await;
        later(&n, ANN, HOUR).await;
        assert_eq!(space(&n, &c, &addr).await, Some(SMALL.bytes), "not at once");
        later(&n, ANN, HOUR).await;
        assert!(soon(async || space(&n, &c, &addr).await.is_none() && rows(&n, ANN) == 0).await);
        done(&n);
    }

    /// A server this phone hides is left alone with all it has on the box, also one she is no
    /// member of any more.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    #[allow(clippy::await_holding_lock)]
    async fn sn_c12_box_of_a_hidden_server_is_left_alone() {
        use super::super::age_gate::{self, Platform};
        let (mut n, b, addr, _) = ann_twice(true).await;
        let c = watcher(&b);
        own::place(&n.phones[ANN].id(), &n.sid, SMALL).await.unwrap();
        n.taps_leave(ANN);
        n.is_out(ANN);
        n.hears_of_server(ANN);
        n.keep_state(ANN).await;
        age_gate::init_settled(&n.phones[ANN].store, std::iter::empty());
        let phone = age_gate::phone_process_for_test(Platform::Ios);
        for _ in 0..3 {
            later(&n, ANN, HOUR).await;
        }
        assert_eq!((space(&n, &c, &addr).await, rows(&n, ANN)), (Some(SMALL.bytes), 1));
        drop(phone);
        later(&n, ANN, HOUR).await;
        assert!(soon(async || space(&n, &c, &addr).await.is_none()).await, "premise: else it goes");
        done(&n);
    }

    /// A box that has not heard of this device says so. The space is still there, so the row
    /// that knows of it stays.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    #[allow(clippy::await_holding_lock)]
    async fn sn_c12_box_that_does_not_count_us_keeps_its_row() {
        let (mut n, b, addr, second) = ann_twice(false).await;
        let (c, sid, other) = (watcher(&b), n.sid.clone(), n.phones[second].id());
        own::place(&n.phones[ANN].id(), &sid, SMALL).await.unwrap();
        n.tick().await;
        assert_eq!(own::place(&other, &sid, SMALL).await, Err("not_yet"));
        leaves(&mut n, second).await;
        n.phones[second].tick();
        assert_eq!(own::take_back_for_test(&other, &sid).await, Err("not_yet"));
        assert_eq!((space(&n, &c, &addr).await, rows(&n, second)), (Some(SMALL.bytes), 1));
        done(&n);
    }

    // ── second look: she never left, and her admission is made a second time ─

    /// Ben lets Ann in, she gives the server space on her box, and Ben leaves. The owner hears
    /// of his leave before he hears of her, so his checkpoint does not know her. Her app asks to
    /// be let in again by itself, and she is told nothing. What comes back is the owner's state.
    async fn her_admission_is_refused(n: &mut Net) -> ServerState {
        let sid = n.sid.clone();
        let (ann, ben) = (n.ids[ANN].master(), n.ids[BEN].master());
        let replica = |who: usize, log: &[crate::crdt::operations::CrdtOp]| {
            let m = &n.ids[who].m;
            let mut s = ServerState::skeleton(sid.clone());
            s.set_hlc(crate::crdt::hlc::Hlc::new(n.ids[who].master()));
            s.set_signer(m.clone(), pk(m));
            s.ingest_remote(log);
            s
        };
        // The founding and everybody's admission but hers; then the same lock, in a record of
        // its own, since the moderator of these tests is one by hand and no op says so.
        let mut log = n.state.op_log.clone();
        log.retain(|o| match &o.payload {
            CrdtPayload::MemberAdded { peer_id, .. } => *peer_id != ann,
            CrdtPayload::JoinLock { .. } => false,
            _ => true,
        });
        let mut owner = replica(OWNER, &log);
        let door = Some(JoinSecret(hex::encode(n.lock.door.as_slice())));
        let lock = CrdtPayload::JoinLock { link: n.lock.link.clone(), door, grants: Default::default() };
        log.push(owner.author_checked(lock).expect("premise: the owner's lock"));
        let (mut his, mut hers) = (replica(BEN, &log), replica(ANN, &log));
        let ask = JoinAsk::sign(&sid, now() - 1_000, &n.ids[ANN].m);
        let add = CrdtPayload::MemberAdded { peer_id: ann.clone(), display_name: "m".into(), follow: None, ask: Some(ask) };
        let add = his.author_checked(add).expect("premise: a member lets her in");
        hers.ingest_remote(std::slice::from_ref(&add));
        assert!(hers.is_member(&ann), "premise");
        n.phones[ANN].states.insert(sid.clone(), hers);
        n.keep_state(ANN).await;
        own::place(&n.phones[ANN].id(), &sid, SMALL).await.expect("premise: she gives the space as a member");

        let leave = his.author_checked(CrdtPayload::MemberRemoved { peer_id: ben, seen: None }).expect("premise: he leaves");
        owner.ingest_remote(std::slice::from_ref(&leave));
        let (covers, me) = (owner.checkpoint_covers(), n.ids[OWNER].master());
        let state = owner.checkpoint_json(&me, &[], now() as u64).unwrap();
        let (base, _) = owner.author_checkpoint(CrdtPayload::ServerCheckpoint { state, covers }).expect("premise: the owner's checkpoint");
        let hers = n.phones[ANN].states.get_mut(&sid).unwrap();
        hers.ingest_remote(&[leave, base]);
        assert!(!hers.is_member(&ann) && hers.refused_own_admission(&ann) && !hers.in_recovery(), "premise: her app will ask again");
        n.keep_state(ANN).await;
        owner
    }

    /// Until somebody lets her in again she is no member by any fold. Nobody removed her, and no
    /// file goes because of it.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    #[allow(clippy::await_holding_lock)]
    async fn sn_c12_rv2_box_stays_while_our_admission_is_asked_for_again() {
        let (mut n, b, addr, _) = ann_twice(true).await;
        let c = watcher(&b);
        her_admission_is_refused(&mut n).await;
        for _ in 0..3 {
            later(&n, ANN, 2 * HOUR).await;
        }
        assert_eq!(stays(&n, &c, &addr, SMALL.bytes).await, Ok(()), "she never left");
        done(&n);
    }

    /// The second admission is a new one, with a date after the space's. Her record holds no
    /// leave and no removal, so the space is of no earlier stay.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    #[allow(clippy::await_holding_lock)]
    async fn sn_c12_rv2_box_stays_when_our_admission_was_made_again() {
        let (mut n, b, addr, _) = ann_twice(true).await;
        let c = watcher(&b);
        let mut owner = her_admission_is_refused(&mut n).await;
        let (sid, ann) = (n.sid.clone(), n.ids[ANN].master());
        let ask = JoinAsk::sign(&sid, now(), &n.ids[ANN].m);
        let add = CrdtPayload::MemberAdded { peer_id: ann.clone(), display_name: "m".into(), follow: None, ask: Some(ask) };
        let add = owner.author_checked(add).expect("premise: the owner lets her in");
        let hers = n.phones[ANN].states.get_mut(&sid).unwrap();
        hers.ingest_remote(std::slice::from_ref(&add));
        let spans = hers.member_record.get_mut(&ann).expect("premise: a member again");
        assert!(spans.len() == 1 && spans[0].until_ms == u64::MAX, "premise: nothing ended");
        // Half an hour later, by every clock.
        spans[0].from_ms += 1_800_000;
        n.keep_state(ANN).await;
        assert!(n.judge(ANN).current, "premise: her app looks after the box");
        for _ in 0..3 {
            later(&n, ANN, 2 * HOUR).await;
        }
        assert_eq!(stays(&n, &c, &addr, SMALL.bytes).await, Ok(()), "she never left");
        done(&n);
    }

    // ── what has to be on record before a space goes ────────────────────────

    /// The app has the server no more, and nothing says that she left: whatever took it away
    /// here, no file goes for it. Her word that she leaves is such a record, also where the
    /// server had lost her before and no op could say it.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    #[allow(clippy::await_holding_lock)]
    async fn sn_c12_box_stays_when_the_app_only_lost_the_server() {
        let (mut n, b, addr, _) = ann_twice(true).await;
        let (c, ann, sid) = (watcher(&b), n.phones[ANN].id(), n.sid.clone());
        own::place(&ann, &sid, SMALL).await.unwrap();
        n.loses_server(ANN, false).await;
        for _ in 0..3 {
            later(&n, ANN, 2 * HOUR).await;
        }
        assert_eq!((space(&n, &c, &addr).await, rows(&n, ANN)), (Some(SMALL.bytes), 1));

        own::note_left(&ann, &sid);
        let p = &n.phones[ANN];
        assert!(soon(async || p.store.own_boxes(&sid, &p.master).unwrap()[&addr.key].left_ms > 0).await, "premise");
        // Kept with the row: the app may end right after the tap.
        server_nodes::reset_for_test();
        later(&n, ANN, HOUR).await;
        assert_eq!(space(&n, &c, &addr).await, Some(SMALL.bytes), "not at once");
        later(&n, ANN, HOUR).await;
        assert!(soon(async || space(&n, &c, &addr).await.is_none() && rows(&n, ANN) == 0).await);
        done(&n);
    }

    /// A phone never runs an app for an hour at a stretch. What it ran adds up, but the last
    /// minutes are in one piece, so that it heard what happened while it was off.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    #[allow(clippy::await_holding_lock)]
    async fn sn_c12_box_goes_from_a_phone_that_never_runs_long() {
        let (mut n, b, addr, _) = ann_twice(true).await;
        let c = watcher(&b);
        own::place(&n.phones[ANN].id(), &n.sid, SMALL).await.unwrap();
        leaves(&mut n, ANN).await;
        for minutes in [25, 25, 9] {
            server_nodes::reset_for_test();
            later(&n, ANN, 0).await;
            later(&n, ANN, minutes * MIN).await;
            assert_eq!(space(&n, &c, &addr).await, Some(SMALL.bytes));
        }
        server_nodes::reset_for_test();
        later(&n, ANN, 0).await;
        later(&n, ANN, 2 * MIN).await;
        assert_eq!(space(&n, &c, &addr).await, Some(SMALL.bytes), "the hour is full, and the app has just started");
        later(&n, ANN, 4 * MIN).await;
        assert!(soon(async || space(&n, &c, &addr).await.is_none() && rows(&n, ANN) == 0).await);
        done(&n);
    }

    /// Nobody could tell for a while: the hour begins anew, with what was saved of it.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    #[allow(clippy::await_holding_lock)]
    async fn sn_c12_box_waits_anew_after_a_recovery() {
        let (mut n, b, addr, _) = ann_twice(true).await;
        let c = watcher(&b);
        own::place(&n.phones[ANN].id(), &n.sid, SMALL).await.unwrap();
        n.taps_leave(ANN);
        n.is_out(ANN);
        n.hears_of_server(ANN);
        n.keep_state(ANN).await;
        later(&n, ANN, HOUR).await;
        later(&n, ANN, 40 * MIN).await;
        let p = &n.phones[ANN];
        assert!(p.store.own_boxes(&n.sid, &p.master).unwrap()[&addr.key].over_ms >= 40 * MIN, "premise: most of it ran");
        hears_of_recovery(&mut n, ANN);
        later(&n, ANN, MIN).await;
        n.hears_of_server(ANN);
        later(&n, ANN, HOUR).await;
        later(&n, ANN, 40 * MIN).await;
        assert_eq!((space(&n, &c, &addr).await, rows(&n, ANN)), (Some(SMALL.bytes), 1));
        later(&n, ANN, 30 * MIN).await;
        assert!(soon(async || space(&n, &c, &addr).await.is_none()).await);
        done(&n);
    }

    // ── somebody else ended her stay ────────────────────────────────────────

    /// The relay has told its time, as it does at every login. Nobody else moves that clock
    /// while the guard is held.
    fn relay_tells_the_time() -> std::sync::MutexGuard<'static, ()> {
        let g = super::super::relay_clock::TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        super::super::relay_clock::observe((now() / 1000) as u64);
        g
    }

    /// As if phone `at` had first seen `days` earlier that the space has to go.
    fn days_pass(n: &Net, at: usize, addr: &NodeAddr, days: i64) {
        let p = &n.phones[at];
        let kept = p.store.own_boxes(&n.sid, &p.master).unwrap()[&addr.key];
        assert!(kept.seen_ms > 0, "premise: seen");
        p.store.own_box_over(&n.sid, &p.master, &addr.key, kept.over_ms, kept.seen_ms - days * 24 * HOUR).unwrap();
    }

    /// A thief deletes the server with its owner's phone, and days later the owner undoes it.
    /// Ann's space stands as it was, and what had passed of the week is forgotten. Where nobody
    /// undoes it the space goes after that week.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    #[allow(clippy::await_holding_lock)]
    async fn sn_c12_box_outlives_a_deletion_that_is_undone() {
        let (mut n, b, addr, _) = ann_twice(true).await;
        let (_clock, c) = (relay_tells_the_time(), watcher(&b));
        own::place(&n.phones[ANN].id(), &n.sid, SMALL).await.unwrap();
        for day in [6, 2] {
            n.state.deleted = true;
            n.hears_of_server(ANN);
            n.keep_state(ANN).await;
            later(&n, ANN, 2 * HOUR).await;
            days_pass(&n, ANN, &addr, day);
            later(&n, ANN, 2 * HOUR).await;
            assert_eq!((space(&n, &c, &addr).await, rows(&n, ANN)), (Some(SMALL.bytes), 1), "day {day}");
            if day == 6 {
                n.state.deleted = false;
                n.hears_of_server(ANN);
                n.keep_state(ANN).await;
                later(&n, ANN, 2 * HOUR).await;
            }
        }
        days_pass(&n, ANN, &addr, 6);
        later(&n, ANN, 2 * HOUR).await;
        assert_eq!(space(&n, &c, &addr).await, Some(SMALL.bytes), "the hour comes after the week");
        later(&n, ANN, 2 * HOUR).await;
        assert!(soon(async || space(&n, &c, &addr).await.is_none() && rows(&n, ANN) == 0).await, "day eight");
        super::super::relay_clock::forget_for_test();
        done(&n);
    }

    /// Her other device says that she left, and this one has the server no more. The week goes on
    /// over a restart, and after it the app runs for an hour first, in which it can hear what was
    /// undone while it was off. Without the relay's time nothing goes.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    #[allow(clippy::await_holding_lock)]
    async fn sn_c12_box_waits_a_week_unless_he_left_here() {
        let (mut n, b, addr, _) = ann_twice(true).await;
        let (_clock, c) = (relay_tells_the_time(), watcher(&b));
        own::place(&n.phones[ANN].id(), &n.sid, SMALL).await.unwrap();
        n.loses_server(ANN, true).await;
        later(&n, ANN, 2 * HOUR).await;
        days_pass(&n, ANN, &addr, 6);
        for day in [6, 8] {
            server_nodes::reset_for_test();
            later(&n, ANN, 0).await;
            later(&n, ANN, 2 * MIN).await;
            assert_eq!(space(&n, &c, &addr).await, Some(SMALL.bytes), "day {day}");
            if day == 6 {
                later(&n, ANN, 2 * HOUR).await;
                assert_eq!(space(&n, &c, &addr).await, Some(SMALL.bytes));
                days_pass(&n, ANN, &addr, 2);
            }
        }
        super::super::relay_clock::forget_for_test();
        later(&n, ANN, 4 * MIN).await;
        assert_eq!(space(&n, &c, &addr).await, Some(SMALL.bytes), "nobody tells what day it is");
        super::super::relay_clock::observe((now() / 1000) as u64);
        for _ in 0..2 {
            assert_eq!(space(&n, &c, &addr).await, Some(SMALL.bytes), "an app that was off and is opened for some minutes");
            server_nodes::reset_for_test();
            later(&n, ANN, 0).await;
            later(&n, ANN, 29 * MIN).await;
        }
        later(&n, ANN, 6 * MIN).await;
        assert!(soon(async || space(&n, &c, &addr).await.is_none() && rows(&n, ANN) == 0).await);
        super::super::relay_clock::forget_for_test();
        done(&n);
    }

    /// The week holds by the record of a server that goes on without her too, and for the space
    /// of that stay once she is back.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    #[allow(clippy::await_holding_lock)]
    async fn sn_c12_box_waits_a_week_by_the_servers_record() {
        let (mut n, b, addr, _) = ann_twice(true).await;
        let (_clock, c, master) = (relay_tells_the_time(), watcher(&b), n.ids[ANN].master());
        own::place(&n.phones[ANN].id(), &n.sid, SMALL).await.unwrap();
        let (she, mut next) = (n.state.members[&master].clone(), n.state.member_record[&master].last().unwrap().clone());
        n.is_out(ANN);
        for back in [false, true] {
            if back {
                next.from_ms = (now() + 1_800_000) as u64;
                n.state.members.insert(master.clone(), she.clone());
                n.state.member_record.get_mut(&master).unwrap().push(next.clone());
            }
            n.hears_of_server(ANN);
            n.keep_state(ANN).await;
            for _ in 0..3 {
                later(&n, ANN, 2 * HOUR).await;
            }
            assert_eq!((space(&n, &c, &addr).await, rows(&n, ANN)), (Some(SMALL.bytes), 1), "back: {back}");
        }
        days_pass(&n, ANN, &addr, 8);
        later(&n, ANN, 2 * HOUR).await;
        later(&n, ANN, 2 * HOUR).await;
        assert!(soon(async || space(&n, &c, &addr).await.is_none() && rows(&n, ANN) == 0).await);
        super::super::relay_clock::forget_for_test();
        done(&n);
    }

    /// She left by a tap and came back within minutes, so the space serves the new stay as well.
    /// The tap says nothing of how that one ends.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    #[allow(clippy::await_holding_lock)]
    async fn sn_c12_box_forgets_the_tap_once_he_is_back() {
        let (mut n, b, addr, _) = ann_twice(true).await;
        let c = watcher(&b);
        own::place(&n.phones[ANN].id(), &n.sid, SMALL).await.unwrap();
        n.taps_leave(ANN);
        later(&n, ANN, HOUR).await;
        n.state.deleted = true;
        n.hears_of_server(ANN);
        n.keep_state(ANN).await;
        for _ in 0..3 {
            later(&n, ANN, 2 * HOUR).await;
        }
        assert_eq!((space(&n, &c, &addr).await, rows(&n, ANN)), (Some(SMALL.bytes), 1));
        done(&n);
    }

    #[test]
    fn sn_c12_no_clock_alone_ends_the_week() {
        const DAY: i64 = 24 * HOUR;
        let t = 1_800_000_000_000;
        assert_eq!([own::first_seen(0, t, t + 5), own::first_seen(0, t + 5, t)], [t + 5; 2]);
        assert_eq!(own::first_seen(t, t + DAY, t + DAY), t, "the first time is kept");
        assert_eq!(own::first_seen(t, t - DAY, t + 1), t, "also when our clock is set back");
        assert_eq!(own::first_seen(t + 900 * DAY, t, t - 1), t, "but not one from a day that has not come");
        assert!(!own::week_over(t, t + 7 * DAY - 1, t + 7 * DAY - 1) && own::week_over(t, t + 7 * DAY, t + 7 * DAY));
        assert!(!own::week_over(t, t + 900 * DAY, t + DAY), "ours was set forward");
        assert!(!own::week_over(t, t + DAY, t + 900 * DAY), "the relay says anything");
        assert!(!own::week_over(t, t - DAY, t + 8 * DAY), "ours was set back");
    }

    /// He need not wait: for a server he is out of, a tap gives the space back at once, the one
    /// whose date he was shown and no other.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    #[allow(clippy::await_holding_lock)]
    async fn sn_c12_box_is_given_back_by_a_tap() {
        let (mut n, b, addr, _) = ann_twice(true).await;
        let (c, ann, sid) = (watcher(&b), n.phones[ANN].id(), n.sid.clone());
        own::place(&ann, &sid, SMALL).await.unwrap();
        let created = own::space(&ann, &sid).await.unwrap().0.unwrap().created;
        n.phones[ANN].tick();
        assert_eq!(own::give_back(&ann, &sid, created).await, Err("still_member"));
        assert_eq!(own::left_behind(&ann), Ok(Vec::new()));
        // Whatever took the server away: he knows, also where no record does.
        n.loses_server(ANN, false).await;
        n.phones[ANN].tick();
        assert_eq!(own::left_behind(&ann), Ok(vec![sid.clone()]));
        assert_eq!(own::space(&ann, &sid).await.unwrap().0.unwrap().created, created, "the page can still ask");
        assert_eq!(own::give_back(&ann, &sid, created + 1).await, Err("changed"));
        assert_eq!((space(&n, &c, &addr).await, rows(&n, ANN)), (Some(SMALL.bytes), 1));
        assert_eq!(own::give_back(&ann, &sid, created).await, Ok(()));
        assert_eq!((space(&n, &c, &addr).await, rows(&n, ANN)), (None, 0));
        assert_eq!(own::left_behind(&ann), Ok(Vec::new()));
        done(&n);
    }

    /// What this device heard last is that she is out. The space on the box is newer than that,
    /// so another device of hers made it in a later stay, and a tap here does not erase it.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    #[allow(clippy::await_holding_lock)]
    async fn sn_c12_box_of_a_later_stay_is_not_given_back() {
        let (mut n, b, addr, second) = ann_twice(true).await;
        let (c, ann, sid) = (watcher(&b), n.phones[ANN].id(), n.sid.clone());
        own::place(&ann, &sid, SMALL).await.unwrap();
        n.tick().await;
        let first = listed_at(&n, ANN).remove(0).created;
        box_loses(&n, &c, &addr, first).await;
        // The box's clock stands still, and a date has whole seconds.
        b.advance(2);
        own::place(&n.phones[second].id(), &sid, SMALL).await.unwrap();
        n.loses_server(ANN, false).await;
        n.phones[ANN].tick();
        let there = own::space(&ann, &sid).await.unwrap().0.unwrap().created;
        assert!(there > first, "premise");
        assert_eq!(own::give_back(&ann, &sid, there).await, Err("later_space"));
        assert_eq!((space(&n, &c, &addr).await, rows(&n, ANN)), (Some(SMALL.bytes), 1));
        done(&n);
    }

    /// "Add" erases files only after he was asked, also those of a stay that is over: he may
    /// have been removed by mistake and let in again.
    #[test]
    fn sn_c12_a_tap_clears_no_files_unasked() {
        assert!(own::may_clear(true, 0, false) && own::may_clear(true, 9, true) && own::may_clear(false, 9, true));
        assert!(!own::may_clear(true, 1, false) && !own::may_clear(false, 0, false));
    }

    /// The box lost the space and has another one, and the word about it reached nobody. The
    /// row takes its date from what the box signed, so that it goes when she leaves.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    #[allow(clippy::await_holding_lock)]
    async fn sn_c12_box_with_another_space_than_the_row_says() {
        let (mut n, b, addr, second) = ann_twice(true).await;
        let (c, ann, sid) = (watcher(&b), n.phones[ANN].id(), n.sid.clone());
        own::place(&ann, &sid, SMALL).await.unwrap();
        n.tick().await;
        let first = listed_at(&n, ANN).remove(0).created;
        box_loses(&n, &c, &addr, first).await;
        // The box's clock stands still, and a date has whole seconds.
        b.advance(2);
        own::place(&n.phones[second].id(), &sid, SMALL).await.unwrap();
        let other = listed_at(&n, second).remove(0).created;
        assert!(other > first && listed_at(&n, ANN).remove(0).created == first, "premise");

        later(&n, ANN, 25 * HOUR).await;
        let p = &n.phones[ANN];
        assert!(soon(async || p.store.own_boxes(&sid, &p.master).unwrap()[&addr.key].made_s == other).await);
        // She leaves after that space was made, also by this machine's clock.
        while now() / 1000 <= other {
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        leaves(&mut n, ANN).await;
        later(&n, ANN, HOUR).await;
        later(&n, ANN, HOUR).await;
        assert!(soon(async || space(&n, &c, &addr).await.is_none() && rows(&n, ANN) == 0).await);
        done(&n);
    }

    /// The box itself erases no other space than the one that is named.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    #[allow(clippy::await_holding_lock)]
    async fn sn_c12_box_erases_only_the_space_that_is_named() {
        let (n, b, addr, _) = ann_twice(true).await;
        let c = watcher(&b);
        own::place(&n.phones[ANN].id(), &n.sid, SMALL).await.unwrap();
        let (created, mine) = (listed_at(&n, ANN).remove(0).created, ServerBox::mine(&n.sid, addr.clone(), &n.ids[ANN].master()).unwrap());
        for other in [created - 1, created + 1] {
            assert_eq!(c.at(&mine).drop_scope(&owner_of_box(&n), other).await.err(), Some(BoxNo::NotFound));
        }
        assert_eq!(space(&n, &c, &addr).await, Some(SMALL.bytes));
        done(&n);
    }

    /// Only the space of the row goes. One made right before she left may be hers still, if she
    /// came back at once: it goes only while nothing is in it.
    #[test]
    fn sn_c12_only_the_space_of_the_row_goes() {
        assert!(own::may_go(7, 5, 7, false));
        assert!(!own::may_go(8, 0, 7, false) && !own::may_go(6, 0, 7, true));
        assert!(own::may_go(7, 0, 7, true) && !own::may_go(7, 1, 7, true));
    }

    /// Her admission was made a second time, so the space is older than her stay and in
    /// nobody's list, and nothing ended. A tap says so and erases nothing, until she agreed to
    /// that very space.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    #[allow(clippy::await_holding_lock)]
    async fn sn_c12_box_asks_before_an_older_space_goes() {
        let (mut n, b, addr, _) = ann_twice(true).await;
        let (c, ann, sid, master) = (watcher(&b), n.phones[ANN].id(), n.sid.clone(), n.ids[ANN].master());
        own::place(&ann, &sid, SMALL).await.unwrap();
        let first = listed_at(&n, ANN).remove(0).created;
        b.advance(1_800);
        n.state.member_record.get_mut(&master).unwrap().last_mut().unwrap().from_ms = (now() + 1_800_000) as u64;
        n.all_hear();
        n.keep_state(ANN).await;
        n.phones[ANN].tick();
        assert_eq!(own::place(&ann, &sid, LARGE).await, Err("older_space"));
        assert_eq!(own::place_anew(&ann, &sid, LARGE, first + 1).await, Err("older_space"), "he agreed to another one");
        assert_eq!(space(&n, &c, &addr).await, Some(SMALL.bytes));
        let there = own::space(&ann, &sid).await.unwrap().0.unwrap();
        assert_eq!((there.created, there.terms), (first, SMALL));
        assert_eq!(own::place_anew(&ann, &sid, LARGE, there.created).await, Ok(()));
        assert_eq!(space(&n, &c, &addr).await, Some(LARGE.bytes));
        assert!(list::made_since(&n.state, &master, listed_at(&n, ANN).remove(0).created, now()), "and the members take it");
        done(&n);
    }

    /// The page saw that the box has no space. That another device gave one since is news to
    /// him, although the list has it by now.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    #[allow(clippy::await_holding_lock)]
    async fn sn_c12_box_seen_empty_is_not_the_one_in_the_list() {
        let (mut n, _b, _, second) = ann_twice(true).await;
        let (ann, sid) = (n.phones[ANN].id(), n.sid.clone());
        n.tick().await;
        assert_eq!(own::space(&ann, &sid).await, Ok((None, 0)));
        own::place(&n.phones[second].id(), &sid, LARGE).await.unwrap();
        n.tick().await;
        assert_eq!(quotas(&n, ANN), [LARGE.bytes], "premise");
        assert_eq!(own::place(&ann, &sid, SMALL).await, Err("changed"));
        done(&n);
    }

    // ── a member is asked before an older word is said again ────────────────

    /// She stopped giving while her other device was away, and then the box lost the space. That
    /// device hears of the first before it makes the space anew.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    #[allow(clippy::await_holding_lock)]
    async fn sn_c12_box_that_stopped_giving_is_not_made_anew() {
        let (mut n, b, addr, second) = ann_twice(true).await;
        let (c, ann, sid) = (watcher(&b), n.phones[ANN].id(), n.sid.clone());
        own::place(&ann, &sid, SMALL).await.unwrap();
        n.tick().await;
        n.online(&[OWNER, MODERATOR, ANN]);
        own::retire(&ann, &sid, &addr.key).unwrap();
        n.tick().await;
        let active = |n: &Net, at: usize| listed_at(n, at).iter().map(|l| l.active).collect::<Vec<_>>();
        assert_eq!((active(&n, OWNER), active(&n, second)), (vec![false], vec![true]), "premise");
        box_loses(&n, &c, &addr, listed_at(&n, ANN).remove(0).created).await;

        n.everybody_online();
        looks_and_asks(&mut n, second).await;
        n.tick().await;
        assert_eq!(space(&n, &c, &addr).await, None);
        assert_eq!((active(&n, OWNER), active(&n, second)), (vec![false], vec![false]));
        done(&n);
    }

    /// The same where the box moved: what her other device lists at the new address is what the
    /// members have of the old one.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    #[allow(clippy::await_holding_lock)]
    async fn sn_c12_box_that_moved_brings_no_older_word_back() {
        let (mut n, b, addr, second) = ann_twice(true).await;
        let (ann, sid) = (n.phones[ANN].id(), n.sid.clone());
        own::place(&ann, &sid, SMALL).await.unwrap();
        n.tick().await;
        n.online(&[OWNER, MODERATOR, ANN]);
        own::retire(&ann, &sid, &addr.key).unwrap();
        n.tick().await;
        tokio::time::sleep(Duration::from_millis(5)).await;
        let there = format!("https://own.test:{}/", b.port);
        {
            let p = &n.phones[second];
            let body = OwnBody::Node { endpoint: there.clone(), key: addr.key.clone(), removed: false };
            node_offer::ingest_own(&p.store, &p.master, &p.id(), &node_offer::sign_own(&p.device, &p.master, body, now()), now());
        }
        asks_alone(&n, second);
        n.everybody_online();
        looks_and_asks(&mut n, second).await;
        n.tick().await;
        let listed = |n: &Net, at: usize| listed_at(n, at).into_iter().map(|l| (l.endpoint, l.active)).collect::<Vec<_>>();
        assert_eq!((listed(&n, second), listed(&n, OWNER)), (vec![(there.clone(), false)], vec![(there, false)]));
        done(&n);
    }
    // ── a member is asked, and no answer comes ──────────────────────────────

    /// The phone that listed her box is replaced, and the members hear of it before her other
    /// device looks after the box. It was the only box of the server, so they have nothing to
    /// answer with. That is an answer too: her other device lists the box again.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    #[allow(clippy::await_holding_lock)]
    async fn sn_c12_rv3_box_of_a_replaced_phone_is_listed_again() {
        let (mut n, _b, _, second) = ann_twice(true).await;
        let (other, sid) = (n.phones[second].id(), n.sid.clone());
        n.phones[second].tick();
        own::place(&other, &sid, SMALL).await.unwrap();
        n.tick().await;
        let listed = |n: &Net| [OWNER, MODERATOR, ANN].map(|at| quotas(n, at).len());
        assert_eq!(listed(&n), [1, 1, 1], "premise");

        n.remove_device(ANN, 1, 0);
        for at in [OWNER, MODERATOR, ANN] {
            n.hears_roster(at, ANN);
        }
        n.online(&[OWNER, MODERATOR, ANN]);
        assert_eq!(listed(&n), [0, 0, 0], "premise: everybody heard of the removal");
        for _ in 0..4 {
            looks_and_asks(&mut n, ANN).await;
        }
        n.tick().await;
        assert_eq!(listed(&n), [1, 1, 1]);
        done(&n);
    }

    /// The first member to be asked never answers, as an app of 0.16 that cannot read the
    /// question. Another one is there who would.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    #[allow(clippy::await_holding_lock)]
    async fn sn_c12_rv3_box_waits_for_no_member_who_never_answers() {
        let (mut n, _b, _, second) = ann_twice(true).await;
        let ben = n.phone(BEN, 0);
        n.everybody_online();
        let (ann, sid) = (n.phones[ANN].id(), n.sid.clone());
        own::place(&ann, &sid, SMALL).await.unwrap();
        n.tick().await;
        own::place(&ann, &sid, LARGE).await.unwrap();
        assert_eq!((quotas(&n, second), quotas(&n, ben)), (vec![SMALL.bytes], vec![SMALL.bytes]), "premise: the word is lost");

        // The owner's other device is in the room and there is no phone behind it here.
        let mute = n.ids[OWNER].d[1].peer_id();
        n.online(&[second, ben]);
        n.phones[second].rooms.get_mut(&sid).unwrap().insert(mute.clone());
        // As it goes in the app: a look finds out that there is something to ask, the next tick
        // asks one member, and by the look after that everybody may be asked again.
        for _ in 0..5 {
            later(&n, second, 25 * HOUR).await;
            n.phones[second].tick();
            n.pump().await;
        }
        assert!(n.went.iter().any(|(from, to, kind)| *from == second && *to == mute && kind == "server_nodes_ask"), "premise: it was asked");
        assert_eq!(quotas(&n, second), [LARGE.bytes], "the one who answers was never asked");
        done(&n);
    }
}

#[path = "sn_answers_tests.rs"]
mod sn_answers_tests;
