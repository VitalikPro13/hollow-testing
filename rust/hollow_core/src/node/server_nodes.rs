//! The list of a server's storage boxes as members pass it on: signed statements
//! (`pool_wire::Statement`, rows in `storage/messages/server_boxes.rs`), and the door every
//! message about such boxes comes in by. [`list`] judges, [`own`] adds and ends a box of
//! ours, and what a running node remembers meanwhile stands in one book per device.
//!
//! Nothing here is sent while a server has no statement.

pub(crate) mod list;
pub(crate) mod own;

use std::collections::hash_map::DefaultHasher;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::hash::{Hash, Hasher};
use std::sync::{Arc, Mutex, OnceLock, PoisonError};

use tokio::sync::mpsc;

use self::list::{Devices, Judge, Keys, Took};
use super::join_lock::LockLink;
use super::lock_keeper::LockKeeper;
use super::removal_wire::Each;
use super::types::{now_ms, HavenMessage, NetworkEvent};
use super::{node_orders, pool_pass, pool_wire};
use crate::crdt::member_right::member_right;
use crate::crdt::server_state::ServerState;
use crate::identity::native_identity::NativeKeypair;
use crate::storage::messages::server_boxes::{BoxAnswer, BoxChoice, StatementState, EVERYBODY};
use crate::storage::MessageStore;

/// Largest message about storage boxes, whatever it carries.
pub(crate) const MAX_MESSAGE: usize = 256 * 1024;
/// What is left of it for texts, beside its own names, ids and the envelope.
pub(super) const ROOM: usize = MAX_MESSAGE - 1024;
/// Statements in one page.
pub(crate) const PAGE_STATEMENTS: usize = 64;
/// A reason in `NodeReach`: one short word.
const MAX_WHY: usize = 32;
const DIGEST_CHARS: usize = 16;
const MINUTE: i64 = 60_000;
/// One member device is asked for its list this often at most, and an ask of ours stays
/// open as long.
const ASK_EVERY: i64 = 10 * MINUTE;
/// And is answered this often at most.
const ANSWER_EVERY: i64 = MINUTE;
/// Statements of one person looked at in [`ASK_EVERY`]: each reads the list, and a new one
/// costs three signatures.
const JUDGED_PER_PERSON: u32 = 1_024;
/// A staff device repeats what one who left that rank said within this time, each at a moment
/// of its own, so that the others hear it and have nothing left to say.
const REPEAT_WITHIN: i64 = 10 * MINUTE;
/// Lines of a book of times that are still worth a look.
const BOOK_CAP: usize = 8_192;

/// Undo proofs: `HOLLOW_MUT=n` switches rule n off.
pub(crate) fn mutant(n: u32) -> bool {
    static M: OnceLock<u32> = OnceLock::new();
    *M.get_or_init(|| std::env::var("HOLLOW_MUT").ok().and_then(|v| v.parse().ok()).unwrap_or(0)) == n
}

/// What the event loop lends whoever handles or sends a message about storage boxes. Never
/// more than that: nothing here may hold the loop or write server state.
pub(crate) struct Around<'a> {
    pub device: &'a NativeKeypair,
    pub local_master: &'a str,
    pub server_states: &'a HashMap<String, ServerState>,
    pub event_tx: &'a mpsc::Sender<NetworkEvent>,
    pub ws_cmd_tx: &'a mpsc::UnboundedSender<super::ws_client::WsCommand>,
    pub ws_room_peers: &'a HashMap<String, HashSet<String>>,
    pub db_path: &'a str,
    pub db_passphrase: &'a str,
}

impl Around<'_> {
    /// Our store for this step. A lease on a wiped one would make an empty one.
    pub(super) fn store(&self) -> Option<crate::storage::store_pool::StoreLease> {
        super::media_budget::store_alive(self.db_path).then(|| MessageStore::lease(self.db_path, self.db_passphrase).ok()).flatten()
    }
}

// ── what a running node remembers ───────────────────────────────────────────

/// What the work off the event loop goes by: our keys and where the store is.
pub(crate) struct Hand {
    pub device: NativeKeypair,
    pub master: NativeKeypair,
    /// The master's id.
    pub me: String,
    pub db_path: String,
    pub db_pass: String,
}

impl Hand {
    pub(crate) fn store(&self) -> Option<crate::storage::store_pool::StoreLease> {
        super::media_budget::store_alive(&self.db_path).then(|| MessageStore::lease(&self.db_path, &self.db_pass).ok()).flatten()
    }

    pub(crate) fn keys(&self) -> Keys<'_> {
        Keys { master: &self.master, device: &self.device }
    }
}

/// One per device of this process, which is one in the app. Memory alone: all of it is
/// asked, read or worked out again after a restart.
#[derive(Default)]
pub(crate) struct Book {
    hand: Option<Arc<Hand>>,
    /// The newest lock the relay shows, per server.
    tips: HashMap<String, LockLink>,
    /// Servers with a statement and who signed one there; `None` = not read yet.
    people: Option<HashMap<String, BTreeSet<String>>>,
    /// What the list of each was last worked out from.
    settled: HashMap<String, u64>,
    /// (server, device) -> when we asked it; the nonce it may answer under; when we
    /// answered it.
    asked: HashMap<(String, String), i64>,
    open: HashMap<(String, String), (u64, i64)>,
    answered: HashMap<(String, String), i64>,
    /// Server -> when a member last answered an ask of ours to its end.
    heard: HashMap<String, i64>,
    /// Server -> when this device repeats the verdicts that nobody else repeated by then.
    repeat: HashMap<String, i64>,
    /// Servers to ask about once somebody is there, whatever `nd` says.
    owed: BTreeSet<String>,
    /// Person -> when his count began, and what was judged since.
    judged: HashMap<String, (i64, u32)>,
    /// New statements of ours, (server, text), for the members online at the next tick.
    to_tell: Vec<(String, String)>,
    pub passes: pool_pass::Book,
    pub own: own::Book,
}

impl Book {
    fn may_judge(&mut self, person: &str, now: i64) -> bool {
        if self.judged.len() >= BOOK_CAP {
            self.judged.retain(|_, (began, _)| now - *began < ASK_EVERY);
        }
        let (began, n) = self.judged.entry(person.to_owned()).or_insert((now, 0));
        if now - *began >= ASK_EVERY {
            (*began, *n) = (now, 0);
        }
        *n += 1;
        *n <= JUDGED_PER_PERSON || crate::node::server_nodes::mutant(36)
    }

    fn repeats_now(&self, server: &str, now: i64) -> bool {
        self.repeat.get(server).is_some_and(|at| !(now + 1..=now + REPEAT_WITHIN).contains(at))
    }

    /// Whether this device says now what it has to repeat (`any`); else its moment is set.
    fn turn_to_repeat(&mut self, server: &str, any: bool, now: i64) -> bool {
        if !any || self.repeats_now(server, now) || crate::node::server_nodes::mutant(42) {
            self.repeat.remove(server);
            return any;
        }
        self.repeat.entry(server.to_owned()).or_insert_with(|| now + 1 + random_below(REPEAT_WITHIN));
        false
    }

    /// `text` goes to the members online at the next tick, and the list is worked out again.
    pub(crate) fn said(&mut self, server: &str, by: &str, text: Option<String>) {
        if let Some(people) = self.people.as_mut() {
            people.entry(server.to_owned()).or_default().insert(by.to_owned());
        }
        self.settled.remove(server);
        self.to_tell.extend(text.map(|t| (server.to_owned(), t)));
    }
}

fn random_below(most: i64) -> i64 {
    let mut n = [0u8; 8];
    // Without randomness every device says it at once, which is only dearer.
    let _ = getrandom::fill(&mut n);
    (u64::from_le_bytes(n) % most.max(1) as u64) as i64
}

fn books() -> std::sync::MutexGuard<'static, HashMap<String, Book>> {
    static BOOKS: OnceLock<Mutex<HashMap<String, Book>>> = OnceLock::new();
    BOOKS.get_or_init(Default::default).lock().unwrap_or_else(PoisonError::into_inner)
}

/// Never hold it over store work or an await.
pub(crate) fn with_book<T>(device: &str, f: impl FnOnce(&mut Book) -> T) -> T {
    f(books().entry(device.to_owned()).or_default())
}

pub(crate) fn hand(device: &str) -> Option<Arc<Hand>> {
    with_book(device, |b| b.hand.clone())
}

/// Whether `key` may have its turn again after `every` ms; it takes the turn. A clock that
/// went back gives one too.
pub(crate) fn due<K: Eq + Hash>(book: &mut HashMap<K, i64>, key: K, now: i64, every: i64) -> bool {
    let fresh = |at: i64| (0..every).contains(&(now - at));
    if book.get(&key).is_some_and(|at| fresh(*at)) {
        return false;
    }
    if book.len() >= BOOK_CAP {
        book.retain(|_, at| fresh(*at));
    }
    book.insert(key, now);
    true
}

/// The relay's newest lock of `server`, as the lock keeper last verified it.
pub(crate) fn note_tip(device: &str, server: &str, tip: Option<&LockLink>) {
    with_book(device, |b| match tip {
        Some(tip) if b.tips.get(server) == Some(tip) => {}
        Some(tip) => drop(b.tips.insert(server.to_owned(), tip.clone())),
        None => drop(b.tips.remove(server)),
    });
}

/// A new connection, or none: what the last one showed of the locks may be old by now, and a
/// verdict is judged by the newest.
pub(crate) fn forget_tips(device: &str) {
    with_book(device, |b| if !crate::node::server_nodes::mutant(40) { b.tips.clear() });
}

pub(crate) fn tip(device: &str, server: &str) -> Option<LockLink> {
    with_book(device, |b| b.tips.get(server).cloned())
}

fn judge<'a>(around: &Around<'a>, store: &'a MessageStore, server: &'a str, state: &'a ServerState, now_ms: i64) -> Judge<'a> {
    let current = list::lock_is_current(state, tip(&around.device.peer_id(), server).as_ref());
    Judge { store, server, state, me: around.local_master, current, now_ms }
}

/// Works the list of `server` out again, and repeats in our name what staff who left that
/// rank said, so that devices that come later hear it from somebody they can believe.
fn settle_now(around: &Around<'_>, store: &MessageStore, server: &str) {
    let Some(state) = around.server_states.get(server) else { return };
    let device = around.device.peer_id();
    let j = judge(around, store, server, state, now_ms());
    let done = (|| {
        let first = list::settle(&j, &mut Devices::new(store))?;
        let mut said = Vec::new();
        let turn = with_book(&device, |b| b.turn_to_repeat(server, j.current && !first.orphaned.is_empty(), j.now_ms));
        if let Some(hand) = hand(&device).filter(|_| turn && !crate::node::server_nodes::mutant(41)) {
            for (key, gone, at_ms) in first.orphaned {
                let body = if gone { pool_wire::StatementBody::Gone } else { pool_wire::StatementBody::Ok };
                // Its own date, so that it stands where the first one stood.
                said.extend(list::say(&j, hand.keys(), key, at_ms, &body)?);
            }
        }
        let again = !said.is_empty() && list::settle(&j, &mut Devices::new(store))?.changed;
        let people: BTreeSet<String> = store.server_statements(server)?.into_iter().map(|r| r.by).collect();
        Ok::<_, String>((first.changed || again, said, people))
    })();
    let (changed, said, people) = match done {
        Ok(d) => d,
        Err(why) => {
            hollow_log!("[HOLLOW-STORAGE] a server's list of storage boxes is worked out at the next tick: {why}");
            with_book(&device, |b| b.settled.remove(server));
            return;
        }
    };
    let sum = sum_of(state, &people, around.local_master, j.current);
    with_book(&device, |b| {
        b.to_tell.extend(said.into_iter().map(|t| (server.to_owned(), t)));
        // Before the first tick nobody has read whose boxes the other servers have.
        if let Some(held) = if crate::node::server_nodes::mutant(44) { Some(b.people.get_or_insert_default()) } else { b.people.as_mut() } {
            held.insert(server.to_owned(), people);
        }
        b.settled.insert(server.to_owned(), sum);
    });
    if changed {
        let _ = around.event_tx.try_send(NetworkEvent::ServerUpdated { server_id: server.to_owned() });
    }
}

/// Everything in memory the list depends on. Reading it each tick costs no store.
fn sum_of(state: &ServerState, people: &BTreeSet<String>, me: &str, current: bool) -> u64 {
    let mut h = DefaultHasher::new();
    (current, state.is_deleted()).hash(&mut h);
    for p in people.iter().map(String::as_str).chain([me]) {
        let right = member_right(state, p, 0).map(|r| (r.since_ms, r.staff));
        (p, super::roster_book::revision(p), right, format!("{:?}", state.get_role(p))).hash(&mut h);
        for other in people.iter().filter(|_| right.is_some_and(|r| r.1)) {
            state.can_kick(p, other).hash(&mut h);
        }
    }
    h.finish()
}

/// Devices of other members in the server's room, staff first: they hold the most.
fn others_online(around: &Around<'_>, server: &str) -> Vec<String> {
    let (me, Some(state)) = (around.device.peer_id(), around.server_states.get(server)) else { return Vec::new() };
    let mut out: Vec<(bool, String)> = around
        .ws_room_peers
        .get(server)
        .into_iter()
        .flatten()
        .filter(|d| **d != me && admits(around.server_states, server, d))
        .map(|d| (!member_right(state, &super::resolver::resolve(d), 0).is_some_and(|r| r.staff), d.clone()))
        .collect();
    out.sort_unstable();
    out.into_iter().map(|(_, d)| d).collect()
}

/// Asks one device for its list, unless it was asked a short while ago.
fn ask(around: &Around<'_>, server: &str, from: &str) -> bool {
    let mut n = [0u8; 8];
    if getrandom::fill(&mut n).is_err() {
        return false;
    }
    let (nonce, now, key) = (u64::from_le_bytes(n), now_ms(), (server.to_owned(), from.to_owned()));
    let me = around.device.peer_id();
    if !with_book(&me, |b| due(&mut b.asked, key.clone(), now, ASK_EVERY)) && !crate::node::server_nodes::mutant(32) {
        return false;
    }
    with_book(&me, |b| {
        b.open.retain(|_, (_, at)| now - *at < ASK_EVERY);
        b.open.insert(key, (nonce, now));
    });
    tell(around, from, &HavenMessage::ServerNodesAsk { server: server.to_owned(), nonce })
}

/// The timer's part for the list. Short store work only, and none while nothing changed.
pub(crate) fn tick(around: &Around<'_>, locks: &LockKeeper, master: &NativeKeypair) {
    let device = around.device.peer_id();
    open_hand(around, master);
    for server in around.server_states.keys() {
        note_tip(&device, server, locks.relay_tip(server));
    }
    if with_book(&device, |b| b.people.is_none()) {
        let Some(rows) = around.store().and_then(|s| s.server_statement_people().ok()) else { return };
        let mut people: HashMap<String, BTreeSet<String>> = HashMap::new();
        for (server, by) in rows {
            people.entry(server).or_default().insert(by);
        }
        with_book(&device, |b| {
            b.owed = people.keys().cloned().collect();
            b.people = Some(people);
        });
    }
    own::tick(around);
    pool_pass::tick(around);
    let held: Vec<(String, BTreeSet<String>)> =
        with_book(&device, |b| b.people.iter().flatten().map(|(s, p)| (s.clone(), p.clone())).collect());
    for (server, people) in &held {
        let Some(state) = around.server_states.get(server) else { continue };
        let sum = sum_of(state, people, around.local_master, list::lock_is_current(state, tip(&device, server).as_ref()));
        if with_book(&device, |b| b.settled.get(server) != Some(&sum) || b.repeats_now(server, now_ms()))
            && let Some(store) = around.store()
        {
            settle_now(around, &store, server);
        }
        ask_when_back(around, &device, server);
    }
    let mut news: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for (server, text) in with_book(&device, |b| std::mem::take(&mut b.to_tell)) {
        news.entry(server).or_default().push(text);
    }
    for (server, texts) in news {
        let parts = if crate::node::server_nodes::mutant(43) { texts.into_iter().map(|t| vec![t]).collect() } else { vec![texts] };
        parts.into_iter().for_each(|texts| spread(around, &server, texts));
    }
}

/// Messages about boxes are lost on whoever is away, so a device that was in the background,
/// offline or alone asks the first member it meets, also when `nd` is equal: that one names
/// no letters.
fn ask_when_back(around: &Around<'_>, device: &str, server: &str) {
    let mut others = if super::ws_client::backgrounded() { Vec::new() } else { others_online(around, server) };
    // Whoever was asked longest ago: one who cannot read the question, as an app of 0.16, or keeps
    // silent would else be the one asked for ever.
    with_book(device, |b| if !crate::node::server_nodes::mutant(100) { others.sort_by_cached_key(|d| b.asked.get(&(server.to_owned(), d.clone())).copied().unwrap_or(0)) });
    if others.is_empty() {
        with_book(device, |b| !crate::node::server_nodes::mutant(34) && b.owed.insert(server.to_owned()));
    } else if with_book(device, |b| b.owed.contains(server)) && others.iter().any(|d| ask(around, server, d)) {
        with_book(device, |b| !crate::node::server_nodes::mutant(35) && b.owed.remove(server));
    }
}

/// New statements, to every member online and to our own other devices.
fn spread(around: &Around<'_>, server: &str, texts: Vec<String>) {
    let me = around.device.peer_id();
    let mut to: BTreeSet<String> = others_online(around, server).into_iter().collect();
    to.extend(super::crypto_handler::online_devices_for(around.ws_room_peers, around.local_master).into_iter().filter(|d| *d != me));
    for msg in pages(server, None, texts) {
        for device in &to {
            tell(around, device, &msg);
        }
    }
}

/// `master` comes from the event loop: who left his only server has no state to take it from,
/// and still has to take the server's space off his box.
fn open_hand(around: &Around<'_>, master: &NativeKeypair) {
    let device = around.device.peer_id();
    let same = with_book(&device, |b| b.hand.as_ref().is_some_and(|h| h.me == around.local_master && h.db_path == around.db_path));
    if same {
        return;
    }
    let hand = Hand {
        device: around.device.clone(),
        master: master.clone(),
        me: around.local_master.to_owned(),
        db_path: around.db_path.to_owned(),
        db_pass: around.db_passphrase.to_owned(),
    };
    with_book(&device, |b| {
        // Another store: what the book holds was read from the one before.
        if b.hand.is_some() {
            *b = Book { tips: std::mem::take(&mut b.tips), ..Book::default() };
        }
        b.hand = Some(Arc::new(hand));
    });
}

// ── what the Storage page shows and does ────────────────────────────────────

// The page itself is track U1's.
/// One row of the Storage page. Space and silence are `hbp_client`'s and only for a box this
/// person allowed.
#[allow(dead_code)]
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct BoxLine {
    pub node_id: String,
    /// The box's key, 64 hex.
    pub key: String,
    pub owner: String,
    pub own: bool,
    pub retired: bool,
    /// Staff took it off: for the list of its own with "Put back".
    pub removed: bool,
    /// Beyond what a list holds: only staff sees it.
    pub over: bool,
    pub answer: Option<BoxAnswer>,
    /// Somebody else may take it off, or put it back.
    pub may_remove: bool,
    pub quota_bytes: u64,
}

/// The boxes of `server` for the page, oldest first; staff sees those beyond the list too.
/// A box of ours that only waits to give the space back is not among them, nor one whose space
/// is older than our stay: [`own::space`] tells of that.
#[allow(dead_code)]
pub(crate) fn lines(store: &MessageStore, state: &ServerState, me: &str) -> Result<Vec<BoxLine>, String> {
    let server = &state.server_id;
    let staff = member_right(state, me, 0).is_some_and(|r| r.staff);
    let mut out = Vec::new();
    for l in list::every(store, server)? {
        let over = l.state == StatementState::Held;
        let counts = node_counts(store, state, &l);
        if over && !(counts && (staff || l.statement.by == me)) {
            continue;
        }
        out.push((
            l.body.created,
            BoxLine {
                node_id: super::node_offer::node_id(&l.statement.key),
                key: hex::encode(l.statement.key),
                own: l.statement.by == me,
                retired: !l.body.active,
                removed: l.state == StatementState::Removed,
                over,
                answer: store.box_choice(server, &l.statement.by)?.map(|c| c.answer),
                may_remove: staff && l.statement.by != me && state.can_kick(me, &l.statement.by),
                quota_bytes: l.body.quota,
                owner: l.statement.by,
            },
        ));
    }
    out.sort_by(|a, b| (a.0, &a.1.key).cmp(&(b.0, &b.1.key)));
    Ok(out.into_iter().map(|(_, l)| l).collect())
}

#[allow(dead_code)]
fn node_counts(store: &MessageStore, state: &ServerState, l: &list::Listed) -> bool {
    list::made_since(state, &l.statement.by, l.body.created, now_ms()) && super::node_offer::counted_for(store, &l.statement.by, &l.statement.dev)
}

/// "Remove from this server" and "Put back". Words of a refusal: `not_running`, `not_ready`
/// (this device has not caught up with the server), `not_allowed`, `store`.
#[allow(dead_code)]
pub(crate) fn judge_box(device: &str, server: &str, key: &str, back: bool) -> Result<(), &'static str> {
    let hand = hand(device).ok_or("not_running")?;
    let store = hand.store().ok_or("store")?;
    let state = own::state_of(&store, server)?.ok_or("not_allowed")?;
    let key_bytes: [u8; 32] = hex::decode(key).ok().and_then(|k| k.try_into().ok()).ok_or("not_allowed")?;
    let now = now_ms();
    let current = list::lock_is_current(&state, tip(device, server).as_ref());
    if !current {
        return Err("not_ready");
    }
    let j = Judge { store: &store, server, state: &state, me: &hand.me, current, now_ms: now };
    let body = if back { pool_wire::StatementBody::Ok } else { pool_wire::StatementBody::Gone };
    let at = list::next_date(&j, key, true).map_err(|_| "store")?;
    let text = list::say(&j, hand.keys(), key_bytes, at, &body).map_err(|_| "store")?.ok_or("not_allowed")?;
    list::settle(&j, &mut Devices::new(&store)).map_err(|_| "store")?;
    with_book(device, |b| b.said(server, &hand.me, Some(text)));
    Ok(())
}

/// The person's answer about `person`'s boxes in `server` ([`EVERYBODY`] = all of them),
/// `None` = taken back. The ONE place an answer given on this device goes through: what
/// carries it to his other devices belongs here.
#[allow(dead_code)]
pub(crate) fn answer(device: &str, store: &MessageStore, server: &str, person: &str, answer: Option<BoxAnswer>, until_ms: i64) -> Result<(), String> {
    match answer {
        Some(answer) => store.box_choice_set(server, &BoxChoice { person: person.to_owned(), answer, until_ms }, now_ms())?,
        None => store.box_choice_clear(server, person)?,
    }
    // A yes can bring a box into this person's own list.
    with_book(device, |b| b.settled.remove(server));
    Ok(())
}

/// Whose box to ask an author about above the input field: the first in the list that is
/// neither allowed nor refused, and not put off until later than `now`.
#[allow(dead_code)]
pub(crate) fn ask_due(store: &MessageStore, server: &str, me: &str, now: i64) -> Result<Option<String>, String> {
    if store.box_choice(server, EVERYBODY)?.is_some_and(|c| c.answer == BoxAnswer::Yes) {
        return Ok(None);
    }
    for l in list::listed(store, server)?.into_iter().filter(|l| l.body.active && l.statement.by != me) {
        let put_off = match store.box_choice(server, &l.statement.by)? {
            Some(c) => c.answer != BoxAnswer::Later || c.until_ms > now,
            None => false,
        };
        if !put_off && store.get_friend_status(&l.statement.by)?.as_deref() != Some("accepted") {
            return Ok(Some(l.statement.by));
        }
    }
    Ok(None)
}

#[cfg(test)]
pub(crate) fn reset_for_test() {
    books().clear();
}

/// Whether the book of `device` knows that `server` has statements.
#[cfg(test)]
pub(crate) fn knows_for_test(device: &str, server: &str) -> bool {
    with_book(device, |b| b.people.as_ref().is_some_and(|p| p.contains_key(server)))
}

/// As if `ms` had passed for everything the book of `device` timed.
#[cfg(test)]
pub(crate) fn age_for_test(device: &str, ms: i64) {
    with_book(device, |b| {
        b.asked.values_mut().chain(b.answered.values_mut()).for_each(|at| *at -= ms);
        b.open.values_mut().for_each(|(_, at)| *at -= ms);
        b.judged.values_mut().for_each(|(at, _)| *at -= ms);
        b.repeat.values_mut().for_each(|at| *at -= ms);
        b.passes.age_for_test(ms);
        b.own.age_for_test(ms);
    });
}

/// Whether `from` may speak to us about `server`'s boxes, and hear of them: a device of a
/// present member, of a server and not a meeting. A signature inside says who wrote a
/// text; this says who may bring it.
pub(crate) fn admits(server_states: &HashMap<String, ServerState>, server: &str, from: &str) -> bool {
    !super::conference::is_conference_sid(server) && super::crypto_handler::sync_partner(server_states.get(server), from, None)
}

/// Sends `msg` to one device of a member, or nothing. Quiet, and lost when it cannot go now:
/// an app of 0.16 cannot read it, and its push fetch shows a banner for what it cannot read.
pub(crate) fn tell(around: &Around<'_>, device: &str, msg: &HavenMessage) -> bool {
    if !msg.server_scope().is_some_and(|server| admits(around.server_states, &server, device)) {
        return false;
    }
    super::olm_lane::carry(around.ws_cmd_tx, device, None, msg, super::olm_lane::NoSession::DropQuiet);
    true
}

/// The six messages about storage boxes. What a stranger sends, or what is larger or longer
/// than we would ever send, ends here; the rest goes to its module. Whether it got that far.
pub(crate) async fn on_message(around: &Around<'_>, from: &str, sealed_ms: i64, msg: HavenMessage) -> bool {
    // The id as the gate judged it, for every arm: never the spelling the sender chose.
    let Some(server) = msg.server_scope() else { return false };
    if !admits(around.server_states, &server, from) {
        hollow_log!("[HOLLOW-SECURITY] Dropped a {} about a storage box from {from}: no member of that server", msg.wire_kind());
        return false;
    }
    match msg {
        HavenMessage::StoragePassAsk { nonce, .. } => pool_pass::on_ask(around, from, &server, nonce, sealed_ms).await,
        HavenMessage::StoragePassGrant { nonce, pass, .. } if pass.len() <= pool_wire::MAX_PASS2_WIRE => {
            pool_pass::on_grant(around, from, &server, nonce, &pass).await
        }
        HavenMessage::ServerNodesAsk { nonce, .. } => on_ask(around, from, &server, nonce).await,
        HavenMessage::ServerNodesPage { nonce, statements, more, .. } if weigh(&statements.kept) <= MAX_MESSAGE => {
            on_page(around, from, &server, nonce, &within(&statements, pool_wire::MAX_STATEMENT_WIRE), more).await
        }
        HavenMessage::NodeOrders { links, orders, .. } if weigh(&links.kept) + weigh(&orders.kept) <= MAX_MESSAGE => {
            let links = within(&links, pool_wire::MAX_LINK_TEXT);
            node_orders::on_orders(around, from, &server, &links, &within(&orders, pool_wire::MAX_ORDER_WIRE)).await
        }
        HavenMessage::NodeReach { node, ok, why, .. } if is_node_id(&node) && is_word(&why) => {
            on_reach(around, from, &server, &node, ok, &why).await
        }
        _ => return false,
    }
    true
}

fn weigh(texts: &[String]) -> usize {
    texts.iter().map(String::len).sum()
}

/// The texts no longer than one may be; a longer one goes alone.
fn within<const MAX: usize>(texts: &Each<String, MAX>, most: usize) -> Vec<&str> {
    texts.kept.iter().map(String::as_str).filter(|t| t.len() <= most).collect()
}

/// `node_offer::node_id`: 32 hex digits.
fn is_node_id(s: &str) -> bool {
    s.len() == 32 && s.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn is_word(s: &str) -> bool {
    s.len() <= MAX_WHY && s.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
}

/// A member asks for our list, and gets it with the letters we hold: a box that was off may
/// hear them from him first, and nothing else would bring him one he missed.
async fn on_ask(around: &Around<'_>, from: &str, server: &str, nonce: u64) {
    let now = now_ms();
    let Some(store) = around.store() else { return };
    let again = with_book(&around.device.peer_id(), |b| !due(&mut b.answered, (server.to_owned(), from.to_owned()), now, ANSWER_EVERY));
    if again && !crate::node::server_nodes::mutant(37) {
        return;
    }
    let Ok(texts) = list::told(&store, server) else { return };
    let mut answer = pages(server, Some(nonce), texts);
    if answer.is_empty() && !crate::node::server_nodes::mutant(99) {
        // "Nothing" is an answer as well: he may wait for one before he lists his box again.
        answer.push(HavenMessage::ServerNodesPage { server: server.to_owned(), nonce: Some(nonce), statements: Vec::new().into(), more: false });
    }
    for msg in answer.into_iter().chain(node_orders::held(&store, server)) {
        tell(around, from, &msg);
    }
}

/// Statements, each judged by itself. With a `nonce` only what we asked for; without one
/// somebody has something new.
async fn on_page(around: &Around<'_>, from: &str, server: &str, nonce: Option<u64>, statements: &[&str], more: bool) {
    let (me, now) = (around.device.peer_id(), now_ms());
    let asked = with_book(&me, |b| {
        let key = (server.to_owned(), from.to_owned());
        let Some(n) = nonce else { return true };
        let open = b.open.get(&key).is_some_and(|(held, at)| *held == n && now - at < ASK_EVERY);
        if open && !more {
            b.open.remove(&key);
        }
        open
    });
    let (Some(state), true) = (around.server_states.get(server), asked || crate::node::server_nodes::mutant(33)) else { return };
    let Some(store) = around.store() else { return };
    let person = super::resolver::resolve(from);
    let judge = judge(around, &store, server, state, now);
    let (mut devices, mut stored, mut refused) = (Devices::new(&store), false, BTreeMap::<&'static str, u32>::new());
    for text in statements {
        if !with_book(&me, |b| b.may_judge(&person, now)) {
            *refused.entry("too many").or_default() += 1;
            break;
        }
        match list::take(&judge, &mut devices, text) {
            Ok(Took::Stored) => stored = true,
            Ok(Took::Known) => {}
            Ok(Took::No(why)) => *refused.entry(why).or_default() += 1,
            Err(_) => *refused.entry("store").or_default() += 1,
        }
    }
    if !refused.is_empty() {
        hollow_log!("[HOLLOW-SECURITY] Statements about storage boxes from {from} were not taken: {refused:?}");
    }
    // An answer also when it brings nothing new: lists differed although the statements are
    // the same.
    if stored || (nonce.is_some() && !crate::node::server_nodes::mutant(39)) {
        settle_now(around, &store, server);
    }
    // Last, and only if all of it was judged: what follows from it reads the rows.
    if nonce.is_some() && !more && !["too many", "store"].iter().any(|why| refused.contains_key(why)) {
        with_book(&me, |b| b.heard.insert(server.to_owned(), now_ms()));
    }
}

/// A member's app says whether it reached our box.
async fn on_reach(_around: &Around<'_>, _from: &str, _server: &str, _node: &str, _ok: bool, _why: &str) {}

/// `nd` of a sync ask or answer: a list other than ours is asked for. `None` says nothing,
/// and not that the sender holds no statement: later rounds, asks for rosters, full pages, a
/// joiner's first answer and a store that did not open have none either. `true` when it is
/// one that may count: from a member, in its shape.
pub(crate) fn on_digest(around: &Around<'_>, from: &str, server: &str, nd: Option<&str>) -> bool {
    let Some(nd) = nd.filter(|nd| nd.len() == DIGEST_CHARS && nd.bytes().all(|b| b.is_ascii_hexdigit())) else { return false };
    if !admits(around.server_states, server, from) {
        return false;
    }
    if let Some(store) = around.store()
        && digest(&store, server).as_deref() != Some(nd)
    {
        // Ours may be wrong: a save of the state that was overtaken takes boxes out, and
        // what memory goes by has not changed since.
        with_book(&around.device.peer_id(), |b| if crate::node::server_nodes::mutant(38) { None } else { b.settled.remove(server) });
        ask(around, server, from);
    }
    true
}

/// `nd`: 16 hex digits over the statements of `server` that every device counts. `None`, and
/// no field on the wire, while there is none or the store cannot say.
pub(crate) fn wire_digest(db_path: &str, db_passphrase: &str, server: &str) -> Option<String> {
    let store = MessageStore::lease(db_path, db_passphrase).ok()?;
    digest(&store, server)
}

pub(crate) fn digest(store: &MessageStore, server: &str) -> Option<String> {
    let ids: Vec<[u8; 32]> = store
        .server_statements_counting(server)
        .ok()?
        .iter()
        .filter_map(|id| hex::decode(id).ok()?.try_into().ok())
        .collect();
    (!ids.is_empty()).then(|| hex::encode(pool_wire::statements_mark(&ids)))
}

/// `statements` in as few messages as hold them, none for an empty list.
pub(crate) fn pages(server: &str, nonce: Option<u64>, statements: Vec<String>) -> Vec<HavenMessage> {
    let mut parts = split(statements, PAGE_STATEMENTS).into_iter().peekable();
    let mut out = Vec::new();
    while let Some(part) = parts.next() {
        out.push(HavenMessage::ServerNodesPage { server: server.to_owned(), nonce, statements: part.into(), more: parts.peek().is_some() });
    }
    out
}

/// Cuts a list by number and by what each text weighs once it is a string in JSON, where a
/// quote takes two bytes.
fn split(texts: Vec<String>, most: usize) -> Vec<Vec<String>> {
    let mut out: Vec<Vec<String>> = Vec::new();
    let mut room = 0;
    for text in texts {
        let bytes = written(&text);
        if bytes > ROOM {
            continue;
        }
        if bytes > room || out.last().is_none_or(|part| part.len() >= most) {
            out.push(Vec::new());
            room = ROOM;
        }
        if let Some(part) = out.last_mut() {
            part.push(text);
        }
        room -= bytes;
    }
    out
}

/// Bytes of `text` in a JSON list, its comma among them.
pub(super) fn written(text: &str) -> usize {
    serde_json::to_string(text).map_or(usize::MAX, |s| s.len() + 1)
}
