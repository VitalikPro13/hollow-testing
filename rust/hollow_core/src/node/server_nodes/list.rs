//! Judges a server's list of storage boxes. Every statement is judged alone when it
//! comes ([`take`]); what the whole list makes of it is worked out from the rows
//! ([`settle`]), so devices that hold the same statements show the same list whatever the
//! order they came in.

use std::collections::{BTreeMap, HashMap, HashSet};

use crate::crdt::member_right::member_right;
use crate::crdt::server_state::ServerState;
use crate::identity::native_identity::NativeKeypair;
use crate::identity::roster::Authority;
use crate::node::join_lock::LockLink;
use crate::node::pool_wire::{Statement, StatementBody, MAX_AHEAD_MS, MAX_BOXES, MAX_BOXES_PER_PERSON};
use crate::node::{node_addr, roster_book};
use crate::storage::messages::server_boxes::{BoxAnswer, StatementPut, StatementRow, StatementState as State};
use crate::storage::MessageStore;

/// The row that remembers a statement of ours that went: no kind on the wire, and never sent.
const WAS: &str = "was";

/// A server as this device knows it, and what its statements are judged by.
pub(crate) struct Judge<'a> {
    pub store: &'a MessageStore,
    pub server: &'a str,
    pub state: &'a ServerState,
    /// Our master.
    pub me: &'a str,
    /// Our newest lock is the newest the relay shows. Without it this device may not have
    /// heard of a demotion, and a verdict once taken stays.
    pub current: bool,
    pub now_ms: i64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Took {
    Stored,
    /// Nothing new: this one or a newer one is held.
    Known,
    /// Nothing is kept. The reason is for the log and the tests.
    No(&'static str),
}

/// One box of the list, as the apps use it.
#[derive(Clone)]
pub(crate) struct Listed {
    pub statement: Statement,
    pub body: crate::node::pool_wire::NodeBody,
    pub state: State,
}

/// Whether our newest lock is the one the relay shows.
pub(crate) fn lock_is_current(state: &ServerState, tip: Option<&LockLink>) -> bool {
    matches!((state.join_lock.chain().last(), tip), (Some(ours), Some(theirs)) if ours.n == theirs.n && ours.same_lock(theirs))
}

/// What the judging of one page reads once: each person's devices that count, and the rows
/// of the server it is about.
pub(crate) struct Devices<'a> {
    store: &'a MessageStore,
    read: HashMap<String, Option<Authority>>,
    rows: Option<Vec<StatementRow>>,
}

impl<'a> Devices<'a> {
    pub(crate) fn new(store: &'a MessageStore) -> Devices<'a> {
        Devices { store, read: HashMap::new(), rows: None }
    }

    pub(crate) fn counts(&mut self, master: &str, device: &str) -> bool {
        let store = self.store;
        self.read
            .entry(master.to_owned())
            .or_insert_with(|| roster_book::load(store, master).map(|r| r.authority()))
            .as_ref()
            .is_some_and(|a| a.counts(device))
    }
}

/// A box made before its person became a member is not his box in this server: with a date
/// of his choice he would stand before everybody else's.
pub(crate) fn made_since(state: &ServerState, by: &str, created_s: i64, now_ms: i64) -> bool {
    member_right(state, by, now_ms.max(0) as u64)
        .is_some_and(|r| created_s.saturating_mul(1000).saturating_add(MAX_AHEAD_MS) >= i64::try_from(r.since_ms).unwrap_or(i64::MAX))
}

fn parsed(row: &StatementRow) -> Option<Statement> {
    Statement::parse(row.text.as_bytes()).ok()
}

fn verdict(kind: &str) -> bool {
    matches!(kind, "gone" | "ok")
}

/// Whether `by` may take this box off the list, or put it back, by what we know now: he may
/// kick everybody who lists it. Nobody may for his own box. `false` also while nobody does.
fn may_judge(state: &ServerState, by: &str, owners: &[&str], now_ms: i64) -> bool {
    member_right(state, by, now_ms.max(0) as u64).is_some_and(|r| r.staff) && !owners.is_empty() && owners.iter().all(|o| *o != by && (state.can_kick(by, o) || crate::node::server_nodes::mutant(15)))
}

/// Whose box this is: whoever lists it as active, and only where nobody does, whoever ended
/// it. A box that changed hands keeps the last word of the one who had it before.
fn owners_of<'r>(rows: &'r [StatementRow], key: &str) -> Vec<&'r str> {
    let listed: Vec<&StatementRow> = rows.iter().filter(|r| r.kind == "node" && r.node_key == key).collect();
    let active = |r: &&&StatementRow| matches!(parsed(r).map(|s| s.read()), Some(Ok(StatementBody::Node(b))) if b.active || crate::node::server_nodes::mutant(16));
    let who: Vec<&'r str> = listed.iter().filter(active).map(|r| r.by.as_str()).collect();
    if who.is_empty() && !crate::node::server_nodes::mutant(17) { listed.iter().map(|r| r.by.as_str()).collect() } else { who }
}

/// Judges one statement and keeps it if it may be. Cheap questions come first, signatures
/// after them. Call [`settle`] once a batch is through. `devices` is for one server, and for
/// one batch in which nobody else writes its rows.
pub(crate) fn take(j: &Judge<'_>, devices: &mut Devices<'_>, text: &str) -> Result<Took, String> {
    let mut rows = match devices.rows.take() {
        Some(rows) => rows,
        None => j.store.server_statements(j.server)?,
    };
    let took = take_among(j, devices, &mut rows, text)?;
    devices.rows = Some(rows);
    Ok(took)
}

fn take_among(j: &Judge<'_>, devices: &mut Devices<'_>, rows: &mut Vec<StatementRow>, text: &str) -> Result<Took, String> {
    let Ok(st) = Statement::parse(text.as_bytes()) else { return Ok(Took::No("shape")) };
    let Ok(body) = st.read() else { return Ok(Took::No("kind")) };
    let id = hex::encode(st.id(j.server));
    let key = hex::encode(st.key);
    let seen: &[StatementRow] = rows;
    if seen.iter().any(|r| r.id == id) {
        return Ok(Took::Known);
    }
    if st.ahead(j.now_ms) && !crate::node::server_nodes::mutant(1) {
        return Ok(Took::No("date"));
    }
    if member_right(j.state, &st.by, j.now_ms.max(0) as u64).is_none() && !crate::node::server_nodes::mutant(2) {
        return Ok(Took::No("no member"));
    }
    // Not even kept aside: one row per box and person is all there is, and a removed
    // device's newer word would take the honest one's place.
    if !devices.counts(&st.by, &st.dev) && !crate::node::server_nodes::mutant(3) {
        return Ok(Took::No("device"));
    }
    if !st.signed(j.server) && !crate::node::server_nodes::mutant(4) {
        return Ok(Took::No("signature"));
    }
    let held = seen.iter().find(|r| r.kind == st.kind && r.node_key == key && r.by == st.by);
    let mut state = State::Held;
    let mut gives_way = None;
    match &body {
        StatementBody::Node(b) => {
            // Everybody but its owner reaches it by public addresses only.
            if node_addr::endpoint_canonical(&b.endpoint, true).as_deref() != Ok(b.endpoint.as_str()) && !crate::node::server_nodes::mutant(5) {
                return Ok(Took::No("address"));
            }
            if !st.proved(j.server, b) && !crate::node::server_nodes::mutant(6) {
                return Ok(Took::No("proof"));
            }
            if !made_since(j.state, &st.by, b.created, j.now_ms) && !crate::node::server_nodes::mutant(7) {
                return Ok(Took::No("made before"));
            }
            if seen.iter().any(|r| r.kind == WAS && r.node_key == key && r.by == st.by && r.at_ms >= st.at_ms && !crate::node::server_nodes::mutant(8)) {
                return Ok(Took::Known);
            }
            gives_way = held.filter(|h| !crate::node::server_nodes::mutant(9) && !parsed(h).is_some_and(|h| devices.counts(&h.by, &h.dev))).map(|h| h.id.clone());
        }
        StatementBody::Gone | StatementBody::Ok => {
            let owners = owners_of(seen, &key);
            if owners.is_empty() && !crate::node::server_nodes::mutant(10) {
                return Ok(Took::No("unknown box"));
            }
            if j.current || crate::node::server_nodes::mutant(12) {
                if !may_judge(j.state, &st.by, &owners, j.now_ms) && !crate::node::server_nodes::mutant(11) {
                    return Ok(Took::No("no right"));
                }
                state = State::Stands;
            } else if held.is_some_and(|h| h.state != State::Waits && !crate::node::server_nodes::mutant(13)) {
                // It would push out his verdict that is in force, and then maybe fall.
                return Ok(Took::No("waits behind another"));
            } else {
                state = State::Waits;
            }
        }
    }
    let row = StatementRow { kind: st.kind.clone(), node_key: key, by: st.by.clone(), at_ms: st.at_ms, id, text: st.encode(), state, own: st.by == j.me };
    let put = match gives_way {
        Some(old) => j.store.server_statement_replace(j.server, &row, &old, j.now_ms)?,
        None => j.store.server_statement_put(j.server, &row, j.now_ms)?,
    };
    Ok(match put {
        StatementPut::Stored => {
            // What the next one of the page is judged by. A row that had to go for this one may
            // stay in here; the store knows better and `settle` reads that.
            rows.retain(|r| !(r.kind == row.kind && r.node_key == row.node_key && r.by == row.by));
            if !crate::node::server_nodes::mutant(14) {
                rows.push(row);
            }
            Took::Stored
        }
        StatementPut::Older => Took::Known,
        StatementPut::Full => Took::No("full"),
    })
}

/// What [`settle`] found beside the new states.
#[derive(Default)]
pub(crate) struct Settled {
    /// Any row has another state than before.
    pub changed: bool,
    /// Verdicts in force that no newcomer would take, on boxes somebody still lists, where this
    /// person could say them himself: (the box's key, whether it is a `gone`, its date).
    pub orphaned: Vec<([u8; 32], bool, i64)>,
}

/// Gives every row of the server its state again.
///
/// - A box of a member, listed by a device of his that counts, made since he came: into the
///   list, the first [`MAX_BOXES`] by (date, key) and [`MAX_BOXES_PER_PERSON`] of one person,
///   those that take nothing new counted for themselves.
/// - A verdict is asked once who signed it and then stays; the newest on a box holds.
pub(crate) fn settle(j: &Judge<'_>, devices: &mut Devices<'_>) -> Result<Settled, String> {
    // What `take` read before gets new states here.
    devices.rows = None;
    let rows = j.store.server_statements(j.server)?;
    let read: Vec<Option<Statement>> = rows.iter().map(parsed).collect();
    let mut next: Vec<State> = rows.iter().map(|r| r.state).collect();
    let mut out = Settled::default();
    let mut drop = Vec::new();

    for (i, row) in rows.iter().enumerate().filter(|(_, r)| r.state == State::Waits && (j.current || crate::node::server_nodes::mutant(18))) {
        let owners = owners_of(&rows, &row.node_key);
        if read[i].as_ref().is_some_and(|s| devices.counts(&s.by, &s.dev)) && (may_judge(j.state, &row.by, &owners, j.now_ms) || crate::node::server_nodes::mutant(19)) {
            next[i] = State::Stands;
        } else {
            drop.push(i);
        }
    }

    // Boxes that could be in the list if staff lets them: index, whether they take files,
    // date, key.
    let mut fit: Vec<(usize, bool, i64)> = Vec::new();
    for (i, row) in rows.iter().enumerate().filter(|(_, r)| r.kind == "node") {
        next[i] = State::Held;
        let Some(st) = &read[i] else { continue };
        let Ok(StatementBody::Node(b)) = st.read() else { continue };
        if (devices.counts(&st.by, &st.dev) || crate::node::server_nodes::mutant(20)) && (made_since(j.state, &row.by, b.created, j.now_ms) || crate::node::server_nodes::mutant(21)) {
            fit.push((i, b.active, b.created));
        }
    }
    let fits: HashSet<&str> = fit.iter().map(|(i, ..)| rows[*i].node_key.as_str()).collect();

    // The newest verdict on each box that is in force here, and the newest a newcomer
    // would take too: that one is what devices compare.
    let (mut holds, mut told): (BTreeMap<&str, usize>, BTreeMap<&str, usize>) = Default::default();
    let newer = |a: usize, b: usize| (rows[a].at_ms, &rows[a].id) > (rows[b].at_ms, &rows[b].id);
    for (i, row) in rows.iter().enumerate().filter(|(i, r)| verdict(&r.kind) && !drop.contains(i)) {
        if next[i] == State::Waits {
            continue;
        }
        next[i] = State::Stands;
        let key = row.node_key.as_str();
        if holds.get(key).is_none_or(|h| newer(i, *h)) {
            holds.insert(key, i);
        }
        let said_today = crate::node::server_nodes::mutant(22) || fits.contains(key)
            && read[i].as_ref().is_some_and(|s| devices.counts(&s.by, &s.dev))
            && may_judge(j.state, &row.by, &owners_of(&rows, key), j.now_ms);
        if said_today && told.get(key).is_none_or(|h| newer(i, *h)) {
            told.insert(key, i);
        }
    }
    for i in told.values() {
        next[*i] = State::Counts;
    }
    for (key, i) in &holds {
        let repeated = told.get(key).is_some_and(|t| rows[*t].kind == rows[*i].kind && rows[*t].at_ms >= rows[*i].at_ms);
        if fits.contains(key)
            && !repeated
            && may_judge(j.state, j.me, &owners_of(&rows, key), j.now_ms)
            && let Some(st) = &read[*i]
        {
            out.orphaned.push((st.key, rows[*i].kind == "gone", rows[*i].at_ms));
        }
    }

    fit.sort_by(|a, b| (if crate::node::server_nodes::mutant(23) { 0 } else { a.2 }, &rows[a.0].node_key, &rows[a.0].by).cmp(&(if crate::node::server_nodes::mutant(23) { 0 } else { b.2 }, &rows[b.0].node_key, &rows[b.0].by)));
    for takes_files in [true, false] {
        let (mut listed, mut of_person) = (0, HashMap::<&str, usize>::new());
        for (i, ..) in fit.iter().filter(|f| (f.1 || crate::node::server_nodes::mutant(26)) == takes_files) {
            let row = &rows[*i];
            if holds.get(row.node_key.as_str()).is_some_and(|v| rows[*v].kind == "gone" && !crate::node::server_nodes::mutant(28)) {
                next[*i] = State::Removed;
                continue;
            }
            let his = of_person.entry(&row.by).or_default();
            if *his >= MAX_BOXES_PER_PERSON && !crate::node::server_nodes::mutant(25) {
                continue;
            }
            *his += 1;
            if listed < MAX_BOXES || crate::node::server_nodes::mutant(24) {
                listed += 1;
                next[*i] = State::Counts;
            } else if (row.by == j.me || wanted(j, &row.by)?) && !crate::node::server_nodes::mutant(27) {
                next[*i] = State::Mine;
            }
        }
    }

    for (i, row) in rows.iter().enumerate() {
        if drop.contains(&i) {
            out.changed |= j.store.server_statement_drop(j.server, &row.id)?;
        } else if next[i] != row.state {
            out.changed |= j.store.server_statement_mark(j.server, &row.id, next[i])?;
        }
    }
    Ok(out)
}

/// Whether this person wants `by`'s box whatever the length of the list: he said yes to him,
/// or they are friends and he said nothing. "Allow all" wants nobody in particular.
fn wanted(j: &Judge<'_>, by: &str) -> Result<bool, String> {
    Ok(match j.store.box_choice(j.server, by)?.map(|c| c.answer) {
        Some(BoxAnswer::Yes) => true,
        Some(BoxAnswer::No) => false,
        Some(BoxAnswer::Later) | None => j.store.get_friend_status(by)?.as_deref() == Some("accepted"),
    })
}

// For track C3, which picks among them.
/// The boxes this device may choose from, oldest first. Whether our app talks to one is
/// `box_allowed`'s to say, before each request.
#[allow(dead_code)]
pub(crate) fn listed(store: &MessageStore, server: &str) -> Result<Vec<Listed>, String> {
    let mut out: Vec<Listed> = every(store, server)?.into_iter().filter(|l| matches!(l.state, State::Counts | State::Mine)).collect();
    out.sort_by_key(|l| (l.body.created, l.statement.key, l.statement.by.clone()));
    Ok(out)
}

/// Every box we hold a statement of, those in no list among them: for staff and its owner.
pub(crate) fn every(store: &MessageStore, server: &str) -> Result<Vec<Listed>, String> {
    let rows = store.server_statements(server)?;
    Ok(rows
        .iter()
        .filter(|r| r.kind == "node")
        .filter_map(|r| {
            let statement = parsed(r)?;
            let StatementBody::Node(body) = statement.read().ok()? else { return None };
            Some(Listed { statement, body, state: r.state })
        })
        .collect())
}

/// What a member who asks is sent: the texts every device counts, boxes before the verdicts
/// on them, since a verdict on a box he does not know tells him nothing.
pub(crate) fn told(store: &MessageStore, server: &str) -> Result<Vec<String>, String> {
    let mut rows = store.server_statements(server)?;
    rows.retain(|r| matches!(r.state, State::Counts | State::Removed));
    rows.sort_by_key(|r| (verdict(&r.kind), r.at_ms));
    Ok(rows.into_iter().map(|r| r.text).collect())
}

/// Our two keys: a statement needs both.
#[derive(Clone, Copy)]
pub(crate) struct Keys<'a> {
    pub master: &'a NativeKeypair,
    pub device: &'a NativeKeypair,
}

/// Signs `body` about the box `key` in our name and takes it into our own list. The text
/// to send, `None` when it was not taken.
pub(crate) fn say(j: &Judge<'_>, keys: Keys<'_>, key: [u8; 32], at_ms: i64, body: &StatementBody) -> Result<Option<String>, String> {
    let Some(st) = Statement::sign(keys.master, keys.device, j.server, key, at_ms, body) else { return Ok(None) };
    let text = st.encode();
    Ok((take(j, &mut Devices::new(j.store), &text)? == Took::Stored).then_some(text))
}

/// A date after everything we said of this box, and after every verdict on it when this is
/// one. Somebody's fast clock can put those a few minutes ahead of ours.
pub(crate) fn next_date(j: &Judge<'_>, key: &str, of_all: bool) -> Result<i64, String> {
    let rows = j.store.server_statements(j.server)?;
    let last = rows.iter().filter(|r| r.node_key == key && if of_all { verdict(&r.kind) } else { r.by == j.me && !verdict(&r.kind) }).map(|r| r.at_ms).max();
    Ok(j.now_ms.max(last.map_or(0, |at| at.saturating_add(1))))
}

/// Our own box leaves this device's list for good. The others still hold our signed word
/// and would hand it back, so its date stays here: only a later word of ours counts again.
pub(crate) fn forget_own(store: &MessageStore, server: &str, key: &str, me: &str, now_ms: i64) -> Result<(), String> {
    let Some(row) = store.server_statements(server)?.into_iter().find(|r| r.kind == "node" && r.node_key == key && r.by == me) else { return Ok(()) };
    if crate::node::server_nodes::mutant(29) {
        return store.server_statement_drop(server, &row.id).map(drop);
    }
    let was = StatementRow { kind: WAS.into(), id: format!("was:{}", row.id), text: String::new(), state: State::Held, own: false, ..row.clone() };
    store.server_statement_replace(server, &was, &row.id, now_ms).map(drop)
}
