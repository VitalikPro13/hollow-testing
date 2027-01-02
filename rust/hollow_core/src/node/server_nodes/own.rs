//! A box of this person's own in a server: giving the space and listing it, the links and the
//! roster kept fresh there, and the space taken back when he leaves. Every request runs in a
//! task of its own and reads the store before and after it, never across it.
//!
//! **Only a person's tap sends terms** ([`place`]). The box makes a smaller space small at once,
//! and another device of his may have given more meanwhile, so the timer never sends what this
//! device remembers of them: it asks the box, shows links and roster, and makes a space only
//! where the box has none. What the box says of the space is also what the list says in the end.
//!
//! What can go wrong is one word each, for the page to put in a sentence:
//!
//! | Word | Meaning |
//! |---|---|
//! | `not_running`, `store`, `busy` | this app cannot do it at the moment |
//! | `no_box` | no box is connected in Settings |
//! | `home_only` | its address lies in the home network, where no member reaches it |
//! | `no_anchor` | a server from before its state could prove itself |
//! | `not_member` | no member of it, or it was deleted |
//! | `not_ready` | this app has not caught up with the server, or the box knows a newer lock |
//! | `changed` | the box has another space than this device knew: [`space`] shows it, then a tap may send new terms |
//! | `owner_update` | the server's owner has no recovery phrase in his roster yet |
//! | `too_many` | this person lists two boxes here |
//! | `full` | the list has its 16 |
//! | `removed` | staff took this box off the list |
//! | `not_yet` | the box has not heard of this device; our app tells it by itself |
//! | `not_yours` | the box has no owner any more, or another one |
//! | `update_box`, `no_room`, `clock`, `silent`, `refused` | the box |

use std::collections::HashMap;
use std::sync::Arc;

use super::list::{self, Devices, Judge};
use super::{due, hand, tip, with_book, Around, Hand};
use crate::crdt::member_right::member_right;
use crate::crdt::server_state::{Anchor, ServerState};
use crate::node::hbp_client::{AtBox, BoxNo, HbpClient, NodeTarget, ServerBox, Verdict, Writer};
use crate::node::node_offer::{self, NodeAddr};
use crate::node::pool_wire::{Carried, NodeBody, PutScope, Refused, ScopeMade, ShowLock, StatementBody, MAX_BOXES, MAX_BOXES_PER_PERSON};
use crate::node::types::now_ms;
use crate::node::{node_addr, node_offer_wire, roster_book};
use crate::storage::messages::server_boxes::StatementState as State;
use crate::storage::MessageStore;

type No = &'static str;

const HOUR: i64 = 60 * 60 * 1000;
/// One look after our own boxes of a server.
const CARE_EVERY: i64 = HOUR;
/// And the newest links and roster shown to them, this often.
const SHOW_EVERY: i64 = 24 * HOUR;
/// A server has to be over for so long, in time this app ran, before its files go: an app
/// that just started or woke may still hear that we came back.
const OVER_FOR: i64 = HOUR;
/// What two ticks count for at most. They come every 30 seconds while the app runs; a longer
/// gap was sleep, and no one clock leaves that out on every platform.
const MOST_A_TICK: i64 = 60 * 1000;

/// The space this person gives a server. Bytes; `max_file` and `keep_days` 0 = no limit of
/// his own.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Terms {
    pub bytes: u64,
    pub max_file: u64,
    pub keep_days: u64,
}

/// What the event loop knows of our stay in a server. The stored state has the members alone,
/// not that its owner's recovery is open, in which an honest member can be in no fold.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Live {
    /// It holds no such server.
    Absent,
    Member,
    /// Deleted, or we are no member.
    Over,
    /// Nobody can tell until the recovery ends. That goes for a deletion too, which may be a
    /// stolen phone's.
    NotKnown,
}

impl Live {
    fn of(state: Option<&ServerState>, me: &str) -> Live {
        match state {
            None => Live::Absent,
            Some(s) if s.in_recovery() => Live::NotKnown,
            Some(s) if s.is_deleted() || !s.members.contains_key(me) => Live::Over,
            Some(_) => Live::Member,
        }
    }
}

/// Our stay in a server as far as anything may follow from it.
enum Stay<'a> {
    Over,
    Here(&'a ServerState),
    NotKnown,
}

impl<'a> Stay<'a> {
    /// Loop and store have to agree. All else says nothing: a state that only one of them has,
    /// one without an anchor, a member whose beginning the record lacks.
    fn of(live: Live, stored: Option<&'a ServerState>, me: &str) -> Stay<'a> {
        match (live, stored) {
            (Live::Absent | Live::Over, None) => Stay::Over,
            (Live::Over, Some(s)) if s.is_deleted() || !s.members.contains_key(me) => Stay::Over,
            (Live::Member, Some(s)) if member_right(s, me, 0).is_some() => Stay::Here(s),
            _ => Stay::NotKnown,
        }
    }
}

#[derive(Default)]
pub(crate) struct Book {
    cared: HashMap<String, i64>,
    /// (server, the box's key) -> when it was last shown links and roster.
    shown: HashMap<(String, String), i64>,
    /// What the event loop said at the last tick about the servers we list a box in.
    live: HashMap<String, Live>,
    /// How long this app ran, and when it last counted.
    ran_ms: i64,
    ticked: Option<i64>,
    /// (server, the box's key) -> `ran_ms` when this run first saw that its space has to go.
    over: HashMap<(String, String), i64>,
    /// (server, the box's key) -> the space this person last saw there on this device.
    seen: HashMap<(String, String), u64>,
    /// (server, the box's key) -> our statement that names another space than the box has, and
    /// when that was found.
    differs: HashMap<(String, String), (String, i64)>,
    /// Servers with a request of ours on its way.
    busy: std::collections::HashSet<String>,
}

impl Book {
    fn run(&mut self, now: i64) {
        self.ran_ms += self.ticked.map_or(0, |at| (now - at).clamp(0, MOST_A_TICK));
        self.ticked = Some(now);
    }

    #[cfg(test)]
    pub(super) fn age_for_test(&mut self, ms: i64) {
        self.cared.values_mut().chain(self.shown.values_mut()).chain(self.over.values_mut()).for_each(|at| *at -= ms);
    }

    /// The device slept for `ms`: the clock went on, the app did not.
    #[cfg(test)]
    pub(crate) fn sleep_for_test(&mut self, ms: i64) {
        self.cared.values_mut().chain(self.shown.values_mut()).chain(self.ticked.iter_mut()).for_each(|at| *at -= ms);
    }

    /// The next tick looks after every server.
    #[cfg(test)]
    pub(crate) fn look_again_for_test(&mut self) {
        self.cared.clear();
    }
}

/// One at a time for each server: two would sign two lists and give the space twice.
struct Turn {
    device: String,
    server: String,
}

impl Turn {
    fn take(device: &str, server: &str) -> Option<Turn> {
        with_book(device, |b| b.own.busy.insert(server.to_owned())).then(|| Turn { device: device.to_owned(), server: server.to_owned() })
    }
}

impl Drop for Turn {
    fn drop(&mut self) {
        with_book(&self.device, |b| b.own.busy.remove(&self.server));
    }
}

/// The server as the store has it; `None` = we hold no such server.
pub(super) fn state_of(store: &MessageStore, server: &str) -> Result<Option<ServerState>, No> {
    let Some(json) = store.load_server_state(server).map_err(|_| "store")? else { return Ok(None) };
    serde_json::from_str(&json).map(Some).map_err(|_| "store")
}

async fn in_store<T: Send + 'static>(hand: &Arc<Hand>, f: impl FnOnce(&Hand, &MessageStore) -> Result<T, No> + Send + 'static) -> Result<T, No> {
    let hand = hand.clone();
    tokio::task::spawn_blocking(move || f(&hand, &*hand.store().ok_or("store")?)).await.map_err(|_| "store")?
}

/// The smaller of two limits where 0 means none. Never 0 while the box has one, or members
/// would send files it refuses at the end.
pub(crate) fn smaller(a: u64, b: u64) -> u64 {
    match (a, b) {
        (0, x) | (x, 0) => x,
        (a, b) => a.min(b),
    }
}

/// The server as it stands, where this person may give it space at all.
fn of_member(hand: &Hand, store: &MessageStore, server: &str) -> Result<ServerState, No> {
    let state = state_of(store, server)?.ok_or("not_member")?;
    if state.anchor() == Anchor::Legacy {
        return Err("no_anchor");
    }
    member_right(&state, &hand.me, 0).ok_or("not_member")?;
    Ok(state)
}

/// The newest links and the roster of the server's owner, for the box at `addr`.
struct Ready {
    addr: NodeAddr,
    owner: String,
    links: Vec<Carried>,
    roster: Carried,
    /// Of our own roster, for the box to compare.
    roster_digest: Option<String>,
    /// Our newest lock.
    ln: u64,
}

fn ready(hand: &Hand, store: &MessageStore, state: &ServerState, server: &str, addr: NodeAddr) -> Result<Ready, No> {
    if !list::lock_is_current(state, tip(&hand.device.peer_id(), server).as_ref()) {
        return Err("not_ready");
    }
    let owner = state.current_owner().ok_or("not_ready")?;
    let roster = roster_book::load(store, &owner).ok_or("not_ready")?;
    let chain = state.join_lock.chain();
    let ln = chain.last().ok_or("not_ready")?.n;
    let links: Option<Vec<Carried>> = chain.iter().map(|l| Carried::link(&serde_json::to_vec(l).ok()?).ok()).collect();
    let roster = serde_json::to_vec(&roster).ok().and_then(|r| Carried::roster(&r).ok());
    Ok(Ready {
        addr,
        owner,
        links: links.ok_or("not_ready")?,
        roster: roster.ok_or("not_ready")?,
        roster_digest: roster_book::load(store, &hand.me).map(|r| r.digest()),
        ln,
    })
}

/// Whether members can reach a box at this address.
fn public(addr: &NodeAddr) -> bool {
    node_addr::endpoint_canonical(&addr.endpoint, true).as_deref() == Ok(addr.endpoint.as_str())
}

/// [`ready`] for the box connected in Settings, if this person may list it here, and the space
/// he last saw there.
fn ready_to_give(hand: &Hand, store: &MessageStore, server: &str) -> Result<(Ready, Option<u64>), No> {
    let state = of_member(hand, store, server)?;
    let addr = node_offer::own_node(store, &hand.me).ok_or("no_box")?;
    if !public(&addr) {
        return Err("home_only");
    }
    let rows = list::every(store, server).map_err(|_| "store")?;
    let listed = |l: &&list::Listed| l.body.active && matches!(l.state, State::Counts | State::Mine);
    let this = rows.iter().find(|l| l.statement.by == hand.me && hex::encode(l.statement.key) == addr.key);
    if this.is_some_and(|l| l.state == State::Removed) {
        return Err("removed");
    }
    if this.filter(listed).is_none() {
        if rows.iter().filter(listed).filter(|l| l.statement.by == hand.me).count() >= MAX_BOXES_PER_PERSON {
            return Err("too_many");
        }
        if rows.iter().filter(listed).filter(|l| l.state == State::Counts).count() >= MAX_BOXES {
            return Err("full");
        }
    }
    let line = (server.to_owned(), addr.key.clone());
    let seen = with_book(&hand.device.peer_id(), |b| b.own.seen.get(&line).copied()).or(this.map(|l| l.body.quota));
    Ok((ready(hand, store, &state, server, addr)?, seen))
}

fn word(no: &BoxNo) -> No {
    match no {
        no if no.not_ours() => "not_yours",
        no if no.not_counted() => "not_yet",
        BoxNo::Other(Refused::NoRoom) => "no_room",
        BoxNo::Other(Refused::NoPhrase) => "owner_update",
        BoxNo::NotKnown | BoxNo::Busy { .. } => "busy",
        no if no.verdict() == Verdict::Silent => "silent",
        _ => "refused",
    }
}

/// What the box connected in Settings says of this server's space.
#[allow(dead_code)] // for U1's page
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Space {
    pub bytes: u64,
    pub used: u64,
    /// The part of `used` whose authors deleted the posts.
    pub deleted: u64,
}

/// For the page, before anybody can change the terms, and again after a `changed`: another
/// device of his may have given more or less since this one heard of it. `None` = the box has no
/// space of this server. With it the box's own limit for one file, 0 = none.
#[allow(dead_code)] // for U1's page
pub(crate) async fn space(device: &str, server: &str) -> Result<(Option<Space>, u64), No> {
    let hand = hand(device).ok_or("not_running")?;
    let client = node_offer_wire::connect_client(device).ok_or("not_running")?;
    let addr = in_store(&hand, |h, s| node_offer::own_node(s, &h.me).ok_or("no_box")).await?;
    let limit = box_limit(&client, &addr).await?;
    let b = ServerBox::mine(server, addr.clone(), &hand.me).ok_or("refused")?;
    let there = match client.at(&b).state(None).await {
        Ok(s) => Some(Space { bytes: s.quota, used: s.used, deleted: s.deleted }),
        Err(BoxNo::NotFound) => None,
        Err(no) => return Err(word(&no)),
    };
    let line = (server.to_owned(), addr.key);
    with_book(device, |b| match &there {
        Some(s) => b.own.seen.insert(line, s.bytes),
        None => b.own.seen.remove(&line),
    });
    Ok((there, limit))
}

/// "Add", and a change of the terms: the space on the box connected in Settings first, then
/// the statement that lists it, which goes to the members at the next tick.
#[allow(dead_code)] // for U1's page
pub(crate) async fn place(device: &str, server: &str, terms: Terms) -> Result<(), No> {
    let _turn = Turn::take(device, server).ok_or("busy")?;
    let hand = hand(device).ok_or("not_running")?;
    let client = node_offer_wire::connect_client(device).ok_or("not_running")?;
    let of = server.to_owned();
    let (r, seen) = in_store(&hand, move |h, s| ready_to_give(h, s, &of)).await?;
    let limit = box_limit(&client, &r.addr).await?;
    let b = ServerBox::mine(server, r.addr.clone(), &hand.me).ok_or("refused")?;
    let at = client.at(&b);
    // The state first: a box that knows a newer lock than ours would take our older chain
    // for a server that starts its locks anew, and somebody's removal would be undone.
    match at.state(None).await {
        Ok(s) if s.mark.ln > r.ln => return Err("not_ready"),
        // He did not see what he would change, and a smaller space erases files at once.
        Ok(s) if seen != Some(s.quota) => return Err("changed"),
        Ok(_) | Err(BoxNo::NotFound) => {}
        Err(no) => return Err(ended(&hand, server, &r.addr, &no).await),
    }
    give(&hand, &at, server, r, limit, terms).await?;
    // Nothing to look after right behind it.
    with_book(device, |b| b.own.cared.insert(server.to_owned(), now_ms()));
    Ok(())
}

/// Sends the terms and lists what came of it. Only after a tap, or where the box said that it
/// has no space of this server. `limit` = the box's own for one file.
async fn give(hand: &Arc<Hand>, at: &AtBox, server: &str, r: Ready, limit: u64, terms: Terms) -> Result<(), No> {
    let put = PutScope {
        server: server.to_owned(),
        owner: r.owner,
        links: r.links,
        roster: r.roster,
        bytes: terms.bytes,
        max_file: smaller(limit, terms.max_file),
        keep_days: terms.keep_days,
    };
    let (device, addr) = (hand.device.peer_id(), r.addr);
    let w = Writer { device: hand.device.clone(), master: hand.me.clone(), roster_digest: r.roster_digest };
    let mut made = at.put_scope(&w, &put).await;
    if let Ok(m) = &made
        && !since_we_came(hand, server, m.created).await?
    {
        // In a recovery the record of our stay can begin later for a while.
        if with_book(&device, |b| b.own.live.get(server) == Some(&Live::NotKnown)) {
            return Err("not_ready");
        }
        // The space of an earlier membership, which nobody would take in a list.
        match at.drop_scope(&w, m.created).await {
            Ok(_) | Err(BoxNo::NotFound) => {}
            Err(no) => return Err(word(&no)),
        }
        made = at.put_scope(&w, &put).await;
    }
    let made = match made {
        Ok(m) => m,
        Err(no) => return Err(ended(hand, server, &addr, &no).await),
    };
    with_book(&device, |b| b.own.seen.insert((server.to_owned(), addr.key.clone()), put.bytes));
    if !since_we_came(hand, server, made.created).await? {
        return Err("clock");
    }
    let of = server.to_owned();
    in_store(hand, move |h, s| list_it(h, s, &of, &addr, &put, &made)).await
}

/// The box's own limit for one file, 0 = none, and whether it serves servers at all.
async fn box_limit(client: &HbpClient, addr: &NodeAddr) -> Result<u64, No> {
    let status = client.status(&NodeTarget { addr: addr.clone(), own: true }).await.map_err(|e| word(&BoxNo::from(e)))?;
    let serves = status.body.get("features").and_then(|f| f.as_array()).is_some_and(|f| f.iter().any(|x| x.as_str() == Some("server1")));
    if serves { Ok(status.body.get("max_file_bytes").and_then(|n| n.as_u64()).unwrap_or(0)) } else { Err("update_box") }
}

async fn since_we_came(hand: &Arc<Hand>, server: &str, created: i64) -> Result<bool, No> {
    let of = server.to_owned();
    in_store(hand, move |h, s| {
        let state = of_member(h, s, &of)?;
        Ok(list::made_since(&state, &h.me, created, now_ms()))
    })
    .await
}

fn list_it(hand: &Hand, store: &MessageStore, server: &str, addr: &NodeAddr, put: &PutScope, made: &ScopeMade) -> Result<(), No> {
    let body = NodeBody {
        endpoint: addr.endpoint.clone(),
        active: true,
        quota: put.bytes,
        max_file: put.max_file,
        keep_days: put.keep_days,
        created: made.created,
        proof: made.proof,
    };
    // The same terms again need no new word.
    if list::every(store, server)
        .map_err(|_| "store")?
        .iter()
        .any(|l| l.statement.by == hand.me && hex::encode(l.statement.key) == addr.key && l.body == body && node_offer::counted_for(store, &hand.me, &l.statement.dev))
    {
        return Ok(());
    }
    sign(hand, store, server, addr.key_bytes().ok_or("no_box")?, body)
}

/// Lists, in our name and by this device, a box of ours with `body`.
fn sign(hand: &Hand, store: &MessageStore, server: &str, key: [u8; 32], body: NodeBody) -> Result<(), No> {
    let state = state_of(store, server)?.ok_or("not_member")?;
    let device = hand.device.peer_id();
    let current = list::lock_is_current(&state, tip(&device, server).as_ref());
    let j = Judge { store, server, state: &state, me: &hand.me, current, now_ms: now_ms() };
    let at = list::next_date(&j, &hex::encode(key), false).map_err(|_| "store")?;
    let text = list::say(&j, hand.keys(), key, at, &StatementBody::Node(body)).map_err(|_| "store")?.ok_or("refused")?;
    list::settle(&j, &mut Devices::new(store)).map_err(|_| "store")?;
    with_book(&device, |b| b.said(server, &hand.me, Some(text)));
    Ok(())
}

/// "Stop giving storage": the box stays in the list and takes nothing new, its files stay
/// for those who read them. `key` = 64 hex.
#[allow(dead_code)] // for U1's page
pub(crate) fn retire(device: &str, server: &str, key: &str) -> Result<(), No> {
    let hand = hand(device).ok_or("not_running")?;
    let store = hand.store().ok_or("store")?;
    retire_in(&hand, &store, server, key)
}

fn retire_in(hand: &Hand, store: &MessageStore, server: &str, key: &str) -> Result<(), No> {
    let mine = list::every(store, server).map_err(|_| "store")?.into_iter().find(|l| l.statement.by == hand.me && hex::encode(l.statement.key) == key);
    let mine = mine.ok_or("no_box")?;
    if !mine.body.active {
        return Ok(());
    }
    sign(hand, store, server, mine.statement.key, NodeBody { active: false, ..mine.body })
}

/// What `no` means for the row of our box. One that says it is no longer ours is not listed
/// by us any more: the members hear that it takes nothing new, and our own row goes.
async fn ended(hand: &Arc<Hand>, server: &str, addr: &NodeAddr, no: &BoxNo) -> No {
    if no.not_ours() {
        let (of, key) = (server.to_owned(), addr.key.clone());
        let _ = in_store(hand, move |h, s| {
            let _ = retire_in(h, s, &of, &key);
            list::forget_own(s, &of, &key, &h.me, now_ms()).map_err(|_| "store")
        })
        .await;
        with_book(&hand.device.peer_id(), |b| b.said(server, &hand.me, None));
    }
    word(no)
}

// ── looked after by the timer ───────────────────────────────────────────────

/// Our box that stands in a server's list, or would if a device that counts had listed it.
struct Line {
    /// Of our statement, 64 hex.
    id: String,
    key: [u8; 32],
    body: NodeBody,
    /// Where it is now, by Settings.
    at: NodeAddr,
    /// The device that listed it still counts.
    counted: bool,
    /// Settings have it at another public address since.
    moved: bool,
}

/// What a box of ours in one server needs.
enum Need {
    /// We left, or it was deleted, or the space is from an earlier membership.
    TakeBack { at: NodeAddr, id: String, created: i64 },
    Look(Box<Line>),
}

fn needs(hand: &Hand, store: &MessageStore, server: &str) -> Result<Vec<Need>, No> {
    let live = with_book(&hand.device.peer_id(), |b| b.own.live.get(server).copied()).unwrap_or(Live::NotKnown);
    let state = state_of(store, server)?;
    let here = match Stay::of(live, state.as_ref(), &hand.me) {
        Stay::NotKnown => return Ok(Vec::new()),
        Stay::Over => None,
        Stay::Here(state) => Some(state),
    };
    let connected = node_offer::own_node_since(store, &hand.me);
    let rows = store.server_statements(server).map_err(|_| "store")?;
    let mut out = Vec::new();
    for l in list::every(store, server).map_err(|_| "store")?.into_iter().filter(|l| l.statement.by == hand.me) {
        let key = hex::encode(l.statement.key);
        let id = hex::encode(l.statement.id(server));
        let set = connected.as_ref().filter(|(addr, _)| addr.key == key);
        if here.is_none_or(|s| !list::made_since(s, &hand.me, l.body.created, now_ms())) {
            if rows.iter().any(|r| r.own && r.id == id) {
                let at = set.map_or_else(|| NodeAddr { key, endpoint: l.body.endpoint.clone() }, |(addr, _)| addr.clone());
                out.push(Need::TakeBack { at, id, created: l.body.created });
            }
            continue;
        }
        // Only the box of Settings, where a removed device's word ended with it: else a
        // thief's box, listed while his phone still counted, would be made ours.
        let Some((at, since)) = set else { continue };
        let counted = node_offer::counted_for(store, &hand.me, &l.statement.dev);
        let elsewhere = at.endpoint != l.body.endpoint;
        if counted && (!matches!(l.state, State::Counts | State::Mine) || (elsewhere && *since <= l.statement.at_ms)) {
            // Out of the list for a reason of its own, or listed by a device of ours that knew
            // more than this one of where the box is.
            continue;
        }
        let moved = elsewhere && public(at);
        out.push(Need::Look(Box::new(Line { id, key: l.statement.key, body: l.body, at: at.clone(), counted, moved })));
    }
    Ok(out)
}

/// Starts what is due for our own boxes. In servers where this person lists none it costs
/// nothing.
pub(super) fn tick(around: &Around<'_>) {
    let (device, now) = (around.device.peer_id(), now_ms());
    let Some(hand) = hand(&device) else { return };
    let mine: Vec<String> = with_book(&device, |b| {
        b.own.run(now);
        b.people.iter().flatten().filter(|(_, p)| p.contains(&hand.me)).map(|(s, _)| s.clone()).collect()
    });
    for server in mine {
        let state = around.server_states.get(&server);
        let live = Live::of(state, &hand.me);
        // Until the relay has shown its lock a look finds out nothing, so it is not used up.
        let shown = state.is_some_and(|s| list::lock_is_current(s, tip(&device, &server).as_ref()));
        let look = with_book(&device, |b| {
            b.own.live.insert(server.clone(), live);
            if live == Live::NotKnown {
                b.own.over.retain(|(s, _), _| *s != server);
            }
            let blind = live == Live::NotKnown || (live == Live::Member && !shown);
            !blind && due(&mut b.own.cared, server.clone(), now, CARE_EVERY)
        });
        if look {
            let hand = hand.clone();
            drop(tokio::spawn(async move { care(&hand, &server).await }));
        }
    }
}

async fn care(hand: &Arc<Hand>, server: &str) {
    let device = hand.device.peer_id();
    let Some(_turn) = Turn::take(&device, server) else { return };
    let of = server.to_owned();
    let Ok(all) = in_store(hand, move |h, s| needs(h, s, &of)).await else { return };
    // A server that is ours again after all starts its hour anew.
    let over: Vec<String> = all.iter().filter_map(|n| if let Need::TakeBack { at, .. } = n { Some(at.key.clone()) } else { None }).collect();
    with_book(&device, |b| b.own.over.retain(|(s, key), _| s != server || over.contains(key)));
    for need in all {
        let done = match need {
            Need::Look(line) => {
                let of = (server.to_owned(), line.at.key.clone());
                let wrong = !line.counted || line.moved || with_book(&device, |b| b.own.differs.contains_key(&of));
                let fresh = !with_book(&device, |b| due(&mut b.own.shown, of.clone(), now_ms(), SHOW_EVERY));
                if fresh && !wrong {
                    continue;
                }
                let done = look_after(hand, server, *line).await;
                if done.is_err() {
                    // Again at the next look.
                    with_book(&device, |b| b.own.shown.remove(&of));
                }
                done
            }
            Need::TakeBack { at, id, created } => {
                let ran = with_book(&device, |b| {
                    let now = b.own.ran_ms;
                    now - *b.own.over.entry((server.to_owned(), at.key.clone())).or_insert(now)
                });
                if ran < OVER_FOR { Ok(()) } else { take_back(hand, server, at, id, created).await }
            }
        };
        if let Err(why) = done {
            hollow_log!("[HOLLOW-STORAGE] our own storage box in a server could not be looked after: {why}");
        }
    }
}

/// Asks the box, lists it as it is where our list is wrong, and shows it the newest links and
/// roster. Terms go to it only where it has no space of this server, and then the last ones
/// listed by a device of ours that counts.
async fn look_after(hand: &Arc<Hand>, server: &str, line: Line) -> Result<(), No> {
    let client = node_offer_wire::connect_client(&hand.device.peer_id()).ok_or("not_running")?;
    let (of, addr) = (server.to_owned(), line.at.clone());
    let r = in_store(hand, move |h, s| ready(h, s, &of_member(h, s, &of)?, &of, addr)).await?;
    let b = ServerBox::mine(server, r.addr.clone(), &hand.me).ok_or("refused")?;
    let at = client.at(&b);
    let there = match at.state(None).await {
        Ok(s) if s.mark.ln > r.ln => return Err("not_ready"),
        Ok(s) => s,
        Err(BoxNo::NotFound) if line.counted && line.body.active => {
            let terms = Terms { bytes: line.body.quota, max_file: line.body.max_file, keep_days: line.body.keep_days };
            let limit = box_limit(&client, &r.addr).await?;
            return give(hand, &at, server, r, limit, terms).await;
        }
        // Retired, or only a removed device knows the terms: a tap of the person makes it anew.
        Err(BoxNo::NotFound) => return Ok(()),
        Err(no) => return Err(ended(hand, server, &r.addr, &no).await),
    };
    let body = if !line.counted {
        if !public(&r.addr) {
            return Err("home_only");
        }
        // The signed state has no more of the terms than the space, and the rest is not taken
        // from the removed device. A limit too high costs an upload that the box refuses.
        let limit = box_limit(&client, &r.addr).await?;
        Some(NodeBody { endpoint: r.addr.endpoint.clone(), quota: there.quota, max_file: limit, keep_days: 0, ..line.body.clone() })
    } else if other_space(hand, server, &line, there.quota) || line.moved {
        let endpoint = if line.moved { r.addr.endpoint.clone() } else { line.body.endpoint.clone() };
        Some(NodeBody { endpoint, quota: there.quota, ..line.body.clone() })
    } else {
        None
    };
    if let Some(body) = body {
        let (of, key) = (server.to_owned(), line.key);
        in_store(hand, move |h, s| sign(h, s, &of, key, body)).await?;
    }
    // The roster alone first: both together can be more than one request holds.
    for part in [ShowLock { links: Vec::new(), roster: Some(r.roster) }, ShowLock { links: r.links, roster: None }] {
        at.show_lock(None, &part).await.map_err(|no| word(&no))?;
    }
    Ok(())
}

/// Whether our list has to say anew that the box gives `bytes`. Mostly another device of ours
/// changed it and told the members, and its word has not come here yet, so they are asked first:
/// ours would be the newer one and could undo what else it said.
fn other_space(hand: &Hand, server: &str, line: &Line, bytes: u64) -> bool {
    let of = (server.to_owned(), line.at.key.clone());
    with_book(&hand.device.peer_id(), |b| {
        if bytes == line.body.quota {
            b.own.differs.remove(&of);
            return false;
        }
        match b.own.differs.get(&of) {
            Some((id, since)) if *id == line.id => b.heard.get(server).is_some_and(|at| at >= since),
            _ => {
                b.own.differs.insert(of, (line.id.clone(), now_ms()));
                b.owed.insert(server.to_owned());
                false
            }
        }
    })
}

/// Takes the space made at `created` off our box, its files with it, and then our row.
async fn take_back(hand: &Arc<Hand>, server: &str, addr: NodeAddr, id: String, created: i64) -> Result<(), No> {
    let client = node_offer_wire::connect_client(&hand.device.peer_id()).ok_or("not_running")?;
    let b = ServerBox::mine(server, addr, &hand.me).ok_or("refused")?;
    let digest = in_store(hand, |h, s| Ok(roster_book::load(s, &h.me).map(|r| r.digest()))).await?;
    let w = Writer { device: hand.device.clone(), master: hand.me.clone(), roster_digest: digest };
    // Asked once more, right before the request: nothing brings the files back.
    let (of, row) = (server.to_owned(), id.clone());
    let still = in_store(hand, move |h, s| Ok(needs(h, s, &of)?.iter().any(|n| matches!(n, Need::TakeBack { id, .. } if *id == row)))).await?;
    if !still {
        return Ok(());
    }
    match client.at(&b).drop_scope(&w, created).await {
        // Not there: taken back already, or a later stay has another one.
        Ok(_) | Err(BoxNo::NotFound) => {}
        Err(no) if no.not_ours() => {}
        Err(no) => return Err(word(&no)),
    }
    let of = server.to_owned();
    in_store(hand, move |_, s| s.server_statement_drop(&of, &id).map(drop).map_err(|_| "store")).await
}

/// [`take_back`] for each of our boxes in `server`, as the timer comes to it when it found a
/// moment before that they have to go.
#[cfg(test)]
pub(crate) async fn take_back_for_test(device: &str, server: &str) -> Result<(), No> {
    let hand = hand(device).ok_or("not_running")?;
    let of = server.to_owned();
    let all = in_store(&hand, move |_, s| list::every(s, &of).map_err(|_| "store")).await?;
    for l in all.into_iter().filter(|l| l.statement.by == hand.me) {
        let at = NodeAddr { key: hex::encode(l.statement.key), endpoint: l.body.endpoint.clone() };
        take_back(&hand, server, at, hex::encode(l.statement.id(server)), l.body.created).await?;
    }
    Ok(())
}
