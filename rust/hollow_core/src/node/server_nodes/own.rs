//! A box of this person's own in a server: giving the space and listing it, the links and the
//! roster kept fresh there, and the space taken back when he leaves. Every request runs in a
//! task of its own and reads the store before and after it, never across it.
//!
//! **Only a person's tap sends terms** ([`place`]). The box makes a smaller space small at once,
//! and another device of his may have given more meanwhile, so the timer never sends what this
//! device remembers of them: it asks the box, shows links and roster, and makes a space only
//! where the box has none. What the box says of the space is also what the list says in the end.
//!
//! **What is not certain changes nothing.** A space goes with everybody's files only where a
//! record of ours says that the stay it was made in has ended ([`needs`]), and a week later,
//! since that may be undone, unless he left by a tap on this very device. That the app does not
//! find itself among the members says nothing by itself. And before this device signs or makes
//! anything from a row it holds, a member is asked whether there is a newer one.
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
//! | `on_hold` | nobody can tell at the moment whether he is a member: the server is being restored, or his admission is asked for again. Nothing of his space changes; if the restore left him out, it stays until he leaves |
//! | `not_ready` | this app has not caught up with the server, or the box knows a newer lock |
//! | `changed` | the box has another space or other terms than this device knew: [`space`] shows them, then a tap may send new ones |
//! | `older_space` | the box has a space of this server from before this stay, or of no stay the app knows of, and files of members may be in it: he is asked, and [`place_anew`] erases them |
//! | `later_space` | only for [`give_back`]: the space is newer than what this device knows, so he may be a member again through another device of his |
//! | `still_member` | only for [`give_back`]: he is a member, so "Stop giving" ([`retire`]) is what he can do |
//! | `owner_update` | the server's owner has no recovery phrase in his roster yet |
//! | `too_many` | this person lists two boxes here |
//! | `full` | the list has its 16 |
//! | `removed` | staff took this box off the list |
//! | `not_yet` | the box has not heard of this device; our app tells it by itself |
//! | `not_yours` | the box has no owner any more, or another one |
//! | `update_box`, `no_room`, `clock`, `silent`, `refused` | the box |

use std::collections::{HashMap, HashSet};
use std::sync::Arc;

use super::list::{self, Devices, Judge};
use super::{due, hand, tip, with_book, Around, Hand};
use crate::crdt::member_right::member_right;
use crate::crdt::server_state::{Anchor, ServerState};
use crate::node::hbp_client::{AtBox, BoxNo, HbpClient, NodeTarget, ServerBox, Verdict, Writer};
use crate::node::node_offer::{self, NodeAddr};
use crate::node::pool_wire::{Carried, NodeBody, PutScope, Refused, ScopeMade, ScopeState, ShowLock, StatementBody, MAX_AHEAD_MS, MAX_BOXES, MAX_BOXES_PER_PERSON};
use crate::node::types::now_ms;
use crate::node::{leave_book, node_addr, node_offer_wire, relay_clock, roster_book};
use crate::storage::messages::server_boxes::{OwnBox, StatementState as State};
use crate::storage::MessageStore;

type No = &'static str;

const HOUR: i64 = 60 * 60 * 1000;
/// One look after our own boxes of a server.
const CARE_EVERY: i64 = HOUR;
/// And the newest links and roster shown to them, this often.
const SHOW_EVERY: i64 = 24 * HOUR;
/// A server has to be over for so long, in time this app ran, before its files go: an app
/// that just started or woke may still hear that we came back. Where there is a [`WEEK`] to
/// wait, the hour runs after it: an app that was off all that time has heard nothing of it.
const OVER_FOR: i64 = HOUR;
/// Also this long since this device first saw the end of the stay, unless he left by a tap
/// here. A stolen device can kick, delete and leave in the name of its owner, who takes that
/// back days later.
const WEEK: i64 = 7 * 24 * HOUR;
/// What two ticks count for at most. They come every 30 seconds while the app runs; a longer
/// gap was sleep, and no one clock leaves that out on every platform.
const MOST_A_TICK: i64 = 60 * 1000;
/// Of that hour the last part runs in one piece. The rest may come from runs before.
const AWAKE_FOR: i64 = 5 * 60 * 1000;
/// While such an hour runs it is saved this often: a phone ends an app without a word.
const COUNT_EVERY: i64 = 60 * 1000;

/// The space this person gives a server. Bytes; `max_file` and `keep_days` 0 = no limit of
/// his own.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Terms {
    pub bytes: u64,
    pub max_file: u64,
    pub keep_days: u64,
}

/// What the event loop knows of our stay in a server. The stored state has the members alone.
/// Not that its owner's recovery is open or our admission refused, in which an honest member
/// can be in no fold.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Live {
    /// It holds no such server.
    Absent,
    Member,
    /// Deleted, or we are no member.
    Over,
    /// Nobody can tell until the recovery ends, or somebody lets us in again. That goes for a
    /// deletion too, which may be a stolen phone's.
    NotKnown,
}

impl Live {
    fn of(state: Option<&ServerState>, me: &str) -> Live {
        match state {
            None => Live::Absent,
            Some(s) if (s.in_recovery() && !crate::node::server_nodes::mutant(50)) || (s.refused_own_admission(me) && !crate::node::server_nodes::mutant(45)) => Live::NotKnown,
            Some(s) if s.is_deleted() || !s.members.contains_key(me) => Live::Over,
            Some(_) => Live::Member,
        }
    }
}

/// Our stay in a server as far as anything may follow from it.
enum Stay<'a> {
    /// The server is over for everybody.
    Deleted,
    /// Neither loop nor store has it. The reason is not in here.
    Gone,
    /// It goes on without us.
    Out(&'a ServerState),
    Here(&'a ServerState),
    NotKnown,
}

impl<'a> Stay<'a> {
    /// Loop and store have to agree. All else says nothing: a state that only one of them has,
    /// one without an anchor, a member whose beginning the record lacks.
    fn of(live: Live, stored: Option<&'a ServerState>, me: &str) -> Stay<'a> {
        match (live, stored) {
            (Live::Absent, Some(_)) if crate::node::server_nodes::mutant(51) => Stay::Gone,
            (Live::Absent | Live::Over, None) => Stay::Gone,
            (Live::Over, Some(s)) if s.is_deleted() => Stay::Deleted,
            (Live::Over, Some(s)) if !s.members.contains_key(me) => Stay::Out(s),
            (Live::Member, Some(s)) if member_right(s, me, 0).is_some() => Stay::Here(s),
            _ => Stay::NotKnown,
        }
    }
}

/// Which stay of ours a space was made in.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Of {
    Now,
    /// One the record has the end of.
    Before,
    /// The record has no such stay. An admission that is made a second time begins later than
    /// what we did under the first one, and nothing ended in between.
    NotKnown,
}

fn of_stay(state: &ServerState, me: &str, created_s: i64) -> Of {
    if list::made_since(state, me, created_s, now_ms()) {
        return Of::Now;
    }
    let at = u64::try_from(created_s).unwrap_or(0).saturating_mul(1000);
    let ahead = MAX_AHEAD_MS.unsigned_abs();
    let mut ended = state.member_record.get(me).into_iter().flatten().filter(|s| s.until_ms != u64::MAX);
    if ended.any(|s| !crate::node::server_nodes::mutant(75) && s.from_ms.saturating_sub(ahead) <= at && at <= s.until_ms) { Of::Before } else if crate::node::server_nodes::mutant(46) { Of::Before } else { Of::NotKnown }
}

/// The later of our clock and the relay's, for the first time something is seen. `seen` = what
/// was kept of that, unless it lies in the future by both clocks: then one was wrong that day.
pub(crate) fn first_seen(seen: i64, ours: i64, relays: i64) -> i64 {
    let now = ours.max(relays);
    if seen <= 0 || (seen > now && !crate::node::server_nodes::mutant(70)) || crate::node::server_nodes::mutant(69) { now } else { seen }
}

/// By the earlier of both clocks, so that neither alone can make a week short: ours may be set
/// forward, and the relay is somebody else's.
pub(crate) fn week_over(seen: i64, ours: i64, relays: i64) -> bool {
    (if crate::node::server_nodes::mutant(68) { ours.max(relays) } else { ours.min(relays) }).saturating_sub(seen) >= WEEK
}

/// A space as its box has it: its date and all its terms.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Given {
    created: i64,
    terms: Terms,
}

impl Given {
    fn of(s: &ScopeState) -> Given {
        Given { created: s.created, terms: Terms { bytes: s.quota, max_file: if crate::node::server_nodes::mutant(95) { 0 } else { s.max_file }, keep_days: if crate::node::server_nodes::mutant(96) { 0 } else { s.keep_days } } }
    }
}

/// What this person last saw at a box on this device.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Seen {
    /// That it has no space of the server. Not the same as never having looked, where the list
    /// says what he knew.
    Nothing,
    Space(Given),
}

/// The running hour of a space that has to go.
struct Count {
    /// `Book::ran_ms` when it was last counted.
    at: i64,
    /// No minute more changes anything, for the hour is full or the week goes on: once in an
    /// hour is enough.
    full: bool,
}

#[derive(Default)]
pub(crate) struct Book {
    cared: HashMap<String, i64>,
    /// (server, the box's key) -> when it was last shown links and roster.
    shown: HashMap<(String, String), i64>,
    /// What the event loop held at the last tick; `None` before the first one.
    live: Option<HashMap<String, Live>>,
    /// How long this app ran, and when it last counted.
    ran_ms: i64,
    ticked: Option<i64>,
    /// How long it ran since it started or last slept.
    awake_ms: i64,
    /// (server, the box's key) -> its space has to go.
    over: HashMap<(String, String), Count>,
    /// Servers of which nobody could tell for a while: their saved hours count no more.
    anew: HashSet<String>,
    seen: HashMap<(String, String), Seen>,
    /// (server, the box's key) -> our statement that is not as things are at the box, and when
    /// that was found.
    wrong: HashMap<(String, String), (String, i64)>,
    /// Servers with a request of ours on its way.
    busy: HashSet<String>,
}

impl Book {
    fn run(&mut self, now: i64) {
        let since = self.ticked.map_or(0, |at| now - at);
        self.ran_ms += since.clamp(0, if crate::node::server_nodes::mutant(73) { i64::MAX } else { MOST_A_TICK });
        self.awake_ms = if (0..=MOST_A_TICK).contains(&since) { self.awake_ms + since } else { 0 };
        self.ticked = Some(now);
    }

    /// `None` before the first tick.
    fn live_of(&self, server: &str) -> Option<Live> {
        self.live.as_ref().map(|all| all.get(server).copied().unwrap_or(Live::Absent))
    }

    fn uncount(&mut self, server: &str) -> bool {
        let before = self.over.len();
        self.over.retain(|(s, _), _| s != server);
        self.over.len() < before
    }

    #[cfg(test)]
    pub(super) fn age_for_test(&mut self, ms: i64) {
        self.cared.values_mut().chain(self.shown.values_mut()).for_each(|at| *at -= ms);
        self.ran_ms += ms;
        self.awake_ms += ms;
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
        with_book(device, |b| b.own.busy.insert(server.to_owned()) || crate::node::server_nodes::mutant(109)).then(|| Turn { device: device.to_owned(), server: server.to_owned() })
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
        (a, b) => if crate::node::server_nodes::mutant(107) { a } else { a.min(b) },
    }
}

/// The server as it stands, where this person may give it space at all.
fn of_member(hand: &Hand, store: &MessageStore, server: &str) -> Result<ServerState, No> {
    let state = state_of(store, server)?.ok_or("not_member")?;
    if state.anchor() == Anchor::Legacy && !crate::node::server_nodes::mutant(110) {
        return Err("no_anchor");
    }
    if member_right(&state, &hand.me, 0).is_some() {
        return Ok(state);
    }
    let on_hold = with_book(&hand.device.peer_id(), |b| b.own.live_of(server) == Some(Live::NotKnown));
    Err(if on_hold && !crate::node::server_nodes::mutant(102) { "on_hold" } else { "not_member" })
}

/// When the space behind a row of ours was made, as far as this device knows.
fn made_at(body: &NodeBody, own: OwnBox) -> i64 {
    if own.made_s > 0 { own.made_s } else { body.created }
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

/// [`ready`] for the box connected in Settings, if this person may list it here, and what he
/// last saw there.
fn ready_to_give(hand: &Hand, store: &MessageStore, server: &str) -> Result<(Ready, Option<Seen>), No> {
    let state = of_member(hand, store, server)?;
    let addr = node_offer::own_node(store, &hand.me).ok_or("no_box")?;
    if !public(&addr) && !crate::node::server_nodes::mutant(111) {
        return Err("home_only");
    }
    let rows = list::every(store, server).map_err(|_| "store")?;
    let listed = |l: &&list::Listed| l.body.active && matches!(l.state, State::Counts | State::Mine);
    let this = rows.iter().find(|l| l.statement.by == hand.me && hex::encode(l.statement.key) == addr.key);
    if this.is_some_and(|l| l.state == State::Removed) && !crate::node::server_nodes::mutant(114) {
        return Err("removed");
    }
    if this.filter(listed).is_none() {
        if rows.iter().filter(listed).filter(|l| l.statement.by == hand.me).count() >= MAX_BOXES_PER_PERSON && !crate::node::server_nodes::mutant(112) {
            return Err("too_many");
        }
        if rows.iter().filter(listed).filter(|l| l.state == State::Counts).count() >= MAX_BOXES && !crate::node::server_nodes::mutant(113) {
            return Err("full");
        }
    }
    let line = (server.to_owned(), addr.key.clone());
    let own = store.own_boxes(server, &hand.me).map_err(|_| "store")?.get(&addr.key).copied().unwrap_or_default();
    let listed = this.map(|l| {
        let terms = Terms { bytes: l.body.quota, max_file: l.body.max_file, keep_days: l.body.keep_days };
        Seen::Space(Given { created: made_at(&l.body, own), terms })
    });
    let seen = with_book(&hand.device.peer_id(), |b| b.own.seen.get(&line).copied()).or(listed);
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
    /// When the box made it, unix seconds: what [`place_anew`] names.
    pub created: i64,
    pub terms: Terms,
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
        Ok(s) => Some((Given::of(&s), s.used, s.deleted)),
        Err(BoxNo::NotFound) => None,
        Err(no) => return Err(word(&no)),
    };
    let line = (server.to_owned(), addr.key);
    with_book(device, |b| if crate::node::server_nodes::mutant(97) && there.is_none() { b.own.seen.remove(&line) } else { b.own.seen.insert(line, there.map_or(Seen::Nothing, |(given, ..)| Seen::Space(given))) });
    Ok((there.map(|(Given { created, terms }, used, deleted)| Space { created, terms, used, deleted }), limit))
}

/// "Add", and a change of the terms: the space on the box connected in Settings first, then
/// the statement that lists it, which goes to the members at the next tick.
#[allow(dead_code)] // for U1's page
pub(crate) async fn place(device: &str, server: &str, terms: Terms) -> Result<(), No> {
    place_as(device, server, terms, None).await
}

/// After `older_space`, once the person agreed that all files of members in the space made at
/// `created` ([`Space::created`]) are erased: that one goes, and the server gets another.
#[allow(dead_code)] // for U1's page
pub(crate) async fn place_anew(device: &str, server: &str, terms: Terms, created: i64) -> Result<(), No> {
    place_as(device, server, terms, Some(created)).await
}

async fn place_as(device: &str, server: &str, terms: Terms, agreed: Option<i64>) -> Result<(), No> {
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
        Ok(s) if s.mark.ln > r.ln && !crate::node::server_nodes::mutant(103) => return Err("not_ready"),
        // He did not see what he would change, and a smaller space or fewer days erase files at
        // once.
        Ok(s) if seen != Some(Seen::Space(Given::of(&s))) && !crate::node::server_nodes::mutant(94) => return Err("changed"),
        Ok(s) => make_room(&hand, &at, server, &r, (s.created, s.used), agreed).await?,
        Err(BoxNo::NotFound) => {}
        Err(no) => return Err(ended(&hand, server, &r.addr, &no).await),
    }
    give(&hand, &at, server, r, limit, terms).await?;
    // Nothing to look after right behind it.
    with_book(device, |b| b.own.cared.insert(server.to_owned(), now_ms()));
    Ok(())
}

/// Whether a tap of his may erase a space that is not of this stay: one he `agreed` to, or an
/// empty one of a stay that `ended`.
pub(crate) fn may_clear(ended: bool, used: u64, agreed: bool) -> bool {
    agreed || (ended && (used == 0 || crate::node::server_nodes::mutant(66)))
}

/// Before new terms go to the space made at `created`, with `used` bytes in it. One that is not
/// of this stay goes first, since nobody takes it in a list.
async fn make_room(hand: &Arc<Hand>, at: &AtBox, server: &str, r: &Ready, (created, used): (i64, u64), agreed: Option<i64>) -> Result<(), No> {
    let of = server.to_owned();
    let stay = in_store(hand, move |h, s| Ok(of_stay(&of_member(h, s, &of)?, &h.me, created))).await?;
    if stay == Of::Now || (stay == Of::Before && crate::node::server_nodes::mutant(108)) {
        return Ok(());
    }
    let device = hand.device.peer_id();
    // In a recovery the record of our stay can begin later for a while.
    if with_book(&device, |b| b.own.live_of(server)) != Some(Live::Member) {
        return Err("not_ready");
    }
    if !crate::node::server_nodes::mutant(98) && !may_clear(stay == Of::Before, used, (agreed == Some(created) || (crate::node::server_nodes::mutant(101) && agreed.is_some()))) {
        return Err("older_space");
    }
    match at.drop_scope(&writer(hand, r.roster_digest.clone()), created).await {
        Ok(_) | Err(BoxNo::NotFound) => {}
        Err(no) => return Err(word(&no)),
    }
    with_book(&device, |b| b.own.seen.insert((server.to_owned(), r.addr.key.clone()), Seen::Nothing));
    Ok(())
}

fn writer(hand: &Hand, roster_digest: Option<String>) -> Writer {
    Writer { device: hand.device.clone(), master: hand.me.clone(), roster_digest }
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
    let made = match at.put_scope(&writer(hand, r.roster_digest), &put).await {
        Ok(m) => m,
        Err(no) => return Err(ended(hand, server, &addr, &no).await),
    };
    let given = Given { created: made.created, terms: Terms { bytes: put.bytes, max_file: put.max_file, keep_days: put.keep_days } };
    with_book(&device, |b| b.own.seen.insert((server.to_owned(), addr.key.clone()), Seen::Space(given)));
    let of = server.to_owned();
    if in_store(hand, move |h, s| Ok(of_stay(&of_member(h, s, &of)?, &h.me, given.created))).await? != Of::Now {
        return Err("clock");
    }
    let of = server.to_owned();
    in_store(hand, move |h, s| list_it(h, s, &of, &addr, &put, &made)).await
}

/// The box's own limit for one file, 0 = none, and whether it serves servers at all.
async fn box_limit(client: &HbpClient, addr: &NodeAddr) -> Result<u64, No> {
    let status = client.status(&NodeTarget { addr: addr.clone(), own: true }).await.map_err(|e| word(&BoxNo::from(e)))?;
    let serves = status.body.get("features").and_then(|f| f.as_array()).is_some_and(|f| f.iter().any(|x| x.as_str() == Some("server1")));
    if serves || crate::node::server_nodes::mutant(115) { Ok(status.body.get("max_file_bytes").and_then(|n| n.as_u64()).unwrap_or(0)) } else { Err("update_box") }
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
    if no.not_ours() || (crate::node::server_nodes::mutant(104) && no.not_counted()) {
        let (of, key) = (server.to_owned(), addr.key.clone());
        let _ = in_store(hand, move |h, s| {
            let _ = retire_in(h, s, &of, &key);
            if crate::node::server_nodes::mutant(106) {
                return Ok(());
            }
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
    /// When its space was made.
    made: i64,
    /// Where it is now, by Settings.
    at: NodeAddr,
    /// The device that listed it still counts.
    counted: bool,
    /// Settings have it at another public address since.
    moved: bool,
}

/// What a box of ours in one server needs.
enum Need {
    /// The stay the space was made in has ended, or the server was deleted. `kept` = since when,
    /// as it was last saved; `tapped` = he left it here. `close`: [`may_go`].
    TakeBack { at: NodeAddr, id: String, made: i64, kept: OwnBox, tapped: bool, close: bool },
    Look(Box<Line>),
}

/// The end of a stay has to be on record before anything is taken back:
///
/// | What loop and store have | The record |
/// |---|---|
/// | the server, deleted | that is one |
/// | the server, with or without us | a closed stretch of our membership that holds the space's date |
/// | nothing any more | a leave or removal after that date in the leave book, or that he left here |
///
/// Where there is none, nothing happens, now or later.
fn needs(hand: &Hand, store: &MessageStore, server: &str) -> Result<Vec<Need>, No> {
    let live = with_book(&hand.device.peer_id(), |b| b.own.live_of(server)).unwrap_or(Live::NotKnown);
    let state = state_of(store, server)?;
    let stay = Stay::of(live, state.as_ref(), &hand.me);
    let ended = match &stay {
        Stay::Gone => leave_book::ended_ms(store, server).map_err(|_| "store")?.unwrap_or(0),
        Stay::Out(s) => s.left_at(&hand.me).and_then(|ms| i64::try_from(ms).ok()).unwrap_or(0),
        _ => 0,
    };
    let connected = node_offer::own_node_since(store, &hand.me);
    let own = store.own_boxes(server, &hand.me).map_err(|_| "store")?;
    let mut out = Vec::new();
    for l in list::every(store, server).map_err(|_| "store")?.into_iter().filter(|l| l.statement.by == hand.me) {
        let key = hex::encode(l.statement.key);
        let id = hex::encode(l.statement.id(server));
        let Some(kept) = own.get(&key).copied() else { continue };
        let made = made_at(&l.body, kept);
        let set = connected.as_ref().filter(|(addr, _)| addr.key == key || crate::node::server_nodes::mutant(80));
        let (ended, made_ms) = (ended.max(if crate::node::server_nodes::mutant(49) { 0 } else { kept.left_ms }), made.saturating_mul(1000));
        let of = match &stay {
            Stay::Deleted => Of::Before,
            Stay::Gone if ended >= made_ms || crate::node::server_nodes::mutant(48) => Of::Before,
            Stay::Out(_) if crate::node::server_nodes::mutant(45) => Of::Before,
            Stay::Out(_) if crate::node::server_nodes::mutant(47) => Of::Before,
            Stay::Out(s) | Stay::Here(s) => of_stay(s, &hand.me, made),
            Stay::Gone | Stay::NotKnown => Of::NotKnown,
        };
        match of {
            Of::Now => {}
            Of::Before => {
                let at = set.map_or_else(|| NodeAddr { key, endpoint: l.body.endpoint.clone() }, |(addr, _)| addr.clone());
                let close = matches!(stay, Stay::Gone | Stay::Out(_)) && made_ms.saturating_add(MAX_AHEAD_MS) > ended;
                out.push(Need::TakeBack { at, id, made, kept, tapped: (crate::node::server_nodes::mutant(59) && matches!(stay, Stay::Gone)) || kept.left_ms >= made_ms || (crate::node::server_nodes::mutant(58) && !matches!(stay, Stay::Gone)), close });
                continue;
            }
            Of::NotKnown => continue,
        }
        // Only the box of Settings, where a removed device's word ended with it: else a
        // thief's box, listed while his phone still counted, would be made ours.
        let Some((at, since)) = set else { continue };
        let counted = node_offer::counted_for(store, &hand.me, &l.statement.dev);
        let elsewhere = at.endpoint != l.body.endpoint;
        if counted && (!matches!(l.state, State::Counts | State::Mine) || (elsewhere && *since <= l.statement.at_ms && !crate::node::server_nodes::mutant(82))) {
            // Out of the list for a reason of its own, or listed by a device of ours that knew
            // more than this one of where the box is.
            continue;
        }
        let moved = elsewhere && public(at) && !crate::node::server_nodes::mutant(81);
        out.push(Need::Look(Box::new(Line { id, key: l.statement.key, body: l.body, made, at: at.clone(), counted, moved })));
    }
    Ok(out)
}

/// This person left `server` by a tap on this device, and the app holds nothing of it any more.
/// Kept with the row: the one end of a stay that no stolen device can have made.
pub(crate) fn note_left(device: &str, server: &str) {
    let Some(hand) = hand(device) else { return };
    let ours = with_book(device, |b| b.people.as_ref().is_none_or(|p| p.get(server).is_some_and(|p| p.contains(&hand.me))));
    if !ours {
        return;
    }
    let (server, now) = (server.to_owned(), now_ms());
    drop(tokio::task::spawn_blocking(move || {
        if let Some(Err(why)) = hand.store().map(|s| s.own_boxes_left(&server, &hand.me, now)) {
            hollow_log!("[HOLLOW-STORAGE] the space of a server we left stays on our storage box: {why}");
        }
    }));
}

/// Starts what is due for our own boxes. In servers where this person lists none it costs
/// nothing.
pub(super) fn tick(around: &Around<'_>) {
    let (device, now) = (around.device.peer_id(), now_ms());
    let Some(hand) = hand(&device) else { return };
    let live: HashMap<String, Live> = around.server_states.iter().map(|(server, s)| (server.clone(), Live::of(Some(s), &hand.me))).collect();
    let mine: Vec<String> = with_book(&device, |b| {
        b.own.run(now);
        b.own.live = Some(live);
        b.people.iter().flatten().filter(|(_, p)| p.contains(&hand.me)).map(|(s, _)| s.clone()).collect()
    });
    for server in mine {
        // Until the relay has shown its lock a look finds out nothing, so it is not used up.
        let shown = around.server_states.get(&server).is_some_and(|s| list::lock_is_current(s, tip(&device, &server).as_ref()));
        let look = with_book(&device, |b| {
            let live = b.own.live_of(&server);
            if live == Some(Live::NotKnown) && b.own.uncount(&server) {
                b.own.anew.insert(server.clone());
                b.own.cared.remove(&server);
            }
            let counting = b.own.over.iter().any(|((s, _), c)| *s == server && !c.full);
            let blind = live == Some(Live::Member) && !shown && !crate::node::server_nodes::mutant(83);
            !blind && due(&mut b.own.cared, server.clone(), now, if counting && !crate::node::server_nodes::mutant(55) { COUNT_EVERY } else { CARE_EVERY })
        });
        if look {
            let hand = hand.clone();
            drop(tokio::spawn(async move { care(&hand, &server).await }));
        }
    }
}

/// What the boxes of `server` need. Of a space that is ours again after all, or of which nobody
/// can tell, it is forgotten since when it had to go; with `anew` of every one.
fn needs_now(hand: &Hand, store: &MessageStore, server: &str, anew: bool) -> Result<Vec<Need>, No> {
    let mut all = needs(hand, store, server)?;
    for (key, kept) in store.own_boxes(server, &hand.me).map_err(|_| "store")? {
        let goes = all.iter_mut().find_map(|n| match n {
            Need::TakeBack { at, kept, .. } if at.key == key => Some(kept),
            _ => None,
        });
        if !crate::node::server_nodes::mutant(56) && (kept.over_ms > 0 || kept.seen_ms > 0) && (anew || goes.is_none()) {
            store.own_box_over(server, &hand.me, &key, 0, if crate::node::server_nodes::mutant(63) { kept.seen_ms } else { 0 }).map_err(|_| "store")?;
            if let Some(kept) = goes {
                (kept.over_ms, kept.seen_ms) = (0, 0);
            }
        }
        // He is back, and the same space serves the new stay: that one may end in another way.
        if !crate::node::server_nodes::mutant(61) && kept.left_ms > 0 && all.iter().any(|n| matches!(n, Need::Look(line) if line.at.key == key)) {
            store.own_boxes_left(server, &hand.me, 0).map_err(|_| "store")?;
        }
    }
    Ok(all)
}

async fn care(hand: &Arc<Hand>, server: &str) {
    let device = hand.device.peer_id();
    let Some(_turn) = Turn::take(&device, server) else {
        with_book(&device, |b| b.own.cared.remove(server));
        return;
    };
    let (of, anew) = (server.to_owned(), with_book(&device, |b| b.own.anew.remove(server)));
    let Ok(all) = in_store(hand, move |h, s| needs_now(h, s, &of, anew)).await else {
        with_book(&device, |b| {
            b.own.cared.remove(server);
            if anew {
                b.own.anew.insert(server.to_owned());
            }
        });
        return;
    };
    let over: Vec<String> = all.iter().filter_map(|n| if let Need::TakeBack { at, .. } = n { Some(at.key.clone()) } else { None }).collect();
    with_book(&device, |b| b.own.over.retain(|(s, key), _| s != server || over.contains(key)));
    for need in all {
        let done = match need {
            Need::Look(line) => {
                let of = (server.to_owned(), line.at.key.clone());
                let wrong = !line.counted || line.moved || with_book(&device, |b| b.own.wrong.contains_key(&of));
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
            Need::TakeBack { at, id, made, kept, tapped, close } => match go_on_waiting(hand, server, &at, kept, tapped).await {
                Ok(true) => take_back(hand, server, at, id, made, close).await,
                Ok(false) => Ok(()),
                Err(why) => Err(why),
            },
        };
        if let Err(why) = done {
            hollow_log!("[HOLLOW-STORAGE] our own storage box in a server could not be looked after: {why}");
        }
    }
}

/// Adds to what is `kept` of a space that has to go what the app ran since it was last counted.
/// Whether its time has come: the hour, and the week unless he `tapped` "Leave" here.
async fn go_on_waiting(hand: &Arc<Hand>, server: &str, at: &NodeAddr, kept: OwnBox, tapped: bool) -> Result<bool, No> {
    let device = hand.device.peer_id();
    let line = (server.to_owned(), at.key.clone());
    let (more, full, awake) = with_book(&device, |b| {
        let now = b.own.ran_ms;
        let count = b.own.over.entry(line.clone()).or_insert(Count { at: now, full: false });
        (now - std::mem::replace(&mut count.at, now), count.full, b.own.awake_ms)
    });
    // Until the relay has told its time the week neither begins nor ends. A jump of ours shows in
    // both clocks until the relay's next word, and is over within the minutes of `awake`.
    let ours = relay_clock::local_ms();
    let relays = relay_clock::offset_ms().map(|offset| ours.saturating_add(offset));
    let seen = relays.filter(|_| !tapped).map_or(kept.seen_ms, |at| first_seen(kept.seen_ms, ours, at));
    let waited = (tapped && !crate::node::server_nodes::mutant(60)) || crate::node::server_nodes::mutant(57) || crate::node::server_nodes::mutant(48) || crate::node::server_nodes::mutant(47) || crate::node::server_nodes::mutant(46) || crate::node::server_nodes::mutant(45) || relays.or((crate::node::server_nodes::mutant(64) && seen > 0).then_some(ours)).is_some_and(|at| week_over(seen, ours, at));
    let ran = kept.over_ms.saturating_add(if (waited && !full) || crate::node::server_nodes::mutant(65) { more } else { 0 });
    if (ran, seen) != (kept.over_ms, kept.seen_ms) {
        let (of, key) = line.clone();
        in_store(hand, move |h, s| s.own_box_over(&of, &h.me, &key, if crate::node::server_nodes::mutant(54) { 0 } else { ran }, if crate::node::server_nodes::mutant(62) { 0 } else { seen }).map_err(|_| "store")).await?;
    }
    // An app that only just started has not heard yet what happened while it was off.
    let awake = awake >= AWAKE_FOR || crate::node::server_nodes::mutant(53);
    let hour = ran >= OVER_FOR || crate::node::server_nodes::mutant(52);
    with_book(&device, |b| {
        if let Some(count) = b.own.over.get_mut(&line) {
            count.full = !waited || (hour && awake);
        }
    });
    Ok(hour && waited && awake)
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
        Ok(_) if crate::node::server_nodes::mutant(86) => {
            let terms = Terms { bytes: line.body.quota, max_file: line.body.max_file, keep_days: line.body.keep_days };
            let limit = box_limit(&client, &r.addr).await?;
            return give(hand, &at, server, r, limit, terms).await;
        }
        Ok(s) => s,
        Err(BoxNo::NotFound) => {
            // Retired, or only a removed device knows the terms: a tap of the person makes it anew.
            if crate::node::server_nodes::mutant(84) || !line.counted || !line.body.active || (!members_told(hand, server, &line) && !crate::node::server_nodes::mutant(85)) || !still_held(hand, server, &line).await? {
                return Ok(());
            }
            let terms = Terms { bytes: line.body.quota, max_file: line.body.max_file, keep_days: line.body.keep_days };
            let limit = box_limit(&client, &r.addr).await?;
            return give(hand, &at, server, r, limit, terms).await;
        }
        Err(no) => return Err(ended(hand, server, &r.addr, &no).await),
    };
    let elsewhere = !line.counted || line.moved;
    let endpoint = if elsewhere { r.addr.endpoint.clone() } else { line.body.endpoint.clone() };
    let body = NodeBody { endpoint, quota: if crate::node::server_nodes::mutant(87) { 1 } else { there.quota }, max_file: if crate::node::server_nodes::mutant(88) { 1 } else { there.max_file }, keep_days: if crate::node::server_nodes::mutant(89) { 1 } else { there.keep_days }, ..line.body.clone() };
    if line.counted && (body == line.body || crate::node::server_nodes::mutant(92)) {
        with_book(&hand.device.peer_id(), |b| b.own.wrong.remove(&(server.to_owned(), r.addr.key.clone())));
    } else if elsewhere && !public(&r.addr) {
        return Err("home_only");
    } else if (members_told(hand, server, &line) || (crate::node::server_nodes::mutant(90) && line.counted && !line.moved)) && still_held(hand, server, &line).await? {
        let (of, key) = (server.to_owned(), line.key);
        in_store(hand, move |h, s| sign(h, s, &of, key, body)).await?;
    }
    // A new word of ours does not keep what the row knew of it.
    if crate::node::server_nodes::mutant(76) {
    } else if there.created != line.made || there.created != line.body.created {
        keep_date(hand, server, &r.addr, there.created).await?;
    }
    // The roster alone first: both together can be more than one request holds.
    for part in [ShowLock { links: Vec::new(), roster: Some(r.roster) }, ShowLock { links: r.links, roster: None }] {
        if crate::node::server_nodes::mutant(93) {
            break;
        }
        at.show_lock(None, &part).await.map_err(|no| word(&no))?;
    }
    Ok(())
}

/// Whether a member answered an ask of ours since this device found that `line` is not as things
/// are; if not, one is asked. Mostly another device of ours did something and told the members,
/// and its word has not come here yet: ours would be the newer one and could undo it, be it that
/// it stopped giving.
fn members_told(hand: &Hand, server: &str, line: &Line) -> bool {
    let of = (server.to_owned(), line.at.key.clone());
    with_book(&hand.device.peer_id(), |b| {
        let found = match b.own.wrong.get(&of) {
            Some((id, at)) if *id == line.id => *at,
            _ => now_ms(),
        };
        b.own.wrong.insert(of, (line.id.clone(), found));
        let told = b.heard.get(server).is_some_and(|at| *at > found) || (crate::node::server_nodes::mutant(91) && line.moved);
        if !told {
            b.owed.insert(server.to_owned());
        }
        told
    })
}

/// Whether our statement behind `line` is still the one we hold.
async fn still_held(hand: &Arc<Hand>, server: &str, line: &Line) -> Result<bool, No> {
    let (of, id) = (server.to_owned(), line.id.clone());
    in_store(hand, move |_, s| Ok(s.server_statements(&of).map_err(|_| "store")?.iter().any(|r| r.id == id))).await
}

/// The box has a space of another date than our row says: it lost the one before, and the word
/// about this one reached nobody. The date is what a later request to take it back names. Only
/// one of our present stay is kept; of any other nothing is known.
async fn keep_date(hand: &Arc<Hand>, server: &str, addr: &NodeAddr, created: i64) -> Result<(), No> {
    let (of, key) = (server.to_owned(), addr.key.clone());
    in_store(hand, move |h, s| {
        if of_stay(&of_member(h, s, &of)?, &h.me, created) != Of::Now {
            return Ok(());
        }
        s.own_box_made(&of, &h.me, &key, created).map_err(|_| "store")
    })
    .await
}

/// Whether the space the box has, made at `created`, is the one of our row, made at `made`. Any
/// other was made by another device in a later stay, or after the box lost ours, and this device
/// cannot tell which. `close` = made within the last minutes of the stay: whoever came back at
/// once has it still, since clocks may differ by as much, so it goes only while it is empty.
pub(crate) fn may_go(created: i64, used: u64, made: i64, close: bool) -> bool {
    (created == made || crate::node::server_nodes::mutant(77)) && (!close || used == 0 || crate::node::server_nodes::mutant(78))
}

/// Takes the space made at `made` off our box, its files with it, and then our row.
async fn take_back(hand: &Arc<Hand>, server: &str, addr: NodeAddr, id: String, made: i64, close: bool) -> Result<(), No> {
    let client = node_offer_wire::connect_client(&hand.device.peer_id()).ok_or("not_running")?;
    let b = ServerBox::mine(server, addr, &hand.me).ok_or("refused")?;
    let at = client.at(&b);
    let there = match at.state(None).await {
        // The row stays: it is the last thing that knows of a space there.
        Ok(s) if !may_go(s.created, s.used, made, close) => return Ok(()),
        Ok(_) => true,
        Err(BoxNo::NotFound) => false,
        Err(no) if no.not_ours() => false,
        Err(no) => return Err(word(&no)),
    };
    let digest = in_store(hand, |h, s| Ok(roster_book::load(s, &h.me).map(|r| r.digest()))).await?;
    // Asked once more, right before the request: nothing brings the files back.
    let (of, row) = (server.to_owned(), id.clone());
    let still = in_store(hand, move |h, s| Ok(needs(h, s, &of)?.iter().any(|n| matches!(n, Need::TakeBack { id, made: is, .. } if *id == row && *is == made)))).await?;
    if !still && !crate::node::server_nodes::mutant(74) {
        return Ok(());
    }
    if there {
        match at.drop_scope(&writer(hand, digest), made).await {
            // Gone since we asked.
            Ok(_) | Err(BoxNo::NotFound) => {}
            Err(no) if no.not_ours() || (crate::node::server_nodes::mutant(105) && no.not_counted()) => {}
            Err(no) => return Err(word(&no)),
        }
    }
    let of = server.to_owned();
    in_store(hand, move |_, s| s.server_statement_drop(&of, &id).map(drop).map_err(|_| "store")).await
}

/// The servers this person is out of whose space may still be on a box of his: for a list of
/// them in Settings, since no server page shows one any more. [`space`] tells what the box
/// connected there has of each, and [`give_back`] ends it at once.
#[allow(dead_code)] // for U1's page
pub(crate) fn left_behind(device: &str) -> Result<Vec<String>, No> {
    let hand = hand(device).ok_or("not_running")?;
    let store = hand.store().ok_or("store")?;
    let mut out = Vec::new();
    for (server, by) in store.server_statement_people().map_err(|_| "store")? {
        if by == hand.me && !store.own_boxes(&server, &hand.me).map_err(|_| "store")?.is_empty() && is_out(&hand, &store, &server) == Ok(()) {
            out.push(server);
        }
    }
    Ok(out)
}

/// Whether he is out of `server`, for whatever reason, as far as this app knows.
fn is_out(hand: &Hand, store: &MessageStore, server: &str) -> Result<(), No> {
    let live = with_book(&hand.device.peer_id(), |b| b.own.live_of(server)).ok_or("not_ready")?;
    let state = state_of(store, server)?;
    match Stay::of(live, state.as_ref(), &hand.me) {
        Stay::Deleted | Stay::Gone | Stay::Out(_) => Ok(()),
        Stay::Here(_) => if crate::node::server_nodes::mutant(71) { Ok(()) } else { Err("still_member") },
        Stay::NotKnown => Err(if live == Live::NotKnown { "on_hold" } else { "not_ready" }),
    }
}

/// "Give the space back now", for a server he is out of: the space made at `created`
/// ([`Space::created`]) goes from the box connected in Settings with all files of members in it,
/// without the time the timer waits. Only after he was shown that and agreed.
#[allow(dead_code)] // for U1's page
pub(crate) async fn give_back(device: &str, server: &str, created: i64) -> Result<(), No> {
    let _turn = Turn::take(device, server).ok_or("busy")?;
    let hand = hand(device).ok_or("not_running")?;
    let client = node_offer_wire::connect_client(device).ok_or("not_running")?;
    let of = server.to_owned();
    let (addr, digest, made) = in_store(&hand, move |h, s| {
        is_out(h, s, &of)?;
        let addr = node_offer::own_node(s, &h.me).ok_or("no_box")?;
        let own = s.own_boxes(&of, &h.me).map_err(|_| "store")?.get(&addr.key).copied().unwrap_or_default();
        let rows = list::every(s, &of).map_err(|_| "store")?;
        let row = rows.iter().find(|l| l.statement.by == h.me && hex::encode(l.statement.key) == addr.key);
        Ok((addr, roster_book::load(s, &h.me).map(|r| r.digest()), row.map(|l| made_at(&l.body, own))))
    })
    .await?;
    let b = ServerBox::mine(server, addr.clone(), &hand.me).ok_or("refused")?;
    let at = client.at(&b);
    match at.state(None).await {
        Ok(s) if s.created != created && !crate::node::server_nodes::mutant(72) => return Err("changed"),
        Ok(_) if !crate::node::server_nodes::mutant(67) && made.is_some_and(|made| made < created) => return Err("later_space"),
        Ok(_) => match at.drop_scope(&writer(&hand, digest), created).await {
            Ok(_) | Err(BoxNo::NotFound) => {}
            Err(no) => return Err(word(&no)),
        },
        Err(BoxNo::NotFound) => {}
        Err(no) => return Err(word(&no)),
    }
    let of = server.to_owned();
    in_store(&hand, move |h, s| {
        let mine = list::every(s, &of).map_err(|_| "store")?.into_iter().filter(|l| l.statement.by == h.me && hex::encode(l.statement.key) == addr.key);
        mine.map(|l| hex::encode(l.statement.id(&of))).try_for_each(|id| s.server_statement_drop(&of, &id).map(drop).map_err(|_| "store"))
    })
    .await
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
        take_back(&hand, server, at, hex::encode(l.statement.id(server)), l.body.created, false).await?;
    }
    Ok(())
}
