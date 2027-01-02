//! What every box of a server should have heard from its staff, worked out on each staff
//! device from what it stored itself: nobody signs somebody else's order again, or a rogue's
//! damage would become his own.
//!
//! | Order | Made for | Its number or date |
//! |---|---|---|
//! | `void {who, ln}` | whoever the member record shows as gone, for 91 days | the newest lock once it moved past him |
//! | `void {dev, who, cut}` | a member's device that his roster lost since this device watches | when it was noted, or after the order that said otherwise |
//! | `min {ln}` | somebody, or his device, who held the change key and may not any more | the first lock this device sees him without |
//! | `restore {dev}` | a device that is back by a recovery newer than the void | after that void |
//!
//! A number or date once settled stays (`box_number_set`, `device_orders`), so a later move of
//! the lock changes no id: a box that heard it is not told again.

use std::collections::{BTreeMap, HashMap, HashSet};

use crate::crdt::member_right::member_right;
use crate::crdt::operations::MemberRole;
use crate::crdt::server_state::ServerState;
use crate::identity::native_identity::NativeKeypair;
use crate::identity::roster::Authority;
use crate::node::pool_wire::{self, Order, OrderBody};
use crate::node::{join_lock, node_offer, resolver, roster_book};
use crate::storage::messages::server_boxes::{DeviceOrder, RemovedRow, MAX_SEEN_PER_PERSON};
use crate::storage::MessageStore;

const HOUR: i64 = 60 * 60 * 1000;
/// A pass lives 90 days: after one more day nothing of a loss is left to end.
const ENDS_FOR: i64 = 91 * 24 * HOUR;
/// Where more people are gone than this one `min` ends their passes: a raid would else cost
/// a letter for each of its people, at every box and every member.
pub(crate) const CROWD: usize = 150;
/// Devices of one person that get a letter each. Beyond, his own older passes end with one
/// letter about him, so that linking and removing devices floods nobody.
pub(crate) const DEVICES_A_PERSON: usize = 8;
/// Letters about devices at a time, one of each person before anybody's second.
const DEVICES: usize = 100;
/// How often this app says the same again by itself against somebody else's order, after a sync
/// with a member and after an hour alone. Two apps of which one is behind would else answer
/// each other for ever.
const AGAIN: u32 = 4;
const AGAIN_ALONE: u32 = 1;

/// Number names: the newest `min`, until when people who left are covered by it, the lock this
/// device began under, and the newest `min` somebody showed it.
const MIN: &str = "min";
const CROWD_UNTIL: &str = "crowd";
const BEGAN: &str = "began";
const HEARD_MIN: &str = "heard";
/// How many devices a person with more than are noted had lost, and the lock of that time.
const MORE: &str = "more:";
const MORE_LN: &str = "more_ln:";
/// In `removed_seen`: this person's devices were looked at once.
const LOOKED: &str = ".";

/// A staff device that may order: it holds the change key of the newest lock the relay shows.
pub(crate) struct Staff<'a> {
    pub store: &'a MessageStore,
    pub server: &'a str,
    pub scope: String,
    pub state: &'a ServerState,
    pub me: &'a str,
    pub master: &'a NativeKeypair,
    pub device: &'a NativeKeypair,
    pub ln: u64,
    pub change: NativeKeypair,
    pub now_ms: i64,
    /// When this app last finished a sync of this server with a member.
    pub synced_ms: i64,
    /// What every device waits so that the one before it is heard first.
    pub wait_ms: i64,
}

/// An order every box should have, signed under the newest lock.
pub(crate) struct Want {
    pub order: Order,
    /// 64 hex.
    pub id: String,
    /// When this device settled it.
    pub since_ms: i64,
}

/// What [`derive`] found.
#[derive(Default)]
pub(crate) struct Wants {
    /// Newest first, `min` before all.
    pub orders: Vec<Want>,
    /// When something that waits may be ordered.
    pub again_at: Option<i64>,
}

/// Rosters, each read once. `None` = this device holds none of that person.
struct Rosters<'a> {
    store: &'a MessageStore,
    read: HashMap<String, Option<(Authority, Vec<String>)>>,
}

impl Rosters<'_> {
    fn of(&mut self, master: &str) -> Option<&(Authority, Vec<String>)> {
        let store = self.store;
        self.read
            .entry(master.to_owned())
            .or_insert_with(|| {
                let a = roster_book::load(store, master)?.authority();
                let mut lost: Vec<String> = a.removed.keys().cloned().chain(roster_book::cut_off_devices(store, &a.base)).filter(|d| !a.counts(d)).collect();
                lost.sort_unstable();
                lost.dedup();
                Some((a, lost))
            })
            .as_ref()
    }

    /// `None` = nobody can tell here.
    fn counts(&mut self, master: &str, device: &str) -> Option<bool> {
        self.of(master).map(|(a, _)| a.counts(device))
    }
}

/// Everything the boxes of this server should have by now. `compared` = the revision of each
/// roster when it was last looked at, in this run of the app.
pub(crate) fn derive(s: &Staff<'_>, compared: &mut HashMap<String, u64>) -> Result<Wants, String> {
    let mut rosters = Rosters { store: s.store, read: HashMap::new() };
    begin(s, &mut rosters)?;
    note_removals(s, &mut rosters, compared)?;
    note_keys(s)?;
    let mut out = Wants::default();
    devices(s, &mut rosters, &mut out)?;
    people(s, &mut out)?;
    if let Some(ln) = min(s, &mut rosters)? {
        out.orders.insert(0, s.want(0, OrderBody::Min { ln: ln.0 }, ln.1)?);
    }
    for (at_ms, body) in erasures(s)? {
        out.orders.push(s.want(at_ms, body, at_ms)?);
    }
    Ok(out)
}

/// The one place where staff's removal entries become letters, for track R1: one `erase` per
/// entry that counts here, dated as the entry, its slots 256 at a time, and a `restore` where a
/// slot is closed that no entry closes.
fn erasures(_s: &Staff<'_>) -> Result<Vec<(i64, OrderBody)>, String> {
    Ok(Vec::new())
}

impl Staff<'_> {
    fn want(&self, at_ms: i64, body: OrderBody, since_ms: i64) -> Result<Want, String> {
        self.signed(at_ms, body, false, since_ms)
    }

    fn signed(&self, at_ms: i64, body: OrderBody, own: bool, since_ms: i64) -> Result<Want, String> {
        let owner = own.then_some(self.master);
        let order = Order::sign(&self.change, self.device, owner, &self.scope, self.ln, at_ms, body).ok_or("an order has no shape")?;
        Ok(Want { id: hex::encode(order.id(&self.scope)), order, since_ms })
    }

    fn who(&self, master: &str) -> Result<[u8; 16], String> {
        pool_wire::who(self.server, master).ok_or_else(|| "no person of a server".into())
    }

    fn numbers(&self) -> Result<HashMap<String, (u64, i64)>, String> {
        self.store.box_numbers(self.server)
    }

    /// Settles `subject` on `n` and says when.
    fn settle(&self, subject: &str, n: u64) -> Result<(u64, i64), String> {
        self.store.box_number_set(self.server, subject, n, self.now_ms)?;
        Ok((n, self.now_ms))
    }
}

/// The first look of a device that became staff, or at a server's first box: what is gone by
/// now is nobody's loss.
fn begin(s: &Staff<'_>, rosters: &mut Rosters<'_>) -> Result<(), String> {
    if s.store.removed_seen_begun(s.server)? {
        return Ok(());
    }
    let mut gone = Vec::new();
    for master in s.state.members.keys() {
        let lost = rosters.of(master).map(|(_, lost)| lost.as_slice()).unwrap_or_default();
        gone.extend(lost.iter().take(MAX_SEEN_PER_PERSON as usize).map(|d| (master.clone(), d.clone())));
    }
    // First, so that a stop in between begins once more.
    s.settle(BEGAN, s.ln)?;
    if crate::node::node_orders::mutant(7) {
        gone.clear();
    }
    s.store.removed_seen_begin(s.server, &gone, s.now_ms).map(drop)
}

/// Notes each device that a member's roster lost since it was last looked at.
fn note_removals(s: &Staff<'_>, rosters: &mut Rosters<'_>, compared: &mut HashMap<String, u64>) -> Result<(), String> {
    let (began, numbers) = (s.store.removed_seen_since(s.server)?.unwrap_or(0), s.numbers()?);
    compared.retain(|m, _| s.state.members.contains_key(m));
    for master in s.state.members.keys() {
        let revision = roster_book::revision(master);
        if compared.get(master) == Some(&revision) {
            continue;
        }
        if let Some((a, lost)) = rosters.of(master) {
            let mut seen = s.store.removed_seen(s.server, master)?;
            for back in seen.extract_if(|d| a.counts(d)) {
                s.store.removed_seen_drop(s.server, master, &back)?;
            }
            // What somebody removed before he came had no pass here.
            let came_later = s.state.member_since(master).is_some_and(|at| i64::try_from(at).unwrap_or(0) > began) && !seen.contains(LOOKED);
            if came_later {
                s.store.removed_seen_add(s.server, master, LOOKED, 0)?;
            }
            let at = if came_later { 0 } else { s.now_ms };
            // As many as the table keeps of one person: a row that fell off would be noted anew
            // for ever. Of whoever has more, all older passes end together (`devices`).
            let room = (MAX_SEEN_PER_PERSON as usize - 1).saturating_sub(seen.len());
            let (unseen, all) = (lost.iter().filter(|d| !seen.contains(*d)).count(), lost.len() as u64);
            let more = format!("{MORE}{master}");
            if unseen > room && numbers.get(&more).is_none_or(|(n, _)| *n < all) {
                s.settle(&more, all)?;
                s.settle(&format!("{MORE_LN}{master}"), s.ln)?;
            }
            for device in lost.iter().filter(|d| !seen.contains(*d)).take(room) {
                if s.store.removed_seen_add(s.server, master, device, at)? {
                    s.store.removed_seen_under(s.server, master, device, s.ln)?;
                }
            }
        }
        compared.insert(master.clone(), revision);
    }
    Ok(())
}

/// Notes who holds the change keys the state still has grants of, and under which lock last.
fn note_keys(s: &Staff<'_>) -> Result<(), String> {
    let held: HashMap<String, u64> = s.store.staff_keys(s.server)?.into_iter().collect();
    let lock = &s.state.join_lock;
    for link in lock.chain().iter().filter(|l| lock.change_kept(&l.change)) {
        for holder in lock.grant_keys(&link.change).filter(|h| held.get(*h).is_none_or(|ln| *ln < link.n)) {
            s.store.staff_key_note(s.server, holder, link.n)?;
        }
    }
    Ok(())
}

/// The `min` the boxes should have and since when, if anybody ever lost the change key.
fn min(s: &Staff<'_>, rosters: &mut Rosters<'_>) -> Result<Option<(u64, i64)>, String> {
    let numbers = s.numbers()?;
    let number = |name: &str| numbers.get(name).copied();
    let began = number(BEGAN).map_or(0, |n| n.0);
    let mut asked = number(MIN);
    let mut lost = None;
    for (holder, held) in s.store.staff_keys(s.server)? {
        let (master, device) = (join_lock::grant_holder(&holder), join_lock::grant_device(&holder));
        let staff = member_right(s.state, master, 0).is_some_and(|r| r.staff);
        // Without his roster nobody can say that a device of his is gone.
        let entitled = staff && device.is_none_or(|d| rosters.counts(master, d).unwrap_or_else(|| !resolver::is_revoked(d)));
        if !entitled && held >= began && asked.is_none_or(|(ln, _)| ln <= held && !crate::node::node_orders::mutant(4)) {
            lost = lost.max(Some(held));
        }
    }
    // While the newest lock has a grant for one of them, `held` is that lock: it waits for the
    // next. The second condition is for a newest lock whose grants this state does not hold.
    let newest_told = s.state.join_lock.chain().last().is_some_and(|l| s.state.join_lock.change_kept(&l.change));
    if let Some(held) = lost.filter(|held| (*held < s.ln || crate::node::node_orders::mutant(3)) && newest_told) {
        // The one another staff device made is as good, and ends nobody's pass once more.
        let heard = number(HEARD_MIN).map(|(ln, _)| ln).filter(|ln| (held + 1..=s.ln).contains(ln) && !crate::node::node_orders::mutant(5));
        asked = Some(s.settle(MIN, heard.unwrap_or(s.ln))?);
    }
    Ok(asked.filter(|(_, since)| s.now_ms - since < ENDS_FOR))
}

/// `void {who}` for everybody who is gone, once the lock moved past him.
fn people(s: &Staff<'_>, out: &mut Wants) -> Result<(), String> {
    let numbers = s.numbers()?;
    let covered = numbers.get(CROWD_UNTIL).map_or(0, |n| n.0);
    let since = u64::try_from(s.now_ms - ENDS_FOR).unwrap_or(0).max(covered);
    let mut gone: Vec<(u64, &String)> = s
        .state
        .member_record
        .keys()
        .filter(|m| !s.state.members.contains_key(*m))
        .filter_map(|m| s.state.left_at(m).map(|at| (at, m)))
        .filter(|(at, _)| *at > since)
        .collect();
    gone.sort_unstable_by(|a, b| b.cmp(a));
    let moved = crate::node::node_orders::mutant(1) || !s.state.join_lock.rotation_due();
    if moved && gone.len() > CROWD && !crate::node::node_orders::mutant(16) {
        s.settle(MIN, s.ln)?;
        s.settle(CROWD_UNTIL, gone[0].0)?;
        return Ok(());
    }
    for (at, master) in gone.into_iter().take(CROWD) {
        let subject = subject_of(master, at);
        let (ln, since_ms) = match numbers.get(&subject) {
            Some(n) if !crate::node::node_orders::mutant(2) => *n,
            _ if moved => s.settle(&subject, s.ln)?,
            _ => continue,
        };
        out.orders.push(s.want(0, OrderBody::VoidWho { who: s.who(master)?, ln }, since_ms)?);
    }
    Ok(())
}

/// A person who left at `at`: when he comes back and leaves again that is another loss.
fn subject_of(master: &str, at: u64) -> String {
    format!("who:{master}:{at}")
}

/// Orders about members' devices, both ways.
fn devices(s: &Staff<'_>, rosters: &mut Rosters<'_>, out: &mut Wants) -> Result<(), String> {
    let mut orders = s.store.device_orders(s.server)?;
    let numbers = s.numbers()?;
    let mut lost: BTreeMap<String, Vec<RemovedRow>> = BTreeMap::new();
    for row in s.store.removed_rows(s.server)? {
        let counts = row.seen_ms > s.now_ms - ENDS_FOR && s.state.members.contains_key(&row.person) && rosters.counts(&row.person, &row.device) == Some(false);
        if counts && row.device != LOOKED {
            lost.entry(row.person.clone()).or_default().push(row);
        }
    }
    for person in numbers.keys().filter_map(|n| n.strip_prefix(MORE_LN)).filter(|p| s.state.members.contains_key(*p)) {
        lost.entry(person.to_owned()).or_default();
    }
    let mut rows: Vec<(usize, RemovedRow)> = Vec::new();
    for (person, mut his) in lost {
        let subject = format!("many:{person}");
        let mut all = numbers.get(&subject).copied();
        his.retain(|r| all.is_none_or(|(ln, _)| r.ln >= ln));
        let more = numbers.get(&format!("{MORE_LN}{person}")).map(|(ln, _)| *ln).filter(|at| all.is_none_or(|(ln, _)| *at >= ln));
        if (his.len() > DEVICES_A_PERSON || more.is_some()) && !crate::node::node_orders::mutant(17) && his.iter().map(|r| r.ln).chain(more).all(|ln| ln < s.ln) {
            all = Some(s.settle(&subject, s.ln)?);
            his.clear();
        }
        if let Some((ln, since_ms)) = all.filter(|(_, since)| s.now_ms - since < ENDS_FOR) {
            out.orders.push(s.want(0, OrderBody::VoidWho { who: s.who(&person)?, ln }, since_ms)?);
        }
        rows.extend(his.into_iter().take(DEVICES_A_PERSON).enumerate());
    }
    rows.sort_by(|a, b| a.0.cmp(&b.0).then(b.1.seen_ms.cmp(&a.1.seen_ms)));
    for (_, row) in rows.into_iter().take(DEVICES) {
        let mut o = orders.remove(&row.device).unwrap_or_default();
        // One the owner signed is his word: this device has to say its own.
        if !o.closed() || o.closes_ms == o.owner_closes_ms || (crate::node::node_orders::mutant(9) && o.by != s.device.peer_id()) {
            if o.lifts_ms == 0 && s.now_ms < row.seen_ms + s.wait_ms {
                out.wait(row.seen_ms + s.wait_ms);
                continue;
            }
            let Some((a, _)) = rosters.of(&row.person) else { continue };
            let (cut, digest) = (a.base_at.unwrap_or(0).max(0), a.digest.clone());
            if o.lifts_ms > 0 && !may_say_again(s, &mut o, &digest, out) {
                s.store.device_order_set(s.server, &row.device, &o)?;
                continue;
            }
            let at = s.now_ms.max(o.lifts_ms + 1).max(o.closes_ms + 1);
            o = DeviceOrder { closes_ms: at, cut_ms: cut, by: s.device.peer_id(), strange: false, ..o };
            s.store.device_order_set(s.server, &row.device, &o)?;
        }
        let body = OrderBody::VoidDev { dev: row.device, who: s.who(&row.person)?, cut: o.cut_ms };
        out.orders.push(s.want(o.closes_ms, body, row.seen_ms)?);
    }
    for (device, mut o) in orders {
        let person = resolver::resolve(&device);
        if !s.state.members.contains_key(&person) || rosters.counts(&person, &device) != Some(true) || o.closes_ms == 0 {
            continue;
        }
        if o.closed() {
            let Some((a, _)) = rosters.of(&person) else { continue };
            // Never because "my roster still counts it" alone: this app may just not have heard
            // of the removal, and would let the stolen phone back in.
            let back = a.base_at.is_some_and(|at| at > o.cut_ms || crate::node::node_orders::mutant(8)) && (!o.by_owner() || crate::node::node_orders::mutant(13));
            let digest = a.digest.clone();
            if !back || !may_say_again(s, &mut o, &digest, out) {
                if back {
                    s.store.device_order_set(s.server, &device, &o)?;
                }
                continue;
            }
            o.lifts_ms = s.now_ms.max(o.closes_ms + 1);
            s.store.device_order_set(s.server, &device, &o)?;
        }
        if o.lifts_ms > s.now_ms - ENDS_FOR {
            // Only the owner lifts what he signed, and his own app says so with his key.
            let own = o.owner_lifts_ms == o.lifts_ms;
            if !own || s.owner() {
                out.orders.push(s.signed(o.lifts_ms, OrderBody::RestoreDev { dev: device }, own, o.lifts_ms)?);
            }
        }
    }
    Ok(())
}

impl Staff<'_> {
    fn owner(&self) -> bool {
        self.state.current_owner().as_deref() == Some(self.me)
    }
}

impl Wants {
    fn wait(&mut self, until: i64) {
        self.again_at = Some(self.again_at.map_or(until, |at| at.min(until)));
    }
}

/// Whether this app, which finds the last word about a device to be the opposite of what it
/// knows, may say its own again. First it has to have caught up: a member finished a sync with
/// it since, which brings rosters too, or nobody was there for an hour.
fn may_say_again(s: &Staff<'_>, o: &mut DeviceOrder, digest: &str, out: &mut Wants) -> bool {
    if o.digest != digest {
        (o.again, o.digest) = (0, digest.to_owned());
    }
    let synced = s.synced_ms > o.noticed_ms;
    if !synced && s.now_ms - o.noticed_ms < HOUR && !crate::node::node_orders::mutant(10) {
        out.wait(o.noticed_ms + HOUR);
        return false;
    }
    let may = crate::node::node_orders::mutant(12) || o.again < if synced { AGAIN } else if crate::node::node_orders::mutant(11) { AGAIN } else { AGAIN_ALONE };
    o.again += u32::from(may);
    may
}

/// Takes note of what somebody's letter says, from a member or off a box. `checked` = its
/// change key is one of a lock this app holds; without that nothing closes a loss, but it may
/// be in force at a box all the same.
pub(crate) fn hear(store: &MessageStore, state: &ServerState, server: &str, order: &Order, checked: bool, now_ms: i64) -> Result<(), String> {
    let Ok(body) = order.read() else { return Ok(()) };
    // A date nobody takes yet decides nothing, and the next order would have to outbid it.
    if order.ahead(now_ms) {
        return Ok(());
    }
    let (device, lifts, cut) = match body {
        OrderBody::Min { ln } if (checked || crate::node::node_orders::mutant(6)) && ln <= order.ln => return store.box_number_set(server, HEARD_MIN, ln, now_ms),
        OrderBody::VoidDev { dev, cut, .. } => (dev, false, cut),
        OrderBody::RestoreDev { dev } => (dev, true, 0),
        _ => return Ok(()),
    };
    // Invented devices are nobody's, and a staff key can name any number of them.
    let person = resolver::resolve(&device);
    if !state.members.contains_key(&person) && !store.removed_seen_has(server, &device)? {
        return Ok(());
    }
    let mut o = store.device_order(server, &device)?.unwrap_or_default();
    let (was, before) = (o.closed(), o.clone());
    let own = order.o.is_some();
    if lifts {
        o.lifts_ms = o.lifts_ms.max(order.at_ms);
        if own {
            o.owner_lifts_ms = o.owner_lifts_ms.max(order.at_ms);
        }
    } else {
        if order.at_ms > o.closes_ms {
            (o.closes_ms, o.cut_ms, o.by, o.strange) = (order.at_ms, cut, order.dev.clone(), !checked);
        }
        if own {
            o.owner_closes_ms = o.owner_closes_ms.max(order.at_ms);
        }
    }
    if o == before {
        return Ok(());
    }
    if was != o.closed() {
        o.noticed_ms = now_ms;
    }
    store.device_order_set(server, &device, &o)
}

/// What of the noted losses is still one, for `pool_losses_only`: the orders' ids, and the
/// names of the numbers behind them.
pub(crate) fn still(s: &Staff<'_>, wants: &[Want]) -> Result<(Vec<String>, Vec<String>), String> {
    let since = s.now_ms - ENDS_FOR;
    let numbers = s.numbers()?;
    let keep = |name: &str, at: i64| match name.strip_prefix("who:").and_then(|rest| rest.split_once(':')) {
        Some((master, left)) => !s.state.members.contains_key(master) && s.state.left_at(master).is_some_and(|at| at.to_string() == left) && at > since,
        None => !name.starts_with("many:") || at > since,
    };
    Ok((wants.iter().map(|w| w.id.clone()).collect(), numbers.into_iter().filter(|(name, (_, at))| keep(name, *at)).map(|(name, _)| name).collect()))
}

// ── orders nobody can explain ───────────────────────────────────────────────

/// A void of a device that its person's roster counts, for the Storage page of owner and
/// admins. Voids of devices that nobody counts hurt nobody and are not listed.
#[allow(dead_code)] // for U1's page
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Unexplained {
    pub device: String,
    pub person: String,
    pub at_ms: i64,
    /// The device that signed it, and whose it is as far as this app knows.
    pub by: String,
    pub by_person: Option<String>,
    /// With the owner's own signature: only he can undo it. Is it not his, somebody has his phone.
    pub by_owner: bool,
    /// Signed under a lock this app never held: `by` is nobody's proven name then.
    pub strange: bool,
}

#[allow(dead_code)] // for U1's page
pub(crate) fn unexplained(store: &MessageStore, state: &ServerState, now_ms: i64, synced_ms: i64) -> Result<Vec<Unexplained>, String> {
    let mut rosters = Rosters { store, read: HashMap::new() };
    let mut out = Vec::new();
    for (device, o) in store.device_orders(&state.server_id)? {
        let person = resolver::resolve(&device);
        // Until a member was asked this app may be the one that has not heard.
        let asked = crate::node::node_orders::mutant(15) || synced_ms > o.noticed_ms || now_ms - o.noticed_ms >= HOUR;
        if !o.closed() || !asked || !state.members.contains_key(&person) || rosters.counts(&person, &device) != Some(true) {
            continue;
        }
        let whose = Some(resolver::resolve(&o.by)).filter(|m| *m != o.by);
        out.push(Unexplained { person, at_ms: o.closes_ms, by_person: whose, by_owner: o.by_owner(), strange: o.strange, by: o.by, device });
    }
    out.sort_by(|a, b| (b.at_ms, &a.device).cmp(&(a.at_ms, &b.device)));
    Ok(out)
}

/// "Undo" on an [`Unexplained`]: the next look orders `restore` with a later date.
pub(crate) fn undo(store: &MessageStore, state: &ServerState, me: &str, device: &str, now_ms: i64) -> Result<(), &'static str> {
    let role = state.get_role(me);
    if member_right(state, me, 0).is_none() || !(matches!(role, MemberRole::Owner | MemberRole::Admin) || crate::node::node_orders::mutant(14)) {
        return Err("not_allowed");
    }
    let person = resolver::resolve(device);
    let mut o = store.device_order(&state.server_id, device).map_err(|_| "store")?.filter(DeviceOrder::closed).ok_or("no_order")?;
    if !state.members.contains_key(&person) || !node_offer::counted_for(store, &person, device) {
        return Err("no_order");
    }
    if o.by_owner() {
        if role != MemberRole::Owner {
            return Err("owner_only");
        }
        o.owner_lifts_ms = now_ms.max(o.closes_ms + 1);
    }
    o.lifts_ms = now_ms.max(o.closes_ms + 1);
    store.device_order_set(&state.server_id, device, &o).map_err(|_| "store")
}

/// Whether `dev` may be a staff device's name on a letter, as far as this app knows.
pub(crate) fn of_staff(store: &MessageStore, state: &ServerState, dev: &str) -> bool {
    let master = resolver::resolve(dev);
    member_right(state, &master, 0).is_some_and(|r| r.staff) && node_offer::counted_for(store, &master, dev)
}

/// Ids in `wants` that no listed box is known to have, those of `boxes` this app never asked
/// counted for the first `unasked` alone.
pub(crate) fn unheard(wants: &[Want], boxes: &[HashMap<String, bool>], unasked: usize) -> HashSet<String> {
    let open = |id: &str, place: usize| boxes.iter().any(|b| if b.is_empty() { place < unasked } else { b.get(id) != Some(&true) });
    wants.iter().enumerate().filter(|(i, w)| open(&w.id, *i)).map(|(_, w)| w.id.clone()).collect()
}
