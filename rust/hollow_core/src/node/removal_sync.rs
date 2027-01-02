//! How removal entries travel: packed live envelopes, and the ask and page by which two
//! devices bring their logs together. Which device is asked and when is decided here without
//! a clock or a network of its own, so silence and order are unit tests.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::time::{Duration, Instant};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;

use super::removal_judge::Verdict;
use super::removal_log::{self, ServerLog, Taken};
use super::removal_types::*;
use super::removal_wire::{Line, LineAsk, WireEntry, WireHead, WirePost};
use super::types::{HavenMessage, MessageEnvelope};
use crate::storage::messages::removal_log::LogRow;
use crate::storage::MessageStore;

/// Members whose answer makes our log caught up on a connection.
const ANSWERS: usize = 2;
/// A member that says nothing in this long is replaced.
const SILENT_AFTER: Duration = Duration::from_secs(if cfg!(test) { 3 } else { 10 });
/// A page that is still being checked after this long is given up.
const LANDING_MAX: Duration = Duration::from_secs(120);
/// Between two asks to one device, whatever wants them.
const ASK_GAP: Duration = Duration::from_secs(if cfg!(test) { 1 } else { 60 });
/// Between two asks a differing digest opens to one device.
const DIFFERS_GAP: Duration = Duration::from_secs(600);
/// Pages of one ask, far past any log: an answerer that never ends is left.
const MAX_PAGES: u32 = 2048;
/// Pages one device gets a minute.
const SERVED_PER_MINUTE: u32 = 60;
const SERVED_TRACKED: usize = 1024;

// -- Who may read what --

/// The channels one member may read the bodies of, taken from the state before the work goes
/// off the loop.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct Sight {
    channels: HashSet<String>,
    known: HashSet<String>,
    staff: bool,
}

impl Sight {
    pub(crate) fn of(state: &crate::crdt::server_state::ServerState, peer: &str) -> Self {
        let master = super::resolver::resolve(peer);
        let known: HashSet<String> = state.channels.keys().cloned().collect();
        let channels = known.iter().filter(|c| super::crypto_handler::channel_readable_by(state, &master, c)).cloned().collect();
        let staff = state.is_member(&master) && state.has_permission(&master, crate::crdt::operations::Permission::KICK_MEMBERS);
        Self { channels, known, staff }
    }

    #[cfg(test)]
    pub(crate) fn all_of<const N: usize>(channels: [&str; N]) -> Self {
        let channels: HashSet<String> = channels.map(String::from).into();
        Self { known: channels.clone(), channels, staff: false }
    }

    /// Of a deleted channel nobody can say any more who could see it: staff alone.
    pub(crate) fn sees(&self, channel: &str) -> bool {
        channel.is_empty() || self.channels.contains(channel) || (self.staff && !self.known.contains(channel))
    }
}

// -- Live --

/// `entries` in envelopes that still enter a relay ring: names stay out first, since members
/// ask for them by id, then the entries are split. What was written at once goes in one frame:
/// an older device that hears a frame twice asks its sender for every channel again.
pub(crate) fn envelopes(server: &str, cid: Option<&str>, entries: &[WireEntry]) -> Vec<MessageEnvelope> {
    let size = |e: &WireEntry| serde_json::to_string(e).map_or(usize::MAX, |s| s.len() + 1);
    let room = LIVE_ENVELOPE_BYTES - 512;
    let mut entries = entries.to_vec();
    if entries.iter().map(size).sum::<usize>() > room {
        entries.iter_mut().flat_map(|e| &mut e.posts).for_each(|p| p.beside = None);
    }
    let mut packs: Vec<(usize, Vec<WireEntry>)> = Vec::new();
    for entry in entries {
        let more = size(&entry);
        match packs.last_mut() {
            Some((bytes, pack)) if *bytes + more <= room && pack.len() < PAGE_ENTRIES => {
                *bytes += more;
                pack.push(entry);
            }
            _ => packs.push((more, vec![entry])),
        }
    }
    packs.into_iter().map(|(_, pack)| MessageEnvelope::RemovalEntries { sid: server.to_owned(), cid: cid.map(str::to_owned), entries: pack.into() }).collect()
}

/// The entry as it goes out. What the owner erased never goes along, should a name still lie
/// in the row.
pub(crate) fn wire_of(row: &LogRow, log: &ServerLog, sight: &Sight) -> WireEntry {
    let item = removal_log::hash_of(&row.entry_id).and_then(|id| log.item(&id).cloned());
    let mut posts = removal_log::posts_of(row);
    if let Some(Act::Remove { author, posts: named, .. }) = item.as_ref().and_then(|i| i.act()) {
        for (post, (mid, _)) in posts.iter_mut().zip(named) {
            if log.is_erased(author, mid) {
                post.beside = None;
            }
        }
    }
    let whole = WireEntry {
        head: B64.encode(&row.head), sig: B64.encode(&row.sig), dsig: B64.encode(&row.device_sig),
        body: row.body.as_ref().map(|b| B64.encode(b)), no_body: None, posts,
    };
    match &row.body {
        Some(_) if item.as_ref().is_some_and(|i| i.body.is_some() && sight.sees(i.channel())) => whole,
        _ => whole.withheld(),
    }
}

// -- Answering --

/// What an ask wants of us.
#[derive(Debug, Clone, Default)]
pub(crate) struct Asked {
    pub heads: Vec<Head>,
    pub line: Option<(Hash, u64)>,
    pub want: Vec<Hash>,
}

impl Asked {
    /// `None` = one odd head, chain or id, which the sender alone made: the ask is refused.
    pub(crate) fn read(heads: &[WireHead], line: Option<&LineAsk>, want: &[String]) -> Option<Self> {
        if heads.len() > MAX_WIRE_HEADS || want.len() > MAX_WANTED {
            return None;
        }
        Some(Self {
            heads: heads.iter().map(WireHead::head).collect::<Option<_>>()?,
            line: match line {
                None => None,
                Some(l) => Some((removal_log::hash_of(&l.chain)?, l.from)),
            },
            want: want.iter().map(|id| removal_log::hash_of(id)).collect::<Option<_>>()?,
        })
    }
}

/// One page for `asked`: the wanted entries, then what the asker's heads show it lacks, chain
/// by chain in order, so every page moves its heads on. Nothing that never left us.
pub(crate) fn answer(store: &MessageStore, server: &str, nonce: u64, asked: &Asked, sight: &Sight) -> Result<HavenMessage, String> {
    let log = removal_log::log_of(store, server)?;
    let unsent: HashSet<Hash> = store.removal_unsent(server).iter().filter_map(|id| removal_log::hash_of(id)).collect();
    let mut known: HashSet<Hash> = HashSet::new();
    for head in &asked.heads {
        let mut at = Some(head.hash);
        while let Some(item) = at.and_then(|id| log.item(&id)).filter(|i| i.chain == head.chain) {
            if !known.insert(item.id) {
                break;
            }
            at = (item.n > 1).then_some(item.prev);
        }
    }
    let last = |chain: &Hash| log.judged.ends.get(chain).map_or(u64::MAX, |e| e.end.head.n);
    let mut lacks: Vec<(Hash, u64, Hash)> =
        log.items.iter().filter(|i| !known.contains(&i.id) && !asked.want.contains(&i.id) && i.n <= last(&i.chain)).map(|i| (i.chain, i.n, i.id)).collect();
    // Those who can vouch first: what they name is then stored whole, however long it is.
    let mut rank: HashMap<Hash, u8> = HashMap::new();
    for item in &log.items {
        let top = rank.entry(item.chain).or_default();
        *top = item.rank.max(*top);
    }
    lacks.sort_unstable_by_key(|(chain, n, id)| (std::cmp::Reverse(rank.get(chain).copied()), *chain, *n, *id));
    let order = asked.want.iter().copied().filter(|id| log.item(id).is_some()).chain(lacks.into_iter().map(|(_, _, id)| id));
    let (mut entries, mut bytes, mut more): (Vec<WireEntry>, usize, bool) = (Vec::new(), 0, false);
    for id in order.filter(|id| !unsent.contains(id)) {
        let Some(row) = store.removal_row(&hex::encode(id))? else { continue };
        let entry = wire_of(&row, &log, sight);
        let size = serde_json::to_string(&entry).map_or(0, |s| s.len());
        if entries.len() == PAGE_ENTRIES || (!entries.is_empty() && bytes + size > PAGE_BYTES) {
            more = true;
            break;
        }
        bytes += size;
        entries.push(entry);
    }
    let line = asked.line.map(|(chain, from)| line_of(&log, chain, from));
    let heads = log.heads.iter().filter(|h| !unsent.contains(&h.hash)).take(MAX_WIRE_HEADS).map(WireHead::of).collect();
    Ok(HavenMessage::RemovalPage { server_id: server.to_owned(), nonce, entries: entries.into(), heads, line, more })
}

/// The hashes of `chain` from number `from` on, along the line that reaches furthest here.
fn line_of(log: &ServerLog, chain: Hash, from: u64) -> Line {
    let mut ids: BTreeMap<u64, Hash> = BTreeMap::new();
    let mut at = log.heads.iter().filter(|h| h.chain == chain).max_by_key(|h| (h.n, std::cmp::Reverse(h.hash))).and_then(|h| log.item(&h.hash));
    while let Some(item) = at.filter(|i| i.n >= from.max(1)) {
        ids.insert(item.n, item.id);
        at = log.item(&item.prev);
    }
    Line { chain: hex::encode(chain), from: from.max(1), hashes: ids.values().take(MAX_LINE_HASHES).map(hex::encode).collect() }
}

/// Pages each device got in the running minute.
#[derive(Default)]
pub(crate) struct Served(HashMap<String, (Instant, u32)>);

impl Served {
    pub(crate) fn allows(&mut self, device: &str, now: Instant) -> bool {
        if self.0.len() >= SERVED_TRACKED {
            self.0.retain(|_, (since, _)| now.duration_since(*since) < Duration::from_secs(60));
            if self.0.len() >= SERVED_TRACKED && !self.0.contains_key(device) {
                return false;
            }
        }
        let slot = self.0.entry(device.to_owned()).or_insert((now, 0));
        if now.duration_since(slot.0) >= Duration::from_secs(60) {
            *slot = (now, 0);
        }
        slot.1 += 1;
        slot.1 <= SERVED_PER_MINUTE
    }
}

// -- Asking --

/// A device that can answer: an online member's, with a log (its `rl` came).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Peer {
    pub device: String,
    pub master: String,
}

#[derive(Debug, Clone)]
struct Open {
    device: String,
    master: String,
    nonce: u64,
    sent: Instant,
    pages: u32,
    /// Its page is here and being checked.
    landing: bool,
}

/// Why an entry's body is not here, by what each answerer said.
#[derive(Debug, Default, Clone)]
struct NoBodyYet {
    /// Masters who hold it and say we may not see its channel.
    hidden: bool,
    /// Masters who do not hold it themselves.
    missing: BTreeSet<String>,
}

#[derive(Debug, Default)]
struct Asking {
    /// Begun on this connection.
    connected: bool,
    /// Until [`ANSWERS`] members answered.
    open: bool,
    answered: BTreeSet<String>,
    silent: BTreeSet<String>,
    now: Option<Open>,
    /// Devices whose digest differs, still to be asked.
    due: BTreeSet<String>,
    /// Chains left out of this connection's further asks: the next entry is refused here or
    /// its writer's places are full. Named with the answerer's own head, which asks for none.
    left_out: HashSet<Hash>,
    /// Foreign heads per chain as the last page named them.
    theirs: Vec<Head>,
    /// Entries wanted by id next.
    want: BTreeSet<Hash>,
    bodies: HashMap<Hash, NoBodyYet>,
}

#[derive(Default)]
pub(crate) struct LogAsks {
    servers: HashMap<String, Asking>,
    /// (server, device) -> its newest digest. A device without one has no log and gets no ask.
    digests: HashMap<(String, String), String>,
    asked_at: HashMap<(String, String), Instant>,
}

impl LogAsks {
    /// A fresh connection: everything is asked again, what was learned of bodies stays.
    pub(crate) fn connected(&mut self, server: &str) {
        let slot = self.servers.entry(server.to_owned()).or_default();
        *slot = Asking { connected: true, open: true, bodies: std::mem::take(&mut slot.bodies), want: std::mem::take(&mut slot.want), ..Asking::default() };
    }

    pub(crate) fn lost(&mut self) {
        self.servers.values_mut().for_each(|a| (a.connected, a.open, a.now) = (false, false, None));
        self.digests.clear();
    }

    pub(crate) fn is_connected(&self, server: &str) -> bool {
        self.servers.get(server).is_some_and(|a| a.connected)
    }

    /// Our own access changed: a body somebody called hidden may be ours now.
    pub(crate) fn access_changed(&mut self, server: &str) {
        if let Some(slot) = self.servers.get_mut(server) {
            slot.bodies.values_mut().for_each(|b| *b = NoBodyYet::default());
            slot.due.extend(self.digests.keys().filter(|(s, _)| s == server).map(|(_, d)| d.clone()));
            slot.silent.clear();
        }
    }

    /// `rl` of a sync message, `ours` = our digest now.
    pub(crate) fn heard_digest(&mut self, server: &str, peer: &Peer, rl: Option<&str>, ours: &str, now: Instant) {
        let key = (server.to_owned(), peer.device.clone());
        // Asks for rosters alone carry none, so its absence takes back nothing said before.
        let Some(rl) = rl else { return };
        self.digests.insert(key.clone(), rl.to_owned());
        let Some(slot) = self.servers.get_mut(server) else { return };
        if rl == ours {
            // Equal logs: nothing to ask, and that is an answer.
            slot.answered.insert(peer.master.clone());
            slot.due.remove(&peer.device);
        } else if self.asked_at.get(&key).is_none_or(|at| now.duration_since(*at) >= DIFFERS_GAP) {
            slot.due.insert(peer.device.clone());
        }
    }

    /// A page or a door met an entry we do not hold.
    pub(crate) fn wanted_from(&mut self, server: &str, device: &str) {
        if self.digests.contains_key(&(server.to_owned(), device.to_owned())) {
            self.servers.entry(server.to_owned()).or_default().due.insert(device.to_owned());
        }
    }

    #[cfg(test)]
    pub(crate) fn has_log(&self, server: &str, device: &str) -> bool {
        self.digests.contains_key(&(server.to_owned(), device.to_owned()))
    }

    /// Whether as many members answered as `others` can: a server of two has one.
    pub(crate) fn caught_up(&self, server: &str, others: usize) -> bool {
        self.servers.get(server).is_some_and(|a| a.now.is_none() && a.answered.len() >= ANSWERS.min(others.max(1)))
    }

    /// The next ask of `server`, if one is due: (device, message).
    pub(crate) fn next(&mut self, server: &str, log: &ServerLog, online: &[Peer], others: usize, now: Instant) -> Option<(String, HavenMessage)> {
        let (digests, asked_at) = (&self.digests, &self.asked_at);
        let rested = |p: &&Peer| asked_at.get(&(server.to_owned(), p.device.clone())).is_none_or(|at| now.duration_since(*at) >= ASK_GAP);
        let slot = self.servers.get_mut(server)?;
        if let Some(open) = slot.now.as_ref() {
            let here = online.iter().any(|p| p.device == open.device);
            if now.duration_since(open.sent) < if open.landing { LANDING_MAX } else if here { SILENT_AFTER } else { Duration::ZERO } {
                return None;
            }
            slot.silent.insert(open.device.clone());
            slot.now = None;
        }
        if slot.answered.len() >= ANSWERS.min(others.max(1)) {
            slot.open = false;
        }
        let can = |p: &&Peer| digests.contains_key(&(server.to_owned(), p.device.clone()));
        let fresh = |p: &&Peer| !slot.silent.contains(&p.device) && !slot.answered.contains(&p.master);
        let by_due = online.iter().filter(can).find(|p| slot.due.contains(&p.device) && rested(p));
        let peer = by_due.or_else(|| online.iter().filter(can).find(|p| slot.open && fresh(p)))?.clone();
        slot.due.remove(&peer.device);
        self.asked_at.insert((server.to_owned(), peer.device.clone()), now);
        slot.theirs.clear();
        slot.now = Some(Open { device: peer.device.clone(), master: peer.master, nonce: 0, sent: now, pages: 0, landing: false });
        slot.ask(server, log, now)
    }

    /// Whether `nonce` from `device` answers our ask. One page an ask: the next one under the
    /// same nonce is refused, and the ask waits for [`Self::landed`].
    pub(crate) fn take_answer(&mut self, server: &str, device: &str, nonce: u64) -> bool {
        let open = self.servers.get_mut(server).and_then(|a| a.now.as_mut()).filter(|o| !o.landing && o.device == device && o.nonce == nonce);
        open.map(|o| o.landing = true).is_some()
    }

    /// The answer to our ask was none: the next member is asked.
    pub(crate) fn give_up(&mut self, server: &str) {
        if let Some(slot) = self.servers.get_mut(server)
            && let Some(open) = slot.now.take()
        {
            slot.silent.insert(open.device);
        }
    }

    /// A page of our ask was taken in. Returns what to send next to the same device.
    pub(crate) fn landed(&mut self, server: &str, log: &ServerLog, page: &Page, taken: &Taken, now: Instant) -> Option<(String, HavenMessage)> {
        let slot = self.servers.get_mut(server)?;
        let open = slot.now.clone()?;
        slot.theirs = page.heads.clone();
        slot.note_bodies(log, page, &open.master);
        // What did not stay: refused, or past its writer's places.
        let gone = page.ids.iter().filter(|(id, _)| log.item(id).is_none()).map(|(_, chain)| *chain);
        slot.left_out.extend(gone.chain(taken.refused.iter().copied()));
        let moved = !taken.new.is_empty() || !taken.filled.is_empty();
        let stuck: Vec<Hash> = if page.more && !moved { page.ids.iter().map(|(_, chain)| *chain).collect() } else { Vec::new() };
        slot.left_out.extend(stuck);
        let whole = !page.more && slot.want.is_empty();
        if whole || open.pages >= MAX_PAGES {
            slot.now = None;
            // An answer with elements nobody could read is not the whole log.
            if page.odd == 0 {
                slot.answered.insert(open.master);
            } else {
                hollow_log!("[HOLLOW-REMOVAL] {} odd elements in the log page of {}", page.odd, open.device);
                slot.silent.insert(open.device);
            }
            return None;
        }
        slot.ask(server, log, now)
    }

    /// Bodies `device`'s owner may still have, and names a live envelope left out.
    pub(crate) fn want(&mut self, server: &str, ids: impl IntoIterator<Item = Hash>) {
        self.servers.entry(server.to_owned()).or_default().want.extend(ids);
    }
}

impl Asking {
    fn ask(&mut self, server: &str, log: &ServerLog, now: Instant) -> Option<(String, HavenMessage)> {
        let open = self.now.as_mut()?;
        (open.nonce, open.sent, open.pages, open.landing) = (super::roster_check::random_u64(), now, open.pages + 1, false);
        let mut want: Vec<Hash> = std::mem::take(&mut self.want).into_iter().collect();
        let rest = want.split_off(want.len().min(MAX_WANTED));
        self.want.extend(rest);
        if open.pages == 1 {
            let bodiless = log.items.iter().filter(|i| i.body.is_none() && log.judged.of(&i.id) != Verdict::Never).map(|i| i.id);
            let bodies = &self.bodies;
            let worth = |id: &Hash| bodies.get(id).is_none_or(|b| !b.hidden && !b.missing.contains(&open.master));
            want.extend(bodiless.filter(worth).take(MAX_WANTED - want.len()));
            want.dedup();
        }
        // A chain left out is claimed with the answerer's own heads: no heads at all would
        // ask for the whole of it.
        let theirs = self.theirs.iter().filter(|h| self.left_out.contains(&h.chain));
        let heads: Vec<WireHead> = log.heads.iter().filter(|h| h.n > 0).chain(theirs).take(MAX_WIRE_HEADS).map(WireHead::of).collect();
        let msg = HavenMessage::RemovalAsk {
            server_id: server.to_owned(), nonce: open.nonce, heads,
            // Our heads name every end of a fork, so an answer brings what we lack of it without
            // the hashes of its line. A later build may ask for those.
            line: None, want: want.iter().map(hex::encode).collect(),
        };
        Some((open.device.clone(), msg))
    }

    fn note_bodies(&mut self, log: &ServerLog, page: &Page, master: &str) {
        for (id, why) in &page.withheld {
            if log.item(id).is_some_and(|i| i.body.is_none()) {
                let slot = self.bodies.entry(*id).or_default();
                match why {
                    Some(super::removal_wire::NoBody::Hidden) => slot.hidden = true,
                    _ => {
                        slot.missing.insert(master.to_owned());
                    }
                }
            }
        }
        self.bodies.retain(|id, _| log.item(id).is_some_and(|i| i.body.is_none()));
    }
}

/// What a page said, besides the entries themselves.
#[derive(Debug, Clone, Default)]
pub(crate) struct Page {
    pub heads: Vec<Head>,
    pub more: bool,
    pub odd: usize,
    /// Each entry with its chain.
    pub ids: Vec<(Hash, Hash)>,
    pub withheld: Vec<(Hash, Option<super::removal_wire::NoBody>)>,
}

impl Page {
    /// `None` = an odd head or hash, which the sender alone made: the page is refused.
    pub(crate) fn read(entries: &[WireEntry], odd: usize, heads: &[WireHead], line: Option<&Line>, more: bool) -> Option<Self> {
        if heads.len() > MAX_WIRE_HEADS || line.is_some_and(|l| l.hashes.len() > MAX_LINE_HASHES) {
            return None;
        }
        let mut page = Self { heads: heads.iter().map(WireHead::head).collect::<Option<_>>()?, more, odd, ..Self::default() };
        if line.is_some_and(|l| l.hashes.iter().any(|h| removal_log::hash_of(h).is_none())) {
            return None;
        }
        for entry in entries {
            let Some(head) = removal_log::peek_head(entry) else {
                page.odd += 1;
                continue;
            };
            let id = head.id();
            page.ids.push((id, head.chain));
            if entry.body.is_none() {
                page.withheld.push((id, entry.no_body));
            }
        }
        Some(page)
    }
}

/// Ids of entries whose file has lost its name on the way, to be asked for.
pub(crate) fn lacks_names(log: &ServerLog, store: &MessageStore, ids: &[Hash]) -> Vec<Hash> {
    let lacks = |id: &&Hash| {
        let Some(Act::Remove { author, posts, .. }) = log.item(id).and_then(|i| i.act()) else { return false };
        let Ok(Some(row)) = store.removal_row(&hex::encode(id)) else { return false };
        removal_log::posts_of(&row).iter().zip(posts).any(|(p, (mid, _)): (&WirePost, _)| {
            p.beside.is_none() && !log.is_erased(author, mid) && p.ev.as_deref().and_then(removal_log::block_of).is_some_and(|e| e.name_value().is_some())
        })
    };
    ids.iter().filter(lacks).copied().collect()
}

#[cfg(test)]
#[path = "removal_sync_tests.rs"]
mod tests;
