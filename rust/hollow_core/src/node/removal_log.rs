//! The removal log of a server on this device: entries checked, stored, judged
//! (`removal_judge`) and carried out through the eraser, and the questions the pages, doors
//! and storage boxes ask of it. It is no part of the server state, so checkpoints, cleared
//! history and size limits never touch it.
//!
//! Each database has its logs in memory, read from the signed bytes once per start. What
//! counts is published there BEFORE the eraser is called, since the eraser asks back whether
//! another entry still covers a post; after a crash the stored state repeats the step.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::{Arc, LazyLock, Mutex, MutexGuard};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;

use super::removal_judge::{self as judge, Facts, Item, Judged, Returned, Settled, Verdict, Wait};
use super::removal_seam::{EntryId, Eraser, FileSaid, Held, PostAt, RemovalLog, Target};
use super::removal_types::*;
use super::removal_wire::{Beside, WireEntry, WirePost};
use crate::storage::messages::removal_log::{LogRow, ResetRow};
use crate::storage::MessageStore;

/// One server's log as last settled.
#[derive(Default)]
pub(crate) struct ServerLog {
    pub items: Vec<Item>,
    pub judged: Judged,
    pub returned: HashMap<Hash, Returned>,
    pub heads: Vec<Head>,
    pub owner_heads: Vec<Head>,
    pub digest: String,
    at: HashMap<Hash, usize>,
    /// Entries that name a post, or a whole person.
    by_post: HashMap<String, Vec<usize>>,
    by_person: HashMap<String, Vec<usize>>,
    /// (author, post) to the date of the owner's erase.
    erased: HashMap<(String, String), i64>,
}

impl ServerLog {
    fn of(server: &str, items: Vec<Item>, judged: Judged, owner: Option<&str>) -> Self {
        let mut log = Self { returned: judge::returned(&items), heads: judge::heads(&items, &judged), owner_heads: judge::owner_heads(&items, &judged, owner), ..Self::default() };
        log.digest = log_digest(server, &log.heads);
        for (i, item) in items.iter().enumerate() {
            log.at.insert(item.id, i);
            match item.act() {
                Some(Act::Remove { posts, .. }) => posts.iter().for_each(|(mid, _)| log.by_post.entry(mid.clone()).or_default().push(i)),
                Some(Act::RemovePerson { person, .. }) => log.by_person.entry(person.clone()).or_default().push(i),
                Some(Act::EraseText { author, mids }) if item.settled.applied() => {
                    for mid in mids {
                        let at = log.erased.entry((author.clone(), mid.clone())).or_insert(item.at);
                        *at = item.at.min(*at);
                    }
                }
                _ => {}
            }
        }
        (log.items, log.judged) = (items, judged);
        log
    }

    pub(crate) fn item(&self, id: &Hash) -> Option<&Item> {
        self.at.get(id).and_then(|i| self.items.get(*i))
    }

    pub(crate) fn is_erased(&self, author: &str, mid: &str) -> bool {
        self.erased_at(author, mid).is_some()
    }

    /// When the owner erased the words of this post.
    pub(crate) fn erased_at(&self, author: &str, mid: &str) -> Option<i64> {
        self.erased.get(&(author.to_owned(), mid.to_owned())).copied()
    }

    fn names(item: &Item, post: &PostAt) -> bool {
        match item.act() {
            Some(Act::Remove { author, posts, .. }) => author == post.author && item.channel() == post.channel && posts.iter().any(|(mid, _)| mid == post.mid),
            Some(Act::RemovePerson { person, from, through, .. }) => person == post.author && (*from..=*through).contains(&post.ts),
            _ => false,
        }
    }

    fn is_back(&self, id: &Hash, mid: &str) -> bool {
        self.returned.get(id).is_some_and(|r| r.has(mid))
    }

    fn covers(&self, post: &PostAt) -> Option<EntryId> {
        let named = [self.by_post.get(post.mid), self.by_person.get(post.author)];
        named.into_iter().flatten().flatten().filter_map(|i| self.items.get(*i)).find(|i| i.settled.applied() && Self::names(i, post) && !self.is_back(&i.id, post.mid)).map(|i| i.id)
    }

    fn holds(&self, id: &Hash, post: &PostAt) -> Held {
        let Some(item) = self.item(id).filter(|i| i.body.is_some()) else { return Held::Unknown };
        if !Self::names(item, post) || self.is_back(id, post.mid) {
            return Held::Refused;
        }
        if item.settled.applied() {
            return Held::Counts;
        }
        if self.judged.of(id) == Verdict::Never { Held::Refused } else { Held::Waits }
    }
}

/// What one database knows while the process runs.
#[derive(Default)]
struct Logs {
    servers: HashMap<String, Arc<ServerLog>>,
    /// Servers whose log two members answered for on this connection.
    caught_up: HashSet<String>,
    /// (server, device) whose log a page or a door wants asked for.
    wanted: Vec<(String, String)>,
}

static LOGS: LazyLock<Mutex<HashMap<String, Logs>>> = LazyLock::new(Mutex::default);

fn logs() -> MutexGuard<'static, HashMap<String, Logs>> {
    LOGS.lock().unwrap_or_else(|e| e.into_inner())
}

/// Devices one process notes for a log ask between two looks of the node.
const MAX_WANTED_ASKS: usize = 256;

/// Drops what memory holds of this database: at a node's start, and at the start of every push
/// fetch, whose process may outlive what the app wrote since.
pub(crate) fn forget(store: &MessageStore) {
    logs().remove(&store.file());
}

/// The log of `server`, read from the database the first time.
pub(crate) fn log_of(store: &MessageStore, server: &str) -> Result<Arc<ServerLog>, String> {
    let file = store.file();
    if let Some(log) = logs().get(&file).and_then(|l| l.servers.get(server)) {
        return Ok(log.clone());
    }
    let items = load(store, server)?;
    // Without the server's state only the structure is judged; the node settles it next.
    let judged = judge::judge(&items, &Facts::default());
    let log = Arc::new(ServerLog::of(server, items, judged, None));
    Ok(logs().entry(file).or_default().servers.entry(server.to_owned()).or_insert(log).clone())
}

fn publish(store: &MessageStore, server: &str, log: ServerLog) -> Arc<ServerLog> {
    let log = Arc::new(log);
    logs().entry(store.file()).or_default().servers.insert(server.to_owned(), log.clone());
    log
}

/// Reads the log of `server` from the database again.
pub(crate) fn reread(store: &MessageStore, server: &str) {
    if let Some(l) = logs().get_mut(&store.file()) {
        l.servers.remove(server);
    }
}

pub(crate) fn set_caught_up(store: &MessageStore, server: &str, yes: bool) {
    let mut all = logs();
    let slot = &mut all.entry(store.file()).or_default().caught_up;
    if yes {
        slot.insert(server.to_owned());
    } else {
        slot.remove(server);
    }
}

pub(crate) fn lose_connection(store: &MessageStore) {
    if let Some(slot) = logs().get_mut(&store.file()) {
        slot.caught_up.clear();
    }
}

pub(crate) fn take_wanted(store: &MessageStore) -> Vec<(String, String)> {
    logs().get_mut(&store.file()).map(|l| std::mem::take(&mut l.wanted)).unwrap_or_default()
}

/// The digest our sync messages carry. `None` only when the log cannot be read: it then says
/// what a build without one says, and nobody asks us.
pub(crate) fn wire_digest(db_path: &str, db_passphrase: &str, server: &str) -> Option<String> {
    #[cfg(test)]
    if old_build::is(db_path) {
        return None;
    }
    let store = MessageStore::lease(db_path, db_passphrase).ok()?;
    log_of(&store, server).ok().map(|log| log.digest.clone())
}

/// Nodes of a test that behave as a build without a log: no digest, no answer, no entry kept.
#[cfg(test)]
pub(crate) mod old_build {
    use std::collections::HashMap;
    use std::sync::{LazyLock, Mutex};

    static OLD: LazyLock<Mutex<HashMap<String, usize>>> = LazyLock::new(Mutex::default);

    pub(crate) fn set(db_path: &str) {
        OLD.lock().unwrap().insert(db_path.to_owned(), 0);
    }
    /// The node is updated.
    pub(crate) fn unset(db_path: &str) {
        OLD.lock().unwrap().remove(db_path);
    }
    pub(crate) fn is(db_path: &str) -> bool {
        OLD.lock().unwrap().contains_key(db_path)
    }
    /// A log ask that reached such a node: counted, and dropped as its parser would.
    pub(crate) fn note_ask(db_path: &str) {
        if let Some(n) = OLD.lock().unwrap().get_mut(db_path) {
            *n += 1;
        }
    }
    pub(crate) fn asked(db_path: &str) -> usize {
        OLD.lock().unwrap().get(db_path).copied().unwrap_or_default()
    }
}

pub(crate) fn hash_of(hex: &str) -> Option<Hash> {
    hex::decode(hex).ok()?.try_into().ok()
}

/// Stored bytes passed every check when they came, so no signature is verified again; an
/// entry this build could not read then is judged with what it reads now.
fn load(store: &MessageStore, server: &str) -> Result<Vec<Item>, String> {
    let rows = store.removal_rows(server)?;
    Ok(rows.iter().filter_map(|row| item_of(row).inspect_err(|why| hollow_log!("[HOLLOW-REMOVAL] Stored entry {} cannot be read: {why}", row.entry_id)).ok()).collect())
}

fn item_of(row: &LogRow) -> Result<Item, &'static str> {
    let head = Signed::decode(&row.head).map_err(|m| m.0)?;
    let id = head.id();
    let settled = Settled::of(row.state);
    // A kind or a rule this build refuses and an older one could not read: it keeps its place.
    let body = row.body.as_deref().and_then(|b| Body::decode(b, &head.server, head.kind, head.readable()).ok());
    let began_ms = row.counts_mark.or((settled == Settled::Passed).then_some(row.arrived_ms));
    Ok(Item {
        id, by: head.by, device: head.device, rank: head.rank, chain: head.chain, n: head.n, prev: head.prev, at: head.at,
        body, arrived_ms: row.arrived_ms, settled, began_ms,
    })
}

// -- Taking entries in --

/// Who we are in this server, for what we store of an entry.
pub(crate) struct Ours<'a> {
    pub master: &'a str,
    pub device: &'a str,
    /// Whether we can see a channel: its bodies are kept only then.
    pub sees: &'a dyn Fn(&str) -> bool,
}

#[derive(Debug, Default, PartialEq, Eq)]
pub(crate) struct Taken {
    pub new: Vec<Hash>,
    /// Entries held before that gained a body, evidence or an imprint.
    pub filled: Vec<Hash>,
    /// Chains an entry of which was refused.
    pub refused: HashSet<Hash>,
    /// Elements that could not be read at all.
    pub odd: usize,
}

/// Checks and stores what another device handed us, or what we wrote ourselves. Signatures are
/// checked only for what is new here, off the event loop.
pub(crate) fn take_in(store: &MessageStore, server: &str, entries: &[WireEntry], facts: &Facts, ours: &Ours) -> Result<Taken, String> {
    let log = log_of(store, server)?;
    let (mut taken, mut added, mut filled) = (Taken::default(), Vec::new(), Vec::new());
    for wire in entries {
        let Some(head) = peek_head(wire) else {
            taken.odd += 1;
            continue;
        };
        let id = head.id();
        let hex = hex::encode(id);
        if taken.new.contains(&id) {
            continue;
        }
        let held = log.item(&id).map(|_| store.removal_row(&hex)).transpose()?.flatten();
        if held.as_ref().is_some_and(|row| !brings_news(wire, row)) {
            continue;
        }
        let row = match check(wire, server, facts, &log, ours) {
            Ok(row) => row,
            Err(why) => {
                hollow_log!("[HOLLOW-SECURITY] Refused a removal entry {} of {server}: {why}", &hex[..16]);
                taken.refused.insert(head.chain);
                continue;
            }
        };
        match held {
            Some(held) => {
                if let Some(merged) = merge(&held, &row) {
                    taken.filled.push(id);
                    filled.push(merged);
                }
            }
            None => {
                // A number of our own chain we never wrote: this database is an older copy, and
                // going on under that chain would use numbers twice.
                let ours_alone = row.by == ours.master && row.device == ours.device && !store.removal_unsent(server).contains(&hex);
                if ours_alone && store.removal_own_chain(server).as_deref() == Some(row.chain.as_str()) {
                    store.set_removal_own_chain(server, None)?;
                }
                taken.new.push(id);
                added.push(row);
            }
        }
    }
    if added.is_empty() && filled.is_empty() {
        return Ok(taken);
    }
    store.removal_store(&added, &filled)?;
    let mut items = log.items.clone();
    for row in &filled {
        if let (Some(slot), Ok(item)) = (items.iter_mut().find(|i| hex::encode(i.id) == row.entry_id), item_of(row)) {
            slot.body = item.body;
        }
    }
    items.extend(added.iter().filter_map(|r| item_of(r).ok()));
    let judged = judge::judge(&items, facts);
    publish(store, server, ServerLog::of(server, items, judged, facts.owner.as_deref()));
    Ok(taken)
}

/// The head alone, bounded before it is decoded.
pub(super) fn peek_head(wire: &WireEntry) -> Option<Signed> {
    if wire.head.len() > MAX_ENTRY_BYTES {
        return None;
    }
    Signed::decode(&B64.decode(&wire.head).ok()?).ok()
}

/// Whether a copy of a held entry could add anything to it.
fn brings_news(wire: &WireEntry, held: &LogRow) -> bool {
    if held.body.is_none() {
        return wire.body.is_some();
    }
    let posts = posts_of(held);
    wire.posts.iter().enumerate().any(|(i, p)| match posts.get(i) {
        None => *p != WirePost::default(),
        Some(have) => (have.ev.is_none() && p.ev.is_some()) || (have.im.is_none() && p.im.is_some()) || (p.beside.is_some() && p.beside != have.beside),
    })
}

pub(super) fn posts_of(row: &LogRow) -> Vec<WirePost> {
    row.posts.as_deref().and_then(|json| serde_json::from_str(json).ok()).unwrap_or_default()
}

fn numbers_fit(head: &Signed, body: Option<&Body>) -> bool {
    // SQLite counts in i64, a number on the wire goes to u64.
    let fits = |n: u64| i64::try_from(n).is_ok();
    fits(head.n)
        && match body.map(|b| &b.act) {
            Some(Act::Confirm { heads }) => heads.iter().all(|h| fits(h.n)),
            Some(Act::End { chains, .. }) => chains.iter().all(|c| fits(c.head.n)),
            _ => true,
        }
}

fn check(wire: &WireEntry, server: &str, facts: &Facts, log: &ServerLog, ours: &Ours) -> Result<LogRow, &'static str> {
    let entry = wire.read(server).map_err(|m| m.0)?;
    if !facts.known.contains(&entry.head.by) && !log.judged.named.contains_key(&entry.head.chain) {
        return Err("its writer was never a member");
    }
    if !numbers_fit(&entry.head, entry.body.as_ref()) {
        return Err("a number past what this build counts");
    }
    if !entry.dates_fit(facts.now_ms) {
        return Err("a date too far ahead");
    }
    if entry.head.rank == judge::OWNER_RANK && facts.owner.as_deref() != Some(entry.head.by.as_str()) {
        return Err("the owner's rank from somebody else");
    }
    if log.judged.ends.get(&entry.head.chain).is_some_and(|held| entry.head.n > held.end.head.n && entry.head.rank < held.rank) {
        return Err("it stands behind the end of its chain");
    }
    if !entry.head.ext.is_empty() && entry.head.readable() {
        hollow_log!("[HOLLOW-REMOVAL] Entry {} carries a remark of a newer version", hex::encode(&entry.id[..8]));
    }
    // Who cannot see the channel keeps the head, also when somebody handed out too much.
    let body = entry.body.as_ref().filter(|b| b.channel.is_empty() || (ours.sees)(&b.channel));
    let posts = body.map(|b| kept_posts(wire, server, b, &entry.evidence, log)).filter(|p| !p.is_empty());
    let raw = |s: &str| B64.decode(s).map_err(|_| "an entry that is not base64");
    Ok(LogRow {
        entry_id: hex::encode(entry.id), server: server.to_owned(), by: entry.head.by.clone(), device: entry.head.device.clone(), rank: entry.head.rank,
        chain: hex::encode(entry.head.chain), n: entry.head.n, at_ms: entry.head.at, kind: entry.head.kind,
        head: raw(&wire.head)?, sig: raw(&wire.sig)?, device_sig: raw(&wire.dsig)?,
        body: body.and(wire.body.as_deref()).map(raw).transpose()?,
        posts: posts.and_then(|p| serde_json::to_string(&p).ok()),
        arrived_ms: facts.now_ms, state: 0, counts_mark: None,
    })
}

/// What is kept beside the signed body: checked evidence, and of the unsigned rest only what
/// that evidence proves. For an unread act nothing could check it, so only the blocks stay.
fn kept_posts(wire: &WireEntry, server: &str, body: &Body, evidence: &[Option<Evidence>], log: &ServerLog) -> Vec<WirePost> {
    let Act::Remove { author, posts, .. } = &body.act else {
        return wire.posts.iter().map(|p| WirePost { ev: p.ev.clone(), ..WirePost::default() }).collect();
    };
    wire.posts
        .iter()
        .enumerate()
        .map(|(i, p)| {
            let Some(staff) = evidence.get(i).and_then(Option::as_ref) else { return WirePost::default() };
            let im = p.im.clone().filter(|im| block_of(im).is_some_and(|b| b.completes(staff, server, &body.channel, author)));
            let added = im.as_deref().and_then(block_of);
            let erased = posts.get(i).is_some_and(|(mid, _)| log.is_erased(author, mid));
            let beside = p.beside.clone().filter(|b| !erased && (added.as_ref().is_some_and(|a| b.fits(author, a)) || b.fits(author, staff)));
            WirePost { ev: p.ev.clone(), beside, im }
        })
        .collect()
}

/// What lies beside a stored entry, in the order of its posts.
pub(crate) fn stored_posts(store: &MessageStore, entry: &Hash) -> Result<Vec<WirePost>, String> {
    Ok(store.removal_row(&hex::encode(entry))?.map(|row| posts_of(&row)).unwrap_or_default())
}

/// Whether the imprint in `block` proves the post as its author's. Its signatures were
/// checked when it came; whether the device that signed may speak for the author is asked
/// each time, since his roster can have removed it meanwhile.
pub(crate) fn author_signed(gate: &crate::crdt::verdict::PostGate, author: &str, block: &Evidence) -> bool {
    block.imprint.as_ref().is_some_and(|im| gate.allows(&super::resolver::resolve(author), Some(&im.device), im.edited_at.unwrap_or(block.post.ts)))
}

/// Takes out of `entries` the added imprints whose device does not count for the author.
/// The first valid one stays for good, so the author could otherwise fill the place with a
/// worthless one and never be proven.
pub(crate) fn drop_uncounted(entries: &mut [WireEntry], gate: &crate::crdt::verdict::PostGate) {
    for entry in entries.iter_mut().filter(|e| e.posts.iter().any(|p| p.im.is_some())) {
        let author = (|| {
            let head = peek_head(entry)?;
            let body = entry.body.as_ref().filter(|b| b.len() <= MAX_ENTRY_BYTES.div_ceil(3) * 4)?;
            match Body::decode(&B64.decode(body).ok()?, &head.server, head.kind, head.readable()).ok()?.act {
                Act::Remove { author, .. } => Some(author),
                _ => None,
            }
        })();
        for post in &mut entry.posts {
            let counts = post.im.as_deref().and_then(block_of).zip(author.as_deref()).is_some_and(|(block, author)| author_signed(gate, author, &block));
            if !counts {
                post.im = None;
            }
        }
    }
}

/// An evidence block from base64, bounded before it is decoded.
pub(crate) fn block_of(b64: &str) -> Option<Evidence> {
    if b64.len() > MAX_ENTRY_BYTES.div_ceil(3) * 4 {
        return None;
    }
    Evidence::decode(&B64.decode(b64).ok()?).ok()
}

/// `held` with what `new` adds, `None` when it adds nothing. Both are checked; the first valid
/// imprint stays, and the name that fits it stands before one only the staff member vouches for.
fn merge(held: &LogRow, new: &LogRow) -> Option<LogRow> {
    let (have, more) = (posts_of(held), posts_of(new));
    let author = new.body.as_deref().and_then(|b| Signed::decode(&held.head).ok().and_then(|h| Body::decode(b, &held.server, h.kind, h.readable()).ok())).and_then(|b| match b.act {
        Act::Remove { author, .. } => Some(author),
        _ => None,
    });
    let mut posts = Vec::new();
    for i in 0..have.len().max(more.len()) {
        let (a, b) = (have.get(i).cloned().unwrap_or_default(), more.get(i).cloned().unwrap_or_default());
        let im = a.im.or(b.im);
        let added = im.as_deref().and_then(block_of);
        let authors_own = |beside: &Option<Beside>| match (beside, &added, &author) {
            (Some(beside), Some(added), Some(author)) => beside.fits(author, added),
            _ => false,
        };
        let beside = if a.beside.is_none() || (!authors_own(&a.beside) && authors_own(&b.beside)) { b.beside.or(a.beside) } else { a.beside };
        posts.push(WirePost { ev: a.ev.or(b.ev), beside, im });
    }
    let posts = (!posts.is_empty()).then(|| serde_json::to_string(&posts).unwrap_or_default());
    let merged = LogRow { body: held.body.clone().or(new.body.clone()), posts, ..held.clone() };
    (merged != *held).then_some(merged)
}

// -- Carrying out --

/// What settling changed, for events and notices.
#[derive(Debug, Default, PartialEq, Eq)]
pub(crate) struct Outcome {
    pub began: Vec<Hash>,
    pub ended: Vec<Hash>,
    /// The eraser could not finish: settle again soon.
    pub again: bool,
}

/// Judges the log anew and carries out what changed through `eraser`.
pub(crate) fn settle(store: &MessageStore, server: &str, facts: &Facts, eraser: &dyn Eraser) -> Result<Outcome, String> {
    let old = log_of(store, server)?;
    if old.items.is_empty() {
        return Ok(Outcome::default());
    }
    let owner = facts.owner.as_deref();
    let judged = judge::judge(&old.items, facts);
    let mut out = Outcome::default();
    let mut mark = store.removal_last_mark(server)?;
    let mut items = old.items.clone();
    for item in &mut items {
        let next = judge::settle(item.settled, judged.of(&item.id), facts.caught_up);
        match (item.settled.applied(), next.applied()) {
            (false, true) => {
                mark = facts.now_ms.max(mark + 1);
                item.began_ms = Some(mark);
                out.began.push(item.id);
            }
            (true, false) => {
                item.began_ms = None;
                out.ended.push(item.id);
            }
            _ => {}
        }
        if next == Settled::Passed && item.settled != Settled::Passed {
            item.began_ms = Some(facts.now_ms);
        }
        item.settled = next;
    }
    let surplus = judge::surplus(&items, &judged, facts);
    let gone: HashSet<Hash> = surplus.drop.into_iter().collect();
    items.retain(|i| !gone.contains(&i.id));

    // Held here to the end: a push fetch in this process may drop what memory knows meanwhile.
    let mut now = publish(store, server, ServerLog::of(server, items, judged, owner));
    let new = now.clone();
    let failed = carry_out(store, server, &old, &new, eraser);
    if !failed.is_empty() {
        out.again = true;
        out.began.retain(|id| !failed.contains(id));
        out.ended.retain(|id| !failed.contains(id));
        let items = new.items.iter().map(|i| if failed.contains(&i.id) { old.item(&i.id).unwrap_or(i).clone() } else { i.clone() }).collect();
        now = publish(store, server, ServerLog::of(server, items, new.judged.clone(), owner));
    }
    let states: Vec<(String, i64, Option<i64>)> = now
        .items
        .iter()
        .filter(|i| old.item(&i.id).is_none_or(|o| (o.settled, o.began_ms) != (i.settled, i.began_ms)))
        .map(|i| (hex::encode(i.id), i.settled as i64, i.began_ms.filter(|_| i.settled.applied())))
        .collect();
    let gone: Vec<String> = gone.iter().map(hex::encode).collect();
    let resets: Vec<ResetRow> = judge::standing_resets(&now.items, &now.returned)
        .into_iter()
        .map(|(id, p)| ResetRow { person: p.person, entry_id: hex::encode(id), parts: p.parts, version_at: p.version_at, keep_off: p.keep_off })
        .collect();
    let behind: Vec<(String, u32)> = surplus.behind.into_iter().map(|(chain, n)| (hex::encode(chain), n)).collect();
    if let Err(e) = store.removal_settle(server, &states, &gone, &resets, &behind) {
        // Memory must not run ahead of the disk: the next look starts from what is stored.
        reread(store, server);
        return Err(e);
    }
    logs().entry(store.file()).or_default().servers.insert(server.to_owned(), now);
    Ok(out)
}

/// Takes back what this device wrote and never sent: its owner was demoted meanwhile, and a
/// later promotion must not wake it.
pub(crate) fn withdraw_unsent(store: &MessageStore, server: &str, facts: &Facts, eraser: &dyn Eraser) -> Result<bool, String> {
    let unsent = store.removal_unsent(server);
    if unsent.is_empty() {
        return Ok(false);
    }
    let old = log_of(store, server)?;
    let items: Vec<Item> = old.items.iter().filter(|i| !unsent.contains(&hex::encode(i.id))).cloned().collect();
    let judged = judge::judge(&items, facts);
    let new = publish(store, server, ServerLog::of(server, items, judged, facts.owner.as_deref()));
    if !carry_out(store, server, &old, &new, eraser).is_empty() {
        reread(store, server);
        return Err("entries that never left are not taken back yet".into());
    }
    store.removal_forget(server, &unsent)?;
    Ok(true)
}

/// What an entry removes now: `None` = nothing.
fn effect(log: &ServerLog, id: &Hash) -> Option<(Vec<Target>, Returned)> {
    let item = log.item(id).filter(|i| i.settled.applied())?;
    let targets = Target::of(item.channel(), item.act()?);
    (!targets.is_empty()).then(|| (targets, log.returned.get(id).cloned().unwrap_or_default()))
}

fn standing(targets: &[Target], back: &Returned) -> Vec<Target> {
    if back.whole {
        return Vec::new();
    }
    targets.iter().filter(|t| !matches!(t, Target::Post { mid, .. } if back.posts.contains(mid))).cloned().collect()
}

/// Brings the eraser from `old` to `new`; returns the entries it could not finish. Put backs
/// go first, so a post another entry begins to cover in the same step ends removed.
fn carry_out(store: &MessageStore, server: &str, old: &ServerLog, new: &ServerLog, eraser: &dyn Eraser) -> HashSet<Hash> {
    let mut failed = HashSet::new();
    let mut ids: Vec<Hash> = old.items.iter().chain(&new.items).map(|i| i.id).collect();
    let mut seen = HashSet::new();
    ids.retain(|id| seen.insert(*id));
    let single = |log: &ServerLog, id: &Hash, mids: Vec<String>| log.item(id).and_then(|i| i.act().map(|a| Target::returned(i.channel(), a, &mids))).unwrap_or_default();
    for returning in [true, false] {
        for id in &ids {
            let (was, is) = (effect(old, id), effect(new, id));
            let done = if returning {
                match (&was, &is) {
                    (Some((targets, _)), None) => eraser.put_back(server, id, targets),
                    (Some((targets, had)), Some((_, has))) if has.whole && !had.whole => eraser.put_back(server, id, targets),
                    (Some((_, had)), Some((_, has))) if !has.whole && !has.posts.is_subset(&had.posts) => {
                        eraser.put_back(server, id, &single(new, id, has.posts.difference(&had.posts).cloned().collect()))
                    }
                    _ => Ok(()),
                }
            } else {
                match (&was, &is) {
                    (None, Some((targets, has))) => hide(eraser, server, id, targets, has, new),
                    (Some((_, had)), Some((targets, has))) if had.whole && !has.whole => hide(eraser, server, id, targets, has, new),
                    (Some((_, had)), Some((_, has))) if !had.posts.is_subset(&has.posts) => {
                        let again = single(new, id, had.posts.difference(&has.posts).cloned().collect());
                        eraser.hide(server, id, &again).and_then(|()| eraser.erase_bytes(server, id, &again))
                    }
                    _ => Ok(()),
                }
            };
            if let Err(e) = done {
                hollow_log!("[HOLLOW-REMOVAL] Entry {} is not carried out yet: {e}", hex::encode(&id[..8]));
                // A put back that failed is the put back's to repeat, not the entry's.
                failed.insert(*id);
                failed.extend(new.items.iter().chain(&old.items).filter(|i| matches!(i.act(), Some(Act::PutBack { entry, .. }) if entry == id)).map(|i| i.id));
            }
        }
    }
    for item in new.items.iter().filter(|i| matches!(i.settled, Settled::Final | Settled::ByWord)) {
        if failed.contains(&item.id) || old.item(&item.id).is_some_and(|o| matches!(o.settled, Settled::Final | Settled::ByWord)) {
            continue;
        }
        let done = match item.act() {
            Some(Act::EraseText { author, mids }) => eraser.erase_text(server, &item.id, item.at, author, mids).and_then(|()| drop_names(store, new, author, mids)),
            _ => match effect(new, &item.id) {
                Some((targets, back)) => match standing(&targets, &back) {
                    left if left.is_empty() => Ok(()),
                    left => eraser.erase_bytes(server, &item.id, &left),
                },
                None => Ok(()),
            },
        };
        if let Err(e) = done {
            hollow_log!("[HOLLOW-REMOVAL] The files of entry {} are not erased yet: {e}", hex::encode(&item.id[..8]));
            failed.insert(item.id);
        }
    }
    failed
}

fn hide(eraser: &dyn Eraser, server: &str, id: &Hash, targets: &[Target], back: &Returned, new: &ServerLog) -> Result<(), String> {
    let left = standing(targets, back);
    if left.is_empty() {
        return Ok(());
    }
    eraser.hide(server, id, &left)?;
    // Out of a whole person's posts the ones put back come back one by one.
    let single: Vec<String> = back.posts.iter().cloned().collect();
    match new.item(id).and_then(Item::act) {
        Some(act @ Act::RemovePerson { .. }) if !single.is_empty() => eraser.put_back(server, id, &Target::returned("", act, &single)),
        _ => Ok(()),
    }
}

/// The owner erased these words: their file's name, extension and id leave the log too.
fn drop_names(store: &MessageStore, log: &ServerLog, author: &str, mids: &[String]) -> Result<(), String> {
    let entries: HashSet<Hash> = mids.iter().filter_map(|m| log.by_post.get(m)).flatten().filter_map(|i| log.items.get(*i)).filter(|i| i.target() == Some(author)).map(|i| i.id).collect();
    let mut filled = Vec::new();
    for id in entries {
        let Some(row) = store.removal_row(&hex::encode(id))? else { continue };
        let Some(Act::Remove { posts: named, .. }) = log.item(&id).and_then(Item::act) else { continue };
        let mut posts = posts_of(&row);
        for (post, (mid, _)) in posts.iter_mut().zip(named) {
            if mids.contains(mid) {
                post.beside = None;
            }
        }
        filled.push(LogRow { posts: serde_json::to_string(&posts).ok(), ..row });
    }
    store.removal_store(&[], &filled)
}

// -- What others ask of it --

/// The log of one database, as the eraser, the doors and the pages read it. Cheap to make:
/// what it answers from lies in memory.
pub(crate) struct StoredLog<'a>(pub &'a MessageStore);

impl StoredLog<'_> {
    fn log(&self, server: &str) -> Option<Arc<ServerLog>> {
        log_of(self.0, server).inspect_err(|e| hollow_log!("[HOLLOW-REMOVAL] The log of {server} cannot be read: {e}")).ok()
    }

    /// The staff member's block for `post` and the one another device added.
    pub(super) fn blocks(&self, entry: &EntryId, post: &PostAt) -> Option<(Evidence, Option<Evidence>)> {
        let log = self.log(post.server)?;
        let item = log.item(entry).filter(|i| ServerLog::names(i, post))?;
        let Some(Act::Remove { posts, .. }) = item.act() else { return None };
        let at = posts.iter().position(|(mid, _)| mid == post.mid)?;
        let wire = posts_of(&self.0.removal_row(&hex::encode(entry)).ok()??).into_iter().nth(at)?;
        Some((block_of(wire.ev.as_deref()?)?, wire.im.as_deref().and_then(block_of)))
    }
}

impl RemovalLog for StoredLog<'_> {
    fn covers(&self, post: &PostAt) -> Option<EntryId> {
        self.log(post.server)?.covers(post)
    }
    fn holds(&self, entry: &EntryId, post: &PostAt) -> Held {
        self.log(post.server).map_or(Held::Unknown, |log| log.holds(entry, post))
    }
    fn evidence(&self, entry: &EntryId, post: &PostAt) -> Option<Evidence> {
        self.blocks(entry, post).map(|(staff, added)| added.unwrap_or(staff))
    }
    fn file_said(&self, entry: &EntryId, post: &PostAt) -> Option<FileSaid> {
        self.blocks(entry, post).map(|(staff, added)| FileSaid::of(&staff, added.as_ref()))
    }
    fn erased(&self, server: &str, author: &str, mid: &str) -> Option<i64> {
        self.log(server)?.erased_at(author, mid)
    }
    fn counts_here(&self, entry: &EntryId) -> bool {
        let Ok(Some(row)) = self.0.removal_row(&hex::encode(entry)) else { return false };
        self.log(&row.server).is_some_and(|log| log.item(entry).is_some_and(|i| i.settled.applied()) && !log.returned.get(entry).is_some_and(|r| r.whole))
    }
    fn counting_after(&self, server: &str, mark: u64, limit: usize) -> Result<Vec<(u64, EntryId)>, String> {
        Ok(self.0.removal_after_mark(server, mark, limit)?.into_iter().filter_map(|(mark, id)| Some((mark, hash_of(&id)?))).collect())
    }
    fn log_caught_up(&self, server: &str) -> bool {
        logs().get(&self.0.file()).is_some_and(|l| l.caught_up.contains(server))
    }
    fn owner_heads(&self, server: &str) -> Vec<Head> {
        self.log(server).map(|log| log.owner_heads.clone()).unwrap_or_default()
    }
    fn open_log_ask(&self, server: &str, device: &str) {
        let mut all = logs();
        let wanted = &mut all.entry(self.0.file()).or_default().wanted;
        let ask = (server.to_owned(), device.to_owned());
        if wanted.len() < MAX_WANTED_ASKS && !wanted.contains(&ask) {
            wanted.push(ask);
        }
    }
}

// -- What the owner hears --

/// Something looks wrong, or needs an answer. Ordinary removals tell nobody.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Notice {
    /// `posts` removed by one person within a day.
    Many { by: String, posts: u32 },
    /// Entries that wait for the next day or for somebody's word.
    Waiting { by: String, entries: u32 },
    /// A number of one chain was used twice.
    Twice { by: String },
    /// Somebody who removed things in the last 24 hours holds no staff right any more, and
    /// nobody said whether that stays.
    Unanswered { by: String, entries: u32 },
}

impl Notice {
    /// What it is told once a day by.
    pub(crate) fn key(&self) -> String {
        match self {
            Self::Many { by, .. } => format!("many:{by}"),
            Self::Waiting { by, .. } => format!("waiting:{by}"),
            Self::Twice { by } => format!("twice:{by}"),
            Self::Unanswered { by, .. } => format!("unanswered:{by}"),
        }
    }
}

/// `rank` = ours: the owner hears everything, admins only the open question of a demotion.
pub(crate) fn notices(log: &ServerLog, facts: &Facts, rank: u8) -> Vec<Notice> {
    if rank < judge::ADMIN_RANK {
        return Vec::new();
    }
    let owner = facts.owner.as_deref();
    let day = facts.now_ms.saturating_sub(SETTLE_MS);
    let mut by_person: [BTreeMap<&str, u32>; 3] = Default::default();
    let [posts, waiting, open] = &mut by_person;
    let mut twice: std::collections::BTreeSet<&str> = Default::default();
    for item in log.items.iter().filter(|i| Some(i.by.as_str()) != owner) {
        let counts = item.settled.applied();
        if counts && item.began_ms.is_some_and(|ms| ms > day) && !effect_free(item) {
            *posts.entry(&item.by).or_default() += item.cost();
        }
        if matches!(log.judged.of(&item.id), Verdict::Waits(Wait::Pace | Wait::Fork)) {
            *waiting.entry(&item.by).or_default() += 1;
        }
        if counts && item.arrived_ms > day && !effect_free(item) && !facts.may_kick.contains(&item.by) && !log.judged.ends.contains_key(&item.chain) {
            *open.entry(&item.by).or_default() += 1;
        }
        if log.judged.forks.iter().any(|(chain, _)| *chain == item.chain) {
            twice.insert(&item.by);
        }
    }
    let [posts, waiting, open] = by_person;
    let mut out: Vec<Notice> = open.into_iter().map(|(by, entries)| Notice::Unanswered { by: by.into(), entries }).collect();
    if rank == judge::OWNER_RANK {
        out.extend(posts.into_iter().filter(|(_, n)| *n >= PACE_NOTICE_POSTS).map(|(by, posts)| Notice::Many { by: by.into(), posts }));
        out.extend(waiting.into_iter().map(|(by, entries)| Notice::Waiting { by: by.into(), entries }));
        out.extend(twice.into_iter().map(|by| Notice::Twice { by: by.into() }));
    }
    out
}

fn effect_free(item: &Item) -> bool {
    item.act().is_none_or(|a| Target::of(item.channel(), a).is_empty())
}

#[cfg(test)]
#[path = "removal_log_tests.rs"]
pub(crate) mod tests;
