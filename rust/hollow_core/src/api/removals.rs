//! Staff removal as the app's screens call it (`staff-removal/DESIGN.md`, section 6). What
//! staff do goes to the node, which writes and judges the entry; lists read the log of this
//! device. No screen reaches these calls yet.

use flutter_rust_bridge::frb;

use crate::crdt::server_state::ServerState;
use crate::node::removal_judge::{Item, Verdict, ADMIN_RANK};
use crate::node::removal_log::{self, ServerLog};
use crate::node::removal_node::RemovalCmd;
use crate::node::removal_types::{rank_of, Act, Evidence, FileFacts, Hash, Reason, CLOCK_ALLOWANCE_MS, MODERATOR_REACH_MS, SETTLE_MS};
use crate::node::removal_write::Wish;
use crate::storage::messages::removal_log::MarkRow;
use crate::storage::MessageStore;

/// Posts of a whole person's removal one detail page shows.
const DETAIL_POSTS: usize = 500;
/// Entries one list page holds at most.
const LIST_MAX: usize = 200;

/// Why something was removed. `code`: 1 spam, 2 harassment, 3 harmful picture,
/// 4 personal information, 5 other; anything else is shown as other.
pub struct RemovalReason {
    pub code: u8,
    /// At most 200 characters.
    pub words: String,
}

pub struct RemovalPostRef {
    pub message_id: String,
    pub channel_id: String,
}

/// What the app can say once the staff member's own device judged its own entry.
pub struct RemovalOutcome {
    pub entry_ids: Vec<String>,
    /// Counts here now. False = it waits (the day's limit), which the app says instead of
    /// "Removed".
    pub counts: bool,
}

/// How sure the record is about whose post it was.
pub enum RemovalProof {
    /// The author's own signature is in the record.
    Signed,
    /// Only the staff member says so.
    StaffOnly,
}

/// Why a removed post shows no words here.
pub enum RemovedWords {
    Here { text: String },
    ErasedByOwner { at_ms: i64 },
    JoinedLater,
    NotHereYet,
}

pub struct RemovedFile {
    /// Both gone once the owner erased the text, and never known for a file from before its
    /// id named its content.
    pub name: Option<String>,
    pub ext: Option<String>,
    pub size: u64,
    pub sha256: Option<String>,
}

pub struct RemovedPost {
    pub message_id: String,
    pub channel_id: String,
    pub author: String,
    pub sent_ms: i64,
    /// The version removed; `None` = as first sent.
    pub edited_ms: Option<i64>,
    pub earlier_versions: Vec<i64>,
    pub proof: RemovalProof,
    pub words: RemovedWords,
    pub file: Option<RemovedFile>,
    /// The file the author's own signature names, where the staff member named another one:
    /// both are shown, each as what that person said.
    pub author_file: Option<RemovedFile>,
    /// Put back alone, while the entry still removes others.
    pub put_back: bool,
}

/// What an entry did, as the "Removed posts" page lists it.
pub enum RemovalAct {
    Remove { channel_id: String, author: String, posts: u32 },
    /// `seen` = how many posts the staff member's app knew.
    RemovePerson { person: String, from_ms: i64, through_ms: i64, seen: u32 },
    EraseText { author: String, posts: u32 },
    ResetProfile { person: String, parts: u8, keep_off: bool },
    AllowProfile { person: String, parts: u8 },
    /// `posts` 0 = the whole entry.
    PutBack { entry_id: String, posts: u32 },
    Confirm,
    End { person: String },
    /// Its channel is hidden from us, or a newer version of Hollow wrote it.
    Unreadable,
}

pub enum RemovalState {
    Counts,
    /// Over the day's limit, or its writer is not confirmed yet.
    Waits,
    PutBack,
    /// Behind the end of its chain, or a second entry under a used number.
    NeverCounts,
}

pub struct RemovalEntryInfo {
    pub entry_id: String,
    pub by: String,
    pub at_ms: i64,
    pub act: RemovalAct,
    pub reason: Option<RemovalReason>,
    pub state: RemovalState,
}

pub struct RemovalListPage {
    pub entries: Vec<RemovalEntryInfo>,
    /// Pass it back for the next page; `None` = the end.
    pub next: Option<u64>,
}

pub struct RemovalDetail {
    pub entry: RemovalEntryInfo,
    /// The posts it names; for a whole person, those this device knows.
    pub posts: Vec<RemovedPost>,
}

/// How many posts of a person this device knows, for the question before removing them.
pub struct PersonPostCount {
    pub posts: u32,
    pub from_ms: i64,
}

/// What a person removed in the last 24 hours, for the question at a demotion.
pub struct RecentRemovals {
    pub entries: u32,
    pub posts: u32,
}

/// What to do with a staff member's removals of the last 24 hours when their rank or
/// device ends.
pub enum EndChoice {
    Keep,
    PutBack,
}

// -- What staff do --

fn with_store<T>(f: impl FnOnce(&MessageStore) -> Result<T, String>) -> Result<T, String> {
    let store = super::storage::get_store();
    let guard = store.lock().map_err(|e| format!("Lock poisoned: {e}"))?;
    f(guard.as_ref().ok_or("Message store is not open")?)
}

/// Written and judged on this device, whether anybody is connected or not.
fn wish(server_id: String, wish: Wish) -> Result<RemovalOutcome, String> {
    let (reply, answer) = tokio::sync::oneshot::channel();
    let cmd_tx = {
        let node = super::network::get_node();
        let guard = node.lock().map_err(|e| format!("Lock poisoned: {e}"))?;
        guard.as_ref().ok_or("Hollow is not running yet. Try again in a moment.")?.cmd_tx.clone()
    };
    let cmd = crate::node::NodeCommand::Removal(Box::new(RemovalCmd::Wish { server: server_id, wish, reply: Some(reply) }));
    let (ids, counts) = super::network::get_runtime()
        .block_on(async {
            cmd_tx.send(cmd).await.ok()?;
            answer.await.ok()
        })
        .ok_or("Hollow stopped before this was done. Try again.")??;
    Ok(RemovalOutcome { entry_ids: ids.iter().map(hex::encode).collect(), counts })
}

fn reason_of(reason: RemovalReason) -> Reason {
    Reason { code: reason.code, words: reason.words.trim().to_owned() }
}

fn entry_of(entry_id: &str) -> Result<Hash, String> {
    removal_log::hash_of(entry_id).ok_or_else(|| "This removal is not on this device".to_string())
}

fn master_of(person: &str) -> String {
    crate::node::resolver::resolve(person)
}

/// Remove posts of ONE author. Ten a call go into one entry, more into several.
#[frb]
pub fn removal_remove_posts(server_id: String, posts: Vec<RemovalPostRef>, reason: RemovalReason) -> Result<RemovalOutcome, String> {
    let posts = posts.into_iter().map(|p| (p.message_id, p.channel_id)).collect();
    wish(server_id, Wish::Remove { posts, reason: reason_of(reason) })
}

/// `from_ms` `None` = as far back as the caller's rank reaches.
#[frb]
pub fn removal_remove_person(server_id: String, person: String, from_ms: Option<i64>, reason: RemovalReason) -> Result<RemovalOutcome, String> {
    wish(server_id, Wish::RemovePerson { person: master_of(&person), from: from_ms, reason: reason_of(reason) })
}

/// Texts only: an erased picture never comes back. `message_ids` empty = the whole entry,
/// else these of its posts alone, at most 400.
#[frb]
pub fn removal_put_back(server_id: String, entry_id: String, message_ids: Vec<String>) -> Result<RemovalOutcome, String> {
    wish(server_id, Wish::PutBack { entry: entry_of(&entry_id)?, mids: message_ids })
}

/// The owner alone, on posts already removed.
#[frb]
pub fn removal_erase_text(server_id: String, author: String, message_ids: Vec<String>) -> Result<RemovalOutcome, String> {
    wish(server_id, Wish::EraseText { author: master_of(&author), mids: message_ids })
}

/// The date of the profile version this device shows of `person`.
fn profile_date(person: &str) -> Result<i64, String> {
    Ok(with_store(|st| st.load_profile_light(person))?.map_or(0, |p| p.updated_at))
}

/// `parts`: 1 picture and banner, 2 name, 4 status and about me, added together.
#[frb]
pub fn removal_reset_profile(server_id: String, person: String, parts: u8, keep_off: bool, reason: RemovalReason) -> Result<RemovalOutcome, String> {
    let person = master_of(&person);
    let version_at = profile_date(&person)?;
    wish(server_id, Wish::ResetProfile { person, parts, version_at, keep_off, reason: reason_of(reason) })
}

#[frb]
pub fn removal_allow_profile(server_id: String, person: String, parts: u8, reason: RemovalReason) -> Result<RemovalOutcome, String> {
    let person = master_of(&person);
    let version_at = profile_date(&person)?;
    wish(server_id, Wish::AllowProfile { person, parts, version_at, reason: reason_of(reason) })
}

/// Closes a person's chains; with `device_id` only that device's (a lost phone), and with
/// `lost_since_ms` nothing that came from it since that moment counts.
#[frb]
pub fn removal_end(server_id: String, person: String, device_id: Option<String>, choice: EndChoice, lost_since_ms: Option<i64>) -> Result<RemovalOutcome, String> {
    let put_back = matches!(choice, EndChoice::PutBack);
    wish(server_id, Wish::End { person: master_of(&person), device: device_id, put_back, lost_since: lost_since_ms })
}

// -- What the lists read --

/// The server as this device knows it; the stored copy while no node runs.
fn state_of(server_id: &str) -> Result<ServerState, String> {
    if let Some(live) = super::crdt::live_server_state(server_id) {
        return Ok(live);
    }
    let json = with_store(|st| st.load_server_state(server_id))?.ok_or("This server is not on this device")?;
    serde_json::from_str(&json).map_err(|e| format!("Failed to parse server state: {e}"))
}

fn rank_in(state: &ServerState, master: &str) -> u8 {
    if state.is_member(master) { state.roles.get(master).map_or(0, |r| rank_of(r.read())) } else { 0 }
}

fn our_master() -> Result<String, String> {
    super::network::get_local_peer_id()
        .or_else(|| crate::identity::load_existing_identity().ok().flatten().map(|id| id.keypair.peer_id()))
        .ok_or_else(|| "No identity on this device".to_string())
}

fn act_info(item: &Item) -> (RemovalAct, Option<RemovalReason>) {
    let why = |r: &Reason| Some(RemovalReason { code: r.code, words: r.words.clone() });
    let count = |n: usize| u32::try_from(n).unwrap_or(u32::MAX);
    match item.act() {
        None => (RemovalAct::Unreadable, None),
        Some(Act::Remove { author, posts, reason }) => (RemovalAct::Remove { channel_id: item.channel().to_owned(), author: author.clone(), posts: count(posts.len()) }, why(reason)),
        Some(Act::RemovePerson { person, from, through, seen, reason }) => {
            (RemovalAct::RemovePerson { person: person.clone(), from_ms: *from, through_ms: *through, seen: *seen }, why(reason))
        }
        Some(Act::EraseText { author, mids }) => (RemovalAct::EraseText { author: author.clone(), posts: count(mids.len()) }, None),
        Some(Act::ResetProfile(p)) => (RemovalAct::ResetProfile { person: p.person.clone(), parts: p.parts, keep_off: p.keep_off }, why(&p.reason)),
        Some(Act::AllowProfile(p)) => (RemovalAct::AllowProfile { person: p.person.clone(), parts: p.parts }, why(&p.reason)),
        Some(Act::PutBack { entry, posts }) => (RemovalAct::PutBack { entry_id: hex::encode(entry), posts: count(posts.len()) }, None),
        Some(Act::Confirm { .. }) => (RemovalAct::Confirm, None),
        Some(Act::End { person, .. }) => (RemovalAct::End { person: person.clone() }, None),
        Some(Act::Unread) => (RemovalAct::Unreadable, None),
    }
}

fn info(log: &ServerLog, item: &Item) -> RemovalEntryInfo {
    let (act, reason) = act_info(item);
    let state = if item.settled.applied() {
        if log.returned.get(&item.id).is_some_and(|r| r.whole) { RemovalState::PutBack } else { RemovalState::Counts }
    } else if log.judged.of(&item.id) == Verdict::Never {
        RemovalState::NeverCounts
    } else {
        RemovalState::Waits
    };
    RemovalEntryInfo { entry_id: hex::encode(item.id), by: item.by.clone(), at_ms: item.at, act, reason, state }
}

/// Whom an entry is about, for the filter by person.
fn about<'a>(item: &'a Item, log: &'a ServerLog) -> Option<&'a str> {
    match item.act()? {
        Act::EraseText { author, .. } => Some(author),
        Act::End { person, .. } => Some(person),
        Act::PutBack { entry, .. } => log.item(entry).and_then(Item::target),
        _ => item.target(),
    }
}

/// Newest first; `by` and `person` narrow it, `before` is the last page's `next`.
#[frb]
pub fn removal_list(server_id: String, by: Option<String>, person: Option<String>, before: Option<u64>, limit: u32) -> Result<RemovalListPage, String> {
    let log = with_store(|st| removal_log::log_of(st, &server_id))?;
    Ok(list_of(&log, by.as_deref().map(master_of).as_deref(), person.as_deref().map(master_of).as_deref(), before, limit))
}

fn list_of(log: &ServerLog, by: Option<&str>, person: Option<&str>, before: Option<u64>, limit: u32) -> RemovalListPage {
    let mut items: Vec<&Item> = log.items.iter().filter(|i| by.is_none_or(|by| i.by == by) && person.is_none_or(|who| about(i, log) == Some(who))).collect();
    items.sort_by_key(|i| (i.at, i.chain, i.n, i.id));
    let end = before.map_or(items.len(), |b| usize::try_from(b).unwrap_or(usize::MAX).min(items.len()));
    let start = end.saturating_sub((limit as usize).clamp(1, LIST_MAX));
    RemovalListPage { entries: items[start..end].iter().rev().map(|i| info(log, i)).collect(), next: (start > 0).then_some(start as u64) }
}

#[frb]
pub fn removal_detail(server_id: String, entry_id: String) -> Result<RemovalDetail, String> {
    let (entry, me, state) = (entry_of(&entry_id)?, our_master()?, state_of(&server_id)?);
    with_store(|st| detail_of(st, &state, &me, &entry))
}

fn detail_of(store: &MessageStore, state: &ServerState, me: &str, entry: &Hash) -> Result<RemovalDetail, String> {
    let server = state.server_id.as_str();
    let log = removal_log::log_of(store, server)?;
    let item = log.item(entry).ok_or("This removal is not on this device")?;
    let gate = state.post_gate();
    let since = state.member_since(me).and_then(|ms| i64::try_from(ms).ok());
    let put_back = |mid: &str| log.returned.get(entry).is_some_and(|r| r.has(mid));
    // A stored state names no devices, so without a node behind it nobody can say whether one
    // counts.
    let judged = !state.cut || state.authority.is_set();
    let proof = |author: &str, blocks: &[Option<&Evidence>]| {
        let signed = judged && blocks.iter().flatten().any(|block| removal_log::author_signed(&gate, author, block));
        if signed { RemovalProof::Signed } else { RemovalProof::StaffOnly }
    };
    let words = |author: &str, mid: &str, ts: i64, mark: Option<&MarkRow>| {
        if let Some(at_ms) = log.erased_at(author, mid).or(mark.and_then(|m| m.erased_ms)) {
            return RemovedWords::ErasedByOwner { at_ms };
        }
        match mark.and_then(|m| m.text.clone()) {
            Some(text) => RemovedWords::Here { text },
            None if since.is_some_and(|since| ts < since) => RemovedWords::JoinedLater,
            None => RemovedWords::NotHereYet,
        }
    };
    let mut posts = Vec::new();
    match item.act() {
        Some(Act::Remove { author, posts: named, .. }) => {
            let wire = removal_log::stored_posts(store, entry)?;
            for (at, (mid, ts)) in named.iter().enumerate() {
                let post = wire.get(at);
                let staff = post.and_then(|p| removal_log::block_of(p.ev.as_deref()?));
                let added = post.and_then(|p| removal_log::block_of(p.im.as_deref()?));
                let mark = store.removal_mark(server, mid, author)?;
                let name = |block: &Evidence, facts: &FileFacts| {
                    let fits = |e: &Evidence| e.post.file.as_ref() == Some(facts);
                    let beside = post.and_then(|p| p.beside.as_ref()).filter(|b| b.fits(author, block) || added.as_ref().is_some_and(|a| fits(a) && b.fits(author, a)));
                    removed_file(facts, beside.map(|b| (b.name.clone(), b.ext.clone())))
                };
                let of = |block: &Option<Evidence>| block.as_ref().and_then(|b| Some(name(b, b.post.file.as_ref()?)));
                let facts = |block: &Option<Evidence>| block.as_ref().and_then(|b| b.post.file.clone());
                let differs = facts(&staff).is_some() && facts(&added).is_some() && facts(&staff) != facts(&added);
                posts.push(RemovedPost {
                    message_id: mid.clone(), channel_id: item.channel().to_owned(), author: author.clone(), sent_ms: *ts,
                    edited_ms: staff.as_ref().and_then(|e| e.edited_at),
                    earlier_versions: staff.iter().flat_map(|e| &e.earlier).map(|v| v.edited_at.unwrap_or(*ts)).collect(),
                    proof: proof(author, &[staff.as_ref(), added.as_ref()]),
                    words: words(author, mid, *ts, mark.as_ref()),
                    author_file: if differs { of(&added) } else { None },
                    file: of(&staff).or_else(|| of(&added)),
                    put_back: put_back(mid),
                });
            }
        }
        // What this device knew of a whole person's posts stands in the Archive's own rows.
        Some(Act::RemovePerson { .. }) => {
            for mark in store.removal_marks(&hex::encode(entry), DETAIL_POSTS)? {
                let block = mark.evidence.as_deref().and_then(removal_log::block_of).filter(|e| e.post.mid == mark.mid && e.imprints_hold(server, &mark.channel, &mark.author));
                posts.push(RemovedPost {
                    proof: proof(&mark.author, &[block.as_ref()]),
                    words: words(&mark.author, &mark.mid, mark.ts, Some(&mark)),
                    file: block.as_ref().and_then(|e| e.post.file.as_ref()).map(|f| removed_file(f, None)),
                    author_file: None,
                    edited_ms: block.as_ref().and_then(|e| e.edited_at),
                    earlier_versions: Vec::new(),
                    put_back: put_back(&mark.mid),
                    message_id: mark.mid, channel_id: mark.channel, author: mark.author, sent_ms: mark.ts,
                });
            }
        }
        _ => {}
    }
    Ok(RemovalDetail { entry: info(&log, item), posts })
}

fn removed_file(facts: &FileFacts, name: Option<(String, String)>) -> RemovedFile {
    let (name, ext) = name.unzip();
    RemovedFile { name, ext, size: facts.size, sha256: facts.sha256.map(hex::encode) }
}

#[frb]
pub fn removal_count_person_posts(server_id: String, person: String) -> Result<PersonPostCount, String> {
    let (me, state, person) = (our_master()?, state_of(&server_id)?, master_of(&person));
    with_store(|st| count_of(st, &state, &me, &person, crate::node::types::now_ms()))
}

/// As far back as our own removal would reach.
fn count_of(store: &MessageStore, state: &ServerState, me: &str, person: &str, now_ms: i64) -> Result<PersonPostCount, String> {
    let from = if rank_in(state, me) < ADMIN_RANK { now_ms.saturating_sub(MODERATOR_REACH_MS) } else { 0 };
    let (posts, from_ms) = store.removal_person_posts(&state.server_id, person, from, now_ms.saturating_add(CLOCK_ALLOWANCE_MS))?;
    Ok(PersonPostCount { posts, from_ms })
}

#[frb]
pub fn removal_recent_by(server_id: String, person: String) -> Result<RecentRemovals, String> {
    let log = with_store(|st| removal_log::log_of(st, &server_id))?;
    Ok(recent_of(&log, &master_of(&person), crate::node::types::now_ms()))
}

/// Counted by arrival here, as the question at a demotion puts it.
fn recent_of(log: &ServerLog, person: &str, now_ms: i64) -> RecentRemovals {
    let mut recent = RecentRemovals { entries: 0, posts: 0 };
    for item in log.items.iter().filter(|i| i.by == person && i.settled.applied() && i.arrived_ms > now_ms.saturating_sub(SETTLE_MS)) {
        let posts = match item.act() {
            Some(Act::Remove { posts, .. }) => u32::try_from(posts.len()).unwrap_or(u32::MAX),
            Some(Act::RemovePerson { seen, .. }) => *seen,
            _ => continue,
        };
        if !log.returned.get(&item.id).is_some_and(|r| r.whole) {
            (recent.entries, recent.posts) = (recent.entries + 1, recent.posts.saturating_add(posts));
        }
    }
    recent
}

#[cfg(test)]
mod tests {
    use super::*;

    use crate::node::removal_log::tests::bench::*;
    use crate::node::removal_wire::WirePost;

    fn state(joined: u64) -> ServerState {
        let mut state = ServerState::new(SERVER.into(), "Crew".into(), id(OLGA));
        state.member_record.insert(id(OLGA), vec![crate::crdt::server_state::MemberSpan { from_ms: joined, until_ms: u64::MAX, ..Default::default() }]);
        state
    }

    fn detail(node: &Node, entry: &Hash) -> RemovalDetail {
        detail_of(&node.store, &state(0), &id(OLGA), entry).unwrap()
    }

    #[test]
    fn a_detail_shows_whose_word_each_thing_is() {
        let (mia, ben) = (Node::new(MIA, 0), Node::new(BEN, 0));
        let said = |signed| [Said { text: "look", edited_at: None, signed }];
        let m = post_at(&mia, ALEX, 1, NOW - 1000, &said(false), Some(&picture("photo")));
        let sent = mia.remove(&[&m]);
        let entry = entry_id(&sent[0]);
        let post = detail(&mia, &entry).posts.remove(0);
        assert!(matches!(post.proof, RemovalProof::StaffOnly), "nobody but the staff member says so");
        assert_eq!(post.file.as_ref().unwrap().name.as_deref(), Some("photo"));
        assert!(post.author_file.is_none() && post.edited_ms.is_none() && !post.put_back);

        // The author's own imprint names a smaller file: both words are shown.
        let other = crate::node::removal_wire::WireFile { size: 99, ..picture("other") };
        post_at(&ben, ALEX, 1, NOW - 1000, &said(true), Some(&other));
        let held = ben.store.removal_post(SERVER, &m).unwrap().unwrap();
        let (block, _) = crate::node::removal_write::evidence_of(&ben.store, SERVER, &m, &held).unwrap();
        use base64::Engine as _;
        let im = base64::engine::general_purpose::STANDARD.encode(block.encode());
        let mut added = sent[0].clone();
        added.posts = vec![WirePost { im: Some(im), ..added.posts[0].clone() }];
        mia.take(&[added]);
        let post = detail(&mia, &entry).posts.remove(0);
        assert!(matches!(post.proof, RemovalProof::Signed));
        assert_eq!((post.file.unwrap().size, post.author_file.unwrap().size), (picture("photo").size, 99));
    }

    /// A device the author's roster had removed proves nothing, whatever it signed.
    #[test]
    fn an_imprint_by_a_device_that_does_not_count_is_no_proof() {
        let mia = Node::new(MIA, 0);
        let m = post(&mia, ALEX, 1, &plain("a"));
        let entry = entry_id(&mia.remove(&[&m])[0]);
        assert!(matches!(detail(&mia, &entry).posts[0].proof, RemovalProof::Signed));
        let mut past_cut = state(0);
        past_cut.cut = true;
        let unknown = detail_of(&mia.store, &past_cut, &id(OLGA), &entry).unwrap().posts.remove(0);
        assert!(matches!(unknown.proof, RemovalProof::StaffOnly), "no node says who counts");
        std::sync::Arc::make_mut(&mut past_cut.authority).insert(id(ALEX), crate::crdt::authority::ViewEntry::default());
        let post = detail_of(&mia.store, &past_cut, &id(OLGA), &entry).unwrap().posts.remove(0);
        assert!(matches!(post.proof, RemovalProof::StaffOnly));
    }

    #[test]
    fn why_no_words_stand_there() {
        let mia = Node::new(OLGA, 0);
        let m = post(&mia, ALEX, 1, &plain("a threat"));
        let entry = entry_id(&mia.remove(&[&m])[0]);
        let words = |joined| detail_of(&mia.store, &state(joined), &id(OLGA), &entry).unwrap().posts.remove(0).words;
        assert!(matches!(words(0), RemovedWords::NotHereYet));
        assert!(matches!(words(NOW as u64), RemovedWords::JoinedLater));
        mia.store.conn_for_test()
            .execute("INSERT INTO removed_posts (server_id, message_id, author, text, removed_ms) VALUES (?1, ?2, ?3, 'a threat', 1)", [SERVER, &m, &id(ALEX)])
            .unwrap();
        assert!(matches!(words(0), RemovedWords::Here { text } if text == "a threat"));
        mia.write(&Wish::EraseText { author: id(ALEX), mids: vec![m.clone()] });
        assert!(matches!(words(0), RemovedWords::ErasedByOwner { at_ms: NOW }));
    }

    #[test]
    fn the_list_pages_newest_first_and_names_every_state() {
        let mut olga = Node::new(OLGA, 0);
        let person = |who, from| Wish::RemovePerson { person: id(who), from: Some(from), reason: why() };
        for n in 0..5 {
            olga.facts.now_ms = NOW + n;
            olga.write(&person(if n == 2 { BEN } else { ALEX }, NOW - 1));
        }
        olga.facts.now_ms = NOW + 9;
        let second = olga.log().items[1].id;
        olga.write(&Wish::PutBack { entry: second, mids: vec![] });
        let log = olga.log();
        let page = list_of(&log, None, None, None, 4);
        assert_eq!(page.entries.iter().map(|e| e.at_ms - NOW).collect::<Vec<_>>(), [9, 4, 3, 2]);
        assert!(matches!(page.entries[0].act, RemovalAct::PutBack { posts: 0, .. }));
        let rest = list_of(&log, None, None, page.next, 4);
        assert_eq!((rest.entries.iter().map(|e| e.at_ms - NOW).collect::<Vec<_>>(), rest.next), (vec![1, 0], None));
        assert!(matches!(rest.entries[0].state, RemovalState::PutBack) && matches!(rest.entries[1].state, RemovalState::Counts));
        assert_eq!(list_of(&log, None, Some(&id(BEN)), None, 9).entries.len(), 1);
        assert_eq!(list_of(&log, None, Some(&id(ALEX)), None, 9).entries.len(), 5, "its put back is about Alex too");
        assert!(list_of(&log, Some(&id(MIA)), None, None, 9).entries.is_empty());
        let recent = recent_of(&log, &id(OLGA), NOW + 9);
        assert_eq!((recent.entries, recent.posts), (4, 0), "what was put back is no question");
        assert_eq!(recent_of(&log, &id(OLGA), NOW + 2 * DAY).entries, 0);
    }

    #[test]
    fn the_count_reaches_as_far_as_the_removal() {
        let olga = Node::new(OLGA, 0);
        post_at(&olga, ALEX, 1, NOW - 8 * DAY, &plain("old"), None);
        post_at(&olga, ALEX, 2, NOW - 1000, &plain("new"), None);
        let posts = |me: String| count_of(&olga.store, &state(0), &me, &id(ALEX), NOW).unwrap().posts;
        assert_eq!((posts(id(OLGA)), posts(id(MIA))), (2, 1));
    }

    /// No screen reaches these before the track that builds the surface.
    #[test]
    fn no_screen_calls_them() {
        fn walk(dir: &std::path::Path, hits: &mut Vec<String>) {
            for entry in std::fs::read_dir(dir).unwrap().flatten() {
                let path = entry.path();
                if path.is_dir() {
                    if path.file_name().is_some_and(|n| n != "rust") {
                        walk(&path, hits);
                    }
                } else if path.extension().is_some_and(|e| e == "dart") && std::fs::read_to_string(&path).unwrap().contains("api/removals.dart") {
                    hits.push(path.display().to_string());
                }
            }
        }
        let lib = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../lib/src");
        let mut hits = Vec::new();
        walk(&lib, &mut hits);
        assert!(hits.is_empty(), "calls a removal function: {hits:?}");
    }
}
