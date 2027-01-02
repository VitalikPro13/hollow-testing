//! Entries this device writes: the evidence of a post, the act split where it is too large,
//! the chain it goes under, and the words that vouch for or end other chains. Each entry is
//! checked by the very function other devices run on it before anybody hears "Removed".

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;

use super::removal_judge::{self as judge, Facts, Item, Keep, Settled, Verdict};
use super::removal_log::{self, Ours, Outcome, ServerLog};
use super::removal_seam::Eraser;
use super::removal_types::*;
use super::removal_wire::{Beside, PostVersion, WireEntry, WireImprint, WirePost};
use crate::identity::native_identity::NativeKeypair;
use crate::storage::messages::removal_log::{HeldPost, HeldVersion};
use crate::storage::MessageStore;

/// Entries that waited before an `End` and are put back by name with it. They never counted,
/// so a few cover what a changed app can leave there.
const MAX_WAITING_PUT_BACK: usize = 20;

/// What staff, or this device on its own, wants written.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Wish {
    /// (post, channel), all by one author.
    Remove { posts: Vec<(String, String)>, reason: Reason },
    /// `from` `None` = as far back as our rank reaches.
    RemovePerson { person: String, from: Option<i64>, reason: Reason },
    PutBack { entry: Hash, mids: Vec<String> },
    EraseText { author: String, mids: Vec<String> },
    ResetProfile { person: String, parts: u8, version_at: i64, keep_off: bool, reason: Reason },
    AllowProfile { person: String, parts: u8, version_at: i64, reason: Reason },
    /// Ends a person's chains, one device's alone if named, `put_back` = with the texts of the
    /// last 24 hours back. `lost_since` = nothing of it counts from then on.
    End { person: String, device: Option<String>, put_back: bool, lost_since: Option<i64> },
    /// The daily word for what others wrote.
    Confirm,
}

pub(crate) struct Keys {
    pub master: NativeKeypair,
    pub device: NativeKeypair,
}

pub(crate) struct Writer<'a> {
    pub store: &'a MessageStore,
    pub server: &'a str,
    pub facts: &'a Facts,
    pub keys: &'a Keys,
    pub sees: &'a dyn Fn(&str) -> bool,
}

#[derive(Debug, Default)]
pub(crate) struct Written {
    /// With everything beside them, for the live envelope.
    pub entries: Vec<WireEntry>,
    pub ids: Vec<Hash>,
    /// All of them count here now.
    pub counts: bool,
    pub outcome: Outcome,
}

/// One entry before it has its place in the chain.
struct Draft {
    act: Act,
    channel: String,
    blocks: Vec<Vec<u8>>,
    beside: Vec<Option<Beside>>,
    at: i64,
}

impl Draft {
    fn plain(act: Act, at: i64) -> Self {
        Self { act, channel: String::new(), blocks: Vec::new(), beside: Vec::new(), at }
    }

    fn body(&self, server: &str) -> Vec<u8> {
        let evidence = self.blocks.iter().map(|b| Evidence::block_hash(server, &self.channel, b)).collect();
        Body { channel: self.channel.clone(), evidence, act: self.act.clone() }.encode()
    }
}

fn salt() -> Result<Salt, String> {
    let mut bytes = [0; 32];
    getrandom::fill(&mut bytes).map_err(|_| "No randomness available".to_string())?;
    Ok(bytes)
}

impl Writer<'_> {
    fn me(&self) -> String {
        self.keys.master.peer_id()
    }

    fn rank(&self) -> u8 {
        self.facts.ranks.get(&self.me()).copied().unwrap_or(0)
    }

    /// Writes what `wish` asks, stores and settles it. `Err` is shown to the person.
    pub(crate) fn write(&self, wish: &Wish, eraser: &dyn Eraser) -> Result<Written, String> {
        let log = removal_log::log_of(self.store, self.server)?;
        self.sign_and_settle(self.drafts(wish, &log)?, &log, eraser)
    }

    fn drafts(&self, wish: &Wish, log: &ServerLog) -> Result<Vec<Draft>, String> {
        let now = self.facts.now_ms;
        let through = now.saturating_add(CLOCK_ALLOWANCE_MS);
        let plain = |act| Ok(vec![Draft::plain(act, now)]);
        let sorted = |mids: &[String]| {
            let mut mids = mids.to_vec();
            mids.sort();
            mids.dedup();
            mids
        };
        match wish {
            Wish::Remove { posts, reason } => self.removals(posts, reason),
            Wish::RemovePerson { person, from, reason } => {
                let reach = if self.rank() < judge::ADMIN_RANK { now.saturating_sub(MODERATOR_REACH_MS) } else { 0 };
                let from = from.unwrap_or(reach).max(reach);
                let (seen, _) = self.store.removal_person_posts(self.server, person, from, through)?;
                plain(Act::RemovePerson { person: person.clone(), from, through, seen, reason: reason.clone() })
            }
            Wish::PutBack { entry, mids } => {
                let item = log.item(entry).ok_or("This removal is not on this device")?;
                let mut mids = sorted(mids);
                // Named posts reach every member, also those who cannot see the channel, so
                // the whole entry is put back without naming one.
                if let Some(Act::Remove { posts, .. }) = item.act() {
                    mids.retain(|m| posts.iter().any(|(mid, _)| mid == m));
                    if mids.len() == posts.len() {
                        mids.clear();
                    }
                }
                if mids.len() > MAX_NAMED_POSTS {
                    return Err(format!("At most {MAX_NAMED_POSTS} posts can be put back at once"));
                }
                plain(Act::PutBack { entry: *entry, posts: mids })
            }
            Wish::EraseText { author, mids } => {
                Ok(sorted(mids).chunks(MAX_NAMED_POSTS).map(|part| Draft::plain(Act::EraseText { author: author.clone(), mids: part.to_vec() }, now)).collect())
            }
            Wish::ResetProfile { person, parts, version_at, keep_off, reason } => {
                plain(Act::ResetProfile(ProfileParts { person: person.clone(), parts: *parts, version_at: *version_at, keep_off: *keep_off, reason: reason.clone() }))
            }
            Wish::AllowProfile { person, parts, version_at, reason } => {
                // Dated after the reset it answers, else a slow clock would make it void.
                let newest = log.items.iter().filter(|i| matches!(i.act(), Some(Act::ResetProfile(p)) if p.person == *person)).map(|i| i.at).max();
                let at = newest.map_or(now, |at| now.max(at.saturating_add(1)));
                let allowed = ProfileParts { person: person.clone(), parts: *parts, version_at: *version_at, keep_off: false, reason: reason.clone() };
                Ok(vec![Draft::plain(Act::AllowProfile(allowed), at)])
            }
            Wish::End { person, device, put_back, lost_since } => self.ends(log, person, device.as_deref(), *put_back, *lost_since),
            Wish::Confirm => Ok(self.word(log).map(|act| vec![Draft::plain(act, now)]).unwrap_or_default()),
        }
    }

    // -- Evidence --

    fn removals(&self, posts: &[(String, String)], reason: &Reason) -> Result<Vec<Draft>, String> {
        let mut held: Vec<(String, HeldPost)> = Vec::new();
        for (mid, channel) in posts {
            let post = self.store.removal_post(self.server, mid)?.filter(|p| p.channel == *channel).ok_or("This post is not on this device")?;
            if held.first().is_some_and(|(_, first)| first.author != post.author) {
                return Err("These posts are by several people".into());
            }
            if !held.iter().any(|(m, _)| m == mid) {
                held.push((mid.clone(), post));
            }
        }
        let mut drafts = Vec::new();
        let mut channels: Vec<String> = held.iter().map(|(_, p)| p.channel.clone()).collect();
        channels.sort();
        channels.dedup();
        for channel in channels {
            let here: Vec<&(String, HeldPost)> = held.iter().filter(|(_, p)| p.channel == channel).collect();
            for part in here.chunks(MAX_ENTRY_POSTS) {
                let proven = part.iter().map(|(mid, post)| evidence_of(self.store, self.server, mid, post).map(|(e, b)| (e, b, post))).collect::<Result<Vec<_>, _>>()?;
                self.fit(&channel, proven, reason, &mut drafts);
            }
        }
        if drafts.is_empty() { Err("No post was named".into()) } else { Ok(drafts) }
    }

    /// One entry, with versions between the first and the removed one left out until it is
    /// within its limit, and split when none is left between.
    fn fit(&self, channel: &str, mut posts: Vec<(Evidence, Option<Beside>, &HeldPost)>, reason: &Reason, drafts: &mut Vec<Draft>) {
        loop {
            let Some((_, _, first)) = posts.first() else { return };
            let act = Act::Remove { author: first.author.clone(), posts: posts.iter().map(|(e, ..)| (e.post.mid.clone(), e.post.ts)).collect(), reason: reason.clone() };
            let draft = Draft {
                act, channel: channel.to_owned(), at: self.facts.now_ms,
                blocks: posts.iter().map(|(e, ..)| e.encode()).collect(),
                beside: posts.iter().map(|(_, b, _)| b.clone()).collect(),
            };
            let size = self.head(&draft, NO_HASH, 1, NO_HASH, NO_HASH).encode().len() + draft.body(self.server).len() + draft.blocks.iter().map(Vec::len).sum::<usize>();
            if size <= MAX_ENTRY_BYTES {
                return drafts.push(draft);
            }
            let fullest = posts.iter_mut().max_by_key(|(e, ..)| e.earlier.len());
            if !fullest.is_some_and(|(e, ..)| e.drop_a_middle_version()) {
                let rest = posts.split_off(posts.len().div_ceil(2));
                if rest.is_empty() {
                    return drafts.push(draft);
                }
                self.fit(channel, rest, reason, drafts);
            }
        }
    }

    // -- Ends and words --

    fn ends(&self, log: &ServerLog, person: &str, device: Option<&str>, put_back: bool, lost_since: Option<i64>) -> Result<Vec<Draft>, String> {
        let now = self.facts.now_ms;
        let (me, rank) = (self.me(), self.rank());
        let mut chains: Vec<Hash> = log
            .items
            .iter()
            .filter(|i| i.by == person && device.is_none_or(|d| i.device == d) && i.device != self.keys.device.peer_id())
            .map(|i| i.chain)
            .filter(|c| log.judged.ends.get(c).is_none_or(|held| held.rank < rank))
            .collect();
        chains.sort_unstable();
        chains.dedup();
        if chains.is_empty() {
            return Ok(Vec::new());
        }
        let above = |i: &&Item| chains.contains(&i.chain) && i.rank >= rank && log.judged.counts(&i.id);
        if person != me && log.items.iter().any(|i| above(&i)) {
            return Err("Only the owner can settle what this person removed".into());
        }
        let keep = Keep { until_ms: lost_since, put_back_since_ms: put_back.then(|| now.saturating_sub(SETTLE_MS)) };
        let plans: Vec<judge::EndPlan> = chains.iter().map(|c| judge::end_plan(&log.items, &log.judged, c, keep)).collect();
        // The put backs first: what the `End` would vouch for never begins to count.
        let waiting = plans.iter().flat_map(|p| &p.waiting).filter(|id| log.item(id).is_some_and(|i| i.rank <= rank)).take(MAX_WAITING_PUT_BACK);
        let mut drafts: Vec<Draft> = waiting.map(|id| Draft::plain(Act::PutBack { entry: *id, posts: Vec::new() }, now)).collect();
        let ends: Vec<ChainEnd> = plans.into_iter().map(|p| p.end).collect();
        drafts.extend(ends.chunks(MAX_BODY_HEADS).map(|part| Draft::plain(Act::End { person: person.to_owned(), chains: part.to_vec() }, now)));
        Ok(drafts)
    }

    /// Our word for what others wrote, `None` while there is nothing new to say.
    pub(crate) fn word(&self, log: &ServerLog) -> Option<Act> {
        let (me, device, rank) = (self.me(), self.keys.device.peer_id(), self.rank());
        let own = log.items.iter().filter(|i| i.device == device).map(|i| i.chain).collect();
        let speaks = |i: &Item| rank >= i.rank && (rank >= judge::ADMIN_RANK || i.by == me);
        let said: Vec<(&Item, &Head)> = log
            .items
            .iter()
            .filter(|i| i.rank >= rank && log.judged.counts(&i.id))
            .filter_map(|i| if let Some(Act::Confirm { heads }) = i.act() { Some(heads.iter().map(move |h| (i, h))) } else { None })
            .flatten()
            .collect();
        let mut heads: Vec<Head> = judge::confirmable(&log.items, &log.judged, &own, self.facts.now_ms, speaks)
            .into_iter()
            .filter(|h| !said.iter().any(|(_, s)| s.chain == h.chain && s.n >= h.n && log.item(&s.hash).is_some()))
            .collect();
        heads.truncate(MAX_BODY_HEADS);
        (!heads.is_empty()).then_some(Act::Confirm { heads })
    }

    // -- The chain --

    fn head(&self, draft: &Draft, chain: Hash, n: u64, prev: Hash, body: Hash) -> Signed {
        Signed {
            server: self.server.to_owned(), by: self.me(), device: self.keys.device.peer_id(), rank: self.rank(), chain, n, prev, at: draft.at,
            kind: draft.act.kind().map_or(0, |k| k as u16), body, ext: Vec::new(),
        }
    }

    /// The end of the chain this device goes on with, or a new one: after an `End`, a restore
    /// from a backup, or a number somebody else used.
    fn own_chain(&self, log: &ServerLog) -> Result<(Hash, u64, Hash), String> {
        let (me, device) = (self.me(), self.keys.device.peer_id());
        let kept = self.store.removal_own_chain(self.server).as_deref().and_then(removal_log::hash_of);
        if let Some(chain) = kept.filter(|c| chain_is_of(c, self.server, &me, &device) && !log.judged.ends.contains_key(c)) {
            let forked = log.judged.forks.iter().any(|(c, _)| *c == chain);
            if let Some(last) = log.items.iter().filter(|i| i.chain == chain).max_by_key(|i| i.n).filter(|_| !forked) {
                return Ok((chain, last.n, last.id));
            }
        }
        let nonce = *salt()?.first_chunk::<16>().ok_or("No randomness available")?;
        let chain = chain_id(self.server, &me, &device, &nonce);
        self.store.set_removal_own_chain(self.server, Some(&hex::encode(chain)))?;
        Ok((chain, 0, NO_HASH))
    }

    fn sign_and_settle(&self, drafts: Vec<Draft>, log: &ServerLog, eraser: &dyn Eraser) -> Result<Written, String> {
        if drafts.is_empty() {
            return Ok(Written { counts: true, ..Written::default() });
        }
        let (chain, mut n, mut prev) = self.own_chain(log)?;
        let mut out = Written::default();
        for draft in &drafts {
            n += 1;
            let body = draft.body(self.server);
            let head = self.head(draft, chain, n, prev, Body::hash(&body));
            prev = head.id();
            let posts = draft.blocks.iter().zip(&draft.beside).map(|(b, beside)| WirePost { ev: Some(B64.encode(b)), beside: beside.clone(), im: None }).collect();
            out.entries.push(WireEntry {
                head: B64.encode(head.encode()),
                sig: B64.encode(self.keys.master.sign(Signed::master_statement(&prev).as_bytes())),
                dsig: B64.encode(self.keys.device.sign(Signed::device_statement(&prev).as_bytes())),
                body: Some(B64.encode(&body)), no_body: None, posts,
            });
            out.ids.push(prev);
        }
        // Everybody's check, run before anybody hears that something was removed.
        let (me, device) = (self.me(), self.keys.device.peer_id());
        for wire in &out.entries {
            let entry = wire.read(self.server).map_err(|m| format!("This cannot be removed: {}", m.0))?;
            if !entry.dates_fit(self.facts.now_ms) {
                return Err("This post is dated too far ahead of this device's clock. Check the clock and try again".into());
            }
            let as_item = judge_item(&entry, self.facts.now_ms);
            let refused = if judge::against_the_rules(&as_item) { Some(judge::Wait::Writer) } else { judge::live_now(&as_item, self.facts).err() };
            if let Some(wait) = refused {
                return Err(match wait {
                    judge::Wait::Target => "Your role does not stand above this person's",
                    _ => "You do not have permission to do this",
                }
                .into());
            }
        }
        self.store.add_removal_unsent(self.server, &out.ids.iter().map(hex::encode).collect::<Vec<_>>(), &self.facts.own_role)?;
        let taken = removal_log::take_in(self.store, self.server, &out.entries, self.facts, &Ours { master: &me, device: &device, sees: self.sees })?;
        if taken.new.len() != out.entries.len() {
            return Err("This could not be stored".into());
        }
        out.outcome = removal_log::settle(self.store, self.server, self.facts, eraser)?;
        let log = removal_log::log_of(self.store, self.server)?;
        out.counts = out.ids.iter().all(|id| log.judged.counts(id));
        Ok(out)
    }
}

fn judge_item(entry: &Entry, now_ms: i64) -> Item {
    let head = entry.head.clone();
    Item {
        id: entry.id, by: head.by, device: head.device, rank: head.rank, chain: head.chain, n: head.n, prev: head.prev, at: head.at,
        body: entry.body.clone(), arrived_ms: now_ms, settled: Settled::Nothing, began_ms: None,
    }
}

/// The imprint `version` carries, if the author really signed it over this post.
fn imprint_of(server: &str, mid: &str, post: &HeldPost, version: &HeldVersion) -> Option<(PostFacts, Imprint, WireImprint)> {
    let wire: WireImprint = serde_json::from_str(version.imprint.as_deref()?).ok()?;
    let (facts, imprint) = wire
        .of(&PostVersion {
            author: &post.author, mid, ts: post.ts, edited_at: version.edited_at, order_us: post.order_us,
            reply_to: post.reply_to.as_deref(), album: post.album.as_deref(), file_id: post.file_id.as_deref(), text: &version.text,
        })
        .ok()?;
    imprint.holds(server, &post.channel, &post.author, &facts).then_some((facts, imprint, wire))
}

/// Which earlier versions go along: the post as first sent when we hold it, then the newest.
/// Nine quick edits would push an original threat out otherwise.
fn choose_earlier(mut versions: Vec<Imprint>) -> Vec<Imprint> {
    versions.sort_by_key(|v| std::cmp::Reverse(v.edited_at));
    versions.dedup_by_key(|v| v.edited_at);
    let first = versions.last().filter(|v| v.edited_at.is_none()).cloned();
    if versions.len() > MAX_EARLIER_VERSIONS {
        match first {
            Some(first) => {
                versions.truncate(MAX_EARLIER_VERSIONS - 1);
                versions.push(first);
            }
            None => versions.truncate(MAX_EARLIER_VERSIONS),
        }
    }
    versions
}

/// What this device can prove about a post, and its file's name to travel beside the entry.
pub(crate) fn evidence_of(store: &MessageStore, server: &str, mid: &str, post: &HeldPost) -> Result<(Evidence, Option<Beside>), String> {
    let now = post.versions.first().ok_or("This post is not on this device")?;
    let removed = imprint_of(server, mid, post, now);
    let file_id = post.file_id.as_deref().filter(|id| !id.is_empty());
    let (facts, imprint, staff_name, beside) = match removed {
        Some((facts, imprint, wire)) => {
            let beside = wire.file.zip(file_id).map(|(f, id)| Beside { file_id: id.to_owned(), name: f.name, ext: f.ext, nsalt: f.nsalt, vthumb: f.vthumb });
            (facts, Some(imprint), None, beside)
        }
        None => {
            let card = file_id.map(|id| store.get_file_metadata(id)).transpose()?.flatten();
            let sha256 = card.as_ref().and_then(|c| c.sha256.as_deref()).and_then(removal_log::hash_of);
            let facts = PostFacts {
                mid: mid.to_owned(), ts: post.ts, order_us: post.order_us,
                reply_to: post.reply_to.clone().filter(|s| !s.is_empty()), album: post.album.clone().filter(|s| !s.is_empty()),
                file: card.as_ref().map(|c| FileFacts { sha256, size: c.size_bytes }),
            };
            let (mut name, mut beside) = (None, None);
            if let (Some(card), Some(_)) = (card, sha256) {
                let salt = salt()?;
                name = Some(name_value(&salt, &card.file_id, &card.file_name));
                beside = Some(Beside { file_id: card.file_id, name: card.file_name, ext: card.file_ext, nsalt: B64.encode(salt), vthumb: card.video_thumb });
            }
            (facts, None, name, beside)
        }
    };
    let earlier = post.versions.iter().skip(1).filter_map(|v| imprint_of(server, mid, post, v)).filter(|(f, i, _)| *f == facts && now.edited_at > i.edited_at).map(|(_, i, _)| i).collect();
    let evidence = Evidence { post: facts, edited_at: now.edited_at, imprint, staff_name, earlier: choose_earlier(earlier) };
    let beside = beside.filter(|b| b.fits(&post.author, &evidence));
    Ok((evidence, beside))
}

/// The block that supplies the imprint an entry of somebody else lacks, from our own copy of
/// the post, with the name under the AUTHOR's salt.
pub(super) fn complete_from_ours(store: &MessageStore, server: &str, item: &Item, at: usize, staff: &Evidence) -> Option<WirePost> {
    let Some(Act::Remove { author, posts, .. }) = item.act() else { return None };
    let (mid, _) = posts.get(at).filter(|_| staff.imprint.is_none())?;
    let mut post = store.removal_post(server, mid).ok()?.filter(|p| p.author == *author && p.channel == item.channel())?;
    // The version staff removed, which our copy may hold as an edit's replaced words.
    post.versions.retain(|v| v.edited_at == staff.edited_at);
    let (block, beside) = evidence_of(store, server, mid, &post).ok()?;
    block.completes(staff, server, item.channel(), author).then(|| WirePost { ev: None, beside, im: Some(B64.encode(block.encode())) })
}

/// Whether the day's word is due: our last one is a day old.
pub(crate) fn word_due(log: &ServerLog, device: &str, now_ms: i64) -> bool {
    !log.items.iter().any(|i| i.device == device && matches!(i.act(), Some(Act::Confirm { .. })) && i.at > now_ms.saturating_sub(SETTLE_MS) && log.judged.of(&i.id) != Verdict::Never)
}

#[cfg(test)]
#[path = "removal_write_tests.rs"]
mod tests;
