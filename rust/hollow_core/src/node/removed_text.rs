//! The words of a removed post, for who could read it when it was written and was away at
//! the removal (`staff-removal/DESIGN.md`, 4.4). One ask to one device, one answer back,
//! both through the server's room: never a page, never a push, never the chat.
//! What lands goes to the Archive's table alone.

use std::collections::{HashMap, HashSet};
use std::time::{Duration, Instant};

use super::crypto_handler::{BackfillSig, PkCache};
use super::olm_lane::{carry, NoSession};
use super::removal_seam::PostAt;
use super::removal_types::{Evidence, Head, TEXT_ASKS_PER_MINUTE, TEXT_ASK_DAYS, TEXT_ASK_IDS, TEXT_HOLDERS_PER_CONNECTION, TEXT_PAGE_BYTES};
use super::removal_wire::{RemovedText, TextVersion, WireHead};
use super::types::HavenMessage;
use crate::crdt::server_state::ServerState;
use crate::storage::MessageStore;

const DAY_MS: i64 = 24 * 60 * 60 * 1000;
const MINUTE: Duration = Duration::from_secs(60);
/// An ask nobody answered for this long is over, and another holder is asked.
const ANSWER_WAIT: Duration = Duration::from_secs(20);
/// Between two looks for posts without words.
const LOOK_EVERY: Duration = Duration::from_secs(if cfg!(test) { 1 } else { 15 });
/// A server at rest: every holder of this connection was asked, or nothing is missing.
const ASKERS_MAX: usize = 1_024;

struct OpenAsk {
    nonce: u64,
    device: String,
    channel: String,
    mids: HashSet<String>,
    at: Instant,
}

/// Our asks and what we answered, in memory alone.
#[derive(Default)]
pub(crate) struct TextAsks {
    /// One at a time per server.
    open: HashMap<String, OpenAsk>,
    /// Devices asked on this connection, per server and channel.
    tried: HashMap<(String, String), Vec<String>>,
    /// Devices that got their second chance already: logs traded, or a page cut short.
    again: HashSet<(String, String, String)>,
    sent: Vec<Instant>,
    looked_at: Option<Instant>,
    nonce: u64,
    /// As a holder: when we answered each identity.
    answered: HashMap<String, Vec<Instant>>,
}

fn within(stamps: &mut Vec<Instant>, now: Instant) -> usize {
    stamps.retain(|t| now.saturating_duration_since(*t) < MINUTE);
    stamps.len()
}

impl TextAsks {
    /// A new connection: everybody may be asked again, and nothing open will be answered.
    pub(crate) fn lose_connection(&mut self) {
        self.open.clear();
        self.tried.clear();
        self.again.clear();
    }

    /// Somebody opened the Archive card of a post without words: its channel is asked again.
    #[allow(dead_code)] // The Archive card (T4) calls it.
    pub(crate) fn ask_again(&mut self, sid: &str, cid: &str) {
        self.tried.remove(&(sid.to_owned(), cid.to_owned()));
        self.looked_at = None;
    }

    fn next_nonce(&mut self) -> u64 {
        if self.nonce == 0 {
            let mut seed = [0u8; 8];
            let _ = getrandom::fill(&mut seed);
            self.nonce = u64::from_le_bytes(seed) | 1;
        }
        self.nonce = self.nonce.wrapping_add(1);
        self.nonce
    }

    /// Whether `who` gets another answer now.
    fn may_answer(&mut self, who: &str, now: Instant) -> bool {
        if !self.answered.contains_key(who) && self.answered.len() >= ASKERS_MAX {
            self.answered.retain(|_, at| within(at, now) > 0);
            if self.answered.len() >= ASKERS_MAX {
                return false;
            }
        }
        let at = self.answered.entry(who.to_owned()).or_default();
        if within(at, now) >= TEXT_ASKS_PER_MINUTE as usize {
            return false;
        }
        at.push(now);
        true
    }
}

fn sorted(mut heads: Vec<Head>) -> Vec<Head> {
    heads.sort_by_key(|h| (h.chain, h.n, h.hash));
    heads
}

fn wire(heads: &[Head]) -> Vec<WireHead> {
    heads.iter().map(WireHead::of).collect()
}

fn dated(mid: &str) -> bool {
    super::mid_commit::is_mid1_shape(mid)
}

/// The posts of a channel whose words we lack and may have, newest first.
fn wanted(store: &MessageStore, state: &ServerState, local_master: &str, sid: &str, cid: &str, since: i64) -> Vec<String> {
    store
        .wordless_removed(sid, cid, since, 4 * TEXT_ASK_IDS)
        .unwrap_or_default()
        .into_iter()
        .filter(|(author, mid, ts)| {
            state.could_read_when_written(local_master, cid, *ts, dated(mid))
                // What our own clear, window or retention would drop is not fetched.
                && !store.channel_floor_refuses(sid, cid, *ts, Some(mid))
                && !store.history_refused(sid, *ts)
                && !store.words_erased(sid, author, mid)
                && store.removed_here(&PostAt { server: sid, channel: cid, author, mid, ts: *ts }).is_some()
        })
        .map(|(_, mid, _)| mid)
        .take(TEXT_ASK_IDS)
        .collect()
}

/// Asks for what is missing: staff first, at most three devices a channel and connection.
/// `has_log` = the device showed us a removal log; one without would drop the ask.
#[allow(clippy::too_many_arguments)]
pub(crate) fn step(
    asks: &mut TextAsks,
    store: &MessageStore,
    server_states: &HashMap<String, ServerState>,
    ws_room_peers: &HashMap<String, HashSet<String>>,
    has_log: &dyn Fn(&str, &str) -> bool,
    local_master: &str,
    local_device: &str,
    ws_cmd_tx: &tokio::sync::mpsc::UnboundedSender<super::ws_client::WsCommand>,
    now: Instant,
) {
    if asks.looked_at.is_some_and(|at| now.saturating_duration_since(at) < LOOK_EVERY) {
        return;
    }
    asks.looked_at = Some(now);
    asks.open.retain(|_, ask| now.saturating_duration_since(ask.at) < ANSWER_WAIT);
    let since = super::types::now_ms() - TEXT_ASK_DAYS * DAY_MS;
    for (sid, state) in server_states {
        if asks.open.contains_key(sid) || within(&mut asks.sent, now) >= TEXT_ASKS_PER_MINUTE as usize {
            continue;
        }
        // An erase we have not heard of would be undone by asking.
        if store.ask_log(|log| log.log_caught_up(sid)) != Some(true) {
            continue;
        }
        for cid in store.wordless_channels(sid, since) {
            let tried = asks.tried.get(&(sid.clone(), cid.clone())).cloned().unwrap_or_default();
            if tried.len() >= TEXT_HOLDERS_PER_CONNECTION {
                continue;
            }
            let here = ws_room_peers.get(sid).into_iter().flatten().filter(|d| !super::resolver::is_bare_master(d) && *d != local_device);
            let mut holders: Vec<String> = super::channel_asks::holders_among(state, here, &cid)
                .into_iter()
                .map(|h| h.device)
                .filter(|device| !tried.contains(device) && has_log(sid, device))
                .collect();
            holders.sort_by_key(|d| (std::cmp::Reverse(state.get_role(d).priority()), d.clone()));
            let Some(device) = holders.into_iter().next() else { continue };
            let mids = wanted(store, state, local_master, sid, &cid, since);
            if mids.is_empty() {
                continue;
            }
            let nonce = asks.next_nonce();
            let owner_heads = wire(&store.ask_log(|log| log.owner_heads(sid)).unwrap_or_default());
            let ask = HavenMessage::RemovedTextAsk { server_id: sid.clone(), channel_id: cid.clone(), nonce, mids: mids.clone(), owner_heads };
            // SECURITY: through the server's room. In a DM room an older phone that is just
            // leaving would be woken and show its loud banner.
            carry(ws_cmd_tx, &device, Some(sid), &ask, NoSession::Reach);
            asks.sent.push(now);
            asks.tried.entry((sid.clone(), cid.clone())).or_default().push(device.clone());
            asks.open.insert(sid.clone(), OpenAsk { nonce, device, channel: cid, mids: mids.into_iter().collect(), at: now });
            break;
        }
    }
}

/// Our answer to `from`, or silence. SECURITY: this is the text's one way out. Who asks must
/// be a partner who can see the channel now AND could read each post when it was written.
/// The owner's erase is looked for twice: in our log, and in theirs by its heads.
#[allow(clippy::too_many_arguments)]
pub(crate) fn answer(
    asks: &mut TextAsks,
    store: &MessageStore,
    state: Option<&ServerState>,
    from: &str,
    sid: &str,
    cid: &str,
    nonce: u64,
    mids: &[String],
    owner_heads: &[WireHead],
    now: Instant,
) -> Option<HavenMessage> {
    let state = state.filter(|s| super::crypto_handler::sync_partner(Some(s), from, Some(cid)) && !super::resolver::is_bare_master(from))?;
    let asker = super::resolver::resolve(from);
    let theirs: Option<Vec<Head>> = owner_heads.iter().map(WireHead::head).collect();
    let shaped = !mids.is_empty() && mids.len() <= TEXT_ASK_IDS && mids.iter().all(|m| crate::storage::messages::is_row_message_id(Some(m)));
    let theirs = theirs.filter(|_| shaped)?;
    if !asks.may_answer(&asker, now) {
        return None;
    }
    let page = |texts: Vec<RemovedText>, none: Vec<String>, heads_differ: bool, more: bool| HavenMessage::RemovedTextPage {
        server_id: sid.to_owned(), channel_id: cid.to_owned(), nonce, texts: texts.into(), none, heads_differ, more,
    };
    let (ours, caught_up) = store.ask_log(|log| (log.owner_heads(sid), log.log_caught_up(sid)))?;
    if !caught_up {
        return None;
    }
    if sorted(ours) != sorted(theirs) {
        store.ask_log(|log| log.open_log_ask(sid, from));
        return Some(page(Vec::new(), Vec::new(), true, false));
    }
    let (mut texts, mut none, mut more, mut room) = (Vec::new(), Vec::new(), false, TEXT_PAGE_BYTES);
    for mid in mids {
        let held = store.kept_words(sid, cid, mid).filter(|(author, ts, _)| {
            store.removed_here(&PostAt { server: sid, channel: cid, author, mid, ts: *ts }).is_some()
                && !store.words_erased(sid, author, mid)
                && state.could_read_when_written(&asker, cid, *ts, dated(mid))
        });
        let Some((author, _, mut versions)) = held else {
            none.push(mid.clone());
            continue;
        };
        // A post that got any words is never asked for again, so it rides whole or waits for
        // the next page. One too large for a page of its own keeps the removed version and the
        // one first sent, and loses the oldest between them.
        if versions.len() > 2
            && let Some(first) = versions.pop()
        {
            versions.insert(1, first);
        }
        let whole: usize = versions.iter().map(|v| words_in(v).len()).sum();
        if whole > room && !texts.is_empty() {
            more = true;
            continue;
        }
        let mut ride = Vec::new();
        for version in versions {
            let bytes = words_in(&version).len();
            if bytes > room {
                break;
            }
            room -= bytes;
            ride.push(version);
        }
        if !ride.is_empty() {
            texts.push(RemovedText { mid: mid.clone(), author, versions: ride.into() });
        }
    }
    Some(page(texts, none, false, more))
}

fn words_in(version: &TextVersion) -> &str {
    version.item.as_ref().map_or(version.text.as_str(), |item| item.t.as_str())
}

/// Lands an answer in the Archive's table, and says how many posts got their words. Only the
/// answer to our open ask, from the device we asked, for ids we named. SECURITY: writes
/// nothing else, so no chat row, index, count, mention or banner can come of it.
#[allow(clippy::too_many_arguments)]
pub(crate) fn land(
    asks: &mut TextAsks,
    store: &MessageStore,
    state: Option<&ServerState>,
    from: &str,
    local_master: &str,
    sid: &str,
    cid: &str,
    nonce: u64,
    texts: &[RemovedText],
    heads_differ: bool,
    more: bool,
) -> usize {
    let ours = asks.open.get(sid).is_some_and(|ask| ask.nonce == nonce && ask.device == from && ask.channel == cid);
    let Some(ask) = ours.then(|| asks.open.remove(sid)).flatten() else {
        hollow_log!("[HOLLOW-SECURITY] Dropped removed texts from {from}: they answer no ask of ours");
        return 0;
    };
    let Some(state) = state.filter(|s| super::crypto_handler::sync_partner(Some(s), from, Some(cid))) else { return 0 };
    let channel = (sid.to_owned(), cid.to_owned());
    if heads_differ {
        // The same holder once more, after the logs were traded.
        if asks.again.insert((channel.0.clone(), channel.1.clone(), from.to_owned()))
            && let Some(tried) = asks.tried.get_mut(&channel)
        {
            tried.retain(|d| d != from);
        }
        store.ask_log(|log| log.open_log_ask(sid, from));
        return 0;
    }
    let size: usize = texts.iter().flat_map(|t| &t.versions.kept).map(|v| words_in(v).len()).sum();
    if size > TEXT_PAGE_BYTES {
        hollow_log!("[HOLLOW-SECURITY] Dropped removed texts from {from}: {size} bytes");
        return 0;
    }
    let mut pk_cache = PkCache::new();
    let mut kept = 0;
    for text in texts.iter().filter(|t| ask.mids.contains(&t.mid)) {
        let Some(mark) = store.removed_mark(sid, cid, &text.mid).filter(|m| m.author == text.author) else { continue };
        let post = PostAt { server: sid, channel: cid, author: &mark.author, mid: &text.mid, ts: mark.ts };
        if store.removed_here(&post).is_none() || !state.could_read_when_written(local_master, cid, mark.ts, dated(&text.mid)) {
            continue;
        }
        let versions = proven(store, state, &post, &mark.entry, mark.block.as_deref(), &text.versions.kept, &mut pk_cache);
        if versions.is_empty() {
            hollow_log!("[HOLLOW-SECURITY] Dropped words for removed post {} from {from}: nothing proves them", text.mid);
            continue;
        }
        kept += usize::from(store.keep_removed_words(sid, &mark.author, &text.mid, &versions).unwrap_or(false));
    }
    // Cut short and worth something: the rest comes from the same holder, as often as it gives.
    if more
        && kept > 0
        && let Some(tried) = asks.tried.get_mut(&channel)
    {
        tried.retain(|d| d != from);
    }
    kept
}

/// The versions the author signed, the removed one first. An imprint's words and salt must
/// give the value it signed; without an imprint the original signature must hold. Either way
/// a device the author's roster has removed proves nothing past the server's cut.
fn proven(
    store: &MessageStore,
    state: &ServerState,
    post: &PostAt,
    entry: &str,
    block: Option<&str>,
    versions: &[TextVersion],
    pk_cache: &mut PkCache,
) -> Vec<TextVersion> {
    use base64::Engine as _;
    let own = block.and_then(|b| base64::engine::general_purpose::STANDARD.decode(b).ok()).and_then(|b| Evidence::decode(&b).ok());
    let id: Option<[u8; 32]> = hex::decode(entry).ok().and_then(|e| e.try_into().ok());
    let named = id.and_then(|id| store.ask_log(|log| log.evidence(&id, post)).flatten());
    let gate = state.post_gate();
    let blocks: Vec<Evidence> = [named, own]
        .into_iter()
        .flatten()
        .filter(|e| e.post.mid == post.mid && e.post.ts == post.ts && e.imprints_hold(post.server, post.channel, post.author))
        .collect();
    let mut signed = |version: &TextVersion| match version.item.as_deref() {
        Some(item) => {
            item.rm.is_none()
                && item.s == post.author
                && item.mid.as_deref() == Some(post.mid)
                && item.ts == post.ts
                && item.edited_at == version.edited_at
                && !super::post_proof::item_refused(&gate, post.server, post.channel, item, "removed")
                && super::sync_handler::verify_sync_item_sig(item, post.server, post.channel, pk_cache) == BackfillSig::Valid
        }
        None => blocks.iter().flat_map(|b| b.imprint.iter().chain(&b.earlier)).any(|imprint| {
            version.proven_by(imprint) && gate.allows(post.author, Some(&imprint.device), imprint.edited_at.unwrap_or(post.ts))
        }),
    };
    let mut out: Vec<TextVersion> = versions.iter().filter(|v| super::crypto_handler::message_body_fits(words_in(v)) && signed(v)).cloned().collect();
    out.sort_by_key(|v| std::cmp::Reverse(v.edited_at));
    out.dedup_by_key(|v| v.edited_at);
    // Where the entry says which version was removed, another one's words are not it.
    let removed = blocks.first().map(|b| b.edited_at);
    if removed.is_some_and(|at| out.first().is_none_or(|v| v.edited_at != at)) {
        return Vec::new();
    }
    out
}

#[cfg(test)]
#[path = "removed_text_tests.rs"]
mod tests;
