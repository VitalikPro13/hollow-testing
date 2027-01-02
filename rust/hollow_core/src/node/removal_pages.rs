//! Removed posts on channel pages: a holder gives their place without their words, an
//! asker takes the place only for an entry it holds, and a full copy from an older app
//! lands as the empty row, its words in the Archive of who could read them
//! (`staff-removal/DESIGN.md`, 4.3).

use super::crypto_handler::{BackfillSig, PkCache};
use super::removal_seam::{Held, PostAt};
use super::removal_types::Evidence;
use super::removal_wire::{RemovedItem, TextVersion};
use super::types::SyncMessageItem;
use crate::crdt::server_state::ServerState;
use crate::storage::MessageStore;

fn entry_of(hex_id: &str) -> Option<[u8; 32]> {
    hex::decode(hex_id).ok()?.try_into().ok()
}

fn evidence_of(block: &str) -> Option<Evidence> {
    use base64::Engine as _;
    Evidence::decode(&base64::engine::general_purpose::STANDARD.decode(block).ok()?).ok()
}

/// Replaces each removed post among `items` by its place: id, author, date, order number,
/// the entry and, where the entry carries no evidence of its own, the block the author's
/// imprint gave. SECURITY: built from nothing else, so no word, name, salt, file id or
/// signature can ride along. A row the log covers and the eraser has not reached counts too.
pub(crate) fn hold_back(store: &MessageStore, sid: &str, cid: &str, items: &mut [SyncMessageItem]) {
    let mids: Vec<String> = items.iter().filter_map(|i| i.mid.clone()).collect();
    let removed = store.removed_among(&mids);
    if removed.is_empty() && store.ask_log(|_| ()).is_none() {
        return;
    }
    for item in items.iter_mut() {
        let Some(mid) = item.mid.clone() else { continue };
        let author = super::resolver::resolve(&item.s);
        let post = PostAt { server: sid, channel: cid, author: &author, mid: &mid, ts: item.ts };
        let (entry, block) = match removed.get(&mid) {
            Some((entry, block)) => (entry.clone(), block.clone()),
            None => match store.ask_log(|log| log.covers(&post)).flatten() {
                Some(entry) => (hex::encode(entry), None),
                None => continue,
            },
        };
        // The entry travels by the log and brings its own.
        let told = entry_of(&entry).is_some_and(|id| store.ask_log(|log| log.evidence(&id, &post)).flatten().is_some());
        *item = place(&author, &mid, item.ts, item.order_us, entry, block.filter(|_| !told));
    }
}

fn place(author: &str, mid: &str, ts: i64, order_us: Option<i64>, id: String, ev: Option<String>) -> SyncMessageItem {
    SyncMessageItem {
        // SECURITY of the page: `s`, `t` and `ts` always stand, or 0.15 and 0.16 lose it whole.
        s: author.to_owned(), t: String::new(), ts, sig: None, pk: None, mid: Some(mid.to_owned()), edited_at: None, reply_to: None,
        file_id: None, file_meta: None, hidden_at: None, hidden_sig: None, hidden_pk: None, order_us, lp_digest: None, album: None, lp: None,
        reactions: Vec::new(), dev: None, hidden_dev: None, lp_dev: None, blob_pin: None, msg_ext: None, unreacts: Vec::new(), im: None,
        rm: Some(Box::new(RemovedItem { id, ev })),
    }
}

/// Lands the place of a removed post: whether the item passed. Only for an entry of ours
/// that waits or counts and names this post. For a whole person the author's imprint signs
/// the date; a place without one (an older post) gives way to a full copy dated outside the
/// range ([`make_way`]), so a holder that lies about the date hides nothing for good.
pub(crate) fn land_place(store: &MessageStore, sid: &str, cid: &str, msg: &SyncMessageItem, rm: &RemovedItem, local_peer: &str) -> bool {
    let Some(mid) = msg.mid.as_deref() else { return false };
    let Some(entry) = entry_of(&rm.id) else { return false };
    if super::resolver::resolve(&msg.s) != msg.s || crate::storage::messages::channel_mid_refused(mid, &msg.s, sid, cid) {
        return false;
    }
    let post = PostAt { server: sid, channel: cid, author: &msg.s, mid, ts: msg.ts };
    if !matches!(store.ask_log(|log| log.holds(&entry, &post)), Some(Held::Waits | Held::Counts)) || store.channel_floor_refuses(sid, cid, msg.ts, Some(mid)) {
        return false;
    }
    let proven = rm.ev.as_deref().and_then(evidence_of).filter(|ev| {
        ev.imprint.is_some()
            && ev.post.mid == mid
            && ev.post.ts == msg.ts
            && ev.post.order_us == msg.order_us
            && ev.imprints_hold(sid, cid, &msg.s)
    });
    if store.channel_message_exists(mid) {
        // A full copy we hold goes only by the eraser's hand, never by a page's word.
        return true;
    }
    // An entry with evidence of its own says which post; a person's says only whose and when.
    match store.ask_log(|log| log.evidence(&entry, &post)).flatten() {
        // A false date would leave the row where no full copy ever meets it.
        Some(named) if named.post.ts != msg.ts => return false,
        None if proven.is_none() && rm.ev.is_some() => return false,
        _ => {}
    }
    let is_mine = super::resolver::same_identity(&msg.s, local_peer);
    store
        .insert_empty_row(&post, is_mine, msg.order_us, &rm.id, rm.ev.as_deref().filter(|_| proven.is_some()))
        .inspect_err(|e| hollow_log!("[HOLLOW-REMOVAL] The place of a removed post in {sid}/{cid} was not kept: {e}"))
        .is_ok()
}

/// Asks `from` for its log once when its page names an entry we do not hold.
pub(crate) fn ask_for_unknown(store: &MessageStore, sid: &str, cid: &str, from: &str, items: &[SyncMessageItem]) {
    let unknown = items.iter().any(|item| {
        item.rm.as_ref().zip(item.mid.as_deref()).and_then(|(rm, mid)| Some((entry_of(&rm.id)?, mid))).is_some_and(|(entry, mid)| {
            let post = PostAt { server: sid, channel: cid, author: &item.s, mid, ts: item.ts };
            store.ask_log(|log| log.holds(&entry, &post)) == Some(Held::Unknown)
        })
    });
    if unknown {
        store.ask_log(|log| log.open_log_ask(sid, from));
    }
}

/// Before a verified full copy lands: an empty row no counting entry holds gives way to it
/// (its entry still waits, or the copy is dated outside a person's range).
pub(crate) fn make_way(store: &MessageStore, sid: &str, cid: &str, msg: &SyncMessageItem) {
    make_way_at(store, sid, cid, &msg.s, msg.mid.as_deref(), msg.ts);
}

pub(crate) fn make_way_at(store: &MessageStore, sid: &str, cid: &str, sender: &str, mid: Option<&str>, ts: i64) {
    let Some(mid) = mid.filter(|mid| store.row_removed_by(mid).is_some()) else { return };
    let author = super::resolver::resolve(sender);
    let post = PostAt { server: sid, channel: cid, author: &author, mid, ts };
    let ours = store.get_channel_message_owner(mid).is_some_and(|row| super::message_ops::channel_owner_allows(&row, sid, cid, sender));
    if ours && store.removed_here(&post).is_none() && !store.words_erased(sid, &author, mid) {
        let _ = store.drop_empty_row(sid, mid, &author);
    }
}

/// A live post as the page item it would be, for its words alone.
#[allow(clippy::too_many_arguments)]
pub(crate) fn live_item(
    sender: &str,
    text: &str,
    ts: i64,
    mid: &str,
    sig: Option<&str>,
    pk: Option<&str>,
    x: &super::crypto_handler::SignedExtras<'_>,
    dev: Option<&crate::crdt::operations::DevProof>,
) -> SyncMessageItem {
    let owned = |s: Option<&str>| s.map(str::to_owned);
    SyncMessageItem {
        t: text.to_owned(), sig: owned(sig), pk: owned(pk), reply_to: owned(x.reply_to), file_id: owned(x.file_id), lp_digest: owned(x.lp_digest),
        album: owned(x.album), blob_pin: x.blob_pin.map(|p| Box::new(p.to_owned())), msg_ext: x.ext.map(|e| Box::new(e.clone())),
        dev: dev.cloned().map(Box::new), rm: None, ..place(sender, mid, ts, x.order_us, String::new(), None)
    }
}

/// [`keep_late_words`] for a live copy its handler verified.
pub(crate) fn keep_live_words(state: &ServerState, sid: &str, cid: &str, item: &SyncMessageItem, local_peer: &str, db_path: &str, db_passphrase: &str) {
    if let Ok(store) = MessageStore::lease(db_path, db_passphrase) {
        keep_late_words(&store, Some(state), sid, cid, item, local_peer, &mut PkCache::new());
    }
}

/// The words of a full copy that landed as the empty row go to the Archive when we could
/// read the post when it was written, and nowhere otherwise.
pub(crate) fn keep_late_words(store: &MessageStore, state: Option<&ServerState>, sid: &str, cid: &str, msg: &SyncMessageItem, local_peer: &str, pk_cache: &mut PkCache) {
    let (Some(mid), Some(state)) = (msg.mid.as_deref(), state) else { return };
    if store.row_removed_by(mid).is_none() {
        return;
    }
    let author = super::resolver::resolve(&msg.s);
    let post = PostAt { server: sid, channel: cid, author: &author, mid, ts: msg.ts };
    let Some(entry) = store.removed_here(&post) else { return };
    // Another version than the one removed would stand in its place, and nobody would ask for
    // the right one any more.
    let named = entry_of(&entry).and_then(|id| store.ask_log(|log| log.evidence(&id, &post)).flatten());
    if named.is_some_and(|ev| ev.edited_at != msg.edited_at)
        || !state.could_read_when_written(&super::resolver::resolve(local_peer), cid, msg.ts, super::mid_commit::is_mid1_shape(mid))
        || super::sync_handler::verify_sync_item_sig(msg, sid, cid, pk_cache) != BackfillSig::Valid
    {
        return;
    }
    let _ = store.keep_removed_words(sid, &author, mid, &[words_of(msg)]);
}

/// A full copy's version as the Archive keeps it, without the card, file or reactions.
pub(crate) fn words_of(msg: &SyncMessageItem) -> TextVersion {
    if let Some(im) = msg.im.as_deref() {
        return TextVersion { edited_at: msg.edited_at, text: msg.t.clone(), tsalt: Some(im.tsalt.clone()), all: im.all, at: im.at.clone(), item: None };
    }
    let lp_digest = super::crypto_handler::backfill_lp_digest(msg.lp.as_deref(), msg.lp_digest.as_deref());
    let item = SyncMessageItem {
        lp: None, lp_digest, lp_dev: None, file_meta: None, reactions: Vec::new(), unreacts: Vec::new(), hidden_at: None, hidden_sig: None,
        hidden_pk: None, hidden_dev: None, rm: None, im: None, ..msg.clone()
    };
    TextVersion { edited_at: msg.edited_at, item: Some(Box::new(item)), ..TextVersion::default() }
}
