//! Channel pages around removed posts, store against store with the node's own request and
//! page builders.

use super::channel_asks::{ServedDay, ServedDays};
use super::sync_handler::{answer_request, answer_request_as, asc_page_end, channel_desc_request, channel_next_page_request, channel_sync_request, ingest_synced_channel_item};
use super::types::{HavenMessage, MessageEnvelope, SyncMessageItem};
use crate::identity::native_identity::NativeKeypair;
use crate::storage::MessageStore;

const SID: &str = "srv";
const CID: &str = "general";
const HOUR: i64 = 3_600_000;
/// `SYNC_LOOKBACK_MS`: how far below its newest post an ask reaches again.
const LOOKBACK: i64 = 30 * 60_000;

fn open() -> MessageStore {
    MessageStore::open(":memory:", &"ab".repeat(32)).unwrap()
}

fn key(tag: u8) -> NativeKeypair {
    NativeKeypair::from_secret_bytes(&[tag; 32])
}

fn plant(stores: &[&MessageStore], tag: u8, rows: &[(i64, String)]) {
    use base64::Engine as _;
    let kp = key(tag);
    let pk = base64::engine::general_purpose::STANDARD.encode(kp.public_key_protobuf());
    for store in stores {
        store.begin_transaction().unwrap();
        for (ts, mid) in rows {
            let text = format!("words of {mid}");
            let extras = super::crypto_handler::SignedExtras { mid: Some(mid), order_us: Some(ts * 1000), ..Default::default() };
            let (sig, pk) = super::crypto_handler::sign_message_versioned(&kp, &pk, "ch", &format!("{SID}:{CID}"), &kp.peer_id(), *ts, &extras, &text);
            let stored = store
                .insert_channel_message(SID, CID, &kp.peer_id(), &text, false, *ts, sig.as_deref(), pk.as_deref(), Some(mid), None, None, Some(ts * 1000), None, crate::storage::messages::RowV4::NONE)
                .unwrap();
            assert_eq!(stored, 1, "precondition: {mid} lands");
        }
        store.commit_transaction().unwrap();
    }
}

fn rows(prefix: &str, n: usize, from: i64, step: i64) -> Vec<(i64, String)> {
    (0..n as i64).map(|i| (from + i * step, format!("{prefix}-{i:05}"))).collect()
}

/// Leaves the empty row of each post, as staff removal does.
fn removed(store: &MessageStore, rows: &[(i64, String)]) {
    store.begin_transaction().unwrap();
    for (_, mid) in rows {
        store
            .conn_for_test()
            .execute(
                "UPDATE channel_messages SET text = '', signature = NULL, public_key = NULL, removed_by = ?2, hidden_at = 0 WHERE message_id = ?1",
                [mid.as_str(), &"ee".repeat(32)],
            )
            .unwrap();
    }
    store.commit_transaction().unwrap();
}

fn held(store: &MessageStore, rows: &[(i64, String)]) -> usize {
    rows.iter().filter(|(_, mid)| store.channel_message_exists(mid)).count()
}

/// A holder with its memory of served days, keyed by who asks.
struct Holder<'a> {
    store: &'a MessageStore,
    days: ServedDays,
}

impl<'a> Holder<'a> {
    fn new(store: &'a MessageStore) -> Self {
        Self { store, days: ServedDays::default() }
    }

    fn answer(&mut self, ask: &HavenMessage, old: bool) -> (Vec<SyncMessageItem>, bool, Option<super::types::RowCursor>, u32) {
        let now = std::time::Instant::now();
        let mut noted: Vec<ServedDay> = Vec::new();
        let page = answer_request_as(self.store, ask, old, &self.days.skip("asker", SID, CID, now), &mut noted);
        self.days.note("asker", SID, CID, &noted, now);
        let MessageEnvelope::ChannelSyncBatch { messages, has_more, gap_seen, total, .. } = page else { panic!("a page") };
        (messages, has_more == Some(true), gap_seen.and_then(|g| g.more), total)
    }
}

/// One catch-up of an app without staff removal: its pages in order, and the gap check's
/// continuations. Returns what was served, each item as `asker` took it.
fn old_catch_up(asker: &MessageStore, holder: &mut Holder) -> Vec<(i64, String)> {
    let mut served = Vec::new();
    let mut ask = super::sync_handler::with_ask(channel_sync_request(asker, SID, CID, true), 1);
    let gap_of = |ask: &HavenMessage| match ask {
        HavenMessage::ChannelSyncRequest { gap, .. } => gap.clone(),
        _ => None,
    };
    let gap = gap_of(&ask);
    let take = |items: &[SyncMessageItem], served: &mut Vec<(i64, String)>| {
        asker.begin_transaction().unwrap();
        for item in items {
            let mut item = item.clone();
            (item.im, item.rm) = (None, None);
            ingest_synced_channel_item(asker, SID, CID, &item, "somebody else", &mut Default::default());
            served.push((item.ts, item.mid.clone().unwrap()));
        }
        asker.commit_transaction().unwrap();
    };
    let mut gap_more = None;
    let mut keyset = false;
    for page in 0.. {
        assert!(page < 400, "the catch-up never ends");
        let (items, more, gap_next, _) = holder.answer(&ask, true);
        take(&items, &mut served);
        if page == 0 {
            gap_more = gap_next;
        }
        if !more {
            break;
        }
        let after = asc_page_end(&items, keyset).expect("a page that says more holds rows");
        keyset = true;
        ask = channel_next_page_request(asker, SID, CID, after, 2, false);
    }
    for _ in 0..20 {
        let Some(after) = gap_more.take() else { break };
        let mut next = super::sync_handler::with_ask(channel_sync_request(asker, SID, CID, true), 3);
        if let HavenMessage::ChannelSyncRequest { gap: g, gap_after, .. } = &mut next {
            (*g, *gap_after) = (gap.clone(), Some(Box::new(after)));
        }
        let (items, _, gap_next, _) = holder.answer(&next, true);
        take(&items, &mut served);
        gap_more = gap_next;
    }
    served
}

/// A member on 0.15.3 or 0.16 was away while `n` posts of a person it has no post of were
/// removed and 3,000 others came. From its second catch-up on, no holder serves it
/// anything older than its own lookback, and it still gets a post it missed.
fn raid(n: usize, holders: usize) {
    let now = super::types::now_ms();
    let stores: Vec<MessageStore> = (0..holders).map(|_| open()).collect();
    let all: Vec<&MessageStore> = stores.iter().collect();
    let asker = open();
    let base = rows("base", 60, now - 50 * HOUR, 1_000);
    plant(&[&all[..], &[&asker]].concat(), 1, &base);
    let raid = rows("raid", n, now - 30 * HOUR, 500);
    plant(&all, 9, &raid);
    let later = rows("later", 3_000, now - 20 * HOUR, 20_000);
    plant(&all, 2, &later);
    all.iter().for_each(|s| removed(s, &raid));

    let mut all: Vec<Holder> = stores.iter().map(Holder::new).collect();
    let first = old_catch_up(&asker, &mut all[0]);
    assert_eq!(held(&asker, &later), 3_000, "every post that stands arrives");
    assert!(first.iter().all(|(_, mid)| !mid.starts_with("raid")), "a removed post went to an app that refuses it");
    assert_eq!(held(&asker, &raid), 0);
    // An ask names each author's newest post it holds, and reaches 30 minutes below it.
    let reach = |mid: &str| if mid.starts_with("base") { base.last().unwrap().0 } else { later.last().unwrap().0 } - LOOKBACK;
    for round in 1..=2 * holders.max(2) {
        let served = old_catch_up(&asker, &mut all[round % holders]);
        let old: Vec<_> = served.iter().filter(|(ts, mid)| *ts < reach(mid)).collect();
        assert!(old.is_empty(), "catch-up {round} served {} post(s) below the lookback, first {:?}", old.len(), old.first());
    }
    let missed = rows("missed", 1, now - 25 * HOUR, 1);
    plant(&stores.iter().collect::<Vec<_>>(), 1, &missed);
    for holder in &mut all {
        old_catch_up(&asker, holder);
    }
    assert_eq!(held(&asker, &missed), 1, "a post it really missed still comes");
}

#[test]
fn an_old_app_back_from_a_raid_of_412_fetches_it_once() {
    raid(412, 1);
}

#[test]
fn an_old_app_back_from_a_raid_of_150_fetches_it_once() {
    raid(150, 1);
}

#[test]
fn an_old_app_back_from_a_raid_of_2500_fetches_it_once() {
    raid(2_500, 1);
}

#[test]
fn three_holders_taking_turns_serve_the_raid_to_an_old_app_no_more_often() {
    raid(412, 3);
}

/// One removal a day for a month: quiet for an old app that never had those posts, for one
/// that had them all, and from the third catch-up on for one that had some of them.
#[test]
fn a_removal_a_day_for_a_month_is_not_fetched_for_ever() {
    let now = super::types::now_ms();
    for (had, quiet_from) in [(0, 2), (2, 2), (1, 3)] {
        let (holder, asker) = (open(), open());
        let days = |prefix: &str, hour: i64| -> Vec<(i64, String)> { (1..30).map(|d| (now - d * 24 * HOUR + hour * 60_000, format!("{prefix}-{d:02}"))).collect() };
        for (tag, prefix, hour) in [(1, "seen", 0), (9, "gone-a", 2), (9, "gone-b", 3)] {
            plant(&[&holder], tag, &days(prefix, hour));
        }
        plant(&[&asker], 1, &days("seen", 0));
        if had > 0 {
            plant(&[&asker], 9, &days("gone-a", 2));
        }
        if had > 1 {
            plant(&[&asker], 9, &days("gone-b", 3));
        }
        plant(&[&holder, &asker], 1, &[(now, "newest".into())]);
        removed(&holder, &days("gone-a", 2));
        removed(&holder, &days("gone-b", 3));
        let mut holder = Holder::new(&holder);
        for round in 1..=4 {
            let served = old_catch_up(&asker, &mut holder);
            assert!(served.iter().all(|(_, mid)| !mid.starts_with("gone")), "a removed post went out");
            let old = served.iter().filter(|(ts, _)| *ts < now - LOOKBACK).count();
            assert!(round < quiet_from || old == 0, "had {had}: catch-up {round} served {old} old post(s)");
        }
    }
}

/// CHECK_016 4.5: the newest 100 posts removed. A newcomer on an old app must see history.
#[test]
fn an_old_newcomer_gets_the_newest_posts_that_stand() {
    let now = super::types::now_ms();
    let holder = open();
    let standing = rows("standing", 150, now - 10 * HOUR, 1_000);
    plant(&[&holder], 1, &standing);
    let gone = rows("gone", 100, now - 5 * HOUR, 1_000);
    plant(&[&holder], 9, &gone);
    removed(&holder, &gone);
    let ask = channel_desc_request(&open(), SID, CID, None, 100, 7);
    let (items, more, _, total) = Holder::new(&holder).answer(&ask, true);
    assert_eq!((items.len(), more, total), (100, true, 100), "a full page of what stands");
    assert!(items.iter().all(|i| i.mid.as_deref().unwrap().starts_with("standing")));
    // Short and "more" is what makes 0.16 leave its holder.
    let below = super::sync_handler::desc_page_next(&items).map(|(ts, mid)| (ts, Some(mid)));
    let (rest, more, _, _) = Holder::new(&holder).answer(&channel_desc_request(&open(), SID, CID, below, 100, 8), true);
    assert_eq!((rest.len(), more), (50, false));
}

/// Every page kind in one: no id, change or count tells an old app of a removed post.
#[test]
fn no_page_kind_names_a_removed_post_to_an_old_app() {
    let now = super::types::now_ms();
    let holder = open();
    let posts = rows("post", 6, now - 10 * HOUR, 1_000);
    plant(&[&holder], 1, &posts);
    removed(&holder, &posts[2..3]);
    holder.ready_change_keys_for_test();
    let gone = &posts[2].1;
    let mids: Vec<String> = posts.iter().map(|p| p.1.clone()).collect();
    let by_id = super::sync_handler::with_ask(
        HavenMessage::ChannelSyncRequest {
            server_id: SID.into(), channel_id: CID.into(), since_timestamp: i64::MAX, sender_timestamps: Default::default(), gap: None,
            partial_ok: true, until: None, newest_first: false, limit: None, from_row: None, until_mid: None, after_mid: None, ask: None,
            gap_after: None, changes: None, changes_after: None, mids: Some(mids),
        },
        1,
    );
    let empty = open();
    let mut compare = channel_sync_request(&empty, SID, CID, false);
    if let HavenMessage::ChannelSyncRequest { changes, gap, since_timestamp, .. } = &mut compare {
        let all = super::types::GapDigest { from: now - 24 * HOUR, until: now, days: vec![], rows_from: None };
        (*since_timestamp, *gap, *changes) = (now, Some(all.clone()), Some(Box::new(all)));
    }
    let asks = [
        by_id,
        super::sync_handler::with_ask(channel_sync_request(&empty, SID, CID, false), 2),
        channel_next_page_request(&empty, SID, CID, (posts[0].0, String::new()), 3, false),
        channel_desc_request(&empty, SID, CID, None, 100, 4),
        super::sync_handler::with_ask(compare, 5),
    ];
    for (i, ask) in asks.iter().enumerate() {
        let (items, _, _, total) = Holder::new(&holder).answer(ask, true);
        assert_eq!(items.len(), 5, "page kind {i}");
        assert!(items.iter().all(|item| item.mid.as_deref() != Some(gone)), "page kind {i} names it");
        assert_eq!(total, 5, "page kind {i} counts it");
        let (items, _, _, _) = Holder::new(&holder).answer(ask, false);
        assert_eq!(items.len(), 6, "page kind {i}: a new app gets its place");
    }
}

/// A server nobody removed anything in: the same pages to everybody, byte for byte.
#[test]
fn without_a_removal_the_pages_are_the_same_bytes() {
    let now = super::types::now_ms();
    let (holder, asker) = (open(), open());
    plant(&[&holder, &asker], 1, &rows("both", 40, now - 50 * HOUR, 1_000));
    plant(&[&holder], 2, &rows("missed", 300, now - 30 * HOUR, 1_000));
    holder.ready_change_keys_for_test();
    let asks = [
        super::sync_handler::with_ask(channel_sync_request(&asker, SID, CID, true), 1),
        channel_next_page_request(&asker, SID, CID, (now - 40 * HOUR, String::new()), 2, false),
        channel_desc_request(&asker, SID, CID, None, 100, 3),
    ];
    for ask in &asks {
        let bytes = |old| serde_json::to_vec(&answer_request_as(&holder, ask, old, &[], &mut Vec::new())).unwrap();
        assert_eq!(bytes(true), bytes(false));
        assert_eq!(bytes(false), serde_json::to_vec(&answer_request(&holder, ask)).unwrap());
    }
}

/// The memory of served days: twice, both digests unchanged, six hours, and bounded with
/// the heaviest identity paying.
#[test]
fn a_day_rests_after_it_was_served_twice() {
    let now = std::time::Instant::now();
    let day = ServedDay { day: 5, theirs: Some((1, 7)), ours: (2, 9) };
    let mut days = ServedDays::default();
    days.note("d", SID, CID, &[day], now);
    assert!(days.skip("d", SID, CID, now).is_empty(), "one page may have been lost");
    days.note("d", SID, CID, &[day], now);
    assert_eq!(days.skip("d", SID, CID, now), vec![day]);
    assert!(days.skip("another", SID, CID, now).is_empty() && days.skip("d", SID, "random", now).is_empty());
    assert!(days.skip("d", SID, CID, now + std::time::Duration::from_secs(6 * 3600)).is_empty(), "and then again");
    days.note("d", SID, CID, &[ServedDay { ours: (3, 9), ..day }], now);
    assert!(days.skip("d", SID, CID, now).is_empty(), "a day that changed starts over");
    for i in 0..super::channel_asks::COMPARE_KEYS_MAX + 50 {
        days.note("heavy", SID, &format!("c{i}"), &[day], now);
    }
    days.note("light", SID, CID, &[day], now);
    days.note("light", SID, CID, &[day], now);
    assert!(days.len_for_test() <= super::channel_asks::COMPARE_KEYS_MAX);
    assert_eq!(days.skip("light", SID, CID, now), vec![day]);
}

/// A new app's holder gives the place of a post the log covers, also while its full row still
/// stands (a restored backup, an eraser on its way). What an old app reads of it is a whole
/// item without words: one that left out `s`, `t` or `ts` would cost it the page.
#[test]
fn a_place_says_who_when_and_which_entry_and_an_old_app_can_read_it() {
    use super::removal_seam::{doubles::FixedLog, Target};
    let tmp = crate::test_tmp::tempdir().unwrap();
    let holder = MessageStore::open(tmp.path().join("h.db").to_str().unwrap(), &"ab".repeat(32)).unwrap();
    let now = super::types::now_ms();
    let posts = rows("post", 3, now - HOUR, 1_000);
    plant(&[&holder], 1, &posts);
    let log = std::sync::Arc::new(FixedLog::default());
    let target = Target::Post { channel: Some(CID.into()), mid: posts[1].1.clone(), author: key(1).peer_id() };
    log.counting.lock().unwrap().push(([7; 32], vec![target]));
    crate::storage::messages::removals::install_log(&holder, log);
    let ask = channel_desc_request(&open(), SID, CID, None, 100, 1);
    let (items, ..) = Holder::new(&holder).answer(&ask, false);
    assert_eq!(items.len(), 3);
    let json = serde_json::to_value(&items[1]).unwrap();
    let fields: Vec<&str> = json.as_object().unwrap().keys().map(String::as_str).collect();
    let mut fields_sorted = fields.clone();
    fields_sorted.sort();
    assert_eq!(fields_sorted, ["mid", "order_us", "rm", "s", "t", "ts"], "a place carries something of its post");
    assert_eq!(json["rm"]["id"], "07".repeat(32));
    let old: super::old_app::OldItem = serde_json::from_value(json).expect("0.16 reads the item");
    assert_eq!((old.s, old.t.as_str(), old.ts, old.mid, old.sig), (key(1).peer_id(), "", posts[1].0, Some(posts[1].1.clone()), None));
    assert!(items[0].rm.is_none() && items[0].sig.is_some(), "its neighbours ride whole");
}

/// What an asker takes of a place, and what gives way to a full copy.
#[test]
fn a_place_is_taken_only_for_an_entry_that_names_the_post() {
    use super::removal_seam::{doubles::FixedLog, Target};
    use super::removal_wire::RemovedItem;
    let tmp = crate::test_tmp::tempdir().unwrap();
    let author = key(9).peer_id();
    let post = |mid: &str| Target::Post { channel: Some(CID.into()), mid: mid.into(), author: author.clone() };
    let (counts, waits, back) = ([1; 32], [2; 32], [3; 32]);
    let fresh = |name: &str| {
        let store = MessageStore::open(tmp.path().join(name).to_str().unwrap(), &"ab".repeat(32)).unwrap();
        let log = std::sync::Arc::new(FixedLog::default());
        *log.counting.lock().unwrap() = vec![(counts, vec![post("p")]), (back, vec![post("q")])];
        *log.waiting.lock().unwrap() = vec![(waits, vec![post("w")])];
        *log.put_back.lock().unwrap() = vec![(back, vec![])];
        crate::storage::messages::removals::install_log(&store, log.clone());
        (store, log)
    };
    let place = |store: &MessageStore, mid: &str, entry: [u8; 32]| {
        let item: SyncMessageItem = serde_json::from_value(serde_json::json!({
            "s": author, "t": "smuggled words", "ts": 50, "mid": mid, "rm": RemovedItem { id: hex::encode(entry), ev: None },
        }))
        .unwrap();
        ingest_synced_channel_item(store, SID, CID, &item, "us", &mut Default::default());
        store.get_channel_message_text(mid)
    };
    let (store, log) = fresh("a.db");
    assert_eq!(place(&store, "p", counts).as_deref(), Some(""), "an entry that counts");
    assert_eq!(place(&store, "w", waits).as_deref(), Some(""), "one that waits");
    assert_eq!(place(&store, "q", back), None, "one put back");
    assert_eq!(place(&store, "x", counts), None, "one that names another post");
    assert_eq!(place(&store, "y", [9; 32]), None, "one we do not hold");
    // The entry's own evidence says when the post was written; the page said 50.
    for (mid, dated) in [("e", 50), ("f", 51)] {
        let facts = super::removal_types::PostFacts { mid: mid.into(), ts: dated, order_us: None, reply_to: None, album: None, file: None };
        let ev = super::removal_types::Evidence { post: facts, edited_at: None, imprint: None, staff_name: None, earlier: Vec::new() };
        let entry = [dated as u8; 32];
        log.counting.lock().unwrap().push((entry, vec![post(mid)]));
        log.evidence.lock().unwrap().push((entry, ev, None));
        assert_eq!(place(&store, mid, entry).is_some(), dated == 50, "evidence dated {dated}");
    }
    // A page's word never empties a row we hold: only the eraser does.
    plant(&[&store], 9, &[(50, "held".into())]);
    log.waiting.lock().unwrap().push(([4; 32], vec![post("held")]));
    assert_eq!(place(&store, "held", [4; 32]).as_deref(), Some("words of held"));
    // While the entry waits, a full and verified copy replaces its empty row.
    let donor = open();
    plant(&[&donor], 9, &[(50, "w".into()), (50, "p".into())]);
    let MessageEnvelope::ChannelSyncBatch { messages, .. } = answer_request(&donor, &channel_desc_request(&open(), SID, CID, None, 9, 1)) else { panic!("a page") };
    for item in &messages {
        ingest_synced_channel_item(&store, SID, CID, item, "us", &mut Default::default());
    }
    assert_eq!(store.get_channel_message_text("w").as_deref(), Some("words of w"));
    assert_eq!(store.get_channel_message_text("p").as_deref(), Some(""));
}

/// Hidden with its person, its card and pieces not moved yet: nothing leaves, for another
/// device of ours neither, which still gets the file of a post its author deleted.
#[test]
fn a_removed_posts_bytes_leave_for_nobody_not_even_our_own_device() {
    use super::removal_seam::Target;
    let tmp = crate::test_tmp::tempdir().unwrap();
    unsafe { std::env::set_var("HOLLOW_DATA_DIR", tmp.path()) };
    let (path, pass) = (tmp.path().join("messages.db").to_str().unwrap().to_owned(), "ab".repeat(32));
    let store = MessageStore::open(&path, &pass).unwrap();
    let vault = crate::vault::content_store::ContentStore::open(&path, &pass, &tmp.path().join("vault")).unwrap();
    let (me, alex, cid) = (key(1).peer_id(), key(9).peer_id(), "c1".repeat(32));
    let states = std::collections::HashMap::from([(SID.to_string(), super::message_ops::test_members_state(SID, &[CID], &[&me, &alex]))]);
    plant(&[&store], 9, &[(50, "p".into())]);
    let fid = "f1".repeat(32);
    store.conn_for_test().execute("UPDATE channel_messages SET file_id = ?1", [&fid]).unwrap();
    store
        .insert_file_metadata(&fid, "a.png", "png", "image/png", 9, 0, true, None, None, Some("p"), "channel", &format!("{SID}:{CID}"), &alex, false, 5, None, None, None)
        .unwrap();
    store.conn_for_test().execute("UPDATE files SET content_id = ?1", [&cid]).unwrap();
    vault.store_shard(SID, &cid, 0, 1, 0, 9, crate::vault::content_store::StorageTier::Standard, b"piece").unwrap();
    let whole = || super::file_handler::withheld_from(&store, &store.get_file_metadata(&fid).unwrap().unwrap(), &me, &me);
    let piece = || super::vault_ops::shard_serve_refused(&states, &vault, &store, &me, &me, SID, &cid);
    assert_eq!((whole(), piece()), (false, None), "precondition: our own device gets both");
    let person = Target::Person { person: alex.clone(), from: 0, through: 99 };
    store.hide_removed(SID, &"ee".repeat(32), &[person]).unwrap();
    assert!(whole(), "the file left between the hiding and the erasing");
    assert!(matches!(store.next_erase_job().unwrap(), crate::storage::messages::removals::EraseJob::Done));
    assert_eq!(piece(), Some("staff removed its post"));
}
