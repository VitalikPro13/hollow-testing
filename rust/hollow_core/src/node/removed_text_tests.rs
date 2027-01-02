//! Who gets the words of a removed post, and what proves them.

use std::sync::atomic::Ordering;
use std::sync::Arc;

use super::*;
use crate::crdt::operations::{CrdtPayload, JoinAsk};
use crate::crdt::testkeys::keys;
use crate::node::removal_seam::{doubles::FixedLog, Target};
use crate::node::types::SyncMessageItem;
use crate::storage::messages::removals::install_log;
use crate::storage::messages::{ChannelInsert, RowV4, StampLimit};

const KEY: &str = "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff";
const ENTRY: [u8; 32] = [0xe1; 32];
const HOUR: i64 = 3_600_000;

/// The owner (1) founded it a day ago; Alex (2) and Bo (3) came ten hours ago.
struct Town {
    _tmp: crate::test_tmp::TestDir,
    state: ServerState,
    sid: String,
    cid: String,
    now: i64,
}

fn who(tag: u8) -> String {
    keys(tag).1
}

impl Town {
    fn new() -> Self {
        let tmp = crate::test_tmp::tempdir().unwrap();
        unsafe { std::env::set_var("HOLLOW_DATA_DIR", tmp.path()) };
        let (kp, owner, pk) = keys(1);
        let (mut state, _) = ServerState::found("S".into(), owner, kp, pk);
        let sid = state.server_id.clone();
        for tag in [2, 3] {
            let ask = JoinAsk::sign(&sid, 1, &keys(tag).0);
            state.author_checked(CrdtPayload::MemberAdded { peer_id: who(tag), display_name: "m".into(), follow: None, ask: Some(ask) }).expect("admitted");
        }
        let now = super::super::types::now_ms();
        for spans in state.member_record.values_mut() {
            spans[0].from_ms = (now - 10 * HOUR) as u64;
        }
        let cid = format!("{}-general", &sid[..8]);
        Self { _tmp: tmp, state, sid, cid, now }
    }

    fn store(&self, name: &str) -> (MessageStore, Arc<FixedLog>) {
        let store = MessageStore::open(self._tmp.path().join(name).to_str().unwrap(), KEY).unwrap();
        let log = Arc::new(FixedLog::default());
        log.caught_up.store(true, Ordering::Relaxed);
        install_log(&store, log.clone());
        (store, log)
    }

    fn mid(&self, n: u8) -> String {
        super::super::mid_commit::mint_with_nonce(&who(2), &format!("{}:{}", self.sid, self.cid), &[n; 12])
    }

    /// A post of Alex's as his app signs it.
    fn item(&self, mid: &str, ts: i64, edited_at: Option<i64>, text: &str) -> SyncMessageItem {
        let (kp, _, pk) = keys(2);
        let extras = super::super::crypto_handler::SignedExtras { mid: Some(mid), order_us: Some(ts * 1000), ..Default::default() };
        let (sig, pk) = super::super::crypto_handler::sign_message_versioned(
            &kp, &pk, "ch", &format!("{}:{}", self.sid, self.cid), &kp.peer_id(), edited_at.unwrap_or(ts), &extras, text,
        );
        super::super::removal_pages::live_item(&who(2), text, ts, mid, sig.as_deref(), pk.as_deref(), &extras, None).edited(edited_at)
    }

    fn keep(&self, store: &MessageStore, item: &SyncMessageItem) -> ChannelInsert {
        store
            .insert_channel_message_judged(
                &self.sid, &self.cid, &item.s, &item.t, false, item.ts, item.sig.as_deref(), item.pk.as_deref(), item.mid.as_deref(), None, None, item.order_us,
                None, RowV4::NONE,
            )
            .unwrap()
    }

    fn remove(&self, store: &MessageStore, log: &FixedLog, mid: &str) {
        let target = [Target::Post { channel: Some(self.cid.clone()), mid: mid.into(), author: who(2) }];
        log.counting.lock().unwrap().push((ENTRY, target.to_vec()));
        store.hide_removed(&self.sid, &hex::encode(ENTRY), &target).unwrap();
    }

    /// The place without words, as Bo's device has it after the channel page.
    fn place(&self, store: &MessageStore, mid: &str, ts: i64) {
        let author = who(2);
        let post = PostAt { server: &self.sid, channel: &self.cid, author: &author, mid, ts };
        assert!(store.insert_empty_row(&post, false, Some(ts * 1000), &hex::encode(ENTRY), None).unwrap());
    }

    fn ask(&self, asks: &mut TextAsks, device: &str, mids: &[&str]) -> u64 {
        let nonce = asks.next_nonce();
        let mids = mids.iter().map(|m| (*m).to_owned()).collect();
        asks.open.insert(self.sid.clone(), OpenAsk { nonce, device: device.into(), channel: self.cid.clone(), mids, at: Instant::now() });
        nonce
    }

    fn answer(&self, store: &MessageStore, from: &str, mids: &[&str], heads: &[WireHead]) -> Option<(Vec<RemovedText>, Vec<String>, bool, bool)> {
        let mids: Vec<String> = mids.iter().map(|m| (*m).to_owned()).collect();
        match answer(&mut TextAsks::default(), store, Some(&self.state), from, &self.sid, &self.cid, 7, &mids, heads, Instant::now())? {
            HavenMessage::RemovedTextPage { texts, none, heads_differ, more, .. } => Some((texts.kept, none, heads_differ, more)),
            other => panic!("{other:?}"),
        }
    }

    fn land(&self, store: &MessageStore, texts: &[RemovedText]) -> usize {
        let mut asks = TextAsks::default();
        let mids: Vec<&str> = texts.iter().map(|t| t.mid.as_str()).collect();
        let nonce = self.ask(&mut asks, &who(1), &mids);
        land(&mut asks, store, Some(&self.state), &who(1), &who(3), &self.sid, &self.cid, nonce, texts, false, false)
    }
}

trait Edited {
    fn edited(self, at: Option<i64>) -> Self;
}

impl Edited for SyncMessageItem {
    fn edited(mut self, at: Option<i64>) -> Self {
        self.edited_at = at;
        self
    }
}

fn words(store: &MessageStore) -> Vec<Option<String>> {
    let mut stmt = store.conn_for_test().prepare("SELECT text FROM removed_posts ORDER BY message_id").unwrap();
    stmt.query_map([], |r| r.get(0)).unwrap().map(Result::unwrap).collect()
}

/// Bo was away: he gets the words into the Archive, the earlier version too, and nothing
/// else of his changes. A joiner with a changed app who asks gets none.
#[test]
fn a_member_who_was_away_gets_the_words_for_the_archive_alone() {
    let mut town = Town::new();
    let (holder, holder_log) = town.store("holder.db");
    let (bo, bo_log) = town.store("bo.db");
    let (mid, ts) = (town.mid(1), town.now - 5 * HOUR);
    assert_eq!(town.keep(&holder, &town.item(&mid, ts, None, "a threat")), ChannelInsert::Stored);
    let edit = town.item(&mid, ts, Some(ts + 9), "hello");
    assert!(holder.edit_channel_message(&mid, "hello", ts + 9, edit.sig.as_deref(), edit.pk.as_deref(), None, StampLimit::stored(town.now)).unwrap());
    town.remove(&holder, &holder_log, &mid);
    town.place(&bo, &mid, ts);
    bo_log.counting.lock().unwrap().clone_from(&holder_log.counting.lock().unwrap());

    let chat = || {
        let count = |sql: &str| bo.conn_for_test().query_row(sql, [], |r| r.get::<_, i64>(0)).unwrap();
        (count("SELECT COUNT(*) FROM channel_messages WHERE text <> ''"), count("SELECT COUNT(*) FROM channel_messages_fts WHERE channel_messages_fts MATCH 'hello OR threat'"), bo.count_all_unread_channel(&town.sid, &town.cid))
    };
    let before = chat();
    let (texts, none, differ, more) = town.answer(&holder, &who(3), &[&mid], &[]).expect("an answer");
    assert_eq!((texts.len(), none.len(), differ, more), (1, 0, false, false));
    assert_eq!(town.land(&bo, &texts), 1);
    assert_eq!(words(&bo), vec![Some("hello".into())]);
    assert_eq!(bo.kept_words(&town.sid, &town.cid, &mid).unwrap().2.len(), 2, "the threat before the edit came along");
    assert_eq!(chat(), before);

    // Joined five minutes after the post.
    town.state.member_record.get_mut(&who(3)).unwrap()[0].from_ms = (ts + 5 * 60_000) as u64;
    let (texts, none, ..) = town.answer(&holder, &who(3), &[&mid], &[]).unwrap();
    assert!(texts.is_empty() && none == [mid.clone()], "a joiner was handed the words");
    assert!(town.answer(&holder, &who(5), &[&mid], &[]).is_none(), "a stranger hears nothing at all");
    // His own app does not take them either, whoever hands them out.
    let (late, late_log) = town.store("late.db");
    town.place(&late, &mid, ts);
    late_log.counting.lock().unwrap().clone_from(&holder_log.counting.lock().unwrap());
    let word = RemovedText { mid: mid.clone(), author: who(2), versions: holder.kept_words(&town.sid, &town.cid, &mid).unwrap().2.into() };
    assert_eq!(town.land(&late, &[word]), 0);
}

/// A full copy of a removed post from an old app: its words go to the Archive of who could
/// read it then, signed as they are, and only as the version that was removed.
#[test]
fn the_words_of_a_late_copy_are_kept_by_the_same_rules() {
    let mut town = Town::new();
    let (mid, ts) = (town.mid(1), town.now - 5 * HOUR);
    let item = town.item(&mid, ts, None, "late words");
    let keep = |town: &Town, name: &str, item: &SyncMessageItem, removed_version: Option<Option<i64>>| {
        let (bo, log) = town.store(name);
        log.counting.lock().unwrap().push((ENTRY, vec![Target::Post { channel: Some(town.cid.clone()), mid: mid.clone(), author: who(2) }]));
        if let Some(edited_at) = removed_version {
            let post = crate::node::removal_types::PostFacts { mid: mid.clone(), ts, order_us: Some(ts * 1000), reply_to: None, album: None, file: None };
            log.evidence.lock().unwrap().push((ENTRY, Evidence { post, edited_at, imprint: None, staff_name: None, earlier: Vec::new() }, None));
        }
        assert_eq!(town.keep(&bo, item), ChannelInsert::Removed);
        crate::node::removal_pages::keep_late_words(&bo, Some(&town.state), &town.sid, &town.cid, item, &who(3), &mut PkCache::new());
        words(&bo).remove(0)
    };
    assert_eq!(keep(&town, "was-there.db", &item, None).as_deref(), Some("late words"));
    assert_eq!(keep(&town, "the-version.db", &item, Some(None)).as_deref(), Some("late words"));
    assert_eq!(keep(&town, "another-version.db", &item, Some(Some(ts + 9))), None, "the removed version is another one");
    assert_eq!(keep(&town, "forged.db", &SyncMessageItem { t: "false words".into(), ..item.clone() }, None), None);
    town.state.member_record.get_mut(&who(3)).unwrap()[0].from_ms = (ts + 60_000) as u64;
    assert_eq!(keep(&town, "joiner.db", &item, None), None);
}

/// Nobody puts words into Alex's mouth.
#[test]
fn only_words_the_author_signed_land() {
    let town = Town::new();
    let (mid, ts) = (town.mid(1), town.now - 5 * HOUR);
    let version = |item: SyncMessageItem| RemovedText { mid: mid.clone(), author: who(2), versions: vec![TextVersion { edited_at: item.edited_at, item: Some(Box::new(item)), ..TextVersion::default() }].into() };
    let good = town.item(&mid, ts, None, "true words");
    let cases: [(&str, RemovedText, bool); 7] = [
        ("signed for another date", version(town.item(&mid, ts + 1, None, "true words")), false),
        ("good signature", version(good.clone()), true),
        ("other words", version(SyncMessageItem { t: "false words".into(), ..good.clone() }), false),
        ("another date", version(SyncMessageItem { ts: ts + 1, ..good.clone() }), false),
        ("no signature", version(SyncMessageItem { sig: None, ..good.clone() }), false),
        ("bare words", RemovedText { mid: mid.clone(), author: who(2), versions: vec![TextVersion { text: "true words".into(), ..TextVersion::default() }].into() }, false),
        ("another author", RemovedText { author: who(3), ..version(good.clone()) }, false),
    ];
    for (n, (what, text, lands)) in cases.into_iter().enumerate() {
        let (bo, log) = town.store(&format!("bo{n}.db"));
        town.place(&bo, &mid, ts);
        log.counting.lock().unwrap().push((ENTRY, vec![Target::Post { channel: Some(town.cid.clone()), mid: mid.clone(), author: who(2) }]));
        assert_eq!(town.land(&bo, &[text]), usize::from(lands), "{what}");
    }
    // No entry of ours covers the post any more.
    let (bo, _) = town.store("uncovered.db");
    town.place(&bo, &mid, ts);
    assert_eq!(town.land(&bo, &[version(good)]), 0);
}

#[test]
fn only_the_answer_to_our_open_ask_is_read() {
    let town = Town::new();
    let (mid, ts) = (town.mid(1), town.now - 5 * HOUR);
    let (bo, log) = town.store("bo.db");
    town.place(&bo, &mid, ts);
    log.counting.lock().unwrap().push((ENTRY, vec![Target::Post { channel: Some(town.cid.clone()), mid: mid.clone(), author: who(2) }]));
    let item = town.item(&mid, ts, None, "words");
    let text = [RemovedText { mid: mid.clone(), author: who(2), versions: vec![TextVersion { item: Some(Box::new(item)), ..TextVersion::default() }].into() }];
    let other = town.mid(2);
    let try_with = |from: &str, channel: &str, ask_for: &str, skew: u64, late: bool| {
        let mut asks = TextAsks::default();
        let nonce = town.ask(&mut asks, &who(1), &[ask_for]);
        if late {
            asks.lose_connection();
        }
        land(&mut asks, &bo, Some(&town.state), from, &who(3), &town.sid, channel, nonce.wrapping_add(skew), &text, false, false)
    };
    assert_eq!(try_with(&who(2), &town.cid, &mid, 0, false), 0, "from a device we did not ask");
    assert_eq!(try_with(&who(1), "another", &mid, 0, false), 0, "for another channel");
    assert_eq!(try_with(&who(1), &town.cid, &mid, 1, false), 0, "under another nonce");
    assert_eq!(try_with(&who(1), &town.cid, &mid, 0, true), 0, "from a connection that is gone");
    assert_eq!(try_with(&who(1), &town.cid, &other, 0, false), 0, "for a post we did not name");
    assert_eq!(try_with(&who(1), &town.cid, &mid, 0, false), 1, "precondition: the answer itself lands");
}

/// The owner's erase, whoever hears of it first.
#[test]
fn erased_words_are_neither_served_nor_taken() {
    let town = Town::new();
    let (mid, ts) = (town.mid(1), town.now - 5 * HOUR);
    let (holder, log) = town.store("holder.db");
    town.keep(&holder, &town.item(&mid, ts, None, "an address"));
    town.remove(&holder, &log, &mid);
    let head = Head { chain: [1; 32], n: 4, hash: [2; 32] };
    // The asker knows an erase of the owner's the holder has not heard of, or the reverse.
    let (texts, _, differ, _) = town.answer(&holder, &who(3), &[&mid], &[WireHead::of(&head)]).unwrap();
    assert!(differ && texts.is_empty());
    assert_eq!(*log.asked.lock().unwrap(), vec![who(3)], "the logs are traded first");
    log.owner.lock().unwrap().push(head.clone());
    assert!(town.answer(&holder, &who(3), &[&mid], &[]).unwrap().2);
    assert_eq!(town.answer(&holder, &who(3), &[&mid], &[WireHead::of(&head)]).unwrap().0.len(), 1, "precondition: equal heads are served");
    log.caught_up.store(false, Ordering::Relaxed);
    assert!(town.answer(&holder, &who(3), &[&mid], &[WireHead::of(&head)]).is_none(), "a holder behind on the log says nothing");
    log.caught_up.store(true, Ordering::Relaxed);
    // The log knows it before the eraser came by.
    log.erased.lock().unwrap().push((who(2), mid.clone(), 9));
    let (texts, none, ..) = town.answer(&holder, &who(3), &[&mid], &[WireHead::of(&head)]).unwrap();
    assert!(texts.is_empty() && none == [mid.clone()]);
    // An odd head refuses the whole ask.
    let odd = WireHead { chain: "no hash".into(), n: 1, hash: "x".into() };
    assert!(town.answer(&holder, &who(3), &[&mid], &[odd]).is_none());
}

#[test]
fn an_answer_is_bounded_and_says_when_more_is_left() {
    let town = Town::new();
    let (holder, log) = town.store("holder.db");
    let long = "w".repeat(60_000);
    let mids: Vec<String> = (0..6).map(|n| town.mid(n)).collect();
    for (n, mid) in mids.iter().enumerate() {
        town.keep(&holder, &town.item(mid, town.now - 5 * HOUR + n as i64, None, &long));
        town.remove(&holder, &log, mid);
    }
    let named: Vec<&str> = mids.iter().map(String::as_str).collect();
    let (texts, none, _, more) = town.answer(&holder, &who(3), &named, &[]).unwrap();
    assert_eq!((texts.len(), none.len(), more), (4, 0, true));
    let many: Vec<&str> = std::iter::repeat_n(named[0], TEXT_ASK_IDS + 1).collect();
    assert!(town.answer(&holder, &who(3), &many, &[]).is_none());
    let mut asks = TextAsks::default();
    let now = Instant::now();
    let ask = [mids[0].clone()];
    let answered = (0..10).filter(|_| answer(&mut asks, &holder, Some(&town.state), &who(3), &town.sid, &town.cid, 7, &ask, &[], now).is_some()).count();
    assert_eq!(answered, TEXT_ASKS_PER_MINUTE as usize, "answers a minute");
    let served = (0..10).filter(|_| asks.may_answer("bo", now)).count();
    assert_eq!(served, TEXT_ASKS_PER_MINUTE as usize, "per identity");
    assert!(asks.may_answer("alex", now) && asks.may_answer("bo", now + MINUTE));
}

/// `could_read_when_written`, fact by fact.
#[test]
fn who_could_read_it_when_it_was_written() {
    use crate::crdt::hlc::HlcTimestamp;
    use crate::crdt::server_state::ChannelVisibility;
    let town = Town::new();
    let post = town.now - 5 * HOUR;
    let at = |h: i64| HlcTimestamp { physical_ms: (town.now + h * HOUR) as u64, counter: 0, actor: who(1) };
    let can = |state: &ServerState, dated: bool| state.could_read_when_written(&who(3), &town.cid, post, dated);
    let with = |change: &dyn Fn(&mut ServerState)| {
        let mut state = town.state.clone();
        state.stamps.channels.entry(town.cid.clone()).or_default();
        change(&mut state);
        state
    };
    assert!(can(&town.state, true), "an open channel nobody ever changed");
    assert!(!can(&town.state, false), "an older id: no date does not mean no change");
    let span = |from: i64, until: u64| with(&|s| {
        let span = &mut s.member_record.get_mut(&who(3)).unwrap()[0];
        (span.from_ms, span.until_ms) = ((post + from) as u64, until);
    });
    assert!(can(&span(0, u64::MAX), true) && !can(&span(1, u64::MAX), true), "no ten minutes of grace");
    let back = with(&|s| {
        let spans = s.member_record.get_mut(&who(3)).unwrap();
        let again = spans[0].clone();
        spans[0].until_ms = (post - HOUR) as u64;
        spans.push(again);
        spans[1].from_ms = (post + HOUR) as u64;
    });
    assert!(!can(&back, true), "written between his two memberships");
    assert!(!can(&with(&|s| drop(s.member_record.remove(&who(3)))), true), "no record");
    let changed = |h: i64| with(&|s| s.stamps.channels.get_mut(&town.cid).unwrap().visibility = Some(at(h)));
    assert!(can(&changed(-6), true) && !can(&changed(-4), true), "the gate changed after the post");
    let gated = |rank_since: i64| with(&|s| {
        s.channels.get_mut(&town.cid).unwrap().visibility = ChannelVisibility::ModeratorPlus;
        s.stamps.channels.get_mut(&town.cid).unwrap().visibility = Some(at(-9));
        s.roles.insert(who(3), crate::crdt::admin_lww::AdminLwwReg::new(crate::crdt::operations::MemberRole::Moderator, at(rank_since), 255));
    });
    assert!(can(&gated(-6), true) && !can(&gated(-4), true), "a moderator since after the post");
    let granted = |since: i64, until: i64| with(&|s| {
        s.channels.get_mut(&town.cid).unwrap().visibility = ChannelVisibility::AdminPlus;
        s.stamps.channels.get_mut(&town.cid).unwrap().visibility = Some(at(-9));
        let reg = crate::crdt::admin_lww::AdminLwwReg::new((town.now + until * HOUR) as u64, at(since), 255);
        s.channel_grants.entry(town.cid.clone()).or_default().insert(who(3), reg);
    });
    assert!(can(&granted(-6, 5), true) && !can(&granted(-4, 5), true) && !can(&granted(-6, -1), true), "late, and expired");
    // By label: the channel's list and his own label both date from before the post.
    let labelled = |list_since: i64, his_since: Option<i64>| with(&|s| {
        s.labels.insert("crew".into(), serde_json::from_value(serde_json::json!({ "label_id": "crew", "name": "Crew", "color": "#fff" })).expect("a label"));
        s.channels.get_mut(&town.cid).unwrap().visibility_labels = vec!["crew".into()];
        s.stamps.channels.get_mut(&town.cid).unwrap().vis_labels = Some(at(list_since));
        if let Some(since) = his_since {
            s.label_assignments.insert(who(3), vec!["crew".into()]);
            s.stamps.assigned.entry(who(3)).or_default().insert("crew".into(), at(since));
        }
    });
    assert!(can(&labelled(-9, Some(-6)), true), "had the label");
    assert!(!can(&labelled(-9, Some(-4)), true), "got the label after the post");
    assert!(!can(&labelled(-4, Some(-6)), true), "the channel's list changed after the post");
    assert!(!can(&labelled(-9, None), true), "cannot see it today");
    let undated = with(&|s| {
        s.labels = labelled(-9, None).labels;
        s.channels.get_mut(&town.cid).unwrap().visibility_labels = vec!["crew".into()];
        s.stamps.channels.get_mut(&town.cid).unwrap().vis_labels = Some(at(-9));
        s.label_assignments.insert(who(3), vec!["crew".into()]);
    });
    assert!(!can(&undated, true), "a label nobody dated");
    let owner = town.state.could_read_when_written(&who(1), &town.cid, post, false);
    assert!(owner, "the owner sees every channel, always");
}

/// Alex's imprint over a version, signed by his key and by device `dev`.
fn imprint(town: &Town, dev: u8, mid: &str, ts: i64, edited_at: Option<i64>, text: &str, salt: u8) -> crate::node::removal_wire::WireImprint {
    use crate::node::removal_types::Imprint;
    use base64::Engine as _;
    let b64 = |bytes: &[u8]| base64::engine::general_purpose::STANDARD.encode(bytes);
    let mut im: crate::node::removal_wire::WireImprint =
        serde_json::from_value(serde_json::json!({ "tsalt": b64(&[salt; 32]), "sig": b64(&[0; 64]), "dev": who(dev), "dsig": b64(&[0; 64]) })).unwrap();
    let author = who(2);
    let version = crate::node::removal_wire::PostVersion { author: &author, mid, ts, edited_at, order_us: Some(ts * 1000), reply_to: None, album: None, file_id: None, text };
    let (facts, statement) = im.of(&version).expect("readable");
    let hash = statement.hash(&town.sid, &town.cid, &author, &facts).expect("a hash");
    im.sig = b64(&keys(2).0.sign(Imprint::master_statement(&hash).as_bytes()));
    im.dsig = b64(&keys(dev).0.sign(Imprint::device_statement(&hash).as_bytes()));
    im
}

fn block(im: &crate::node::removal_wire::WireImprint, mid: &str, ts: i64, edited_at: Option<i64>, text: &str) -> Evidence {
    let author = who(2);
    let (post, imprint) = im
        .of(&crate::node::removal_wire::PostVersion { author: &author, mid, ts, edited_at, order_us: Some(ts * 1000), reply_to: None, album: None, file_id: None, text })
        .unwrap();
    Evidence { post, edited_at, imprint: Some(imprint), staff_name: None, earlier: Vec::new() }
}

/// With an imprint the words and the salt prove themselves against the value Alex signed,
/// and a device his roster has removed proves nothing past the server's cut.
#[test]
fn an_imprint_proves_these_words_of_this_version_alone() {
    use crate::crdt::authority::{AuthorityView, ViewEntry};
    let mut town = Town::new();
    let (mid, ts) = (town.mid(1), town.now - 5 * HOUR);
    let im = imprint(&town, 22, &mid, ts, Some(ts + 9), "hello", 7);
    let first = imprint(&town, 22, &mid, ts, None, "a threat", 8);
    let mut named = block(&im, &mid, ts, Some(ts + 9), "hello");
    named.earlier = vec![block(&first, &mid, ts, None, "a threat").imprint.unwrap()];
    assert!(named.imprints_hold(&town.sid, &town.cid, &who(2)), "precondition: the block holds");
    let version = |im: &crate::node::removal_wire::WireImprint, edited_at: Option<i64>, text: &str| TextVersion {
        edited_at, text: text.into(), tsalt: Some(im.tsalt.clone()), all: false, at: Vec::new(), item: None,
    };
    let try_with = |town: &Town, name: &str, versions: Vec<TextVersion>| {
        let (bo, log) = town.store(name);
        town.place(&bo, &mid, ts);
        log.counting.lock().unwrap().push((ENTRY, vec![Target::Post { channel: Some(town.cid.clone()), mid: mid.clone(), author: who(2) }]));
        log.evidence.lock().unwrap().push((ENTRY, named.clone(), None));
        let landed = town.land(&bo, &[RemovedText { mid: mid.clone(), author: who(2), versions: versions.into() }]);
        (landed, words(&bo).remove(0), bo.kept_words(&town.sid, &town.cid, &mid).map_or(0, |k| k.2.len()))
    };
    let good = version(&im, Some(ts + 9), "hello");
    let threat = version(&first, None, "a threat");
    assert_eq!(try_with(&town, "good.db", vec![good.clone(), threat.clone()]), (1, Some("hello".into()), 2));
    assert_eq!(try_with(&town, "words.db", vec![version(&im, Some(ts + 9), "other words")]), (0, None, 0), "other words");
    assert_eq!(try_with(&town, "salt.db", vec![version(&first, Some(ts + 9), "hello")]), (0, None, 0), "another salt");
    assert_eq!(try_with(&town, "older.db", vec![threat]), (0, None, 0), "an earlier version is not the one removed");
    assert_eq!(try_with(&town, "odd.db", vec![good.clone(), version(&im, None, "never said")]), (1, Some("hello".into()), 1), "only what is proven rides along");

    for (device_counts, lands) in [(true, 1), (false, 0)] {
        let auth = crate::identity::roster::Authority {
            key: "k".into(),
            counted: if device_counts { [who(22)].into() } else { [who(21)].into() },
            removed: if device_counts { Default::default() } else { [(who(22), who(21))].into() },
            ..Default::default()
        };
        let mut view = AuthorityView::judging();
        view.insert(who(2), ViewEntry { key: Some("k".into()), auth: Some(auth) });
        town.state.authority = Arc::new(view);
        town.state.cut = true;
        assert_eq!(try_with(&town, &format!("cut{lands}.db"), vec![good.clone()]).0, lands, "past the cut, device counts: {device_counts}");
    }
}

/// After the owner's erase the block of a whole person's post is still served, and it holds,
/// while nothing that could confirm a guess is left.
#[test]
fn an_erased_post_keeps_its_bare_block_and_no_salt() {
    let town = Town::new();
    let (mid, ts) = (town.mid(1), town.now - 5 * HOUR);
    let (holder, log) = town.store("holder.db");
    town.keep(&holder, &town.item(&mid, ts, None, "zebrawort lives here"));
    let im = imprint(&town, 2, &mid, ts, None, "zebrawort lives here", 7);
    holder.conn_for_test().execute("UPDATE channel_messages SET imprint = ?1", [serde_json::to_string(&im).unwrap()]).unwrap();
    let person = [Target::Person { person: who(2), from: 0, through: i64::MAX }];
    log.counting.lock().unwrap().push((ENTRY, person.to_vec()));
    holder.hide_removed(&town.sid, &hex::encode(ENTRY), &person).unwrap();
    assert!(matches!(holder.next_erase_job().unwrap(), crate::storage::messages::removals::EraseJob::Done));
    let kept = holder.kept_words(&town.sid, &town.cid, &mid).expect("kept").2;
    assert_eq!((kept[0].text.as_str(), kept[0].tsalt.as_deref()), ("zebrawort lives here", Some(im.tsalt.as_str())));

    log.erased.lock().unwrap().push((who(2), mid.clone(), 9));
    holder.erase_removed_text(&town.sid, 9, &who(2), std::slice::from_ref(&mid)).unwrap();
    let ask = HavenMessage::ChannelSyncRequest {
        server_id: town.sid.clone(), channel_id: town.cid.clone(), since_timestamp: 0, sender_timestamps: Default::default(), gap: None,
        partial_ok: true, until: None, newest_first: false, limit: None, from_row: None, until_mid: None, after_mid: None, ask: None,
        gap_after: None, changes: None, changes_after: None, mids: None,
    };
    let crate::node::types::MessageEnvelope::ChannelSyncBatch { messages, .. } = super::super::sync_handler::answer_request(&holder, &ask) else { panic!("a page") };
    let place = messages.iter().find(|i| i.mid.as_deref() == Some(&mid)).expect("the place");
    let ev = place.rm.as_ref().and_then(|rm| rm.ev.as_deref()).expect("a person's entry carries no block of its own");
    use base64::Engine as _;
    let ev = Evidence::decode(&base64::engine::general_purpose::STANDARD.decode(ev).unwrap()).unwrap();
    assert!(ev.imprints_hold(&town.sid, &town.cid, &who(2)) && ev.post.ts == ts);
    let all: String = holder
        .conn_for_test()
        .query_row("SELECT COALESCE(text, '') || COALESCE(imprint, '') || COALESCE(versions, '') || COALESCE(row_json, '') || COALESCE(file_id, '') FROM removed_posts", [], |r| r.get(0))
        .unwrap();
    assert!(!all.contains("zebrawort") && !all.contains(&im.tsalt) && !all.contains(&im.sig), "{all}");

    // A newcomer takes the place with that block, and only under the date Alex signed.
    for (shift, taken) in [(0, true), (1, false)] {
        let (bo, log) = town.store(&format!("bo{shift}.db"));
        log.counting.lock().unwrap().push((ENTRY, person.to_vec()));
        let item = SyncMessageItem { ts: ts + shift, ..place.clone() };
        super::super::sync_handler::ingest_synced_channel_item(&bo, &town.sid, &town.cid, &item, &who(3), &mut Default::default());
        assert_eq!(bo.channel_message_exists(&mid), taken, "dated {shift} ms off");
    }
}

/// The ask goes to one device that holds a log, staff first, through the server's room, and
/// to three in all on a connection.
#[test]
fn the_ask_leaves_through_the_servers_room_for_one_holder_at_a_time() {
    let town = Town::new();
    let (mid, ts) = (town.mid(1), town.now - 5 * HOUR);
    let (bo, log) = town.store("bo.db");
    town.place(&bo, &mid, ts);
    log.counting.lock().unwrap().push((ENTRY, vec![Target::Post { channel: Some(town.cid.clone()), mid: mid.clone(), author: who(2) }]));
    let states = HashMap::from([(town.sid.clone(), town.state.clone())]);
    let rooms = HashMap::from([(town.sid.clone(), HashSet::from([who(1), who(2), who(3)]))]);
    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
    let mut asks = TextAsks::default();
    let start = Instant::now();
    let mut look = |asks: &mut TextAsks, log_of: &dyn Fn(&str, &str) -> bool, at: u64| {
        step(asks, &bo, &states, &rooms, log_of, &who(3), &who(3), &tx, start + Duration::from_secs(at));
        let mut sent = Vec::new();
        while let Ok(cmd) = rx.try_recv() {
            let super::super::ws_client::WsCommand::Carry { device, room, json, .. } = cmd else { panic!("a carry") };
            assert!(json.contains("removed_text_ask") && json.contains(&mid));
            assert_eq!(room.as_deref(), Some(town.sid.as_str()), "through the first room found an old phone shows its loud banner");
            sent.push(device);
        }
        sent
    };
    assert!(look(&mut asks, &|_, _| false, 0).is_empty(), "nobody here has a removal log");
    assert_eq!(look(&mut asks, &|_, _| true, 5), [who(1)], "staff first, one at a time");
    assert!(look(&mut asks, &|_, _| true, 10).is_empty(), "while an ask is open no other goes");
    assert_eq!(look(&mut asks, &|_, _| true, 40), [who(2)], "silence: the next one");
    assert!(look(&mut asks, &|_, _| true, 80).is_empty(), "everybody here was asked");
    asks.lose_connection();
    log.caught_up.store(false, Ordering::Relaxed);
    assert!(look(&mut asks, &|_, _| true, 120).is_empty(), "behind on the log: an erase may be unheard");
    log.caught_up.store(true, Ordering::Relaxed);
    log.erased.lock().unwrap().push((who(2), mid.clone(), 9));
    assert!(look(&mut asks, &|_, _| true, 160).is_empty(), "erased words are not asked for");
    log.erased.lock().unwrap().clear();
    assert_eq!(look(&mut asks, &|_, _| true, 200), [who(1)], "precondition of the two before");
    let swarm = include_str!("swarm.rs");
    assert!(swarm.contains("carry(ws_cmd_tx, peer_str, Some(&server_id), &page,"), "the answer leaves through the server's room");
}

/// Nothing here can reach a chat: the answer is no page, and the landing calls no writer of
/// rows, files, reactions or events.
#[test]
fn the_landing_names_no_chat_writer_and_no_page_reads_the_words() {
    let clean = |s: &str| s.replace("\r\n", "\n");
    let own = clean(include_str!("removed_text.rs"));
    for writer in ["insert_channel_message", "insert_file_metadata", "add_reaction", "edit_channel_message", "NetworkEvent", "insert_empty_row", "ChannelSyncBatch"] {
        assert!(!own.contains(writer), "{writer}");
    }
    for (name, source) in [("sync_handler.rs", clean(include_str!("sync_handler.rs"))), ("removal_pages.rs", clean(include_str!("removal_pages.rs")))] {
        for reader in ["kept_words(", "row_json", "FROM removed_posts"] {
            assert!(!source.contains(reader), "{name} reads {reader}");
        }
    }
}
