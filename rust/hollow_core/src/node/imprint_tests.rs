//! Tests of `node/imprint.rs`: what this device signs, and what every way in refuses.

use super::*;
use crate::crdt::server_state::ServerState;
use crate::crdt::testkeys::keys;
use crate::node::crypto_handler::{sign_message_versioned, PkCache, SignedExtras};
use crate::node::message_ops::{handle_envelope_channel_message, handle_envelope_edit_message, SlowModeClock};
use crate::node::removal_types::{name_value, text_value};
use crate::node::sync_handler::{channel_items, fit_page, ingest_synced_channel_item_judged, item_checks, PAGE_VERIFY_BUDGET, SYNC_PAGE_WIRE_BYTES};
use crate::node::types::NetworkEvent;
use crate::storage::messages::StampLimit;
use crate::storage::MessageStore;

/// The author's master; its counted device, a removed one, one no roster names; us.
const AUTHOR: u8 = 20;
const COUNTED: u8 = 21;
const REMOVED: u8 = 22;
const STRANGER: u8 = 23;
const US: u8 = 30;
const SID: &str = "srv";
const CID: &str = "ch";

/// A server of the author, whose view counts [`COUNTED`] and has removed [`REMOVED`].
fn state(cut: bool) -> ServerState {
    use crate::crdt::authority::{AuthorityView, ViewEntry};
    let mut s = ServerState::new(SID.into(), "s".into(), keys(AUTHOR).1);
    let auth = crate::identity::roster::Authority {
        key: "k".into(),
        counted: [keys(COUNTED).1].into(),
        removed: [(keys(REMOVED).1, keys(COUNTED).1)].into(),
        ..Default::default()
    };
    let mut view = AuthorityView::judging();
    view.insert(keys(AUTHOR).1, ViewEntry { key: Some("k".into()), auth: Some(auth) });
    s.authority = std::sync::Arc::new(view);
    s.cut = cut;
    s
}

fn extras<'a>(mid: &'a str, file_id: Option<&'a str>) -> SignedExtras<'a> {
    SignedExtras { mid: Some(mid), reply_to: None, file_id, order_us: Some(5_000), lp_digest: None, album: None, blob_pin: None, ext: None }
}

fn version<'a>(author: &'a str, text: &'a str, edited_at: Option<i64>, x: &'a SignedExtras<'a>) -> Version<'a> {
    Version { sid: SID, cid: CID, sender: author, ts: 5, edited_at, text, x }
}

/// The author's imprint by its device `by`.
fn by(by: u8, v: &Version) -> Box<WireImprint> {
    make(&keys(AUTHOR).0, &keys(by).0, v, &Named::default(), None).expect("an imprint").0
}

fn signed(x: &SignedExtras, at: i64, text: &str) -> (Option<String>, Option<String>) {
    let (kp, id, _) = keys(AUTHOR);
    sign_message_versioned(&kp, &B64.encode(kp.public_key_protobuf()), "ch", &format!("{SID}:{CID}"), &id, at, x, text)
}

fn item(x: &SignedExtras, text: &str, edited_at: Option<i64>, im: Option<Box<WireImprint>>) -> SyncMessageItem {
    let (sig, pk) = signed(x, edited_at.unwrap_or(5), text);
    let mut it: SyncMessageItem = serde_json::from_value(serde_json::json!({
        "s": keys(AUTHOR).1, "t": text, "ts": 5, "mid": x.mid, "order_us": 5_000, "sig": sig, "pk": pk, "edited_at": edited_at,
    }))
    .unwrap();
    it.im = im;
    it
}

struct Db(crate::test_tmp::TestDir, String, String);

impl Db {
    fn new() -> Self {
        let tmp = crate::test_tmp::tempdir().unwrap();
        let path = tmp.path().join("m.db").to_string_lossy().into_owned();
        Self(tmp, path, "ab".repeat(32))
    }

    fn open(&self) -> MessageStore {
        MessageStore::open(&self.1, &self.2).unwrap()
    }

    fn text(&self, mid: &str) -> Option<String> {
        self.open().get_channel_message_sig_row(mid).map(|r| r.text)
    }

    fn held(&self, mid: &str) -> Option<String> {
        self.open().channel_imprint(mid).map(|im| im.sig)
    }

    /// One live post through the handler; the event it raised.
    async fn live(&self, state: &ServerState, x: &SignedExtras<'_>, text: &str, proofs: Proofs) -> Option<NetworkEvent> {
        let (sig, pk) = signed(x, 5, text);
        let (tx, mut rx) = tokio::sync::mpsc::channel(8);
        handle_envelope_channel_message(
            &tx, &keys(US).0, Some(state), &mut SlowModeClock::default(), &keys(US).1, keys(AUTHOR).1, SID.into(), CID.into(),
            text.into(), 5, sig, pk, x.mid.map(str::to_owned), None, None, None, Some(5_000), None, proofs, Default::default(), &self.1, &self.2,
        )
        .await;
        rx.try_recv().ok()
    }

    async fn live_edit(&self, state: &ServerState, x: &SignedExtras<'_>, at: i64, text: &str, proofs: Proofs) -> Option<NetworkEvent> {
        let (sig, pk) = signed(x, at, text);
        let (tx, mut rx) = tokio::sync::mpsc::channel(8);
        handle_envelope_edit_message(
            &tx, &keys(US).0, Some(state), &keys(AUTHOR).1, x.mid.unwrap().into(), text.into(), at, sig, pk, Some(SID.into()), Some(CID.into()),
            proofs, StampLimit::stored_now(), None, &self.1, &self.2,
        )
        .await;
        rx.try_recv().ok()
    }

    fn page(&self, state: &ServerState, mut items: Vec<SyncMessageItem>) -> usize {
        crate::node::crypto_handler::backfill_filter(Some(state), CID, &mut items);
        let store = self.open();
        items.iter().filter(|it| ingest_synced_channel_item_judged(&store, SID, CID, it, &keys(US).1, &mut PkCache::new()).2).count()
    }
}

/// An editable server: nobody is past a cut, and everybody may post.
fn open_state() -> ServerState {
    crate::node::message_ops::test_member_state(SID, CID, &keys(AUTHOR).1)
}

fn proofs(im: Box<WireImprint>) -> Proofs {
    Proofs { dev: None, im: Some(im) }
}

#[test]
fn an_imprint_fits_only_the_version_it_was_made_for() {
    let author = keys(AUTHOR).1;
    let x = extras("m", None);
    let people = vec![Mention { place: 0, length: 3, person: keys(US).1 }];
    let named = Named { everyone: false, people };
    let im = make(&keys(AUTHOR).0, &keys(COUNTED).0, &version(&author, "@Al hi", None, &x), &named, None).unwrap().0;
    let fits = |sid: &str, cid: &str, v: &Version, im: &WireImprint| judge(Box::new(im.clone()), sid, cid, &of_version(v).unwrap()).is_ok();
    assert!(fits(SID, CID, &version(&author, "@Al hi", None, &x), &im));

    let stranger = keys(STRANGER).1;
    let (other_mid, replied) = (extras("m2", None), SignedExtras { reply_to: Some("r"), ..extras("m", None) });
    let (album, order) = (SignedExtras { album: Some("0a1b2c3d-0000-4000-8000-000000000000"), ..extras("m", None) }, SignedExtras { order_us: Some(6_000), ..extras("m", None) });
    let wrong: Vec<(&str, Version)> = vec![
        ("the words", version(&author, "@Al ho", None, &x)),
        ("an edit", version(&author, "@Al hi", Some(9), &x)),
        ("the date", Version { ts: 6, ..version(&author, "@Al hi", None, &x) }),
        ("another post", version(&author, "@Al hi", None, &other_mid)),
        ("another author", version(&stranger, "@Al hi", None, &x)),
        ("the reply", version(&author, "@Al hi", None, &replied)),
        ("the album", version(&author, "@Al hi", None, &album)),
        ("the order", version(&author, "@Al hi", None, &order)),
    ];
    for (what, v) in &wrong {
        assert!(!fits(SID, CID, v, &im), "{what}");
    }
    assert!(!fits("srv2", CID, &version(&author, "@Al hi", None, &x), &im), "another server");
    assert!(!fits(SID, "ch2", &version(&author, "@Al hi", None, &x), &im), "another channel");
    let v = version(&author, "@Al hi", None, &x);
    let changed: Vec<(&str, Box<dyn Fn(&mut WireImprint)>)> = vec![
        ("everyone", Box::new(|im| im.all = true)),
        ("a mention less", Box::new(|im| im.at.clear())),
        ("whom", Box::new(|im| im.at[0].person = keys(STRANGER).1)),
        ("the salt", Box::new(|im| im.tsalt = B64.encode([7u8; 32]))),
        ("the device", Box::new(|im| im.dev = keys(REMOVED).1)),
        ("the extension", Box::new(|im| im.x = B64.encode(b"later"))),
        ("the signatures", Box::new(|im| std::mem::swap(&mut im.sig, &mut im.dsig))),
    ];
    for (what, change) in changed {
        let mut other = (*im).clone();
        change(&mut other);
        assert!(!fits(SID, CID, &v, &other), "{what}");
    }
}

/// An edit back to the first words looks like neither version before it, with a file too.
#[test]
fn every_version_gets_salts_of_its_own() {
    let author = keys(AUTHOR).1;
    let (sha, name) = ("ab".repeat(32), "Umowa Jan Kowalski.pdf");
    let fid = crate::node::file_commit::file_id_for(&crate::node::file_commit::FileCommit {
        author: &author, mid: "m", size: 9, sha256: &sha, name, ext: "pdf", vthumb: None,
    });
    let x = extras("m", Some(&fid));
    let db = Db::new();
    let store = db.open();
    store.insert_channel_message(SID, CID, &author, "one", true, 5, None, None, Some("m"), None, Some(&fid), Some(5_000), None, crate::storage::messages::RowV4::NONE).unwrap();
    let mut seen = std::collections::HashSet::new();
    for (at, text) in [(None, "one"), (Some(6), "two"), (Some(7), "one")] {
        let v = version(&author, text, at, &x);
        let file = match at {
            None => file_words(&sha, 9, name, "pdf", None),
            Some(_) => file_words_again(&store, "m", &fid),
        };
        let im = make(&keys(AUTHOR).0, &keys(COUNTED).0, &v, &Named::default(), file).expect("an imprint");
        let (_, values) = im.wire().of(&of_version(&v).unwrap()).unwrap();
        assert!(seen.insert(values.text) && seen.insert(values.name.expect("a file's name value")), "version {at:?} repeats a value");
        match at {
            None => store.keep_channel_proofs("m", None, Some(&im)).unwrap(),
            Some(at) => assert!(store.edit_channel_message("m", text, at, None, None, None, Some(&im), StampLimit::stored_now()).unwrap()),
        }
    }
    assert_eq!(seen.len(), 6);

    let im = store.channel_imprint("m").unwrap();
    let salt = |s: &str| <[u8; 32]>::try_from(B64.decode(s).unwrap()).unwrap();
    let (_, values) = im.of(&of_version(&version(&author, "one", Some(7), &x)).unwrap()).unwrap();
    assert_ne!(values.text, text_value(&[0; 32], "one"), "a guess without the salt");
    assert_eq!(values.text, text_value(&salt(&im.tsalt), "one"), "control: with it");
    assert_eq!(values.name, Some(name_value(&salt(&im.file.as_ref().unwrap().nsalt), &fid, name)));
}

/// The post leaves all the same: no imprint is made, and nothing else changes.
#[test]
fn a_name_no_imprint_can_carry_costs_the_imprint_alone() {
    let author = keys(AUTHOR).1;
    let (sha, name) = ("ab".repeat(32), "n".repeat(1_025));
    let fid = crate::node::file_commit::file_id_for(&crate::node::file_commit::FileCommit {
        author: &author, mid: "m", size: 9, sha256: &sha, name: &name, ext: "pdf", vthumb: None,
    });
    let x = extras("m", Some(&fid));
    let v = version(&author, "hi", None, &x);
    assert!(make(&keys(AUTHOR).0, &keys(COUNTED).0, &v, &Named::default(), file_words(&sha, 9, &name, "pdf", None)).is_none());
    assert!(make(&keys(AUTHOR).0, &keys(COUNTED).0, &v, &Named::default(), None).is_none(), "a file post without its file facts");
    let (other, plain) = ("x.pdf", extras("m", Some("0011223344556677")));
    assert!(make(&keys(AUTHOR).0, &keys(COUNTED).0, &v, &Named::default(), file_words(&sha, 9, other, "pdf", None)).is_none(), "facts of another file");
    assert!(make(&keys(AUTHOR).0, &keys(COUNTED).0, &version(&author, "hi", None, &plain), &Named::default(), None).is_none(), "an id that commits to nothing");
}

/// The video behind a poster, hashed while it was uploaded.
#[test]
fn a_poster_names_its_video_once_it_was_hashed() {
    let video = |cid: &str| VideoThumbRef { cid: cid.into(), ext: "mp4".into(), name: "v.mp4".into(), size: 3, dur_ms: 4 };
    videos::note("sr1-video", "cd".repeat(32));
    let named = |cid: &str| file_words(&"ab".repeat(32), 9, "p.webp", "webp", Some(&video(cid))).unwrap().vsha;
    assert_eq!(named("sr1-video"), Some("cd".repeat(32)));
    assert_eq!(named("sr1-other"), None, "a video nobody hashed here is not vouched for");
}

/// Whoever has the master key alone, or a removed phone, makes an imprint that holds.
#[test]
fn only_a_counted_device_speaks_for_a_version() {
    let author = keys(AUTHOR).1;
    let x = extras("m", None);
    let v = version(&author, "hi", None, &x);
    let past = state(true);
    let refused = |state: &ServerState, by_: u8, dev: Option<u8>| {
        let dev = dev.and_then(|d| crate::node::post_proof::sign(&keys(d).0, &v));
        uncounted(&state.post_gate(), &author, &by(by_, &v), dev.as_deref(), v.date())
    };
    assert!(!refused(&past, COUNTED, None) && !refused(&past, COUNTED, Some(COUNTED)));
    assert!(refused(&past, REMOVED, None), "a removed device past the cut");
    assert!(refused(&past, STRANGER, None), "a device the roster never named");
    assert!(refused(&past, AUTHOR, None), "the master key is no device");
    assert!(refused(&past, COUNTED, Some(REMOVED)) && refused(&state(false), REMOVED, Some(COUNTED)), "another device than the post's own proof");
    assert!(!refused(&state(false), REMOVED, None), "before the cut nothing is judged, as for the post itself");
}

#[tokio::test]
#[allow(clippy::await_holding_lock)]
async fn a_live_post_with_a_wrong_imprint_is_refused_and_one_without_is_taken() {
    let _g = crate::node::resolver::test_lock();
    let (author, state, db) = (keys(AUTHOR).1, open_state(), Db::new());
    let other = extras("other", None);
    let foreign = by(COUNTED, &version(&author, "hi", None, &other));
    let x = extras("wrong", None);
    assert!(db.live(&state, &x, "hi", proofs(foreign)).await.is_none());
    assert_eq!(db.text("wrong"), None, "refused whole");

    let x = extras("unlike", None);
    let v = version(&author, "hi", None, &x);
    let dev = crate::node::post_proof::sign(&keys(COUNTED).0, &v);
    assert!(db.live(&state, &x, "hi", Proofs { dev, im: Some(by(REMOVED, &v)) }).await.is_none());
    assert_eq!(db.text("unlike"), None, "its imprint and its proof name two devices");

    let x = extras("none", None);
    assert!(db.live(&state, &x, "hi", Proofs::default()).await.is_some());
    assert_eq!((db.text("none").as_deref(), db.held("none")), (Some("hi"), None));

    let x = extras("good", None);
    let im = by(COUNTED, &version(&author, "hi", None, &x));
    let first = im.sig.clone();
    assert!(db.live(&state, &x, "hi", proofs(im)).await.is_some());
    assert_eq!(db.held("good"), Some(first.clone()));
    let again = by(COUNTED, &version(&author, "hi", None, &x));
    assert_ne!(again.sig, first, "precondition: another imprint");
    db.live(&state, &x, "hi", proofs(again)).await;
    assert_eq!(db.held("good"), Some(first), "the first valid one stays");

    // A copy from an app without the field came first.
    let x = extras("none", None);
    let late = by(COUNTED, &version(&author, "hi", None, &x));
    let sig = late.sig.clone();
    db.live(&state, &x, "hi", proofs(late)).await;
    assert_eq!(db.held("none"), Some(sig), "a later copy fills the gap");
}

#[tokio::test]
#[allow(clippy::await_holding_lock)]
async fn a_live_edit_brings_its_own_imprint_and_a_wrong_one_refuses_it() {
    let _g = crate::node::resolver::test_lock();
    let (author, state, db) = (keys(AUTHOR).1, open_state(), Db::new());
    let x = extras("m", None);
    let im = by(COUNTED, &version(&author, "one", None, &x));
    let first = im.sig.clone();
    db.live(&state, &x, "one", proofs(im.clone())).await.expect("the post");
    assert!(db.live_edit(&state, &x, 6, "two", proofs(im)).await.is_none(), "the post's own imprint is not the edit's");
    assert_eq!((db.text("m").as_deref(), db.held("m")), (Some("one"), Some(first.clone())));

    let im = by(COUNTED, &version(&author, "two", Some(6), &x));
    let second = im.sig.clone();
    assert!(db.live_edit(&state, &x, 6, "two", proofs(im)).await.is_some());
    assert_eq!((db.text("m").as_deref(), db.held("m")), (Some("two"), Some(second.clone())));
    let kept: Vec<Option<String>> = db.open().prev_imprints_for_test("m");
    assert_eq!(kept.len(), 1);
    assert!(kept[0].as_ref().is_some_and(|json| json.contains(&first)), "the replaced one goes with the old words");

    assert!(db.live_edit(&state, &x, 7, "three", Proofs::default()).await.is_some());
    assert_eq!((db.text("m").as_deref(), db.held("m")), (Some("three"), None), "an older app's edit leaves no imprint of other words");

    // The same words again are a version of their own.
    let im = by(COUNTED, &version(&author, "three", Some(8), &x));
    let same = im.sig.clone();
    assert!(db.live_edit(&state, &x, 8, "three", proofs(im)).await.is_some());
    assert_eq!(db.held("m"), Some(same));
    assert!(db.live_edit(&state, &x, 9, "three", Proofs::default()).await.is_some());
    assert_eq!(db.held("m"), None, "the imprint of version 8 says nothing of version 9");

    db.live(&state, &x, "one", proofs(by(COUNTED, &version(&author, "one", None, &x)))).await;
    assert_eq!(db.held("m"), None, "nor does the post's own, come again after the edit");
}

/// On a page a forwarder may have spoiled it, so only the imprint goes.
#[test]
fn a_wrong_imprint_on_a_page_costs_only_itself() {
    let _g = crate::node::resolver::test_lock();
    let (author, db) = (keys(AUTHOR).1, Db::new());
    let past = state(true);
    let taken = |mid: &str, by_: u8, over: &str| {
        let x = extras(mid, None);
        let v = version(&author, "hi", None, &x);
        let mut it = item(&x, "hi", None, Some(by(by_, &version(&author, over, None, &x))));
        it.dev = crate::node::post_proof::sign(&keys(COUNTED).0, &v);
        let landed = db.page(&past, vec![it]);
        (landed, db.text(mid).is_some(), db.held(mid).is_some())
    };
    assert_eq!(taken("good", COUNTED, "hi"), (1, true, true));
    assert_eq!(taken("words", COUNTED, "ho"), (1, true, false), "an imprint of other words");
    assert_eq!(taken("removed", REMOVED, "hi"), (1, true, false), "by a removed device");
    assert_eq!(taken("stranger", STRANGER, "hi"), (1, true, false), "by a device nobody named");
}

#[test]
fn a_page_repairs_a_row_without_an_imprint_and_replaces_none() {
    let _g = crate::node::resolver::test_lock();
    let (author, db, state) = (keys(AUTHOR).1, Db::new(), state(false));
    let x = extras("m", None);
    let made = || by(COUNTED, &version(&author, "one", None, &x));
    assert_eq!(db.page(&state, vec![item(&x, "one", None, None)]), 1);
    assert_eq!(db.held("m"), None, "precondition: it came through an older app");
    let im = made();
    let first = im.sig.clone();
    db.page(&state, vec![item(&x, "one", None, Some(im))]);
    assert_eq!(db.held("m"), Some(first.clone()));
    db.page(&state, vec![item(&x, "one", None, Some(made()))]);
    assert_eq!(db.held("m"), Some(first), "the first valid one stays");

    // The edit on the page brings its own; the post's never vouches for it.
    let edit = by(COUNTED, &version(&author, "two", Some(6), &x));
    let second = edit.sig.clone();
    db.page(&state, vec![item(&x, "two", Some(6), Some(edit))]);
    assert_eq!((db.text("m").as_deref(), db.held("m")), (Some("two"), Some(second.clone())));
    db.page(&state, vec![item(&x, "one", None, Some(made()))]);
    assert_eq!(db.held("m"), Some(second), "an older copy's imprint is of other words");

    // Edited through an app that passes none on: no other version's fills the gap.
    let z = extras("bare", None);
    db.page(&state, vec![item(&z, "two", Some(6), None)]);
    db.page(&state, vec![item(&z, "one", None, Some(by(COUNTED, &version(&author, "one", None, &z))))]);
    assert_eq!((db.text("bare").as_deref(), db.held("bare")), (Some("two"), None));

    // A row that arrives edited.
    let y = extras("late", None);
    let im = by(COUNTED, &version(&author, "two", Some(6), &y));
    let sig = im.sig.clone();
    db.page(&state, vec![item(&y, "two", Some(6), Some(im))]);
    assert_eq!(db.held("late"), Some(sig));
}

/// What a later build lets the author sign travels through this one unread.
#[test]
fn a_later_versions_facts_pass_through_unchanged() {
    let _g = crate::node::resolver::test_lock();
    let (author, db) = (keys(AUTHOR).1, Db::new());
    let x = extras("m", None);
    let v = version(&author, "hi", None, &x);
    let post = of_version(&v).unwrap();
    let mut im = *by(COUNTED, &v);
    assert!(im.x.is_empty(), "this build signs none");
    im.x = B64.encode([1, 2, 3, 250]);
    let (facts, imprint) = im.of(&post).unwrap();
    let hash = imprint.hash(SID, CID, &author, &facts).unwrap();
    im.sig = B64.encode(keys(AUTHOR).0.sign(Imprint::master_statement(&hash).as_bytes()));
    im.dsig = B64.encode(keys(COUNTED).0.sign(Imprint::device_statement(&hash).as_bytes()));
    let sent = serde_json::to_value(&im).unwrap();
    assert_eq!(db.page(&state(false), vec![item(&x, "hi", None, Some(Box::new(im)))]), 1);
    let rows = db.open().load_all_channel_messages(SID, CID).unwrap();
    let served = channel_items(&db.open(), &rows);
    assert_eq!(serde_json::to_value(served[0].im.as_ref().unwrap()).unwrap(), sent);
}

/// The clear file name and the salts of a removed post are read by nobody.
#[test]
fn a_removed_row_shows_no_imprint() {
    let _g = crate::node::resolver::test_lock();
    let (author, db) = (keys(AUTHOR).1, Db::new());
    let x = extras("m", None);
    db.page(&state(false), vec![item(&x, "hi", None, Some(by(COUNTED, &version(&author, "hi", None, &x))))]);
    let store = db.open();
    let served = || channel_items(&store, &store.load_all_channel_messages(SID, CID).unwrap()).remove(0).im.is_some();
    assert!(store.channel_imprint("m").is_some() && served(), "precondition");
    store.mark_removed_for_test("m", &"ab".repeat(32));
    assert!(store.channel_imprint("m").is_none() && !served());

    // Nor does a copy that comes later bring one to an emptied row.
    let y = extras("emptied", None);
    db.page(&state(false), vec![item(&y, "hi", None, None)]);
    store.mark_removed_for_test("emptied", &"ab".repeat(32));
    store.keep_channel_proofs("emptied", None, Some(&Judged(by(COUNTED, &version(&author, "hi", None, &y))))).unwrap();
    store.mark_removed_for_test("emptied", "");
    assert!(store.channel_imprint("emptied").is_none());
}

/// Two checks an imprint, which a page to an app without a removal log is not cut for.
#[test]
fn a_page_counts_the_checks_its_reader_makes() {
    let author = keys(AUTHOR).1;
    let x = extras("m", None);
    let im = by(COUNTED, &version(&author, "hi", None, &x));
    let (with, without) = (item(&x, "hi", None, Some(im)), item(&x, "hi", None, None));
    assert_eq!((item_checks(&with), item_checks(&without)), (3, 1));
    let page = |n: usize| vec![with.clone(); n];
    let whole = PAGE_VERIFY_BUDGET / 3;
    let mut fits = page(whole);
    assert!(!fit_page(&mut fits, SYNC_PAGE_WIRE_BYTES, false, true));
    let mut cut = page(whole + 10);
    assert!(fit_page(&mut cut, SYNC_PAGE_WIRE_BYTES, false, true));
    assert_eq!(cut.len(), whole);
    let mut old = page(whole + 10);
    assert!(!fit_page(&mut old, SYNC_PAGE_WIRE_BYTES, false, false), "an app without a log makes one check an item");
    assert!(old.iter().all(|it| it.im.is_some()), "and is sent the imprint all the same");
}

/// An app up to 0.16 reads the post and the edit as if nothing stood there.
#[test]
fn an_app_without_the_field_reads_the_post() {
    #[derive(serde::Deserialize)]
    #[serde(tag = "t")]
    enum Old016 {
        #[serde(rename = "ch")]
        Post { text: String, mid: Option<String>, dev: Option<Box<DevProof>> },
        #[serde(rename = "edit")]
        Edit { mid: String, text: String },
    }
    let author = keys(AUTHOR).1;
    let x = extras("m", None);
    let im = Some(by(COUNTED, &version(&author, "hi", None, &x)));
    let edit = crate::node::types::MessageEnvelope::EditMessage {
        mid: "m".into(), text: "ho".into(), ts: 6, sig: None, pk: None, sid: Some(SID.into()), cid: Some(CID.into()), dev: None, im: im.clone(),
    };
    let post = serde_json::json!({ "t": "ch", "sid": SID, "cid": CID, "text": "hi", "ts": 5, "mid": "m", "im": im });
    assert!(matches!(serde_json::from_value(post).unwrap(), Old016::Post { text, mid: Some(mid), dev: None } if text == "hi" && mid == "m"));
    let json = serde_json::to_string(&edit).unwrap();
    assert!(json.contains("\"im\""));
    assert!(matches!(serde_json::from_str(&json).unwrap(), Old016::Edit { mid, text } if text == "ho" && mid == "m"));
}

/// Every post and edit this node sends carries an imprint, and every way in judges it.
#[test]
fn every_way_out_makes_one_and_every_way_in_judges_it() {
    let read = |file: &str| {
        let src = std::fs::read_to_string(std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src/node").join(file)).expect("read node source").replace("\r\n", "\n");
        src[..src.find("\n#[cfg(test)]\nmod tests").unwrap_or(src.len())].to_owned()
    };
    let body = |src: &str, head: &str| {
        let from = src.find(head).unwrap_or_else(|| panic!("no {head}"));
        src[from..from + src[from..].find("\n}\n").unwrap()].to_owned()
    };
    let (ops, files, swarm) = (read("message_ops.rs"), read("file_handler.rs"), read("swarm.rs"));
    for (src, head) in [
        (&ops, "pub(crate) async fn handle_send_channel_message("),
        (&ops, "pub(crate) async fn handle_edit_channel_message("),
        (&files, "pub(crate) async fn finish_send_file("),
    ] {
        assert!(body(src, head).contains("imprint::make("), "{head} sends none");
    }
    assert!(body(&ops, "pub(crate) async fn handle_envelope_channel_message(").contains("imprint::live("));
    assert!(body(&ops, "pub(crate) fn judge_live_edit(").contains("imprint::live("));
    for (name, src) in [("swarm.rs", &swarm), ("early_changes.rs", &read("early_changes.rs")), ("fetch.rs", &read("fetch.rs"))] {
        assert!(!src.contains("im: _"), "{name} drops an imprint");
    }
    assert!(body(&read("fetch.rs"), "fn try_process_channel_msg(").contains("fetched_imprint("));
    assert!(body(&read("sync_handler.rs"), "pub(crate) fn channel_items(").contains("im: m.imprint.clone()"));
}
