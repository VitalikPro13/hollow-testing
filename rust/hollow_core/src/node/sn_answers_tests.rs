//! A person's answers about storage boxes on all of his devices: which of two words stands,
//! whose words are heard, what a flood or a wrong clock can do, and what travels. Words go
//! from store to store by hand; whole nodes are in `sn_answers_harness_tests.rs`.

use super::*;
use crate::identity::roster;
use crate::node::frame_auth::{stamp_ceiling, stored_stamp_limit, LIVE_SKEW_MS};
use crate::node::server_nodes::answers::{self, IN_A_MESSAGE};
use crate::node::sn_f0a4_tests::read_by_016;
use crate::node::types::Lane;
use crate::storage::messages::server_boxes::{
    BoxChoice, SharedAnswer, EVERYBODY, LATER_MOST, MAX_CHOICES_HEARD, MAX_CHOICES_HEARD_IN_ALL, MAX_CHOICES_IN_ALL, TAKEN_BACK,
};

const S: &str = "5e1f5e1f5e1f5e1f5e1f5e1f5e1f5e1f5e1f5e1f";
const T: i64 = 1_800_000_000_000;
const DAY: i64 = 24 * HOUR;
const FLOOR: &str = "box_choices_floor";

fn memory() -> MessageStore {
    MessageStore::open(":memory:", PASS).unwrap()
}

/// Person number `n`: the shape of an id, and nobody's.
fn p(n: usize) -> String {
    format!("{n:A>44}").replace('0', "z")
}

/// Server number `n`.
fn srv(n: usize) -> String {
    format!("{n:040x}")
}

fn word(person: &str, answer: &str, at_ms: i64) -> SharedAnswer {
    let until_ms = if answer == "later" { at_ms + DAY } else { 0 };
    SharedAnswer { server: S.into(), person: person.into(), answer: answer.into(), until_ms, at_ms }
}

/// `s` hears them in a frame sealed just now, at [`T`].
fn hears(s: &MessageStore, words: &[SharedAnswer]) -> Vec<String> {
    s.box_answers_hear(words, T, T).unwrap().into_iter().collect()
}

fn taps(s: &MessageStore, person: &str, answer: BoxAnswer, at: i64) -> Result<(), String> {
    s.box_choice_set(S, &BoxChoice { person: person.into(), answer, until_ms: at + DAY }, at)
}

/// The word about `person` and its date, one taken back as well.
fn held(s: &MessageStore, person: &str) -> Option<(String, i64)> {
    s.box_answer_shared(S, person).unwrap().map(|w| (w.answer, w.at_ms))
}

fn is(answer: &str, at: i64) -> Option<(String, i64)> {
    Some((answer.to_owned(), at))
}

fn rows(s: &MessageStore, among: &str) -> i64 {
    s.conn_for_test().query_row(&format!("SELECT COUNT(*) FROM box_choices WHERE {among}"), [], |r| r.get(0)).unwrap()
}

// ── which word stands ───────────────────────────────────────────────────────

/// Every two words, in both orders: the newer one, and of one date the one that allows less.
#[test]
fn sn_answers_the_newest_word_stands_in_any_order() {
    let s = memory();
    // From what allows most to what allows least.
    let ranks = [("yes", 0), ("later", 1), ("none", 2), ("no", 3), ("sometimes", 3)];
    let words: Vec<(i64, i32, &str)> = [T - 10, T].into_iter().flat_map(|at| ranks.map(|(w, rank)| (at, rank, w))).collect();
    let mut n = 0;
    for a in &words {
        for b in &words {
            let (one, other) = (p(n), p(n + 1));
            n += 2;
            hears(&s, &[word(&one, a.2, a.0), word(&one, b.2, b.0)]);
            hears(&s, &[word(&other, b.2, b.0)]);
            hears(&s, &[word(&other, a.2, a.0)]);
            let (first, second) = (held(&s, &one).unwrap(), held(&s, &other).unwrap());
            assert_eq!(first, second, "{a:?} {b:?}");
            let (at, rank, _) = (*a).max(*b);
            assert_eq!(first.1, at, "{a:?} {b:?}");
            assert_eq!(ranks.iter().find(|(w, _)| *w == first.0).unwrap().1, rank, "{a:?} {b:?}");
        }
    }
    assert_eq!(hears(&s, &[word(&p(0), "yes", T - 20)]), Vec::<String>::new(), "an older word changes nothing");
}

/// A tap is newer than what it replaces, also when this clock runs behind. An answer that was
/// never given cannot be taken back.
#[test]
fn sn_answers_a_tap_is_newer_than_what_it_replaces() {
    let s = memory();
    let (ann, ben) = (p(1), p(2));
    hears(&s, &[word(&ann, "no", T + 200_000)]);
    taps(&s, &ann, BoxAnswer::Yes, T).unwrap();
    assert_eq!(held(&s, &ann), is("yes", T + 200_001));
    s.box_choice_clear(S, &ann, T).unwrap();
    assert_eq!(held(&s, &ann), is(TAKEN_BACK, T + 200_002));
    assert!(s.box_choice(S, &ann).unwrap().is_none() && s.box_choices(S).unwrap().is_empty(), "which is no answer");
    s.box_choice_clear(S, &ann, T + 900_000).unwrap();
    assert_eq!(held(&s, &ann), is(TAKEN_BACK, T + 200_002), "once is enough");
    taps(&s, &ann, BoxAnswer::No, T + 900_000).unwrap();
    assert_eq!(held(&s, &ann), is("no", T + 900_000), "a clock that is right says when");

    s.box_choice_clear(S, &ben, T).unwrap();
    assert_eq!(held(&s, &ben), None);
}

/// Leaving takes back a yes and a "Not now", for good: another device that still has the old
/// yes does not bring it back. A no stays, and so does a word of a later version.
#[test]
fn sn_answers_leaving_takes_a_yes_back() {
    let s = memory();
    let t = now();
    let (ann, ben, cem, dot) = (p(1), p(2), p(3), p(4));
    let said = [word(&ann, "yes", t - 9), word(EVERYBODY, "yes", t + 200_000), word(&ben, "later", t - 9), word(&cem, "no", t - 9), word(&dot, "sometimes", t - 9)];
    let hear = |words: &[SharedAnswer]| s.box_answers_hear(words, t, t).unwrap();
    hear(&said);
    s.server_boxes_forget(S).unwrap();
    for (person, after) in [(ann.as_str(), t - 1), (EVERYBODY, t + 200_000), (ben.as_str(), t - 1)] {
        let (answer, at) = held(&s, person).unwrap();
        assert!(answer == TAKEN_BACK && at > after, "{person}: {answer} {at}");
    }
    assert_eq!(s.box_answer_shared(S, &ben).unwrap().unwrap().until_ms, 0);
    assert_eq!((held(&s, &cem), held(&s, &dot)), (is("no", t - 9), is("sometimes", t - 9)));
    let once = s.box_answers_shared().unwrap();
    s.server_boxes_forget(S).unwrap();
    assert_eq!(s.box_answers_shared().unwrap(), once, "the hourly tidying moves no date");

    assert!(hear(&said).is_empty(), "the device that was away");
    assert_eq!(s.box_choices(S).unwrap().len(), 2);
    assert_eq!(hear(&[word(&ann, "yes", t + 250_000)]).len(), 1, "a yes after he came back is one");

    s.server_boxes_forget(&srv(7)).unwrap();
    assert_eq!(rows(&s, &format!("server = '{}'", srv(7))), 0, "no answer, no row, and nothing to tell");
}

// ── clocks ──────────────────────────────────────────────────────────────────

/// A date no honest clock can have written by the time of its frame. A yes under it counts
/// only where nothing else was said; any other word is held to the frame.
#[test]
fn sn_answers_a_yes_from_a_wrong_clock_beats_nothing() {
    let s = memory();
    let (ann, ben, cem, dot) = (p(1), p(2), p(3), p(4));
    let far = T + 3 * 365 * DAY;
    hears(&s, &[word(&ann, "yes", stamp_ceiling(T)), word(&ben, "yes", stamp_ceiling(T) + 1), word(&cem, "no", far)]);
    assert_eq!(held(&s, &ann), is("yes", stamp_ceiling(T)), "as far ahead as a clock may be");
    assert_eq!(held(&s, &ben), is("yes", 1));
    assert_eq!(held(&s, &cem), is("no", stamp_ceiling(T)));

    hears(&s, &[word(&ben, "later", T - 30 * DAY)]);
    assert_eq!(held(&s, &ben), is("later", T - 30 * DAY), "any other word is newer");
    for list in 0..3 {
        let sealed = T + list * HOUR;
        assert!(s.box_answers_hear(&[word(&ben, "yes", far)], sealed, sealed).unwrap().is_empty(), "list {list} names it again");
    }

    let long = SharedAnswer { until_ms: i64::MAX, ..word(&dot, "later", T) };
    hears(&s, std::slice::from_ref(&long));
    assert_eq!(s.box_choice(S, &dot).unwrap().unwrap().until_ms, T + LATER_MOST, "\"Not now\" is no \"never ask\"");
    assert!(hears(&s, &[long]).is_empty(), "and the same again changes nothing");
}

/// This device's own rows from a day when its clock was years ahead. Once the clock is right
/// and another device says so, the yes gives way to any word and the rest was said today.
#[test]
fn sn_answers_our_own_rows_from_a_wrong_clock_are_mended() {
    let s = memory();
    let (ann, ben, cem, dot) = (p(1), p(2), p(3), p(4));
    let far = T + 3 * 365 * DAY;
    taps(&s, &ann, BoxAnswer::Yes, far).unwrap();
    taps(&s, &ben, BoxAnswer::No, far).unwrap();
    taps(&s, &cem, BoxAnswer::Later, far).unwrap();
    taps(&s, &dot, BoxAnswer::Yes, stored_stamp_limit(T)).unwrap();
    s.save_setting(FLOOR, &far.to_string()).unwrap();
    let before = s.box_answers_shared().unwrap();

    for sealed in [T - LIVE_SKEW_MS - 1, T + LIVE_SKEW_MS + 1] {
        s.box_answers_hear(&[], sealed, T).unwrap();
        assert_eq!(s.box_answers_shared().unwrap(), before, "one of the two clocks is wrong, and who knows which");
    }
    s.box_answers_hear(&[], T - LIVE_SKEW_MS, T).unwrap();
    assert_eq!(held(&s, &ann), is("yes", 1));
    assert_eq!(held(&s, &ben), is("no", T));
    assert_eq!(held(&s, &cem), is("later", T));
    assert_eq!(s.box_choice(S, &cem).unwrap().unwrap().until_ms, T + LATER_MOST);
    assert_eq!(held(&s, &dot), is("yes", stored_stamp_limit(T)), "a date that can be honest stays");
    assert_eq!(s.load_setting(FLOOR).unwrap(), Some(T.to_string()));

    hears(&s, &[word(&ann, "later", T - DAY)]);
    assert_eq!(held(&s, &ann), is("later", T - DAY));
}

// ── what is heard ───────────────────────────────────────────────────────────

#[test]
fn sn_answers_a_broken_word_is_not_taken() {
    let s = memory();
    let ann = p(1);
    let good = word(&ann, "no", T);
    let broken = [
        SharedAnswer { server: "S".into(), ..good.clone() },
        SharedAnswer { server: format!("{S}#general"), ..good.clone() },
        SharedAnswer { person: "ann".into(), ..good.clone() },
        SharedAnswer { person: format!("{ann}:"), ..good.clone() },
        SharedAnswer { answer: String::new(), ..good.clone() },
        SharedAnswer { answer: "YES".into(), ..good.clone() },
        SharedAnswer { answer: "a".repeat(17), ..good.clone() },
        SharedAnswer { at_ms: 0, ..good.clone() },
        SharedAnswer { at_ms: -5, ..good.clone() },
        SharedAnswer { until_ms: -1, ..good.clone() },
    ];
    for w in &broken {
        assert!(hears(&s, std::slice::from_ref(w)).is_empty(), "{w:?}");
    }
    assert_eq!(rows(&s, "1"), 0);
    let mut all = broken.to_vec();
    all.push(good);
    assert_eq!(hears(&s, &all), [S], "its neighbours lose nothing");

    // What a later version may say: kept and passed on as it is, and no yes here.
    let newer = SharedAnswer { until_ms: 77, ..word(&p(2), "only_photos", T) };
    hears(&s, std::slice::from_ref(&newer));
    assert_eq!(s.box_choice(S, &p(2)).unwrap().unwrap().answer, BoxAnswer::No);
    assert!(s.box_answers_shared().unwrap().contains(&newer));
}

/// A word counts only from a device our roster counts now: not from whoever holds the master
/// key alone, nor from a device that was removed, nor from one that waited its days out. And
/// none says anything about our own box.
#[test]
fn sn_answers_only_a_counted_device_is_heard() {
    let _g = guard();
    let (me, other) = (Ident::new(100, 3), Ident::new(120, 1));
    let s = memory();
    let (own, ann) = (me.master(), p(1));
    let keep = |r: &Roster| roster_book::merge_for_test(&s, r, &own, &me.dev(0));
    let t = now();
    let mut r = me.roster();
    let waits = crate::node::node_offer::tests::kp(119);
    r.add_consent(roster::sign_consent(&waits, &own));
    r.add_pending(roster::sign_pending(&me.m, &r.base(), &waits.peer_id()));
    keep(&r);
    s.set_roster_seen(&own, &r.base(), &waits.peer_id(), t - 8 * DAY).unwrap();
    keep(&r);
    keep(&other.roster());
    assert!(super::super::resolver::same_identity(&waits.peer_id(), &own), "premise: the gate in the event loop lets it through");

    let says = |from: &str, answer: &str, at: i64| answers::take(&s, &own, from, &vec![word(&ann, answer, at), word(&own, "no", at)].into(), t, t).len();
    for (who, from) in [("the master key alone", own.clone()), ("one that only waited", waits.peer_id()), ("somebody else", other.dev(0)), ("nobody", p(9))] {
        assert_eq!(says(&from, "yes", t), 0, "{who}");
    }
    assert_eq!(rows(&s, "1"), 0);
    assert_eq!(says(&me.dev(2), "yes", t - 20), 1);
    assert_eq!(held(&s, &own), None, "our own box needs no answer");

    me.remove(&mut r, 0, 2);
    keep(&r);
    assert_eq!(says(&me.dev(2), "no", t - 10), 0, "removed since");
    assert_eq!(held(&s, &ann), is("yes", t - 20));
    assert_eq!(says(&me.dev(1), "no", t - 10), 1);
}

// ── room ────────────────────────────────────────────────────────────────────

/// A row that went for room is remembered by its date: nothing older but a no comes in again
/// where no row stands.
#[test]
fn sn_answers_a_row_that_went_for_room_still_holds() {
    let s = memory();
    let (ann, ben, cem) = (p(1), p(2), p(3));
    let most = MAX_CHOICES_HEARD as usize;
    let mut words: Vec<SharedAnswer> = (10..10 + most - 2).map(|n| word(&p(n), "no", T - 500)).collect();
    words.extend([word(&ann, TAKEN_BACK, T - 50), word(&ben, "later", T - 100)]);
    hears(&s, &words);
    assert_eq!(rows(&s, "1"), MAX_CHOICES_HEARD, "premise");

    hears(&s, &[word(&cem, "no", T - 400)]);
    assert_eq!((held(&s, &ann), held(&s, &cem)), (None, is("no", T - 400)), "it made room");
    assert_eq!(s.load_setting(FLOOR).unwrap(), Some((T - 50).to_string()));
    s.conn_for_test().execute("DELETE FROM box_choices WHERE person = ?1", [p(10)]).unwrap();
    for (answer, at) in [("yes", T - 60), ("yes", T - 50), ("later", T - 60), (TAKEN_BACK, T - 60)] {
        hears(&s, &[word(&ann, answer, at)]);
        assert_eq!(held(&s, &ann), None, "{answer} {at}");
    }
    hears(&s, &[word(&ann, "no", T - 60)]);
    assert_eq!(held(&s, &ann), is("no", T - 60));
    hears(&s, &[word(&ann, "yes", T - 55)]);
    assert_eq!(held(&s, &ann), is("no", T - 60), "a yes from before he took it back, though newer than that no");
    hears(&s, &[word(&ann, "yes", T - 40)]);
    assert_eq!(held(&s, &ann), is("yes", T - 40), "a newer one is a new tap");
    hears(&s, &[word(&ben, "yes", T - 60)]);
    assert_eq!(held(&s, &ben), is("yes", T - 60), "his row was there all the time");

    s.conn_for_test().execute("DELETE FROM box_choices WHERE person = ?1", [p(11)]).unwrap();
    taps(&s, &p(4), BoxAnswer::Yes, 5).unwrap();
    assert_eq!(held(&s, &p(4)), is("yes", T - 49), "a tap is newer than what went, whatever the clock says");
}

/// A word that takes an answer back and finds no room holds all the same.
#[test]
fn sn_answers_taken_back_holds_without_a_row() {
    let s = memory();
    let ann = p(1);
    hears(&s, &(10..10 + MAX_CHOICES_HEARD as usize).map(|n| word(&p(n), "no", T - 500)).collect::<Vec<_>>());
    hears(&s, &[word(&ann, TAKEN_BACK, T - 50)]);
    assert_eq!(held(&s, &ann), None, "premise: full of answers nobody took back");
    s.conn_for_test().execute("DELETE FROM box_choices WHERE person = ?1", [p(10)]).unwrap();
    hears(&s, &[word(&ann, "yes", T - 60)]);
    assert_eq!(held(&s, &ann), None);

    // An older one does not push a newer one out.
    hears(&s, &[word(&p(2), TAKEN_BACK, T - 20)]);
    hears(&s, &[word(&p(3), TAKEN_BACK, T - 30)]);
    assert_eq!((held(&s, &p(2)), held(&s, &p(3))), (is(TAKEN_BACK, T - 20), None));
}

/// Whatever one device pours in, a tap made here stays and the next one fits.
#[test]
fn sn_answers_a_flood_leaves_room_for_taps() {
    for flood in ["no", "later", TAKEN_BACK] {
        let s = memory();
        taps(&s, &p(1), BoxAnswer::Later, T - 9_000).unwrap();
        taps(&s, &p(2), BoxAnswer::Yes, T - 9_000).unwrap();
        hears(&s, &(10..1_010).map(|n| word(&p(n), flood, T - 5_000 + n as i64)).collect::<Vec<_>>());
        assert_eq!(rows(&s, &format!("server = '{S}'")), MAX_CHOICES_HEARD, "{flood}");
        let many: Vec<SharedAnswer> = (0..3_600).map(|n| SharedAnswer { server: srv(n / 600), ..word(&p(n), flood, T + n as i64) }).collect();
        hears(&s, &many);
        assert_eq!(rows(&s, "1"), MAX_CHOICES_HEARD_IN_ALL, "{flood}");
        assert_eq!((held(&s, &p(1)), held(&s, &p(2))), (is("later", T - 9_000), is("yes", T - 9_000)), "{flood}: taps stay");
        taps(&s, &p(3), BoxAnswer::Yes, T).unwrap();
        assert_eq!(s.box_choice(S, &p(3)).unwrap().unwrap().answer, BoxAnswer::Yes, "{flood}: and one more fits");
    }
}

/// The table as a whole is bounded for taps too, and no yes or no goes for another.
#[test]
fn sn_answers_all_servers_share_a_bound() {
    let s = memory();
    let tap = |n: usize, answer: BoxAnswer| s.box_choice_set(&srv(n / 1_000), &BoxChoice { person: p(n), answer, until_ms: T }, T + n as i64);
    s.in_one_write(|| (0..MAX_CHOICES_IN_ALL as usize).try_for_each(|n| tap(n, if n == 7 { BoxAnswer::Later } else { BoxAnswer::No }))).unwrap();
    assert_eq!(rows(&s, "1"), MAX_CHOICES_IN_ALL, "premise");
    tap(5_000, BoxAnswer::Yes).unwrap();
    assert!(s.box_choice(&srv(0), &p(7)).unwrap().is_none(), "the \"Not now\" made room, in another server");
    assert!(tap(5_001, BoxAnswer::Yes).is_err());
    assert_eq!(rows(&s, "1"), MAX_CHOICES_IN_ALL);
}

// ── what travels ────────────────────────────────────────────────────────────

/// Three devices that tapped this and that, and then meet in any order, hold the same.
#[test]
fn sn_answers_three_devices_come_to_agree() {
    let _g = guard();
    let me = Ident::new(100, 3);
    let own = me.master();
    let t = now();
    let orders = [[(0, 1), (1, 2), (2, 0), (0, 1)], [(2, 1), (0, 2), (1, 0), (2, 1)], [(1, 0), (2, 0), (0, 1), (0, 2)]];
    let mut results = Vec::new();
    for order in orders {
        let stores = [memory(), memory(), memory()];
        for (i, s) in stores.iter().enumerate() {
            roster_book::merge_for_test(s, &me.roster(), &own, &me.dev(i));
        }
        let tap = |i: usize, n: usize, answer: BoxAnswer, at: i64| taps(&stores[i], &p(n), answer, at).unwrap();
        // One after the other on three devices that know nothing of each other.
        tap(0, 1, BoxAnswer::Yes, t - 30);
        tap(1, 1, BoxAnswer::No, t - 20);
        tap(2, 1, BoxAnswer::Yes, t - 10);
        tap(0, 2, BoxAnswer::Yes, t - 10);
        tap(1, 2, BoxAnswer::No, t - 10);
        tap(1, 3, BoxAnswer::Yes, t - 30);
        tap(2, 3, BoxAnswer::Yes, t - 20);
        stores[2].box_choice_clear(S, &p(3), t - 10).unwrap();
        tap(2, 4, BoxAnswer::Later, t - 5);
        for (from, to) in order.into_iter().chain([(1, 0), (2, 0), (0, 1), (0, 2)]) {
            let said = stores[from].box_answers_shared().unwrap();
            assert!(said.is_sorted_by_key(|w| std::cmp::Reverse(w.at_ms)), "newest first");
            answers::take(&stores[to], &own, &me.dev(from), &said.into(), t, t);
        }
        let all: Vec<_> = stores.iter().map(|s| s.box_answers_shared().unwrap()).collect();
        assert!(all[0] == all[1] && all[1] == all[2], "{all:?}");
        assert_eq!([1, 2, 3, 4].map(|n| held(&stores[0], &p(n)).unwrap().0), ["yes", "no", TAKEN_BACK, "later"]);
        results.push(all[0].clone());
    }
    assert!(results.iter().all(|r| *r == results[0]));
}

/// As many as fit, in friend lists of their own that an app of 0.16 reads as empty ones; and
/// without an answer nothing of it is on the wire.
#[test]
fn sn_answers_ride_in_friend_lists() {
    #[derive(serde::Deserialize)]
    struct List016 {
        friends: Vec<serde_json::Value>,
        #[serde(default)]
        removed: Vec<serde_json::Value>,
        #[serde(default)]
        blocks: Vec<serde_json::Value>,
    }
    let words: Vec<SharedAnswer> = (0..600).map(|n| word(&p(n), "no", T)).collect();
    let sent = answers::messages(&words);
    assert_eq!(sent.len(), 3);
    let mut back = Vec::new();
    for msg in &sent {
        assert_eq!(msg.lane(), Lane::Carried, "never readable by the relay");
        let json = crate::node::olm_lane::carried_json(msg).unwrap();
        assert!(json.len() < 100 * 1024, "{}", json.len());
        assert_eq!(read_by_016(&json).as_deref(), Some("friend_list_sync"));
        let v: serde_json::Value = serde_json::from_str(&json).unwrap();
        let old: List016 = serde_json::from_value(v["msg"].clone()).unwrap();
        assert!(old.friends.is_empty() && old.removed.is_empty() && old.blocks.is_empty());
        let Ok(MessageEnvelope::Carried { msg, .. }) = serde_json::from_str(&json) else { panic!("{json}") };
        let HavenMessage::FriendListSync { box_answers, .. } = *msg else { panic!("no friend list") };
        assert!(box_answers.kept.len() <= IN_A_MESSAGE && box_answers.odd == 0);
        back.extend(box_answers.kept);
    }
    assert_eq!(back, words);

    assert!(answers::messages(&[]).is_empty());
    let plain = HavenMessage::FriendListSync { friends: Vec::new(), removed: Vec::new(), blocks: Vec::new(), box_answers: Default::default() };
    assert_eq!(serde_json::to_value(&plain).unwrap(), serde_json::json!({"type": "friend_list_sync", "friends": []}), "as 0.16 wrote it");

    // More than we would send, and one without the person, which is not everybody.
    let mut list = serde_json::to_value(&words[..300]).unwrap();
    list[0].as_object_mut().unwrap().remove("person");
    list[1].as_object_mut().unwrap().remove("answer");
    let read: HavenMessage = serde_json::from_value(serde_json::json!({"type": "friend_list_sync", "friends": [], "box_answers": list})).unwrap();
    let HavenMessage::FriendListSync { box_answers, .. } = read else { panic!("a friend list") };
    assert_eq!((box_answers.kept.len(), box_answers.odd), (IN_A_MESSAGE, 300 - IN_A_MESSAGE));
    assert_eq!(box_answers.kept[0], words[2]);
}

/// (to, answers) of every message `at` sent since the last look; only friend lists are
/// expected.
fn told(n: &mut Net, at: usize) -> Vec<(String, Vec<SharedAnswer>)> {
    let mut out = Vec::new();
    while let Ok(cmd) = n.phones[at].out.try_recv() {
        let WsCommand::Carry { device, json, .. } = cmd else { continue };
        let Ok(MessageEnvelope::Carried { msg, .. }) = serde_json::from_str(&json) else { panic!("{json}") };
        let HavenMessage::FriendListSync { box_answers, .. } = *msg else { panic!("no friend list") };
        out.push((device, box_answers.kept));
    }
    out
}

/// A tap goes to our own other device and to nobody else, whoever is online. So does the whole
/// list, and where there is no answer nothing goes.
#[tokio::test]
#[allow(clippy::await_holding_lock)]
async fn sn_answers_go_to_our_own_devices_alone() {
    let mut n = Net::new(4, 3);
    let second = n.phone(OWNER, 1);
    n.everybody_online();
    let (sid, ann) = (n.sid.clone(), n.ids[ANN].master());
    let to = n.phones[second].id();
    let share = |n: &Net| answers::share(&n.phones[OWNER].ws, &to, &n.phones[OWNER].db, PASS);
    answers::tell(&n.phones[OWNER].around(), sid.clone(), ann.clone()).await;
    assert_eq!(share(&n), 0);
    assert!(told(&mut n, OWNER).is_empty(), "nothing was said");

    server_nodes::answer(&n.phones[OWNER].id(), &n.phones[OWNER].store, &sid, &ann, Some(BoxAnswer::Yes), 0).unwrap();
    server_nodes::answer(&n.phones[OWNER].id(), &n.phones[OWNER].store, &sid, EVERYBODY, Some(BoxAnswer::No), 0).unwrap();
    answers::tell(&n.phones[OWNER].around(), sid.clone(), ann.clone()).await;
    let sent = told(&mut n, OWNER);
    assert_eq!(sent.len(), 1, "{sent:?}");
    assert_eq!((&sent[0].0, sent[0].1.len()), (&to, 1));
    assert_eq!((&sent[0].1[0].person, sent[0].1[0].answer.as_str()), (&ann, "yes"));

    server_nodes::answer(&n.phones[OWNER].id(), &n.phones[OWNER].store, &sid, &ann, None, 0).unwrap();
    assert_eq!(share(&n), 2);
    let sent = told(&mut n, OWNER);
    assert_eq!(sent.len(), 1);
    assert!(sent[0].1.iter().any(|w| w.person == ann && w.answer == TAKEN_BACK), "that it was taken back as well");
}

/// What the other device hears: the box he allowed comes into its list too at its next tick,
/// the page hears that something changed, and the device sends nothing on.
#[tokio::test]
#[allow(clippy::await_holding_lock)]
async fn sn_answers_a_yes_lists_the_box_on_every_device() {
    let mut n = Net::new(12, 1);
    let second = n.phone(OWNER, 1);
    n.everybody_online();
    // As in `sn_c12_every_device_shows_one_list`: 117 is beyond what a list holds.
    let s = now() / 1000;
    for b in 0..23u8 {
        let text = n.lists_at(usize::from(b / 2).min(10), 0, 100 + b, s + i64::from(b), now() + i64::from(b), true);
        assert_eq!((n.take(0, &text), n.take(second, &text)), (Took::Stored, Took::Stored));
    }
    for _ in 0..2 {
        n.phones[second].tick();
    }
    assert_eq!(n.state(second, 117, "node"), Some(State::Held), "premise");
    let (sid, him, first) = (n.sid.clone(), n.ids[8].master(), n.phones[0].id());
    server_nodes::answer(&first, &n.phones[0].store, &sid, &him, Some(BoxAnswer::Yes), 0).unwrap();
    let mut words = n.phones[0].store.box_answers_shared().unwrap();
    words.push(SharedAnswer { server: srv(3), ..words[0].clone() });
    while n.phones[second]._rx.try_recv().is_ok() {}
    while n.phones[second].out.try_recv().is_ok() {}

    answers::hear(&n.phones[second].around(), &first, now(), words.clone().into()).await;
    let Ok(NetworkEvent::ServerUpdated { server_id }) = n.phones[second]._rx.try_recv() else { panic!("the page is told") };
    assert_eq!(server_id, sid);
    assert!(n.phones[second]._rx.try_recv().is_err(), "nothing about a server this device does not have");
    assert!(n.phones[second].out.try_recv().is_err(), "and nobody else");
    n.phones[second].tick();
    assert_eq!(n.state(second, 117, "node"), Some(State::Mine));

    while n.phones[second]._rx.try_recv().is_ok() {}
    // Tapped once more, a moment later.
    words.iter_mut().for_each(|w| w.at_ms += 1);
    answers::hear(&n.phones[second].around(), &first, now(), words.into()).await;
    assert!(n.phones[second]._rx.try_recv().is_err(), "the same again is no news");
}

/// A wiped store is not made again by a word that comes late, nor by a tap's.
#[tokio::test]
#[allow(clippy::await_holding_lock)]
async fn sn_answers_make_no_store() {
    let mut n = Net::new(4, 1);
    let second = n.phone(OWNER, 1);
    let gone = n.phones[second]._dir.path().join("gone.db").to_string_lossy().into_owned();
    n.phones[second].db = gone.clone();
    let words = vec![word(&p(1), "yes", now())];
    answers::hear(&n.phones[second].around(), &n.phones[0].id(), now(), words.into()).await;
    answers::tell(&n.phones[second].around(), n.sid.clone(), p(1)).await;
    assert_eq!(answers::share(&n.phones[second].ws, &n.phones[0].id(), &gone, PASS), 0);
    assert!(!std::path::Path::new(&gone).exists());
}
