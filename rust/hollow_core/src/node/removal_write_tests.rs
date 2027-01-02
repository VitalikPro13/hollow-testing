//! What this device writes, and what it says when it may not.

use super::super::removal_log::tests::bench::*;
use super::super::removal_log::{StoredLog, Taken};
use super::super::removal_seam::{PostAt, RemovalLog as _};
use super::*;
use std::collections::HashSet;

fn person(who: u8) -> Wish {
    Wish::RemovePerson { person: id(who), from: None, reason: why() }
}

fn evidence(node: &Node, mid: &str) -> Evidence {
    let held = node.store.removal_post(SERVER, mid).unwrap().unwrap();
    evidence_of(&node.store, SERVER, mid, &held).unwrap().0
}

/// A threat, then nine quick edits: the post as first sent stays in the evidence.
#[test]
fn the_first_version_outlives_nine_quick_edits() {
    let mia = Node::new(MIA, 0);
    let words: Vec<String> = (0..9).map(|n| format!("edit {n}")).collect();
    let mut versions = vec![Said { text: "I will find you", edited_at: None, signed: true }];
    versions.extend(words.iter().enumerate().map(|(n, w)| Said { text: w, edited_at: Some(NOW - 900 + n as i64), signed: true }));
    let m = post(&mia, ALEX, 1, &versions);
    let proof = evidence(&mia, &m);
    assert_eq!((proof.edited_at, proof.earlier.len()), (Some(NOW - 892), MAX_EARLIER_VERSIONS));
    let first = proof.earlier.last().unwrap();
    assert_eq!((first.edited_at, first.text), (None, text_value(&[7; 32], "I will find you")));
    assert_eq!(proof.earlier[0].edited_at, Some(NOW - 893));
    assert!(mia.remove(&[&m])[0].read(SERVER).is_ok());
}

/// A device that never saw the first version claims none.
#[test]
fn without_the_first_version_the_newest_stand() {
    let all: Vec<Imprint> = {
        let mia = Node::new(MIA, 0);
        let versions: Vec<Said> = (0..12).map(|n| Said { text: "x", edited_at: Some(NOW - 900 + n), signed: true }).collect();
        let m = post(&mia, ALEX, 1, &versions);
        let held = mia.store.removal_post(SERVER, &m).unwrap().unwrap();
        held.versions.iter().filter_map(|v| imprint_of(SERVER, &m, &held, v)).map(|(_, i, _)| i).collect()
    };
    assert_eq!(all.len(), 12);
    let kept: Vec<Option<i64>> = choose_earlier(all).iter().map(|i| i.edited_at).collect();
    assert_eq!(kept, (0..8).map(|n| Some(NOW - 889 - n)).collect::<Vec<_>>());
}

#[test]
fn our_app_vouches_for_the_file_name_only_without_an_imprint() {
    let mia = Node::new(MIA, 0);
    for (n, signed) in [(1, true), (2, false)] {
        let m = post_at(&mia, ALEX, n, NOW - 1000, &[Said { text: "look", edited_at: None, signed }], Some(&picture("photo")));
        let (held, proof) = (mia.store.removal_post(SERVER, &m).unwrap().unwrap(), evidence(&mia, &m));
        assert_eq!((proof.imprint.is_some(), proof.staff_name.is_some()), (signed, !signed));
        let (again, beside) = evidence_of(&mia.store, SERVER, &m, &held).unwrap();
        assert!(beside.unwrap().fits(&id(ALEX), &again));
        assert_eq!(again.staff_name == proof.staff_name, signed, "a fresh salt each time");
    }
    // An imprint somebody else's key made is none.
    let m = post(&mia, ALEX, 3, &plain("a"));
    mia.sql(&format!("UPDATE channel_messages SET text = 'b' WHERE message_id = '{m}'"));
    assert!(evidence(&mia, &m).imprint.is_none());
}

#[test]
fn our_own_check_runs_before_it_says_removed() {
    let mut mia = Node::new(MIA, 0);
    let alex = id(ALEX);
    let ahead = post_at(&mia, ALEX, 1, NOW + 9 * 60_000, &plain("a"), None);
    assert!(mia.try_write(&Wish::Remove { posts: vec![(ahead.clone(), CHANNEL.into())], reason: why() }).unwrap().counts, "nine minutes ahead");
    let raid = mia.write(&person(ALEX));
    assert!(StoredLog(&mia.store).covers(&PostAt { ts: NOW + 10 * 60_000, ..at(&alex, "x") }).is_some() && raid.len() == 1);
    let far = post_at(&mia, ALEX, 2, NOW + 11 * 60_000, &plain("a"), None);
    let of = |mid: &str| Wish::Remove { posts: vec![(mid.to_owned(), CHANNEL.to_owned())], reason: why() };
    let before = mia.rows().len();
    assert!(mia.try_write(&of(&far)).unwrap_err().contains("clock"));
    let admins = post(&mia, ADA, 3, &plain("a"));
    assert!(mia.try_write(&of(&admins)).unwrap_err().contains("role"));
    assert!(mia.try_write(&of("nothing")).is_err());
    assert!(mia.try_write(&person(ADA)).is_err() && mia.try_write(&Wish::EraseText { author: alex.clone(), mids: vec![far] }).is_err());
    mia.facts.may_kick.remove(&id(MIA));
    assert!(mia.try_write(&person(BEN)).is_err());
    assert_eq!(mia.rows().len(), before, "a refused wish leaves nothing behind");
}

/// Ten posts with nine versions each and the longest names still go out; what is past the
/// limit loses versions between first and removed, then is split.
#[test]
fn what_is_too_large_loses_middle_versions_and_is_then_split() {
    let mia = Node::new(MIA, 0);
    let imprints = |n: u64, ext: usize| Evidence {
        post: PostFacts { mid: mid(ALEX, n as u8), ts: NOW, order_us: None, reply_to: None, album: None, file: None }, edited_at: Some(100), imprint: None, staff_name: None,
        earlier: (0..8).rev().map(|v| Imprint {
            edited_at: (v > 0).then_some(v), text: [1; 32], mentions: [1; 32], name: None, video_sha256: None, ext: vec![0; ext], device: id(ALEX), sig: [0; 64], device_sig: [0; 64],
        }).collect(),
    };
    let held = HeldPost { channel: CHANNEL.into(), author: id(ALEX), ts: NOW, order_us: None, reply_to: None, album: None, file_id: None, versions: vec![] };
    let sees = |_: &str| true;
    let writer = Writer { store: &mia.store, server: SERVER, facts: &mia.facts, keys: &mia.keys, sees: &sees };
    for (ext, entries, full) in [(0, 1, true), (256, 1, false), (5000, 2, false)] {
        let mut drafts = Vec::new();
        writer.fit(CHANNEL, (0..10).map(|n| (imprints(n, ext), None, &held)).collect(), &why(), &mut drafts);
        assert_eq!(drafts.len(), entries, "extensions of {ext}");
        assert_eq!(drafts.iter().map(|d| d.blocks.len()).sum::<usize>(), 10);
        for draft in &drafts {
            let Act::Remove { posts, .. } = &draft.act else { panic!() };
            assert_eq!(posts.len(), draft.blocks.len());
            assert!(draft.blocks.iter().map(Vec::len).sum::<usize>() < MAX_ENTRY_BYTES);
            if ext <= MAX_VERSION_EXT_BYTES {
                let kept: Vec<Evidence> = draft.blocks.iter().map(|b| Evidence::decode(b).unwrap()).collect();
                assert!(kept.iter().all(|e| e.earlier.last().unwrap().edited_at.is_none()), "the first version stays");
                assert_eq!(kept.iter().all(|e| e.earlier.len() == 8), full);
            }
        }
    }
}

#[test]
fn more_than_ten_posts_and_two_channels_become_several_entries() {
    let mia = Node::new(MIA, 0);
    let mids: Vec<String> = (1..=12).map(|n| post(&mia, ALEX, n, &plain("a"))).collect();
    mia.sql(&format!("UPDATE channel_messages SET channel_id = 'random' WHERE message_id = '{}'", mids[11]));
    let mut posts: Vec<(String, String)> = mids.iter().map(|m| (m.clone(), CHANNEL.to_owned())).collect();
    assert!(mia.try_write(&Wish::Remove { posts: posts.clone(), reason: why() }).is_err(), "a post of another channel");
    posts[11].1 = "random".into();
    let written = mia.try_write(&Wish::Remove { posts, reason: why() }).unwrap();
    assert_eq!(written.entries.len(), 3);
    let member = Node::new(BEN, 0);
    member.take(&written.entries);
    assert_eq!(member.count(), 3);
    assert_eq!(member.log().heads.len(), 1, "one chain");
}

/// A device brought back from a backup writes under a new chain.
#[test]
fn a_copy_of_the_database_starts_its_own_chain() {
    let mia = Node::new(MIA, 0);
    let chain = |n: &Node| n.log().items.last().unwrap().chain;
    mia.write(&person(ALEX));
    let first = chain(&mia);
    mia.write(&person(ALEX));
    assert_eq!((chain(&mia), mia.log().items.last().unwrap().n), (first, 2));
    mia.store.scrub_device_secrets().unwrap();
    super::super::removal_log::forget(&mia.store);
    mia.write(&person(ALEX));
    assert_ne!(chain(&mia), first);
    assert!(mia.log().judged.forks.is_empty());
    // A whole disk put back shows nothing: the first own entry that comes from others does.
    let old = Node::new(MIA, 0);
    old.take(&mia.all()[..0]);
    old.write(&person(ALEX));
    let (under, twin) = (chain(&old), Node::new(MIA, 0));
    twin.take(&old.all());
    twin.store.set_removal_own_chain(SERVER, Some(&hex::encode(under))).unwrap();
    old.write(&person(BEN));
    twin.take(&old.all());
    twin.write(&person(BEN));
    assert!(twin.log().judged.forks.is_empty() && chain(&twin) != under);
}

/// Hired again after an end: a new chain, and it counts.
#[test]
fn after_the_end_of_its_chain_a_device_starts_another() {
    let (mia, olga) = (Node::new(MIA, 0), Node::new(OLGA, 0));
    olga.take(&mia.write(&person(ALEX)));
    let end = olga.write(&Wish::End { person: id(MIA), device: None, put_back: true, lost_since: None });
    assert_eq!(olga.count(), 1, "put back, the end stands");
    mia.take(&end);
    assert_eq!(mia.count(), 1);
    let fresh = mia.try_write(&person(ALEX)).unwrap();
    assert!(fresh.counts && olga.take(&fresh.entries).new.len() == 1 && olga.count() == 2);
    assert!(olga.write(&Wish::End { person: id(BEN), device: None, put_back: false, lost_since: None }).is_empty(), "nothing to end");
}

#[test]
fn an_equal_cannot_settle_what_an_admin_removed() {
    let (ada, olga, mut second) = (Node::new(ADA, 0), Node::new(OLGA, 0), Node::new(MIA, 0));
    second.facts.ranks.insert(id(MIA), 128);
    let sent = ada.write(&person(ALEX));
    second.take(&sent);
    olga.take(&sent);
    let end = Wish::End { person: id(ADA), device: None, put_back: false, lost_since: None };
    assert!(second.try_write(&end).unwrap_err().contains("owner"));
    assert_eq!(olga.write(&end).len(), 1);
}

/// Written offline, demoted, hired again, online: nothing of it leaves.
#[test]
fn what_never_left_is_taken_back() {
    let mia = Node::new(MIA, 0);
    let m = post(&mia, ALEX, 1, &plain("a"));
    mia.remove(&[&m]);
    assert_eq!(mia.store.removal_unsent(SERVER).len(), 1);
    mia.calls();
    assert!(super::super::removal_log::withdraw_unsent(&mia.store, SERVER, &mia.facts, &mia.spy).unwrap());
    assert!(matches!(mia.calls()[..], [super::super::removal_seam::doubles::Call::PutBack(..)]));
    assert!(mia.rows().is_empty() && mia.store.removal_unsent(SERVER).is_empty() && mia.store.removal_own_chain(SERVER).is_none());
    assert_eq!(StoredLog(&mia.store).covers(&at(&id(ALEX), &m)), None);
    assert!(!super::super::removal_log::withdraw_unsent(&mia.store, SERVER, &mia.facts, &mia.spy).unwrap());
}

/// Owner alone with one phone: lost, restored from the phrase, the new one vouches.
#[test]
fn a_new_phone_answers_for_the_lost_one() {
    let (old, mut new, mut away) = (Node::new(OLGA, 0), Node::new(OLGA, 1), Node::new(BEN, 0));
    let sent = old.write(&person(ALEX));
    let here = Node::new(ALEX, 0);
    here.take(&sent);
    new.take(&sent);
    for node in [&mut new, &mut away] {
        let lost = (id(OLGA), id(OLGA + 100));
        node.facts.counted.remove(&lost);
        node.facts.removed.insert(lost);
    }
    away.take(&sent);
    assert_eq!((new.count(), away.count()), (1, 0), "nobody vouched yet");
    assert!(new.write(&Wish::Confirm).is_empty(), "not a day old");
    new.facts.now_ms = NOW + DAY + 1;
    let word = new.write(&Wish::Confirm);
    assert_eq!(word.len(), 1);
    assert!(new.write(&Wish::Confirm).is_empty(), "nothing new to say");
    away.facts.now_ms = new.facts.now_ms;
    away.take(&word);
    assert_eq!(away.count(), 2, "the old entry and the word");
    assert_eq!(here.count(), 1);
}

/// Moderators and admins speak in the daily word only for what they may.
#[test]
fn a_moderator_writes_no_word_for_others() {
    let (ada, mut mia, mut olga) = (Node::new(ADA, 0), Node::new(MIA, 0), Node::new(OLGA, 0));
    let sent = ada.write(&person(ALEX));
    for node in [&mut mia, &mut olga] {
        node.take(&sent);
        node.facts.now_ms = NOW + DAY + 1;
    }
    assert!(mia.write(&Wish::Confirm).is_empty());
    let log = olga.log();
    assert!(word_due(&log, &id(OLGA + 100), olga.facts.now_ms));
    olga.write(&Wish::Confirm);
    assert!(!word_due(&olga.log(), &id(OLGA + 100), olga.facts.now_ms));
}

#[test]
fn a_named_put_back_of_all_posts_names_none() {
    let mia = Node::new(MIA, 0);
    let (m, n) = (post(&mia, ALEX, 1, &plain("a")), post(&mia, ALEX, 2, &plain("b")));
    let entry = entry_id(&mia.remove(&[&m, &n])[0]);
    for (mids, named) in [(vec![m.clone()], 1), (vec![n.clone(), m.clone()], 0)] {
        let back = mia.write(&Wish::PutBack { entry, mids });
        let read = back[0].read(SERVER).unwrap();
        assert!(matches!(read.body.unwrap().act, Act::PutBack { posts, .. } if posts.len() == named));
    }
    assert!(mia.try_write(&Wish::PutBack { entry: [1; 32], mids: vec![] }).is_err());
    assert_eq!(mia.take(&[]), Taken { new: vec![], filled: vec![], refused: HashSet::new(), odd: 0 });
}
