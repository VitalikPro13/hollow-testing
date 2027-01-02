//! The log over a real database, with signed entries and the spy for an eraser.

use super::*;
use bench::*;

/// People, devices and posts for every test of the log.
pub(crate) mod bench {
    use super::super::super::removal_seam::doubles::{Call, SpyEraser};
    use super::super::super::removal_sync::{answer, Asked, Sight};
    use super::super::super::removal_wire::{PostVersion, WireFile, WireImprint};
    use super::super::super::removal_write::{Keys, Wish, Writer, Written};
    use super::super::*;
    use crate::identity::native_identity::NativeKeypair;
    use crate::node::file_commit::{file_id_for, FileCommit};

    pub(crate) const SERVER: &str = "0123456789abcdef0123456789abcdef01234567";
    pub(crate) const CHANNEL: &str = "general";
    pub(crate) const NOW: i64 = 1_800_000_000_000;
    pub(crate) const DAY: i64 = 86_400_000;

    pub(crate) fn key(n: u8) -> NativeKeypair {
        NativeKeypair::from_secret_bytes(&[n; 32])
    }
    pub(crate) fn id(n: u8) -> String {
        key(n).peer_id()
    }
    pub(crate) const OLGA: u8 = 1;
    pub(crate) const ADA: u8 = 2;
    pub(crate) const MIA: u8 = 3;
    pub(crate) const ALEX: u8 = 4;
    pub(crate) const BEN: u8 = 5;

    pub(crate) fn facts() -> Facts {
        let staff = [(OLGA, 255), (ADA, 128), (MIA, 64), (ALEX, 0), (BEN, 0)];
        Facts {
            now_ms: NOW, owner: Some(id(OLGA)), ranks: staff.map(|(n, r)| (id(n), r)).into(), may_kick: [OLGA, ADA, MIA].map(id).into(), known: staff.iter().map(|(n, _)| id(*n)).collect(), own_role: "since the start".into(),
            counted: staff.iter().flat_map(|(n, _)| [(id(*n), id(n + 100)), (id(*n), id(n + 110))]).collect(), removed: HashSet::new(), caught_up: true,
        }
    }

    pub(crate) fn why() -> Reason {
        Reason { code: 2, words: "threats".into() }
    }

    /// An id from before 0.15, which names neither author nor channel.
    pub(crate) fn mid(author: u8, n: u8) -> String {
        format!("{author:02x}{n:02x}").repeat(8)
    }

    /// One member's device: a database, its keys, what it knows, and the spy.
    pub(crate) struct Node {
        pub store: MessageStore,
        pub keys: Keys,
        pub facts: Facts,
        pub spy: SpyEraser,
        pub sees: bool,
        _tmp: crate::test_tmp::TestDir,
    }

    impl Node {
        /// `slot` 0 or 1: which of the person's two devices.
        pub(crate) fn new(who: u8, slot: u8) -> Self {
            let tmp = crate::test_tmp::tempdir().unwrap();
            let store = MessageStore::open(tmp.path().join("log.db").to_str().unwrap(), &"5a".repeat(32)).unwrap();
            Self { store, keys: Keys { master: key(who), device: key(who + 100 + slot * 10) }, facts: facts(), spy: SpyEraser::default(), sees: true, _tmp: tmp }
        }
        pub(crate) fn try_write(&self, wish: &Wish) -> Result<Written, String> {
            let sees = |_: &str| self.sees;
            Writer { store: &self.store, server: SERVER, facts: &self.facts, keys: &self.keys, sees: &sees }.write(wish, &self.spy)
        }
        pub(crate) fn write(&self, wish: &Wish) -> Vec<WireEntry> {
            self.try_write(wish).unwrap().entries
        }
        pub(crate) fn remove(&self, mids: &[&str]) -> Vec<WireEntry> {
            self.write(&Wish::Remove { posts: mids.iter().map(|m| ((*m).to_owned(), CHANNEL.to_owned())).collect(), reason: why() })
        }
        pub(crate) fn store_only(&self, entries: &[WireEntry]) -> Taken {
            let (master, device) = (self.keys.master.peer_id(), self.keys.device.peer_id());
            let sees = |_: &str| self.sees;
            take_in(&self.store, SERVER, entries, &self.facts, &Ours { master: &master, device: &device, sees: &sees }).unwrap()
        }
        pub(crate) fn take(&self, entries: &[WireEntry]) -> Taken {
            let taken = self.store_only(entries);
            self.settle();
            taken
        }
        pub(crate) fn settle(&self) -> Outcome {
            settle(&self.store, SERVER, &self.facts, &self.spy).unwrap()
        }
        pub(crate) fn log(&self) -> Arc<ServerLog> {
            log_of(&self.store, SERVER).unwrap()
        }
        pub(crate) fn calls(&self) -> Vec<Call> {
            std::mem::take(&mut *self.spy.calls.lock().unwrap())
        }
        pub(crate) fn count(&self) -> usize {
            self.log().items.iter().filter(|i| i.settled.applied()).count()
        }
        pub(crate) fn rows(&self) -> Vec<LogRow> {
            self.store.removal_rows(SERVER).unwrap()
        }
        /// Everything this device holds, as a member who sees every channel gets it.
        pub(crate) fn all(&self) -> Vec<WireEntry> {
            self.store.set_removal_unsent(SERVER, &[]).unwrap();
            match answer(&self.store, SERVER, 1, &Asked::default(), &everything()).unwrap() {
                crate::node::types::HavenMessage::RemovalPage { entries, more: false, .. } => entries.kept,
                _ => panic!("one page"),
            }
        }
        pub(crate) fn sql(&self, sql: &str) {
            self.store.conn_for_test().execute_batch(sql).unwrap();
            forget(&self.store);
        }
    }

    pub(crate) fn everything() -> Sight {
        Sight::all_of([CHANNEL])
    }

    pub(crate) fn entry_id(entry: &WireEntry) -> Hash {
        peek_head(entry).unwrap().id()
    }

    pub(crate) struct Said<'a> {
        pub text: &'a str,
        pub edited_at: Option<i64>,
        /// With the author's imprint; false = sent by an older app.
        pub signed: bool,
    }

    pub(crate) fn imprint(author: u8, post: &PostVersion, file: Option<WireFile>) -> WireImprint {
        signed_imprint(&key(author), &key(author + 100), SERVER, CHANNEL, post, file)
    }

    /// What `master`'s device would have sent beside the post `store` holds, as JSON.
    pub(crate) fn imprint_by(master: &NativeKeypair, device: &NativeKeypair, server: &str, channel: &str, store: &MessageStore, mid: &str) -> String {
        let held = store.removal_post(server, mid).unwrap().unwrap();
        let version = &held.versions[0];
        let post = PostVersion {
            author: &held.author, mid, ts: held.ts, edited_at: version.edited_at, order_us: held.order_us, reply_to: held.reply_to.as_deref(), album: held.album.as_deref(),
            file_id: held.file_id.as_deref(), text: &version.text,
        };
        serde_json::to_string(&signed_imprint(master, device, server, channel, &post, None)).unwrap()
    }

    fn signed_imprint(signer: &NativeKeypair, device: &NativeKeypair, server: &str, channel: &str, post: &PostVersion, file: Option<WireFile>) -> WireImprint {
        let salt = B64.encode([post.edited_at.unwrap_or(7) as u8; 32]);
        let blank = B64.encode([0u8; 64]);
        let mut im = WireImprint { v: None, tsalt: salt, sig: blank.clone(), dev: device.peer_id(), dsig: blank, all: false, at: vec![], file: file.map(Box::new), x: String::new() };
        let (facts, unsigned) = im.of(post).unwrap();
        let hash = unsigned.hash(server, channel, post.author, &facts).unwrap();
        im.sig = B64.encode(signer.sign(Imprint::master_statement(&hash).as_bytes()));
        im.dsig = B64.encode(device.sign(Imprint::device_statement(&hash).as_bytes()));
        im
    }

    pub(crate) fn post(node: &Node, author: u8, n: u8, versions: &[Said]) -> String {
        post_at(node, author, n, NOW - 1000, versions, None)
    }

    /// Puts a post into the chat table, its versions oldest first.
    pub(crate) fn post_at(node: &Node, author: u8, n: u8, ts: i64, versions: &[Said], file: Option<&WireFile>) -> String {
        let (mid, who) = (mid(author, n), id(author));
        let file_id = file.map(|f| file_id_for(&FileCommit { author: &who, mid: &mid, size: f.size, sha256: &f.sha256, name: &f.name, ext: &f.ext, vthumb: None }));
        let conn = node.store.conn_for_test();
        let im = |v: &Said| {
            v.signed.then(|| {
                let post = PostVersion { author: &who, mid: &mid, ts, edited_at: v.edited_at, order_us: Some(5), reply_to: None, album: None, file_id: file_id.as_deref(), text: v.text };
                serde_json::to_string(&imprint(author, &post, file.cloned())).unwrap()
            })
        };
        let (last, earlier) = versions.split_last().unwrap();
        conn.execute(
            "INSERT INTO channel_messages (server_id, channel_id, sender_id, text, is_mine, timestamp, message_id, order_us, edited_at, imprint, file_id) VALUES (?1,?2,?3,?4,0,?5,?6,5,?7,?8,?9)",
            rusqlite::params![SERVER, CHANNEL, who, last.text, ts, mid, last.edited_at, im(last), file_id],
        )
        .unwrap();
        for (i, v) in earlier.iter().enumerate() {
            let next = &versions[i + 1];
            conn.execute(
                "INSERT INTO message_edits (message_id, old_text, new_text, edited_at, prev_timestamp, prev_imprint) VALUES (?1,?2,?3,?4,?5,?6)",
                rusqlite::params![mid, v.text, next.text, next.edited_at, v.edited_at.unwrap_or(ts), im(v)],
            )
            .unwrap();
        }
        if let (Some(f), Some(file_id)) = (file, &file_id) {
            conn.execute(
                "INSERT INTO files (file_id, file_name, file_ext, mime_type, size_bytes, chunk_count, is_image, message_id, context_type, context_id, sender_id, is_mine, created_at, sha256)
                 VALUES (?1,?2,?3,'image/png',?4,1,1,?5,'channel',?6,?7,0,1,?8)",
                rusqlite::params![file_id, f.name, f.ext, f.size as i64, mid, format!("{SERVER}:{CHANNEL}"), who, f.sha256],
            )
            .unwrap();
        }
        mid
    }

    pub(crate) fn plain(text: &str) -> [Said<'_>; 1] {
        [Said { text, edited_at: None, signed: true }]
    }

    pub(crate) fn picture(name: &str) -> WireFile {
        WireFile { nsalt: B64.encode([9u8; 32]), sha256: "ab".repeat(32), size: 1234, name: name.into(), ext: "png".into(), vthumb: None, vsha: None }
    }

    pub(crate) fn at<'a>(author: &'a str, mid: &'a str) -> PostAt<'a> {
        PostAt { server: SERVER, channel: CHANNEL, author, mid, ts: NOW - 1000 }
    }
}

use super::super::removal_seam::doubles::Call;
use super::super::removal_write::{complete_from_ours, evidence_of, Wish};
use std::sync::atomic::Ordering;

#[test]
fn a_removal_is_hidden_then_erased_and_answers_every_question() {
    let mia = Node::new(MIA, 0);
    let (m, n) = (post(&mia, ALEX, 1, &plain("a threat")), post(&mia, ALEX, 2, &plain("hello")));
    let entries = mia.remove(&[&m]);
    let (entry, alex, ben) = (entry_id(&entries[0]), id(ALEX), id(BEN));
    let target = vec![Target::Post { channel: Some(CHANNEL.into()), mid: m.clone(), author: alex.clone() }];
    assert_eq!(mia.calls(), [Call::Hide(entry, target.clone()), Call::EraseBytes(entry, target)]);

    let member = Node::new(BEN, 0);
    member.take(&entries);
    for node in [&mia, &member] {
        let log = StoredLog(&node.store);
        assert_eq!(log.covers(&at(&alex, &m)), Some(entry));
        for (why, other) in [
            ("another post", at(&alex, &n)), ("another author", at(&ben, &m)),
            ("another channel", PostAt { channel: "random", ..at(&alex, &m) }), ("another server", PostAt { server: "s", ..at(&alex, &m) }),
        ] {
            assert_eq!(log.covers(&other), None, "{why}");
        }
        assert_eq!((log.holds(&entry, &at(&alex, &m)), log.holds(&entry, &at(&alex, &n)), log.holds(&[7; 32], &at(&alex, &m))), (Held::Counts, Held::Refused, Held::Unknown));
        let evidence = log.evidence(&entry, &at(&alex, &m)).unwrap();
        assert!(evidence.imprint.is_some() && evidence.imprints_hold(SERVER, CHANNEL, &alex));
        assert!(!log.file_said(&entry, &at(&alex, &m)).unwrap().had_file());
        assert!(log.counts_here(&entry) && !log.counts_here(&[7; 32]));
        assert_eq!(log.counting_after(SERVER, 0, 9).unwrap(), [(NOW as u64, entry)]);
        assert!(log.counting_after(SERVER, NOW as u64, 9).unwrap().is_empty());
        // A restart reads the same from the rows.
        forget(&node.store);
        assert_eq!(log.covers(&at(&alex, &m)), Some(entry));
    }
}

#[test]
fn alone_only_the_text_goes_and_a_demotion_brings_it_back() {
    let mia = Node::new(MIA, 0);
    let m = post(&mia, ALEX, 1, &plain("a"));
    let entries = mia.remove(&[&m]);
    let mut member = Node::new(BEN, 0);
    member.facts.caught_up = false;
    member.take(&entries);
    assert!(matches!(member.calls()[..], [Call::Hide(..)]));
    member.facts.may_kick.remove(&id(MIA));
    member.settle();
    assert!(matches!(member.calls()[..], [Call::PutBack(..)]));
    member.facts = facts();
    member.settle();
    assert!(matches!(member.calls()[..], [Call::Hide(..), Call::EraseBytes(..)]));
    member.settle();
    assert!(member.calls().is_empty(), "done once");
}

#[test]
fn a_failing_eraser_is_called_again() {
    let mia = Node::new(MIA, 0);
    let m = post(&mia, ALEX, 1, &plain("a"));
    let entries = mia.remove(&[&m]);
    let member = Node::new(BEN, 0);
    member.store_only(&entries);
    member.spy.fail.store(true, Ordering::Relaxed);
    assert!(member.settle().again);
    assert_eq!((StoredLog(&member.store).covers(&at(&id(ALEX), &m)), member.calls().len()), (None, 1));
    member.spy.fail.store(false, Ordering::Relaxed);
    forget(&member.store);
    assert!(!member.settle().again && member.count() == 1);
    assert_eq!(member.calls().len(), 2);
}

/// A push fetch in a process the app left running must read what the app wrote since.
#[test]
fn a_push_fetch_reads_the_log_anew() {
    let mia = Node::new(MIA, 0);
    let m = post(&mia, ALEX, 1, &plain("a"));
    assert!(mia.log().items.is_empty());
    let other = Node::new(MIA, 1);
    post(&other, ALEX, 1, &plain("a"));
    let rows = { other.remove(&[&m]); other.rows() };
    // Written by another process: this one's memory does not hear of it.
    mia.store.removal_store(&rows, &[]).unwrap();
    mia.store.removal_settle(SERVER, &[(rows[0].entry_id.clone(), Settled::Final as i64, Some(NOW))], &[], &[], &[]).unwrap();
    let covered = || StoredLog(&mia.store).covers(&at(&id(ALEX), &m)).is_some();
    assert!(!covered());
    forget(&mia.store);
    assert!(covered());
    let fetch = include_str!("fetch.rs").replace('\r', "");
    let body = &fetch[fetch.find("pub(crate) async fn run_fetch(").unwrap()..];
    assert!(body[..body.find("\n}\n").unwrap()].contains("removal_log::forget("));
}

#[test]
fn what_is_out_of_shape_is_not_stored() {
    let mia = Node::new(MIA, 0);
    let m = post(&mia, ALEX, 1, &plain("a"));
    let good = mia.remove(&[&m]).remove(0);
    let signed = |change: &dyn Fn(&mut Signed)| {
        let mut head = peek_head(&good).unwrap();
        change(&mut head);
        let id = head.id();
        WireEntry {
            head: B64.encode(head.encode()), sig: B64.encode(key(MIA).sign(Signed::master_statement(&id).as_bytes())),
            dsig: B64.encode(key(MIA + 100).sign(Signed::device_statement(&id).as_bytes())), ..good.clone()
        }
    };
    let member = Node::new(BEN, 0);
    let mut elsewhere = Node::new(BEN, 1);
    elsewhere.facts.known.remove(&id(MIA));
    assert!(elsewhere.take(std::slice::from_ref(&good)).refused.len() == 1, "signed by an identity nobody ever admitted");
    for (why, entry) in [
        ("the owner's rank", signed(&|h| h.rank = 255)),
        ("a date ahead", signed(&|h| h.at = NOW + 10 * 60_000 + 1)),
        ("a number past i64", signed(&|h| (h.n, h.prev) = (u64::MAX, [1; 32]))),
        ("another body", signed(&|h| h.body = [1; 32])),
        ("a foreign signature", WireEntry { sig: good.dsig.clone(), ..good.clone() }),
        ("a foreign device", WireEntry { dsig: good.sig.clone(), ..good.clone() }),
    ] {
        let taken = member.take(&[entry]);
        assert!(taken.new.is_empty() && taken.refused.len() == 1, "{why}");
    }
    assert!(member.log().items.is_empty());
    assert_eq!(member.take(&[signed(&|h| h.at = NOW + 9 * 60_000), good.clone()]).new.len(), 2, "nine minutes ahead is a clock");
}

/// Whoever passes an entry on can neither rename its file nor make it heavy.
#[test]
fn what_lies_beside_an_entry_is_bounded_and_proven() {
    let mia = Node::new(MIA, 0);
    let unsigned = [Said { text: "look", edited_at: None, signed: false }];
    let m = post_at(&mia, ALEX, 1, NOW - 1000, &unsigned, Some(&picture("Lipowa 17")));
    let sent = mia.remove(&[&m]).remove(0);
    let name = |node: &Node| posts_of(&node.rows()[0])[0].beside.as_ref().map(|b| b.name.clone());
    assert_eq!(name(&mia).as_deref(), Some("Lipowa 17"));
    let change = |f: &dyn Fn(&mut WirePost)| {
        let mut entry = sent.clone();
        f(&mut entry.posts[0]);
        entry
    };
    for (why, entry) in [
        ("renamed", change(&|p| p.beside.as_mut().unwrap().name = "Lipowa 18".into())),
        ("a megabyte of name", change(&|p| p.beside.as_mut().unwrap().name = "x".repeat(1 << 20))),
        ("a megabyte of imprint", change(&|p| (p.im, p.beside) = (Some("A".repeat(1 << 20)), None))),
    ] {
        let member = Node::new(BEN, 0);
        assert_eq!(member.take(&[entry]).new.len(), 1, "{why}: the entry stays");
        let kept = posts_of(&member.rows()[0]).remove(0);
        assert!(kept.ev.is_some() && kept.beside.is_none() && kept.im.is_none(), "{why}");
        member.take(std::slice::from_ref(&sent));
        assert_eq!(name(&member).as_deref(), Some("Lipowa 17"), "{why}: the true name still comes");
    }
}

fn block(node: &Node, mid: &str) -> String {
    let held = node.store.removal_post(SERVER, mid).unwrap().unwrap();
    B64.encode(evidence_of(&node.store, SERVER, mid, &held).unwrap().0.encode())
}

/// Ben's copy holds the imprint Mia's entry lacks; both names, in either order, end the same.
#[test]
fn another_device_adds_the_imprint() {
    let (mia, ben) = (Node::new(MIA, 0), Node::new(BEN, 0));
    let said = |signed| [Said { text: "look", edited_at: None, signed }];
    let m = post_at(&mia, ALEX, 1, NOW - 1000, &said(false), Some(&picture("photo")));
    post_at(&ben, ALEX, 1, NOW - 1000, &said(true), Some(&picture("photo")));
    let sent = mia.remove(&[&m]);
    ben.store_only(&sent);
    let (entry, alex) = (entry_id(&sent[0]), id(ALEX));
    let staff = StoredLog(&ben.store).evidence(&entry, &at(&alex, &m)).unwrap();
    assert!(staff.imprint.is_none() && staff.staff_name.is_some());
    let more = complete_from_ours(&ben.store, SERVER, ben.log().item(&entry).unwrap(), 0, &staff).unwrap();
    let added = WireEntry { posts: vec![WirePost { ev: sent[0].posts[0].ev.clone(), ..more }], ..sent[0].clone() };
    for order in [[&sent[0], &added], [&added, &sent[0]]] {
        let third = Node::new(OLGA, 0);
        third.take(std::slice::from_ref(order[0]));
        let before = third.log().digest.clone();
        third.take(std::slice::from_ref(order[1]));
        assert_eq!(third.log().digest, before, "an added imprint changes no digest");
        let log = StoredLog(&third.store);
        assert!(log.evidence(&entry, &at(&alex, &m)).unwrap().imprint.is_some());
        let said = log.file_said(&entry, &at(&alex, &m)).unwrap();
        assert!(said.staff.is_some() && said.added.is_some());
        assert_eq!(posts_of(&third.rows()[0]).remove(0).beside.unwrap().nsalt, picture("photo").nsalt, "the name under the author's own salt");
    }
    // An imprint of another post adds nothing.
    let n = post(&ben, ALEX, 2, &plain("other"));
    let wrong = WireEntry { posts: vec![WirePost { im: Some(block(&ben, &n)), ..sent[0].posts[0].clone() }], ..sent[0].clone() };
    let fourth = Node::new(ADA, 0);
    fourth.take(&[wrong]);
    assert!(posts_of(&fourth.rows()[0])[0].im.is_none());
}

/// The author sends a worthless imprint first, by a device his roster does not count: it
/// takes no place, so the one others hold still comes.
#[test]
fn an_imprint_by_an_uncounted_device_takes_no_place() {
    let (mia, ben) = (Node::new(MIA, 0), Node::new(BEN, 0));
    let m = post(&mia, ALEX, 1, &[Said { text: "look", edited_at: None, signed: false }]);
    post(&ben, ALEX, 1, &plain("look"));
    let sent = mia.remove(&[&m]).remove(0);
    let added = WireEntry { posts: vec![WirePost { im: Some(block(&ben, &m)), ..sent.posts[0].clone() }], ..sent };
    let mut state = crate::crdt::server_state::ServerState::new(SERVER.into(), "Crew".into(), id(OLGA));
    std::sync::Arc::make_mut(&mut state.authority).insert(id(ALEX), crate::crdt::authority::ViewEntry::default());
    for (cut, stays) in [(false, true), (true, false)] {
        state.cut = cut;
        let mut entries = [added.clone()];
        drop_uncounted(&mut entries, &state.post_gate());
        assert_eq!(entries[0].posts[0].im.is_some(), stays, "past the cut: {cut}");
        assert!(entries[0].posts[0].ev.is_some());
    }
}

/// After the owner's erase no name is left here, and a member who has not heard brings none back.
#[test]
fn an_erase_takes_the_names_out_of_the_log() {
    let (mia, olga) = (Node::new(MIA, 0), Node::new(OLGA, 0));
    let m = post_at(&mia, ALEX, 1, NOW - 1000, &plain("look"), Some(&picture("Lipowa 17")));
    let sent = mia.remove(&[&m]);
    olga.take(&sent);
    let erase = olga.write(&Wish::EraseText { author: id(ALEX), mids: vec![m.clone()] });
    assert!(matches!(olga.calls().last(), Some(Call::EraseText(_, NOW, who, mids)) if *who == id(ALEX) && *mids == [m.clone()]));
    let dump = |node: &Node| node.rows().iter().map(|r| r.posts.clone().unwrap_or_default()).collect::<String>();
    assert!(dump(&mia).contains("Lipowa") && !dump(&olga).contains("Lipowa") && !dump(&olga).contains("nsalt"));
    olga.take(&sent);
    assert!(!dump(&olga).contains("Lipowa"), "the page of a member who has not heard");
    let late = Node::new(BEN, 0);
    late.take(&[erase, sent.clone()].concat());
    late.take(&sent);
    assert!(!dump(&late).contains("Lipowa"));
    let log = StoredLog(&late.store);
    assert_eq!((log.erased(SERVER, &id(ALEX), &m), log.erased(SERVER, &id(BEN), &m)), (Some(NOW), None));
    // Should a name still lie in the row, a restored table say, it is not sent.
    let mut row = olga.rows().into_iter().find(|r| r.posts.is_some()).unwrap();
    row.posts = mia.rows()[0].posts.clone();
    olga.store.removal_store(&[], &[row]).unwrap();
    assert!(dump(&olga).contains("Lipowa"));
    assert!(!serde_json::to_string(&olga.all()).unwrap().contains("Lipowa"), "and it is never sent");
}

/// One wrong post out of a whole person's comes back alone, the entry goes on for the rest.
#[test]
fn a_put_back_of_single_posts() {
    let mia = Node::new(MIA, 0);
    let (m, n) = (post(&mia, ALEX, 1, &plain("a")), post(&mia, ALEX, 2, &plain("b")));
    let raid_entry = mia.write(&Wish::RemovePerson { person: id(ALEX), from: None, reason: why() });
    let (raid, alex) = (entry_id(&raid_entry[0]), id(ALEX));
    mia.calls();
    let back = mia.write(&Wish::PutBack { entry: raid, mids: vec![m.clone()] });
    let one = vec![Target::Post { channel: None, mid: m.clone(), author: alex.clone() }];
    assert_eq!(mia.calls(), [Call::PutBack(raid, one.clone())]);
    let log = StoredLog(&mia.store);
    assert_eq!((log.covers(&at(&alex, &m)), log.covers(&at(&alex, &n)), log.holds(&raid, &at(&alex, &m))), (None, Some(raid), Held::Refused));
    assert!(log.counts_here(&raid));
    mia.write(&Wish::PutBack { entry: raid, mids: vec![] });
    assert!(matches!(&mia.calls()[..], [Call::PutBack(_, t)] if matches!(t[0], Target::Person { .. })));
    assert!(!log.counts_here(&raid));

    // A member hears the put back first.
    let member = Node::new(BEN, 0);
    member.take(&back);
    member.take(&raid_entry);
    assert!(matches!(&member.calls()[..], [Call::Hide(..), Call::PutBack(_, t), Call::EraseBytes(..)] if *t == one));
    // Her chain ends before the put back: the post is removed again.
    let olga = Node::new(OLGA, 0);
    olga.take(&raid_entry);
    let end = olga.write(&Wish::End { person: id(MIA), device: None, put_back: false, lost_since: None });
    member.take(&end);
    assert_eq!(StoredLog(&member.store).covers(&at(&alex, &m)), Some(raid));
    assert!(matches!(&member.calls()[..], [Call::Hide(_, t), Call::EraseBytes(..)] if *t == one));
}

#[test]
fn profile_resets_stand_in_their_table_until_allowed() {
    let (mia, ada) = (Node::new(MIA, 0), Node::new(ADA, 0));
    let rows = |node: &Node| {
        let mut stmt = node.store.conn_for_test().prepare("SELECT parts, keep_off FROM profile_resets WHERE person = ?1").unwrap();
        stmt.query_map([id(ALEX)], |r| Ok((r.get::<_, u8>(0)?, r.get::<_, bool>(1)?))).unwrap().map(Result::unwrap).collect::<Vec<_>>()
    };
    let allow = |parts| Wish::AllowProfile { person: id(ALEX), parts, version_at: 9, reason: why() };
    let reset = ada.write(&Wish::ResetProfile { person: id(ALEX), parts: 3, version_at: 9, keep_off: true, reason: why() });
    mia.take(&reset);
    assert_eq!(rows(&mia), [(3, true)]);
    mia.write(&allow(3));
    assert_eq!(rows(&mia), [(3, true)], "a moderator allows nothing an admin reset");
    // Five minutes behind, and it still shows.
    let mut slow = Node::new(ADA, 1);
    slow.take(&reset);
    slow.facts.now_ms = NOW - 300_000;
    mia.take(&slow.write(&allow(1)));
    assert_eq!(rows(&mia), [(2, true)]);
}

/// Clearing, the history window, a deleted channel, a checkpoint and leaving take nothing out.
#[test]
fn nothing_but_the_log_itself_touches_its_rows() {
    fn walk(dir: &std::path::Path, hits: &mut Vec<String>) {
        for entry in std::fs::read_dir(dir).unwrap().flatten() {
            let path = entry.path();
            let name = path.file_name().unwrap().to_string_lossy().into_owned();
            if path.is_dir() {
                walk(&path, hits);
            } else if name.ends_with(".rs") && !name.starts_with("removal_") {
                let text = std::fs::read_to_string(&path).unwrap();
                if ["FROM removal_log", "UPDATE removal_log", "INTO removal_log", "TABLE removal_log"].iter().any(|w| text.contains(w)) {
                    hits.push(name);
                }
            }
        }
    }
    let mut hits = Vec::new();
    walk(&std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src"), &mut hits);
    assert!(hits.is_empty(), "the log is kept for good: {hits:?}");
}

/// Ordinary removals tell nobody. Fifty a day, a number used twice and an open question do.
#[test]
fn the_owner_hears_only_of_what_looks_wrong() {
    let (mia, mut olga) = (Node::new(MIA, 0), Node::new(OLGA, 0));
    let m = post(&mia, ALEX, 1, &plain("a"));
    let raid = |who| Wish::RemovePerson { person: id(who), from: None, reason: why() };
    let hears = |node: &Node, rank| notices(&node.log(), &node.facts, rank);
    olga.take(&mia.remove(&[&m]));
    olga.take(&mia.write(&raid(BEN)));
    assert!(hears(&olga, 255).is_empty() && hears(&olga, 64).is_empty());
    olga.take(&mia.write(&raid(ALEX)));
    assert_eq!(hears(&olga, 255), [Notice::Many { by: id(MIA), posts: 61 }]);
    assert!(hears(&olga, 128).is_empty(), "the owner's alone");
    olga.facts.may_kick.remove(&id(MIA));
    olga.facts.ranks.insert(id(MIA), 0);
    olga.settle();
    assert_eq!(hears(&olga, 128), [Notice::Unanswered { by: id(MIA), entries: 3 }]);
    olga.write(&Wish::End { person: id(MIA), device: None, put_back: false, lost_since: None });
    assert!(hears(&olga, 128).is_empty(), "answered");

    // Her device goes on from an old copy of its database, under the same chain.
    let (old_copy, seen) = (Node::new(MIA, 0), Node::new(OLGA, 1));
    let first = mia.all();
    old_copy.take(&first[..1]);
    old_copy.store.set_removal_own_chain(SERVER, Some(&old_copy.rows()[0].chain)).unwrap();
    let twin = old_copy.write(&raid(ALEX));
    seen.take(&first[..2]);
    seen.take(&twin);
    assert!(hears(&seen, 255).contains(&Notice::Twice { by: id(MIA) }));
}
