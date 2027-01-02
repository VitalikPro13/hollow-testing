//! Where the removal log (what counts) meets the eraser (what happens to a post), FROZEN
//! so both are built side by side: neither side knows more of the other than this.

// Built on by the staff removal tracks (T2, T3); until they land only tests call it.
#![allow(dead_code)]

use super::removal_types::{Act, Evidence, FileFacts, Hash, Head};

/// An entry's id, [`super::removal_types::Signed::id`].
pub(crate) type EntryId = Hash;

/// One post as a page, a door or a serving device asks about it. Server, channel and author
/// all belong to the question: an id from before 0.15 names none of them, so an entry of
/// another place could otherwise speak of this post.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct PostAt<'a> {
    pub server: &'a str,
    pub channel: &'a str,
    /// The author's MASTER.
    pub author: &'a str,
    pub mid: &'a str,
    /// The post's own date.
    pub ts: i64,
}

/// What an entry takes away.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Target {
    /// One post: the id AND its author, since anybody can claim an older id. `channel` is
    /// `None` only in a put back out of a [`Act::RemovePerson`], which names none; the
    /// eraser's own mark knows it.
    Post { channel: Option<String>, mid: String, author: String },
    /// Every channel post of a person in the server, dates inclusive.
    Person { person: String, from: i64, through: i64 },
}

impl Target {
    /// What `act` in `channel` removes; empty for an act that removes nothing.
    pub(crate) fn of(channel: &str, act: &Act) -> Vec<Self> {
        match act {
            Act::Remove { author, posts, .. } => posts
                .iter()
                .map(|(mid, _)| Self::Post { channel: Some(channel.to_owned()), mid: mid.clone(), author: author.clone() })
                .collect(),
            Act::RemovePerson { person, from, through, .. } => {
                vec![Self::Person { person: person.clone(), from: *from, through: *through }]
            }
            _ => Vec::new(),
        }
    }

    /// What a `PutBack` naming `posts` returns of the entry `act` in `channel`: all of it
    /// when it names none. A post the entry did not remove is left out where that shows.
    pub(crate) fn returned(channel: &str, act: &Act, posts: &[String]) -> Vec<Self> {
        if posts.is_empty() {
            return Self::of(channel, act);
        }
        match act {
            Act::Remove { .. } => Self::of(channel, act)
                .into_iter()
                .filter(|t| matches!(t, Self::Post { mid, .. } if posts.contains(mid)))
                .collect(),
            Act::RemovePerson { person, .. } => posts
                .iter()
                .map(|mid| Self::Post { channel: None, mid: mid.clone(), author: person.clone() })
                .collect(),
            _ => Vec::new(),
        }
    }
}

/// What an entry's blocks say of a post's file. SECURITY: the author can add an imprint that
/// names no file or another one, so neither word takes back the other's.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct FileSaid {
    /// In the staff member's block.
    pub staff: Option<FileFacts>,
    /// In the block another device added, which the author signed.
    pub added: Option<FileFacts>,
}

impl FileSaid {
    pub(crate) fn of(staff: &Evidence, added: Option<&Evidence>) -> Self {
        Self { staff: staff.post.file.clone(), added: added.and_then(|e| e.post.file.clone()) }
    }

    pub(crate) fn had_file(&self) -> bool {
        self.staff.is_some() || self.added.is_some()
    }

    /// Every hash named, each once: copies of THIS post's file are looked for under all of
    /// them, and another post's file under the same hash stays.
    pub(crate) fn hashes(&self) -> Vec<Hash> {
        let named = |file: &Option<FileFacts>| file.as_ref().and_then(|f| f.sha256);
        let (staff, added) = (named(&self.staff), named(&self.added));
        staff.into_iter().chain(added.filter(|hash| Some(*hash) != staff)).collect()
    }
}

/// What the log says of one entry and one post.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Held {
    /// The entry is not here, or its body is not: ask for the log.
    Unknown,
    /// It names another post, was put back for this one, or can never count: its empty row
    /// is not taken.
    Refused,
    /// It names this post and waits: the empty row is taken, and a full verified copy
    /// replaces it.
    Waits,
    /// It names this post and counts.
    Counts,
}

/// The eraser, called by the log. Each call may come again after a crash and changes
/// nothing the second time; `Err` = not done, called again later.
pub(crate) trait Eraser {
    /// The entry counts: the posts leave the chat at once. A post not here yet is marked
    /// all the same, so it lands as the empty row whenever it comes.
    fn hide(&self, server: &str, entry: &EntryId, targets: &[Target]) -> Result<(), String>;
    /// The entry is final: pictures and files go for good. Queued, never on the event loop.
    fn erase_bytes(&self, server: &str, entry: &EntryId, targets: &[Target]) -> Result<(), String>;
    /// These posts are no longer removed by this entry, which may still count for others. One
    /// that another counting entry covers stays removed.
    fn put_back(&self, server: &str, entry: &EntryId, targets: &[Target]) -> Result<(), String>;
    /// The owner erased these words, `at_ms` the entry's own date, which the Archive shows:
    /// they go here, and a copy that comes later is refused, on a device that never held
    /// them too. The log drops [`super::removal_wire::Beside`] from its own table itself.
    fn erase_text(&self, server: &str, entry: &EntryId, at_ms: i64, author: &str, mids: &[String]) -> Result<(), String>;
}

/// The removal log as the eraser, the pages and the storage boxes read it.
pub(crate) trait RemovalLog {
    /// A counting entry that removes this post and has not put it back.
    fn covers(&self, post: &PostAt) -> Option<EntryId>;
    /// What `entry` says of this post, for a page item that names it.
    fn holds(&self, entry: &EntryId, post: &PostAt) -> Held;
    /// The evidence `entry` holds for this post, an imprint another device added in its place
    /// with THAT block's facts. `None` for a whole person's posts: their evidence is the
    /// eraser's to keep. Whether there was a file [`Self::file_said`] answers, never this.
    fn evidence(&self, entry: &EntryId, post: &PostAt) -> Option<Evidence>;
    /// "Had a file", from both blocks; `None` where [`Self::evidence`] is.
    fn file_said(&self, entry: &EntryId, post: &PostAt) -> Option<FileSaid>;
    /// When the owner erased this post's words, by the log. Asked before words are served,
    /// asked for or taken, since [`Eraser::erase_text`] may still be on its way.
    fn erased(&self, server: &str, author: &str, mid: &str) -> Option<i64>;
    /// Whether the entry counts on this device now. It may have put single posts back: for
    /// one post ask [`Self::covers`].
    fn counts_here(&self, entry: &EntryId) -> bool;
    /// Entries in the order they BEGAN to count here, after `mark` (0 = from the start),
    /// each with its own mark. An old entry confirmed late is new here; one put back since
    /// still stands in it, so ask [`Self::counts_here`].
    fn counting_after(&self, server: &str, mark: u64, limit: usize) -> Result<Vec<(u64, EntryId)>, String>;
    /// Two members answered our ask on this connection.
    fn log_caught_up(&self, server: &str) -> bool;
    /// The heads of the owner's chains: only the owner erases words.
    fn owner_heads(&self, server: &str) -> Vec<Head>;
    /// A page named an entry we do not hold: ask `device` for its log.
    fn open_log_ask(&self, server: &str, device: &str);
}

/// Copies of removed files in personal storage boxes. Nothing on a build without the
/// storage epic; whoever lands second fills it and runs the search test with a stored
/// box file. [`Eraser::erase_bytes`] calls it for every post it erases.
pub(crate) fn erase_box_copies(server: &str, mid: &str, author: &str) -> Result<(), String> {
    let _ = (server, mid, author);
    Ok(())
}

/// Doubles for both sides, so either track is tested without the other.
#[cfg(test)]
pub(crate) mod doubles {
    use super::*;
    use std::sync::Mutex;

    #[derive(Debug, Clone, PartialEq, Eq)]
    pub(crate) enum Call {
        Hide(EntryId, Vec<Target>),
        EraseBytes(EntryId, Vec<Target>),
        PutBack(EntryId, Vec<Target>),
        EraseText(EntryId, i64, String, Vec<String>),
    }

    /// Records what the log asked for; `fail` makes every call answer `Err`.
    #[derive(Default)]
    pub(crate) struct SpyEraser {
        pub calls: Mutex<Vec<Call>>,
        pub fail: std::sync::atomic::AtomicBool,
    }

    impl SpyEraser {
        fn note(&self, call: Call) -> Result<(), String> {
            self.calls.lock().unwrap().push(call);
            if self.fail.load(std::sync::atomic::Ordering::Relaxed) { Err("the disk is full".into()) } else { Ok(()) }
        }
    }

    impl Eraser for SpyEraser {
        fn hide(&self, _: &str, entry: &EntryId, targets: &[Target]) -> Result<(), String> {
            self.note(Call::Hide(*entry, targets.to_vec()))
        }
        fn erase_bytes(&self, _: &str, entry: &EntryId, targets: &[Target]) -> Result<(), String> {
            self.note(Call::EraseBytes(*entry, targets.to_vec()))
        }
        fn put_back(&self, _: &str, entry: &EntryId, targets: &[Target]) -> Result<(), String> {
            self.note(Call::PutBack(*entry, targets.to_vec()))
        }
        fn erase_text(&self, _: &str, entry: &EntryId, at_ms: i64, author: &str, mids: &[String]) -> Result<(), String> {
            self.note(Call::EraseText(*entry, at_ms, author.into(), mids.to_vec()))
        }
    }

    /// A log that says what it is told.
    #[derive(Default)]
    pub(crate) struct FixedLog {
        /// Counting entries in the order they began to count, with what each removes.
        pub counting: Mutex<Vec<(EntryId, Vec<Target>)>>,
        pub waiting: Mutex<Vec<(EntryId, Vec<Target>)>>,
        /// Entry and posts, none named = the whole entry.
        pub put_back: Mutex<Vec<(EntryId, Vec<String>)>>,
        /// The staff member's block, and the added one.
        pub evidence: Mutex<Vec<(EntryId, Evidence, Option<Evidence>)>>,
        /// Author, post, date.
        pub erased: Mutex<Vec<(String, String, i64)>>,
        pub caught_up: std::sync::atomic::AtomicBool,
        pub owner: Mutex<Vec<Head>>,
        pub asked: Mutex<Vec<String>>,
    }

    fn hits(targets: &[Target], post: &PostAt) -> bool {
        targets.iter().any(|t| match t {
            Target::Post { channel, mid, author } => {
                channel.as_deref().is_none_or(|c| c == post.channel) && mid == post.mid && author == post.author
            }
            Target::Person { person, from, through } => person == post.author && (*from..=*through).contains(&post.ts),
        })
    }

    impl FixedLog {
        fn returned(&self, entry: &EntryId, mid: &str) -> bool {
            self.put_back.lock().unwrap().iter().any(|(id, posts)| id == entry && (posts.is_empty() || posts.iter().any(|p| p == mid)))
        }
    }

    impl FixedLog {
        fn blocks(&self, entry: &EntryId, post: &PostAt) -> Option<(Evidence, Option<Evidence>)> {
            self.evidence.lock().unwrap().iter().find(|(id, e, _)| id == entry && e.post.mid == post.mid).map(|(_, e, added)| (e.clone(), added.clone()))
        }
    }

    impl RemovalLog for FixedLog {
        fn covers(&self, post: &PostAt) -> Option<EntryId> {
            let counting = self.counting.lock().unwrap();
            counting.iter().find(|(id, targets)| hits(targets, post) && !self.returned(id, post.mid)).map(|(id, _)| *id)
        }
        fn holds(&self, entry: &EntryId, post: &PostAt) -> Held {
            for (list, held) in [(&self.counting, Held::Counts), (&self.waiting, Held::Waits)] {
                if let Some((_, targets)) = list.lock().unwrap().iter().find(|(id, _)| id == entry) {
                    return if hits(targets, post) && !self.returned(entry, post.mid) { held } else { Held::Refused };
                }
            }
            Held::Unknown
        }
        fn evidence(&self, entry: &EntryId, post: &PostAt) -> Option<Evidence> {
            self.blocks(entry, post).map(|(staff, added)| added.unwrap_or(staff))
        }
        fn file_said(&self, entry: &EntryId, post: &PostAt) -> Option<FileSaid> {
            self.blocks(entry, post).map(|(staff, added)| FileSaid::of(&staff, added.as_ref()))
        }
        fn erased(&self, _: &str, author: &str, mid: &str) -> Option<i64> {
            self.erased.lock().unwrap().iter().find(|(a, m, _)| a == author && m == mid).map(|(_, _, at)| *at)
        }
        fn counts_here(&self, entry: &EntryId) -> bool {
            self.counting.lock().unwrap().iter().any(|(id, _)| id == entry)
                && !self.put_back.lock().unwrap().iter().any(|(id, posts)| id == entry && posts.is_empty())
        }
        fn counting_after(&self, _: &str, mark: u64, limit: usize) -> Result<Vec<(u64, EntryId)>, String> {
            let counting = self.counting.lock().unwrap();
            Ok((1u64..).zip(counting.iter().map(|(id, _)| *id)).filter(|(n, _)| *n > mark).take(limit).collect())
        }
        fn log_caught_up(&self, _: &str) -> bool {
            self.caught_up.load(std::sync::atomic::Ordering::Relaxed)
        }
        fn owner_heads(&self, _: &str) -> Vec<Head> {
            self.owner.lock().unwrap().clone()
        }
        fn open_log_ask(&self, _: &str, device: &str) {
            self.asked.lock().unwrap().push(device.into());
        }
    }

    fn remove(author: &str, mids: &[&str]) -> Act {
        Act::Remove {
            author: author.into(), posts: mids.iter().map(|m| ((*m).into(), 5)).collect(),
            reason: super::super::removal_types::Reason { code: 1, words: String::new() },
        }
    }

    fn whole_person(author: &str) -> Act {
        Act::RemovePerson {
            person: author.into(), from: 10, through: 20, seen: 2,
            reason: super::super::removal_types::Reason { code: 1, words: String::new() },
        }
    }

    const POST: PostAt = PostAt { server: "s", channel: "general", author: "alex", mid: "m", ts: 5 };

    #[test]
    fn the_doubles_answer_as_the_seam_says() {
        let post = Target::of("general", &remove("alex", &["m"]));
        let log = FixedLog::default();
        *log.counting.lock().unwrap() = vec![([1; 32], post.clone()), ([2; 32], Target::of("", &whole_person("alex")))];
        *log.waiting.lock().unwrap() = vec![([3; 32], post.clone())];
        assert_eq!(log.covers(&POST), Some([1; 32]));
        assert_eq!(log.covers(&PostAt { author: "mallory", ..POST }), None, "another author's post under that id");
        assert_eq!(log.covers(&PostAt { channel: "random", ..POST }), None, "an older id in another channel");
        assert_eq!(log.covers(&PostAt { mid: "other", ts: 20, ..POST }), Some([2; 32]));
        assert_eq!(log.covers(&PostAt { mid: "other", ts: 21, ..POST }), None);
        assert_eq!(log.counting_after("s", 1, 9).unwrap(), vec![(2, [2; 32])]);
        assert_eq!([1, 2, 3, 4].map(|n| log.holds(&[n; 32], &POST)), [Held::Counts, Held::Refused, Held::Waits, Held::Unknown]);
        log.put_back.lock().unwrap().push(([1; 32], vec![]));
        assert_eq!((log.covers(&POST), log.holds(&[1; 32], &POST), log.counts_here(&[1; 32])), (None, Held::Refused, false));
        assert!(log.counts_here(&[2; 32]) && !log.counts_here(&[3; 32]));

        log.erased.lock().unwrap().push(("alex".into(), "m".into(), 9));
        assert_eq!((log.erased("s", "alex", "m"), log.erased("s", "mallory", "m")), (Some(9), None));
        assert_eq!(log.evidence(&[1; 32], &POST), None);

        let eraser = SpyEraser::default();
        eraser.hide("s", &[1; 32], &post).unwrap();
        eraser.erase_text("s", &[4; 32], 9, "alex", &["m".into()]).unwrap();
        eraser.fail.store(true, std::sync::atomic::Ordering::Relaxed);
        assert!(eraser.erase_bytes("s", &[1; 32], &post).is_err());
        let calls = vec![Call::Hide([1; 32], post.clone()), Call::EraseText([4; 32], 9, "alex".into(), vec!["m".into()]), Call::EraseBytes([1; 32], post)];
        assert_eq!(*eraser.calls.lock().unwrap(), calls);
        assert!(erase_box_copies("s", "m", "alex").is_ok(), "nothing to erase without the storage epic");
    }

    /// An author can sign that his post had no file, or another one, once staff removed it.
    #[test]
    fn an_added_imprint_takes_no_file_away() {
        let block = |sha256: Option<u8>| Evidence {
            post: super::super::removal_types::PostFacts {
                mid: "m".into(), ts: 5, order_us: None, reply_to: None, album: None,
                file: sha256.map(|n| FileFacts { sha256: Some([n; 32]), size: 9 }),
            },
            edited_at: None, imprint: None, staff_name: None, earlier: vec![],
        };
        for (staff, added, hashes) in [
            (Some(1), None, vec![[1; 32]]),
            (None, Some(2), vec![[2; 32]]),
            (Some(1), Some(2), vec![[1; 32], [2; 32]]),
            (Some(1), Some(1), vec![[1; 32]]),
            (None, None, vec![]),
        ] {
            let log = FixedLog::default();
            log.evidence.lock().unwrap().push(([1; 32], block(staff), Some(block(added))));
            let said = log.file_said(&[1; 32], &POST).unwrap();
            assert_eq!((said.had_file(), said.hashes()), (!hashes.is_empty(), hashes), "staff {staff:?}, author {added:?}");
            assert_eq!(log.evidence(&[1; 32], &POST).unwrap().post.file.is_some(), added.is_some(), "the author's block stands in its place");
            assert_eq!(log.file_said(&[2; 32], &POST), None);
        }
        assert!(FileSaid::of(&block(Some(1)), None).had_file());
        let old = Evidence { post: super::super::removal_types::PostFacts { file: Some(FileFacts { sha256: None, size: 9 }), ..block(None).post }, ..block(None) };
        let said = FileSaid::of(&old, Some(&block(None)));
        assert_eq!((said.had_file(), said.hashes()), (true, vec![]), "a file older than its hash");
    }

    /// Out of "remove everything by Alex" one wrong post comes back alone.
    #[test]
    fn a_put_back_names_single_posts_or_the_whole_entry() {
        let act = remove("alex", &["m", "n"]);
        let one = |channel: Option<&str>, mid: &str| Target::Post { channel: channel.map(str::to_owned), mid: mid.into(), author: "alex".into() };
        assert_eq!(Target::returned("general", &act, &[]), vec![one(Some("general"), "m"), one(Some("general"), "n")]);
        assert_eq!(Target::returned("general", &act, &["n".into(), "x".into()]), vec![one(Some("general"), "n")], "x was never in it");
        assert_eq!(Target::returned("", &whole_person("alex"), &["x".into()]), vec![one(None, "x")]);
        assert_eq!(Target::returned("", &whole_person("alex"), &[]), Target::of("", &whole_person("alex")));
        let back = Act::PutBack { entry: [1; 32], posts: vec![] };
        assert!(Target::of("", &back).is_empty() && Target::returned("", &back, &["m".into()]).is_empty(), "it removes nothing");

        let log = FixedLog::default();
        *log.counting.lock().unwrap() = vec![([1; 32], Target::of("general", &act))];
        log.put_back.lock().unwrap().push(([1; 32], vec!["n".into()]));
        assert_eq!(log.covers(&POST), Some([1; 32]));
        assert_eq!(log.covers(&PostAt { mid: "n", ..POST }), None);
        assert!(log.counts_here(&[1; 32]), "it still removes the other post");
        log.put_back.lock().unwrap().push(([1; 32], vec!["m".into()]));
        assert_eq!(log.covers(&POST), None, "two put backs add up");
    }
}
