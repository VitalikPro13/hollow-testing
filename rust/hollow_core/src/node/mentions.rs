//! Who a channel post mentions: one rule for the sender's push flag and hint, a live
//! post, a received hint, a post a woken device fetched, the unread recount and the
//! highlight. A receiver always judges by this itself and never trusts the sender's push
//! flag.
//!
//! A post with its author's imprint names people by identity, and then nothing else counts:
//! one Alex is asked for, never every Alex. One without it (an app up to 0.16) is read by
//! name.

use std::borrow::Borrow;
use std::cell::OnceCell;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::ops::Bound;

use super::removal_types::Mention;
use super::removal_wire::WireImprint;
use crate::crdt::server_state::ServerState;

/// The longest tag one mention may cover, its `@` included: the longest name a profile may
/// have. A longer one would hide the author's words behind a name.
const MAX_TAG_CHARS: u32 = 1 + super::social::PROFILE_NAME_MAX_BYTES as u32;

/// Whom a post names by identity, as the composer hands it over and the screens get it.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct Named {
    pub(crate) everyone: bool,
    /// Rising places.
    pub(crate) people: Vec<Mention>,
}

impl Named {
    /// What `im`, judged for a post of these words, says. A list with one bad place names
    /// nobody, so no reader has to agree with another on which part of it stands.
    pub(crate) fn of(text: &str, im: &WireImprint) -> Self {
        let mut people = im.at.clone();
        people.sort_by_key(|m| m.place);
        if !places_fit(text, &people) {
            hollow_log!("[HOLLOW-SECURITY] An imprint's list of mentions does not fit its post: it names nobody");
            people.clear();
        }
        Self { everyone: im.all && text.contains("@everyone"), people }
    }

    /// Whom a loaded row names, as its live event said it: `None` without an imprint and for
    /// a deleted or removed post.
    pub(crate) fn of_row(row: &crate::storage::messages::StoredChannelMessage) -> Option<Self> {
        let im = row.imprint.as_deref().filter(|_| row.hidden_at.is_none())?;
        Some(Self::of(&row.text, im))
    }

    /// Whom our own post names: what the composer picked, and for each other `@` the member
    /// whose name stands there when nobody else has it. Two of one name without a pick name
    /// nobody. A list that does not fit the words or names a stranger is dropped whole.
    pub(crate) fn for_our_post(
        server: &ServerState,
        text: &str,
        picked: Option<&Named>,
        profile_names: impl FnOnce() -> HashMap<String, String>,
    ) -> Self {
        let everyone = text.contains("@everyone");
        if !text.contains('@') {
            return Self::default();
        }
        let mut people = picked.map(|p| p.people.clone()).unwrap_or_default();
        people.sort_by_key(|m| m.place);
        if !places_fit(text, &people) || !super::imprint::list_fits(&people) || !people.iter().all(|m| server.members.contains_key(&m.person)) {
            hollow_log!("[HOLLOW-MENTIONS] The composer's list of {} does not fit its post: it names nobody", people.len());
            return Self { everyone, people: Vec::new() };
        }
        let names = MemberNames::of(server, &profile_names());
        let taken: HashSet<u32> = people.iter().flat_map(|m| m.place..m.place + m.length).collect();
        let typed = typed_names(&names, text).into_iter().filter_map(|(place, length, name)| {
            let holders: BTreeSet<&str> = names.0[name].iter().map(|(member, _)| member.as_str()).collect();
            let [only] = Vec::from_iter(holders)[..] else { return None };
            (place..place + length).all(|at| !taken.contains(&at)).then(|| Mention { place, length, person: only.to_owned() })
        });
        people.extend(typed.filter(|m| super::removal_types::is_peer(&m.person)));
        people.sort_by_key(|m| m.place);
        // A name that holds an `@` itself covers the one behind it.
        let mut free_from = 0;
        people.retain(|m| {
            let free = m.place >= free_from;
            free_from = free_from.max(m.place + m.length);
            free
        });
        people.truncate(super::removal_types::MAX_MENTIONS);
        Self { everyone, people }
    }

    /// The masters named, each once.
    pub(crate) fn ids(&self) -> Vec<String> {
        BTreeSet::from_iter(self.people.iter().map(|m| m.person.as_str())).into_iter().map(str::to_owned).collect()
    }
}

/// Whether every one of `people` (rising places) covers a tag in `text`: an `@` at its
/// place, inside the text and one line, none over another.
fn places_fit(text: &str, people: &[Mention]) -> bool {
    // Read once, never back, so a place inside an earlier tag is not found.
    let mut chars = text.chars().zip(0u32..);
    people.iter().all(|m| {
        if !(2..=MAX_TAG_CHARS).contains(&m.length) {
            return false;
        }
        let at = chars.by_ref().find(|(_, place)| *place == m.place);
        at.is_some_and(|(c, _)| c == '@') && (1..m.length).all(|_| chars.next().is_some_and(|(c, _)| c != '\n'))
    })
}

/// Each `@` of `text` a held name follows: its place and length in characters, and the name.
fn typed_names<'a>(names: &'a MemberNames, text: &str) -> Vec<(u32, u32, &'a str)> {
    let lower = text.to_lowercase();
    let mut found = Vec::new();
    let mut place = 0u32;
    let mut counted = 0;
    for ((at, _), (low, _)) in text.match_indices('@').zip(lower.match_indices('@')) {
        place += text[counted..at].chars().count() as u32;
        counted = at;
        if lower[..low].chars().next_back().is_some_and(in_word) {
            continue;
        }
        let Some(name) = longest_whole_name(&names.0, &lower[low + 1..]) else { continue };
        // A capital can lowercase to more characters than it is.
        let mut left = name.len();
        let length = text[at + 1..].chars().take_while(|c| {
            let goes_on = left > 0;
            left = left.saturating_sub(c.to_lowercase().map(char::len_utf8).sum());
            goes_on
        });
        found.push((place, 1 + length.count() as u32, name));
    }
    found
}

/// Every name a server's members go by as held here, lowercased, with who holds it. Built
/// once for any number of posts.
pub(crate) struct MemberNames(BTreeMap<String, Vec<(String, String)>>);

impl MemberNames {
    pub(crate) fn of(server: &ServerState, profile_names: &HashMap<String, String>) -> Self {
        let mut held = Self(BTreeMap::new());
        for member in server.members.keys() {
            held.add(server, member, profile_names);
        }
        held
    }

    fn add(&mut self, server: &ServerState, member: &str, profile_names: &HashMap<String, String>) {
        for name in names_of(server, member, profile_names.get(member).map(String::as_str)) {
            self.0.entry(name.to_lowercase()).or_default().push((member.to_string(), name));
        }
    }
}

/// Every mention in one post, read once however many members are then asked about.
#[derive(Default)]
pub(crate) struct PostMentions {
    pub(crate) everyone: bool,
    /// The names after each `@`, for the hint: a member's whole name as it is held here,
    /// or the bare word where no member's name stands. Empty for an `@everyone` post.
    pub(crate) names: Vec<String>,
    reply_author: Option<String>,
    members: HashSet<String>,
}

impl PostMentions {
    /// What a post says whose imprint is judged: identities, `@everyone` and the author it
    /// answers.
    pub(crate) fn by_person(text: &str, im: &WireImprint, reply_author: Option<String>) -> Self {
        Self::of_named(&Named::of(text, im), reply_author)
    }

    fn of_named(named: &Named, reply_author: Option<String>) -> Self {
        Self { everyone: named.everyone, names: Vec::new(), reply_author, members: named.ids().into_iter().collect() }
    }

    /// [`Self::by_person`] with an imprint, by name without one.
    ///
    /// `profile_names` (by master) is read only for a post that may name someone. A name
    /// missing from it can only add a mention: the shorter name it would have outranked
    /// then counts.
    pub(crate) fn read(
        server: &ServerState,
        text: &str,
        im: Option<&WireImprint>,
        reply_author: Option<String>,
        profile_names: impl FnOnce() -> HashMap<String, String>,
    ) -> Self {
        Self::read_among(text, im, reply_author, || MemberNames::of(server, &profile_names()))
    }

    /// [`Self::read`] against names already built. `names` is asked for only when the post
    /// may name someone.
    pub(crate) fn read_among<N: Borrow<MemberNames>>(
        text: &str,
        im: Option<&WireImprint>,
        reply_author: Option<String>,
        names: impl FnOnce() -> N,
    ) -> Self {
        if let Some(im) = im {
            return Self::by_person(text, im, reply_author);
        }
        let mut read = Self { everyone: text.contains("@everyone"), reply_author, ..Self::default() };
        if read.everyone || !text.contains('@') {
            return read;
        }
        let names = names();
        let held = &names.borrow().0;
        let mut found: BTreeSet<&str> = BTreeSet::new();
        let lower = text.to_lowercase();
        // Lowercasing can move a byte offset but never adds or drops an '@'.
        for ((at, _), (low, _)) in text.match_indices('@').zip(lower.match_indices('@')) {
            let before = lower[..low].chars().next_back();
            if before.is_some_and(in_word) {
                continue;
            }
            if let Some(name) = longest_whole_name(held, &lower[low + 1..]) {
                found.insert(name);
            } else if before.is_none_or(char::is_whitespace)
                && let Some(word) = text[at + 1..].split(char::is_whitespace).next().filter(|w| !w.is_empty())
            {
                read.names.push(word.to_string());
            }
        }
        for (member, name) in found.into_iter().flat_map(|name| &held[name]) {
            read.members.insert(member.clone());
            read.names.push(name.clone());
        }
        read
    }

    pub(crate) fn include(&self, member: &str) -> bool {
        self.everyone
            || self.members.contains(member)
            || self.reply_author.as_deref().is_some_and(|a| super::resolver::same_identity(a, member))
    }
}

/// Whether stored posts of one server mention `me`, for the unread recount and the
/// highlight: many posts are judged at once, so the server's names are read from the store
/// at most once, and only when a post may name someone.
pub(crate) struct StoredPostJudge<'a> {
    store: &'a crate::storage::MessageStore,
    server_id: &'a str,
    me: &'a str,
    names: OnceCell<MemberNames>,
}

impl<'a> StoredPostJudge<'a> {
    pub(crate) fn new(store: &'a crate::storage::MessageStore, server_id: &'a str, me: &'a str) -> Self {
        Self { store, server_id, me, names: OnceCell::new() }
    }

    pub(crate) fn mentions_me(&self, text: &str, im: Option<&WireImprint>, reply_author: Option<String>) -> bool {
        PostMentions::read_among(text, im, reply_author, || self.names.get_or_init(|| self.read_names())).include(self.me)
    }

    /// [`Self::mentions_me`] of a post on screen, which keeps of its imprint only the list.
    pub(crate) fn shown_mentions_me(&self, text: &str, named: Option<&Named>, reply_author: Option<String>) -> bool {
        match named {
            Some(named) => PostMentions::of_named(named, reply_author).include(self.me),
            None => self.mentions_me(text, None, reply_author),
        }
    }

    /// A meeting has no stored server: there only our own names are known.
    fn read_names(&self) -> MemberNames {
        let server = self.store.load_server_state(self.server_id).ok().flatten()
            .and_then(|json| serde_json::from_str::<ServerState>(&json).ok())
            .unwrap_or_else(|| ServerState::skeleton(self.server_id.into()));
        let profile_names = self.store.profile_display_names().unwrap_or_default();
        let mut names = MemberNames::of(&server, &profile_names);
        if !server.members.contains_key(self.me) {
            names.add(&server, self.me, &profile_names);
        }
        names
    }
}

/// Whether a hint's names hold one of `member`'s. A sender before 0.15.2 lists the bare
/// word after each `@`, the punctuation behind it included, and never a name with a space.
pub(crate) fn hint_names_member(
    server: &ServerState,
    member: &str,
    names: &[String],
    profile_name: Option<&str>,
) -> bool {
    let own: Vec<String> = names_of(server, member, profile_name).iter().map(|n| n.to_lowercase()).collect();
    names.iter().map(|n| n.trim().to_lowercase()).any(|n| {
        let bare = n.trim_end_matches(|c| !in_word(c));
        own.iter().any(|o| *o == n || o == bare)
    })
}

/// The stored profile names, or none when the store will not read.
pub(crate) fn stored_profile_names(db_path: &str, db_passphrase: &str) -> HashMap<String, String> {
    crate::storage::MessageStore::lease(db_path, db_passphrase)
        .and_then(|s| s.profile_display_names())
        .unwrap_or_default()
}

/// Every name a composer may write for `member`: the profile name, the server nickname,
/// and for someone with neither the short id Dart shows (`shortPeerLabel`) or the one the
/// server state holds, which is never a person's name.
fn names_of(server: &ServerState, member: &str, profile_name: Option<&str>) -> Vec<String> {
    let nickname = server.nicknames.get(member).map(|n| n.read().to_string());
    let state_name = server.members.get(member).map(|m| m.display_name.clone());
    let mut names: Vec<String> = [profile_name.map(str::to_string), nickname, state_name, Some(short_label(member))]
        .into_iter()
        .flatten()
        .map(|n| n.trim().to_string())
        .filter(|n| !n.is_empty())
        .collect();
    names.sort();
    names.dedup();
    names
}

fn short_label(peer_id: &str) -> String {
    match (peer_id.get(..4), peer_id.len().checked_sub(10).and_then(|from| peer_id.get(from..))) {
        (Some(start), Some(end)) if peer_id.len() > 16 => format!("{start}…{end}"),
        _ => peer_id.to_string(),
    }
}

fn in_word(c: char) -> bool {
    c.is_alphanumeric() || c == '_'
}

/// The longest of `held` that `rest` begins with and that does not end inside a longer
/// word. A search by prefix, never a walk over every name: a member can fill a post with
/// `@`s, and every receiver reads it on its event loop.
fn longest_whole_name<'a, V>(held: &'a BTreeMap<String, V>, rest: &str) -> Option<&'a str> {
    let mut head = rest;
    loop {
        // Every held name `head` begins with sorts at or before it and begins `name` too.
        let (name, _) = held.range::<str, _>((Bound::Unbounded, Bound::Included(head))).next_back()?;
        let shared: usize = name.chars().zip(head.chars()).take_while(|(a, b)| a == b).map(|(a, _)| a.len_utf8()).sum();
        if shared < name.len() {
            head = &head[..shared];
            continue;
        }
        if !rest[shared..].chars().next().is_some_and(in_word) {
            return Some(name);
        }
        head = &head[..name.char_indices().next_back()?.0];
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const OWNER: &str = "12D3KooWownerownerownerowner";

    /// A server of `people` by (master, profile name), and the profile names.
    fn server(people: &[(&str, &str)]) -> (ServerState, HashMap<String, String>) {
        let mut state = ServerState::new("srv".into(), "s".into(), OWNER.into());
        for (id, _) in people {
            state.members.insert(id.to_string(), crate::crdt::server_state::MemberInfo {
                peer_id: id.to_string(),
                display_name: crate::node::join_verdict::admission_name(id),
            });
        }
        (state, people.iter().map(|(id, name)| (id.to_string(), name.to_string())).collect())
    }

    fn mentioned(people: &[(&str, &str)], text: &str) -> Vec<String> {
        let (state, names) = server(people);
        let read = PostMentions::read(&state, text, None, None, || names);
        people.iter().filter(|(id, _)| read.include(id)).map(|(id, _)| id.to_string()).collect()
    }

    /// An @name counts whole, as the composer writes it, never inside a longer word on
    /// either side.
    #[test]
    fn an_at_name_counts_only_as_a_whole_mention() {
        let hit = |name: &str, text: &str| !mentioned(&[("m", name)], text).is_empty();
        assert!(hit("Vitalik Pro", "hey @Vitalik Pro, look"));
        assert!(hit("vitalik pro", "@VITALIK PRO"));
        assert!(hit("zoë", "@Zoë!"));
        assert!(hit("Vitalik Pro", "@Vitalik @Vitalik Pro"), "a later occurrence");
        assert!(hit("ann", "İİİ @Ann"), "lowercasing moved the byte offsets");
        assert!(!hit("Vitalik Pro", "@Vitalik Professional"));
        assert!(!hit("Vitalik", "@Vitalik_Pro"));
        assert!(!hit("Vitalik", "x@Vitalik"));
        assert!(!hit("Vitalik Pro", "Vitalik Pro"));
        assert!(!hit(" ", "@ "), "an empty name names nobody");

        let (state, _) = server(&[]);
        let read = |text: &str, reply: Option<&str>, names: &[(&str, &str)]| {
            let names = names.iter().map(|(id, n)| (id.to_string(), n.to_string())).collect();
            PostMentions::read(&state, text, None, reply.map(str::to_string), || names).include(OWNER)
        };
        assert!(read("@Vit hi", None, &[(OWNER, "Vit")]), "the profile name");
        assert!(!read("@Vit hi", None, &[]), "the server state holds a short id");
        assert!(read("@12D3…ownerowner hi", None, &[]), "the short id a composer writes for someone with no name");
        assert!(read("@everyone", None, &[]));
        assert!(read("a reply", Some(OWNER), &[]));
        assert!(!read("a reply", Some("someone else"), &[(OWNER, "Vit")]));
    }

    /// "@Alex Smith" names Alex Smith alone, not the Alex his name begins with.
    #[test]
    fn the_longest_member_name_at_an_at_wins() {
        let people = [("a", "Alex"), ("s", "Alex Smith"), ("t", "Alex Smithson"), ("twin", "alex")];
        assert_eq!(mentioned(&people, "@Alex Smith hi"), ["s"]);
        assert_eq!(mentioned(&people, "@alex smithson"), ["t"]);
        assert_eq!(mentioned(&people, "@Alex, hi"), ["a", "twin"], "everyone of that name");
        assert_eq!(mentioned(&people, "@Alex Smithers"), ["a", "twin"], "a longer name that does not end there");
        assert_eq!(mentioned(&people, "@Alex Smith and @Alex"), ["a", "s", "twin"]);
        assert_eq!(mentioned(&people[..1], "@Alex Smith hi"), ["a"], "a name we do not hold outranks nothing");

        let (mut state, names) = server(&people);
        let nick = crate::crdt::admin_lww::AdminLwwReg::new("Alex the Great".to_string(), crate::crdt::hlc::Hlc::new("a".into()).latest().clone(), 1);
        state.nicknames.insert("a".into(), nick);
        let read = PostMentions::read(&state, "@Alex the Great", None, None, || names);
        assert!(read.include("a") && !read.include("twin"), "a nickname outranks like any name");
    }

    /// The cases the Dart side reads too (`test/mention_vectors.json`): the tag drawn
    /// inside a message names whoever this rule says is mentioned.
    #[test]
    fn the_shared_vectors_name_the_same_people() {
        let raw = std::fs::read_to_string(
            std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../test/mention_vectors.json"),
        )
        .expect("read mention_vectors.json");
        let doc: serde_json::Value = serde_json::from_str(&raw).expect("parse mention_vectors.json");
        let cases = doc["cases"].as_array().expect("cases");
        assert!(cases.len() > 20);
        for case in cases {
            let text = case["text"].as_str().unwrap();
            let held: Vec<(&str, Vec<&str>)> = case["people"].as_object().unwrap().iter()
                .map(|(id, names)| (id.as_str(), names.as_array().unwrap().iter().map(|n| n.as_str().unwrap()).collect()))
                .collect();
            let profiles: Vec<(&str, &str)> = held.iter().map(|(id, names)| (*id, names[0])).collect();
            let (mut state, names) = server(&profiles);
            for (id, all) in &held {
                if let Some(nickname) = all.get(1) {
                    let clock = crate::crdt::hlc::Hlc::new(id.to_string()).latest().clone();
                    state.nicknames.insert(id.to_string(), crate::crdt::admin_lww::AdminLwwReg::new(nickname.to_string(), clock, 1));
                }
            }
            let read = PostMentions::read(&state, text, None, None, || names);
            let named: Vec<&str> = held.iter().map(|(id, _)| *id).filter(|id| read.include(id)).collect();
            let expected: Vec<&str> = case["named"].as_array().unwrap().iter().map(|id| id.as_str().unwrap()).collect();
            assert_eq!(named, expected, "{text}");
            assert_eq!(read.everyone, case["everyone"].as_bool().unwrap_or(false), "{text}");
        }
    }

    /// The prefix search agrees with a plain walk over every name.
    #[test]
    fn the_prefix_search_finds_what_a_walk_would() {
        let mut seed = 7u32;
        let mut word = |max: u32| -> String {
            let mut next = || { seed = seed.wrapping_mul(1_103_515_245).wrapping_add(12_345); seed >> 16 };
            (0..=next() % max).map(|_| ['a', 'b', ' ', 'é', ','][(next() % 5) as usize]).collect()
        };
        for _ in 0..5_000 {
            let held: BTreeMap<String, ()> = (0..6).map(|_| (word(4), ())).collect();
            let rest = word(7);
            let walk = held.keys()
                .filter(|n| rest.starts_with(*n) && !rest[n.len()..].chars().next().is_some_and(in_word))
                .max_by_key(|n| n.len());
            assert_eq!(longest_whole_name(&held, &rest), walk.map(String::as_str), "{held:?} in {rest:?}");
        }
    }

    /// The hint lists whole names, so an app before 0.15.2 (which looks its own name up in
    /// the list as it is) counts a name with a space or a comma behind it too.
    #[test]
    fn a_hint_lists_whole_names_and_bare_words_for_the_rest() {
        let (state, names) = server(&[("a", "Alex"), ("s", "Alex Smith")]);
        let listed = |text: &str| PostMentions::read(&state, text, None, None, || names.clone()).names;
        assert_eq!(listed("@alex smith, and @Nobody, (@x) mail@x"), ["Nobody,", "Alex Smith"]);
        assert_eq!(listed("@Alex @Alex"), ["Alex"]);
        assert!(listed("plain").is_empty() && listed("@everyone @Alex").is_empty());

        let hit = |name: &str, listed: &[&str]| {
            let listed: Vec<String> = listed.iter().map(|n| n.to_string()).collect();
            hint_names_member(&state, "a", &listed, Some(name))
        };
        assert!(hit("Alex Smith", &["Alex Smith"]) && hit("alex smith", &["Alex Smith"]));
        assert!(!hit("Alex", &["Alex Smith"]), "a whole longer name is someone else's");
        assert!(hit("Alex", &["alex,"]), "an older sender's bare word keeps its comma");
        assert!(!hit("Alex", &["Alexander"]) && !hit("Alex", &[]));
    }

    /// A member can fill a post with `@`s that each begin a held name.
    #[test]
    fn a_post_full_of_ats_reads_in_bounded_time() {
        let ids: Vec<String> = (0..3_000).map(|i| format!("id{i}")).collect();
        let named: Vec<String> = (0..3_000).map(|i| format!("a {i:05}")).collect();
        let people: Vec<(&str, &str)> = ids.iter().zip(&named).map(|(i, n)| (i.as_str(), n.as_str())).collect();
        let (state, names) = server(&people);
        for text in ["@a ".repeat(21_000), "@".repeat(64_000), "@a 0000".repeat(9_000)] {
            let started = std::time::Instant::now();
            let names = names.clone();
            let _ = PostMentions::read(&state, &text, None, None, || names);
            assert!(started.elapsed() < std::time::Duration::from_secs(2), "{:?}", started.elapsed());
        }
    }

    use crate::crdt::testkeys::keys;
    use crate::node::removal_types::MAX_MENTIONS;

    fn at(place: u32, length: u32, tag: u8) -> Mention {
        Mention { place, length, person: keys(tag).1 }
    }

    /// An imprint saying `named`, as a reader holds it: judged, so only its words count.
    fn says(everyone: bool, people: Vec<Mention>) -> WireImprint {
        serde_json::from_value(serde_json::json!({ "tsalt": "", "sig": "", "dev": "", "dsig": "", "all": everyone, "at": people })).unwrap()
    }

    fn two_alexes() -> (ServerState, HashMap<String, String>) {
        let ids: Vec<String> = [40u8, 41, 42, 43].iter().map(|t| keys(*t).1).collect();
        server(&[(&ids[0], "Alex"), (&ids[1], "Alex"), (&ids[2], "Alex Smith"), (&ids[3], "Mia")])
    }

    fn ours(text: &str, picked: Option<Vec<Mention>>) -> Vec<Mention> {
        let (state, names) = two_alexes();
        Named::for_our_post(&state, text, picked.map(|people| Named { everyone: false, people }).as_ref(), || names).people
    }

    /// A pick names its person; a typed name names whoever alone has it; of two with one
    /// name nobody is meant.
    #[test]
    fn our_post_names_people_and_never_everybody_of_one_name() {
        assert!(ours("@Alex hi", None).is_empty());
        assert_eq!(ours("@Alex hi", Some(vec![at(0, 5, 41)])), [at(0, 5, 41)]);
        assert_eq!(ours("@mia, hi", None), [at(0, 4, 43)]);
        assert_eq!(ours("@Alex Smith hi", None), [at(0, 11, 42)], "the longest whole name first");
        assert_eq!(ours("🎈👨‍👩 hey @Mia", None), [at(9, 4, 43)], "places count characters, not their halves");
        assert_eq!(ours("@Mia and @Alex, @alex smith", Some(vec![at(9, 5, 40)])), [at(0, 4, 43), at(9, 5, 40), at(16, 11, 42)]);
        assert!(ours("x@Mia", None).is_empty() && ours("plain", Some(vec![])).is_empty());
        let (state, names) = two_alexes();
        assert!(Named::for_our_post(&state, "@everyone @Mia", None, || names).everyone);
        assert_eq!(ours(&"@Mia ".repeat(60), None).len(), MAX_MENTIONS);

        // A typed name that reaches over a pick gives way to it.
        let (state, mut names) = two_alexes();
        names.insert(keys(43).1, "Mia @Alex".into());
        let picked = Named { everyone: false, people: vec![at(5, 5, 41)] };
        assert_eq!(Named::for_our_post(&state, "@Mia @Alex", Some(&picked), || names.clone()).people, [at(5, 5, 41)]);
        assert_eq!(Named::for_our_post(&state, "@Mia @Alex", None, || names).people, [at(0, 10, 43)], "precondition");
    }

    /// The composer's list is judged like a stranger's. A bad one names nobody, and the
    /// post goes out.
    #[test]
    fn a_composers_list_that_does_not_fit_names_nobody() {
        let text = "@Mia, @Alex\nand @more";
        let dropped = |list: Vec<Mention>| ours(text, Some(list)).is_empty();
        assert!(!dropped(vec![at(6, 5, 40)]), "precondition: a list that fits");
        for (what, list) in bad_lists() {
            assert!(dropped(list), "{what}");
        }
        assert!(dropped(vec![at(6, 5, 99)]), "someone who is no member");
        assert!(dropped(vec![Mention { place: 6, length: 5, person: "12D3KooWnobody".into() }]), "no peer id at all");
        let long = "@Mia ".repeat(MAX_MENTIONS + 1);
        let all = |n: usize| (0..n as u32).map(|i| at(i * 5, 4, 43)).collect::<Vec<_>>();
        assert_eq!(ours(&long, Some(all(MAX_MENTIONS))).len(), MAX_MENTIONS);
        assert!(ours(&long, Some(all(MAX_MENTIONS + 1))).is_empty(), "past the limit");
    }

    /// Lists that do not fit "@Mia, @Alex\nand @more".
    fn bad_lists() -> Vec<(&'static str, Vec<Mention>)> {
        vec![
            ("no @ at the place", vec![at(0, 4, 43), at(5, 5, 40)]),
            ("one over another", vec![at(0, 8, 43), at(6, 5, 40)]),
            ("twice at one place", vec![at(6, 5, 40), at(6, 5, 41)]),
            ("past the end", vec![at(16, 6, 40)]),
            ("outside the text", vec![at(70, 5, 40)]),
            ("the sum overflows", vec![at(u32::MAX, 2, 40)]),
            ("over a line break", vec![at(6, 9, 40)]),
            ("an @ alone", vec![at(6, 1, 40)]),
            ("nothing covered", vec![at(6, 0, 40)]),
        ]
    }

    /// With an imprint only identities, @everyone and the reply count, in every reader; a
    /// bad list names nobody and never falls back to names.
    #[test]
    fn a_post_with_an_imprint_is_read_by_person_alone() {
        let text = "@Mia, @Alex\nand @more";
        let (state, _) = two_alexes();
        let read = |im: &WireImprint, reply: Option<String>, tag: u8| {
            PostMentions::read(&state, text, Some(im), reply, || panic!("names were read")).include(&keys(tag).1)
        };
        let im = says(false, vec![at(6, 5, 41)]);
        assert!(read(&im, None, 41), "the Alex meant");
        assert!(!read(&im, None, 40) && !read(&im, None, 42), "no other Alex");
        assert!(!read(&im, None, 43), "a name nobody was meant by");
        assert!(read(&im, Some(keys(43).1), 43), "the reply's author");
        for (what, list) in bad_lists() {
            let im = says(false, list);
            assert!(Named::of(text, &im).people.is_empty(), "{what}");
            assert!([40, 41, 43].iter().all(|tag| !read(&im, None, *tag)), "{what}");
        }
        let said = says(true, vec![]);
        assert!(!read(&said, None, 40), "nobody is called in words that do not say so");
        let read_all = |im: &WireImprint| PostMentions::read(&state, "@everyone", Some(im), None, HashMap::new).include(&keys(40).1);
        assert!(read_all(&said) && !read_all(&says(false, vec![])));
        let apart = says(false, vec![at(6, 5, 40), at(0, 4, 43)]);
        assert_eq!(Named::of(text, &apart).people, [at(0, 4, 43), at(6, 5, 40)], "in the order they stand");
        let name = |n: u32| says(false, vec![at(0, n, 40)]);
        let long = format!("@{}", "n".repeat(300));
        assert_eq!(Named::of(&long, &name(MAX_TAG_CHARS)).people.len(), 1);
        assert!(Named::of(&long, &name(MAX_TAG_CHARS + 1)).people.is_empty(), "no name is that long, so words hide behind it");
    }

    /// The unread recount and the highlight read a stored post as the live one was read.
    #[test]
    fn a_stored_post_mentions_the_person_its_imprint_names() {
        use crate::node::imprint::make;
        use crate::node::post_proof::Version;
        let tmp = crate::test_tmp::tempdir().unwrap();
        let store = crate::storage::MessageStore::open(&tmp.path().join("m.db").to_string_lossy(), &"ab".repeat(32)).unwrap();
        let (state, names) = two_alexes();
        store.save_server_state("srv", &serde_json::to_string(&state).unwrap()).unwrap();
        for (id, name) in &names {
            store.save_profile(id, name, "", "", 1, None, None, "", None, None, None, None, None, None, None).unwrap();
        }
        let author = keys(43);
        let post = |mid: &str, ts: i64, text: &str, named: Option<Vec<Mention>>| {
            let x = crate::node::crypto_handler::SignedExtras {
                mid: Some(mid), reply_to: None, file_id: None, order_us: Some(ts * 1000), lp_digest: None, album: None, blob_pin: None, ext: None,
            };
            store.insert_channel_message("srv", "ch", &author.1, text, false, ts, None, None, Some(mid), None, None, Some(ts * 1000), None, crate::storage::messages::RowV4::NONE).unwrap();
            let v = Version { sid: "srv", cid: "ch", sender: &author.1, ts, edited_at: None, text, x: &x };
            if let Some(people) = named {
                let im = make(&author.0, &author.0, &v, &Named { everyone: false, people }, None).unwrap();
                store.keep_channel_proofs(mid, None, Some(&im)).unwrap();
            }
        };
        post("for-41", 1, "@Alex hi", Some(vec![at(0, 5, 41)]));
        post("for-nobody", 2, "@Alex hi", Some(vec![]));
        post("by-name", 3, "@Alex hi", None);
        let count = |tag: u8| {
            let me = keys(tag).1;
            let judge = StoredPostJudge::new(&store, "srv", &me);
            store.count_unread_channel_with_mentions("srv", "ch", None, |text, im, reply| judge.mentions_me(text, im, reply)).unwrap()
        };
        assert_eq!(count(41), (3, 2), "the post for this Alex, and the one without an imprint");
        assert_eq!(count(40), (3, 1), "only the one without an imprint");

        // What the screen gets of them, and that a deleted or removed one gives nothing.
        let shown = |mid: &str| Named::of_row(&store.channel_rows_by_ids("srv", "ch", &[mid.to_owned()], i64::MIN).unwrap()[0]);
        assert_eq!(shown("for-41").map(|n| n.people), Some(vec![at(0, 5, 41)]));
        assert_eq!((shown("for-nobody"), shown("by-name")), (Some(Named::default()), None));
        store.mark_removed_for_test("for-41", &"ab".repeat(32));
        store.set_channel_message_hidden("for-nobody", 9).unwrap();
        assert_eq!((shown("for-41"), shown("for-nobody")), (None, None));
    }
}
