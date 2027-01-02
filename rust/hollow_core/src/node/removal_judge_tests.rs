//! Every rule of what counts, and the same end state in any order of arrival.

use super::*;

const HOUR: i64 = 3_600_000;
const T0: i64 = 1_000_000_000_000;
const MOD: u8 = 64;

/// A small generator of our own, so a failing order is found again by its seed.
struct Dice(u64);

impl Dice {
    fn roll(&mut self, below: usize) -> usize {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        (self.0 % below as u64) as usize
    }
    fn shuffle<T>(&mut self, items: &mut [T]) {
        for i in (1..items.len()).rev() {
            items.swap(i, self.roll(i + 1));
        }
    }
}

fn chain(name: &str) -> Hash {
    use sha2::Digest as _;
    sha2::Sha256::digest(name).into()
}

fn id_of(item: &Item) -> Hash {
    use sha2::Digest as _;
    sha2::Sha256::digest(format!("{:?}{}{:?}{}{:?}", item.chain, item.n, item.prev, item.rank, item.body)).into()
}

/// Writes entries one after another under one chain.
#[derive(Clone)]
struct Pen {
    by: &'static str,
    device: &'static str,
    chain: Hash,
    rank: u8,
    n: u64,
    prev: Hash,
}

impl Pen {
    fn new(by: &'static str, device: &'static str, rank: u8) -> Self {
        Self { by, device, chain: chain(device), rank, n: 0, prev: NO_HASH }
    }
    fn write(&mut self, act: Act) -> Item {
        self.n += 1;
        let channel = if matches!(act, Act::Remove { .. }) { "general" } else { "" };
        let mut item = Item {
            id: NO_HASH, by: self.by.into(), device: self.device.into(), rank: self.rank, chain: self.chain, n: self.n, prev: self.prev,
            at: T0, body: Some(Body { channel: channel.into(), evidence: vec![], act }), arrived_ms: 0, settled: Settled::Nothing, began_ms: None,
        };
        item.id = id_of(&item);
        self.prev = item.id;
        item
    }
    /// An entry of a later build.
    fn unread(&mut self) -> Item {
        self.write(Act::Unread)
    }
}

fn why() -> Reason {
    Reason { code: 1, words: String::new() }
}
fn remove_of(author: &str, mids: &[&str]) -> Act {
    Act::Remove { author: author.into(), posts: mids.iter().map(|m| ((*m).to_owned(), T0)).collect(), reason: why() }
}
fn remove(mid: &str) -> Act {
    remove_of("alex", &[mid])
}
fn person(from: i64) -> Act {
    Act::RemovePerson { person: "alex".into(), from, through: T0, seen: 3, reason: why() }
}
fn head(item: &Item) -> Head {
    Head { chain: item.chain, n: item.n, hash: item.id }
}
fn confirm(items: &[&Item]) -> Act {
    let mut heads: Vec<Head> = items.iter().map(|i| head(i)).collect();
    heads.sort();
    Act::Confirm { heads }
}
fn end(person: &str, at: &Item, put_back_from: Option<u64>) -> Act {
    Act::End { person: person.into(), chains: vec![ChainEnd { head: head(at), put_back_from }] }
}
fn end_at_nothing(person: &str, chain: Hash) -> Act {
    Act::End { person: person.into(), chains: vec![ChainEnd { head: Head { chain, n: 0, hash: NO_HASH }, put_back_from: None }] }
}
fn back(entry: &Item, posts: &[&str]) -> Act {
    Act::PutBack { entry: entry.id, posts: posts.iter().map(|p| (*p).to_owned()).collect() }
}
fn parts(parts: u8, keep_off: bool) -> ProfileParts {
    ProfileParts { person: "alex".into(), parts, version_at: 1, keep_off, reason: why() }
}

/// Olga owns, Ada administers, Mia moderates, Alex and Ben are members.
fn facts() -> Facts {
    let pair = |m: &str, d: &str| (m.to_owned(), d.to_owned());
    Facts {
        now_ms: T0,
        owner: Some("olga".into()),
        ranks: [("olga", 255), ("ada", 128), ("mia", MOD), ("alex", 0), ("ben", 0)].into_iter().map(|(n, r)| (n.to_owned(), r)).collect(),
        may_kick: ["olga", "ada", "mia"].map(String::from).into(),
        counted: [("olga", "olga-pc"), ("olga", "olga-new"), ("ada", "ada-pc"), ("ada", "ada-phone"), ("mia", "mia-pc"), ("mia", "mia-phone"), ("ben", "ben-pc")].map(|(m, d)| pair(m, d)).into(),
        removed: HashSet::new(),
        caught_up: true,
        ..Facts::default()
    }
}

impl Facts {
    fn fire(mut self, who: &str) -> Self {
        self.ranks.insert(who.into(), 0);
        self.may_kick.remove(who);
        self
    }
    fn leaves(mut self, who: &str) -> Self {
        self.ranks.remove(who);
        self.may_kick.remove(who);
        self
    }
    fn loses(mut self, who: &str, device: &str) -> Self {
        self.counted.remove(&(who.to_owned(), device.to_owned()));
        self.removed.insert((who.to_owned(), device.to_owned()));
        self
    }
    fn alone(mut self) -> Self {
        self.caught_up = false;
        self
    }
}

/// One member's device: takes entries, settles, gives up what it does not store.
#[derive(Clone)]
struct Device {
    facts: Facts,
    items: Vec<Item>,
    judged: Judged,
    /// What was ever hidden, and what came back.
    hidden: Vec<Hash>,
    returned: Vec<Hash>,
}

impl Device {
    fn new(facts: Facts) -> Self {
        Self { facts, items: vec![], judged: Judged::default(), hidden: vec![], returned: vec![] }
    }
    fn take(&mut self, items: &[Item]) -> &mut Self {
        for item in items {
            if !self.items.iter().any(|i| i.id == item.id) {
                self.items.push(Item { arrived_ms: self.facts.now_ms, ..item.clone() });
            }
        }
        self.settle()
    }
    fn settle(&mut self) -> &mut Self {
        self.judged = judge(&self.items, &self.facts);
        for item in &mut self.items {
            let next = settle(item.settled, self.judged.of(&item.id), self.facts.caught_up);
            match (item.settled.applied(), next.applied()) {
                (false, true) => self.hidden.push(item.id),
                (true, false) => self.returned.push(item.id),
                _ => {}
            }
            item.began_ms = (next != Settled::Nothing).then(|| item.began_ms.unwrap_or(self.facts.now_ms));
            item.settled = next;
        }
        let gone: HashSet<Hash> = surplus(&self.items, &self.judged, &self.facts).drop.into_iter().collect();
        self.items.retain(|i| !gone.contains(&i.id));
        self
    }
    fn now(&mut self, facts: Facts) -> &mut Self {
        let now_ms = self.facts.now_ms;
        self.facts = Facts { now_ms, ..facts };
        self.settle()
    }
    fn later(&mut self, ms: i64) -> &mut Self {
        self.facts.now_ms += ms;
        self.settle()
    }
    fn counts(&self, item: &Item) -> bool {
        self.judged.counts(&item.id)
    }
    fn of(&self, item: &Item) -> Verdict {
        self.judged.of(&item.id)
    }
    fn counting(&self) -> std::collections::BTreeSet<Hash> {
        self.judged.verdicts.iter().filter(|(_, v)| v.counts()).map(|(id, _)| *id).collect()
    }
}

/// Feeds `world` in `orders` random orders and batch sizes, handing again what a device gave
/// up (as the next ask would), and expects one end state.
fn in_every_order(facts: &Facts, world: &[Item], orders: usize, tell: &str) -> Device {
    let run = |seed: u64| {
        let mut dice = Dice(seed * 2 + 1);
        let mut order = world.to_vec();
        if seed > 0 {
            dice.shuffle(&mut order);
        }
        let mut device = Device::new(facts.clone());
        let mut at = 0;
        while at < order.len() {
            let n = 1 + dice.roll(4);
            device.take(&order[at..(at + n).min(order.len())]);
            at += n;
        }
        loop {
            let before = device.counting();
            device.take(world);
            device.later(25 * HOUR);
            if device.counting() == before {
                return device;
            }
        }
    };
    let first = run(0);
    for seed in 1..orders as u64 {
        let other = run(seed);
        assert_eq!(other.counting(), first.counting(), "{tell}: order {seed} ends elsewhere");
        assert_eq!(heads(&other.items, &other.judged), heads(&first.items, &first.judged), "{tell}: order {seed} has other heads");
    }
    first
}

// -- Who may --

#[test]
fn a_kick_right_and_a_higher_rank_remove() {
    for (by, device, rank, author, verdict) in [
        ("mia", "mia-pc", MOD, "alex", Verdict::Counts { live: true }),
        ("mia", "mia-pc", MOD, "ada", Verdict::Waits(Wait::Target)),
        ("mia", "mia-pc", MOD, "mia", Verdict::Never),
        ("mia", "mia-pc", MOD, "olga", Verdict::Waits(Wait::Target)),
        ("mia", "mia-pc", MOD, "nobody here any more", Verdict::Counts { live: true }),
        ("ada", "ada-pc", 128, "mia", Verdict::Counts { live: true }),
        ("olga", "olga-pc", 255, "ada", Verdict::Counts { live: true }),
        // Less than he holds is allowed, more waits.
        ("ada", "ada-pc", MOD, "alex", Verdict::Counts { live: true }),
        ("mia", "mia-pc", 128, "alex", Verdict::Waits(Wait::Writer)),
        ("mia", "mia-pc", 100, "alex", Verdict::Waits(Wait::Writer)),
        ("ada", "ada-pc", 100, "mia", Verdict::Counts { live: true }),
        ("ada", "ada-pc", 255, "alex", Verdict::Waits(Wait::Writer)),
        ("ben", "ben-pc", 0, "nobody here any more", Verdict::Waits(Wait::Writer)),
        ("mia", "a device nobody counts", MOD, "alex", Verdict::Waits(Wait::Writer)),
    ] {
        let item = Pen::new(by, device, rank).write(remove_of(author, &["m"]));
        let mut device = Device::new(facts());
        assert_eq!(device.take(std::slice::from_ref(&item)).of(&item), verdict, "{by} at {rank} removes a post by {author}");
    }
    let item = Pen::new("mia", "mia-pc", MOD).write(remove("m"));
    let mut no_right = facts();
    no_right.may_kick.remove("mia");
    assert_eq!(Device::new(no_right).take(std::slice::from_ref(&item)).of(&item), Verdict::Waits(Wait::Writer), "the rank alone is no right");
}

#[test]
fn a_moderator_reaches_back_seven_days_an_admin_without_a_limit() {
    for (by, device, rank, from, counts) in [
        ("mia", "mia-pc", MOD, T0 - MODERATOR_REACH_MS, true),
        ("mia", "mia-pc", MOD, T0 - MODERATOR_REACH_MS - 1, false),
        ("ada", "ada-pc", 128, 0, true),
        ("olga", "olga-pc", 255, 0, true),
    ] {
        let mut pen = Pen::new(by, device, rank);
        let (far, next) = (pen.write(person(from)), pen.write(remove("m")));
        let mut device = Device::new(facts());
        device.take(&[far.clone(), next.clone()]);
        assert_eq!(device.counts(&far), counts, "{by}");
        assert!(device.counts(&next), "a refused entry holds up none after it");
    }
}

#[test]
fn only_the_owner_erases_words() {
    let erase = || Act::EraseText { author: "alex".into(), mids: vec!["m".into()] };
    for (by, device, rank, verdict) in [
        ("olga", "olga-pc", 255, Verdict::Counts { live: true }),
        ("olga", "olga-pc", 128, Verdict::Never),
        ("ada", "ada-pc", 128, Verdict::Never),
        ("ada", "ada-pc", 255, Verdict::Waits(Wait::Writer)),
    ] {
        let item = Pen::new(by, device, rank).write(erase());
        assert_eq!(Device::new(facts()).take(std::slice::from_ref(&item)).of(&item), verdict, "{by} at {rank}");
    }
}

/// A promotion that arrives after the entry lets it count, one that never comes does not.
#[test]
fn a_rank_not_held_yet_waits_for_the_promotion() {
    let item = Pen::new("mia", "mia-pc", 128).write(remove("m"));
    let mut device = Device::new(facts());
    assert!(!device.take(std::slice::from_ref(&item)).later(40 * 24 * HOUR).counts(&item));
    let mut promoted = facts();
    promoted.ranks.insert("mia".into(), 128);
    assert!(device.now(promoted).counts(&item));
}

/// Vitalik, Dec 26: whoever left counts as a member, in every order of the leave and the entry.
#[test]
fn an_admin_who_left_counts_as_a_member() {
    let item = Pen::new("mia", "mia-pc", MOD).write(remove_of("ada", &["m"]));
    let mut first = Device::new(facts());
    first.take(std::slice::from_ref(&item));
    assert_eq!(first.of(&item), Verdict::Waits(Wait::Target));
    assert!(first.now(facts().leaves("ada")).counts(&item), "the leave came after the entry");
    let mut joiner = Device::new(facts().leaves("ada"));
    assert!(joiner.take(std::slice::from_ref(&item)).counts(&item), "the leave came first");
}

// -- Finality --

#[test]
fn hidden_at_once_final_only_once_caught_up() {
    let item = Pen::new("mia", "mia-pc", MOD).write(remove("m"));
    let mut alone = Device::new(facts().alone());
    alone.take(std::slice::from_ref(&item));
    assert_eq!((alone.counts(&item), alone.items[0].settled), (true, Settled::Hidden));
    // Catching up shows that she had been demoted: the text comes back.
    alone.now(facts().fire("mia"));
    assert_eq!((alone.counts(&item), alone.returned.clone()), (false, vec![item.id]));

    let mut settled = Device::new(facts());
    settled.take(std::slice::from_ref(&item));
    assert_eq!(settled.items[0].settled, Settled::Final);
    for later in [facts().fire("mia"), facts().leaves("mia"), facts().loses("mia", "mia-pc"), facts().loses("mia", "mia-pc").alone()] {
        assert!(settled.now(later).counts(&item), "a change of rank, device or roster never ends it");
    }
    assert!(settled.returned.is_empty());
}

// -- Words --

#[test]
fn a_late_device_needs_somebodys_word() {
    let mut mia = Pen::new("mia", "mia-pc", MOD);
    let (one, two, three) = (mia.write(remove("1")), mia.write(remove("2")), mia.write(remove("3")));
    let word = Pen::new("ada", "ada-pc", 128).write(confirm(&[&two]));
    let mut late = Device::new(facts().fire("mia"));
    late.take(&[one.clone(), two.clone(), three.clone()]);
    assert!(!late.counts(&one));
    late.take(std::slice::from_ref(&word));
    assert_eq!([&one, &two, &three].map(|i| late.counts(i)), [true, true, false], "its ancestors, nothing after it");

    // Without the first entry the walk is broken: a lower number alone proves nothing.
    let mut torn = Device::new(facts().fire("mia"));
    torn.take(&[two.clone(), word.clone()]);
    assert_eq!((torn.counts(&two), torn.counts(&one)), (true, false));
    let stray = Item { prev: chain("elsewhere"), ..one.clone() };
    let stray = Item { id: id_of(&stray), ..stray };
    assert!(!torn.take(std::slice::from_ref(&stray)).counts(&stray), "another entry at number 1 is no ancestor");
}

/// Ada vouched and then left herself: her word holds here, and elsewhere once it is vouched for.
#[test]
fn a_word_outlasts_its_writer_once_it_is_vouched_for() {
    let mut mia = Pen::new("mia", "mia-pc", MOD);
    let item = mia.write(remove("1"));
    let word = Pen::new("ada", "ada-pc", 128).write(confirm(&[&item]));
    let gone = facts().leaves("mia").leaves("ada");
    let mut here = Device::new(facts().fire("mia"));
    here.take(&[item.clone(), word.clone()]);
    assert!(here.now(gone.clone()).counts(&item));
    let mut late = Device::new(gone);
    late.take(&[item.clone(), word.clone()]);
    assert!(!late.counts(&item));
    let owners = Pen::new("olga", "olga-pc", 255).write(confirm(&[&word]));
    assert!(late.take(std::slice::from_ref(&owners)).counts(&item));
}

#[test]
fn a_word_speaks_for_ranks_up_to_its_own() {
    let owners = Pen::new("olga", "olga-pc", 255).write(remove("1"));
    let admins = Pen::new("ada", "ada-pc", 128).write(confirm(&[&owners]));
    let mut late = Device::new(facts().loses("olga", "olga-pc"));
    late.take(&[owners.clone(), admins.clone()]);
    assert!(late.counts(&admins) && !late.counts(&owners));
    let new_phone = Pen::new("olga", "olga-new", 255).write(confirm(&[&owners]));
    assert!(late.take(std::slice::from_ref(&new_phone)).counts(&owners), "the owner's new phone answers for the lost one");
}

/// A demoted moderator vouches for nothing of his own, and a moderator for nobody else.
#[test]
fn a_persons_own_word_needs_the_rank_it_speaks_for() {
    let item = Pen::new("mia", "mia-pc", MOD).write(remove("1"));
    let as_member = Pen::new("mia", "mia-phone", 0).write(confirm(&[&item]));
    let as_moderator = Pen { chain: chain("another"), ..Pen::new("mia", "mia-phone", MOD) }.write(confirm(&[&item]));
    let lost = || facts().loses("mia", "mia-pc");
    let mut late = Device::new(lost().fire("mia"));
    late.take(&[item.clone(), as_member.clone(), as_moderator.clone()]);
    assert!(!late.counts(&item), "demoted");
    let mut late = Device::new(lost());
    assert!(!late.take(&[item.clone(), as_member]).counts(&item), "it names less than the entry");
    assert!(late.take(&[as_moderator]).counts(&item));

    let other = Pen::new("max", "max-pc", MOD).write(remove("1"));
    let mut two_mods = facts();
    two_mods.ranks.insert("max".into(), 0);
    let word = Pen::new("mia", "mia-pc", MOD).write(confirm(&[&other]));
    let mut device = Device::new(two_mods);
    assert!(!device.take(&[other.clone(), word]).counts(&other), "a moderator speaks for nobody else");
}

// -- Forks --

/// Two lines of one chain from `at` on: (the shared start, line a, line b).
fn forked(at: u64, tail: usize) -> (Vec<Item>, Vec<Item>, Vec<Item>) {
    let mut pen = Pen::new("mia", "mia-pc", MOD);
    let shared: Vec<Item> = (1..at).map(|n| pen.write(remove(&format!("s{n}")))).collect();
    let mut other = pen.clone();
    let a = (0..tail).map(|n| pen.write(remove(&format!("a{n}")))).collect();
    let b = (0..tail).map(|n| other.write(remove(&format!("b{n}")))).collect();
    (shared, a, b)
}

fn all(parts: &[&[Item]]) -> Vec<Item> {
    parts.concat()
}

#[test]
fn a_number_used_twice_counts_only_on_the_confirmed_line() {
    let (shared, a, b) = forked(3, 2);
    let word = Pen::new("ada", "ada-pc", 128).write(confirm(&[&a[1]]));
    let device = in_every_order(&facts(), &all(&[&shared, &a, &b, std::slice::from_ref(&word)]), 400, "a fork and one word");
    assert!(shared.iter().chain(&a).all(|i| device.counts(i)));
    assert!(b.iter().all(|i| device.of(i) == Verdict::Never && device.items.iter().any(|held| held.id == i.id)), "kept as evidence");
    assert_eq!(device.judged.forks, vec![(a[0].chain, 3), (a[0].chain, 4)]);

    // Nobody's word yet: nothing new counts from there on, and what counted stays.
    let mut open = Device::new(facts());
    open.take(&all(&[&shared, &a[..1]])).take(&b).take(&a);
    assert_eq!([&shared[1], &a[0], &a[1], &b[0], &b[1]].map(|i| open.counts(i)), [true, true, false, false, false]);
    // The word for the other line ends the one applied here, else arrival would decide.
    let other = Pen::new("ada", "ada-phone", 128).write(confirm(&[&b[1]]));
    open.take(&[other]);
    assert_eq!([&shared[1], &a[0], &b[0], &b[1]].map(|i| open.counts(i)), [true, false, true, true]);
    assert_eq!(open.returned, [a[0].id]);
}

/// A demoted moderator signs a new entry under an old number.
#[test]
fn a_second_entry_under_a_confirmed_number_never_counts() {
    let (shared, a, b) = forked(2, 3);
    let word = Pen::new("ada", "ada-pc", 128).write(confirm(&[&a[2]]));
    let mut device = Device::new(facts().fire("mia"));
    device.take(&all(&[&shared, &a, &[word]])).take(&b);
    assert!(a.iter().all(|i| device.counts(i)) && b.iter().all(|i| device.of(i) == Verdict::Never));
}

#[test]
fn of_two_confirmed_lines_the_higher_rank_holds_then_the_lower_id() {
    let (shared, a, b) = forked(3, 30);
    let mut ada = Pen::new("ada", "ada-pc", 128);
    let mut olga = Pen::new("olga", "olga-pc", 255);
    let mut bea = Pen::new("bea", "bea-pc", 128);
    let mut two = facts().fire("mia");
    two.ranks.insert("bea".into(), 128);
    two.may_kick.insert("bea".into());
    two.counted.insert(("bea".into(), "bea-pc".into()));
    let (low, high) = if a[0].id < b[0].id { (&a, &b) } else { (&b, &a) };
    let wins = |device: &Device, line: &[Item], other: &[Item], upto: usize| {
        shared.iter().chain(&line[..upto]).all(|i| device.counts(i)) && other.iter().all(|i| !device.counts(i))
    };
    // Equal rank, and ten more words a side change nothing.
    for more in [1, 10] {
        let mut words: Vec<Item> = (0..more).map(|n| ada.write(confirm(&[&high[2 * n]]))).collect();
        words.extend((0..more).map(|n| bea.write(confirm(&[&low[n]]))));
        let device = in_every_order(&two, &all(&[&shared, &a, &b, &words]), 200, "equal ranks");
        assert!(wins(&device, low, high, more), "{more} words a side: the lower id where they part");
    }
    let words = [ada.write(confirm(&[&low[9]])), olga.write(confirm(&[&high[0]]))];
    let device = in_every_order(&two, &all(&[&shared, &a, &b, &words]), 200, "a higher rank");
    assert!(wins(&device, high, low, 1), "the owner's line, whatever the ids");
}

/// Two words whose lines are not seen to part here: ask, and decide nothing.
#[test]
fn a_fork_whose_place_is_missing_is_undecided() {
    let (shared, a, b) = forked(3, 3);
    let words = [Pen::new("ada", "ada-pc", 128).write(confirm(&[&a[2]])), Pen::new("olga", "olga-pc", 255).write(confirm(&[&b[2]]))];
    let mut device = Device::new(facts().fire("mia"));
    device.take(&all(&[&shared, &a[1..], &b, &words]));
    assert_eq!(device.judged.undecided, vec![a[0].chain]);
    assert!(shared.iter().chain(&a).chain(&b).all(|i| !device.counts(i)));
    device.take(&a[..1]);
    assert!(device.judged.undecided.is_empty() && device.counts(&b[2]) && !device.counts(&a[2]));
}

// -- Ends --

#[test]
fn what_stands_behind_an_end_counts_nowhere() {
    let mut mia = Pen::new("mia", "mia-pc", MOD);
    let items: Vec<Item> = (0..6).map(|n| mia.write(remove(&n.to_string()))).collect();
    let keep = Pen::new("olga", "olga-pc", 255).write(end("mia", &items[3], None));
    let mut device = Device::new(facts());
    device.take(&items);
    assert!(items.iter().all(|i| device.counts(i)));
    device.take(std::slice::from_ref(&keep)).now(facts().fire("mia"));
    assert_eq!(items.iter().map(|i| device.counts(i)).collect::<Vec<_>>(), [true, true, true, true, false, false]);
    assert_eq!(device.returned, [items[4].id, items[5].id], "put back where they had been applied");
    assert!(!device.items.iter().any(|i| i.id == items[5].id), "and given up");
    // Hired again: they stay void, a new chain counts.
    let fresh = Pen::new("mia", "mia-phone", MOD).write(remove("x"));
    device.now(facts()).take(&items).take(std::slice::from_ref(&fresh));
    assert!(!device.counts(&items[4]) && device.counts(&fresh));
    // A member who was away applies what was kept, and nothing of it is live for him.
    let mut late = Device::new(facts().fire("mia"));
    late.take(&all(&[&items, &[keep]]));
    assert_eq!(late.counting().len(), 5);
}

#[test]
fn an_end_puts_back_from_a_number_on() {
    let mut mia = Pen::new("mia", "mia-pc", MOD);
    let items: Vec<Item> = (0..5).map(|n| mia.write(remove(&n.to_string()))).collect();
    let word = Pen::new("ada", "ada-pc", 128).write(end("mia", &items[4], Some(4)));
    let device = in_every_order(&facts().fire("mia"), &all(&[&items, &[word]]), 200, "put back from 4");
    assert_eq!(items.iter().map(|i| device.counts(i)).collect::<Vec<_>>(), [true, true, true, false, false]);
}

/// Higher rank, then the lower number, then the lower entry id.
#[test]
fn of_two_ends_one_holds() {
    let mut mia = Pen::new("mia", "mia-pc", MOD);
    let items: Vec<Item> = (0..6).map(|n| mia.write(remove(&n.to_string()))).collect();
    let by = |who: &'static str, device: &'static str, rank, at: usize| Pen::new(who, device, rank).write(end("mia", &items[at], None));
    for (ends, last) in [
        ([by("olga", "olga-pc", 255, 4), by("ada", "ada-pc", 128, 1)], 4),
        ([by("ada", "ada-phone", 128, 3), by("ada", "ada-pc", 128, 1)], 1),
    ] {
        let device = in_every_order(&facts().fire("mia"), &all(&[&items, &ends]), 300, "two ends");
        assert_eq!(items.iter().filter(|i| device.counts(i)).count(), last + 1);
    }
    // The admin left, and two checkpoints later a joiner meets both: the ranks they NAMED decide.
    let (admins, mods) = (by("ada", "ada-pc", 128, 4), by("mia", "mia-phone", MOD, 0));
    let vouch = Pen::new("olga", "olga-pc", 255).write(confirm(&[&admins, &mods]));
    let gone = facts().leaves("ada").loses("mia", "mia-pc").fire("mia");
    let joiner = in_every_order(&gone, &all(&[&items, &[admins, mods, vouch]]), 200, "after both left");
    assert!(joiner.counts(&items[4]));
}

/// The freeze's example: 1 to 5 as a moderator, 6 as an admin, an admin's `End` at 5.
#[test]
fn an_end_needs_a_rank_above_everything_it_would_end() {
    let mut max = Pen::new("max", "max-pc", MOD);
    let mut items: Vec<Item> = (0..5).map(|n| max.write(remove(&n.to_string()))).collect();
    max.rank = 128;
    items.push(max.write(remove("6")));
    let mut two_admins = facts();
    two_admins.ranks.insert("max".into(), 128);
    two_admins.may_kick.insert("max".into());
    two_admins.counted.insert(("max".into(), "max-pc".into()));
    let admins = Pen::new("ada", "ada-pc", 128).write(end("max", &items[4], None));
    let device = in_every_order(&two_admins, &all(&[&items, std::slice::from_ref(&admins)]), 400, "an equal's end");
    assert!(items.iter().all(|i| device.counts(i)) && device.judged.ends.is_empty());
    let owners = Pen::new("olga", "olga-pc", 255).write(end("max", &items[4], None));
    let device = in_every_order(&two_admins, &all(&[&items, &[admins, owners]]), 400, "the owner's end");
    assert!(!device.counts(&items[5]) && device.counts(&items[4]));
}

#[test]
fn an_end_decides_alone_against_any_confirm() {
    let mut mia = Pen::new("mia", "mia-pc", MOD);
    let items: Vec<Item> = (0..6).map(|n| mia.write(remove(&n.to_string()))).collect();
    let ended = Pen::new("ada", "ada-pc", 128).write(end("mia", &items[1], None));
    // The daily word of a device that had not heard of the end, and of a higher rank too.
    let past = Pen::new("olga", "olga-pc", 255).write(confirm(&[&items[5]]));
    let device = in_every_order(&facts().fire("mia"), &all(&[&items, &[ended, past]]), 400, "an end against a confirm");
    assert_eq!(items.iter().filter(|i| device.counts(i)).count(), 2);
}

/// After "Keep" a demoted moderator cannot bring everything back through his own `End`.
#[test]
fn an_own_end_needs_the_removed_device() {
    let mut mia = Pen::new("mia", "mia-pc", MOD);
    let items: Vec<Item> = (0..3).map(|n| mia.write(remove(&n.to_string()))).collect();
    let keep = Pen::new("olga", "olga-pc", 255).write(end("mia", &items[2], None));
    let mut phone = Pen::new("mia", "mia-phone", 0);
    let own = phone.write(end_at_nothing("mia", items[0].chain));
    let later = phone.write(Act::Confirm { heads: vec![Head { chain: chain("x"), n: 1, hash: chain("y") }] });
    let fired = facts().fire("mia");
    let device = in_every_order(&fired, &all(&[&items, &[keep.clone(), own.clone()]]), 200, "own end after keep");
    assert!(items.iter().all(|i| device.counts(i)));
    // Alone it does nothing either, also once somebody confirmed it or a later entry of its chain.
    let mut applied = Device::new(facts());
    applied.take(&items).now(fired.clone()).take(&[own.clone(), later.clone()]);
    let word = Pen::new("olga", "olga-pc", 255).write(confirm(&[&later]));
    assert!(items.iter().all(|i| applied.counts(i)));
    assert!(items.iter().all(|i| applied.take(std::slice::from_ref(&word)).counts(i)), "a confirmed own end needs the removed device too");
    // With the device removed it is his lost phone, and his to end.
    let device = in_every_order(&facts().loses("mia", "mia-pc"), &all(&[&items, &[own]]), 200, "a lost phone");
    assert!(!items.iter().any(|i| device.counts(i)));
}

/// Demoted, she removes her own device and ends its chain at 0. What staff vouched for stays,
/// in every order; a moderator whose phone was stolen still takes back what the thief did.
#[test]
fn a_demoted_persons_end_leaves_what_was_vouched_for() {
    let mut mia = Pen::new("mia", "mia-pc", MOD);
    let items: Vec<Item> = (0..4).map(|n| mia.write(remove(&n.to_string()))).collect();
    let word = Pen::new("ada", "ada-pc", 128).write(confirm(&[&items[1]]));
    let as_member = Pen::new("mia", "mia-phone", 0).write(end_at_nothing("mia", items[0].chain));
    let as_moderator = Pen::new("mia", "mia-phone", MOD).write(end_at_nothing("mia", items[0].chain));
    let lost = || facts().loses("mia", "mia-pc");
    let fired = in_every_order(&lost().fire("mia"), &all(&[&items, &[word.clone(), as_member.clone()]]), 200, "demoted");
    assert_eq!(items.iter().map(|i| fired.counts(i)).collect::<Vec<_>>(), [true, true, false, false]);
    let mut applied = Device::new(facts());
    applied.take(&items).take(std::slice::from_ref(&word)).now(lost().fire("mia")).take(std::slice::from_ref(&as_member));
    assert!(items.iter().all(|i| applied.counts(i)) && applied.returned.is_empty());
    let staff = in_every_order(&lost(), &all(&[&items, &[word, as_moderator]]), 200, "a stolen phone");
    assert!(!items.iter().any(|i| staff.counts(i)));
    // Past what it takes, nobody's word stands in its way.
    let keeps = Pen::new("mia", "mia-phone", 0).write(end("mia", &items[1], None));
    let word = Pen::new("ada", "ada-pc", 128).write(confirm(&[&items[1]]));
    let ended = in_every_order(&lost().fire("mia"), &all(&[&items, &[word, keeps]]), 200, "ended after it");
    assert!(ended.judged.ends.contains_key(&items[0].chain) && ended.counting().len() == 4);
}

/// An `End` names the chain alone: it binds only where the entries are that person's.
#[test]
fn an_end_over_another_persons_chain_does_nothing() {
    let item = Pen::new("mia", "mia-pc", MOD).write(remove("1"));
    let wrong = Pen::new("ada", "ada-pc", 128).write(end("alex", &item, Some(1)));
    assert!(Device::new(facts()).take(&[item.clone(), wrong]).counts(&item));
    // At 0 no entry is known yet: the line waits and works when the first one comes.
    let first = Pen::new("ada", "ada-pc", 128).write(end_at_nothing("mia", item.chain));
    let mut device = Device::new(facts());
    device.take(std::slice::from_ref(&first));
    assert_eq!(heads(&device.items, &device.judged).iter().filter(|h| h.n == 0).count(), 1);
    assert_eq!(device.take(std::slice::from_ref(&item)).of(&item), Verdict::Never);
}

// -- Put backs --

#[test]
fn put_backs_add_up_and_name_single_posts() {
    let mut mia = Pen::new("mia", "mia-pc", MOD);
    let (raid, other) = (mia.write(person(T0 - HOUR)), mia.write(remove_of("alex", &["a", "b"])));
    let (one, two) = (mia.write(back(&raid, &["a"])), mia.write(back(&raid, &["a", "b"])));
    let admins = Pen::new("ada", "ada-pc", 128).write(remove("c"));
    let low = mia.write(back(&admins, &[]));
    let whole = Pen::new("ada", "ada-phone", 128).write(back(&other, &[]));
    for order in [[&one, &two], [&two, &one]] {
        let mut device = Device::new(facts());
        device.take(&[raid.clone(), other.clone(), admins.clone(), low.clone()]).take(&order.map(Clone::clone));
        let back = returned(&device.items);
        assert!(back[&raid.id].has("a") && back[&raid.id].has("b") && !back[&raid.id].has("c"));
        assert!(device.counts(&low) && !back.contains_key(&admins.id), "a lower rank puts nothing back");
        assert!(!back.contains_key(&other.id));
        assert!(device.counts(&raid), "it still removes the others");
        device.take(std::slice::from_ref(&whole));
        assert!(returned(&device.items)[&other.id].whole);
        // The end of its writer's chain takes a put back away again.
        let fired = Pen::new("olga", "olga-pc", 255).write(end("mia", &other, None));
        device.take(&[fired]);
        assert!(!returned(&device.items).contains_key(&raid.id));
    }
}

#[test]
fn an_allowed_profile_needs_the_rank_of_the_reset() {
    let reset = Pen::new("ada", "ada-pc", 128).write(Act::ResetProfile(parts(3, true)));
    let allow = |by: &'static str, device: &'static str, rank, at, what| {
        let item = Pen::new(by, device, rank).write(Act::AllowProfile(parts(what, false)));
        Item { at, ..item }
    };
    for (allow, left) in [
        (allow("mia", "mia-pc", MOD, T0 + 1, 3), 3),
        (allow("ada", "ada-phone", 128, T0 + 1, 3), 0),
        (allow("ada", "ada-phone", 128, T0 + 1, 1), 2),
        (allow("olga", "olga-pc", 255, T0 - 1, 3), 3),
    ] {
        let mut device = Device::new(facts());
        device.take(&[reset.clone(), allow.clone()]);
        let standing = standing_resets(&device.items, &HashMap::new());
        assert_eq!(standing.iter().map(|(_, p)| p.parts).sum::<u8>(), left, "{} at {}", allow.by, allow.at - T0);
    }
}

// -- Pace and storage --

#[test]
fn the_pace_waits_for_the_next_day_and_ends_in_one_state() {
    let (mut pc, mut phone) = (Pen::new("mia", "mia-pc", MOD), Pen::new("mia", "mia-phone", MOD));
    let ten: Vec<String> = (0..10).map(|n| n.to_string()).collect();
    let ten: Vec<&str> = ten.iter().map(String::as_str).collect();
    let mut world: Vec<Item> = (0..25).map(|n| if n % 5 == 0 { pc.write(person(T0 - HOUR)) } else { pc.write(remove_of("alex", &ten)) }).collect();
    world.extend((0..40).map(|_| phone.write(remove_of("ben", &ten))));
    let mut device = Device::new(facts());
    device.take(&world);
    let today: u32 = device.items.iter().filter(|i| device.counts(i)).map(Item::cost).sum();
    assert!(today <= PACE_POSTS_PER_DAY && today > PACE_POSTS_PER_DAY - PACE_REMOVE_PERSON, "{today} posts on the first day");
    assert_eq!(device.judged.verdicts.values().filter(|v| **v == Verdict::Waits(Wait::Pace)).count(), 65 - device.counting().len());
    let end = in_every_order(&facts(), &world, 300, "two devices over the pace");
    assert_eq!(end.counting().len(), 65);
    // The word of an admin lets them count at once.
    let word = Pen::new("ada", "ada-pc", 128).write(confirm(&[&world[24], &world[64]]));
    assert_eq!(device.take(&[word]).counting().len(), 66);

    let mut owner = Pen::new("olga", "olga-pc", 255);
    let many: Vec<Item> = (0..100).map(|_| owner.write(remove_of("alex", &ten))).collect();
    assert_eq!(Device::new(facts()).take(&many).counting().len(), 100, "the owner has no limit");
}

/// Every kind costs, and an `End` still goes through at once.
#[test]
fn a_thousand_of_any_kind_stay_bounded_and_an_end_never_waits() {
    let target = Pen::new("mia", "mia-pc", MOD).write(remove("t"));
    type Write = fn(&mut Pen, &Item) -> Item;
    let kinds: [(&str, Write); 7] = [
        ("remove", |p, _| p.write(remove("m"))),
        ("put back", |p, t| p.write(back(t, &[]))),
        ("confirm", |p, t| p.write(confirm(&[t]))),
        ("reset", |p, _| p.write(Act::ResetProfile(parts(1, true)))),
        ("allow", |p, _| p.write(Act::AllowProfile(parts(1, false)))),
        ("unread", |p, _| p.unread()),
        ("end", |p, t| p.write(end("mia", t, None))),
    ];
    for (name, write) in kinds {
        let mut ada = Pen::new("ada", "ada-pc", 128);
        let mut device = Device::new(facts());
        let flood: Vec<Item> = (0..1000).map(|_| write(&mut ada, &target)).collect();
        device.take(&flood);
        let (day, places) = if name == "end" { (PACE_ENDS_PER_DAY, 300) } else { (PACE_POSTS_PER_DAY, 300) };
        assert_eq!(device.items.len(), day as usize + places, "{name}");
        let urgent = Pen::new("ada", "ada-phone", 128).write(end("mia", &target, None));
        if name != "end" {
            assert!(device.take(std::slice::from_ref(&urgent)).counts(&urgent), "{name}: an end never waits");
        }
        // The line moves on, and what was given up is asked for again.
        let stands = |d: &Device| d.items.iter().filter(|i| d.of(i).stands()).count();
        let before = stands(&device);
        device.later(25 * HOUR).take(&flood);
        assert!(stands(&device) > before, "{name}");
    }
    // At one number.
    let mut device = Device::new(facts());
    let mut mia = Pen::new("mia", "mia-pc", MOD);
    let first = mia.write(remove("first"));
    device.take(std::slice::from_ref(&first));
    let twins: Vec<Item> = (0..1000).map(|n| Pen::new("mia", "mia-pc", MOD).write(remove(&format!("t{n}")))).collect();
    device.take(&twins);
    assert_eq!(device.items.len(), 1 + MAX_WAITING_ENTRIES);
    assert!(device.counts(&first));
}

/// Every chain is a head all members keep for good: one person begins a few a day.
#[test]
fn a_new_chain_for_every_entry_waits() {
    let names: Vec<&'static str> = (0..40).map(|n| &*Box::leak(format!("chain {n}").into_boxed_str())).collect();
    let fresh = |by: &'static str, device: &'static str, rank, name: &'static str| Pen { chain: chain(name), ..Pen::new(by, device, rank) };
    let mut pens: Vec<Pen> = names.iter().map(|name| fresh("mia", "mia-pc", MOD, name)).collect();
    let flood: Vec<Item> = pens.iter_mut().map(|p| p.write(remove("m"))).collect();
    let mut device = Device::new(facts());
    assert_eq!(device.take(&flood).counting().len(), PACE_CHAINS_PER_DAY as usize);
    assert!(device.items.iter().filter(|i| !device.counts(i)).all(|i| device.of(i) == Verdict::Waits(Wait::Pace)));
    // A chain that stands goes on, and another day brings as many more.
    let open = flood.iter().position(|i| device.counts(i)).unwrap();
    let next = pens[open].write(remove("n"));
    assert!(device.take(std::slice::from_ref(&next)).counts(&next));
    assert_eq!(device.later(25 * HOUR).counting().len(), 2 * PACE_CHAINS_PER_DAY as usize + 1);
    in_every_order(&facts(), &flood, 50, "a chain an entry");
    // An `End` never waits for it, and the owner has no limit.
    let mut ada = Device::new(facts());
    ada.take(&names.iter().take(15).map(|n| fresh("ada", "ada-pc", 128, n).write(remove("m"))).collect::<Vec<_>>());
    let stop = fresh("ada", "ada-pc", 128, "last").write(end("mia", &flood[0], None));
    assert!(ada.take(std::slice::from_ref(&stop)).counts(&stop));
    let owners: Vec<Item> = names.iter().map(|n| fresh("olga", "olga-pc", 255, n).write(remove("m"))).collect();
    assert_eq!(Device::new(facts()).take(&owners).counting().len(), owners.len());
}

/// Entries by people who hold no right share one room, and crowd out nobody who does.
#[test]
fn who_holds_no_right_fills_a_small_room() {
    let names: Vec<&'static str> = (0..50).map(|n| &*Box::leak(format!("member {n}").into_boxed_str())).collect();
    let mut world: Vec<Item> = Vec::new();
    for name in names {
        let mut pen = Pen::new(name, name, MOD);
        world.extend((0..100).map(|n| pen.write(remove(&n.to_string()))));
    }
    let mut mia = Pen::new("mia", "mia-pc", MOD);
    let waits: Vec<Item> = (0..200).map(|n| mia.write(remove_of("ada", &[&n.to_string()]))).collect();
    let mut first = Device::new(facts());
    first.take(&waits).take(&world);
    assert_eq!(first.items.len(), 200 + MAX_RIGHTLESS_ENTRIES);
    world.reverse();
    let mut second = Device::new(facts());
    for part in world.chunks(70) {
        second.take(part);
    }
    second.take(&waits).take(&world);
    assert_eq!(heads(&first.items, &first.judged), heads(&second.items, &second.judged), "the same ones on every device");
}

/// A joiner meets a long chain that one word at its end vouches for.
#[test]
fn a_named_chain_is_stored_whole() {
    let mut mia = Pen::new("mia", "mia-pc", MOD);
    let long: Vec<Item> = (0..1000).map(|n| mia.write(remove(&n.to_string()))).collect();
    let word = Pen::new("ada", "ada-pc", 128).write(confirm(&[&long[999]]));
    let mut joiner = Device::new(facts().fire("mia"));
    joiner.take(std::slice::from_ref(&word));
    for part in long.chunks(200) {
        joiner.take(part);
    }
    assert_eq!(joiner.counting().len(), 1001);
    let mut without = Device::new(facts().fire("mia"));
    for part in long.chunks(200) {
        without.take(part);
    }
    assert_eq!(without.items.len(), MAX_WAITING_ENTRIES);
}

/// A stolen phone signs 100,000 entries in a night.
#[test]
fn a_hundred_thousand_entries_store_the_next_in_line() {
    let mut mia = Pen::new("mia", "mia-pc", MOD);
    let flood: Vec<Item> = (0..100_000).map(|_| mia.write(remove("m"))).collect();
    let mut device = Device::new(facts());
    for part in flood.chunks(200).take(20).chain(flood.chunks(200).skip(480)) {
        device.take(part);
        assert!(device.items.len() <= (PACE_POSTS_PER_DAY as usize) + MAX_WAITING_ENTRIES + 200);
    }
    let numbers: Vec<u64> = device.items.iter().filter(|i| !device.counts(i)).map(|i| i.n).collect();
    assert_eq!((numbers.iter().min(), numbers.iter().max(), numbers.len()), (Some(&301), Some(&600), 300));
    device.later(25 * HOUR).take(&flood[600..800]);
    assert_eq!(device.counting().len(), 600, "the line moves on");
    let stop = Pen::new("olga", "olga-pc", 255).write(end("mia", &flood[299], None));
    device.take(std::slice::from_ref(&stop)).take(&flood[300..500]);
    assert_eq!(device.items.len(), 301, "300 entries and the end");
}

// -- Heads and the digest --

#[test]
fn equal_logs_have_equal_heads() {
    let mut mia = Pen::new("mia", "mia-pc", MOD);
    let items: Vec<Item> = (0..5).map(|n| mia.write(remove(&n.to_string()))).collect();
    let stop = Pen::new("olga", "olga-pc", 255).write(end("mia", &items[3], None));
    let heads_of = |d: &Device| heads(&d.items, &d.judged);
    let (mut all_of_it, mut never_had_the_rest) = (Device::new(facts()), Device::new(facts()));
    all_of_it.take(&items).take(std::slice::from_ref(&stop));
    never_had_the_rest.take(&items[..4]).take(std::slice::from_ref(&stop));
    assert_eq!(heads_of(&all_of_it), heads_of(&never_had_the_rest));
    // It knows the end and lacks an entry before it: other heads, so it asks.
    let mut torn = Device::new(facts());
    torn.take(&[items[0].clone(), items[1].clone(), items[3].clone(), stop.clone()]);
    assert_eq!(heads_of(&torn).iter().find(|h| h.chain == items[0].chain), Some(&head(&items[1])));
    torn.take(&items[2..3]);
    assert_eq!(heads_of(&torn), heads_of(&all_of_it));
    // A fork shows each of its ends.
    let (shared, a, b) = forked(2, 2);
    let mut device = Device::new(facts());
    device.take(&all(&[&shared, &a, &b]));
    let mut ends = vec![head(&a[1]), head(&b[1])];
    ends.sort();
    assert_eq!(heads_of(&device), ends);
}

// -- Unread entries --

#[test]
fn an_unread_entry_holds_up_nothing_and_never_counts() {
    let mut mia = Pen::new("mia", "mia-pc", MOD);
    let (one, odd, hidden, two) = (mia.write(remove("1")), mia.unread(), mia.write(remove("h")), mia.write(remove("2")));
    let hidden = Item { body: None, ..hidden };
    let world = [one.clone(), odd.clone(), hidden.clone(), two.clone()];
    let device = in_every_order(&facts(), &world, 50, "unread between known ones");
    assert_eq!([&one, &odd, &hidden, &two].map(|i| device.of(i).counts()), [true, false, false, true]);
    // A word passes over it, and a late device counts what stands behind it.
    let heads = confirmable(&device.items, &device.judged, &HashSet::new(), device.facts.now_ms + 25 * HOUR, |_| true);
    assert_eq!(heads, vec![head(&two)]);
    let word = Pen::new("ada", "ada-pc", 128).write(Act::Confirm { heads });
    let mut late = Device::new(facts().fire("mia"));
    late.take(&world).take(&[word]);
    assert!(late.counts(&two) && !late.counts(&odd));
}

// -- Our own words --

#[test]
fn a_daily_word_covers_what_was_held_a_day_and_stops_before_what_waits() {
    let mut mia = Pen::new("mia", "mia-pc", MOD);
    let (one, two) = (mia.write(remove("1")), mia.write(remove("2")));
    let waits = mia.write(remove_of("ada", &["3"]));
    let four = mia.write(remove("4"));
    let mut device = Device::new(facts());
    device.take(std::slice::from_ref(&one)).later(20 * HOUR).take(std::slice::from_ref(&two)).later(5 * HOUR);
    let heads_now = |d: &Device| confirmable(&d.items, &d.judged, &HashSet::new(), d.facts.now_ms, |_| true);
    assert_eq!(heads_now(&device), vec![head(&one)], "one entry is a day old");
    device.take(&[waits.clone(), four.clone()]).later(48 * HOUR);
    assert!(device.counts(&four));
    assert_eq!(heads_now(&device), vec![head(&two)]);
    assert!(confirmable(&device.items, &device.judged, &[one.chain].into(), device.facts.now_ms, |_| true).is_empty(), "never its own chain");

    // "Keep" holds everything that counts, and puts back what never did.
    let plan = end_plan(&device.items, &device.judged, &one.chain, Keep::default());
    assert_eq!((plan.end.head, plan.end.put_back_from, plan.waiting), (head(&four), None, vec![waits.id]));
    let since = Keep { put_back_since_ms: Some(device.facts.now_ms - 49 * HOUR), ..Keep::default() };
    assert_eq!(end_plan(&device.items, &device.judged, &one.chain, since).end.put_back_from, Some(4));
    let lost = Keep { until_ms: Some(T0 + HOUR), ..Keep::default() };
    assert_eq!(end_plan(&device.items, &device.judged, &one.chain, lost).end.head, head(&one));
    let never = end_plan(&device.items, &device.judged, &chain("unknown"), Keep::default());
    assert_eq!((never.end.head.n, never.end.head.hash), (0, NO_HASH));
}

// -- Everything at once --

/// Random logs and orders: staff with two devices each, forks, words, ends, put backs, and
/// people who name less than they hold. Whoever still counts forks nothing here: which of two
/// such entries came first stays visible until somebody's word settles it.
#[test]
fn any_log_ends_in_one_state_in_any_order() {
    let gone = || facts().leaves("mia").leaves("ada").loses("olga", "olga-pc").loses("mia", "mia-pc");
    let lost = || facts().loses("olga", "olga-pc").loses("mia", "mia-pc");
    for (tell, world_facts, live) in [
        ("only the owner's new phone counts", gone(), &["olga-new"][..]),
        ("staff with a lost device each", lost(), &["olga-new", "mia-phone", "ada-pc"]),
        ("one person's two lost devices", lost().loses("mia", "mia-phone").loses("ada", "ada-pc"), &["olga-new"]),
    ] {
        for world_seed in 0..120u64 {
            let world = any_log(world_seed * 7919 + 13, live);
            in_every_order(&world_facts, &world, 15, &format!("{tell}, log {world_seed}"));
        }
    }
}

fn any_log(seed: u64, never_fork: &[&str]) -> Vec<Item> {
    let mut dice = Dice(seed);
    let mut pens = [
        Pen::new("mia", "mia-pc", MOD), Pen::new("mia", "mia-phone", MOD), Pen::new("ada", "ada-pc", 128),
        Pen::new("bea", "bea-pc", 128), Pen::new("olga", "olga-pc", 255), Pen::new("olga", "olga-new", 255),
    ];
    let mut world: Vec<Item> = Vec::new();
    for n in 0..4 + dice.roll(40) {
        let at = dice.roll(pens.len());
        let some = world.get(dice.roll(world.len().max(1))).cloned();
        let act = match (dice.roll(8), some) {
            (0 | 1, Some(item)) => confirm(&[&item]),
            (2, Some(item)) => end(&item.by, &item, (dice.roll(2) == 0).then(|| 1 + dice.roll(item.n as usize) as u64)),
            (3, Some(item)) => back(&item, &[]),
            (4, _) => Act::Unread,
            _ => remove(&n.to_string()),
        };
        // A device restored from a backup goes on from an old place.
        if dice.roll(8) == 0 && pens[at].n > 1 && !never_fork.contains(&pens[at].device) {
            if let Some(old) = world.iter().find(|i| i.chain == pens[at].chain && i.n == pens[at].n - 1) {
                (pens[at].n, pens[at].prev) = (old.n, old.id);
            }
        }
        let holds = pens[at].rank;
        pens[at].rank = [holds, holds, 0, MOD][dice.roll(4)].min(holds);
        world.push(pens[at].write(act));
        pens[at].rank = holds;
    }
    world
}

/// A device that still counts forks its chain. Each side keeps what it met first, until one
/// word settles it the same everywhere.
#[test]
fn a_live_fork_ends_alike_once_somebody_settles_it() {
    for seed in 0..40 {
        let (shared, a, b) = forked(2 + seed % 3, 3);
        let word = Pen::new("ada", "ada-pc", 128).write(confirm(&[&a[1]]));
        let (mut one, mut two) = (Device::new(facts()), Device::new(facts()));
        one.take(&shared).take(&a).take(&b);
        two.take(&shared).take(&b).take(&a);
        assert!(one.counts(&a[2]) && !one.counts(&b[0]) && two.counts(&b[2]) && !two.counts(&a[0]));
        for device in [&mut one, &mut two] {
            device.take(std::slice::from_ref(&word));
            assert!(a.iter().all(|i| device.counts(i)) && b.iter().all(|i| device.of(i) == Verdict::Never));
        }
        assert_eq!(heads(&one.items, &one.judged), heads(&two.items, &two.judged));
    }
}

/// What a word alone let pass holds no end up: the end may have come first.
#[test]
fn an_unread_entry_a_word_spoke_for_binds_no_end_later() {
    let mut mia = Pen::new("mia", "mia-pc", MOD);
    let odd = mia.unread();
    mia.rank = 0;
    let plain = mia.write(remove("1"));
    let word = Pen::new("mia", "mia-phone", MOD).write(confirm(&[&odd]));
    let (mut ada, mut bea) = (Pen::new("ada", "ada-pc", 128), Pen::new("ada", "ada-phone", 128));
    let silences = ada.write(end_at_nothing("mia", word.chain));
    bea.rank = 0;
    let low = bea.write(end("mia", &plain, None));
    in_every_order(&facts().loses("mia", "mia-pc"), &[odd, plain, word, silences, low], 120, "passed by a word");
}
