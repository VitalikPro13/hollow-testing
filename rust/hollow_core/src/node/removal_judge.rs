//! What counts in a server's removal log: entries and facts in, verdicts out. No node, clock or
//! database, so "the same end state in any order of arrival" is a test over random orders.
//!
//! An entry counts LIVE while its writer holds the rank, right and device it names, or by a
//! WORD: a counting `Confirm` or the `End` that holds its chain names an entry it is an ancestor
//! of. Once the bytes went by the live rule it is FINAL here: only a put back, an `End` or a
//! settled fork takes it back. Words depend on words, so the whole log is judged in rounds
//! until nothing changes; that ends because an `End` binds only lower ranks and a `Confirm`
//! speaks only for ranks up to its own.

use std::collections::{BTreeMap, HashMap, HashSet};

use super::removal_types::*;

/// The rank from which a `Confirm` speaks for other people's chains and a `RemovePerson`
/// reaches back without a limit.
pub(crate) const ADMIN_RANK: u8 = 128;
pub(crate) const OWNER_RANK: u8 = u8::MAX;
const DAY_MS: i64 = SETTLE_MS;
/// Rounds after which judging stops. Honest logs need one per rank; only one person's removed
/// devices, each word of one resting on the other, could go on, and then every device stops
/// at the same place.
const MAX_ROUNDS: usize = 24;

/// What this device settled for an entry, `removal_log.state`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[repr(u8)]
pub(crate) enum Settled {
    #[default]
    Nothing = 0,
    /// The text is hidden, the bytes wait until we are caught up.
    Hidden = 1,
    /// Done by the live rule: final.
    Final = 2,
    /// Done on somebody's word: counts as long as the word does.
    ByWord = 3,
    /// An entry this build cannot read or see whose writer held what he named when we met it.
    Passed = 4,
}

impl Settled {
    pub(crate) fn of(n: i64) -> Self {
        [Self::Hidden, Self::Final, Self::ByWord, Self::Passed].into_iter().find(|s| *s as i64 == n).unwrap_or_default()
    }

    /// Whether the eraser was told to hide.
    pub(crate) fn applied(self) -> bool {
        matches!(self, Self::Hidden | Self::Final | Self::ByWord)
    }
}

/// One entry as the judge reads it.
#[derive(Debug, Clone)]
pub(crate) struct Item {
    pub id: Hash,
    pub by: String,
    pub device: String,
    pub rank: u8,
    pub chain: Hash,
    pub n: u64,
    pub prev: Hash,
    pub at: i64,
    /// `None` = the body is withheld.
    pub body: Option<Body>,
    pub arrived_ms: i64,
    pub settled: Settled,
    /// When it began to count or pass here.
    pub began_ms: Option<i64>,
}

impl Item {
    pub(crate) fn act(&self) -> Option<&Act> {
        self.body.as_ref().map(|b| &b.act).filter(|a| **a != Act::Unread)
    }

    pub(crate) fn channel(&self) -> &str {
        self.body.as_ref().map_or("", |b| &b.channel)
    }

    /// What it takes of its writer's day. `End` has a limit of its own.
    pub(crate) fn cost(&self) -> u32 {
        match self.act() {
            Some(Act::Remove { posts, .. }) => posts.len() as u32,
            Some(Act::RemovePerson { .. }) => PACE_REMOVE_PERSON,
            _ => 1,
        }
    }

    pub(crate) fn is_end(&self) -> bool {
        matches!(self.act(), Some(Act::End { .. }))
    }

    /// Whose post or profile it acts on.
    pub(crate) fn target(&self) -> Option<&str> {
        match self.act()? {
            Act::Remove { author, .. } => Some(author),
            Act::RemovePerson { person, .. } => Some(person),
            Act::ResetProfile(p) | Act::AllowProfile(p) => Some(&p.person),
            _ => None,
        }
    }
}

/// What this device knows of the server now.
#[derive(Debug, Clone, Default, PartialEq)]
pub(crate) struct Facts {
    pub now_ms: i64,
    pub owner: Option<String>,
    /// Current members by master. Whoever is missing left, and counts as a plain member.
    pub ranks: HashMap<String, u8>,
    /// Members who may kick, the owner included.
    pub may_kick: HashSet<String>,
    /// Who is or ever was a member. Anybody can sign as an identity nobody knows, so its
    /// entries are not stored.
    pub known: HashSet<String>,
    /// When our own role and membership were last written, as the state names it: what we
    /// wrote before that and never sent is taken back.
    pub own_role: String,
    /// (master, device) the master's roster counts.
    pub counted: HashSet<(String, String)>,
    /// (master, device) the master's roster has removed.
    pub removed: HashSet<(String, String)>,
    /// Our copy of the server is caught up on this connection and no older than the relay's
    /// join lock: the bytes may go.
    pub caught_up: bool,
}

impl Facts {
    fn rank(&self, master: &str) -> u8 {
        self.ranks.get(master).copied().unwrap_or(0)
    }

    fn has(set: &HashSet<(String, String)>, master: &str, device: &str) -> bool {
        set.contains(&(master.to_owned(), device.to_owned()))
    }
}

/// Why an entry does not count yet.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Wait {
    /// Its writer does not hold what he names now, and nobody vouched.
    Writer,
    /// The person it acts on ranks as high: their leave may still be on its way.
    Target,
    /// Over the day's limit.
    Pace,
    /// Its number, or one before it, was used twice and nobody settled which line holds.
    Fork,
    /// An entry between it and the one somebody spoke for is missing.
    Line,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Verdict {
    /// `live` = by its writer's own right, not only by a word.
    Counts { live: bool },
    /// Nothing to do here, and no later entry waits for it. `live` as in [`Self::Counts`].
    Passes { live: bool },
    Waits(Wait),
    /// Behind the end of its chain, off the line that holds, or against a rule no later news
    /// can change.
    Never,
}

impl Verdict {
    pub(crate) fn counts(self) -> bool {
        matches!(self, Self::Counts { .. })
    }

    /// It counts, or would if this build could read it.
    pub(crate) fn stands(self) -> bool {
        matches!(self, Self::Counts { .. } | Self::Passes { .. })
    }
}

/// The `End` that holds a chain.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct HeldEnd {
    pub entry: Hash,
    pub rank: u8,
    pub end: ChainEnd,
    /// Every entry up to it is here.
    pub complete: bool,
}

#[derive(Debug, Clone, Default)]
pub(crate) struct Judged {
    pub verdicts: HashMap<Hash, Verdict>,
    pub ends: BTreeMap<Hash, HeldEnd>,
    /// Chains with a fork nobody can settle before more of the line is here.
    pub undecided: Vec<Hash>,
    /// (chain, number) used twice.
    pub forks: Vec<(Hash, u64)>,
    /// How far a counting word names each chain: up to there it is stored whole, else a device
    /// that is new here could never walk from the named entry down to the first.
    pub named: HashMap<Hash, u64>,
}

impl Judged {
    pub(crate) fn of(&self, id: &Hash) -> Verdict {
        self.verdicts.get(id).copied().unwrap_or(Verdict::Waits(Wait::Line))
    }

    pub(crate) fn counts(&self, id: &Hash) -> bool {
        self.of(id).counts()
    }
}

struct Chain<'a> {
    id: Hash,
    by: &'a str,
    device: &'a str,
    items: Vec<&'a Item>,
}

/// The ids from one entry down through `prev`, by number.
#[derive(Debug, Clone, Default)]
struct Line {
    ids: BTreeMap<u64, Hash>,
    /// It reaches number 1 without a gap.
    complete: bool,
}

struct Log<'a> {
    by_id: HashMap<Hash, &'a Item>,
    chains: BTreeMap<Hash, Chain<'a>>,
}

/// What holds one chain in a round.
#[derive(Default)]
struct Hold {
    end: Option<HeldEnd>,
    line: Line,
    /// Head number and rank of each word on that line: it speaks for its head and every entry
    /// before it.
    words: Vec<(u64, u8)>,
    undecided: bool,
    named: Option<u64>,
}

/// Judges the whole log of one server.
pub(crate) fn judge(items: &[Item], facts: &Facts) -> Judged {
    let log = Log::of(items);
    let mut counting: HashSet<Hash> = HashSet::new();
    let mut out = Judged::default();
    for _ in 0..MAX_ROUNDS {
        out = log.round(facts, &counting);
        let next: HashSet<Hash> = out.verdicts.iter().filter(|(_, v)| v.counts()).map(|(id, _)| *id).collect();
        if next == counting {
            break;
        }
        counting = next;
    }
    out.forks = log.chains.values().flat_map(Chain::forks).collect();
    out
}

/// What the writer may never do, whatever arrives later.
pub(crate) fn against_the_rules(item: &Item) -> bool {
    item.target() == Some(item.by.as_str())
        || match item.act() {
            Some(Act::RemovePerson { from, .. }) => item.rank < ADMIN_RANK && *from < item.at.saturating_sub(MODERATOR_REACH_MS),
            Some(Act::EraseText { .. }) => item.rank != OWNER_RANK,
            _ => false,
        }
}

/// The live rule without the pace: who he is now, and what the act asks for.
pub(crate) fn live_now(item: &Item, facts: &Facts) -> Result<(), Wait> {
    let holds = facts.ranks.get(&item.by).is_some_and(|now| *now >= item.rank)
        && (item.rank != OWNER_RANK || facts.owner.as_deref() == Some(item.by.as_str()))
        && Facts::has(&facts.counted, &item.by, &item.device);
    let kicks = facts.may_kick.contains(&item.by);
    let right = match item.act() {
        // Erasing words is the owner's by the rank in `against_the_rules`.
        Some(Act::End { .. } | Act::EraseText { .. }) => true,
        Some(Act::Confirm { .. }) => kicks || item.rank >= ADMIN_RANK,
        _ => kicks,
    };
    if !holds || !right {
        return Err(Wait::Writer);
    }
    if item.target().is_some_and(|who| item.rank <= facts.rank(who)) {
        return Err(Wait::Target);
    }
    Ok(())
}

impl<'a> Chain<'a> {
    /// (chain, number) of every number used twice.
    fn forks(&self) -> Vec<(Hash, u64)> {
        let mut seen: BTreeMap<u64, usize> = BTreeMap::new();
        for item in &self.items {
            *seen.entry(item.n).or_default() += 1;
        }
        seen.into_iter().filter(|(_, times)| *times > 1).map(|(n, _)| (self.id, n)).collect()
    }
}

impl<'a> Log<'a> {
    fn of(items: &'a [Item]) -> Self {
        let mut chains: BTreeMap<Hash, Chain<'a>> = BTreeMap::new();
        for item in items {
            chains.entry(item.chain).or_insert_with(|| Chain { id: item.chain, by: &item.by, device: &item.device, items: Vec::new() }).items.push(item);
        }
        for chain in chains.values_mut() {
            chain.items.sort_by_key(|i| (i.n, i.id));
        }
        Self { by_id: items.iter().map(|i| (i.id, i)).collect(), chains }
    }

    /// Down from the entry `id`, which a word says stands at `n` of `chain`.
    fn line(&self, chain: &Hash, n: u64, id: Hash) -> Line {
        let (mut line, mut n, mut id) = (Line::default(), n, id);
        while let Some(item) = self.by_id.get(&id).filter(|i| i.chain == *chain && i.n == n) {
            line.ids.insert(n, id);
            if n == 1 {
                line.complete = true;
                break;
            }
            (n, id) = (n - 1, item.prev);
        }
        line
    }

    fn round(&self, facts: &Facts, counting: &HashSet<Hash>) -> Judged {
        let mut out = Judged::default();
        let words: Vec<&Item> = self.by_id.values().filter(|i| counting.contains(&i.id)).copied().collect();
        let mut confirms: HashMap<Hash, Vec<(&Item, Head)>> = HashMap::new();
        let mut ends: BTreeMap<Hash, Vec<(&Item, &str, ChainEnd)>> = BTreeMap::new();
        for word in words {
            match word.act() {
                Some(Act::Confirm { heads }) => heads.iter().for_each(|h| confirms.entry(h.chain).or_default().push((word, *h))),
                Some(Act::End { person, chains }) => chains.iter().for_each(|c| ends.entry(c.head.chain).or_default().push((word, person, *c))),
                _ => {}
            }
        }
        // Chains only an `End` names: kept for the digest and for when their first entry comes.
        for (chain, named) in &ends {
            if !self.chains.contains_key(chain)
                && let Some(held) = best_end(named.iter().map(|(w, _, e)| (*w, *e)), |e| e.head.n == 0)
            {
                out.ends.insert(*chain, held);
            }
        }
        let mut candidates: BTreeMap<&str, Vec<&Item>> = BTreeMap::new();
        for chain in self.chains.values() {
            let spoken = confirms.get(&chain.id).map_or(&[][..], Vec::as_slice);
            let hold = self.hold(chain, spoken, ends.get(&chain.id).map_or(&[][..], Vec::as_slice), facts);
            if hold.undecided {
                out.undecided.push(chain.id);
            }
            if let Some(n) = hold.named {
                out.named.insert(chain.id, n);
            }
            if let Some(end) = hold.end {
                out.ends.insert(chain.id, end);
            }
            let first_fork = self.open_fork(chain, &hold);
            for item in &chain.items {
                let verdict = self.verdict(item, &hold, first_fork, facts);
                match verdict {
                    Some(v) => {
                        out.verdicts.insert(item.id, v);
                    }
                    None => candidates.entry(&item.by).or_default().push(item),
                }
            }
        }
        for (by, items) in candidates {
            self.pace(by, items, facts, &mut out.verdicts);
        }
        out
    }

    /// What holds `chain`: the one `End` if any, else the line its `Confirm`s agree on.
    fn hold(&self, chain: &Chain, confirms: &[(&Item, Head)], ends: &[(&Item, &str, ChainEnd)], facts: &Facts) -> Hold {
        let mut hold = Hold::default();
        let speaks = |w: &Item| w.by == chain.by || w.rank >= ADMIN_RANK;
        let heads: Vec<(u64, Hash, u8)> = confirms.iter().filter(|(w, _)| w.chain != chain.id && speaks(w)).map(|(w, h)| (h.n, h.hash, w.rank)).collect();
        hold.named = heads.iter().map(|(n, ..)| *n).max();
        match self.agreed(&chain.id, &heads) {
            Some((line, words)) => (hold.line, hold.words) = (line, words),
            None => hold.undecided = true,
        }
        let end = best_end(ends.iter().filter(|(w, person, e)| self.may_end(w, person, e, chain, &hold, facts)).map(|(w, _, e)| (*w, *e)), |_| false);
        let Some(mut end) = end else { return hold };
        let head = end.end.head;
        let line = self.line(&chain.id, head.n, head.hash);
        end.complete = head.n == 0 || line.complete;
        // What vouched for entries the `End` keeps still does: a person ending his own chain can
        // name a rank below theirs.
        let kept = |(n, rank): &(u64, u8)| {
            let n = head.n.min(*n);
            hold.line.ids.get(&n).filter(|id| line.ids.get(&n) == Some(*id)).map(|_| (n, *rank))
        };
        let words = hold.words.iter().filter_map(kept).chain([(head.n, end.rank)]).collect();
        Hold { end: Some(end), words, line, undecided: false, named: Some(head.n) }
    }

    /// Whether `word` has the right to end `chain`. Read with the words that stand when no
    /// `End` does, else an `End` would decide its own right and arrival order with it.
    fn may_end(&self, word: &Item, person: &str, end: &ChainEnd, chain: &Chain, hold: &Hold, facts: &Facts) -> bool {
        if person != chain.by || word.chain == chain.id {
            return false;
        }
        if word.by == chain.by {
            // SECURITY: with the rank left to him after a demotion he takes nothing back that
            // somebody vouched for, else removing his own device would undo his removals.
            let vouched = |i: &Item| hold.line.ids.get(&i.n) == Some(&i.id) && hold.words.iter().any(|(n, rank)| *n >= i.n && *rank >= i.rank);
            return Facts::has(&facts.removed, chain.by, chain.device) && !chain.items.iter().any(|i| i.rank > word.rank && end.takes(i.n) && vouched(i));
        }
        let first_fork = self.open_fork(chain, hold);
        chain.items.iter().all(|item| {
            item.rank < word.rank || !self.verdict(item, hold, first_fork, facts).is_none_or(Verdict::stands)
        })
    }

    /// The one line `heads` stand on, with the rank that speaks for each number; `None` while
    /// the place where two lines part is not here.
    fn agreed(&self, chain: &Hash, heads: &[(u64, Hash, u8)]) -> Option<(Line, Vec<(u64, u8)>)> {
        let mut heads = heads.to_vec();
        heads.sort_by_key(|(n, id, _)| (std::cmp::Reverse(*n), *id));
        let mut tops: Vec<Line> = Vec::new();
        let on = |line: &Line, n: u64, id: &Hash| line.ids.get(&n) == Some(id);
        let mut known: Vec<&(u64, Hash, u8)> = Vec::new();
        let mut loose: Vec<(u64, Hash)> = Vec::new();
        for head in &heads {
            if !tops.iter().any(|t| on(t, head.0, &head.1)) {
                let line = self.line(chain, head.0, head.1);
                if line.ids.is_empty() {
                    // The entry itself is missing: nothing is known of its line.
                    loose.push((head.0, head.1));
                    continue;
                }
                tops.push(line);
            }
            known.push(head);
        }
        // A head we lack may stand on the same line further up, or on another.
        if loose.iter().any(|(n, id)| tops.iter().any(|t| t.ids.get(n).is_some_and(|held| held != id))) {
            return None;
        }
        if tops.len() > 1 && tops.iter().any(|t| !t.complete) && !self.all_part_here(&tops) {
            return None;
        }
        let mut words = known;
        let last = tops.iter().filter_map(|t| t.ids.keys().next_back()).max().copied().unwrap_or(0);
        for n in 1..=last {
            if tops.len() == 1 {
                break;
            }
            let mut rivals: BTreeMap<Hash, u8> = BTreeMap::new();
            for top in &tops {
                let Some(id) = top.ids.get(&n) else { continue };
                let rank = words.iter().filter(|w| w.0 >= n && on(top, w.0, &w.1)).map(|w| w.2).max().unwrap_or(0);
                let best = rivals.entry(*id).or_default();
                *best = rank.max(*best);
            }
            if rivals.len() > 1 {
                let winner = rivals.iter().max_by_key(|(id, rank)| (**rank, std::cmp::Reverse(**id))).map(|(id, _)| *id);
                tops.retain(|t| t.ids.get(&n).is_none_or(|id| Some(*id) == winner));
                words.retain(|w| tops.iter().any(|t| on(t, w.0, &w.1)));
            }
        }
        let words = words.into_iter().map(|(n, _, rank)| (*n, *rank)).collect();
        Some((tops.pop().unwrap_or_default(), words))
    }

    /// Whether every two lines are seen to share an entry, so the place where they part is here.
    fn all_part_here(&self, tops: &[Line]) -> bool {
        tops.iter().enumerate().all(|(i, a)| tops[i + 1..].iter().all(|b| (a.complete && b.complete) || a.ids.iter().any(|(n, id)| b.ids.get(n) == Some(id))))
    }

    /// The first number used twice where nobody's word says which line holds.
    fn open_fork(&self, chain: &Chain, hold: &Hold) -> Option<u64> {
        if hold.end.is_some() {
            return None;
        }
        let top = hold.line.ids.keys().next_back().copied().unwrap_or(0);
        // Behind the confirmed head only entries that may stand on its line are rivals.
        let rivals = |n: u64| chain.items.iter().filter(|i| i.n == n && (n < top || top == 0 || self.stands_on(i, top, &hold.line) != Some(false))).count();
        chain.forks().into_iter().map(|(_, n)| n).find(|n| !hold.line.ids.contains_key(n) && rivals(*n) > 1)
    }

    /// `None` = only the pace is left to ask.
    fn verdict(&self, item: &Item, hold: &Hold, first_fork: Option<u64>, facts: &Facts) -> Option<Verdict> {
        use Verdict::*;
        if against_the_rules(item) {
            return Some(Never);
        }
        let top = hold.line.ids.keys().next_back().copied().unwrap_or(0);
        let mut spoken = false;
        let mut torn = false;
        if hold.end.is_some_and(|held| held.end.takes(item.n)) {
            return Some(Never);
        }
        match hold.line.ids.get(&item.n) {
            Some(id) if *id != item.id => return Some(Never),
            Some(_) => spoken = hold.words.iter().any(|(n, rank)| *n >= item.n && *rank >= item.rank),
            None if top == 0 && hold.end.is_none() => {}
            // Above the last head somebody confirmed: it must stand on that line.
            None if item.n > top => match self.stands_on(item, top, &hold.line) {
                Some(true) => {}
                Some(false) => return Some(Never),
                None => torn = true,
            },
            None => torn = true,
        }
        let effect = item.act().is_some();
        let live = live_now(item, facts);
        // The live rule stays true of what it settled: no later news takes that back.
        if item.settled == Settled::Final && effect {
            return Some(Counts { live: true });
        }
        if item.settled == Settled::Passed && !effect {
            return Some(Passes { live: true });
        }
        if spoken {
            return Some(if effect { Counts { live: false } } else { Passes { live: false } });
        }
        if hold.undecided {
            return Some(if item.settled.applied() && effect { Counts { live: false } } else { Waits(Wait::Fork) });
        }
        if let Err(wait) = live {
            return Some(Waits(if torn { Wait::Line } else { wait }));
        }
        if first_fork.is_some_and(|n| item.n >= n) {
            return Some(Waits(Wait::Fork));
        }
        if item.settled == Settled::Hidden && effect {
            return Some(Counts { live: true });
        }
        None
    }

    /// Whether `item` descends from the line's entry at `top`; `None` = a number between them
    /// is missing.
    fn stands_on(&self, item: &Item, top: u64, line: &Line) -> Option<bool> {
        let mut at = item;
        while at.n > top + 1 {
            at = self.by_id.get(&at.prev).filter(|p| p.chain == item.chain && p.n + 1 == at.n)?;
        }
        Some(line.ids.get(&top) == Some(&at.prev))
    }

    /// Hands out `by`'s day, in the order of each chain: a chain over it waits as it stands.
    fn pace(&self, by: &str, mut items: Vec<&Item>, facts: &Facts, verdicts: &mut HashMap<Hash, Verdict>) {
        let recent = |i: &&&Item| i.by == by && i.began_ms.is_some_and(|ms| ms > facts.now_ms.saturating_sub(DAY_MS));
        // A word costs its writer nothing: somebody else answers for it.
        let used = |ends: bool| self.by_id.values().filter(recent).filter(|i| i.is_end() == ends && i.settled != Settled::ByWord).map(|i| i.cost()).sum::<u32>();
        let owner = facts.owner.as_deref() == Some(by);
        let (mut left, mut ends_left) = (PACE_POSTS_PER_DAY.saturating_sub(used(false)), PACE_ENDS_PER_DAY.saturating_sub(used(true)));
        let mut begun: HashMap<Hash, (i64, bool)> = HashMap::new();
        for item in self.by_id.values().filter(|i| i.by == by && i.settled != Settled::ByWord) {
            if let Some(ms) = item.began_ms {
                let first = begun.entry(item.chain).or_insert((ms, item.is_end()));
                *first = (ms, item.is_end()).min(*first);
            }
        }
        let today = begun.values().filter(|(ms, by_end)| !by_end && *ms > facts.now_ms.saturating_sub(DAY_MS)).count();
        let mut chains_left = PACE_CHAINS_PER_DAY.saturating_sub(u32::try_from(today).unwrap_or(u32::MAX));
        items.sort_by_key(|i| (i.n, i.chain, i.id));
        let mut full: HashSet<Hash> = HashSet::new();
        for item in items {
            let counts = if item.act().is_some() { Verdict::Counts { live: true } } else { Verdict::Passes { live: true } };
            let begins = u32::from(!item.is_end() && !begun.contains_key(&item.chain));
            let budget = if item.is_end() { &mut ends_left } else { &mut left };
            let fits = owner || ((item.is_end() || !full.contains(&item.chain)) && *budget >= item.cost() && chains_left >= begins);
            if fits {
                begun.entry(item.chain).or_insert((facts.now_ms, item.is_end()));
            }
            if fits && !owner {
                *budget -= item.cost();
                chains_left -= begins;
            } else if !fits && !item.is_end() {
                full.insert(item.chain);
            }
            verdicts.insert(item.id, if fits { counts } else { Verdict::Waits(Wait::Pace) });
        }
    }
}

/// Of several `End`s of one chain: the higher rank, then the lower number, then the lower id.
fn best_end<'a>(ends: impl Iterator<Item = (&'a Item, ChainEnd)>, complete: impl Fn(&ChainEnd) -> bool) -> Option<HeldEnd> {
    ends.min_by_key(|(word, end)| (std::cmp::Reverse(word.rank), end.head.n, word.id))
        .map(|(word, end)| HeldEnd { entry: word.id, rank: word.rank, end, complete: complete(&end) })
}

// -- Put backs --

/// What the counting `PutBack`s take out of each entry.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct Returned {
    pub whole: bool,
    pub posts: std::collections::BTreeSet<String>,
}

impl Returned {
    pub(crate) fn has(&self, mid: &str) -> bool {
        self.whole || self.posts.contains(mid)
    }
}

/// By entry, for entries that are here: two put backs add up, and one of a lower rank than the
/// entry's does nothing. Read from what was CARRIED OUT, as everything the eraser is told of.
pub(crate) fn returned(items: &[Item]) -> HashMap<Hash, Returned> {
    let ranks: HashMap<Hash, u8> = items.iter().map(|i| (i.id, i.rank)).collect();
    let mut out: HashMap<Hash, Returned> = HashMap::new();
    for back in items.iter().filter(|i| i.settled.applied()) {
        let Some(Act::PutBack { entry, posts }) = back.act() else { continue };
        if ranks.get(entry).is_none_or(|rank| back.rank < *rank) {
            continue;
        }
        let slot = out.entry(*entry).or_default();
        slot.whole |= posts.is_empty();
        slot.posts.extend(posts.iter().cloned());
    }
    out
}

// -- Profiles --

/// A counting reset and the parts of it no later `AllowProfile` of at least its rank covers.
pub(crate) fn standing_resets(items: &[Item], returned: &HashMap<Hash, Returned>) -> Vec<(Hash, ProfileParts)> {
    let counting = || items.iter().filter(|i| i.settled.applied());
    let allows: Vec<(&Item, &ProfileParts)> = counting().filter_map(|i| if let Some(Act::AllowProfile(p)) = i.act() { Some((i, p)) } else { None }).collect();
    counting()
        .filter_map(|i| if let Some(Act::ResetProfile(p)) = i.act() { Some((i, p)) } else { None })
        .filter(|(i, _)| !returned.get(&i.id).is_some_and(|r| r.whole))
        .filter_map(|(reset, p)| {
            let allowed = allows
                .iter()
                .filter(|(a, allow)| allow.person == p.person && a.rank >= reset.rank && (a.at, a.id) > (reset.at, reset.id))
                .fold(0, |parts, (_, allow)| parts | allow.parts);
            let parts = p.parts & !allowed;
            (parts != 0).then(|| (reset.id, ProfileParts { parts, ..p.clone() }))
        })
        .collect()
}

// -- What is stored, and the heads two devices compare --

/// The entries this device gives up: what stands behind the `End` of its chain, and past the
/// next [`MAX_WAITING_ENTRIES`] in line of one person that do not count, fewer where many who
/// hold no right wait together. `behind` counts what went behind each `End`, all that is left
/// of it.
pub(crate) struct Surplus {
    pub drop: Vec<Hash>,
    pub behind: BTreeMap<Hash, u32>,
}

pub(crate) fn surplus(items: &[Item], judged: &Judged, facts: &Facts) -> Surplus {
    let mut out = Surplus { drop: Vec::new(), behind: BTreeMap::new() };
    let mut waiting: BTreeMap<&str, Vec<(bool, u64, Hash, Hash)>> = BTreeMap::new();
    for item in items {
        let verdict = judged.of(&item.id);
        if verdict.stands() {
            continue;
        }
        // One of at least the `End`'s rank may still prove that `End` void.
        if let Some(held) = judged.ends.get(&item.chain)
            && item.n > held.end.head.n
            && item.rank < held.rank
        {
            out.drop.push(item.id);
            *out.behind.entry(item.chain).or_default() += 1;
            continue;
        }
        if verdict != Verdict::Never && judged.named.get(&item.chain).is_some_and(|n| item.n <= *n) {
            continue;
        }
        waiting.entry(&item.by).or_default().push((verdict == Verdict::Never, item.n, item.chain, item.id));
    }
    // A share each rather than who came first, so every device keeps the same ones.
    let rightless = waiting.keys().filter(|by| !facts.may_kick.contains(**by)).count();
    let share = (MAX_RIGHTLESS_ENTRIES / rightless.max(1)).clamp(1, MAX_WAITING_ENTRIES);
    for (by, mut line) in waiting {
        line.sort_unstable();
        let keep = if facts.may_kick.contains(by) { MAX_WAITING_ENTRIES } else { share };
        out.drop.extend(line.into_iter().skip(keep).map(|(.., id)| id));
    }
    out.drop.sort_unstable();
    out
}

/// Every end of every chain this device holds without a gap from number 1; an ended chain with
/// the `End`'s own head once all of it is here. ONE definition for the digest and for asks,
/// else two devices with equal logs would differ for ever.
pub(crate) fn heads(items: &[Item], judged: &Judged) -> Vec<Head> {
    let log = Log::of(items);
    let mut out = Vec::new();
    for (chain, held) in &judged.ends {
        if held.complete {
            out.push(held.end.head);
        } else if let Some(chain) = log.chains.get(chain) {
            out.extend(log.open_ends(chain, held.end.head.n));
        }
    }
    for chain in log.chains.values().filter(|c| !judged.ends.contains_key(&c.id)) {
        out.extend(log.open_ends(chain, u64::MAX));
    }
    out.sort_unstable();
    out
}

impl Log<'_> {
    fn open_ends(&self, chain: &Chain, last: u64) -> Vec<Head> {
        let mut linked: HashSet<Hash> = HashSet::new();
        let mut named: HashSet<Hash> = HashSet::new();
        for item in chain.items.iter().filter(|i| i.n <= last) {
            if item.n == 1 || linked.contains(&item.prev) {
                linked.insert(item.id);
                named.insert(item.prev);
            }
        }
        chain.items.iter().filter(|i| linked.contains(&i.id) && !named.contains(&i.id)).map(|i| Head { chain: chain.id, n: i.n, hash: i.id }).collect()
    }
}

/// The owner's chains, which alone erase words.
pub(crate) fn owner_heads(items: &[Item], judged: &Judged, owner: Option<&str>) -> Vec<Head> {
    let of: HashMap<Hash, &str> = items.iter().map(|i| (i.chain, i.by.as_str())).collect();
    heads(items, judged).into_iter().filter(|h| owner.is_some() && of.get(&h.chain).copied() == owner).collect()
}

// -- Our own words --

/// How far our own device may vouch for each foreign chain: up to the last entry before the
/// first one that does not count here, all of them held longer than [`SETTLE_MS`].
pub(crate) fn confirmable(items: &[Item], judged: &Judged, own_chains: &HashSet<Hash>, now_ms: i64, speaks_for: impl Fn(&Item) -> bool) -> Vec<Head> {
    let log = Log::of(items);
    let mut out = Vec::new();
    for chain in log.chains.values() {
        if own_chains.contains(&chain.id) || judged.ends.contains_key(&chain.id) || judged.undecided.contains(&chain.id) {
            continue;
        }
        let mut last: Option<&Item> = None;
        loop {
            let (n, prev) = last.map_or((1, NO_HASH), |i| (i.n + 1, i.id));
            let next = chain.items.iter().find(|i| {
                i.n == n && i.prev == prev && !matches!(judged.of(&i.id), Verdict::Waits(_)) && (judged.of(&i.id) != Verdict::Never || against_the_rules(i))
            });
            let Some(next) = next.filter(|i| i.arrived_ms < now_ms.saturating_sub(SETTLE_MS) && speaks_for(i)) else { break };
            last = Some(next);
        }
        if let Some(item) = last {
            out.push(Head { chain: chain.id, n: item.n, hash: item.id });
        }
    }
    out
}

/// The `End` of one chain, and the entries before it that never counted here and must not
/// begin to because of it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct EndPlan {
    pub end: ChainEnd,
    pub waiting: Vec<Hash>,
}

/// Which of a chain's entries an `End` keeps, by when they arrived here.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(crate) struct Keep {
    /// The chain ends before the first entry that came at or after this: a lost device.
    pub until_ms: Option<i64>,
    /// Texts of entries that came at or after this come back.
    pub put_back_since_ms: Option<i64>,
}

/// How to end `chain`: at the last entry that counts here and is to be kept.
pub(crate) fn end_plan(items: &[Item], judged: &Judged, chain: &Hash, keep: Keep) -> EndPlan {
    let log = Log::of(items);
    let none = ChainEnd { head: Head { chain: *chain, n: 0, hash: NO_HASH }, put_back_from: None };
    let empty = EndPlan { end: none, waiting: Vec::new() };
    let Some(held) = log.chains.get(chain) else { return empty };
    let kept = |i: &Item| judged.counts(&i.id) && keep.until_ms.is_none_or(|until| i.arrived_ms < until);
    let Some(last) = held.items.iter().rev().find(|i| kept(i)) else { return empty };
    let line = log.line(chain, last.n, last.id);
    let on: Vec<&&Item> = held.items.iter().filter(|i| line.ids.get(&i.n) == Some(&i.id)).collect();
    let from = keep.put_back_since_ms.and_then(|since| on.iter().filter(|i| i.arrived_ms >= since && judged.counts(&i.id)).map(|i| i.n).min());
    let removes = |i: &Item| i.body.as_ref().is_some_and(|b| !super::removal_seam::Target::of(&b.channel, &b.act).is_empty());
    let waiting = on
        .iter()
        .filter(|i| matches!(judged.of(&i.id), Verdict::Waits(_)) && from.is_none_or(|from| i.n < from) && removes(i))
        .map(|i| i.id)
        .collect();
    EndPlan { end: ChainEnd { head: Head { chain: *chain, n: last.n, hash: last.id }, put_back_from: from }, waiting }
}

/// What an entry becomes on this device once `verdict` is carried out.
pub(crate) fn settle(now: Settled, verdict: Verdict, caught_up: bool) -> Settled {
    use Settled::*;
    match (verdict, now) {
        (Verdict::Counts { .. }, Final) => Final,
        (Verdict::Counts { live: true }, _) if caught_up => Final,
        (Verdict::Counts { live: false }, _) if caught_up => ByWord,
        (Verdict::Counts { .. }, ByWord) => ByWord,
        (Verdict::Counts { .. }, _) => Hidden,
        // By a word alone it is asked again each time, else an end that came first and one
        // that came after it would find different ranks standing in the chain.
        (Verdict::Passes { live: true }, _) => Passed,
        _ => Nothing,
    }
}

#[cfg(test)]
#[path = "removal_judge_tests.rs"]
mod tests;
