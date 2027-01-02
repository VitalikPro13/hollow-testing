//! Two logs brought together over asks and pages, without a network.

use super::super::removal_log::tests::bench::*;
use super::super::removal_wire::NoBody;
use super::super::removal_write::Wish;
use super::*;

fn raid(from: i64) -> Wish {
    Wish::RemovePerson { person: id(ALEX), from: Some(from), reason: why() }
}

fn peer(who: u8) -> Peer {
    Peer { device: id(who + 100), master: id(who) }
}

/// What one ask moved: pages and entries on the way.
#[derive(Debug, Default)]
struct Traffic {
    pages: usize,
    entries: usize,
}

/// Runs the open ask of `asker` against `holder` to its end.
fn run(asks: &mut LogAsks, asker: &Node, holder: &Node, first: Option<(String, HavenMessage)>, sight: &Sight) -> Traffic {
    let (mut seen, mut next) = (Traffic::default(), first);
    while let Some((device, HavenMessage::RemovalAsk { nonce, heads, line, want, .. })) = next {
        assert_eq!(device, holder.keys.device.peer_id());
        assert!(seen.pages < 100, "the ask never ends");
        let asked = Asked::read(&heads, line.as_ref(), &want).unwrap();
        let json = serde_json::to_string(&answer(&holder.store, SERVER, nonce, &asked, sight).unwrap()).unwrap();
        let HavenMessage::RemovalPage { nonce: back, entries, heads, line, more, .. } = serde_json::from_str(&json).unwrap() else { panic!() };
        assert!(!asks.take_answer(SERVER, &device, back ^ 1) && !asks.take_answer(SERVER, "other", back));
        assert!(asks.take_answer(SERVER, &device, back) && !asks.take_answer(SERVER, &device, back), "one page an ask");
        let page = Page::read(&entries.kept, entries.odd, &heads, line.as_ref(), more).unwrap();
        (seen.pages, seen.entries) = (seen.pages + 1, seen.entries + entries.kept.len());
        let taken = asker.take(&entries.kept);
        next = asks.landed(SERVER, &asker.log(), &page, &taken, Instant::now());
    }
    seen
}

/// A connection on which `holder` answers.
fn catch_up(asker: &Node, holder: &Node, sight: &Sight) -> (LogAsks, Traffic) {
    holder.store.set_removal_unsent(SERVER, &[]).unwrap();
    let mut asks = LogAsks::default();
    asks.connected(SERVER);
    let (who, now) = (Peer { device: holder.keys.device.peer_id(), master: holder.keys.master.peer_id() }, Instant::now());
    asks.heard_digest(SERVER, &who, Some(&holder.log().digest), &asker.log().digest, now);
    let first = asks.next(SERVER, &asker.log(), &[who], 1, now);
    let seen = run(&mut asks, asker, holder, first, sight);
    (asks, seen)
}

#[test]
fn a_page_brings_what_the_heads_lack() {
    let (mia, ben) = (Node::new(MIA, 0), Node::new(BEN, 0));
    ben.take(&mia.write(&raid(NOW - 1)));
    (2..8).for_each(|n| drop(mia.write(&raid(NOW - n))));
    let (asks, seen) = catch_up(&ben, &mia, &everything());
    assert_eq!((seen.entries, seen.pages), (6, 1), "only what it lacks");
    assert!(ben.log().digest == mia.log().digest && asks.caught_up(SERVER, 1));
    // Equal logs: an answer without an ask.
    let (asks, seen) = catch_up(&ben, &mia, &everything());
    assert!(seen.pages == 0 && asks.caught_up(SERVER, 1));
}

#[test]
fn nothing_that_never_left_is_handed_out() {
    let mia = Node::new(MIA, 0);
    mia.write(&raid(NOW - 1));
    let HavenMessage::RemovalPage { entries, heads, .. } = answer(&mia.store, SERVER, 1, &Asked::default(), &everything()).unwrap() else { panic!() };
    assert!(entries.is_empty() && heads.is_empty());
}

/// Two silent members, and the one who comes later: the log arrives.
#[test]
fn a_silent_member_is_replaced_and_one_without_a_log_never_asked() {
    let (mia, ben) = (Node::new(MIA, 0), Node::new(BEN, 0));
    mia.write(&raid(NOW - 1));
    let (digest, log) = (mia.log().digest.clone(), ben.log());
    let mut asks = LogAsks::default();
    asks.connected(SERVER);
    let t0 = Instant::now();
    let (old, ada, olga) = (peer(ALEX), peer(ADA), peer(OLGA));
    asks.heard_digest(SERVER, &old, None, &log.digest, t0);
    assert!(asks.next(SERVER, &log, &[old.clone()], 5, t0).is_none(), "an older build has no log");
    for p in [&ada, &olga] {
        asks.heard_digest(SERVER, p, Some(&digest), &log.digest, t0);
    }
    let online = [old, ada.clone(), olga.clone()];
    let first = asks.next(SERVER, &log, &online, 5, t0).unwrap().0;
    assert!(asks.next(SERVER, &log, &online, 5, t0 + SILENT_AFTER / 2).is_none(), "one at a time");
    let second = asks.next(SERVER, &log, &online, 5, t0 + SILENT_AFTER).unwrap().0;
    assert_ne!(first, second);
    assert!(asks.next(SERVER, &log, &online, 5, t0 + SILENT_AFTER * 2).is_none(), "both silent");
    assert!(!asks.caught_up(SERVER, 5));
    let late = peer(MIA);
    asks.heard_digest(SERVER, &late, Some(&digest), &log.digest, t0);
    let ask = asks.next(SERVER, &log, &[late], 5, t0 + SILENT_AFTER * 2);
    run(&mut asks, &ben, &{ mia.store.set_removal_unsent(SERVER, &[]).unwrap(); mia }, ask, &everything());
    assert_eq!(ben.count(), 1);
    assert!(!asks.caught_up(SERVER, 5) && asks.caught_up(SERVER, 1), "two members of a larger server");
}

/// A page that could not be read at all frees the ask for the next member at once.
#[test]
fn an_unreadable_answer_ends_the_ask() {
    let ben = Node::new(BEN, 0);
    let (log, t0, online) = (ben.log(), Instant::now(), [peer(ADA), peer(OLGA)]);
    let mut asks = LogAsks::default();
    asks.connected(SERVER);
    online.iter().for_each(|p| asks.heard_digest(SERVER, p, Some("other"), &log.digest, t0));
    let (first, HavenMessage::RemovalAsk { nonce, .. }) = asks.next(SERVER, &log, &online, 5, t0).unwrap() else { panic!() };
    assert!(asks.take_answer(SERVER, &first, nonce));
    assert!(asks.next(SERVER, &log, &online, 5, t0 + SILENT_AFTER).is_none(), "its page is being checked");
    asks.give_up(SERVER);
    assert_ne!(asks.next(SERVER, &log, &online, 5, t0).unwrap().0, first);
}

/// A differing digest opens an ask, at most every ten minutes a device.
#[test]
fn a_differing_digest_asks_once_in_ten_minutes() {
    let ben = Node::new(BEN, 0);
    let (log, t0, ada) = (ben.log(), Instant::now(), peer(ADA));
    let mut asks = LogAsks::default();
    asks.connected(SERVER);
    for who in [ADA, OLGA] {
        asks.heard_digest(SERVER, &peer(who), Some(&log.digest), &log.digest, t0);
    }
    let online = [ada.clone()];
    assert!(asks.caught_up(SERVER, 5) && asks.next(SERVER, &log, &online, 5, t0).is_none());
    asks.heard_digest(SERVER, &ada, Some("other"), &log.digest, t0);
    assert!(asks.next(SERVER, &log, &online, 5, t0).is_some());
    let soon = t0 + SILENT_AFTER;
    asks.heard_digest(SERVER, &ada, Some("other"), &log.digest, soon);
    assert!(asks.next(SERVER, &log, &online, 5, soon).is_none());
    let later = t0 + DIFFERS_GAP;
    asks.heard_digest(SERVER, &ada, Some("other"), &log.digest, later);
    assert!(asks.next(SERVER, &log, &online, 5, later).is_some());
}

/// One chain refused here would come first on every page; the other arrives whole, and no
/// page is spent on the refused one again.
#[test]
fn a_chain_refused_here_ends_no_ask() {
    for (refused, good) in [(250, 9), (150, 120)] {
        let (mut ahead, mia, ben, mut holder) = (Node::new(ADA, 0), Node::new(MIA, 0), Node::new(BEN, 0), Node::new(OLGA, 0));
        ahead.facts.now_ms = NOW + 3_600_000;
        holder.facts = ahead.facts.clone();
        holder.take(&(0..refused).flat_map(|_| ahead.write(&raid(NOW))).collect::<Vec<_>>());
        holder.take(&(0..good).flat_map(|_| mia.write(&raid(NOW - 1))).collect::<Vec<_>>());
        let (_, seen) = catch_up(&ben, &holder, &everything());
        assert_eq!(ben.log().items.iter().filter(|i| i.by == id(MIA)).count(), good);
        assert!(ben.log().items.iter().all(|i| i.by == id(MIA)) && seen.pages == 2, "{seen:?}");
    }
}

/// Chains of who can vouch come first, whatever their ids.
#[test]
fn a_page_begins_with_who_can_vouch() {
    let (holder, mia) = (Node::new(OLGA, 0), Node::new(MIA, 0));
    holder.take(&mia.write(&raid(NOW - 1)));
    let low = mia.rows()[0].chain.clone();
    let after = (0..40).map(|_| Node::new(ADA, 0)).find_map(|ada| {
        let entry = ada.write(&raid(NOW - 1));
        (ada.rows()[0].chain > low).then_some(entry)
    });
    holder.take(&after.expect("a chain that sorts behind hers"));
    let HavenMessage::RemovalPage { entries, .. } = answer(&holder.store, SERVER, 1, &Asked::default(), &everything()).unwrap() else { panic!() };
    let by: Vec<String> = entries.kept.iter().map(|e| removal_log::peek_head(e).unwrap().by).collect();
    assert_eq!(by, [id(ADA), id(MIA)]);
}

/// A new member, a demoted moderator's chain longer than what may wait, and one word at its
/// end: one connection brings all of it.
#[test]
fn a_joiner_gets_a_long_chain_somebody_vouched_for() {
    let (mut mia, mut ada, mut joiner) = (Node::new(MIA, 0), Node::new(ADA, 0), Node::new(BEN, 0));
    let m = post(&mia, ALEX, 1, &plain("a"));
    for day in 0..2 {
        (mia.facts.now_ms, ada.facts.now_ms) = (NOW + day * 2 * DAY, NOW + day * 2 * DAY);
        ada.take(&(0..160).flat_map(|_| mia.remove(&[&m])).collect::<Vec<_>>());
    }
    ada.facts.now_ms = NOW + 4 * DAY;
    ada.settle();
    assert_eq!(ada.write(&Wish::Confirm).len(), 1);
    joiner.facts.now_ms = ada.facts.now_ms;
    joiner.facts.may_kick.remove(&id(MIA));
    joiner.facts.ranks.insert(id(MIA), 0);
    catch_up(&joiner, &ada, &everything());
    assert_eq!(joiner.count(), 321);
    assert_eq!(joiner.log().digest, ada.log().digest);
}

/// Equal number, another entry: both sides find the fork by the hashes of the line.
#[test]
fn two_sides_find_a_fork() {
    let (mia, twin) = (Node::new(MIA, 0), Node::new(MIA, 0));
    (0..3).for_each(|n| drop(mia.write(&raid(NOW - n))));
    twin.take(&mia.all());
    twin.store.set_removal_own_chain(SERVER, Some(&mia.rows()[0].chain)).unwrap();
    (10..12).for_each(|n| drop(mia.write(&raid(NOW - n))));
    (20..22).for_each(|n| drop(twin.write(&raid(NOW - n))));
    let (ben, ada) = (Node::new(BEN, 0), Node::new(ADA, 0));
    ben.take(&mia.all());
    ada.take(&twin.all());
    catch_up(&ben, &ada, &everything());
    catch_up(&ada, &ben, &everything());
    assert_eq!((ben.log().items.len(), ada.log().items.len()), (7, 7));
    assert_eq!(ben.log().digest, ada.log().digest);
    assert_eq!(ben.log().heads.len(), 2, "each end of the fork");
    // Who asks for the line gets its hashes from a number on.
    let chain = twin.log().items[0].chain;
    let asked = Asked { line: Some((chain, 4)), ..Asked::default() };
    let HavenMessage::RemovalPage { line: Some(line), .. } = answer(&twin.store, SERVER, 1, &asked, &everything()).unwrap() else { panic!() };
    let own: Vec<String> = twin.log().items.iter().filter(|i| i.n >= 4).map(|i| hex::encode(i.id)).collect();
    assert_eq!((line.from, line.hashes), (4, own));
}

/// Who may not see the channel gets the head; who may gets the body from the third he asks.
#[test]
fn a_missing_body_says_why_and_is_asked_of_another() {
    let mia = Node::new(MIA, 0);
    let m = post(&mia, ALEX, 1, &plain("a"));
    mia.remove(&[&m]);
    let (mut blind, ben) = (Node::new(ADA, 0), Node::new(BEN, 0));
    blind.sees = false;
    // The holder sees it and judges that Ben cannot.
    let (mut asks, _) = catch_up(&ben, &mia, &Sight::all_of([]));
    assert!(ben.rows()[0].body.is_none() && ben.count() == 0);
    let want = |asks: &mut LogAsks, who: u8| {
        asks.heard_digest(SERVER, &peer(who), Some("x"), "y", Instant::now());
        match asks.next(SERVER, &ben.log(), &[peer(who)], 5, Instant::now()).unwrap().1 {
            HavenMessage::RemovalAsk { want, .. } => want.len(),
            _ => panic!(),
        }
    };
    assert_eq!(want(&mut asks, OLGA), 0, "hidden ends the search");
    asks.access_changed(SERVER);
    asks.connected(SERVER);
    assert_eq!(want(&mut asks, OLGA), 1, "until our own access changes");

    let fresh = Node::new(BEN, 1);
    catch_up(&blind, &mia, &Sight::all_of([]));
    let (mut asks, _) = catch_up(&fresh, &blind, &everything());
    assert!(fresh.rows()[0].body.is_none());
    mia.store.set_removal_unsent(SERVER, &[]).unwrap();
    asks.connected(SERVER);
    asks.heard_digest(SERVER, &peer(ADA), Some("x"), "y", Instant::now());
    asks.heard_digest(SERVER, &peer(MIA), Some("x"), "y", Instant::now());
    let again = asks.next(SERVER, &fresh.log(), &[peer(MIA)], 5, Instant::now());
    run(&mut asks, &fresh, &mia, again, &everything());
    assert_eq!(fresh.count(), 1, "the one who holds it gave it");
}

#[test]
fn who_cannot_see_the_channel_gets_the_head_alone() {
    let mia = Node::new(MIA, 0);
    let m = post(&mia, ALEX, 1, &plain("a"));
    mia.remove(&[&m]);
    let row = mia.rows().remove(0);
    let mut outsider = Node::new(BEN, 0);
    outsider.sees = false;
    outsider.take(&mia.all());
    assert!(outsider.rows()[0].body.is_none() && outsider.rows()[0].posts.is_none(), "also when somebody handed out the whole");
    let (whole, head) = (wire_of(&row, &mia.log(), &everything()), wire_of(&row, &mia.log(), &Sight::all_of(["random"])));
    assert!(whole.body.is_some() && !whole.posts.is_empty());
    assert!(head.body.is_none() && head.posts.is_empty() && head.no_body == Some(NoBody::Hidden));
    // A deleted channel: staff alone.
    let gone = |staff| Sight { channels: HashSet::new(), known: HashSet::new(), staff };
    assert!(gone(true).sees(CHANNEL) && !gone(false).sees(CHANNEL) && gone(false).sees(""));
}

/// Names of up to a kilobyte never keep a removal out of the relay's ring.
#[test]
fn a_live_envelope_drops_names_then_splits() {
    let mia = Node::new(MIA, 0);
    let m = post_at(&mia, ALEX, 1, NOW - 1000, &plain("look"), Some(&picture("photo")));
    let small = mia.remove(&[&m]).remove(0);
    let one = envelopes(SERVER, None, &[small.clone(), small.clone()]);
    assert!(matches!(&one[..], [MessageEnvelope::RemovalEntries { entries, .. }] if entries.kept.len() == 2 && entries.kept[0].posts[0].beside.is_some()), "one frame for what was written at once");
    let size = serde_json::to_string(&small).unwrap().len();
    let many = vec![small; LIVE_ENVELOPE_BYTES / size + 20];
    let packs = envelopes(SERVER, Some(CHANNEL), &many);
    let mut entries = 0;
    for pack in &packs {
        assert!(serde_json::to_string(pack).unwrap().len() <= LIVE_ENVELOPE_BYTES);
        let MessageEnvelope::RemovalEntries { entries: e, cid, .. } = pack else { panic!() };
        assert!(cid.as_deref() == Some(CHANNEL) && e.kept.iter().all(|e| e.posts[0].beside.is_none()));
        entries += e.kept.len();
    }
    assert!(entries == many.len());
    // And a member asks for the name by id.
    let ben = Node::new(BEN, 0);
    let MessageEnvelope::RemovalEntries { entries, .. } = &packs[0] else { panic!() };
    let taken = ben.take(&entries.kept);
    let lacks = lacks_names(&ben.log(), &ben.store, &taken.new);
    assert_eq!(lacks, taken.new);
    let (mut asks, _) = catch_up(&ben, &mia, &everything());
    asks.want(SERVER, lacks);
    asks.heard_digest(SERVER, &peer(MIA), Some("x"), "y", Instant::now() + DIFFERS_GAP);
    let ask = asks.next(SERVER, &ben.log(), &[peer(MIA)], 1, Instant::now() + DIFFERS_GAP);
    run(&mut asks, &ben, &mia, ask, &everything());
    assert!(lacks_names(&ben.log(), &ben.store, &taken.new).is_empty());
}

#[test]
fn an_odd_head_refuses_the_ask_and_the_page() {
    let odd = [WireHead { chain: "zz".into(), n: 1, hash: "00".repeat(32) }];
    assert!(Asked::read(&odd, None, &[]).is_none() && Asked::read(&[], None, &["x".into()]).is_none());
    assert!(Asked::read(&[], Some(&LineAsk { chain: "x".into(), from: 1 }), &[]).is_none());
    assert!(Asked::read(&[], None, &vec!["00".repeat(32); MAX_WANTED + 1]).is_none());
    assert!(Page::read(&[], 0, &odd, None, false).is_none());
    assert!(Page::read(&[], 0, &[], Some(&Line { chain: String::new(), from: 1, hashes: vec!["x".into()] }), false).is_none());
}

#[test]
fn a_device_gets_so_many_pages_a_minute() {
    let (mut served, t0) = (Served::default(), Instant::now());
    assert!((0..SERVED_PER_MINUTE).all(|_| served.allows("a", t0)) && !served.allows("a", t0));
    assert!(served.allows("b", t0) && served.allows("a", t0 + Duration::from_secs(60)));
}
