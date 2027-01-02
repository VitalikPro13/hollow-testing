//! Staff's orders to storage boxes, and how a box hears of them: what is made from which fact,
//! who carries it, and what a letter of somebody else may and may not do. The boxes are the real
//! program.

use super::super::node_offer;
use super::super::node_orders::facts::{self, Want};
use super::super::node_orders::{self, staff_of, Took as Letter};
use super::super::pool_wire::{Order, OrderBody};
use super::*;
use crate::storage::messages::server_boxes::{OrderKnown, OrderRow, MAX_ORDERS};

const DAY: i64 = 24 * HOUR;

fn kp(seed: u8) -> NativeKeypair {
    NativeKeypair::from_secret_bytes(&[seed; 32])
}

impl Net {
    fn scope(&self) -> String {
        pool_wire::server_scope(&self.sid).unwrap()
    }

    /// A letter under the newest lock, signed by the first device of `who`.
    fn letter(&self, who: usize, at_ms: i64, body: OrderBody) -> Order {
        Order::sign(&NativeKeypair::from_secret_bytes(&self.lock.change), &self.ids[who].d[0], None, &self.scope(), self.lock.link.n, at_ms, body).unwrap()
    }

    fn void_dev(&self, who: usize, dev: usize, cut: i64) -> OrderBody {
        OrderBody::VoidDev { dev: self.ids[who].dev(dev), who: pool_wire::who(&self.sid, &self.ids[who].master()).unwrap(), cut }
    }

    fn take_letter(&self, at: usize, o: &Order) -> Letter {
        let p = &self.phones[at];
        node_orders::take(&p.store, &p.states[&self.sid], &self.sid, &o.encode(), now()).unwrap()
    }

    fn hears_letter(&self, at: usize, o: &Order) {
        let p = &self.phones[at];
        facts::hear(&p.store, &p.states[&self.sid], &self.sid, o, true, now()).unwrap();
    }

    /// What phone `at` wants of the boxes `later` ms from now, if a member finished a sync with
    /// it at `synced`.
    fn wants(&self, at: usize, later: i64, synced: i64) -> Vec<Want> {
        let p = &self.phones[at];
        let hand = server_nodes::hand(&p.id()).expect("the phone ticked once");
        let mut s = staff_of(&hand, &p.store, &p.states[&self.sid], &self.sid, now() + later, 0).expect("staff with the key");
        s.synced_ms = synced;
        facts::derive(&s, &mut HashMap::new()).unwrap().orders
    }

    fn kinds(&self, at: usize) -> Vec<String> {
        self.wants(at, 0, 0).iter().map(|w| told_of(&w.order)).collect()
    }

    fn kick(&mut self, who: usize) {
        self.state.author_checked(CrdtPayload::MemberRemoved { peer_id: self.ids[who].master(), seen: None }).unwrap();
    }
}

fn told_of(o: &Order) -> String {
    match o.read().unwrap() {
        OrderBody::VoidWho { ln, .. } => format!("void who {ln}"),
        OrderBody::VoidDev { .. } => "void dev".into(),
        OrderBody::Min { ln } => format!("min {ln}"),
        OrderBody::RestoreDev { .. } => "restore dev".into(),
        _ => "slots".into(),
    }
}

// ── what is made from which fact ────────────────────────────────────────────

/// A kick is ordered once the lock moved past it, the same by every staff device, and later
/// moves of the lock change nothing about it.
#[tokio::test]
#[allow(clippy::await_holding_lock)]
async fn sn_c12_order_a_kick_ends_his_passes_once() {
    let mut n = Net::new(4, 2);
    n.tick().await;
    assert!(n.kinds(OWNER).is_empty() && n.kinds(MODERATOR).is_empty(), "nobody is gone");
    n.kick(BEN);
    n.all_hear();
    assert!(n.kinds(OWNER).is_empty(), "the lock has not moved: his passes are under the newest");
    n.move_lock();
    n.all_hear();
    let (a, b) = (n.wants(OWNER, 0, 0), n.wants(MODERATOR, 0, 0));
    assert_eq!((told_of(&a[0].order), a.len(), b.len()), ("void who 2".into(), 1, 1));
    assert_eq!(a[0].id, b[0].id);
    n.move_lock();
    n.all_hear();
    let later = n.wants(OWNER, 0, 0);
    assert_eq!((later.len(), &later[0].id, later[0].order.ln), (1, &a[0].id, 3), "the same order under the newest key");
    assert!(n.wants(OWNER, 92 * DAY, 0).is_empty(), "his last pass is over");
}

/// Who lost staff rank keeps the key until the lock moved without him; then everybody's older
/// passes end, once. A grant that turns up later for him opens it again.
#[tokio::test]
#[allow(clippy::await_holding_lock)]
async fn sn_c12_order_a_lost_rank_ends_older_passes() {
    let mut n = Net::new(4, 1);
    n.tick().await;
    assert!(n.kinds(OWNER).is_empty());
    n.role(MODERATOR, MemberRole::Member);
    n.all_hear();
    assert!(n.kinds(OWNER).is_empty(), "the newest lock still has a grant for him");
    n.staff.retain(|w| *w != MODERATOR);
    n.move_lock();
    n.all_hear();
    assert_eq!(n.kinds(OWNER), ["min 2"]);
    n.move_lock();
    n.all_hear();
    assert_eq!(n.kinds(OWNER), ["min 2"], "a kick makes no new one");

    n.staff.push(MODERATOR);
    n.move_lock();
    n.all_hear();
    assert_eq!(n.kinds(OWNER), ["min 2"], "he has the key of lock 4");
    n.staff.retain(|w| *w != MODERATOR);
    n.move_lock();
    n.all_hear();
    assert_eq!(n.kinds(OWNER), ["min 5"]);
}

/// A staff device that was away takes the `min` another one made, if it ends what it has to. One
/// it cannot check, and one made before the loss, do not count.
#[tokio::test]
#[allow(clippy::await_holding_lock)]
async fn sn_c12_order_a_min_of_another_is_as_good() {
    let mut n = Net::new(4, 1);
    n.tick().await;
    assert!(n.kinds(OWNER).is_empty());
    let early = n.letter(MODERATOR, 0, OrderBody::Min { ln: 1 });
    n.role(MODERATOR, MemberRole::Member);
    n.staff.retain(|w| *w != MODERATOR);
    n.move_lock();
    let good = n.letter(OWNER, 0, OrderBody::Min { ln: 2 });
    n.move_lock();
    n.all_hear();
    n.hears_letter(OWNER, &early);
    let p = &n.phones[OWNER];
    let s = |checked: bool| facts::hear(&p.store, &p.states[&n.sid], &n.sid, &good, checked, now()).unwrap();
    s(false);
    assert!(!p.store.box_numbers(&n.sid).unwrap().values().any(|(ln, _)| *ln == 2), "unchecked");
    s(true);
    assert_eq!(n.kinds(OWNER), ["min 2"]);
}

/// A removed device is ordered at once, and what was gone when this device began is nobody's loss.
#[tokio::test]
#[allow(clippy::await_holding_lock)]
async fn sn_c12_order_a_removed_device() {
    let mut n = Net::new(4, 2);
    n.remove_device(BEN, 1, 0);
    n.hears_roster(OWNER, BEN);
    n.tick().await;
    assert!(n.kinds(OWNER).is_empty() && n.kinds(MODERATOR).is_empty(), "gone before");
    n.remove_device(ANN, 1, 0);
    n.hears_roster(OWNER, ANN);
    let first = n.wants(OWNER, 0, 0);
    assert_eq!(told_of(&first[0].order), "void dev");
    assert!(n.kinds(MODERATOR).is_empty(), "he has not heard of it");
    // Another run of the app, and the same order.
    server_nodes::reset_for_test();
    n.reads_lock(OWNER);
    n.reads_lock(MODERATOR);
    n.tick().await;
    assert_eq!(n.wants(OWNER, 1_000, 0)[0].id, first[0].id);
    // The one behind hears the letter first and the roster after it: he says the same.
    n.hears_letter(MODERATOR, &first[0].order);
    assert!(n.wants(MODERATOR, 2 * HOUR, now() + HOUR).is_empty(), "never lifted because his roster still counts it");
    n.hears_roster(MODERATOR, ANN);
    assert_eq!(n.wants(MODERATOR, 0, 0)[0].id, first[0].id);
}

/// Somebody lifts what the facts close: it is closed again with a later date, but only after a
/// sync with a member or an hour alone, and not for ever.
#[tokio::test]
#[allow(clippy::await_holding_lock)]
async fn sn_c12_order_a_false_restore_is_answered() {
    let mut n = Net::new(4, 2);
    n.tick().await;
    n.kinds(OWNER);
    n.remove_device(ANN, 1, 0);
    n.hears_roster(OWNER, ANN);
    let first = n.wants(OWNER, 0, 0).remove(0);
    let lift = |at: i64| n.letter(MODERATOR, at, OrderBody::RestoreDev { dev: n.ids[ANN].dev(1) });
    let mut at = first.order.at_ms + 1;
    n.hears_letter(OWNER, &lift(at));
    assert!(n.kinds(OWNER).is_empty(), "it may be the one that is behind");
    // Alone it says so once, however often the other one answers.
    let again = n.wants(OWNER, HOUR, 0).remove(0);
    assert!(again.order.at_ms > at && again.id != first.id);
    at = again.order.at_ms + 1;
    // That date lies an hour ahead here, as the clock was moved.
    let p = &n.phones[OWNER];
    facts::hear(&p.store, &p.states[&n.sid], &n.sid, &lift(at), true, now() + 2 * HOUR).unwrap();
    assert!(n.wants(OWNER, 9 * HOUR, 0).is_empty());
    let mut said = 0;
    for turn in 1..9 {
        let clock = 10 * turn * HOUR;
        let Some(w) = n.wants(OWNER, clock, now() + clock).pop() else { break };
        said += 1;
        facts::hear(&p.store, &p.states[&n.sid], &n.sid, &lift(w.order.at_ms + 1), true, now() + clock + HOUR).unwrap();
    }
    assert_eq!(said, 3, "four times in all with one roster");
}

/// A void of a device that is back by a later recovery is lifted; any other void of a device
/// that counts is shown to owner and admins, who can undo it.
#[tokio::test]
#[allow(clippy::await_holding_lock)]
async fn sn_c12_order_a_void_nobody_can_explain() {
    let mut n = Net::new(4, 2);
    n.tick().await;
    n.kinds(OWNER);
    let (sid, soon) = (n.sid.clone(), now() + 1_000);
    let base = n.ids[ANN].at;
    n.hears_letter(OWNER, &n.letter(MODERATOR, soon, n.void_dev(ANN, 0, base - 1)));
    assert!(n.kinds(OWNER).is_empty(), "not before a sync");
    assert_eq!(n.wants(OWNER, HOUR, now() + HOUR).iter().map(|w| told_of(&w.order)).collect::<Vec<_>>(), ["restore dev"]);

    n.hears_letter(OWNER, &n.letter(MODERATOR, soon, n.void_dev(BEN, 0, base + DAY)));
    assert_eq!(n.wants(OWNER, 2 * HOUR, now() + HOUR).len(), 1, "Ann's alone");
    let p = &n.phones[OWNER];
    let list = |at: i64, synced: i64| facts::unexplained(&p.store, &p.states[&sid], at, synced).unwrap();
    assert!(list(now(), 0).is_empty(), "a member is asked first");
    let found = list(now() + HOUR, 0);
    assert_eq!((found.len(), &found[0].person, &found[0].by, found[0].by_owner), (1, &n.ids[BEN].master(), &n.ids[MODERATOR].dev(0), false));
    assert_eq!(found[0].by_person.as_ref(), Some(&n.ids[MODERATOR].master()));

    let undo = |me: &str| facts::undo(&p.store, &p.states[&sid], me, &n.ids[BEN].dev(0), now() + 2_000);
    assert_eq!(undo(&n.ids[MODERATOR].master()), Err("not_allowed"));
    assert_eq!(undo(&p.master), Ok(()));
    assert_eq!(n.wants(OWNER, HOUR, 0).len(), 2);
    assert!(list(now() + HOUR, 0).is_empty());
}

/// What carries the owner's signature only the owner lifts, with his own.
#[tokio::test]
#[allow(clippy::await_holding_lock)]
async fn sn_c12_order_of_a_stolen_owner_phone() {
    let mut n = Net::new(4, 2);
    n.tick().await;
    n.kinds(OWNER);
    let (owner, at) = (&n.ids[OWNER], now());
    let change = NativeKeypair::from_secret_bytes(&n.lock.change);
    let o = Order::sign(&change, &owner.d[1], Some(&owner.m), &n.scope(), 1, at, n.void_dev(BEN, 0, 0)).unwrap();
    assert_eq!(n.take_letter(OWNER, &o), Letter::Stored);
    n.hears_letter(OWNER, &o);
    assert!(n.wants(OWNER, HOUR, now() + HOUR).is_empty(), "never by itself");
    let p = &n.phones[OWNER];
    assert!(facts::unexplained(&p.store, &p.states[&n.sid], now() + HOUR, 0).unwrap()[0].by_owner);
    facts::undo(&p.store, &p.states[&n.sid], &p.master, &n.ids[BEN].dev(0), now() + 1).unwrap();
    assert!(n.wants(OWNER, HOUR, 0)[0].order.o.is_some());

    n.remove_device(OWNER, 1, 0);
    n.hears_roster(MODERATOR, OWNER);
    assert_eq!(n.take_letter(MODERATOR, &o), Letter::No("the owner's device"));
}

/// More than a crowd that is gone, and more devices of one person than a few, end with one
/// letter, and linking and removing devices ends nobody else's passes.
#[tokio::test]
#[allow(clippy::await_holding_lock)]
async fn sn_c12_order_a_crowd_costs_one_letter() {
    let mut n = Net::new(4, 1);
    n.tick().await;
    n.kinds(OWNER);
    for i in 0..=facts::DEVICES_A_PERSON as u8 {
        let store = &n.phones[OWNER].store;
        store.removed_seen_add(&n.sid, &n.ids[ANN].master(), &kp(200 + i).peer_id(), now()).unwrap();
        store.removed_seen_under(&n.sid, &n.ids[ANN].master(), &kp(200 + i).peer_id(), 1).unwrap();
    }
    assert_eq!(n.kinds(OWNER), vec!["void dev"; facts::DEVICES_A_PERSON]);
    n.move_lock();
    n.all_hear();
    assert_eq!(n.kinds(OWNER), ["void who 2"]);

    let span = n.state.member_record[&n.ids[BEN].master()].last().unwrap().clone();
    for i in 0..=facts::CROWD {
        let gone = crate::crdt::server_state::MemberSpan { until_ms: (now() - 1_000 + i as i64) as u64, ..span.clone() };
        let mut seed = [7; 32];
        seed[0] = i as u8;
        seed[1] = (i >> 8) as u8;
        n.state.member_record.insert(NativeKeypair::from_secret_bytes(&seed).peer_id(), vec![gone]);
    }
    n.all_hear();
    assert_eq!(n.kinds(OWNER), ["min 2", "void who 2"]);
}

// ── letters of others ───────────────────────────────────────────────────────

#[tokio::test]
#[allow(clippy::await_holding_lock)]
async fn sn_c12_order_every_letter_is_judged() {
    let mut n = Net::new(4, 4);
    let min = |ln| OrderBody::Min { ln };
    let good = n.letter(MODERATOR, 0, min(1));
    assert_eq!((n.take_letter(BEN, &good), n.take_letter(BEN, &good)), (Letter::Stored, Letter::Known));
    let known = |n: &Net, o: &Order| {
        let change = hex::encode(pool_wire::change_key(&n.lock.link.change).unwrap());
        n.phones[BEN].store.node_order_known(&n.sid, &hex::encode(o.id(&n.scope())), &change).unwrap()
    };
    assert_eq!(known(&n, &good), Some(OrderKnown::Checked));

    let (scope, t) = (n.scope(), now());
    let change = NativeKeypair::from_secret_bytes(&n.lock.change);
    let sign = |change: &NativeKeypair, dev: &NativeKeypair, scope: &str, at: i64, body: OrderBody| Order::sign(change, dev, None, scope, 1, at, body).unwrap();
    let (staff, other) = (&n.ids[MODERATOR].d[0], pool_wire::server_scope(&"ab".repeat(20)).unwrap());
    let dev = || n.void_dev(ANN, 1, 0);
    for (o, why) in [
        (sign(&kp(99), staff, &scope, t, dev()), "signature"),
        (sign(&change, staff, &other, t, dev()), "signature"),
        (Order { dev: n.ids[OWNER].dev(0), ..sign(&change, staff, &scope, t, dev()) }, "signature"),
        (sign(&change, staff, &scope, t + 11 * MIN, dev()), "date"),
        (sign(&change, staff, &scope, t - 93 * DAY, dev()), "date"),
        (sign(&change, staff, &scope, 0, min(2)), "lock ahead"),
    ] {
        assert_eq!(n.take_letter(BEN, &o), Letter::No(why));
    }
    // With the key, by a device nobody knows: kept, and the first to go.
    let stray = sign(&change, &kp(98), &scope, t, dev());
    assert_eq!((n.take_letter(BEN, &stray), known(&n, &stray)), (Letter::Stored, Some(OrderKnown::Stray)));
    // Of a later version: kept and passed on, and no order anybody has to explain.
    let mut later = Order { kind: "card".into(), body: "{}".into(), ..sign(&change, staff, &scope, t, dev()) };
    (later.c, later.d) = (change.sign(&later.bytes(&scope)), staff.sign(&later.bytes(&scope)));
    assert_eq!(n.take_letter(BEN, &later), Letter::Stored);
    n.hears_letter(BEN, &later);
    assert!(n.phones[BEN].store.device_orders(&n.sid).unwrap().is_empty());

    n.move_lock();
    let next = n.letter(MODERATOR, 0, min(2));
    assert_eq!(n.take_letter(BEN, &next), Letter::Early);
    n.all_hear();
    assert_eq!((n.take_letter(BEN, &next), n.take_letter(BEN, &stray)), (Letter::Stored, Letter::No("old lock")));
}

/// A letter that is here before the lock it was signed under waits for it.
#[tokio::test]
#[allow(clippy::await_holding_lock)]
async fn sn_c12_order_an_early_letter_waits_for_its_lock() {
    let mut n = Net::new(4, 4);
    n.take(BEN, &n.lists(ANN, 1));
    n.tick().await;
    n.move_lock();
    let o = n.letter(MODERATOR, 0, OrderBody::Min { ln: 2 });
    let msg = node_orders::messages(&n.sid, Vec::new(), vec![o.encode()]).remove(0);
    server_nodes::on_message(&n.phones[BEN].around(), &n.ids[MODERATOR].dev(0), now(), msg).await;
    let held = |n: &Net| n.phones[BEN].store.node_orders(&n.sid).unwrap().len();
    n.phones[BEN].tick();
    assert_eq!(held(&n), 0);
    n.all_hear();
    n.phones[BEN].tick();
    assert_eq!(held(&n), 1);
}

/// Whoever holds the key can invent devices without end. Their letters fill the table and keep
/// no staff device's out; and one who asks gets a bounded part of them, staff's first.
#[tokio::test]
#[allow(clippy::await_holding_lock)]
async fn sn_c12_order_a_flood_keeps_no_honest_letter_out() {
    let n = Net::new(4, 4);
    let (store, change) = (&n.phones[BEN].store, hex::encode(pool_wire::change_key(&n.lock.link.change).unwrap()));
    let in_one = |rows: i64, size: usize| {
        for i in 0..rows {
            let row = OrderRow { id: format!("{size}-{i}"), change_key: change.clone(), kind: "void".into(), at_ms: now(), dev: format!("d{i}"), text: "x".repeat(size), known: OrderKnown::Stray };
            store.node_order_put(&n.sid, &row, 1).unwrap();
        }
    };
    in_one(MAX_ORDERS, 10);
    let honest = n.letter(MODERATOR, 0, OrderBody::Min { ln: 1 });
    assert_eq!(n.take_letter(BEN, &honest), Letter::Stored);
    assert_eq!(store.node_orders(&n.sid).unwrap().len() as i64, MAX_ORDERS);

    store.node_orders_only(&n.sid, "another key").unwrap();
    assert_eq!(n.take_letter(BEN, &honest), Letter::Stored);
    in_one(30, 100_000);
    let (me, asker) = (n.phones[BEN].id(), n.ids[OWNER].dev(0));
    let texts = |asker: &str| -> Vec<String> {
        let msgs = node_orders::answer(store, &me, asker, &n.sid);
        msgs.into_iter().flat_map(|m| if let HavenMessage::NodeOrders { orders, .. } = m { orders.kept } else { Vec::new() }).collect()
    };
    let got = texts(&asker);
    assert!(got[0] == honest.encode() && got.iter().map(String::len).sum::<usize>() <= 512 * 1024);
    assert!(texts(&asker).is_empty(), "once in ten minutes");
    assert!((0..40).map(|i| texts(&format!("asker {i}")).iter().map(String::len).sum::<usize>()).sum::<usize>() <= 16 * 1024 * 1024);
}

// ── against the real program ────────────────────────────────────────────────

#[cfg(unix)]
mod boxes {
    use std::sync::Arc;
    use std::time::Duration;

    use super::super::super::blobd_fixture::Blobd;
    use super::super::super::hbp_client::{HbpClient, ServerBox};
    use super::super::super::node_offer::{NodeAddr, OwnBody};
    use super::super::super::pool_wire::{Carried, Have, ShowLock};
    use super::super::super::server_nodes::own::{self, Terms};
    use super::super::super::storage_nodes::PassOf;
    use super::super::super::{box_allowed, node_offer_wire};
    use super::*;
    use crate::storage::messages::server_boxes::BoxChoice;

    struct There {
        b: Blobd,
        addr: NodeAddr,
        client: HbpClient,
    }

    /// Ann's box is in the list, and everybody lets his app talk to it.
    async fn with_anns_box() -> (Net, There) {
        let mut n = Net::new(4, 4);
        box_allowed::reset_for_test();
        let b = Blobd::start_for_servers(|_| ()).await;
        let addr = b.claim(&n.phones[ANN].device, &n.rosters[ANN]).await;
        let p = &n.phones[ANN];
        let set = node_offer::sign_own(&p.device, &p.master, OwnBody::Node { endpoint: addr.endpoint.clone(), key: addr.key.clone(), removed: false }, now() - 1_000);
        node_offer::ingest_own(&p.store, &p.master, &p.id(), &set, now());
        for p in &n.phones {
            let yes = BoxChoice { person: n.ids[ANN].master(), answer: BoxAnswer::Yes, until_ms: 0 };
            p.store.box_choice_set(&n.sid, &yes, now()).unwrap();
            node_offer_wire::set_connect_client(&p.id(), Some(b.client()));
            box_allowed::open(&p.id(), &p.master, &p.tx, &p.db, PASS);
        }
        keep(&n).await;
        n.tick().await;
        own::place(&n.phones[ANN].id(), &n.sid, Terms { bytes: 64 << 20, max_file: 0, keep_days: 0 }).await.unwrap();
        let client = b.client();
        client.let_boxes(Arc::new(|_: &str, _: &str, _: &str| true));
        run(&mut n, &[OWNER, MODERATOR, ANN, BEN]).await;
        (n, There { b, addr, client })
    }

    async fn keep(n: &Net) {
        for at in 0..n.phones.len() {
            n.keep_state(at).await;
        }
    }

    /// These phones run for some minutes: what they start gets its time, what waits its turn.
    async fn run(n: &mut Net, who: &[usize]) {
        for _ in 0..5 {
            for at in who {
                n.phones[*at].tick();
            }
            n.pump().await;
            tokio::time::sleep(Duration::from_millis(350)).await;
            for at in who {
                server_nodes::age_for_test(&n.phones[*at].id(), 31 * MIN);
            }
        }
    }

    impl There {
        fn at(&self, n: &Net) -> super::super::super::hbp_client::AtBox {
            self.client.at(&ServerBox::mine(&n.sid, self.addr.clone(), &n.ids[ANN].master()).unwrap())
        }

        async fn lock(&self, n: &Net) -> u64 {
            self.at(n).state(None).await.unwrap().mark.ln
        }

        /// What the box says to a pass: `None` = it is good.
        async fn says(&self, n: &Net, pass: &(NativeKeypair, Pass2)) -> Option<BoxNo> {
            let ask = Have::Orders(vec![[0; 32]]);
            self.at(n).have(PassOf { device: &pass.0, pass: &pass.1 }, &ask).await.err()
        }
    }

    /// A pass for `device` in the name of `who` under the newest lock.
    fn pass(n: &Net, who: usize, device: &NativeKeypair) -> (NativeKeypair, Pass2) {
        let (t, id) = (now() / 1000, pool_wire::who(&n.sid, &n.ids[who].master()).unwrap());
        let change = NativeKeypair::from_secret_bytes(&n.lock.change);
        let p = Pass2::mint(&change, n.lock.link.n, &n.scope(), id, &device.peer_id(), Class::Member, t - 60, t - 60, t + 86_400).unwrap();
        (device.clone(), p)
    }

    fn done(n: &Net) {
        n.phones.iter().for_each(|p| node_offer_wire::set_connect_client(&p.id(), None));
        box_allowed::reset_for_test();
    }

    /// The owner's app folds the chain into one link of his own.
    fn fold(n: &mut Net) {
        let owner = &n.ids[OWNER];
        n.lock.link = join_lock::owner_signed(&n.sid, &n.lock.link, &owner.m, n.state.founding_nonce().as_deref(), &owner.d[0]);
        n.fold_lock();
    }

    /// The box slept through a kick, the chain was folded, its owner is away. The mover is gone
    /// too: any member brings the link, another staff device the void. The next lock makes no
    /// second one.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    #[allow(clippy::await_holding_lock)]
    async fn sn_c12_order_box_hears_of_a_kick() {
        let (mut n, t) = with_anns_box().await;
        let (ben, ann) = (pass(&n, BEN, &n.ids[BEN].d[0]), pass(&n, ANN, &n.ids[ANN].d[0]));
        assert_eq!((t.says(&n, &ben).await, t.says(&n, &ann).await), (None, None), "premise");
        n.kick(BEN);
        n.move_lock();
        fold(&mut n);
        n.all_hear();
        keep(&n).await;
        n.online(&[MODERATOR, ANN]);

        // A member's app alone.
        node_offer_wire::set_connect_client(&n.phones[ANN].id(), Some(t.b.client()));
        run(&mut n, &[ANN]).await;
        assert_eq!(t.lock(&n).await, 2);
        assert_eq!(t.says(&n, &ben).await, None, "nobody of staff yet");
        run(&mut n, &[MODERATOR]).await;
        assert_eq!((t.says(&n, &ben).await, t.says(&n, &ann).await), (Some(BoxNo::PassEnded), None));
        assert_eq!(t.says(&n, &pass(&n, ANN, &n.ids[ANN].d[0])).await, None, "a pass under the new lock");
        assert!(!n.phones[ANN].store.node_orders(&n.sid).unwrap().is_empty(), "members have the letter");

        let went = n.sent("node_orders");
        n.move_lock();
        n.all_hear();
        keep(&n).await;
        run(&mut n, &[MODERATOR, ANN]).await;
        assert_eq!((t.lock(&n).await, n.sent("node_orders")), (3, went), "no second void");
        assert!(n.phones[MODERATOR].store.node_orders(&n.sid).unwrap().is_empty());
        done(&n);
    }

    /// A moderator signed a pass for a device of his own in Ann's name. It ends with his rank,
    /// and nobody's new pass does, also after the next lock.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    #[allow(clippy::await_holding_lock)]
    async fn sn_c12_order_box_ends_a_puppet() {
        let (mut n, t) = with_anns_box().await;
        let puppet = pass(&n, ANN, &kp(77));
        assert_eq!(t.says(&n, &puppet).await, None, "premise");
        n.role(MODERATOR, MemberRole::Member);
        n.staff.retain(|w| *w != MODERATOR);
        n.move_lock();
        n.all_hear();
        keep(&n).await;
        run(&mut n, &[OWNER]).await;
        assert_eq!(t.says(&n, &puppet).await, Some(BoxNo::PassEnded));
        let ann = pass(&n, ANN, &n.ids[ANN].d[0]);
        n.move_lock();
        n.all_hear();
        keep(&n).await;
        run(&mut n, &[OWNER]).await;
        assert_eq!((t.lock(&n).await, t.says(&n, &ann).await), (3, None), "one `min` and no more");
        done(&n);
    }

    /// The staff app stops right after it heard that a device was removed, before any lock moved.
    /// Started again it orders. Another staff app that has not heard does not undo it.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    #[allow(clippy::await_holding_lock)]
    async fn sn_c12_order_box_refuses_a_stolen_phone() {
        let (mut n, t) = with_anns_box().await;
        let thief = pass(&n, ANN, &n.ids[ANN].d[1]);
        assert_eq!(t.says(&n, &thief).await, None, "premise");
        n.remove_device(ANN, 1, 0);
        n.hears_roster(OWNER, ANN);
        server_nodes::reset_for_test();
        (0..4).for_each(|at| n.reads_lock(at));
        // One staff device at a time, or the second would wait a minute for the first.
        n.online(&[OWNER, ANN]);
        run(&mut n, &[OWNER]).await;
        assert_eq!(t.says(&n, &thief).await, Some(BoxNo::DeviceEnded));
        n.online(&[MODERATOR, ANN]);
        run(&mut n, &[MODERATOR]).await;
        n.everybody_online();
        run(&mut n, &[OWNER, MODERATOR]).await;
        assert_eq!(t.says(&n, &thief).await, Some(BoxNo::DeviceEnded));
        let p = &n.phones[MODERATOR];
        assert_eq!(facts::unexplained(&p.store, &p.states[&n.sid], now() + HOUR, 0).unwrap().len(), 1, "he is shown it");
        done(&n);
    }

    /// The box was off and staff is gone. A member who was away gets the letter from another one
    /// and is the first to reach the box.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    #[allow(clippy::await_holding_lock)]
    async fn sn_c12_order_box_hears_it_from_any_member() {
        let (mut n, t) = with_anns_box().await;
        let thief = pass(&n, ANN, &n.ids[ANN].d[1]);
        let clients = |n: &Net, c: &dyn Fn(usize) -> Option<HbpClient>| (0..4).for_each(|at| node_offer_wire::set_connect_client(&n.phones[at].id(), c(at)));
        clients(&n, &|_| None);
        n.remove_device(ANN, 1, 0);
        n.hears_roster(OWNER, ANN);
        n.online(&[OWNER, ANN]);
        run(&mut n, &[OWNER, BEN]).await;
        assert_eq!(t.says(&n, &thief).await, None, "premise: nobody reached it");
        assert!(n.phones[BEN].store.node_orders(&n.sid).unwrap().is_empty(), "premise: he was away");

        n.online(&[ANN, BEN]);
        run(&mut n, &[BEN]).await;
        assert_eq!(n.phones[BEN].store.node_orders(&n.sid).unwrap().len(), 1, "asked for, once he was back");
        clients(&n, &|at| (at == BEN).then(|| t.b.client()));
        server_nodes::with_book(&n.phones[BEN].id(), |b| b.orders.allowed_anew(&n.sid));
        run(&mut n, &[BEN]).await;
        assert_eq!(t.says(&n, &thief).await, Some(BoxNo::DeviceEnded));
        done(&n);
    }

    /// A private next lock of a moderator is above everybody's: nobody orders there, and the
    /// owner's app knows which number to go beyond. What a box only hints at sends an app there
    /// once.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    #[allow(clippy::await_holding_lock)]
    async fn sn_c12_order_box_with_a_lock_above_ours() {
        let (mut n, t) = with_anns_box().await;
        let (ben, key) = (n.phones[BEN].id(), t.addr.key.clone());
        assert_eq!(node_orders::due_for_test(&ben, &n.sid, &key), None, "premise: he has nothing to tell");
        let m = &n.ids[MODERATOR];
        let own = join_lock::mint_successor(&n.sid, &n.lock.link, &n.lock.change, &m.master(), &m.d[0]).unwrap();
        let links = vec![Carried::link(&serde_json::to_vec(&own.link).unwrap()).unwrap()];
        let at = t.at(&n);
        at.show_lock(None, &ShowLock { links, roster: None }).await.unwrap();
        assert_eq!(t.lock(&n).await, 2, "premise");
        run(&mut n, &[OWNER]).await;
        assert_eq!(node_orders::lock_above(&n.phones[OWNER].id(), &n.sid), Some(2));

        at.state(None).await.unwrap();
        let hint = at.hint().unwrap();
        // An app that never went there knows nothing of the box yet.
        server_nodes::with_book(&ben, |b| b.orders.allowed_anew(&n.sid));
        run(&mut n, &[BEN]).await;
        node_orders::hinted(&ben, &n.sid, &key, &hint);
        let due = node_orders::due_for_test(&ben, &n.sid, &key);
        assert!(due.is_some_and(|at| at <= now() + MIN));
        run(&mut n, &[BEN]).await;
        assert_eq!(node_orders::due_for_test(&ben, &n.sid, &key), None);
        node_orders::hinted(&ben, &n.sid, &key, &hint);
        assert_eq!(node_orders::due_for_test(&ben, &n.sid, &key), None, "once for each header");
        done(&n);
    }

    /// A moderator shows the box three private locks and loses his rank. The owner's link for the
    /// real next lock ends them, however high they reach, and any app may bring it: nobody waits
    /// until the server has moved its lock past his.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    #[allow(clippy::await_holding_lock)]
    async fn sn_c12_order_rv_box_private_locks_end_with_the_owners_link() {
        let (mut n, t) = with_anns_box().await;
        let (m, dev) = (n.ids[MODERATOR].master(), n.ids[MODERATOR].d[0].clone());
        let mut own = vec![join_lock::mint_successor(&n.sid, &n.lock.link, &n.lock.change, &m, &dev).unwrap()];
        for _ in 0..2 {
            let last = own.last().unwrap();
            let next = join_lock::mint_successor(&n.sid, &last.link, &last.change, &m, &dev).unwrap();
            own.push(next);
        }
        let links = own.iter().map(|l| Carried::link(&serde_json::to_vec(&l.link).unwrap()).unwrap()).collect();
        t.at(&n).show_lock(None, &ShowLock { links, roster: None }).await.unwrap();
        let (top, puppet, s) = (own.last().unwrap(), kp(77), now() / 1000);
        let who = pool_wire::who(&n.sid, &n.ids[ANN].master()).unwrap();
        let key = NativeKeypair::from_secret_bytes(&top.change);
        let p = Pass2::mint(&key, top.link.n, &n.scope(), who, &puppet.peer_id(), Class::Member, s - 60, s - 60, s + 86_400).unwrap();
        let puppet = (puppet, p);
        assert_eq!((t.lock(&n).await, t.says(&n, &puppet).await), (4, None), "premise");

        n.role(MODERATOR, MemberRole::Member);
        n.staff.retain(|w| *w != MODERATOR);
        n.move_lock();
        fold(&mut n);
        n.all_hear();
        keep(&n).await;
        n.online(&[OWNER]);
        run(&mut n, &[OWNER]).await;
        assert_eq!(t.lock(&n).await, 2, "the owner's own link for lock 2 cuts a private branch of any length");
        assert!(t.says(&n, &puppet).await.is_some(), "and his puppets with it");
        done(&n);
    }

    /// A member's app that the box told to slow down comes again: the links are still to be shown.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    #[allow(clippy::await_holding_lock)]
    async fn sn_c12_order_rv_box_slow_down_is_no_final_word() {
        use crate::identity::roster;
        let (mut n, t) = with_anns_box().await;
        let (owner, new, mut r) = (&n.ids[OWNER], kp(55), n.rosters[OWNER].clone());
        let base = r.base();
        r.add_consent(roster::sign_consent(&new, &owner.master()));
        r.add_vouch(roster::sign_vouch(&owner.d[0], &owner.master(), &base, &new.peer_id()));
        // Somebody just used the turn for a newer roster.
        let shown = Carried::roster(&serde_json::to_vec(&r).unwrap()).unwrap();
        t.at(&n).show_lock(None, &ShowLock { links: Vec::new(), roster: Some(shown) }).await.unwrap();
        n.rosters[OWNER] = r;
        n.remove_device(OWNER, 1, 0);
        n.hears_roster(BEN, OWNER);
        n.move_lock();
        n.all_hear();
        keep(&n).await;
        n.online(&[BEN]);
        run(&mut n, &[BEN]).await;
        assert_eq!(t.lock(&n).await, 1, "premise: too soon for the next roster");
        t.b.advance(60);
        run(&mut n, &[BEN]).await;
        assert_eq!(t.lock(&n).await, 2, "he came again once there was time");
        done(&n);
    }
}

// ── from the review ─────────────────────────────────────────────────────────

/// What a box invents: a letter that nobody signed, under a lock that nobody here holds.
fn unsigned(n: &Net, at_ms: i64, body: OrderBody) -> Order {
    Order { ln: 900, c: [0; 64], d: [0; 64], ..n.letter(MODERATOR, at_ms, body) }
}

/// The usual end of a stolen phone: its person types the phrase and keeps only the new one. No
/// removal names the old phone, it just counts no more, and its passes have to end all the same.
#[tokio::test]
#[allow(clippy::await_holding_lock)]
async fn sn_c12_order_rv_a_phone_left_out_by_a_recovery() {
    use crate::identity::roster;
    let mut n = Net::new(4, 2);
    n.tick().await;
    assert!(n.kinds(OWNER).is_empty(), "premise");
    let ann = &n.ids[ANN];
    let (me, stolen) = (ann.master(), ann.dev(1));
    let recovery = roster::sign_recovery(&ann.m, &ann.r, now(), &[ann.dev(0)], false);
    let mut r = n.rosters[ANN].clone();
    r.add_phrase_statement(&roster::r_pub_of(&ann.r), Some(recovery), None).unwrap();
    n.rosters[ANN] = r;
    n.hears_roster(OWNER, ANN);
    let store = &n.phones[OWNER].store;
    assert!(node_offer::counted_for(store, &me, &ann.dev(0)) && !node_offer::counted_for(store, &me, &stolen), "premise");
    assert_eq!(n.kinds(OWNER), ["void dev"]);
}

/// The stolen phone let another one in before it was removed. That one counts no more either.
#[tokio::test]
#[allow(clippy::await_holding_lock)]
async fn sn_c12_order_rv_a_device_that_goes_with_the_one_who_let_it_in() {
    use crate::identity::roster;
    let mut n = Net::new(4, 2);
    let (guest, me) = (kp(66), n.ids[ANN].master());
    let mut r = n.rosters[ANN].clone();
    let base = r.base();
    r.add_consent(roster::sign_consent(&guest, &me));
    r.add_vouch(roster::sign_vouch(&n.ids[ANN].d[1], &me, &base, &guest.peer_id()));
    n.rosters[ANN] = r;
    n.hears_roster(OWNER, ANN);
    n.tick().await;
    assert!(n.kinds(OWNER).is_empty() && node_offer::counted_for(&n.phones[OWNER].store, &me, &guest.peer_id()), "premise: he can get a pass");
    n.remove_device(ANN, 1, 0);
    n.hears_roster(OWNER, ANN);
    assert!(!node_offer::counted_for(&n.phones[OWNER].store, &me, &guest.peer_id()), "premise");
    assert_eq!(n.kinds(OWNER), ["void dev", "void dev"]);
}

/// A box tells of letters nobody signed. However often it does, a removed phone's order stays
/// one that every other box has to hear.
#[tokio::test]
#[allow(clippy::await_holding_lock)]
async fn sn_c12_order_rv_unsigned_letters_wear_no_order_out() {
    let mut n = Net::new(4, 2);
    n.tick().await;
    n.kinds(OWNER);
    n.remove_device(ANN, 1, 0);
    n.hears_roster(OWNER, ANN);
    let mut last = n.wants(OWNER, 0, 0)[0].order.at_ms;
    for turn in 1..=6 {
        let (p, clock) = (&n.phones[OWNER], 10 * turn * HOUR);
        let lift = unsigned(&n, last + 1, OrderBody::RestoreDev { dev: n.ids[ANN].dev(1) });
        facts::hear(&p.store, &p.states[&n.sid], &n.sid, &lift, false, now() + clock).unwrap();
        let wants = n.wants(OWNER, clock + 2 * HOUR, now() + clock + HOUR);
        let void = wants.iter().find(|w| told_of(&w.order) == "void dev");
        assert!(void.is_some(), "no order for the stolen phone any more after {turn} letters");
        last = void.unwrap().order.at_ms;
    }
}

/// An app that has not heard of a removal never lets the phone back in by itself, also where a
/// letter that nobody signed names an older recovery than the honest one.
#[tokio::test]
#[allow(clippy::await_holding_lock)]
async fn sn_c12_order_rv_an_unsigned_letter_lets_no_phone_back_in() {
    let mut n = Net::new(4, 2);
    n.tick().await;
    n.kinds(OWNER);
    n.kinds(MODERATOR);
    n.remove_device(ANN, 1, 0);
    n.hears_roster(OWNER, ANN);
    let honest = n.wants(OWNER, 0, 0).remove(0);
    // Each app has a list of devices of its own; here both share one, and his is a roster behind.
    super::super::resolver::unmark_revoked(&[n.ids[ANN].dev(1)]);
    super::super::resolver::update(&n.ids[ANN].dev(1), &n.ids[ANN].master());
    n.hears_letter(MODERATOR, &honest.order);
    let p = &n.phones[MODERATOR];
    assert!(p.store.device_order(&n.sid, &n.ids[ANN].dev(1)).unwrap().is_some_and(|o| o.closed()), "premise");
    assert!(n.wants(MODERATOR, 2 * HOUR, now() + HOUR).is_empty(), "premise: nothing by itself");
    let junk = unsigned(&n, honest.order.at_ms + 1, n.void_dev(ANN, 1, 0));
    facts::hear(&p.store, &p.states[&n.sid], &n.sid, &junk, false, now()).unwrap();
    let said: Vec<String> = n.wants(MODERATOR, 2 * HOUR, now() + HOUR).iter().map(|w| told_of(&w.order)).collect();
    assert!(said.is_empty(), "he orders {said:?}");
}

/// One lost rank ends everybody's older passes once, also where a second staff app was away and
/// comes back after the next kick.
#[tokio::test]
#[allow(clippy::await_holding_lock)]
async fn sn_c12_order_rv_one_lost_rank_is_one_min_for_all_staff() {
    let mut n = Net::new(4, 2);
    n.role(ANN, MemberRole::Moderator);
    n.staff.push(ANN);
    n.move_lock();
    n.all_hear();
    n.tick().await;
    assert!(n.kinds(OWNER).is_empty() && n.kinds(MODERATOR).is_empty(), "premise");
    n.role(ANN, MemberRole::Member);
    n.staff.retain(|w| *w != ANN);
    n.move_lock();
    n.hears_of_server(OWNER);
    n.reads_lock(OWNER);
    assert_eq!(n.kinds(OWNER), ["min 3"], "premise");
    n.move_lock();
    n.all_hear();
    assert_eq!(n.kinds(OWNER), ["min 3"], "premise");
    assert_eq!(n.kinds(MODERATOR), ["min 3"], "the passes given since must not end as well");
}

/// A clock that was a day ahead for a moment leaves no order that every box refuses.
#[tokio::test]
#[allow(clippy::await_holding_lock)]
async fn sn_c12_order_rv_a_clock_that_was_ahead() {
    let mut n = Net::new(4, 2);
    n.tick().await;
    n.kinds(OWNER);
    n.remove_device(ANN, 1, 0);
    n.hears_roster(OWNER, ANN);
    n.wants(OWNER, DAY, 0);
    let w = n.wants(OWNER, 0, 0).remove(0);
    assert_eq!(told_of(&w.order), "void dev");
    assert!(!w.order.ahead(now()), "dated a day ahead although the clock is right again");
}
