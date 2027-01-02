//! The removal log over running nodes and the mock relay.

use super::super::removal_judge::Settled;
use super::super::removal_log::{self, old_build, ServerLog};
use super::super::removal_node::{spies, RemovalCmd, REMOVALS_TOPIC};
use super::super::removal_seam::doubles::Call;
use super::super::removal_types::{Act, Hash, Reason};
use super::super::removal_write::Wish;
use super::*;

/// Olm frames that carry removal entries, by ciphertext.
static SEALED_ENTRIES: std::sync::LazyLock<std::sync::Mutex<HashSet<String>>> = std::sync::LazyLock::new(Default::default);

pub(super) fn note_olm(frame: &[u8], plaintext: &str) {
    if let Ok(super::super::types::MessageEnvelope::RemovalEntries { .. }) = serde_json::from_str(plaintext)
        && let Ok(super::super::types::HavenMessage::Encrypted { body, .. }) = serde_json::from_slice(super::super::frame_auth::unchecked_body(frame))
    {
        SEALED_ENTRIES.lock().unwrap_or_else(|p| p.into_inner()).insert(body);
    }
}

/// (device, room) of every Olm copy of entries `from` handed the relay.
fn entry_copies(relay: &MockRelay, from: &TestNode) -> Vec<(String, String)> {
    let sealed = SEALED_ENTRIES.lock().unwrap_or_else(|p| p.into_inner());
    relay
        .wiretap()
        .frames
        .iter()
        .filter(|f| f.from == from.device_id)
        .filter(|f| matches!(serde_json::from_slice(&f.body), Ok(super::super::types::HavenMessage::Encrypted { body, .. }) if sealed.contains(&body)))
        .filter_map(|f| Some((f.to.clone()?, f.room.clone())))
        .collect()
}

fn why() -> Reason {
    Reason { code: 2, words: "a raid".into() }
}

async fn wish(node: &TestNode, server: &str, wish: Wish) -> Result<(Vec<Hash>, bool), String> {
    let (reply, answer) = tokio::sync::oneshot::channel();
    node.cmd_tx.send(NodeCommand::Removal(Box::new(RemovalCmd::Wish { server: server.to_owned(), wish, reply: Some(reply) }))).await.unwrap();
    answer.await.expect("the node answers a wish")
}

async fn remove(node: &TestNode, server: &str, channel: &str, mid: &str) -> Hash {
    let (ids, counts) = wish(node, server, Wish::Remove { posts: vec![(mid.to_owned(), channel.to_owned())], reason: why() }).await.unwrap();
    assert!(counts, "it counts where it was written");
    ids[0]
}

fn log(node: &TestNode, server: &str) -> std::sync::Arc<ServerLog> {
    removal_log::log_of(&node.store(), server).unwrap()
}
fn holds(node: &TestNode, server: &str, entry: &Hash) -> bool {
    log(node, server).item(entry).is_some()
}
fn counts(node: &TestNode, server: &str, entry: &Hash) -> bool {
    log(node, server).item(entry).is_some_and(|i| i.settled.applied())
}
fn has_body(node: &TestNode, server: &str, entry: &Hash) -> bool {
    log(node, server).item(entry).is_some_and(|i| i.body.is_some())
}

async fn posted(from: &TestNode, readers: &[&TestNode], server: &str, channel: &str, text: &str) -> String {
    post_in(from, server, channel, text).await;
    for node in readers {
        assert!(wait_until(20, async || holds_channel_message(node, server, channel, text)).await, "{text} reaches {}", node.device_id);
    }
    text.replace(' ', "-")
}

async fn role(owner: &TestNode, server: &str, who: &TestNode, role: &str, seen_by: &[&TestNode]) {
    owner.cmd_tx.send(NodeCommand::ChangeRole { server_id: server.to_owned(), peer_id: who.master_id.clone(), new_role: role.into() }).await.unwrap();
    for node in seen_by {
        let holds = async || node.live_server_state(server).await.and_then(|s| s.roles.get(&who.master_id).map(|r| r.read().as_str().to_owned())).unwrap_or("member".into()) == role;
        assert!(wait_until(20, holds).await, "{} hears of the role {role}", node.device_id);
    }
}

async fn setting(owner: &TestNode, server: &str, key: &str, value: &str, seen_by: &[&TestNode]) {
    owner.cmd_tx.send(NodeCommand::UpdateServerSetting { server_id: server.to_owned(), key: key.into(), value: value.into() }).await.unwrap();
    for node in seen_by {
        assert!(wait_until(20, async || node.live_server_state(server).await.is_some_and(|s| s.settings.get(key).is_some_and(|r| r.read() == value))).await);
    }
}

fn data_dir() -> crate::test_tmp::TestDir {
    let tmp = crate::test_tmp::tempdir().expect("global tmp");
    unsafe { std::env::set_var("HOLLOW_DATA_DIR", tmp.path()) };
    tmp
}

/// A removal reaches the members at once and tells the eraser of each. The spy sees the text
/// hidden before the bytes go.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[allow(clippy::await_holding_lock)] // serializes harness tests; see other tests
async fn removal_counts_on_every_member_at_once() {
    let _g = test_guard();
    let _tmp = data_dir();
    let relay = MockRelay::new();
    relay.start_wiretap();
    let (o, m, server) = owner_and_member_on(&relay, 121, 122).await;
    let general = general_channel_of(&server);
    let spy = spies::watch(&m.store().file());
    let mid = posted(&m, &[&o], &server, &general, "a threat").await;
    let entry = remove(&o, &server, &general, &mid).await;
    assert!(wait_until(15, async || counts(&m, &server, &entry)).await, "the member applies it");
    assert!(wait_until(15, async || log(&m, &server).item(&entry).is_some_and(|i| i.settled == Settled::Final)).await, "caught up, so it is final");
    let calls: Vec<Call> = spy.calls.lock().unwrap().clone();
    assert!(matches!(&calls[..], [Call::Hide(a, _), Call::EraseBytes(b, _)] if *a == entry && *b == entry), "{calls:?}");
    assert_eq!(log(&o, &server).digest, log(&m, &server).digest);
    let tap = relay.wiretap();
    assert!(tap.lane_leaks().is_empty() && tap.readable("a raid").is_empty() && tap.readable(&hex::encode(entry)).is_empty(), "the relay reads nothing of it");
    assert!(tap.frames.iter().any(|f| f.topic.as_deref().is_some_and(|t| t.ends_with(REMOVALS_TOPIC))), "it rode its own ring");
}

/// An older phone that is just leaving wakes for an Olm frame in a DM room and rings loudly.
/// So the copy goes through the server's room, and to nobody who is not in it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[allow(clippy::await_holding_lock)] // serializes harness tests; see other tests
async fn removal_olm_copies_go_through_the_servers_room_alone() {
    let _g = test_guard();
    let _tmp = data_dir();
    let relay = MockRelay::new();
    relay.start_wiretap();
    let (o, m, server) = owner_and_member_on(&relay, 123, 124).await;
    let general = general_channel_of(&server);
    let (first, second) = (posted(&m, &[&o], &server, &general, "one").await, posted(&m, &[&o], &server, &general, "two").await);
    // The owner's device comes back without the group and its KeyPackages reach nobody, so
    // for it every member is leafless.
    let (od, md) = (o.device_id.clone(), m.device_id.clone());
    relay.hold_direct(&od, &md);
    let pump = || {
        relay.discard_held_kind(&od, &md, "mls_kp");
        for kind in relay.held_kinds(&od, &md) {
            relay.release_held_kind(&od, &md, &kind);
        }
    };
    let o = restart_node_with(&relay, o, 123, 123, forget_mls_groups).await;
    let back = wait_until(20, async || {
        pump();
        o.sees_peer(&md).await && relay.room_devices(&server).contains(&o.device_id)
    });
    assert!(back.await);
    let shares_dm_room = relay.wiretap().rooms.iter().any(|r| *r != server && relay.room_devices(r).is_superset(&[o.device_id.clone(), md.clone()].into()));
    assert!(shares_dm_room, "they share a DM room too");
    // More shared rooms, so that the first one found is hardly ever the server's.
    for n in 0..8 {
        for node in [&o, &m] {
            node.cmd_tx.send(NodeCommand::JoinRoom { room_code: format!("shared-{n}") }).await.unwrap();
        }
    }
    let shared = wait_until(15, async || {
        pump();
        (0..8).all(|n| relay.room_devices(&format!("shared-{n}")).len() == 2)
    });
    assert!(shared.await);
    let entry = remove(&o, &server, &general, &first).await;
    let arrives = wait_until(25, async || {
        pump();
        counts(&m, &server, &entry)
    });
    assert!(arrives.await, "the Olm copy arrives");
    assert!(o.mls_members(&server).await.is_empty(), "no leaf of ours all along");
    assert_eq!(entry_copies(&relay, &o), [(md.clone(), server.clone())]);

    // It leaves the server's room first and still stands in the others, as a phone does.
    relay.inner.lock().unwrap().handle(&md, WsCommand::LeaveRoom { room_code: server.clone() });
    sleep_ms(1000).await; // the owner's device hears of the leave
    assert!(o.sees_peer(&md).await && !relay.room_devices(&server).contains(&md));
    remove(&o, &server, &general, &second).await;
    let left = wait_until(15, async || {
        pump();
        o.store().removal_unsent(&server).is_empty()
    });
    assert!(left.await, "the entry is on its way");
    sleep_ms(1500).await; // nothing tells of a copy that was not made
    pump();
    assert_eq!(entry_copies(&relay, &o).len(), 1, "a device outside the room gets none");
}

/// Away while it happened: with everybody gone the relay's ring brings it, and where the
/// server keeps no ring the log ask does. A second pull of the ring asks nobody for channels.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[allow(clippy::await_holding_lock)] // serializes harness tests; see other tests
async fn removal_reaches_who_was_away_by_the_ring_or_the_log_ask() {
    let _g = test_guard();
    let _tmp = data_dir();
    let relay = MockRelay::new();
    let (o, m, server) = owner_and_member_on(&relay, 125, 126).await;
    let general = general_channel_of(&server);
    let mut mids = Vec::new();
    for text in ["one", "two"] {
        mids.push(posted(&m, &[&o], &server, &general, text).await);
    }
    // Registered again now that the server's lock is on the relay.
    setting(&o, &server, "relay_catchup_secs", "259200", &[&o, &m]).await;
    assert!(wait_until(10, async || relay.topic_registered(&server, REMOVALS_TOPIC)).await, "the server has the log's ring");
    go_offline(&relay, &m, &server).await;
    let ring = remove(&o, &server, &general, &mids[0]).await;
    assert!(wait_until(10, async || !relay.topic_frames(&server, REMOVALS_TOPIC).is_empty()).await, "the ring holds it");
    go_offline(&relay, &o, &server).await;
    relay.set_online(&m.device_id, true);
    assert!(wait_until(20, async || counts(&m, &server, &ring)).await, "nobody else is online: the ring brought it");

    relay.set_online(&o.device_id, true);
    assert!(wait_until(20, async || o.sees_peer(&m.device_id).await && m.sees_peer(&o.device_id).await).await);
    setting(&o, &server, "relay_catchup_secs", "0", &[&o, &m]).await;
    assert!(wait_until(10, async || relay.topic_frames(&server, REMOVALS_TOPIC).is_empty()).await, "no ring any more");
    go_offline(&relay, &m, &server).await;
    let asked = remove(&o, &server, &general, &mids[1]).await;
    assert!(wait_until(15, async || o.store().removal_unsent(&server).is_empty()).await, "alone, it leaves all the same");
    assert!(relay.topic_frames(&server, REMOVALS_TOPIC).is_empty(), "nobody kept the frame");
    relay.set_online(&m.device_id, true);
    assert!(wait_until(25, async || counts(&m, &server, &asked)).await, "the log ask brought it");
}

/// A member on a build without a log hands nothing on and is never asked; whoever comes
/// online later is.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[allow(clippy::await_holding_lock)] // serializes harness tests; see other tests
async fn removal_log_comes_from_the_one_who_has_it() {
    let _g = test_guard();
    let _tmp = data_dir();
    let relay = MockRelay::new();
    let (o, m, x, server) = three_member_server(&relay, 127, 128, 129).await;
    let general = general_channel_of(&server);
    old_build::set(&m.db_path);
    setting(&o, &server, "relay_catchup_secs", "0", &[&o, &m, &x]).await;
    let mid = posted(&m, &[&o, &x], &server, &general, "spam").await;
    go_offline(&relay, &x, &server).await;
    let entry = remove(&o, &server, &general, &mid).await;
    go_offline(&relay, &o, &server).await;
    relay.set_online(&x.device_id, true);
    assert!(wait_until(20, async || x.sees_peer(&m.device_id).await).await);
    sleep_ms(4000).await; // nothing tells of an ask that was not sent
    assert!(!holds(&x, &server, &entry) && !holds(&m, &server, &entry));
    assert_eq!(old_build::asked(&m.db_path), 0, "a build without a log is never asked");
    relay.set_online(&o.device_id, true);
    assert!(wait_until(30, async || counts(&x, &server, &entry)).await, "the owner's device had it");
}

/// Members who cannot see the channel hold the head alone; once they can, the body comes.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[allow(clippy::await_holding_lock)] // serializes harness tests; see other tests
async fn removal_in_a_restricted_channel_is_a_head_to_outsiders() {
    let _g = test_guard();
    let _tmp = data_dir();
    let relay = MockRelay::new();
    relay.start_wiretap();
    let (o, m, x, server) = three_member_server(&relay, 131, 132, 133).await;
    role(&o, &server, &m, "moderator", &[&o, &m, &x]).await;
    let staff = crate::node::new_channel_id(&server);
    o.cmd_tx.send(NodeCommand::CreateChannel { server_id: server.clone(), channel_id: staff.clone(), name: "staff".into(), category: None, channel_type: "text".into() }).await.unwrap();
    for n in [&o, &m, &x] {
        assert!(wait_until(20, async || n.live_server_state(&server).await.is_some_and(|s| s.channels.contains_key(&staff))).await);
    }
    o.cmd_tx.send(NodeCommand::SetChannelVisibility { server_id: server.clone(), channel_id: staff.clone(), visibility: "moderator".into() }).await.unwrap();
    for n in [&o, &m, &x] {
        assert!(wait_until(20, async || n.live_server_state(&server).await.is_some_and(|s| !s.can_see_channel(&x.master_id, &staff))).await);
    }
    expect_mls_group(&[&o, &m], &crate::crypto::subgroup_id(&server, &staff), 25).await;
    let mid = posted(&m, &[&o], &server, &staff, "a secret").await;
    let entry = remove(&o, &server, &staff, &mid).await;
    assert!(wait_until(20, async || counts(&m, &server, &entry)).await, "who reads the channel applies it");
    assert!(wait_until(20, async || holds(&x, &server, &entry)).await, "the numbering has no hole");
    sleep_ms(2000).await; // nothing tells of a body that does not come
    assert!(!has_body(&x, &server, &entry) && !counts(&x, &server, &entry));
    assert_eq!(log(&x, &server).digest, log(&m, &server).digest, "equal logs all the same");

    role(&o, &server, &x, "moderator", &[&o, &m, &x]).await;
    assert!(wait_until(30, async || counts(&x, &server, &entry)).await, "our access changed, so the body is asked for again");
}

/// After a demotion: kept, put back, or nobody answered.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[allow(clippy::await_holding_lock)] // serializes harness tests; see other tests
async fn removal_of_a_demoted_moderator_stays_until_it_is_put_back() {
    let _g = test_guard();
    let _tmp = data_dir();
    let relay = MockRelay::new();
    let (mut o, m, x, server) = three_member_server(&relay, 134, 135, 136).await;
    let general = general_channel_of(&server);
    role(&o, &server, &m, "moderator", &[&o, &m, &x]).await;
    let mid = posted(&x, &[&o, &m], &server, &general, "spam").await;
    let entry = remove(&m, &server, &general, &mid).await;
    for n in [&o, &x] {
        assert!(wait_until(15, async || log(n, &server).item(&entry).is_some_and(|i| i.settled == Settled::Final)).await);
    }
    role(&o, &server, &m, "member", &[&o, &m, &x]).await;
    let (who, sid) = (m.master_id.clone(), server.clone());
    let told = wait_event(&mut o, std::time::Duration::from_secs(20), |ev| {
        matches!(ev, NetworkEvent::RemovalNotice { server_id, kind, person, count: 1 } if *server_id == sid && kind == "unanswered" && *person == who)
    })
    .await;
    assert!(told, "the owner is asked");
    assert!([&o, &m, &x].iter().all(|n| counts(n, &server, &entry)), "a demotion ends nothing by itself");
    assert!(wish(&m, &server, Wish::Remove { posts: vec![(mid.clone(), general.clone())], reason: why() }).await.is_err());

    let end = |put_back| Wish::End { person: m.master_id.clone(), device: None, put_back, lost_since: None };
    wish(&o, &server, end(false)).await.unwrap();
    for n in [&m, &x] {
        assert!(wait_until(15, async || log(n, &server).judged.ends.len() == 1).await);
        assert!(counts(n, &server, &entry), "kept");
    }
    // Hired again he writes under a new chain, and this time it is put back.
    role(&o, &server, &m, "moderator", &[&o, &m, &x]).await;
    let second = posted(&x, &[&o, &m], &server, &general, "no spam").await;
    let wrong = remove(&m, &server, &general, &second).await;
    assert!(wait_until(15, async || counts(&o, &server, &wrong)).await);
    role(&o, &server, &m, "member", &[&o, &m, &x]).await;
    wish(&o, &server, end(true)).await.unwrap();
    for n in [&o, &m, &x] {
        assert!(wait_until(15, async || !counts(n, &server, &wrong)).await, "put back on {}", n.device_id);
        assert!(counts(n, &server, &entry), "what was settled before stays");
    }
}

/// Written offline, demoted, hired again, online: nothing of it leaves.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[allow(clippy::await_holding_lock)] // serializes harness tests; see other tests
async fn removal_written_before_a_demotion_never_leaves_after_it() {
    let _g = test_guard();
    let _tmp = data_dir();
    let relay = MockRelay::new();
    let (o, m, x, server) = three_member_server(&relay, 137, 138, 139).await;
    let general = general_channel_of(&server);
    role(&o, &server, &m, "moderator", &[&o, &m, &x]).await;
    let (one, two) = (posted(&x, &[&o, &m], &server, &general, "one").await, posted(&x, &[&o, &m], &server, &general, "two").await);
    go_offline(&relay, &m, &server).await;
    let entry = remove(&m, &server, &general, &one).await;
    assert_eq!(m.store().removal_unsent(&server).len(), 1);
    role(&o, &server, &m, "member", &[&o, &x]).await;
    role(&o, &server, &m, "moderator", &[&o, &x]).await;
    relay.set_online(&m.device_id, true);
    assert!(wait_until(30, async || !holds(&m, &server, &entry)).await, "taken back at home");
    // What he removes now arrives, and the other never did.
    let later = remove(&m, &server, &general, &two).await;
    assert!(wait_until(20, async || counts(&o, &server, &later) && counts(&x, &server, &later)).await);
    assert!(!holds(&o, &server, &entry) && !holds(&x, &server, &entry));

    // Written offline with the role untouched, it leaves once he is caught up.
    go_offline(&relay, &m, &server).await;
    let third = posted(&x, &[&o], &server, &general, "three").await;
    let (ids, _) = wish(&m, &server, Wish::RemovePerson { person: x.master_id.clone(), from: None, reason: why() }).await.unwrap();
    relay.set_online(&m.device_id, true);
    assert!(wait_until(30, async || counts(&o, &server, &ids[0])).await, "it leaves late: {third}");
}

/// The staff member's copy of the post lost its imprint on the way. The author's own device
/// holds it and adds it, and the third gets it though the digests are equal.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[allow(clippy::await_holding_lock)] // serializes harness tests; see other tests
async fn removal_without_an_imprint_gets_one_from_who_holds_it() {
    let _g = test_guard();
    let _tmp = data_dir();
    let relay = MockRelay::new();
    let (o, m, x, server) = three_member_server(&relay, 141, 142, 143).await;
    let general = general_channel_of(&server);
    let mid = posted(&x, &[&o, &m], &server, &general, "a threat").await;
    let im = removal_log::tests::bench::imprint_by(&x.master_kp, &tag_kp(143), &server, &general, &x.store(), &mid);
    x.store().conn_execute_for_test(&format!("UPDATE channel_messages SET imprint = '{im}' WHERE message_id = '{mid}'"));
    let entry = remove(&o, &server, &general, &mid).await;
    let proven = |n: &TestNode| removal_log::stored_posts(&n.store(), &entry).is_ok_and(|p| p.first().is_some_and(|p| p.im.is_some()));
    for n in [&x, &m, &o] {
        assert!(wait_until(20, async || proven(n)).await, "{} holds the author's own word", n.device_id);
    }
    assert_eq!(log(&o, &server).digest, log(&m, &server).digest);
}

/// The owner's only other device is lost and removed. What it removed stays where it was
/// applied, and a member who was away applies it once the owner's new device vouched.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[allow(clippy::await_holding_lock)] // serializes harness tests; see other tests
async fn removal_by_a_lost_device_waits_for_the_owners_word() {
    let _g = test_guard();
    let _tmp = data_dir();
    let relay = MockRelay::new();
    let (lost, new, server) = t14l_owner_with_two_devices(&relay, 144, 145, 146).await;
    let mut m = spawn_node_on(&relay, 147, 147).await;
    join_and_wait(&mut m, &server).await;
    let general = general_channel_of(&server);
    let mid = posted(&m, &[&lost, &new], &server, &general, "spam").await;
    go_offline(&relay, &m, &server).await;
    let entry = remove(&lost, &server, &general, &mid).await;
    // Nobody else is there, so the two devices tell each other that they are caught up.
    assert!(wait_until(20, async || log(&new, &server).item(&entry).is_some_and(|i| i.settled == Settled::Final)).await);
    go_offline(&relay, &lost, &server).await;
    setting(&new, &server, "relay_catchup_secs", "0", &[&new]).await;
    new.cmd_tx.send(NodeCommand::RevokeDevice { device_peer_id: lost.device_id.clone(), mode: super::super::roster_book::RemoveMode::Retire, with_dependents: false }).await.unwrap();
    assert!(wait_until(20, async || new.revoked_devices(&new.master_id).contains(&lost.device_id)).await);
    // The member hears of the lost device before it hears of the entry, else it counts live.
    old_build::set(&new.db_path);
    relay.set_online(&m.device_id, true);
    assert!(wait_until(30, async || m.revoked_devices(&new.master_id).contains(&lost.device_id)).await, "the member hears that the device is gone");
    go_offline(&relay, &m, &server).await;
    old_build::unset(&new.db_path);
    relay.set_online(&m.device_id, true);
    assert!(wait_until(30, async || holds(&m, &server, &entry)).await, "the log arrives");
    sleep_ms(3000).await; // nothing tells of an entry that goes on waiting
    assert!(!counts(&m, &server, &entry), "nobody vouched yet");
    assert!(counts(&new, &server, &entry), "it stays where it was applied");

    // A day later the new device writes its daily word by itself.
    new.store().conn_execute_for_test("UPDATE removal_log SET arrived_ms = arrived_ms - 90000000;");
    removal_log::forget(&new.store());
    assert!(wait_until(40, async || counts(&m, &server, &entry)).await, "the owner's new device answers for the lost one");
    assert!(log(&m, &server).items.iter().any(|i| matches!(i.act(), Some(Act::Confirm { .. })) && i.device == new.device_id));
}

/// A page nobody asked for, and entries from somebody who is no member, change nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[allow(clippy::await_holding_lock)] // serializes harness tests; see other tests
async fn removal_page_nobody_asked_for_is_dropped() {
    let _g = test_guard();
    let _tmp = data_dir();
    let relay = MockRelay::new();
    let (o, m, server) = owner_and_member_on(&relay, 148, 149).await;
    let general = general_channel_of(&server);
    let mid = posted(&m, &[&o], &server, &general, "spam").await;
    go_offline(&relay, &o, &server).await;
    let entry = remove(&o, &server, &general, &mid).await;
    let row = o.store().removal_row(&hex::encode(entry)).unwrap().unwrap();
    let wire = super::super::removal_sync::wire_of(&row, &log(&o, &server), &super::super::removal_sync::Sight::all_of([general.as_str()]));
    // The owner's device never sent it, so only what is carried here could bring it.
    removal_log::old_build::set(&o.db_path);
    relay.set_online(&o.device_id, true);
    expect_olm_confirmed(&o, &m, 20).await;
    let page = super::super::types::HavenMessage::RemovalPage { server_id: server.clone(), nonce: 7, entries: vec![wire.clone()].into(), heads: Vec::new(), line: None, more: false };
    carry_as_in(&o, &m, &server, page).await;
    sleep_ms(2500).await; // nothing tells of a page that was dropped
    assert!(!holds(&m, &server, &entry), "an unasked page was taken");
}

/// No entry ever enters a push buffer: one place packs them, and it knows only the topic
/// frame and the Olm copy into a room.
#[test]
fn no_removal_entry_enters_a_push_buffer() {
    fn walk(dir: &std::path::Path, files: &mut Vec<(String, String)>) {
        for entry in std::fs::read_dir(dir).unwrap().flatten() {
            let path = entry.path();
            if path.is_dir() {
                walk(&path, files);
            } else if path.extension().is_some_and(|e| e == "rs") {
                files.push((path.file_name().unwrap().to_string_lossy().into_owned(), std::fs::read_to_string(&path).unwrap()));
            }
        }
    }
    let mut files = Vec::new();
    walk(&std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src"), &mut files);
    let ours: Vec<&(String, String)> = files.iter().filter(|(name, _)| name.starts_with("removal_") && !name.contains("tests")).collect();
    assert!(ours.len() > 6);
    for (name, text) in &ours {
        for way in ["SendChannelDirect", "SendToRoom ", "SendDirect", "push_", "fan_to_own_siblings"] {
            assert!(!text.contains(way), "{name} sends by {way}");
        }
    }
    let packs: Vec<&String> = files.iter().filter(|(name, text)| !name.contains("test") && text.contains("MessageEnvelope::RemovalEntries { sid: ")).map(|(name, _)| name).collect();
    assert_eq!(packs, ["removal_sync.rs"], "one place packs entries");
}
