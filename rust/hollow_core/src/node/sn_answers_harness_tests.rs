//! A person's answers about storage boxes over whole nodes: a tap reaches his other device at
//! once, or when it is back, and nobody else speaks for him.

use super::*;
use crate::node::types::HavenMessage;
use crate::storage::messages::server_boxes::{BoxAnswer, BoxChoice, SharedAnswer, EVERYBODY};

const SERVER: &str = "5e1f5e1f5e1f5e1f5e1f5e1f5e1f5e1f5e1f5e1f";

/// What a tap does on `node`: the row, then the node told.
async fn taps(node: &TestNode, person: &str, answer: Option<BoxAnswer>) {
    let (store, now) = (node.store(), crate::node::types::now_ms());
    match answer {
        Some(answer) => store.box_choice_set(SERVER, &BoxChoice { person: person.into(), answer, until_ms: 0 }, now).unwrap(),
        None => store.box_choice_clear(SERVER, person, now).unwrap(),
    }
    node.cmd_tx.send(NodeCommand::BoxAnswered { server: SERVER.into(), person: person.into() }).await.unwrap();
}

fn says(node: &TestNode, person: &str) -> Option<BoxAnswer> {
    node.store().box_choice(SERVER, person).unwrap().map(|c| c.answer)
}

fn list(person: &str, answer: &str, at_ms: i64) -> HavenMessage {
    let word = SharedAnswer { server: SERVER.into(), person: person.into(), answer: answer.into(), until_ms: 0, at_ms };
    HavenMessage::FriendListSync { friends: Vec::new(), removed: Vec::new(), blocks: Vec::new(), box_answers: vec![word].into() }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[allow(clippy::await_holding_lock)] // serializes harness tests vs the global resolver
async fn sn_answers_a_tap_counts_on_every_device() {
    let _g = test_guard();
    let global_tmp = crate::test_tmp::tempdir().expect("global tmp");
    unsafe { std::env::set_var("HOLLOW_DATA_DIR", global_tmp.path()); }
    let relay = MockRelay::new();
    relay.start_wiretap();
    let ann = NativeKeypair::from_secret_bytes(&seed_bytes(9)).peer_id();
    let (d1, d2, x) = siblings_and_friend(&relay, [60, 61, 62, 63, 64], &[]).await;
    taps(&d1, &ann, Some(BoxAnswer::Yes)).await;
    assert!(wait_until(15, async || says(&d2, &ann) == Some(BoxAnswer::Yes)).await, "online, at once");
    taps(&d2, &ann, Some(BoxAnswer::No)).await;
    assert!(wait_until(15, async || says(&d1, &ann) == Some(BoxAnswer::No)).await, "the newest tap, on whichever device");

    // Away: a yes to everybody, and the no taken back. Neither is told to a device that is not
    // there, so only the list at their next meeting can bring them.
    relay.suspend(&d2.device_id);
    relay.expire_session(&d2.device_id);
    assert!(wait_until(15, async || !d1.sees_peer(&d2.device_id).await).await, "premise: it is gone");
    taps(&d1, EVERYBODY, Some(BoxAnswer::Yes)).await;
    taps(&d1, &ann, None).await;
    let d2 = restart_node(&relay, d2, 60, 62).await;
    assert!(
        wait_until(20, async || says(&d2, EVERYBODY) == Some(BoxAnswer::Yes) && says(&d2, &ann).is_none()).await,
        "back from away: {:?} {:?}",
        says(&d2, EVERYBODY),
        says(&d2, &ann),
    );
    let mut d1 = d1;
    flush_frames(&relay, &mut d1).await;
    assert_eq!(says(&d1, &ann), None, "its older no does not come back with it");
    assert!(x.store().box_answers_shared().unwrap().is_empty(), "a friend hears nothing of it");
    assert!(relay.wiretap().readable(SERVER).is_empty(), "nor does the relay");
}

/// Only a device of ours answers for us.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[allow(clippy::await_holding_lock)] // serializes harness tests vs the global resolver
async fn sn_answers_a_friend_gives_none_for_us() {
    let _g = test_guard();
    let global_tmp = crate::test_tmp::tempdir().expect("global tmp");
    unsafe { std::env::set_var("HOLLOW_DATA_DIR", global_tmp.path()); }
    let relay = MockRelay::new();
    let ann = NativeKeypair::from_secret_bytes(&seed_bytes(9)).peer_id();
    let (d1, mut d2, x) = siblings_and_friend(&relay, [70, 71, 72, 73, 74], &[]).await;
    let now = crate::node::frame_auth::now_ms();
    carry_and_settle(&x, &mut d2, list(&ann, "yes", now)).await;
    assert_eq!(says(&d2, &ann), None, "a friend allowed a box for us");
    carry_and_settle(&d1, &mut d2, list(&ann, "yes", now)).await;
    assert_eq!(says(&d2, &ann), Some(BoxAnswer::Yes), "control: our own device does");
    carry_and_settle(&x, &mut d2, list(&ann, "no", now + 1)).await;
    assert_eq!(says(&d2, &ann), Some(BoxAnswer::Yes));
}
