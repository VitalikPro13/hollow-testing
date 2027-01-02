//! Server storage boxes, app side, over whole nodes: a server without a box looks on the
//! wire as it did before there were any, and one with a statement says so to its members.

use super::*;
use crate::storage::messages::server_boxes::{StatementRow, StatementState};

/// Every message this process wraps for the Olm lane while it lives, which no wiretap at
/// the relay can read.
struct Tap;

impl Tap {
    fn start() -> Tap {
        *crate::node::olm_lane::CARRIED_TAP.lock().unwrap_or_else(|e| e.into_inner()) = Some(Vec::new());
        Tap
    }

    /// The messages so far, as JSON.
    fn messages(&self) -> Vec<serde_json::Value> {
        let heard = crate::node::olm_lane::CARRIED_TAP.lock().unwrap_or_else(|e| e.into_inner()).clone().unwrap_or_default();
        heard.iter().map(|json| serde_json::from_str::<serde_json::Value>(json).unwrap()["msg"].clone()).collect()
    }
}

impl Drop for Tap {
    fn drop(&mut self) {
        *crate::node::olm_lane::CARRIED_TAP.lock().unwrap_or_else(|e| e.into_inner()) = None;
    }
}

const NEW: [&str; 6] = ["storage_pass_ask", "storage_pass_grant", "server_nodes_ask", "server_nodes_page", "node_orders", "node_reach"];
const TABLES: [&str; 6] = ["server_nodes", "node_orders", "pool_losses", "removed_seen", "pool_passes", "box_choices"];

fn is(msg: &serde_json::Value, kind: &str) -> bool {
    msg["type"] == kind
}

/// Joins, a file and a kick in a server without a box: no new message, field or row, and
/// nothing a relay could read.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[allow(clippy::await_holding_lock)] // serializes harness tests vs the global resolver
async fn sn_f0a4_a_server_without_a_box_sends_nothing_new() {
    let _g = test_guard();
    let global_tmp = crate::test_tmp::tempdir().expect("global tmp");
    unsafe { std::env::set_var("HOLLOW_DATA_DIR", global_tmp.path()); }
    let tap = Tap::start();
    let relay = MockRelay::new();
    relay.start_wiretap();
    let (o, m, x, server_id) = three_member_server(&relay, 186, 187, 188).await;
    expect_mls_group(&[&o, &m, &x], &server_id, 25).await;

    let src = global_tmp.path().join("plan.bin");
    std::fs::write(&src, b"a file for three").expect("write src file");
    o.cmd_tx
        .send(NodeCommand::SendFile(Box::new(crate::node::types::SendFilePayload {
            peer_id: None,
            server_id: Some(server_id.clone()),
            channel_id: Some(format!("{}-general", &server_id[..8])),
            file_path: src.to_str().unwrap().to_string(),
            message_id: "boxless-file-1".to_string(),
            message_text: "the plan".to_string(),
            vthumb: None,
            override_width: None,
            override_height: None,
            voice: false,
            poster: None,
            album: None,
            read: None,
        })))
        .await
        .unwrap();
    let has_card = |n: &TestNode| {
        n.store()
            .conn_for_test()
            .query_row("SELECT COUNT(*) FROM files WHERE context_type = 'channel'", [], |r| r.get::<_, i64>(0))
            .is_ok_and(|n| n > 0)
    };
    assert!(wait_until(20, async || has_card(&m) && has_card(&x)).await, "premise: the file's card reached both");

    o.cmd_tx.send(NodeCommand::KickMember { server_id: server_id.clone(), peer_id: x.master_id.clone() }).await.unwrap();
    assert!(
        wait_until(20, async || m.live_server_state(&server_id).await.is_some_and(|s| !s.is_member(&x.master_id))).await,
        "premise: M sees X kicked"
    );
    sleep_ms(1500).await;

    let heard = tap.messages();
    assert!(
        heard.iter().any(|m| is(m, "sync_request")) && heard.iter().any(|m| is(m, "sync_response")),
        "premise: the tap hears syncs"
    );
    for msg in &heard {
        assert!(!NEW.iter().any(|kind| is(msg, kind)), "{msg}");
        if is(msg, "sync_request") || is(msg, "sync_response") {
            assert!(msg.get("nd").is_none(), "{msg}");
        }
    }
    for (who, node) in [("O", &o), ("M", &m), ("X", &x)] {
        for table in TABLES {
            let rows: i64 = node.store().conn_for_test().query_row(&format!("SELECT COUNT(*) FROM {table}"), [], |r| r.get(0)).unwrap();
            assert_eq!(rows, 0, "{who}: {table}");
        }
    }
    let leaks = relay.wiretap().lane_leaks();
    assert!(leaks.is_empty(), "{leaks:?}");
}

/// A member with a statement names its list to a joiner: in its answer, never readable by
/// the relay.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[allow(clippy::await_holding_lock)] // serializes harness tests vs the global resolver
async fn sn_f0a4_a_joiner_hears_that_there_is_a_list() {
    let _g = test_guard();
    let global_tmp = crate::test_tmp::tempdir().expect("global tmp");
    unsafe { std::env::set_var("HOLLOW_DATA_DIR", global_tmp.path()); }
    let tap = Tap::start();
    let relay = MockRelay::new();
    relay.start_wiretap();
    let (o_master, j_master) = (NativeKeypair::from_secret_bytes(&seed_bytes(189)).peer_id(), NativeKeypair::from_secret_bytes(&seed_bytes(190)).peer_id());
    let mut o = spawn_node_with_friends(&relay, 189, 189, &[&j_master]).await;
    let mut j = spawn_node_with_friends(&relay, 190, 190, &[&o_master]).await;
    expect_dm_pair_ready(&relay, &o, &j, 15).await;
    let server_id = create_server_and_wait(&mut o, "With A Box").await;
    let row = StatementRow {
        kind: "node".into(),
        node_key: "ab".repeat(32),
        by: o.master_id.clone(),
        at_ms: 1,
        id: "cd".repeat(32),
        text: "{}".into(),
        state: StatementState::Counts,
        own: true,
    };
    o.store().server_statement_put(&server_id, &row, 1).unwrap();
    let digest = crate::node::server_nodes::wire_digest(&o.db_path, &o.passphrase, &server_id).expect("a counting statement");

    j.cmd_tx
        .send(NodeCommand::JoinServer { server_id: server_id.clone(), twitch_proof_json: None, nsfw_confirmed: false, owner_pin: None, join_key: invite_key(&server_id) })
        .await
        .unwrap();
    let joined = wait_event(&mut j, std::time::Duration::from_secs(10), |ev| matches!(ev, NetworkEvent::ServerJoined { server_id: sid, .. } if *sid == server_id)).await;
    assert!(joined, "J joins");
    let named = |kind: &str| tap.messages().iter().any(|m| is(m, kind) && m["server_id"] == server_id.as_str() && m["nd"] == digest.as_str());
    assert!(wait_until(20, async || named("sync_response")).await, "O's answer names its list");
    assert!(relay.wiretap().readable(&digest).is_empty(), "never in the clear");
    assert!(j.store().server_statements(&server_id).unwrap().is_empty(), "nothing is taken from it yet");
}
