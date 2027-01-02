//! Server storage boxes, the list over whole nodes: a statement one of them holds reaches a
//! joiner through the sync, and nothing of it is readable by the relay.

use super::*;
use crate::node::pool_wire::{NodeBody, ScopeMade, Statement, StatementBody};
use crate::storage::messages::server_boxes::{StatementRow, StatementState};

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[allow(clippy::await_holding_lock)] // serializes harness tests vs the global resolver
async fn sn_c12_a_joiner_takes_the_list() {
    let _g = test_guard();
    let global_tmp = crate::test_tmp::tempdir().expect("global tmp");
    unsafe { std::env::set_var("HOLLOW_DATA_DIR", global_tmp.path()); }
    let relay = MockRelay::new();
    relay.start_wiretap();
    let (o_master, j_master) = (NativeKeypair::from_secret_bytes(&seed_bytes(194)), NativeKeypair::from_secret_bytes(&seed_bytes(195)).peer_id());
    let mut o = spawn_node_with_friends(&relay, 194, 196, &[&j_master]).await;
    let mut j = spawn_node_with_friends(&relay, 195, 197, &[&o_master.peer_id()]).await;
    expect_dm_pair_ready(&relay, &o, &j, 15).await;
    let sid = create_server_and_wait(&mut o, "With A Box").await;

    let (node, now) = (ed25519_dalek::SigningKey::from_bytes(&[77; 32]), crate::node::types::now_ms());
    let proof = ScopeMade::sign(&node, &sid, &o.master_id, now / 1000).unwrap().proof;
    let body = NodeBody { endpoint: "https://box.example.com/".into(), active: true, quota: 1 << 30, max_file: 0, keep_days: 0, created: now / 1000, proof };
    let key = node.verifying_key().to_bytes();
    let device = NativeKeypair::from_secret_bytes(&seed_bytes(196));
    let st = Statement::sign(&o_master, &device, &sid, key, now, &StatementBody::Node(body)).unwrap();
    assert_eq!((&st.by, &st.dev), (&o.master_id, &o.device_id), "premise");
    let row = StatementRow {
        kind: st.kind.clone(), node_key: hex::encode(key), by: st.by.clone(), at_ms: now, id: hex::encode(st.id(&sid)), text: st.encode(), state: StatementState::Counts, own: true,
    };
    o.store().server_statement_put(&sid, &row, now).unwrap();
    let digest = crate::node::server_nodes::wire_digest(&o.db_path, &o.passphrase, &sid).expect("a counting statement");

    j.cmd_tx
        .send(NodeCommand::JoinServer { server_id: sid.clone(), twitch_proof_json: None, nsfw_confirmed: false, owner_pin: None, join_key: invite_key(&sid) })
        .await
        .unwrap();
    let joined = wait_event(&mut j, std::time::Duration::from_secs(10), |ev| matches!(ev, NetworkEvent::ServerJoined { server_id, .. } if *server_id == sid)).await;
    assert!(joined, "J joins");
    assert!(
        wait_until(20, async || crate::node::server_nodes::wire_digest(&j.db_path, &j.passphrase, &sid).as_deref() == Some(&digest)).await,
        "J has the same list"
    );
    for secret in [digest.as_str(), "box.example.com", &hex::encode(key)] {
        assert!(relay.wiretap().readable(secret).is_empty(), "never in the clear: {secret}");
    }
}
