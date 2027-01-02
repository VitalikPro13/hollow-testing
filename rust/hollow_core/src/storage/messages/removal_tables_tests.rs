use rusqlite::Connection;

use crate::storage::MessageStore;

const KEY: &str = "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff";

fn store(tmp: &crate::test_tmp::TestDir, name: &str) -> MessageStore {
    MessageStore::open(tmp.path().join(name).to_str().unwrap(), KEY).unwrap()
}

const TABLES: [&str; 4] = ["removal_log", "removed_posts", "removal_erase_queue", "profile_resets"];

fn columns(conn: &Connection, table: &str) -> Vec<String> {
    let mut stmt = conn.prepare("SELECT name FROM pragma_table_info(?1) ORDER BY cid").unwrap();
    stmt.query_map([table], |r| r.get(0)).unwrap().map(Result::unwrap).collect()
}

fn count(conn: &Connection, sql: &str) -> i64 {
    conn.query_row(sql, [], |r| r.get(0)).unwrap()
}

/// A database as 0.15.3 left it: every table of this build without what staff removal adds.
fn as_0153(conn: &Connection) {
    for table in TABLES {
        conn.execute_batch(&format!("DROP TABLE {table}")).unwrap();
    }
    conn.execute_batch(
        "ALTER TABLE channel_messages DROP COLUMN imprint;
         ALTER TABLE channel_messages DROP COLUMN removed_by;
         ALTER TABLE message_edits DROP COLUMN prev_imprint;",
    )
    .unwrap();
}

#[test]
fn a_0153_database_opens_and_keeps_its_rows() {
    let tmp = crate::test_tmp::tempdir().unwrap();
    let old = store(&tmp, "old.db");
    as_0153(old.conn_for_test());
    old.conn_for_test()
        .execute_batch(
            "INSERT INTO channel_messages (server_id, channel_id, sender_id, text, is_mine, timestamp, message_id, signature)
             VALUES ('s', 'c', 'alex', 'searchable words', 0, 5, 'm', 'sig');
             INSERT INTO message_edits (message_id, old_text, new_text, edited_at) VALUES ('m', 'old', 'searchable words', 6);",
        )
        .unwrap();
    drop(old);
    // Under another name: a path this process opened before skips its schema.
    std::fs::rename(tmp.path().join("old.db"), tmp.path().join("new.db")).unwrap();
    let new = store(&tmp, "new.db");
    let conn = new.conn_for_test();
    let row: (String, Option<String>, Option<String>, Option<String>) = conn
        .query_row("SELECT text, signature, imprint, removed_by FROM channel_messages WHERE message_id = 'm'", [], |r| {
            Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?))
        })
        .unwrap();
    assert_eq!(row, ("searchable words".into(), Some("sig".into()), None, None));
    let edit: (String, Option<String>) = conn.query_row("SELECT old_text, prev_imprint FROM message_edits", [], |r| Ok((r.get(0)?, r.get(1)?))).unwrap();
    assert_eq!(edit, ("old".into(), None));
    assert_eq!(count(conn, "SELECT COUNT(*) FROM channel_messages_fts WHERE channel_messages_fts MATCH 'searchable'"), 1, "still found");
    for table in TABLES {
        assert_eq!(count(conn, &format!("SELECT COUNT(*) FROM {table}")), 0, "{table}");
    }
}

/// Three tracks write these by name.
#[test]
fn the_columns_are_the_frozen_ones() {
    let tmp = crate::test_tmp::tempdir().unwrap();
    let store = store(&tmp, "messages.db");
    let conn = store.conn_for_test();
    let named = |table| columns(conn, table).join(" ");
    assert_eq!(named("removal_log"), "seq entry_id server_id by_master device rank chain n at_ms kind head sig device_sig body posts arrived_ms state counts_mark");
    assert_eq!(named("removed_posts"), "server_id message_id author channel_id entry_id timestamp file_id text imprint versions row_json text_erased removed_ms");
    assert_eq!(named("removal_erase_queue"), "id server_id entry_id author message_id file_id step done_ts done_mid queued_ms");
    assert_eq!(named("profile_resets"), "server_id person entry_id parts version_at keep_off");
    assert_eq!(count(conn, "SELECT COUNT(*) FROM sqlite_master WHERE name LIKE '%rank%'"), 0, "a rank only this device remembers would decide differently elsewhere");
}

/// A fork is evidence, so two entries may stand at one number; one id, one mark and one
/// post of one author may not.
#[test]
fn the_keys_keep_a_fork_and_refuse_a_double() {
    let tmp = crate::test_tmp::tempdir().unwrap();
    let store = store(&tmp, "messages.db");
    let conn = store.conn_for_test();
    let entry = |id: &str, mark: Option<i64>| {
        conn.execute(
            "INSERT INTO removal_log (entry_id, server_id, by_master, device, rank, chain, n, at_ms, kind, head, sig, device_sig, arrived_ms, counts_mark)
             VALUES (?1, 's', 'mia', 'pc', 64, 'chain', 12, 1, 1, x'00', x'00', x'00', 1, ?2)",
            rusqlite::params![id, mark],
        )
    };
    entry("a", Some(1)).unwrap();
    entry("b", None).unwrap();
    entry("c", None).unwrap();
    assert!(entry("a", None).is_err(), "one entry twice");
    assert!(entry("d", Some(1)).is_err(), "two entries at one mark");
    let post = |mid: &str, author: &str| {
        conn.execute(
            "INSERT INTO removed_posts (message_id, author, server_id, channel_id, entry_id, removed_ms) VALUES (?1, ?2, 's', 'c', 'a', 1)",
            [mid, author],
        )
    };
    post("m", "alex").unwrap();
    post("m", "mallory").unwrap();
    assert!(post("m", "alex").is_err());
}

/// `Eraser::erase_text(server, author, mids)` on a device that holds neither the post nor
/// the entry that removed it: the act names no channel and the call no entry.
#[test]
fn the_owners_erase_is_marked_on_a_device_that_knows_no_removal() {
    let tmp = crate::test_tmp::tempdir().unwrap();
    let store = store(&tmp, "messages.db");
    store.conn_for_test()
        .execute("INSERT INTO removed_posts (message_id, author, server_id, text_erased, removed_ms) VALUES ('m', 'alex', 's', 1766700000000, 5)", [])
        .unwrap();
    assert_eq!(count(store.conn_for_test(), "SELECT text_erased FROM removed_posts WHERE channel_id IS NULL AND entry_id IS NULL"), 1766700000000);
    store.conn_for_test().execute("INSERT INTO removed_posts (message_id, author, server_id, removed_ms) VALUES ('n', 'alex', 's', 5)", []).unwrap();
    assert_eq!(count(store.conn_for_test(), "SELECT COUNT(*) FROM removed_posts WHERE text_erased IS NULL"), 1, "no date without an erase");
}

/// An older id says nothing of its server, so another server's staff can name it.
#[test]
fn a_mark_of_one_server_leaves_room_for_the_others() {
    let tmp = crate::test_tmp::tempdir().unwrap();
    let store = store(&tmp, "messages.db");
    for server in ["a server of his own", "the real server"] {
        store.conn_for_test()
            .execute(
                "INSERT INTO removed_posts (message_id, author, server_id, channel_id, entry_id, removed_ms) VALUES ('0f0f', 'alex', ?1, 'c', ?1, 1)",
                [server],
            )
            .unwrap();
    }
}
