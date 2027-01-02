//! Server storage boxes, base of the app: the placement queue keyed by (file, box). The
//! upgrade of 0.16's table (the only record of what still has to reach a box), rows of one
//! file on two boxes, and files prepared before their author allowed any box.

use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use rusqlite::types::Value;
use rusqlite::{params, Connection};
use tokio::sync::mpsc;

use super::blob::{BlobId, BlobIndex};
use super::blob_place::{self, PlaceTransport, DROPPED, NOT_ALLOWED, PLACED, QUEUED, UPLOADING, WAITING};
use super::blob_send::{self, StatusFacts};
use super::hbp_client::{CipherSource, HbpError, Multipart, NodeTarget, Stored, UploadObserver, Writer};
use super::node_offer::tests::{self as off, Ident};
use super::node_offer::{self, NodeAddr, OwnBody};
use super::types::NetworkEvent;
use crate::storage::messages::{migrate_placements, NewPlacement, PlacementSet, RowV4};
use crate::storage::messages::{MAX_PLACEMENTS, MAX_TOMBSTONES, MID_REBUILD, NOT_ALLOWED_KEEP_MS};
use crate::storage::MessageStore;

const DEV: &str = "dev-me";
const MID: &str = "0123456789abcdef0123456789abcdef";
const DAY: i64 = 86_400_000;
/// Every column 0.16 wrote, in a fixed order.
const COLS: &str = "file_id, node_id, idx, state, tries, next_at, placed_at, device, size, queued_at, lane, why, mp_json, sent, node_only, kind, blob_id";

fn pass() -> String {
    "ab".repeat(32)
}

fn memory() -> MessageStore {
    MessageStore::open(":memory:", &pass()).unwrap()
}

fn path_in(dir: &crate::test_tmp::TestDir, name: &str) -> String {
    dir.path().join(name).to_string_lossy().into_owned()
}

/// A connection without the store's schema step, as the file lies there.
fn raw(path: &str, journal: &str) -> Connection {
    let conn = Connection::open(path).unwrap();
    conn.execute_batch(&format!("PRAGMA key = \"x'{}'\"; PRAGMA journal_mode = {journal}; PRAGMA busy_timeout = 10000;", pass())).unwrap();
    conn
}

/// Every row with every column.
fn dump(conn: &Connection) -> Vec<Vec<Value>> {
    let mut st = conn.prepare(&format!("SELECT {COLS} FROM blob_placements ORDER BY file_id, node_id")).unwrap();
    st.query_map([], |r| (0..17).map(|i| r.get::<_, Value>(i)).collect()).unwrap().collect::<Result<_, _>>().unwrap()
}

/// How many columns the key has: 1 in 0.16, 2 here.
fn key_columns(conn: &Connection) -> i64 {
    conn.query_row("SELECT COUNT(*) FROM pragma_table_info('blob_placements') WHERE pk > 0", [], |r| r.get(0)).unwrap()
}

/// The table exactly as 0.16 makes it: its `CREATE TABLE`, then each column it added.
const TABLE_016: &str = "CREATE TABLE IF NOT EXISTS blob_placements (
        file_id   TEXT PRIMARY KEY,
        node_id   TEXT NOT NULL,
        idx       BLOB NOT NULL,
        state     TEXT NOT NULL,
        tries     INTEGER NOT NULL DEFAULT 0,
        next_at   INTEGER,
        placed_at INTEGER
    )";
const ADDED_016: &[&str] = &[
    "device TEXT",
    "size INTEGER",
    "queued_at INTEGER",
    "lane TEXT",
    "why TEXT",
    "mp_json TEXT",
    "sent INTEGER",
    "node_only INTEGER",
    "kind TEXT NOT NULL DEFAULT 'place'",
    "blob_id TEXT",
];
const INDEX_016: &str = "CREATE INDEX IF NOT EXISTS idx_blob_placements_device ON blob_placements (device, state)";

/// Gives `conn`'s queue 0.16's table, its rows kept.
fn back_to_016(conn: &Connection) {
    conn.execute_batch("ALTER TABLE blob_placements RENAME TO newer; DROP INDEX idx_blob_placements_device;").unwrap();
    conn.execute_batch(TABLE_016).unwrap();
    for col in ADDED_016 {
        conn.execute_batch(&format!("ALTER TABLE blob_placements ADD COLUMN {col};")).unwrap();
    }
    conn.execute_batch(&format!("INSERT INTO blob_placements ({COLS}) SELECT {COLS} FROM newer; DROP TABLE newer; {INDEX_016};")).unwrap();
}

const HALF: &str = r#"{"part_size":16777216,"parts":9,"upload":"0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a"}"#;

/// One row per thing 0.16 can leave behind, each column filled somewhere.
fn rows_of_016(conn: &Connection) {
    let sql = format!("INSERT INTO blob_placements ({COLS}) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17)");
    type Row<'a> = (&'a str, &'a [u8], &'a str, i64, Option<i64>, Option<i64>, Option<&'a str>, &'a str, Option<&'a str>, Option<&'a str>, i64, &'a str, Option<&'a str>);
    let rows: &[Row<'_>] = &[
        ("a-queued", b"index a", "queued", 0, None, None, Some(DEV), "small", None, None, 0, "place", None),
        ("b-half", b"index b", "uploading", 2, None, None, Some(DEV), "large", None, Some(HALF), 50, "place", None),
        ("c-waits", b"index c", "waiting", 7, Some(99), None, Some(DEV), "small", Some("daily"), None, 5, "place", None),
        ("d-placed", b"index d", "placed", 1, None, Some(77), Some(DEV), "small", None, None, 9, "place", None),
        ("e-failed", b"", "failed", 3, None, None, Some(DEV), "small", Some("local"), None, 0, "place", None),
        ("f-dropped", b"index f", "dropped", 0, None, None, Some(DEV), "large", Some("node_changed"), None, 0, "place", None),
        ("g-delete", b"", "queued", 4, Some(55), None, Some(DEV), "small", None, None, 9, "delete", Some("cd")),
        ("h-abort", b"", "queued", 1, None, None, Some(DEV), "large", None, Some(HALF), 50, "abort", Some("ef")),
        ("i-other", b"index i", "queued", 0, None, None, Some("dev-other"), "small", None, None, 0, "place", None),
        ("j-legacy", b"index j", "dropped", 0, None, None, None, "small", Some("legacy"), None, 0, "place", None),
    ];
    for (i, (fid, idx, state, tries, next_at, placed_at, device, lane, why, mp, sent, kind, blob_id)) in rows.iter().enumerate() {
        conn.execute(
            &sql,
            params![fid, "box-1", idx, state, tries, next_at, placed_at, device, 1_000 + i as i64, 2_000 + i as i64, lane, why, mp, sent, (i % 2) as i64, kind, blob_id],
        )
        .unwrap();
    }
}

/// A closed database as 0.16 left it, and its rows.
fn old_db(dir: &crate::test_tmp::TestDir) -> (String, Vec<Vec<Value>>) {
    let path = path_in(dir, "old.db");
    let s = MessageStore::open(&path, &pass()).unwrap();
    back_to_016(s.conn_for_test());
    rows_of_016(s.conn_for_test());
    let rows = dump(s.conn_for_test());
    assert_eq!((rows.len(), key_columns(s.conn_for_test())), (10, 1), "premise: 0.16's table, full");
    (path, rows)
}

/// `path` under a name this process has never opened: what the next start finds.
fn next_start(dir: &crate::test_tmp::TestDir, path: &str, name: &str) -> String {
    let to = path_in(dir, name);
    std::fs::copy(path, &to).unwrap();
    to
}

// ── the rebuild ─────────────────────────────────────────────────────────────

#[test]
fn sn_f0a_a_016_database_keeps_every_placement() {
    let dir = crate::test_tmp::tempdir().unwrap();
    let (old, rows) = old_db(&dir);
    let s = MessageStore::open(&next_start(&dir, &old, "new.db"), &pass()).unwrap();
    let conn = s.conn_for_test();
    assert_eq!(key_columns(conn), 2, "the table is keyed by file and box");
    assert_eq!(dump(conn), rows, "every row with every column");
    let objects: Vec<String> = conn
        .prepare("SELECT name FROM sqlite_master WHERE name LIKE '%blob_placements%' AND name NOT LIKE 'sqlite_auto%' ORDER BY name")
        .and_then(|mut st| st.query_map([], |r| r.get(0))?.collect())
        .unwrap();
    assert_eq!(objects, ["blob_placements", "idx_blob_placements_device"], "nothing of the rebuild stays");
    let half = s.placement_on(DEV, "b-half", "box-1").unwrap();
    assert_eq!((half.state.as_str(), half.mp_json.as_deref(), half.sent), (UPLOADING, Some(HALF), 50), "the half upload can go on");
}

/// A development build of 0.16 (S5) had seven columns and rows of no device.
#[test]
fn sn_f0a_the_first_table_of_all_is_brought_along() {
    let dir = crate::test_tmp::tempdir().unwrap();
    let old = path_in(&dir, "s5.db");
    {
        let s = MessageStore::open(&old, &pass()).unwrap();
        s.conn_for_test()
            .execute_batch(&format!("DROP TABLE blob_placements; {TABLE_016}; INSERT INTO blob_placements (file_id, node_id, idx, state) VALUES ('f', 'n', X'01', 'queued');"))
            .unwrap();
    }
    let s = MessageStore::open(&next_start(&dir, &old, "new.db"), &pass()).unwrap();
    assert_eq!(key_columns(s.conn_for_test()), 2);
    let (state, kind): (String, String) =
        s.conn_for_test().query_row("SELECT state, kind FROM blob_placements WHERE file_id = 'f'", [], |r| Ok((r.get(0)?, r.get(1)?))).unwrap();
    assert_eq!((state.as_str(), kind.as_str()), (DROPPED, "place"), "a row of no device is kept and retired, never run");
}

/// The process dies while the old table is already dropped and every page is written out.
/// WAL is every platform but the iPhone, whose rollback journal is TRUNCATE.
#[test]
fn sn_f0a_a_rebuild_killed_in_the_middle_leaves_the_old_table() {
    for journal in ["WAL", "TRUNCATE"] {
        let dir = crate::test_tmp::tempdir().unwrap();
        let (old, rows) = old_db(&dir);
        let dead = path_in(&dir, "dead.db");
        let conn = raw(&old, journal);
        let (from, to) = (old.clone(), dead.clone());
        MID_REBUILD.with(|h| {
            *h.borrow_mut() = Some(Box::new(move |conn: &Connection| {
                conn.cache_flush().unwrap();
                let log = if journal == "WAL" { "-wal" } else { "-journal" };
                let written = std::fs::copy(format!("{from}{log}"), format!("{to}{log}")).unwrap();
                assert!(written > 0, "premise: the unfinished rebuild is on disk");
                std::fs::copy(&from, &to).unwrap();
                Err("killed".into())
            }));
        });
        MessageStore::init_schema(&conn).unwrap();
        drop(conn);

        let found = raw(&dead, journal);
        assert_eq!(key_columns(&found), 1, "{journal}: 0.16's table stands");
        assert_eq!(dump(&found), rows, "{journal}: with every row");
        drop(found);
        let s = MessageStore::open(&dead, &pass()).unwrap();
        assert_eq!((key_columns(s.conn_for_test()), dump(s.conn_for_test())), (2, rows), "{journal}: the next start does it");
    }
}

#[test]
fn sn_f0a_a_second_start_rebuilds_nothing_and_takes_no_lock() {
    let dir = crate::test_tmp::tempdir().unwrap();
    let (old, rows) = old_db(&dir);
    let first = next_start(&dir, &old, "first.db");
    drop(MessageStore::open(&first, &pass()).unwrap());
    MID_REBUILD.with(|h| *h.borrow_mut() = Some(Box::new(|_| panic!("rebuilt again"))));
    let second = next_start(&dir, &first, "second.db");
    let s = MessageStore::open(&second, &pass()).unwrap();
    assert_eq!(dump(s.conn_for_test()), rows);
    let writer = raw(&second, "WAL");
    writer.execute_batch("BEGIN IMMEDIATE;").unwrap();
    let conn = raw(&second, "WAL");
    conn.execute_batch("PRAGMA busy_timeout = 0;").unwrap();
    migrate_placements(&conn).expect("a converted table asks for no write lock");
    assert!(MID_REBUILD.with(|h| h.borrow_mut().take()).is_some());
}

/// The app and the push fetch open the store at the same moment after an update.
#[test]
fn sn_f0a_two_processes_at_once_rebuild_it_once() {
    let dir = crate::test_tmp::tempdir().unwrap();
    let (old, rows) = old_db(&dir);
    let (tx, rx) = std::sync::mpsc::channel();
    let path = old.clone();
    let first = std::thread::spawn(move || {
        MID_REBUILD.with(|h| {
            *h.borrow_mut() = Some(Box::new(move |_| {
                tx.send(()).unwrap();
                std::thread::sleep(Duration::from_millis(700));
                Ok(())
            }));
        });
        migrate_placements(&raw(&path, "WAL")).unwrap();
    });
    rx.recv().unwrap();
    MID_REBUILD.with(|h| *h.borrow_mut() = Some(Box::new(|_| Err("rebuilt twice".into()))));
    let second = raw(&old, "WAL");
    migrate_placements(&second).unwrap();
    first.join().unwrap();
    assert!(MID_REBUILD.with(|h| h.borrow_mut().take()).is_some(), "the second found it done once it held the lock");
    assert_eq!((key_columns(&second), dump(&second)), (2, rows));
}

/// A rebuild that cannot finish (a full disk) never keeps the store shut.
#[test]
fn sn_f0a_a_failed_rebuild_leaves_a_working_store() {
    let dir = crate::test_tmp::tempdir().unwrap();
    let (old, rows) = old_db(&dir);
    let full = next_start(&dir, &old, "full.db");
    MID_REBUILD.with(|h| *h.borrow_mut() = Some(Box::new(|_| Err("no space".into()))));
    let s = MessageStore::open(&full, &pass()).expect("the store opens");
    assert_eq!((key_columns(s.conn_for_test()), dump(s.conn_for_test())), (1, rows));
    card(&s, "fn", MID, "dm");
    assert!(s.set_own_file_blob("fn", "{}", "box-1", b"i").unwrap(), "a new job lands");
    assert!(s.placement_set_on(DEV, "a-queued", "box-1", &set(PLACED), 5).unwrap(), "an old one moves");
    drop(s);
    let s = MessageStore::open(&next_start(&dir, &full, "later.db"), &pass()).unwrap();
    assert_eq!((key_columns(s.conn_for_test()), dump(s.conn_for_test()).len()), (2, 11), "the next start does it");
}

/// Somebody goes back to 0.16: its schema step and its writes take today's table.
#[test]
fn sn_f0a_a_016_app_can_still_write_the_new_table() {
    let s = memory();
    let conn = s.conn_for_test();
    place(&s, "f", "box-a", QUEUED);
    conn.execute_batch(TABLE_016).unwrap();
    for col in ADDED_016 {
        assert!(conn.execute_batch(&format!("ALTER TABLE blob_placements ADD COLUMN {col};")).is_err(), "{col} is there already");
    }
    conn.execute("UPDATE blob_placements SET state = 'dropped', why = 'legacy' WHERE device IS NULL AND state <> 'dropped'", []).unwrap();
    conn.execute_batch(INDEX_016).unwrap();
    for _ in 0..2 {
        conn.execute(
            "INSERT OR REPLACE INTO blob_placements
                (file_id, node_id, idx, state, device, size, queued_at, lane, node_only, kind, sent)
             VALUES ('g', 'box-a', X'00', 'queued', ?1, 5, 6, 'small', 0, 'place', 0)",
            params![DEV],
        )
        .unwrap();
    }
    conn.execute(
        "INSERT OR REPLACE INTO blob_placements (file_id, node_id, idx, state, device, queued_at, kind, blob_id)
         VALUES ('h', 'box-a', X'', 'queued', ?1, 6, 'delete', 'cd')",
        params![DEV],
    )
    .unwrap();
    assert_eq!(s.placements_open(DEV).len(), 3, "its rows and ours, one each");
}

// ── two boxes, one file ─────────────────────────────────────────────────────

fn set(state: &str) -> PlacementSet<'_> {
    PlacementSet { state, why: None, next_at: None }
}

/// A file's card on post `mid`.
fn card(s: &MessageStore, fid: &str, mid: &str, context: &str) {
    s.insert_file_metadata(fid, "a.bin", "bin", "x", 5, 0, false, None, None, Some(mid), context, "peer", "me", true, 1, None, None, None).unwrap();
}

/// A row past every rule.
fn place(s: &MessageStore, fid: &str, node: &str, state: &str) {
    place_at(s, fid, node, state, off::now());
}

fn place_at(s: &MessageStore, fid: &str, node: &str, state: &str, at: i64) {
    s.conn_for_test()
        .execute(
            "INSERT INTO blob_placements (file_id, node_id, idx, state, device, kind, lane, queued_at) VALUES (?1, ?2, X'01', ?3, ?4, 'place', 'small', ?5)",
            params![fid, node, state, DEV, at],
        )
        .unwrap();
}

fn states(s: &MessageStore, fid: &str) -> Vec<(String, String, String)> {
    s.conn_for_test()
        .prepare("SELECT node_id, kind, state FROM blob_placements WHERE file_id = ?1 ORDER BY node_id")
        .and_then(|mut st| st.query_map(params![fid], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?.collect())
        .unwrap()
}

fn named(rows: &[(&str, &str, &str)]) -> Vec<(String, String, String)> {
    rows.iter().map(|(a, b, c)| (a.to_string(), b.to_string(), c.to_string())).collect()
}

#[test]
fn sn_f0a_two_boxes_of_one_file_move_by_themselves() {
    let s = memory();
    for node in ["box-a", "box-b"] {
        place(&s, "f", node, QUEUED);
    }
    assert_eq!(s.placements_open(DEV).len(), 2);
    let b = s.placement_on(DEV, "f", "box-b").unwrap();
    assert!(s.placement_set_mp_on(DEV, "f", "box-a", Some(HALF)).unwrap());
    s.placement_set_sent(DEV, "f", "box-a", 7);
    s.placement_wait_for_row(DEV, "f", "box-a", 99);
    assert_eq!(s.placement_on(DEV, "f", "box-b").unwrap(), b, "the other box's resume point, count and wait are its own");
    let a = s.placement_on(DEV, "f", "box-a").unwrap();
    assert_eq!((a.mp_json.as_deref(), a.sent, a.next_at), (Some(HALF), 7, Some(99)));
    assert!(s.placement_set_on(DEV, "f", "box-a", &set(PLACED), 5).unwrap());
    assert_eq!(states(&s, "f"), named(&[("box-a", "place", PLACED), ("box-b", "place", QUEUED)]));
    assert_eq!(s.placement_on(DEV, "f", "box-b").unwrap(), b);
    assert!(s.placements_needing_bytes_any().contains("f"), "one box still needs the bytes");
    // Try again is the person's word on the file: every box's job.
    for node in ["box-a", "box-b"] {
        assert!(s.placement_set_on(DEV, "f", node, &PlacementSet { state: "failed", why: Some("local"), next_at: None }, 5).unwrap());
    }
    assert!(s.placement_rearm(DEV, "f", false));
    assert_eq!(states(&s, "f"), named(&[("box-a", "place", QUEUED), ("box-b", "place", QUEUED)]));
}

/// A deletion leaves one tombstone for every box that may hold bytes, and none elsewhere.
#[test]
fn sn_f0a_a_hide_leaves_a_tombstone_for_each_box() {
    let _g = off::guard();
    let s = memory();
    card(&s, "f", MID, "dm");
    s.insert("peer", "[file:x]", true, 2, Some("sig"), Some("pk"), Some(MID), None, Some("f"), Some(2_000), None, RowV4::new(None, None)).unwrap();
    let blob = "ab".repeat(32);
    assert!(s.set_own_file_blob("f", &format!("{{\"id\":\"{blob}\"}}"), "box-x", b"").unwrap());
    s.conn_for_test().execute("DELETE FROM blob_placements", []).unwrap();
    for (node, state) in [("", NOT_ALLOWED), ("box-a", PLACED), ("box-b", UPLOADING), ("box-c", WAITING), ("box-d", QUEUED), ("box-e", DROPPED)] {
        place(&s, "f", node, state);
    }
    assert!(s.placement_set_mp_on(DEV, "f", "box-b", Some(HALF)).unwrap());
    for node in ["", "box-c", "box-e"] {
        s.placement_set_sent(DEV, "f", node, 5);
    }
    s.set_dm_message_hidden(MID, 9).unwrap();
    assert_eq!(states(&s, "f"), named(&[("box-a", "delete", QUEUED), ("box-b", "abort", QUEUED), ("box-c", "delete", QUEUED)]));
    let (a, b) = (s.placement_tombstone_on(DEV, "f", "box-a").unwrap(), s.placement_tombstone_on(DEV, "f", "box-b").unwrap());
    assert_eq!((a.blob_id.as_ref(), b.blob_id.as_ref()), (Some(&blob), Some(&blob)));
    assert_eq!((a.mp_json.as_deref(), b.mp_json.as_deref()), (None, Some(HALF)));

    // Each box's tombstone waits, is written over and is forgotten alone.
    s.placement_tombstone_wait(DEV, "f", "box-a", 99);
    assert_eq!(s.placement_tombstone_on(DEV, "f", "box-b").unwrap(), b);
    assert!(s.placement_add_tombstone(DEV, "f", "box-b", &blob, 7));
    assert_eq!(states(&s, "f"), named(&[("box-a", "delete", QUEUED), ("box-b", "delete", QUEUED), ("box-c", "delete", QUEUED)]));
    s.placement_forget(DEV, &a);
    assert_eq!(states(&s, "f"), named(&[("box-b", "delete", QUEUED), ("box-c", "delete", QUEUED)]));
}

/// A file gets its ref once, so an older job of it is of a dead ref; what another box still
/// owes a deletion stays.
#[test]
fn sn_f0a_a_new_job_replaces_old_ones_and_no_tombstone() {
    let s = memory();
    card(&s, "f", MID, "dm");
    place(&s, "f", "box-old", DROPPED);
    assert!(s.placement_add_tombstone(DEV, "f", "box-gone", "cd", 7));
    assert!(s.set_own_file_blob("f", "{}", "box-a", b"i").unwrap());
    assert_eq!(states(&s, "f"), named(&[("box-a", "place", QUEUED), ("box-gone", "delete", QUEUED)]));
}

#[test]
fn sn_f0a_a_card_shows_one_line_for_two_boxes() {
    let s = memory();
    let shown = |fid: &str| s.placements_shown(DEV, &[fid.to_string()]).into_iter().map(|r| r.state).collect::<Vec<_>>();
    place(&s, "f", "box-a", "failed");
    place(&s, "f", "box-b", UPLOADING);
    assert_eq!(shown("f"), [UPLOADING]);
    assert!(s.placement_set_on(DEV, "f", "box-a", &set(PLACED), 5).unwrap());
    assert_eq!(shown("f"), [PLACED], "one box has it");
    place(&s, "g", "", NOT_ALLOWED);
    assert!(shown("g").is_empty(), "nothing is happening to a file no box was allowed for");
}

/// A server's file is no DM: the cleanup of a large DM send that never reached its message
/// must not take its card, and our own box's page does not count it.
#[test]
fn sn_f0a_a_servers_file_is_no_lost_dm_send() {
    let s = memory();
    for (fid, context) in [("dm-file", "dm"), ("ch-file", "channel")] {
        card(&s, fid, MID, context);
        place_at(&s, fid, "box-a", QUEUED, 5);
        place_at(&s, fid, "box-b", QUEUED, 5);
    }
    s.conn_for_test().execute("UPDATE blob_placements SET lane = 'large'", []).unwrap();
    assert_eq!(s.placements_unbound_large(DEV, 10), [("dm-file".to_string(), None)], "the DM's file, once");
    s.drop_unbound_large(DEV, "ch-file").unwrap();
    assert!(s.get_file_metadata("ch-file").unwrap().is_some());
    s.conn_for_test().execute("UPDATE blob_placements SET state = 'failed' WHERE node_id = 'box-a'", []).unwrap();
    assert_eq!(s.placements_failed_count(DEV), 1);
}

// ── the queue's bounds ──────────────────────────────────────────────────────

/// A failed row each for `n` files `{tag}1`..., a millisecond apart from `at`.
fn many(s: &MessageStore, tag: &str, n: i64, at: i64, kind: &str) {
    s.conn_for_test()
        .execute(
            "INSERT INTO blob_placements (file_id, node_id, idx, state, device, kind, queued_at)
             WITH RECURSIVE c(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM c WHERE i < ?1)
             SELECT ?2 || i, 'box-a', X'', CASE ?5 WHEN 'place' THEN 'failed' ELSE 'queued' END, ?3, ?5, ?4 + i FROM c",
            params![n, tag, DEV, at, kind],
        )
        .unwrap();
}

fn count(s: &MessageStore, rule: &str) -> i64 {
    s.conn_for_test().query_row(&format!("SELECT COUNT(*) FROM blob_placements WHERE {rule}"), [], |r| r.get(0)).unwrap()
}

#[test]
fn sn_f0a_a_full_table_drops_what_waits_for_a_yes_first() {
    let s = memory();
    let now = off::now();
    many(&s, "old", MAX_PLACEMENTS - 6, now - DAY, "place");
    place_at(&s, "open", "box-a", QUEUED, now - 2 * DAY);
    for i in 0..10 {
        let fid = format!("prep{i}");
        card(&s, &fid, MID, "dm");
        place_at(&s, &fid, "", NOT_ALLOWED, now - 100 + i);
    }
    s.prune_placements(DEV, now).unwrap();
    assert_eq!(count(&s, "1"), MAX_PLACEMENTS);
    assert_eq!(count(&s, "file_id LIKE 'old%'"), MAX_PLACEMENTS - 6, "no older finished row goes before them");
    assert_eq!(count(&s, "file_id IN ('prep5', 'prep6', 'prep7', 'prep8', 'prep9')"), 5, "the newest of them stay");

    // Ten more: the last five of them, then the oldest finished rows. Never an open one,
    // and never the row of the same file on another box.
    many(&s, "new", 9, now, "place");
    place_at(&s, "old1", "box-b", QUEUED, now);
    s.prune_placements(DEV, now).unwrap();
    assert_eq!((count(&s, "1"), count(&s, "state = 'not_allowed'")), (MAX_PLACEMENTS, 0));
    assert_eq!(states(&s, "old1"), named(&[("box-b", "place", QUEUED)]), "its finished row went, its open one stays");
    assert_eq!((count(&s, "file_id LIKE 'new%'"), count(&s, "file_id = 'open'")), (9, 1));
}

#[test]
fn sn_f0a_tombstones_are_counted_by_box() {
    let s = memory();
    let now = off::now();
    assert!(s.placement_add_tombstone(DEV, "f", "box-old", "cd", now - DAY));
    many(&s, "t", MAX_TOMBSTONES - 1, now - DAY / 2, "delete");
    assert!(s.placement_add_tombstone(DEV, "f", "box-new", "cd", now));
    s.prune_placements(DEV, now).unwrap();
    assert_eq!(count(&s, "kind <> 'place'"), MAX_TOMBSTONES);
    assert_eq!(states(&s, "f"), named(&[("box-new", "delete", QUEUED)]), "the oldest one goes, whatever else its file has");
}

#[test]
fn sn_f0a_a_file_waits_ninety_days_for_a_yes() {
    let s = memory();
    let now = off::now();
    for (fid, at) in [("young", now - NOT_ALLOWED_KEEP_MS + DAY), ("old", now - NOT_ALLOWED_KEEP_MS - DAY), ("bare", now)] {
        if fid != "bare" {
            card(&s, fid, MID, "dm");
        }
        place_at(&s, fid, "", NOT_ALLOWED, at);
    }
    s.prune_placements(DEV, now).unwrap();
    assert!(s.placement_on(DEV, "young", "").is_some(), "89 days: still worth a yes");
    assert!(s.placement_on(DEV, "old", "").is_none());
    assert!(s.placement_on(DEV, "bare", "").is_none(), "no card, no post: nothing left to send");
}

// ── the placer ──────────────────────────────────────────────────────────────

type BoxFut<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;
type Gate = Box<dyn Fn() -> bool + Send + Sync>;

/// A box that takes everything and remembers what it was asked.
#[derive(Default)]
struct Fake {
    log: Mutex<Vec<String>>,
    /// The upload each put went on with.
    resumed: Mutex<Vec<Option<String>>>,
    /// Runs once as a body starts; the body then waits for `gate` (at most ten seconds).
    on_put: Mutex<Option<Box<dyn FnOnce() + Send>>>,
    gate: Mutex<Option<Gate>>,
}

impl Fake {
    fn note(&self, what: String) {
        self.log.lock().unwrap().push(what);
    }
    fn count(&self, prefix: &str) -> usize {
        self.log.lock().unwrap().iter().filter(|l| l.starts_with(prefix)).count()
    }
}

impl PlaceTransport for Fake {
    fn status<'a>(&'a self, _t: &'a NodeTarget) -> BoxFut<'a, Result<StatusFacts, HbpError>> {
        self.note("status".into());
        Box::pin(async { Ok(StatusFacts { accepting: true, quota_bytes: 1 << 40, max_file_bytes: None, byte_caps: vec![] }) })
    }
    fn head<'a>(&'a self, _t: &'a NodeTarget, id: &'a BlobId) -> BoxFut<'a, Result<Option<u64>, HbpError>> {
        self.note(format!("head {}", id.hex()));
        Box::pin(async { Ok(None) })
    }
    fn put<'a>(
        &'a self,
        _t: &'a NodeTarget,
        _w: &'a Writer,
        _index: &'a BlobIndex,
        src: Arc<dyn CipherSource>,
        resume: &'a mut Option<Multipart>,
        obs: Arc<dyn UploadObserver>,
    ) -> BoxFut<'a, Result<Stored, HbpError>> {
        self.note("put".into());
        self.resumed.lock().unwrap().push(resume.as_ref().map(|m| m.upload.clone()));
        let hook = self.on_put.lock().unwrap().take();
        Box::pin(async move {
            if let Some(f) = hook {
                f();
                for _ in 0..500 {
                    if self.gate.lock().unwrap().as_ref().is_none_or(|g| g()) {
                        break;
                    }
                    tokio::time::sleep(Duration::from_millis(20)).await;
                }
            }
            if obs.cancelled() {
                return Err(HbpError::Local("cancelled".into()));
            }
            let len = src.len() as usize;
            tokio::task::spawn_blocking(move || src.read_at(0, &mut vec![0u8; len])).await.unwrap().map_err(HbpError::Local)?;
            Ok(Stored::New)
        })
    }
    fn delete<'a>(&'a self, _t: &'a NodeTarget, _w: &'a Writer, id: &'a BlobId) -> BoxFut<'a, Result<bool, HbpError>> {
        self.note(format!("delete {}", id.hex()));
        Box::pin(async { Ok(true) })
    }
    fn abort<'a>(&'a self, _t: &'a NodeTarget, _w: &'a Writer, id: &'a BlobId, upload: &'a str) -> BoxFut<'a, Result<bool, HbpError>> {
        self.note(format!("abort {} {upload}", id.hex()));
        Box::pin(async { Ok(true) })
    }
}

/// This device with its own box, a fake one.
struct Fix {
    w: off::World,
    db: String,
    node: NodeAddr,
    fake: Arc<Fake>,
    tx: mpsc::Sender<NetworkEvent>,
    _rx: mpsc::Receiver<NetworkEvent>,
    _g: std::sync::MutexGuard<'static, ()>,
}

impl Fix {
    fn new() -> Fix {
        let g = off::guard();
        blob_place::reset_for_test();
        let w = off::world(Ident::new(30, 1), &[&Ident::new(10, 1)]);
        unsafe { std::env::set_var("HOLLOW_DATA_DIR", w._tmp.path()) };
        let db = path_in(&w._tmp, "node_offer.db");
        super::at_rest::reset_for_test();
        super::at_rest::init(&db, &pass()).expect("ring");
        let node = off::addr(1);
        let own = node_offer::sign_own(&w.me.d[0], &w.me.master(), OwnBody::Node { endpoint: node.endpoint.clone(), key: node.key.clone(), removed: false }, off::now());
        assert!(matches!(node_offer::ingest_own(&w.store, &w.me.master(), &w.me.dev(0), &own, off::now()), node_offer::Ingested::Stored { .. }));
        let fake = Arc::new(Fake::default());
        blob_place::set_transport(&w.me.dev(0), Some(fake.clone()));
        let (tx, rx) = mpsc::channel(1024);
        Fix { w, db, node, fake, tx, _rx: rx, _g: g }
    }

    fn dev(&self) -> String {
        self.w.me.dev(0)
    }

    fn own_box(&self) -> String {
        self.node.node_id().unwrap()
    }

    /// Our own DM post of a small file, its job for `node` (empty: no box allowed).
    /// Returns (file id, blob id).
    fn post(&self, seed: u8, mid: &str, node: &str) -> (String, String) {
        let (s, me, friend) = (&self.w.store, self.w.me.master(), Ident::new(10, 1).master());
        let data: Vec<u8> = (0..300_000u32).map(|i| (i as u8).wrapping_mul(31) ^ seed).collect();
        let (sha, sealed) = blob_send::seal_for_send(&data, true);
        let sealed = sealed.expect("sealed");
        let fid = format!("{sha}f");
        s.insert_file_metadata(&fid, "a.bin", "bin", "x", data.len() as u64, 0, false, None, None, Some(mid), "dm", &friend, &me, true, 1, None, None, None).unwrap();
        let r = blob_send::blob_ref_for(&sealed, &self.node).expect("ref");
        assert!(s.set_own_file_blob_job(&NewPlacement {
            fid: &fid, json: &serde_json::to_string(&r).unwrap(), node_id: node, idx: sealed.sealed.index.as_bytes(), device: &self.dev(),
            lane: "small", size: data.len() as u64, node_only: false, now_ms: off::now(),
        }).unwrap());
        s.insert(&friend, "[file:x]", true, 2, Some("sig"), Some("pk"), Some(mid), None, Some(&fid), Some(2_000), None, RowV4::new(r.pin().as_deref(), None)).unwrap();
        let path = super::file_transfer::final_file_path(&fid, "bin");
        super::at_rest::write_all(&path, &data).unwrap();
        s.mark_file_complete(&fid, &path.to_string_lossy()).unwrap();
        assert!(super::blob_ref::bound_blob(s, &me, &fid).is_some(), "the post binds");
        (fid, sealed.sealed.id.hex())
    }

    /// A second row of `fid`, on a box that is not ours, like its own one.
    fn twin(&self, fid: &str, state: &str) {
        self.w.store
            .conn_for_test()
            .execute(
                "INSERT INTO blob_placements (file_id, node_id, idx, state, device, kind, lane, queued_at, sent)
                 SELECT file_id, 'box-other', idx, ?2, device, 'place', lane, queued_at, 5 FROM blob_placements WHERE file_id = ?1",
                params![fid, state],
            )
            .unwrap();
    }

    fn start(&self) {
        blob_place::tick(&self.w.me.d[0], &self.w.me.master(), &self.tx, &self.db, &pass());
    }

    fn state(&self, fid: &str, node: &str) -> Option<String> {
        self.w.store.placement_on(&self.dev(), fid, node).map(|r| r.state)
    }

    async fn until(&self, what: &str, f: impl Fn(&Fix) -> bool) {
        for _ in 0..3000 {
            if f(self) {
                return;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        panic!("timed out waiting for {what}: {:?}", self.fake.log.lock().unwrap());
    }
}

impl Drop for Fix {
    fn drop(&mut self) {
        blob_place::reset_for_test();
        unsafe { std::env::remove_var("HOLLOW_DATA_DIR") };
    }
}

/// 0.16 was stopped half way through an upload; the updated app goes on with that very one.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[allow(clippy::await_holding_lock)]
async fn sn_f0a_an_updated_app_finishes_a_half_upload() {
    let mut f = Fix::new();
    let (fid, _) = f.post(3, MID, &f.own_box());
    let (dev, node) = (f.dev(), f.own_box());
    assert!(f.w.store.placement_set_mp_on(&dev, &fid, &node, Some(HALF)).unwrap());
    f.w.store.placement_set_sent(&dev, &fid, &node, 50);
    assert!(f.w.store.placement_set_on(&dev, &fid, &node, &set(UPLOADING), off::now()).unwrap());
    back_to_016(f.w.store.conn_for_test());
    f.w.store.conn_for_test().execute_batch("PRAGMA wal_checkpoint(TRUNCATE);").unwrap();
    f.db = next_start(&f.w._tmp, &f.db, "updated.db");
    f.w.store = MessageStore::open(&f.db, &pass()).unwrap();
    super::at_rest::reset_for_test();
    super::at_rest::init(&f.db, &pass()).expect("ring");
    assert_eq!(key_columns(f.w.store.conn_for_test()), 2, "premise: rebuilt by this open");

    f.start();
    f.until("placed", |f| f.state(&fid, &node).as_deref() == Some(PLACED)).await;
    assert_eq!(*f.fake.resumed.lock().unwrap(), [Some("0a".repeat(16))], "the upload 0.16 opened, not a second one");
}

/// The scheduler drops a row of a box whose rows do not stay, and only that row.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[allow(clippy::await_holding_lock)]
async fn sn_f0a_dropping_another_boxes_row_leaves_our_upload_alone() {
    let f = Fix::new();
    let (fid, _) = f.post(3, MID, &f.own_box());
    let started = Arc::new(AtomicBool::new(false));
    let (s2, db, dev, file) = (started.clone(), f.db.clone(), f.dev(), fid.clone());
    *f.fake.on_put.lock().unwrap() = Some(Box::new(move || s2.store(true, Ordering::SeqCst)));
    *f.fake.gate.lock().unwrap() = Some(Box::new(move || {
        MessageStore::open(&db, &pass()).unwrap().placement_on(&dev, &file, "box-other").is_some_and(|r| r.state == DROPPED)
    }));
    f.start();
    f.until("our body on its way", |_| started.load(Ordering::SeqCst)).await;
    f.twin(&fid, QUEUED);
    blob_place::queued(&f.dev());
    f.until("ours placed", |f| f.state(&fid, &f.own_box()).as_deref() == Some(PLACED)).await;
    assert_eq!(f.state(&fid, "box-other").as_deref(), Some(DROPPED), "no box of ours, no row");
    assert_eq!(f.fake.count("put"), 1, "our upload was never stopped");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[allow(clippy::await_holding_lock)]
async fn sn_f0a_a_hide_reaches_our_box_and_asks_no_other() {
    let f = Fix::new();
    let (fid, blob) = f.post(3, MID, &f.own_box());
    f.start();
    f.until("placed", |f| f.state(&fid, &f.own_box()).as_deref() == Some(PLACED)).await;
    f.twin(&fid, PLACED);
    f.w.store.set_dm_message_hidden(MID, 9).unwrap();
    f.until("both tombstones settled", |f| states(&f.w.store, &fid).is_empty()).await;
    assert_eq!(f.fake.count(&format!("delete {blob}")), 1, "one request, to our own box");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[allow(clippy::await_holding_lock)]
async fn sn_f0a_the_health_probe_samples_what_that_box_took() {
    let f = Fix::new();
    let (fid, _) = f.post(3, MID, &f.own_box());
    f.twin(&fid, PLACED);
    let (me, node) = (f.w.me.master(), f.own_box());
    assert!(blob_place::health_sample(&f.w.store, &me, &node).is_empty(), "placed on another box, still on its way to ours");
    assert!(f.w.store.placement_set_on(&f.dev(), &fid, &node, &set(PLACED), off::now()).unwrap());
    assert_eq!(blob_place::health_sample(&f.w.store, &me, &node).len(), 1);
}

/// A file prepared while its author allows no box asks nothing of anybody, whatever wakes
/// the placer, and goes without a trace when its post does.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[allow(clippy::await_holding_lock)]
async fn sn_f0a_a_file_without_a_box_causes_no_request() {
    let f = Fix::new();
    let (waits, mid) = ("fedcba9876543210fedcba9876543210", MID);
    let (fid, blob) = f.post(5, waits, "");
    assert_eq!(f.state(&fid, "").as_deref(), Some(NOT_ALLOWED));
    let (control, _) = f.post(3, mid, &f.own_box());
    f.start();
    f.until("the other file placed", |f| f.state(&control, &f.own_box()).as_deref() == Some(PLACED)).await;
    assert!(!f.w.store.placement_rearm(&f.dev(), &fid, false), "Try again has nothing to try");
    f.w.store.mark_file_complete(&fid, &super::file_transfer::final_file_path(&fid, "bin").to_string_lossy()).unwrap();
    blob_place::queued(&f.dev());
    tokio::time::sleep(Duration::from_millis(600)).await;
    assert_eq!((f.fake.count("put"), f.fake.count(&format!("head {blob}"))), (1, 0), "only the other file went");
    assert_eq!(f.state(&fid, "").as_deref(), Some(NOT_ALLOWED), "and it still waits");
    f.w.store.set_dm_message_hidden(waits, 9).unwrap();
    assert!(states(&f.w.store, &fid).is_empty(), "no box holds it, so no tombstone");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[allow(clippy::await_holding_lock)]
async fn sn_f0a_clear_downloads_takes_a_file_that_waits_for_a_yes() {
    let f = Fix::new();
    let _l = crate::api::storage::store_test_lock();
    let (waits, _) = f.post(5, "fedcba9876543210fedcba9876543210", "");
    let (copying, _) = f.post(3, MID, &f.own_box());
    let on_disk = |fid: &str| super::file_transfer::final_file_path(fid, "bin").exists();
    assert!(on_disk(&waits) && on_disk(&copying), "premise");
    let needed = f.w.store.placements_needing_bytes_any();
    assert!(needed.contains(&copying) && !needed.contains(&waits), "only the open upload needs its bytes");
    crate::api::storage::set_test_store(MessageStore::open(&f.db, &pass()).unwrap());
    crate::api::storage::clear_file_bytes_for_context("dm".into(), Ident::new(10, 1).master()).unwrap();
    assert!(!on_disk(&waits), "nobody is waiting for these bytes");
    assert!(on_disk(&copying), "the open upload keeps its own");
    assert_eq!(crate::api::storage_node::storage_node_kept_files(None, None).unwrap(), 1);
    assert!(f.w.store.get_file_metadata(&waits).unwrap().unwrap().disk_path.is_none(), "its card can load it again");
    crate::api::storage::get_store().lock().unwrap_or_else(|e| e.into_inner()).take();
}

// ── what the key change left ────────────────────────────────────────────────

/// The app keeps the last state it was told of a file, and a card has one line: what becomes
/// of one box's row must not overwrite what another box already has.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[allow(clippy::await_holding_lock)]
async fn sn_f0a4_the_app_hears_what_the_card_would_read() {
    let mut f = Fix::new();
    let (fid, _) = f.post(3, MID, &f.own_box());
    f.start();
    f.until("placed", |f| f.state(&fid, &f.own_box()).as_deref() == Some(PLACED)).await;
    f.twin(&fid, QUEUED);
    blob_place::queued(&f.dev());
    f.until("the other box's row dropped", |f| f.state(&fid, "box-other").as_deref() == Some(DROPPED)).await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    let shown = f.w.store.placements_shown(&f.dev(), std::slice::from_ref(&fid)).pop().map(|r| r.state);
    assert_eq!(shown.as_deref(), Some(PLACED), "premise: a card that reads the store says placed");
    let mut told = None;
    while let Ok(ev) = f._rx.try_recv() {
        if let NetworkEvent::FilePlacement { file_id, state, .. } = ev
            && file_id == fid
        {
            told = Some(state);
        }
    }
    assert_eq!(told, shown, "the last event says the same");
}

/// A computer stays on for months: a rebuild that failed at its first open is tried again by
/// the placer's own upkeep, not only by the next start of the process.
#[test]
fn sn_f0a4_a_failed_rebuild_is_tried_again_in_this_process() {
    let dir = crate::test_tmp::tempdir().unwrap();
    let (old, rows) = old_db(&dir);
    let path = next_start(&dir, &old, "busy.db");
    MID_REBUILD.with(|h| *h.borrow_mut() = Some(Box::new(|_| Err("busy".into()))));
    let s = MessageStore::open(&path, &pass()).unwrap();
    assert_eq!(key_columns(s.conn_for_test()), 1, "premise: the rebuild failed");
    // Every row of the fixture is from 1970 + 2 s, so nothing ages out at this clock.
    s.prune_placements(DEV, 3_000).unwrap();
    assert_eq!(key_columns(s.conn_for_test()), 2, "the placer's start brings the key");
    assert!(!rows.is_empty() && count(&s, "file_id = 'b-half' AND mp_json IS NOT NULL") == 1, "the half upload is still there");
}
