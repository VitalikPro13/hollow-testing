//! S7: the placer's queue (`blob_placements`). Rows are this device's own sends only, one
//! per file AND box, scoped by the sending device: a placer runs only its own rows, so
//! a link snapshot's or a migrated row is never adopted (F14). A row never holds a key or a
//! nonce prefix: every start reads them through `blob_ref::bound_blob`. A deletion of our
//! own post turns a placed or half-uploaded row into a tombstone that carries only what a
//! DELETE or a multipart abort needs (node id, blob id, upload id).
//!
//! A function that takes a node id means that one row. One that takes only a file id means
//! the file's rows on every box: a file's ref, its bytes and its post are the same for all.

use rusqlite::{params, Connection, OptionalExtension};

use super::{ddl, in_write_tx, MessageStore};
use crate::node::blob_place;

/// Placed rows older than this drop their index; the row stays while its post's card does
/// (up to [`MAX_ROWS`]), so a later deletion still finds it.
pub(crate) const PLACED_KEEP_MS: i64 = 90 * DAY_MS;
/// Finished failures, drops, foreign rows and tombstones (ours too) are forgotten after this.
pub(crate) const FINISHED_KEEP_MS: i64 = 30 * DAY_MS;
/// Rows kept per database; `not_allowed` ones go first, then the oldest finished, open rows
/// never.
pub(crate) const MAX_ROWS: i64 = 20_000;
/// Tombstones kept, newest first; the node's own idle abort releases what falls off.
pub(crate) const MAX_TOMBSTONES: i64 = 4_096;
/// A file whose author has allowed no box waits this long for a yes.
pub(crate) const NOT_ALLOWED_KEEP_MS: i64 = 90 * DAY_MS;
const DAY_MS: i64 = 86_400_000;

/// The files our own node still needs from this device (S7, F6): for a node-only post their
/// bytes are the only copy anywhere, and a large send still being prepared from one of our
/// own files reads it again after a restart. One open row on any box is enough; a
/// `not_allowed` row is none, nobody is waiting for those bytes. Both separators count as
/// one, since Windows takes either in a path.
macro_rules! copying_ids {
    () => {
        "SELECT file_id FROM blob_placements WHERE device IS NOT NULL
    AND kind = 'place' AND state IN ('queued', 'uploading', 'waiting')
    UNION SELECT src.file_id FROM files src JOIN large_sends l ON l.root = 'data' AND l.failed IS NULL
    AND substr(replace(src.disk_path, '\\', '/'), -length(l.path)) = replace(l.path, '\\', '/')"
    };
}
pub(super) use copying_ids;

const COLUMNS: &str = "file_id, node_id, idx, state, tries, next_at, placed_at, device, size, queued_at, lane, why, mp_json, sent, node_only, kind, blob_id";

/// The table's body: one row per file and box. `node_id` is empty only in state
/// `not_allowed`. Every default is 0.16's, which still writes here after a step back.
const BODY: &str = "(
    file_id   TEXT,
    node_id   TEXT NOT NULL,
    idx       BLOB NOT NULL,
    state     TEXT NOT NULL,
    tries     INTEGER NOT NULL DEFAULT 0,
    next_at   INTEGER,
    placed_at INTEGER,
    device    TEXT,
    size      INTEGER,
    queued_at INTEGER,
    lane      TEXT,
    why       TEXT,
    mp_json   TEXT,
    sent      INTEGER,
    node_only INTEGER,
    kind      TEXT NOT NULL DEFAULT 'place',
    blob_id   TEXT,
    PRIMARY KEY (file_id, node_id)
)";

pub(super) fn create_table(conn: &Connection) -> Result<(), String> {
    ddl(conn, "blob_placements table", &format!("CREATE TABLE IF NOT EXISTS blob_placements {BODY}"))
}

/// Whether the table holds one row per file and box; 0.16's held one per file.
fn keyed_by_box(conn: &Connection) -> Result<bool, String> {
    conn.query_row("SELECT COUNT(*) = 2 FROM pragma_table_info('blob_placements') WHERE pk > 0", [], |r| r.get(0))
        .map_err(|e| format!("Failed to read the placement key: {e}"))
}

#[cfg(test)]
type MidRebuild = Box<dyn FnOnce(&Connection) -> Result<(), String>>;
#[cfg(test)]
thread_local! {
    /// Runs inside [`key_by_box`] while the old table is gone and the new one not in its
    /// place; an error fails the rebuild there.
    pub(crate) static MID_REBUILD: std::cell::RefCell<Option<MidRebuild>> = const { std::cell::RefCell::new(None) };
}

/// 0.16's table with its rows under the new key: one transaction, so a process killed
/// anywhere in it leaves 0.16's table whole. Runs in whichever process opens the store
/// first, unlike `rebuild_channel_messages`: at most [`MAX_ROWS`] small rows are copied.
fn key_by_box(conn: &Connection) -> Result<(), String> {
    let one_tx = |body: &dyn Fn(&Connection) -> Result<(), String>| if crate::node::blob_place::mutant(1) { body(conn) } else { in_write_tx(conn, body) };
    one_tx(&|conn| {
        // Another process may have done it while this one waited for the lock.
        if !crate::node::blob_place::mutant(4) && !crate::node::blob_place::mutant(5) && keyed_by_box(conn)? {
            return Ok(());
        }
        let run = |what: &str, sql: &str| conn.execute_batch(sql).map_err(|e| format!("{what}: {e}"));
        run("drop a leftover", "DROP TABLE IF EXISTS blob_placements_rebuild")?;
        run("create", &format!("CREATE TABLE blob_placements_rebuild {BODY}"))?;
        run("copy", &format!("INSERT INTO blob_placements_rebuild ({COLUMNS}) SELECT {} FROM blob_placements {}", if crate::node::blob_place::mutant(2) { COLUMNS.replace("mp_json", "NULL") } else { COLUMNS.to_string() }, if crate::node::blob_place::mutant(3) { "WHERE kind = 'place'" } else { "" }))?;
        run("drop", "DROP TABLE blob_placements")?;
        #[cfg(test)]
        if let Some(hook) = MID_REBUILD.with(|h| h.borrow_mut().take()) {
            hook(conn)?;
        }
        run("rename", "ALTER TABLE blob_placements_rebuild RENAME TO blob_placements")
    })
}

/// Brings 0.16's table to today's, once.
pub(crate) fn migrate_columns(conn: &Connection) -> Result<(), String> {
    if crate::node::blob_place::mutant(5) || !keyed_by_box(conn)? {
        // The table of a 0.16 development build (S5) lacks what S7 added.
        for col in [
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
        ] {
            super::migrate(conn, &format!("ALTER TABLE blob_placements ADD COLUMN {col};"));
        }
        // A full disk or a busy store must not close every chat for this one table: 0.16's
        // stays whole and serves one box per file until the next start tries again.
        if let Err(why) = key_by_box(conn) {
            if crate::node::blob_place::mutant(6) {
                return Err(why);
            }
            crate::hollow_log!("[HOLLOW-STORAGE] the placement table keeps its old key until the next start: {why}");
        }
    }
    // A row from before the device column is never adopted: only its sender held the bytes.
    // Asked first, so an ordinary open takes no write lock here.
    const LEGACY: &str = "device IS NULL AND state <> 'dropped'";
    let legacy: bool = conn
        .query_row(&format!("SELECT EXISTS (SELECT 1 FROM blob_placements WHERE {LEGACY})"), [], |r| r.get(0))
        .map_err(|e| format!("Failed to look for legacy placements: {e}"))?;
    if legacy || crate::node::blob_place::mutant(7) {
        conn.execute(&format!("UPDATE blob_placements SET state = 'dropped', why = 'legacy' WHERE {LEGACY}"), [])
            .map_err(|e| format!("Failed to retire legacy placements: {e}"))?;
    }
    ddl(conn, "blob_placements device index", "CREATE INDEX IF NOT EXISTS idx_blob_placements_device ON blob_placements (device, state)")
}

/// A hide of our own post (a signed deletion): any job that may have put bytes on the
/// node keeps a tombstone so the uploader can DELETE the blob (or abort its multipart): a
/// placed one, one in flight, and one that sent bytes whose answer was lost (waiting,
/// failed, or queued again). A node that never got it answers the DELETE with "gone". A
/// job that never sent a byte (one no box was allowed for among them), or was dropped for
/// another node, goes without one. Each box's row is judged by itself and becomes that
/// box's tombstone. Called before the refs go: the blob id is read from the ref.
pub(super) fn tombstone_hidden(conn: &Connection, message_id: &str, now_ms: i64) -> Result<(), String> {
    conn.execute(
        &("UPDATE blob_placements
            SET kind = CASE WHEN state = 'placed' OR mp_json IS NULL THEN 'delete' ELSE 'abort' END,
                blob_id = (SELECT json_extract(f.blob_json, '$.id') FROM files f WHERE f.file_id = blob_placements.file_id),
                mp_json = CASE WHEN state = 'placed' THEN NULL ELSE mp_json END,
                idx = X'', state = 'queued', why = NULL, next_at = NULL, tries = 0, queued_at = ?2
          WHERE kind = 'place' AND device IS NOT NULL AND state NOT IN ('dropped', 'not_allowed')
            AND (state IN ('placed', 'uploading') OR mp_json IS NOT NULL OR COALESCE(sent, 0) > 0)
            AND file_id IN (SELECT file_id FROM files WHERE message_id = ?1 AND blob_json IS NOT NULL)").replace("state NOT IN ('dropped', 'not_allowed')", if crate::node::blob_place::mutant(15) { "state <> 'dropped'" } else { "state NOT IN ('dropped', 'not_allowed')" }),
        params![message_id, now_ms],
    )
    .map_err(|e| format!("Failed to keep placement tombstones: {e}"))?;
    conn.execute(
        "DELETE FROM blob_placements WHERE kind = 'place'
            AND file_id IN (SELECT file_id FROM files WHERE message_id = ?1)",
        params![message_id],
    )
    .map(|_| ())
    .map_err(|e| format!("Failed to drop placements: {e}"))
}

/// `fid`'s placement jobs go, on every box: the ref they place is dead. A deletion's
/// tombstones stay (R-SN-32).
pub(crate) fn drop_job(conn: &Connection, fid: &str) -> rusqlite::Result<usize> {
    conn.execute("DELETE FROM blob_placements WHERE file_id = ?1 AND kind = 'place'", params![fid])
}

/// The jobs of a DM's posts older than `before_timestamp`, just before those posts go.
pub(super) fn drop_pruned_dm(conn: &Connection, peer_id: &str, before_timestamp: i64) -> Result<(), String> {
    conn.execute(
        "DELETE FROM blob_placements WHERE kind = 'place' AND file_id IN (SELECT f.file_id FROM files f JOIN messages m
            ON m.message_id = f.message_id WHERE f.context_type = 'dm' AND m.peer_id = ?1 AND m.timestamp < ?2)",
        params![peer_id, before_timestamp],
    )
    .map(|_| ())
    .map_err(|e| format!("Failed to drop pruned placements: {e}"))
}

/// Every row on every box, tombstones too, of the files `file_ids` selects by the message id
/// `mid` (`?1`).
pub(super) fn drop_rows_of(conn: &Connection, file_ids: &str, mid: &str) -> rusqlite::Result<usize> {
    conn.execute(&format!("DELETE FROM blob_placements WHERE file_id IN ({file_ids})"), params![mid])
}

/// One queue row as the placer reads it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct PlacementRow {
    pub fid: String,
    pub node_id: String,
    pub idx: Vec<u8>,
    pub state: String,
    pub why: Option<String>,
    pub lane: String,
    pub mp_json: Option<String>,
    pub sent: u64,
    pub size: u64,
    pub node_only: bool,
    /// `place`, `delete` or `abort`.
    pub kind: String,
    pub blob_id: Option<String>,
    pub next_at: Option<i64>,
    pub queued_at: i64,
    pub tries: i64,
}

/// What a new own-send job names.
pub(crate) struct NewPlacement<'a> {
    pub fid: &'a str,
    pub json: &'a str,
    /// The box it goes to; empty while the author has allowed none (`not_allowed`).
    pub node_id: &'a str,
    pub idx: &'a [u8],
    pub device: &'a str,
    pub lane: &'a str,
    pub size: u64,
    pub node_only: bool,
    pub now_ms: i64,
}

const ROW_COLS: &str = "file_id, node_id, idx, state, why, COALESCE(lane, 'small'), mp_json, COALESCE(sent, 0),
    COALESCE(size, 0), COALESCE(node_only, 0), kind, blob_id, next_at, COALESCE(queued_at, 0), tries";

fn row(r: &rusqlite::Row<'_>) -> rusqlite::Result<PlacementRow> {
    Ok(PlacementRow {
        fid: r.get(0)?,
        node_id: r.get(1)?,
        idx: r.get(2)?,
        state: r.get(3)?,
        why: r.get(4)?,
        lane: r.get(5)?,
        mp_json: r.get(6)?,
        sent: r.get::<_, i64>(7)?.max(0) as u64,
        size: r.get::<_, i64>(8)?.max(0) as u64,
        node_only: r.get::<_, i64>(9)? != 0,
        kind: r.get(10)?,
        blob_id: r.get(11)?,
        next_at: r.get(12)?,
        queued_at: r.get(13)?,
        tries: r.get(14)?,
    })
}

/// A placement outcome the placer records (`state` in the fixed vocabulary).
pub(crate) struct PlacementSet<'a> {
    pub state: &'a str,
    pub why: Option<&'a str>,
    pub next_at: Option<i64>,
}

impl MessageStore {
    /// Our own sent file's ref and its placement job, in ONE transaction, before the DM row
    /// is written: a crash after it leaves a ref no row pins, which binds nothing. The file
    /// held no ref until now, so a job it still has on any box placed an earlier one.
    pub(crate) fn set_own_file_blob_job(&self, p: &NewPlacement<'_>) -> Result<bool, String> {
        in_write_tx(&self.conn, |conn| {
            let n = conn
                .execute(
                    "UPDATE files SET blob_json = ?2 WHERE file_id = ?1 AND context_type = 'dm'
                       AND blob_json IS NULL AND blob_dead IS NULL",
                    params![p.fid, p.json],
                )
                .map_err(|e| e.to_string())?;
            if n > 0 {
                if !crate::node::blob_place::mutant(16) {
                    drop_job(conn, p.fid).map_err(|e| e.to_string())?;
                }
                let state = if p.node_id.is_empty() && !crate::node::blob_place::mutant(17) { blob_place::NOT_ALLOWED } else { blob_place::QUEUED };
                conn.execute(
                    "INSERT OR REPLACE INTO blob_placements
                        (file_id, node_id, idx, state, device, size, queued_at, lane, node_only, kind, sent)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, 'place', 0)",
                    params![p.fid, p.node_id, p.idx, state, p.device, p.size as i64, p.now_ms, p.lane, p.node_only as i64],
                )
                .map_err(|e| e.to_string())?;
            }
            Ok(n > 0)
        })
    }

    /// Our placement job for `fid`: (node id, index bytes, state).
    #[cfg(test)]
    pub(crate) fn blob_placement(&self, fid: &str) -> Option<(String, Vec<u8>, String)> {
        self.conn.query_row(
            "SELECT node_id, idx, state FROM blob_placements WHERE file_id = ?1",
            params![fid],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        ).ok()
    }

    /// S5's tests: a job of the device `dev-test`.
    #[cfg(test)]
    pub(crate) fn set_own_file_blob(&self, fid: &str, json: &str, node_id: &str, idx: &[u8]) -> Result<bool, String> {
        self.set_own_file_blob_job(&NewPlacement {
            fid, json, node_id, idx, device: "dev-test", lane: "small", size: 0, node_only: false, now_ms: crate::node::types::now_ms(),
        })
    }

    /// This device's open rows (queued, uploading, waiting) and its tombstones on every box,
    /// oldest first. Never a `not_allowed` row: nothing that asks a box may read one.
    pub(crate) fn placements_open(&self, device: &str) -> Vec<PlacementRow> {
        let sql = format!(
            "SELECT {ROW_COLS} FROM blob_placements
              WHERE device = ?1 AND state IN ('queued', 'uploading', 'waiting'{})
              ORDER BY COALESCE(queued_at, 0), file_id, node_id",
            if crate::node::blob_place::mutant(36) { ", 'not_allowed'" } else { "" }
        );
        self.conn
            .prepare(&sql)
            .and_then(|mut st| st.query_map(params![device], row)?.collect())
            .unwrap_or_default()
    }

    /// This device's row for `fid` on `node`, whatever its kind.
    pub(crate) fn placement_on(&self, device: &str, fid: &str, node: &str) -> Option<PlacementRow> {
        let sql = format!("SELECT {ROW_COLS} FROM blob_placements WHERE device = ?1 AND file_id = ?2 AND {}", if crate::node::blob_place::mutant(14) { "?3 = ?3" } else { "node_id = ?3" });
        self.conn.query_row(&sql, params![device, fid, node], row).optional().ok().flatten()
    }

    /// Move this device's job for `fid` on `node`; a row a hide removed or turned into a
    /// tombstone stays as it is.
    pub(crate) fn placement_set_on(&self, device: &str, fid: &str, node: &str, s: &PlacementSet<'_>, now_ms: i64) -> Result<bool, String> {
        self.conn
            .execute(
                &("UPDATE blob_placements SET state = ?4, why = ?5, next_at = ?6,
                        tries = tries + CASE WHEN ?4 IN ('waiting', 'failed') THEN 1 ELSE 0 END,
                        placed_at = CASE WHEN ?4 = 'placed' THEN ?7 ELSE placed_at END,
                        mp_json = CASE WHEN ?4 IN ('placed', 'failed', 'dropped') THEN NULL ELSE mp_json END
                  WHERE device = ?1 AND file_id = ?2 AND node_id = ?3 AND kind = 'place'").replace("node_id = ?3", if crate::node::blob_place::mutant(8) { "?3 = ?3" } else { "node_id = ?3" }),
                params![device, fid, node, s.state, s.why, s.next_at, now_ms],
            )
            .map(|n| n > 0)
            .map_err(|e| format!("Failed to record placement: {e}"))
    }

    /// The resume point of a multipart upload to `node`, saved before its first part (F12b).
    pub(crate) fn placement_set_mp_on(&self, device: &str, fid: &str, node: &str, mp_json: Option<&str>) -> Result<bool, String> {
        self.conn
            .execute(
                &("UPDATE blob_placements SET mp_json = ?4 WHERE device = ?1 AND file_id = ?2 AND node_id = ?3 AND kind = 'place'").replace("node_id = ?3", if crate::node::blob_place::mutant(9) { "?3 = ?3" } else { "node_id = ?3" }),
                params![device, fid, node, mp_json],
            )
            .map(|n| n > 0)
            .map_err(|e| format!("Failed to save the upload's resume point: {e}"))
    }

    pub(crate) fn placement_set_sent(&self, device: &str, fid: &str, node: &str, sent: u64) {
        let _ = self.conn.execute(
            &("UPDATE blob_placements SET sent = ?4 WHERE device = ?1 AND file_id = ?2 AND node_id = ?3 AND kind = 'place'").replace("node_id = ?3", if crate::node::blob_place::mutant(10) { "?3 = ?3" } else { "node_id = ?3" }),
            params![device, fid, node, sent as i64],
        );
    }

    /// A parked node answered again: this device's rows waiting for it are due now.
    pub(crate) fn placements_node_resumed(&self, device: &str, node_id: &str) {
        let _ = self.conn.execute(
            "UPDATE blob_placements SET next_at = NULL WHERE device = ?1 AND node_id = ?2 AND kind = 'place' AND state = 'waiting'",
            params![device, node_id],
        );
    }

    /// The tombstone `t` of this device, once its node no longer needs to hear about it: only
    /// that tombstone (its box, kind and blob), never one written over it meanwhile.
    pub(crate) fn placement_forget(&self, device: &str, t: &PlacementRow) {
        let _ = self.conn.execute(
            &("DELETE FROM blob_placements WHERE device = ?1 AND file_id = ?2 AND node_id = ?3 AND kind <> 'place'
               AND kind = ?4 AND blob_id IS ?5").replace("node_id = ?3", if crate::node::blob_place::mutant(13) { "?3 = ?3" } else { "node_id = ?3" }),
            params![device, t.fid, t.node_id, t.kind, t.blob_id],
        );
    }

    /// This device's tombstone for `fid` on `node` as it stands now.
    pub(crate) fn placement_tombstone_on(&self, device: &str, fid: &str, node: &str) -> Option<PlacementRow> {
        self.placement_on(device, fid, node).filter(|r| r.kind != "place")
    }

    /// The next try of `fid`'s tombstone on `node`.
    pub(crate) fn placement_tombstone_wait(&self, device: &str, fid: &str, node: &str, next_at: i64) {
        let _ = self.conn.execute(
            &("UPDATE blob_placements SET next_at = ?4, tries = tries + 1
              WHERE device = ?1 AND file_id = ?2 AND node_id = ?3 AND kind <> 'place'").replace("node_id = ?3", if crate::node::blob_place::mutant(12) { "?3 = ?3" } else { "node_id = ?3" }),
            params![device, fid, node, next_at],
        );
    }

    /// A blob that reached the node after its post was hidden: delete it there. Takes the
    /// place of that box's row only.
    pub(crate) fn placement_add_tombstone(&self, device: &str, fid: &str, node_id: &str, blob_id: &str, now_ms: i64) -> bool {
        self.conn.execute(
            "INSERT OR REPLACE INTO blob_placements (file_id, node_id, idx, state, device, queued_at, kind, blob_id)
             VALUES (?1, ?2, X'', 'queued', ?3, ?4, 'delete', ?5)",
            params![fid, node_id, device, now_ms, blob_id],
        )
        .is_ok()
    }

    /// `f` under one write transaction on this store's connection.
    pub(crate) fn placement_tx<T>(&self, f: impl FnOnce(&Self) -> Result<T, String>) -> Result<T, String> {
        in_write_tx(&self.conn, |_| f(self))
    }

    /// The card's disk path when `fid` holds a live ref of a post whose DM row is not written
    /// yet (the send writes its job first); `None` for any other card.
    pub(crate) fn awaiting_dm_row(&self, fid: &str) -> Option<Option<String>> {
        self.conn
            .query_row(
                "SELECT f.disk_path FROM files f WHERE f.file_id = ?1 AND f.context_type = 'dm'
                   AND f.blob_json IS NOT NULL AND f.blob_dead IS NULL AND f.message_id IS NOT NULL
                   AND NOT EXISTS (SELECT 1 FROM messages m WHERE m.message_id = f.message_id)",
                params![fid],
                |r| r.get(0),
            )
            .optional()
            .ok()
            .flatten()
    }

    /// This device's queued job for `fid` on `node` looks again at `next_at` (its post's DM
    /// row is not here yet).
    pub(crate) fn placement_wait_for_row(&self, device: &str, fid: &str, node: &str, next_at: i64) {
        let _ = self.conn.execute(
            &("UPDATE blob_placements SET next_at = ?4
              WHERE device = ?1 AND file_id = ?2 AND node_id = ?3 AND kind = 'place' AND state = 'queued'").replace("node_id = ?3", if crate::node::blob_place::mutant(11) { "?3 = ?3" } else { "node_id = ?3" }),
            params![device, fid, node, next_at],
        );
    }

    /// Whether a blob of `fid` that landed after its post stopped binding is deleted again: only
    /// for a deletion for everyone (its row hidden, or the hide's own tombstone still queued,
    /// whichever box it is for: it speaks of the post); a prune, an expiry or a stripped ref
    /// leaves it on the node (R-SN-32).
    pub(crate) fn landed_blob_goes(&self, device: &str, fid: &str) -> Result<bool, String> {
        self.conn
            .query_row(
                "SELECT EXISTS (SELECT 1 FROM blob_placements WHERE device = ?1 AND file_id = ?2 AND kind <> 'place')
                     OR EXISTS (SELECT 1 FROM files f JOIN messages m ON m.message_id = f.message_id
                                 WHERE f.file_id = ?2 AND m.hidden_at IS NOT NULL)",
                params![device, fid],
                |r| r.get(0),
            )
            .map_err(|e| format!("Failed to judge a landed blob: {e}"))
    }

    /// Re-arm a file's failed or waiting jobs of this device, on every box (Try again, or its
    /// bytes are back).
    /// `only_local`: re-arm only a job that failed for want of our own bytes.
    pub(crate) fn placement_rearm(&self, device: &str, fid: &str, only_local: bool) -> bool {
        self.conn
            .execute(
                &("UPDATE blob_placements SET state = 'queued', why = NULL, next_at = NULL, queued_at = ?3
                  WHERE device = ?1 AND file_id = ?2 AND kind = 'place' AND state IN ('failed', 'waiting')
                    AND (?4 = 0 OR (state = 'failed' AND why = 'local'))").replace("IN ('failed', 'waiting')", if crate::node::blob_place::mutant(37) { "IN ('failed', 'waiting', 'not_allowed')" } else { "IN ('failed', 'waiting')" }),
                params![device, fid, crate::node::types::now_ms(), only_local as i64],
            )
            .is_ok_and(|n| n > 0)
    }

    /// The jobs (of whichever device sent from this database, on every box) that failed for
    /// want of our own bytes, re-armed because they landed again.
    pub(crate) fn placement_rearm_local(&self, fid: &str) -> bool {
        self.conn
            .execute(
                "UPDATE blob_placements SET state = 'queued', why = NULL, next_at = NULL
                  WHERE file_id = ?1 AND kind = 'place' AND state = 'failed' AND why = 'local'",
                params![fid],
            )
            .is_ok_and(|n| n > 0)
    }

    /// The jobs of this device for `fids`, as the app shows them (no key, no blob id): one a
    /// file, the one furthest along, since a card has one line. None for a file no box was
    /// allowed for: nothing is happening to it.
    pub(crate) fn placements_shown(&self, device: &str, fids: &[String]) -> Vec<PlacementRow> {
        let sql = format!(
            "SELECT {ROW_COLS} FROM blob_placements
              WHERE device = ?1 AND file_id = ?2 AND kind = 'place' {}
              ORDER BY {} node_id LIMIT 1",
            if crate::node::blob_place::mutant(18) { "" } else { "AND state <> 'not_allowed'" },
            if crate::node::blob_place::mutant(19) { "" } else { "CASE state WHEN 'placed' THEN 0 WHEN 'uploading' THEN 1 WHEN 'waiting' THEN 2 WHEN 'queued' THEN 3 WHEN 'failed' THEN 4 ELSE 5 END," }
        );
        let Ok(mut st) = self.conn.prepare(&sql) else { return Vec::new() };
        fids.iter().filter_map(|f| st.query_row(params![device, f], row).optional().ok().flatten()).collect()
    }

    /// File ids of ANY device's open jobs (Clear downloads runs without a device in hand).
    pub(crate) fn placements_needing_bytes_any(&self) -> std::collections::HashSet<String> {
        self.conn
            .prepare(
                &("SELECT file_id FROM blob_placements WHERE device IS NOT NULL AND kind = 'place'
                   AND state IN ('queued', 'uploading', 'waiting')").replace("'waiting')", if crate::node::blob_place::mutant(32) { "'waiting', 'not_allowed')" } else { "'waiting')" }),
            )
            .and_then(|mut st| st.query_map([], |r| r.get(0))?.collect())
            .unwrap_or_default()
    }

    /// The queue's bounds, run at placer start (D3): other devices' rows age out, finished
    /// rows go after their keep, the table and the tombstones stay under their caps. Every
    /// bound takes single rows, never a file's on another box.
    pub(crate) fn prune_placements(&self, device: &str, now_ms: i64) -> Result<(), String> {
        in_write_tx(&self.conn, |conn| {
            let ex = |sql: &str, p: &[&dyn rusqlite::ToSql]| conn.execute(sql, p).map(|_| ()).map_err(|e| format!("Failed to prune placements: {e}"));
            let finished_before = now_ms.saturating_sub(FINISHED_KEEP_MS);
            ex(
                "DELETE FROM blob_placements WHERE (device IS NULL OR device <> ?1) AND COALESCE(queued_at, 0) < ?2",
                &[&device, &finished_before],
            )?;
            // An old placed row stays for a later deletion (which reads the blob id from the
            // ref) but drops its index; one whose card is gone has nothing left to delete for.
            ex(
                "UPDATE blob_placements SET idx = X''
                  WHERE kind = 'place' AND state = 'placed' AND COALESCE(placed_at, 0) < ?1 AND length(idx) > 0",
                &[&now_ms.saturating_sub(PLACED_KEEP_MS)],
            )?;
            ex(
                &("DELETE FROM blob_placements WHERE kind = 'place' AND state IN ('placed', 'not_allowed')
                   AND NOT EXISTS (SELECT 1 FROM files f WHERE f.file_id = blob_placements.file_id)").replace(", 'not_allowed'", if crate::node::blob_place::mutant(22) { "" } else { ", 'not_allowed'" }),
                &[],
            )?;
            ex(
                "DELETE FROM blob_placements WHERE kind = 'place' AND state = 'not_allowed' AND COALESCE(queued_at, 0) < ?1",
                &[&now_ms.saturating_sub(if crate::node::blob_place::mutant(20) { NOT_ALLOWED_KEEP_MS * 100 } else if crate::node::blob_place::mutant(21) { FINISHED_KEEP_MS } else { NOT_ALLOWED_KEEP_MS })],
            )?;
            ex(
                "DELETE FROM blob_placements WHERE kind = 'place' AND state IN ('failed', 'dropped') AND COALESCE(queued_at, 0) < ?1",
                &[&finished_before],
            )?;
            // Our own tombstones too: one a node keeps refusing is not retried for ever.
            ex("DELETE FROM blob_placements WHERE kind <> 'place' AND COALESCE(queued_at, 0) < ?1", &[&finished_before])?;
            ex(
                &("DELETE FROM blob_placements WHERE kind <> 'place' AND rowid NOT IN
                   (SELECT rowid FROM blob_placements WHERE kind <> 'place' ORDER BY COALESCE(queued_at, 0) DESC, file_id, node_id LIMIT ?1)").replace("rowid", if crate::node::blob_place::mutant(26) { "file_id" } else { "rowid" }),
                &[&MAX_TOMBSTONES],
            )?;
            let total: i64 = conn.query_row("SELECT COUNT(*) FROM blob_placements", [], |r| r.get(0)).map_err(|e| e.to_string())?;
            if total > MAX_ROWS {
                // What waits for a yes goes first: no box holds anything of it.
                ex(
                    &("DELETE FROM blob_placements WHERE rowid IN (SELECT rowid FROM blob_placements
                       WHERE kind = 'place' AND state IN ('placed', 'failed', 'dropped', 'not_allowed')
                       ORDER BY state <> 'not_allowed', COALESCE(queued_at, 0), file_id, node_id LIMIT ?1)").replace(", 'not_allowed')", if crate::node::blob_place::mutant(23) { ")" } else { ", 'not_allowed')" })
                        .replace("state <> 'not_allowed', ", if crate::node::blob_place::mutant(24) { "" } else { "state <> 'not_allowed', " })
                        .replace("rowid", if crate::node::blob_place::mutant(25) { "file_id" } else { "rowid" }),
                    &[&(total - MAX_ROWS)],
                )?;
            }
            Ok(())
        })
    }

    /// This device's failed jobs, as our own box's page counts them (S8): a job of a server's
    /// file is a server box's.
    pub(crate) fn placements_failed_count(&self, device: &str) -> u32 {
        self.conn
            .query_row(
                &("SELECT COUNT(*) FROM blob_placements p WHERE p.device = ?1 AND p.kind = 'place' AND p.state = 'failed'
                    AND NOT EXISTS (SELECT 1 FROM files f WHERE f.file_id = p.file_id AND f.context_type <> 'dm')").replace("<> 'dm'", if crate::node::blob_place::mutant(27) { "= 'none'" } else { "<> 'dm'" }),
                params![device],
                |r| r.get::<_, i64>(0),
            )
            .map_or(0, |n| n as u32)
    }

    /// The signed time (ms) of DM post `mid`, as its row holds it.
    pub(crate) fn dm_post_time_ms(&self, mid: &str) -> Option<i64> {
        self.conn
            .query_row("SELECT timestamp FROM messages WHERE message_id = ?1", params![mid], |r| r.get(0))
            .optional()
            .ok()
            .flatten()
    }

    /// Up to `limit` of our own DM posts' file ids that hold a ref and that `node` took
    /// (a job placed there), in random order (the health probe's sample, never grouped by
    /// conversation): a blob still on its way, or on another box, would read as missing.
    pub(crate) fn own_blob_fids_random(&self, node: &str, limit: i64) -> Vec<String> {
        self.conn
            .prepare(
                &("SELECT f.file_id FROM files f JOIN messages m ON m.message_id = f.message_id
                  WHERE f.context_type = 'dm' AND f.blob_json IS NOT NULL AND f.blob_dead IS NULL
                    AND m.is_mine = 1 AND m.hidden_at IS NULL
                    AND EXISTS (SELECT 1 FROM blob_placements p
                                 WHERE p.file_id = f.file_id AND p.node_id = ?1 AND p.kind = 'place' AND p.state = 'placed')
                  ORDER BY RANDOM() LIMIT ?2").replace("p.node_id = ?1", if crate::node::blob_place::mutant(31) { "?1 = ?1" } else { "p.node_id = ?1" }),
            )
            .and_then(|mut st| st.query_map(params![node, limit], |r| r.get(0))?.collect())
            .unwrap_or_default()
    }

    /// This device's large-send jobs still waiting for a DM row that never came (a crash
    /// between the files row and the message row, F13), queued before `before_ms`. One whose
    /// send still goes on is that send's to clean up, right before its next pass. Never a
    /// server's file: its post is no DM row, and the cleanup deletes the card.
    pub(crate) fn placements_unbound_large(&self, device: &str, before_ms: i64) -> Vec<(String, Option<String>)> {
        self.conn
            .prepare(
                &("SELECT DISTINCT p.file_id, f.disk_path FROM blob_placements p LEFT JOIN files f ON f.file_id = p.file_id
                  WHERE p.device = ?1 AND p.kind = 'place' AND p.lane = 'large' AND p.state = 'queued'
                    AND COALESCE(f.context_type, 'dm') = 'dm'
                    AND COALESCE(p.queued_at, 0) < ?2
                    AND NOT EXISTS (SELECT 1 FROM messages m WHERE m.message_id = f.message_id)
                    AND NOT EXISTS (SELECT 1 FROM large_sends l WHERE l.message_id = f.message_id AND l.failed IS NULL)").replace("= 'dm'", if crate::node::blob_place::mutant(28) { "<> 'none'" } else { "= 'dm'" }).replace("DISTINCT", if crate::node::blob_place::mutant(30) { "" } else { "DISTINCT" }),
            )
            .and_then(|mut st| st.query_map(params![device, before_ms], |r| Ok((r.get(0)?, r.get(1)?)))?.collect())
            .unwrap_or_default()
    }

    /// Drop an unbound large DM send's jobs, ref and files row (its bytes are the caller's).
    pub(crate) fn drop_unbound_large(&self, device: &str, fid: &str) -> Result<(), String> {
        in_write_tx(&self.conn, |conn| {
            conn.execute(
                "UPDATE blob_placements SET state = 'dropped', why = 'unbound' WHERE device = ?1 AND file_id = ?2 AND kind = 'place'",
                params![device, fid],
            )
            .map_err(|e| e.to_string())?;
            conn.execute(
                &("DELETE FROM files WHERE file_id = ?1 AND context_type = 'dm'
                   AND NOT EXISTS (SELECT 1 FROM messages m WHERE m.message_id = files.message_id)").replace("context_type = 'dm'", if crate::node::blob_place::mutant(29) { "1" } else { "context_type = 'dm'" }),
                params![fid],
            )
            .map(|_| ())
            .map_err(|e| e.to_string())
        })
    }
}

/// The phase 1 tests' calls, from when a file had one row: they panic on a file with two.
#[cfg(test)]
impl MessageStore {
    fn only_row(&self, device: &str, fid: &str) -> Option<PlacementRow> {
        let sql = format!("SELECT {ROW_COLS} FROM blob_placements WHERE device = ?1 AND file_id = ?2");
        let mut st = self.conn.prepare(&sql).ok()?;
        let mut rows: Vec<PlacementRow> = st.query_map(params![device, fid], row).ok()?.flatten().collect();
        assert!(rows.len() < 2, "{fid} has rows on several boxes: name the one meant");
        rows.pop()
    }

    pub(crate) fn placement_row(&self, device: &str, fid: &str) -> Option<PlacementRow> {
        self.only_row(device, fid)
    }

    pub(crate) fn placement_set(&self, device: &str, fid: &str, s: &PlacementSet<'_>, now_ms: i64) -> Result<bool, String> {
        self.only_row(device, fid).map_or(Ok(false), |r| self.placement_set_on(device, fid, &r.node_id, s, now_ms))
    }

    pub(crate) fn placement_set_mp(&self, device: &str, fid: &str, mp_json: Option<&str>) -> Result<bool, String> {
        self.only_row(device, fid).map_or(Ok(false), |r| self.placement_set_mp_on(device, fid, &r.node_id, mp_json))
    }

    pub(crate) fn placement_tombstone(&self, device: &str, fid: &str) -> Option<PlacementRow> {
        self.only_row(device, fid).filter(|r| r.kind != "place")
    }
}
