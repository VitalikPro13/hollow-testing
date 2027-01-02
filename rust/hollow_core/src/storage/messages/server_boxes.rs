//! What this app knows of the storage boxes of its servers (`node/pool_wire.rs`): the list,
//! the staff's orders, what still has to reach a box, our passes, and whose box this person
//! allowed. Statements and letters are kept as the signed text they came in; who may say
//! what is judged by `node/`, before anything is written here.
//!
//! Every table is bounded per server. Where strangers can fill one, the person (or signing
//! device) with the most rows pays first and the newcomer before the one who was there, so a
//! flood costs its maker.
//!
//! | Table | Backup and device link | Phrase restore on this machine | Server left or deleted |
//! |---|---|---|---|
//! | `server_nodes` | travels: public to members, and a verdict once taken stays | stays | goes, but for our own boxes |
//! | `node_orders` | no: a device makes its own from facts, or asks a box | stays | goes |
//! | `pool_losses` | travels: a removal no box heard of must not be forgotten | stays | goes |
//! | `removed_seen` | travels: an older set only finds more removals | stays | goes |
//! | `staff_keys`, `device_orders` | travel: what a staff app would have to find out anew | stay | go |
//! | `pool_passes` | no: a pass names one device | goes | goes |
//! | `box_choices` | travels: the person's word, whatever device he holds | stays | a yes goes, a no stays |
//!
//! A restore from the phrase alone, on another machine, starts with empty tables.

// Its callers are C12, C3 and U1.
#![allow(dead_code)]

use std::collections::HashMap;

use rusqlite::{params, Connection, OptionalExtension};

use super::{ddl, in_write_tx, MessageStore};
use crate::node::pool_wire::{MAX_ORDER_WIRE, MAX_PASS2_WIRE, MAX_STATEMENT_WIRE, MAX_VERDICTS_PER_PERSON, MAX_VERDICTS_WAITING, ORDERS_NAMED_DAYS};

const DAY_MS: i64 = 86_400_000;
/// Boxes one person may have in a server's table, old ones among them.
pub(crate) const MAX_NODES_PER_PERSON: usize = 8;
/// Statements of one server.
pub(crate) const MAX_STATEMENTS: i64 = 2_048;
/// Letters of one server, and their bytes.
pub(crate) const MAX_ORDERS: i64 = 2_048;
pub(crate) const MAX_ORDERS_BYTES: i64 = 4 * 1024 * 1024;
/// A letter older than any mark still names it (`pool_wire::orders_mark`, in the box's time).
pub(crate) const ORDERS_KEEP_MS: i64 = (ORDERS_NAMED_DAYS + 2) * DAY_MS;
pub(crate) const MAX_LOSSES: i64 = 4_096;
pub(crate) const MAX_SEEN_PER_PERSON: i64 = 64;
pub(crate) const MAX_SEEN: i64 = 20_000;
const MAX_STAFF_KEYS: i64 = 1_024;
const MAX_DEVICE_ORDERS: i64 = 4_096;
/// `app_settings` of a server's boxes, each followed by `{server}:{the box's key}`: what of
/// links and letters this app last brought it, and how far this device read its letters.
pub(crate) const BOX_SHOWN: &str = "box_shown:";
pub(crate) const BOX_READ: &str = "box_read:";
pub(crate) const MAX_CHOICES: i64 = 1_024;
/// Ids and keys that are no longer than this; anything longer is no id of ours.
const MAX_ID: usize = 128;

/// What a statement is worth on this device.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum StatementState {
    /// Counts, and every device says so.
    Counts,
    /// In this person's own list alone, because he allowed its owner.
    Mine,
    /// A box every device counts and staff took off: in `nd`, in nobody's list.
    Removed,
    /// A verdict in force on this device that no newcomer would take: its signer could not
    /// say it today, another of the box is newer, or nobody lists the box now.
    Stands,
    /// A verdict that waits until this device holds the newest lock.
    Waits,
    /// Kept and passed on, counts nowhere.
    Held,
}

impl StatementState {
    fn name(self) -> &'static str {
        match self {
            StatementState::Counts => "counts",
            StatementState::Mine => "mine",
            StatementState::Removed => "removed",
            StatementState::Stands => "stands",
            StatementState::Waits => "waits",
            StatementState::Held => "held",
        }
    }

    fn of(name: &str) -> StatementState {
        match name {
            "counts" => StatementState::Counts,
            "mine" => StatementState::Mine,
            "removed" => StatementState::Removed,
            "stands" => StatementState::Stands,
            "waits" => StatementState::Waits,
            _ => StatementState::Held,
        }
    }
}

/// One signed statement of a server's list (`pool_wire::Statement`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct StatementRow {
    pub kind: String,
    /// The box's key, 64 hex.
    pub node_key: String,
    /// The master that signed it.
    pub by: String,
    pub at_ms: i64,
    /// `Statement::id`, 64 hex.
    pub id: String,
    /// `Statement::encode`.
    pub text: String,
    pub state: StatementState,
    /// Ours: signed with our master key by a device our roster counts. Never for the key
    /// alone, which a removed device still has. Such a `node` row outlives the server here:
    /// our app still has to take the server's space off our box.
    pub own: bool,
}

/// What this device alone keeps with the row of a box of ours. A newer statement about the box
/// starts it anew.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct OwnBox {
    /// When the box made the space it has now, by its own signed word, where the statement says
    /// otherwise; 0 = nothing else is known. Unix seconds.
    pub made_s: i64,
    /// How long the app ran since the space has to go.
    pub over_ms: i64,
    /// When this device first saw that the stay had ended, unless he left here; 0 = not so.
    pub seen_ms: i64,
    /// When this person left the server by a tap here; 0 = not so.
    pub left_ms: i64,
}

/// What became of a statement.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum StatementPut {
    Stored,
    /// The same person's newer word on this box is held, or this very one.
    Older,
    /// Its person's share, or the table, has no room for it.
    Full,
}

/// How this app came by a letter. There is no "merely seen": an order's id does not cover
/// its signatures, so a broken copy kept first would stand in the honest one's place, and
/// `dev` would be the sender's claim.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum OrderKnown {
    /// As [`OrderKnown::Checked`], by a device that is no staff's as far as this app knows:
    /// whoever holds the change key can invent devices, so these go first in a full table.
    Stray = 0,
    /// `Order::signed` held under a link this app holds.
    Checked = 1,
    Made = 2,
}

impl OrderKnown {
    fn of(n: i64) -> OrderKnown {
        match n {
            2 => OrderKnown::Made,
            0 => OrderKnown::Stray,
            _ => OrderKnown::Checked,
        }
    }
}

/// One letter. The same order can lie here under two change keys.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct OrderRow {
    /// `Order::id`, 64 hex.
    pub id: String,
    /// The change key it is signed with, 64 hex. Empty = nobody checked it, and then it is
    /// not kept.
    pub change_key: String,
    pub kind: String,
    pub at_ms: i64,
    /// The device that signed it.
    pub dev: String,
    /// `Order::encode`.
    pub text: String,
    pub known: OrderKnown,
}

/// A right that ended and that a box has to hear of.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct LossRow {
    /// Whose or what: the caller's own word, unique per server and box.
    pub subject: String,
    /// The order made for it, 64 hex; empty while none could be made.
    pub order_id: String,
    pub since_ms: i64,
    pub closed: bool,
    /// Of a box: the lock under which it last took the order. Of the server (an empty box key):
    /// the number this device settled on for the subject ([`MessageStore::box_number_set`]).
    pub ln: u64,
}

/// A device of a member that this app saw removed since it began to watch the server.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct RemovedRow {
    pub person: String,
    pub device: String,
    /// 0 = it was gone before: nobody's loss.
    pub seen_ms: i64,
    /// The newest lock at that time.
    pub ln: u64,
}

/// The newest dated orders about one device that this app made, or saw anywhere: whether its
/// passes ended, as every box that has them all would say.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct DeviceOrder {
    pub closes_ms: i64,
    pub lifts_ms: i64,
    /// Those of the two that carry the owner's signature.
    pub owner_closes_ms: i64,
    pub owner_lifts_ms: i64,
    /// Of the newest void: its `cut`, and the device that signed it.
    pub cut_ms: i64,
    pub by: String,
    /// Nobody could check the newest void: its lock is none this app holds.
    pub strange: bool,
    /// When an order of somebody else last changed what holds.
    pub noticed_ms: i64,
    /// How often this app answered by itself while it held the roster with this digest.
    pub again: u32,
    pub digest: String,
}

impl DeviceOrder {
    pub(crate) fn closed(&self) -> bool {
        self.closes_ms > self.lifts_ms || self.by_owner()
    }

    /// Closed in a way that only the owner's signature lifts.
    pub(crate) fn by_owner(&self) -> bool {
        self.owner_closes_ms > self.owner_lifts_ms
    }
}

/// Our own pass for one server.
#[derive(Clone, PartialEq, Eq)]
pub(crate) struct PassRow {
    /// `Pass2::encode`.
    pub pass: String,
    pub ln: u64,
    pub exp_s: i64,
}

impl std::fmt::Debug for PassRow {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "PassRow(lock {}, until {})", self.ln, self.exp_s)
    }
}

/// What this person said about one person's boxes in one server.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum BoxAnswer {
    Yes,
    /// "Don't use".
    No,
    /// "Not now": no word on the box, only on when to ask again.
    Later,
}

impl BoxAnswer {
    fn name(self) -> &'static str {
        match self {
            BoxAnswer::Yes => "yes",
            BoxAnswer::No => "no",
            BoxAnswer::Later => "later",
        }
    }

    /// A word of a later version is a no: whatever it says, it is not this yes.
    fn of(name: &str) -> BoxAnswer {
        match name {
            "yes" => BoxAnswer::Yes,
            "later" => BoxAnswer::Later,
            _ => BoxAnswer::No,
        }
    }
}

/// The `person` of "Allow all boxes in this server".
pub(crate) const EVERYBODY: &str = "";

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct BoxChoice {
    /// A master, or [`EVERYBODY`].
    pub person: String,
    pub answer: BoxAnswer,
    /// For [`BoxAnswer::Later`]: when to ask again (ms); 0 otherwise.
    pub until_ms: i64,
}

pub(super) fn create(conn: &Connection) -> Result<(), String> {
    ddl(conn, "server_nodes table",
        "CREATE TABLE IF NOT EXISTS server_nodes (
            server     TEXT    NOT NULL,
            node_key   TEXT    NOT NULL,
            kind       TEXT    NOT NULL,
            by_master  TEXT    NOT NULL,
            at_ms      INTEGER NOT NULL,
            id         TEXT    NOT NULL,
            text       TEXT    NOT NULL,
            state      TEXT    NOT NULL,
            own        INTEGER NOT NULL DEFAULT 0,
            arrived_ms INTEGER NOT NULL,
            made_s     INTEGER NOT NULL DEFAULT 0,
            over_ms    INTEGER NOT NULL DEFAULT 0,
            seen_ms    INTEGER NOT NULL DEFAULT 0,
            left_ms    INTEGER NOT NULL DEFAULT 0,
            PRIMARY KEY (server, node_key, kind, by_master)
        )")?;
    for col in ["made_s", "over_ms", "seen_ms", "left_ms"] {
        super::migrate(conn, &format!("ALTER TABLE server_nodes ADD COLUMN {col} INTEGER NOT NULL DEFAULT 0;"));
    }
    // Every roster that is saved looks up its person's boxes.
    ddl(conn, "server_nodes index", "CREATE INDEX IF NOT EXISTS idx_server_nodes_by ON server_nodes (by_master)")?;
    ddl(conn, "node_orders table",
        "CREATE TABLE IF NOT EXISTS node_orders (
            server     TEXT    NOT NULL,
            id         TEXT    NOT NULL,
            change_key TEXT    NOT NULL,
            kind       TEXT    NOT NULL,
            at_ms      INTEGER NOT NULL,
            dev        TEXT    NOT NULL,
            text       TEXT    NOT NULL,
            known      INTEGER NOT NULL DEFAULT 0,
            arrived_ms INTEGER NOT NULL,
            PRIMARY KEY (server, id, change_key)
        )")?;
    ddl(conn, "pool_losses table",
        "CREATE TABLE IF NOT EXISTS pool_losses (
            server    TEXT    NOT NULL,
            node_key  TEXT    NOT NULL,
            subject   TEXT    NOT NULL,
            order_id  TEXT    NOT NULL DEFAULT '',
            since_ms  INTEGER NOT NULL,
            closed_ms INTEGER,
            ln        INTEGER NOT NULL DEFAULT 0,
            PRIMARY KEY (server, node_key, subject)
        )")?;
    super::migrate(conn, "ALTER TABLE pool_losses ADD COLUMN ln INTEGER NOT NULL DEFAULT 0;");
    // The row with an empty person says that the present state was taken as seen.
    ddl(conn, "removed_seen table",
        "CREATE TABLE IF NOT EXISTS removed_seen (
            server  TEXT    NOT NULL,
            person  TEXT    NOT NULL,
            device  TEXT    NOT NULL,
            seen_ms INTEGER NOT NULL,
            ln      INTEGER NOT NULL DEFAULT 0,
            PRIMARY KEY (server, person, device)
        )")?;
    super::migrate(conn, "ALTER TABLE removed_seen ADD COLUMN ln INTEGER NOT NULL DEFAULT 0;");
    // Who held the server's change key, and under which lock last.
    ddl(conn, "staff_keys table",
        "CREATE TABLE IF NOT EXISTS staff_keys (
            server TEXT    NOT NULL,
            holder TEXT    NOT NULL,
            ln     INTEGER NOT NULL,
            PRIMARY KEY (server, holder)
        )")?;
    ddl(conn, "device_orders table",
        "CREATE TABLE IF NOT EXISTS device_orders (
            server          TEXT    NOT NULL,
            device          TEXT    NOT NULL,
            closes_ms       INTEGER NOT NULL,
            lifts_ms        INTEGER NOT NULL,
            owner_closes_ms INTEGER NOT NULL,
            owner_lifts_ms  INTEGER NOT NULL,
            cut_ms          INTEGER NOT NULL,
            by_dev          TEXT    NOT NULL,
            strange         INTEGER NOT NULL,
            noticed_ms      INTEGER NOT NULL,
            again           INTEGER NOT NULL,
            digest          TEXT    NOT NULL,
            PRIMARY KEY (server, device)
        )")?;
    ddl(conn, "pool_passes table",
        "CREATE TABLE IF NOT EXISTS pool_passes (
            server TEXT    NOT NULL,
            device TEXT    NOT NULL,
            pass   TEXT    NOT NULL,
            ln     INTEGER NOT NULL,
            exp_s  INTEGER NOT NULL,
            got_ms INTEGER NOT NULL,
            PRIMARY KEY (server, device)
        )")?;
    ddl(conn, "box_choices table",
        "CREATE TABLE IF NOT EXISTS box_choices (
            server   TEXT    NOT NULL,
            person   TEXT    NOT NULL,
            answer   TEXT    NOT NULL,
            until_ms INTEGER NOT NULL DEFAULT 0,
            at_ms    INTEGER NOT NULL,
            PRIMARY KEY (server, person)
        )")
}

/// What ends with our membership, or with the server. A no stays: whoever comes back did
/// not take it back. So do our own boxes, until [`MessageStore::server_statement_drop`], but
/// they count no more: the other members dropped them too, and a list that differs from
/// everybody's after a return would be asked about for ever.
pub(super) fn forget_server(conn: &Connection, server: &str) -> Result<(), String> {
    for sql in [
        "DELETE FROM server_nodes WHERE server = ?1 AND NOT (own = 1 AND kind = 'node')",
        "UPDATE server_nodes SET state = 'held' WHERE server = ?1 AND state <> 'held'",
        "DELETE FROM node_orders WHERE server = ?1",
        "DELETE FROM pool_losses WHERE server = ?1",
        "DELETE FROM removed_seen WHERE server = ?1",
        "DELETE FROM staff_keys WHERE server = ?1",
        "DELETE FROM device_orders WHERE server = ?1",
        "DELETE FROM app_settings WHERE key >= 'box_shown:' || ?1 || ':' AND key < 'box_shown:' || ?1 || ';'",
        "DELETE FROM app_settings WHERE key >= 'box_read:' || ?1 || ':' AND key < 'box_read:' || ?1 || ';'",
        "DELETE FROM pool_passes WHERE server = ?1",
        "DELETE FROM box_choices WHERE server = ?1 AND answer <> 'no'",
    ] {
        conn.execute(sql, params![server]).map_err(|e| format!("Failed to forget a server's boxes: {e}"))?;
    }
    Ok(())
}

/// In the step that writes a server's state: the boxes of whoever is no member any more
/// leave the list. Only ever takes away; `node/server_nodes/list.rs` puts back. Best effort
/// like the state's own side rows, for the door asks the list and judges it again in seconds.
pub(super) fn after_state(conn: &Connection, server: &str, state_json: &str) {
    let done = conn.execute(
        "UPDATE server_nodes SET state = 'held' WHERE server = ?1 AND kind = 'node' AND state <> 'held'
            AND (COALESCE(json_extract(?2, '$.deleted'), 0)
                 OR (json_type(?2, '$.members') = 'object' AND by_master NOT IN (SELECT key FROM json_each(?2, '$.members'))))",
        params![server, state_json],
    );
    if let Err(e) = done {
        crate::hollow_log!("[HOLLOW-STORAGE] The storage boxes of a server stay as they were: {e}");
    }
}

/// In the step that writes a roster: boxes listed by a device it counts no more leave every
/// list, for that device may name an address of its own.
pub(super) fn after_roster(conn: &Connection, master: &str, roster_json: &str) {
    let done = (|| {
        let mut st = conn
            .prepare_cached("SELECT rowid, text FROM server_nodes WHERE by_master = ?1 AND kind = 'node' AND state <> 'held'")
            .map_err(no("Failed to read one person's boxes"))?;
        let rows: Vec<(i64, String)> =
            st.query_map(params![master], |r| Ok((r.get(0)?, r.get(1)?))).and_then(|rows| rows.collect()).map_err(no("Failed to read one person's boxes"))?;
        if rows.is_empty() {
            return Ok(());
        }
        let authority = serde_json::from_str::<crate::identity::roster::Roster>(roster_json).ok().map(|r| r.authority());
        for (row, text) in rows {
            let dev = crate::node::pool_wire::Statement::parse(text.as_bytes()).map(|s| s.dev);
            if !dev.is_ok_and(|d| authority.as_ref().is_some_and(|a| a.counts(&d))) {
                conn.execute("UPDATE server_nodes SET state = 'held' WHERE rowid = ?1", params![row]).map_err(no("Failed to judge a statement"))?;
            }
        }
        Ok::<_, String>(())
    })();
    if let Err(e) = done {
        crate::hollow_log!("[HOLLOW-STORAGE] One person's storage boxes stay as they were: {e}");
    }
}

fn no(what: &'static str) -> impl Fn(rusqlite::Error) -> String {
    move |e| format!("{what}: {e}")
}

fn short(ids: &[&str]) -> Result<(), String> {
    if ids.iter().all(|i| i.len() <= MAX_ID) { Ok(()) } else { Err("An id is too long".into()) }
}

fn count(conn: &Connection, sql: &str, p: &[&dyn rusqlite::ToSql]) -> Result<i64, String> {
    conn.query_row(sql, p, |r| r.get(0)).map_err(no("Failed to count a server's rows"))
}

/// One row of a flood goes: what counts nowhere before what does, then from whoever has the
/// most, then the newest.
fn evict_statement(conn: &Connection, server: &str, waiting: bool) -> Result<(), String> {
    let only = if waiting { " AND state = 'waits'" } else { "" };
    conn.execute(
        &format!(
            "DELETE FROM server_nodes WHERE rowid = (
                SELECT n.rowid FROM (SELECT rowid, * FROM server_nodes WHERE server = ?1{only}) n
                  JOIN (SELECT by_master, COUNT(*) AS held FROM server_nodes WHERE server = ?1{only} GROUP BY by_master) p
                    ON p.by_master = n.by_master
                 ORDER BY n.state IN ('counts', 'mine', 'removed', 'stands') OR n.own = 1, p.held DESC, n.arrived_ms DESC, n.id DESC LIMIT 1)"
        ),
        params![server],
    )
    .map(|_| ())
    .map_err(no("Failed to bound the list of boxes"))
}

impl MessageStore {
    /// Runs `read` on one state of the store. Once its first question is answered, none
    /// after it fails or says "none" because somebody writes meanwhile.
    pub(crate) fn in_one_read<T>(&self, read: impl FnOnce() -> Option<T>) -> Option<T> {
        let _whole = self.conn.unchecked_transaction().ok()?;
        read()
    }

    /// Whether `server` was deleted; `None` = we hold no such server.
    pub(crate) fn server_deleted(&self, server: &str) -> Result<Option<bool>, String> {
        self.conn
            .query_row("SELECT COALESCE(json_extract(state_json, '$.deleted'), 0) FROM servers WHERE server_id = ?1", params![server], |r| r.get(0))
            .optional()
            .map_err(no("Failed to read whether a server was deleted"))
    }

    // ── the list ────────────────────────────────────────────────────────────

    /// Takes a statement the caller judged. Of two by one person on one box and of one kind
    /// the newer `at_ms` stays, at the same time the higher id, so every device keeps the same.
    pub(crate) fn server_statement_put(&self, server: &str, r: &StatementRow, now_ms: i64) -> Result<StatementPut, String> {
        short(&[server, &r.kind, &r.node_key, &r.by, &r.id])?;
        if r.text.len() > MAX_STATEMENT_WIRE {
            return Err("A statement is too long".into());
        }
        in_write_tx(&self.conn, |conn| {
            let held: Option<(i64, String)> = conn
                .query_row(
                    "SELECT at_ms, id FROM server_nodes WHERE server = ?1 AND node_key = ?2 AND kind = ?3 AND by_master = ?4",
                    params![server, r.node_key, r.kind, r.by],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )
                .optional()
                .map_err(no("Failed to read a statement"))?;
            if held.as_ref().is_some_and(|(at, id)| (r.at_ms, &r.id) <= (*at, id)) {
                return Ok(StatementPut::Older);
            }
            let verdict = matches!(r.kind.as_str(), "gone" | "ok");
            if verdict && held.is_none() {
                // Never the oldest out: a box that staff removed would come back.
                let said = count(
                    conn,
                    "SELECT COUNT(*) FROM server_nodes WHERE server = ?1 AND by_master = ?2 AND kind IN ('gone', 'ok')",
                    &[&server, &r.by],
                )?;
                if said >= MAX_VERDICTS_PER_PERSON as i64 {
                    return Ok(StatementPut::Full);
                }
            }
            conn.execute(
                "INSERT INTO server_nodes (server, node_key, kind, by_master, at_ms, id, text, state, own, arrived_ms)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)
                 ON CONFLICT(server, node_key, kind, by_master) DO UPDATE SET at_ms = excluded.at_ms, id = excluded.id,
                    text = excluded.text, state = excluded.state, own = excluded.own, made_s = 0, over_ms = 0, seen_ms = 0, left_ms = 0",
                params![server, r.node_key, r.kind, r.by, r.at_ms, r.id, r.text, r.state.name(), r.own, now_ms],
            )
            .map_err(no("Failed to keep a statement"))?;
            if !verdict {
                conn.execute(
                    "DELETE FROM server_nodes WHERE rowid IN (SELECT rowid FROM server_nodes
                        WHERE server = ?1 AND by_master = ?2 AND kind NOT IN ('gone', 'ok')
                        ORDER BY at_ms DESC, id DESC LIMIT -1 OFFSET ?3)",
                    params![server, r.by, MAX_NODES_PER_PERSON as i64],
                )
                .map_err(no("Failed to bound one person's boxes"))?;
            }
            if count(conn, "SELECT COUNT(*) FROM server_nodes WHERE server = ?1 AND state = 'waits'", &[&server])? > MAX_VERDICTS_WAITING as i64 {
                evict_statement(conn, server, true)?;
            }
            if count(conn, "SELECT COUNT(*) FROM server_nodes WHERE server = ?1", &[&server])? > MAX_STATEMENTS {
                evict_statement(conn, server, false)?;
            }
            let kept = count(
                conn,
                "SELECT COUNT(*) FROM server_nodes WHERE server = ?1 AND node_key = ?2 AND kind = ?3 AND by_master = ?4 AND id = ?5",
                &[&server, &r.node_key, &r.kind, &r.by, &r.id],
            )?;
            Ok(if kept == 1 { StatementPut::Stored } else { StatementPut::Full })
        })
    }

    /// Every statement of `server`, oldest arrival first.
    pub(crate) fn server_statements(&self, server: &str) -> Result<Vec<StatementRow>, String> {
        let mut st = self
            .conn
            .prepare_cached(
                "SELECT kind, node_key, by_master, at_ms, id, text, state, own FROM server_nodes
                  WHERE server = ?1 ORDER BY arrived_ms, id",
            )
            .map_err(no("Failed to read a server's boxes"))?;
        let rows = st.query_map(params![server], |r| {
            Ok(StatementRow {
                kind: r.get(0)?,
                node_key: r.get(1)?,
                by: r.get(2)?,
                at_ms: r.get(3)?,
                id: r.get(4)?,
                text: r.get(5)?,
                state: StatementState::of(&r.get::<_, String>(6)?),
                own: r.get(7)?,
            })
        });
        rows.and_then(|rows| rows.collect()).map_err(no("Failed to read a server's boxes"))
    }

    /// A new verdict of this device on the statement with this `id`.
    pub(crate) fn server_statement_mark(&self, server: &str, id: &str, state: StatementState) -> Result<bool, String> {
        self.conn
            .execute("UPDATE server_nodes SET state = ?3 WHERE server = ?1 AND id = ?2", params![server, id, state.name()])
            .map(|n| n > 0)
            .map_err(no("Failed to judge a statement"))
    }

    /// The statement with this `id` goes: our own box's, once the server's space is off it.
    pub(crate) fn server_statement_drop(&self, server: &str, id: &str) -> Result<bool, String> {
        self.conn
            .execute("DELETE FROM server_nodes WHERE server = ?1 AND id = ?2", params![server, id])
            .map(|n| n > 0)
            .map_err(no("Failed to drop a statement"))
    }

    /// [`Self::server_statement_put`] for a box whose held statement `gives_way` was signed by
    /// a device that counts no more: however new that one is, it goes first.
    pub(crate) fn server_statement_replace(&self, server: &str, r: &StatementRow, gives_way: &str, now_ms: i64) -> Result<StatementPut, String> {
        in_write_tx(&self.conn, |_| {
            self.server_statement_drop(server, gives_way)?;
            self.server_statement_put(server, r, now_ms)
        })
    }

    /// Servers with any statement, and the people who signed one there.
    pub(crate) fn server_statement_people(&self) -> Result<Vec<(String, String)>, String> {
        let mut st = self
            .conn
            .prepare_cached("SELECT DISTINCT server, by_master FROM server_nodes")
            .map_err(no("Failed to read whose boxes there are"))?;
        st.query_map([], |r| Ok((r.get(0)?, r.get(1)?))).and_then(|rows| rows.collect()).map_err(no("Failed to read whose boxes there are"))
    }

    /// [`OwnBox`] of each box of `me` in `server`, by the box's key.
    pub(crate) fn own_boxes(&self, server: &str, me: &str) -> Result<HashMap<String, OwnBox>, String> {
        let mut st = self
            .conn
            .prepare_cached("SELECT node_key, made_s, over_ms, seen_ms, left_ms FROM server_nodes WHERE server = ?1 AND by_master = ?2 AND kind = 'node' AND own = 1")
            .map_err(no("Failed to read our own boxes"))?;
        st.query_map(params![server, me], |r| Ok((r.get(0)?, OwnBox { made_s: r.get(1)?, over_ms: r.get(2)?, seen_ms: r.get(3)?, left_ms: r.get(4)? })))
            .and_then(|rows| rows.collect())
            .map_err(no("Failed to read our own boxes"))
    }

    pub(crate) fn own_box_made(&self, server: &str, me: &str, node_key: &str, made_s: i64) -> Result<(), String> {
        let sql = "UPDATE server_nodes SET made_s = ?4 WHERE server = ?1 AND by_master = ?2 AND kind = 'node' AND node_key = ?3";
        self.conn.execute(sql, params![server, me, node_key, made_s]).map(drop).map_err(no("Failed to keep the date of our own box"))
    }

    /// How long the space has had to go; zeros = it has not.
    pub(crate) fn own_box_over(&self, server: &str, me: &str, node_key: &str, over_ms: i64, seen_ms: i64) -> Result<(), String> {
        let sql = "UPDATE server_nodes SET over_ms = ?4, seen_ms = ?5 WHERE server = ?1 AND by_master = ?2 AND kind = 'node' AND node_key = ?3";
        self.conn.execute(sql, params![server, me, node_key, over_ms, seen_ms]).map(drop).map_err(no("Failed to keep since when our own box waits"))
    }

    /// This person left `server` by a tap on this device at `at_ms`; 0 = he is back.
    pub(crate) fn own_boxes_left(&self, server: &str, me: &str, at_ms: i64) -> Result<(), String> {
        self.conn
            .execute("UPDATE server_nodes SET left_ms = ?3 WHERE server = ?1 AND by_master = ?2 AND kind = 'node'", params![server, me, at_ms])
            .map(drop)
            .map_err(no("Failed to keep that we left"))
    }

    /// Ids of the statements every device counts, for `pool_wire::statements_mark`.
    pub(crate) fn server_statements_counting(&self, server: &str) -> Result<Vec<String>, String> {
        let mut st = self
            .conn
            .prepare_cached("SELECT id FROM server_nodes WHERE server = ?1 AND state IN ('counts', 'removed')")
            .map_err(no("Failed to read the counting statements"))?;
        st.query_map(params![server], |r| r.get(0)).and_then(|rows| rows.collect()).map_err(no("Failed to read the counting statements"))
    }

    /// Whether the box `node_key` of `by` is in this device's list of `server`, retired or not.
    pub(crate) fn server_box_listed(&self, server: &str, node_key: &str, by: &str) -> Result<bool, String> {
        self.conn
            .query_row(
                "SELECT EXISTS (SELECT 1 FROM server_nodes WHERE server = ?1 AND node_key = ?2 AND kind = 'node'
                    AND by_master = ?3 AND state IN ('counts', 'mine'))",
                params![server, node_key, by],
                |r| r.get(0),
            )
            .map_err(no("Failed to look a box up"))
    }

    /// The statement behind our own row for the box `node_key`, whatever its state.
    pub(crate) fn server_box_own_text(&self, server: &str, node_key: &str, me: &str) -> Result<Option<String>, String> {
        self.conn
            .query_row(
                "SELECT text FROM server_nodes WHERE server = ?1 AND node_key = ?2 AND kind = 'node' AND by_master = ?3 AND own = 1",
                params![server, node_key, me],
                |r| r.get(0),
            )
            .optional()
            .map_err(no("Failed to look our own box up"))
    }

    // ── orders ──────────────────────────────────────────────────────────────

    /// Keeps a letter whose signatures were checked; `false` when the table had no room for
    /// it. A copy somebody sends never takes the place of the order we made.
    pub(crate) fn node_order_put(&self, server: &str, r: &OrderRow, now_ms: i64) -> Result<bool, String> {
        short(&[server, &r.id, &r.change_key, &r.kind, &r.dev])?;
        if r.text.len() > MAX_ORDER_WIRE {
            return Err("An order is too long".into());
        }
        if r.change_key.is_empty() {
            return Err("Nobody checked this order".into());
        }
        in_write_tx(&self.conn, |conn| {
            conn.execute(
                "INSERT INTO node_orders (server, id, change_key, kind, at_ms, dev, text, known, arrived_ms)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)
                 ON CONFLICT(server, id, change_key) DO UPDATE SET text = excluded.text, dev = excluded.dev, known = excluded.known
                    WHERE excluded.known > known",
                params![server, r.id, r.change_key, r.kind, r.at_ms, r.dev, r.text, r.known as i64, now_ms],
            )
            .map_err(no("Failed to keep an order"))?;
            loop {
                let (rows, bytes): (i64, i64) = conn
                    .query_row("SELECT COUNT(*), COALESCE(SUM(LENGTH(CAST(text AS BLOB))), 0) FROM node_orders WHERE server = ?1", params![server], |r| {
                        Ok((r.get(0)?, r.get(1)?))
                    })
                    .map_err(no("Failed to count orders"))?;
                if rows <= MAX_ORDERS && bytes <= MAX_ORDERS_BYTES {
                    break;
                }
                // What this app made goes last; before it, the device that signed the most pays.
                conn.execute(
                    "DELETE FROM node_orders WHERE rowid = (
                        SELECT o.rowid FROM (SELECT rowid, * FROM node_orders WHERE server = ?1) o
                          JOIN (SELECT dev, SUM(LENGTH(CAST(text AS BLOB))) AS bytes FROM node_orders WHERE server = ?1 GROUP BY dev) d ON d.dev = o.dev
                         ORDER BY o.known, d.bytes DESC, o.arrived_ms DESC, o.id DESC LIMIT 1)",
                    params![server],
                )
                .map_err(no("Failed to bound the orders"))?;
            }
            count(
                conn,
                "SELECT COUNT(*) FROM node_orders WHERE server = ?1 AND id = ?2 AND change_key = ?3",
                &[&server, &r.id, &r.change_key],
            )
            .map(|n| n == 1)
        })
    }

    /// Every letter of `server`, oldest arrival first.
    pub(crate) fn node_orders(&self, server: &str) -> Result<Vec<OrderRow>, String> {
        let mut st = self
            .conn
            .prepare_cached("SELECT id, change_key, kind, at_ms, dev, text, known FROM node_orders WHERE server = ?1 ORDER BY arrived_ms, id, change_key")
            .map_err(no("Failed to read orders"))?;
        let rows = st.query_map(params![server], |r| {
            Ok(OrderRow {
                id: r.get(0)?,
                change_key: r.get(1)?,
                kind: r.get(2)?,
                at_ms: r.get(3)?,
                dev: r.get(4)?,
                text: r.get(5)?,
                known: OrderKnown::of(r.get(6)?),
            })
        });
        rows.and_then(|rows| rows.collect()).map_err(no("Failed to read orders"))
    }

    pub(crate) fn node_order_drop(&self, server: &str, id: &str, change_key: &str) -> Result<bool, String> {
        self.conn
            .execute("DELETE FROM node_orders WHERE server = ?1 AND id = ?2 AND change_key = ?3", params![server, id, change_key])
            .map(|n| n > 0)
            .map_err(no("Failed to drop an order"))
    }

    /// How this app knows the letter with this id under this key; `None` = it holds none.
    pub(crate) fn node_order_known(&self, server: &str, id: &str, change_key: &str) -> Result<Option<OrderKnown>, String> {
        self.conn
            .query_row("SELECT known FROM node_orders WHERE server = ?1 AND id = ?2 AND change_key = ?3", params![server, id, change_key], |r| r.get(0))
            .optional()
            .map(|n| n.map(OrderKnown::of))
            .map_err(no("Failed to look an order up"))
    }

    /// Letters of any other key go: a box takes none of an older lock.
    pub(crate) fn node_orders_only(&self, server: &str, change_key: &str) -> Result<usize, String> {
        self.conn
            .execute("DELETE FROM node_orders WHERE server = ?1 AND change_key <> ?2", params![server, change_key])
            .map_err(no("Failed to drop the orders of older locks"))
    }

    /// Dated letters no box's mark names any more. Those with `at` 0 end with their lock,
    /// which is the caller's to know.
    pub(crate) fn node_orders_prune(&self, now_ms: i64) -> Result<usize, String> {
        self.conn
            .execute("DELETE FROM node_orders WHERE at_ms <> 0 AND at_ms < ?1", params![now_ms.saturating_sub(ORDERS_KEEP_MS)])
            .map_err(no("Failed to prune orders"))
    }

    // ── losses ──────────────────────────────────────────────────────────────

    /// A loss this box has to hear of, open again if it was closed. `false` when the table
    /// is full of open ones, which the caller has to say, never to swallow.
    pub(crate) fn pool_loss_open(&self, server: &str, node_key: &str, subject: &str, order_id: &str, now_ms: i64) -> Result<bool, String> {
        short(&[server, node_key, subject, order_id])?;
        in_write_tx(&self.conn, |conn| {
            let held = count(
                conn,
                "SELECT COUNT(*) FROM pool_losses WHERE server = ?1 AND node_key = ?2 AND subject = ?3",
                &[&server, &node_key, &subject],
            )?;
            if held == 0 && count(conn, "SELECT COUNT(*) FROM pool_losses WHERE server = ?1", &[&server])? >= MAX_LOSSES {
                let freed = conn
                    .execute(
                        "DELETE FROM pool_losses WHERE rowid = (SELECT rowid FROM pool_losses
                            WHERE server = ?1 AND closed_ms IS NOT NULL ORDER BY closed_ms, subject LIMIT 1)",
                        params![server],
                    )
                    .map_err(no("Failed to bound the losses"))?;
                if freed == 0 {
                    return Ok(false);
                }
            }
            conn.execute(
                "INSERT INTO pool_losses (server, node_key, subject, order_id, since_ms) VALUES (?1, ?2, ?3, ?4, ?5)
                 ON CONFLICT(server, node_key, subject) DO UPDATE SET order_id = excluded.order_id, closed_ms = NULL",
                params![server, node_key, subject, order_id, now_ms],
            )
            .map(|_| true)
            .map_err(no("Failed to note a loss"))
        })
    }

    /// The box holds the order made for this loss. Only the order the loss names closes it.
    pub(crate) fn pool_loss_close(&self, server: &str, node_key: &str, order_id: &str, now_ms: i64) -> Result<bool, String> {
        self.conn
            .execute(
                "UPDATE pool_losses SET closed_ms = ?4 WHERE server = ?1 AND node_key = ?2 AND order_id = ?3 AND order_id <> '' AND closed_ms IS NULL",
                params![server, node_key, order_id, now_ms],
            )
            .map(|n| n > 0)
            .map_err(no("Failed to close a loss"))
    }

    /// Every loss noted for one box, open ones first, oldest first.
    pub(crate) fn pool_losses(&self, server: &str, node_key: &str) -> Result<Vec<LossRow>, String> {
        let mut st = self
            .conn
            .prepare_cached(
                "SELECT subject, order_id, since_ms, closed_ms IS NOT NULL, ln FROM pool_losses
                  WHERE server = ?1 AND node_key = ?2 ORDER BY closed_ms IS NOT NULL, since_ms, subject",
            )
            .map_err(no("Failed to read losses"))?;
        let rows = st.query_map(params![server, node_key], |r| {
            Ok(LossRow { subject: r.get(0)?, order_id: r.get(1)?, since_ms: r.get(2)?, closed: r.get(3)?, ln: r.get::<_, i64>(4)?.max(0) as u64 })
        });
        rows.and_then(|rows| rows.collect()).map_err(no("Failed to read losses"))
    }

    /// The box took the order of this loss under the lock `ln`. Should it say later that it has
    /// it not, a flood pushed it out, and it is sent once more under each later lock alone.
    pub(crate) fn pool_loss_sent(&self, server: &str, node_key: &str, subject: &str, ln: u64) -> Result<(), String> {
        let sql = "UPDATE pool_losses SET ln = ?4 WHERE server = ?1 AND node_key = ?2 AND subject = ?3";
        self.conn.execute(sql, params![server, node_key, subject, ln as i64]).map(drop).map_err(no("Failed to note an order that was sent"))
    }

    /// The numbers this device settled on for `server` ([`Self::box_number_set`]), with the
    /// time each was first set.
    pub(crate) fn box_numbers(&self, server: &str) -> Result<HashMap<String, (u64, i64)>, String> {
        Ok(self.pool_losses(server, "")?.into_iter().map(|l| (l.subject, (l.ln, l.since_ms))).collect())
    }

    /// Settles the number of an order, so that the same loss has the same order after every
    /// later move of the lock. A higher one takes its place and its time.
    pub(crate) fn box_number_set(&self, server: &str, subject: &str, n: u64, now_ms: i64) -> Result<(), String> {
        short(&[server, subject])?;
        let n = i64::try_from(n).map_err(|_| "No such number")?;
        self.conn
            .execute(
                "INSERT INTO pool_losses (server, node_key, subject, since_ms, ln) VALUES (?1, '', ?2, ?3, ?4)
                 ON CONFLICT(server, node_key, subject) DO UPDATE SET ln = excluded.ln, since_ms = excluded.since_ms WHERE excluded.ln > ln",
                params![server, subject, now_ms, n],
            )
            .map(drop)
            .map_err(no("Failed to settle an order's number"))
    }

    /// Takes away what is noted of losses that are none any more, and of boxes that left the
    /// list. `boxes` = keys, `subjects` and `numbers` = what stays of a box and of the server.
    pub(crate) fn pool_losses_only(&self, server: &str, boxes: &[String], subjects: &[String], numbers: &[String]) -> Result<(), String> {
        let list = |v: &[String]| serde_json::to_string(v).map_err(|e| e.to_string());
        self.conn
            .execute(
                "DELETE FROM pool_losses WHERE server = ?1 AND CASE WHEN node_key = '' THEN subject NOT IN (SELECT value FROM json_each(?4))
                    ELSE node_key NOT IN (SELECT value FROM json_each(?2)) OR subject NOT IN (SELECT value FROM json_each(?3)) END",
                params![server, list(boxes)?, list(subjects)?, list(numbers)?],
            )
            .map(drop)
            .map_err(no("Failed to forget old losses"))
    }

    // ── who held the change key, and orders about devices ───────────────────

    pub(crate) fn staff_key_note(&self, server: &str, holder: &str, ln: u64) -> Result<(), String> {
        short(&[server, holder])?;
        in_write_tx(&self.conn, |conn| {
            conn.execute(
                "INSERT INTO staff_keys (server, holder, ln) VALUES (?1, ?2, ?3)
                 ON CONFLICT(server, holder) DO UPDATE SET ln = excluded.ln WHERE excluded.ln > ln",
                params![server, holder, ln as i64],
            )
            .map_err(no("Failed to note who holds the change key"))?;
            conn.execute(
                "DELETE FROM staff_keys WHERE rowid IN (SELECT rowid FROM staff_keys WHERE server = ?1 ORDER BY ln DESC, holder LIMIT -1 OFFSET ?2)",
                params![server, MAX_STAFF_KEYS],
            )
            .map(drop)
            .map_err(no("Failed to bound who held the change key"))
        })
    }

    pub(crate) fn staff_keys(&self, server: &str) -> Result<Vec<(String, u64)>, String> {
        let mut st = self.conn.prepare_cached("SELECT holder, ln FROM staff_keys WHERE server = ?1 ORDER BY holder").map_err(no("Failed to read who held the change key"))?;
        st.query_map(params![server], |r| Ok((r.get(0)?, r.get::<_, i64>(1)?.max(0) as u64)))
            .and_then(|rows| rows.collect())
            .map_err(no("Failed to read who held the change key"))
    }

    pub(crate) fn device_orders(&self, server: &str) -> Result<HashMap<String, DeviceOrder>, String> {
        self.device_orders_of(server, None)
    }

    pub(crate) fn device_order(&self, server: &str, device: &str) -> Result<Option<DeviceOrder>, String> {
        Ok(self.device_orders_of(server, Some(device))?.remove(device))
    }

    fn device_orders_of(&self, server: &str, one: Option<&str>) -> Result<HashMap<String, DeviceOrder>, String> {
        let only = if one.is_some() { " AND device = ?2" } else { " AND ?2 IS NULL" };
        let mut st = self
            .conn
            .prepare_cached(&format!(
                "SELECT device, closes_ms, lifts_ms, owner_closes_ms, owner_lifts_ms, cut_ms, by_dev, strange, noticed_ms, again, digest
                   FROM device_orders WHERE server = ?1{only}"
            ))
            .map_err(no("Failed to read the orders about devices"))?;
        let rows = st.query_map(params![server, one], |r| {
            let o = DeviceOrder {
                closes_ms: r.get(1)?,
                lifts_ms: r.get(2)?,
                owner_closes_ms: r.get(3)?,
                owner_lifts_ms: r.get(4)?,
                cut_ms: r.get(5)?,
                by: r.get(6)?,
                strange: r.get(7)?,
                noticed_ms: r.get(8)?,
                again: r.get(9)?,
                digest: r.get(10)?,
            };
            Ok((r.get(0)?, o))
        });
        rows.and_then(|rows| rows.collect()).map_err(no("Failed to read the orders about devices"))
    }

    pub(crate) fn device_order_set(&self, server: &str, device: &str, o: &DeviceOrder) -> Result<(), String> {
        short(&[server, device, &o.by, &o.digest])?;
        in_write_tx(&self.conn, |conn| {
            conn.execute(
                "INSERT INTO device_orders (server, device, closes_ms, lifts_ms, owner_closes_ms, owner_lifts_ms, cut_ms, by_dev, strange, noticed_ms, again, digest)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)
                 ON CONFLICT(server, device) DO UPDATE SET closes_ms = excluded.closes_ms, lifts_ms = excluded.lifts_ms,
                    owner_closes_ms = excluded.owner_closes_ms, owner_lifts_ms = excluded.owner_lifts_ms, cut_ms = excluded.cut_ms,
                    by_dev = excluded.by_dev, strange = excluded.strange, noticed_ms = excluded.noticed_ms, again = excluded.again, digest = excluded.digest",
                params![
                    server, device, o.closes_ms, o.lifts_ms, o.owner_closes_ms, o.owner_lifts_ms, o.cut_ms, o.by, o.strange, o.noticed_ms, o.again, o.digest
                ],
            )
            .map_err(no("Failed to note an order about a device"))?;
            conn.execute(
                "DELETE FROM device_orders WHERE rowid IN (SELECT rowid FROM device_orders WHERE server = ?1
                    ORDER BY MAX(closes_ms, lifts_ms) DESC, device LIMIT -1 OFFSET ?2)",
                params![server, MAX_DEVICE_ORDERS],
            )
            .map(drop)
            .map_err(no("Failed to bound the orders about devices"))
        })
    }

    /// This device is no staff any more. Should it be again, it takes the state of that day as
    /// seen, for others looked after the boxes meanwhile.
    pub(crate) fn orders_unwatch(&self, server: &str) -> Result<(), String> {
        in_write_tx(&self.conn, |conn| {
            for table in ["removed_seen", "staff_keys", "device_orders", "pool_losses"] {
                conn.execute(&format!("DELETE FROM {table} WHERE server = ?1"), params![server]).map_err(no("Failed to end the watch over a server's boxes"))?;
            }
            Ok(())
        })
    }

    // ── removals this app has seen ──────────────────────────────────────────

    /// The present state as this device starts to watch over `server`'s boxes: what was
    /// removed before is nobody's loss now. Once per server; `false` when it was done.
    pub(crate) fn removed_seen_begin(&self, server: &str, removed: &[(String, String)], now_ms: i64) -> Result<bool, String> {
        in_write_tx(&self.conn, |conn| {
            let first = conn
                .execute("INSERT OR IGNORE INTO removed_seen (server, person, device, seen_ms) VALUES (?1, '', '', ?2)", params![server, now_ms])
                .map_err(no("Failed to begin with the removals"))?;
            if first == 0 {
                return Ok(false);
            }
            for (person, device) in removed {
                self.removed_seen_add(server, person, device, 0)?;
            }
            Ok(true)
        })
    }

    /// Whether [`Self::removed_seen_begin`] ran for `server`.
    pub(crate) fn removed_seen_begun(&self, server: &str) -> Result<bool, String> {
        count(&self.conn, "SELECT COUNT(*) FROM removed_seen WHERE server = ?1 AND person = ''", &[&server]).map(|n| n > 0)
    }

    /// A removed device whose loss is noted; `false` when it was seen before. A row that
    /// falls off only makes its loss noted once more.
    pub(crate) fn removed_seen_add(&self, server: &str, person: &str, device: &str, now_ms: i64) -> Result<bool, String> {
        short(&[server, person, device])?;
        if person.is_empty() || device.is_empty() {
            return Err("A removed device has a name".into());
        }
        in_write_tx(&self.conn, |conn| {
            let new = conn
                .execute("INSERT OR IGNORE INTO removed_seen (server, person, device, seen_ms) VALUES (?1, ?2, ?3, ?4)", params![server, person, device, now_ms])
                .map_err(no("Failed to note a removal"))?;
            if new == 0 {
                return Ok(false);
            }
            conn.execute(
                "DELETE FROM removed_seen WHERE rowid IN (SELECT rowid FROM removed_seen WHERE server = ?1 AND person = ?2
                    ORDER BY seen_ms DESC, device DESC LIMIT -1 OFFSET ?3)",
                params![server, person, MAX_SEEN_PER_PERSON],
            )
            .map_err(no("Failed to bound one person's removals"))?;
            if count(conn, "SELECT COUNT(*) FROM removed_seen WHERE server = ?1", &[&server])? > MAX_SEEN {
                conn.execute(
                    "DELETE FROM removed_seen WHERE rowid = (SELECT rowid FROM removed_seen WHERE server = ?1 AND person <> ''
                        ORDER BY seen_ms, person, device LIMIT 1)",
                    params![server],
                )
                .map_err(no("Failed to bound the removals"))?;
            }
            Ok(true)
        })
    }

    /// When this device began to watch over `server`'s boxes.
    pub(crate) fn removed_seen_since(&self, server: &str) -> Result<Option<i64>, String> {
        self.conn
            .query_row("SELECT seen_ms FROM removed_seen WHERE server = ?1 AND person = ''", params![server], |r| r.get(0))
            .optional()
            .map_err(no("Failed to read since when removals are noted"))
    }

    /// The newest lock when a removal was noted.
    pub(crate) fn removed_seen_under(&self, server: &str, person: &str, device: &str, ln: u64) -> Result<(), String> {
        let sql = "UPDATE removed_seen SET ln = ?4 WHERE server = ?1 AND person = ?2 AND device = ?3";
        self.conn.execute(sql, params![server, person, device, ln as i64]).map(drop).map_err(no("Failed to note the lock of a removal"))
    }

    /// The device counts again: should it go once more, that is another loss.
    pub(crate) fn removed_seen_drop(&self, server: &str, person: &str, device: &str) -> Result<(), String> {
        let sql = "DELETE FROM removed_seen WHERE server = ?1 AND person = ?2 AND device = ?3 AND person <> ''";
        self.conn.execute(sql, params![server, person, device]).map(drop).map_err(no("Failed to forget a removal"))
    }

    /// Whether a removal of this device is noted, whoever's it was.
    pub(crate) fn removed_seen_has(&self, server: &str, device: &str) -> Result<bool, String> {
        count(&self.conn, "SELECT COUNT(*) FROM removed_seen WHERE server = ?1 AND device = ?2 AND person <> ''", &[&server, &device]).map(|n| n > 0)
    }

    /// Every removal noted for `server`, newest first.
    pub(crate) fn removed_rows(&self, server: &str) -> Result<Vec<RemovedRow>, String> {
        let mut st = self
            .conn
            .prepare_cached("SELECT person, device, seen_ms, ln FROM removed_seen WHERE server = ?1 AND person <> '' ORDER BY seen_ms DESC, person, device")
            .map_err(no("Failed to read removals"))?;
        st.query_map(params![server], |r| Ok(RemovedRow { person: r.get(0)?, device: r.get(1)?, seen_ms: r.get(2)?, ln: r.get::<_, i64>(3)?.max(0) as u64 }))
            .and_then(|rows| rows.collect())
            .map_err(no("Failed to read removals"))
    }

    /// The removed devices of `person` whose loss is noted for `server`.
    pub(crate) fn removed_seen(&self, server: &str, person: &str) -> Result<std::collections::HashSet<String>, String> {
        let mut st = self
            .conn
            .prepare_cached("SELECT device FROM removed_seen WHERE server = ?1 AND person = ?2")
            .map_err(no("Failed to read removals"))?;
        st.query_map(params![server, person], |r| r.get(0)).and_then(|rows| rows.collect()).map_err(no("Failed to read removals"))
    }

    // ── our pass ────────────────────────────────────────────────────────────

    /// This device's newest pass for `server`; it takes the place of the one before.
    pub(crate) fn pool_pass_set(&self, server: &str, device: &str, p: &PassRow, now_ms: i64) -> Result<(), String> {
        short(&[server, device])?;
        if p.pass.len() > MAX_PASS2_WIRE {
            return Err("A pass is too long".into());
        }
        let ln = i64::try_from(p.ln).map_err(|_| "No such lock")?;
        self.conn
            .execute(
                "INSERT INTO pool_passes (server, device, pass, ln, exp_s, got_ms) VALUES (?1, ?2, ?3, ?4, ?5, ?6)
                 ON CONFLICT(server, device) DO UPDATE SET pass = excluded.pass, ln = excluded.ln, exp_s = excluded.exp_s, got_ms = excluded.got_ms",
                params![server, device, p.pass, ln, p.exp_s, now_ms],
            )
            .map(|_| ())
            .map_err(no("Failed to keep a pass"))
    }

    /// The pass of exactly this device: one of another device is no use to it.
    pub(crate) fn pool_pass(&self, server: &str, device: &str) -> Result<Option<PassRow>, String> {
        self.conn
            .query_row("SELECT pass, ln, exp_s FROM pool_passes WHERE server = ?1 AND device = ?2", params![server, device], |r| {
                Ok(PassRow { pass: r.get(0)?, ln: r.get::<_, i64>(1)?.max(0) as u64, exp_s: r.get(2)? })
            })
            .optional()
            .map_err(no("Failed to read a pass"))
    }

    pub(crate) fn pool_pass_drop(&self, server: &str, device: &str) -> Result<(), String> {
        self.conn
            .execute("DELETE FROM pool_passes WHERE server = ?1 AND device = ?2", params![server, device])
            .map(|_| ())
            .map_err(no("Failed to drop a pass"))
    }

    // ── whose boxes ─────────────────────────────────────────────────────────

    /// The person's answer about `c.person`'s boxes in `server`. A full table takes the
    /// place of the oldest "Not now" and otherwise refuses: no yes or no is ever lost to a
    /// later one.
    pub(crate) fn box_choice_set(&self, server: &str, c: &BoxChoice, now_ms: i64) -> Result<(), String> {
        short(&[server, &c.person])?;
        in_write_tx(&self.conn, |conn| {
            let held = count(conn, "SELECT COUNT(*) FROM box_choices WHERE server = ?1 AND person = ?2", &[&server, &c.person])?;
            if held == 0 && count(conn, "SELECT COUNT(*) FROM box_choices WHERE server = ?1", &[&server])? >= MAX_CHOICES {
                let freed = conn
                    .execute(
                        "DELETE FROM box_choices WHERE rowid = (SELECT rowid FROM box_choices
                            WHERE server = ?1 AND answer = 'later' ORDER BY at_ms, person LIMIT 1)",
                        params![server],
                    )
                    .map_err(no("Failed to bound the answers"))?;
                if freed == 0 {
                    return Err("Too many answers are kept for this server".into());
                }
            }
            conn.execute(
                "INSERT INTO box_choices (server, person, answer, until_ms, at_ms) VALUES (?1, ?2, ?3, ?4, ?5)
                 ON CONFLICT(server, person) DO UPDATE SET answer = excluded.answer, until_ms = excluded.until_ms, at_ms = excluded.at_ms",
                params![server, c.person, c.answer.name(), if c.answer == BoxAnswer::Later { c.until_ms } else { 0 }, now_ms],
            )
            .map(|_| ())
            .map_err(no("Failed to keep the answer"))
        })
    }

    pub(crate) fn box_choices(&self, server: &str) -> Result<Vec<BoxChoice>, String> {
        let mut st = self
            .conn
            .prepare_cached("SELECT person, answer, until_ms FROM box_choices WHERE server = ?1 ORDER BY person")
            .map_err(no("Failed to read the answers"))?;
        st.query_map(params![server], choice).and_then(|rows| rows.collect()).map_err(no("Failed to read the answers"))
    }

    pub(crate) fn box_choice(&self, server: &str, person: &str) -> Result<Option<BoxChoice>, String> {
        self.conn
            .query_row("SELECT person, answer, until_ms FROM box_choices WHERE server = ?1 AND person = ?2", params![server, person], choice)
            .optional()
            .map_err(no("Failed to read the answer"))
    }

    /// The answer is taken back: the person is asked again, a friend's box used again.
    pub(crate) fn box_choice_clear(&self, server: &str, person: &str) -> Result<(), String> {
        self.conn
            .execute("DELETE FROM box_choices WHERE server = ?1 AND person = ?2", params![server, person])
            .map(|_| ())
            .map_err(no("Failed to take the answer back"))
    }

    /// Everything about a server that was deleted and whose state stays as a shell; one we
    /// left takes its rows along in [`Self::delete_server_state`].
    pub(crate) fn server_boxes_forget(&self, server: &str) -> Result<(), String> {
        in_write_tx(&self.conn, |conn| forget_server(conn, server))
    }
}

fn choice(r: &rusqlite::Row<'_>) -> rusqlite::Result<BoxChoice> {
    Ok(BoxChoice { person: r.get(0)?, answer: BoxAnswer::of(&r.get::<_, String>(1)?), until_ms: r.get(2)? })
}
