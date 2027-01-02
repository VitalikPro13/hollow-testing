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
//! | `pool_passes` | no: a pass names one device | goes | goes |
//! | `box_choices` | travels: the person's word, whatever device he holds | stays | a no stays, the rest is taken back |
//!
//! A restore from the phrase alone, on another machine, starts with empty tables.

// Its callers are C12, C3 and U1.
#![allow(dead_code)]

use std::collections::{BTreeSet, HashMap};

use rusqlite::{params, Connection, OptionalExtension};
use serde::{Deserialize, Serialize};

use super::{ddl, in_write_tx, MessageStore};
use crate::node::frame_auth;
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
/// Answers of one server, and of all; those taken back count as well.
pub(crate) const MAX_CHOICES: i64 = 1_024;
pub(crate) const MAX_CHOICES_IN_ALL: i64 = 4_096;
/// What this person's other devices tell may fill this much of each: the rest is for taps here.
pub(crate) const MAX_CHOICES_HEARD: i64 = MAX_CHOICES / 4 * 3;
pub(crate) const MAX_CHOICES_HEARD_IN_ALL: i64 = MAX_CHOICES_IN_ALL / 4 * 3;
/// The longest a "Not now" puts a question off.
pub(crate) const LATER_MOST: i64 = 90 * DAY_MS;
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
    /// `Order::signed` held under a link this app holds.
    Checked = 1,
    Made = 2,
}

impl OrderKnown {
    fn of(n: i64) -> OrderKnown {
        match n {
            2 => OrderKnown::Made,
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

const YES: &str = "yes";
const LATER: &str = "later";
/// An answer taken back, or ended with our stay. The row stays, or a device that was away
/// would bring the old yes back.
pub(crate) const TAKEN_BACK: &str = "none";
/// The setting with the highest stamp of a row that had to go for room.
const CHOICES_FLOOR: &str = "box_choices_floor";

impl BoxAnswer {
    fn name(self) -> &'static str {
        match self {
            BoxAnswer::Yes => YES,
            BoxAnswer::No => "no",
            BoxAnswer::Later => LATER,
        }
    }

    /// A word of a later version is a no: whatever it says, it is not this yes.
    fn of(name: &str) -> BoxAnswer {
        match name {
            YES => BoxAnswer::Yes,
            LATER => BoxAnswer::Later,
            _ => BoxAnswer::No,
        }
    }
}

/// One answer as this person's devices tell each other, and as its row holds it. `person` and
/// `answer` are required: a missing person would read as [`EVERYBODY`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct SharedAnswer {
    pub server: String,
    /// A master, or [`EVERYBODY`].
    pub person: String,
    /// A [`BoxAnswer`], [`TAKEN_BACK`], or the word of a later version.
    pub answer: String,
    #[serde(default)]
    pub until_ms: i64,
    /// When it was given. Without one it says nothing.
    #[serde(default)]
    pub at_ms: i64,
}

impl SharedAnswer {
    /// Of two about one person the higher stands on every device: the newer, and of one date
    /// the one that allows less.
    fn order(&self) -> (i64, u8, &str, i64) {
        let rank = match self.answer.as_str() {
            YES => 0,
            LATER => 1,
            TAKEN_BACK => 2,
            _ => 3,
        };
        (self.at_ms, rank, &self.answer, self.until_ms)
    }

    /// "Don't use", or a word this version does not know and takes for one.
    fn refuses(&self) -> bool {
        self.order().1 == 3
    }

    fn well_formed(&self) -> bool {
        crate::crdt::anchor::valid_server_id(&self.server)
            && (self.person == EVERYBODY || crate::crdt::peer_id_shape(&self.person))
            && (1..=16).contains(&self.answer.len())
            && self.answer.bytes().all(|b| b.is_ascii_lowercase() || b == b'_')
            && self.at_ms > 0
            && self.until_ms >= 0
    }

    /// A "Not now" ends some day, and the other words this version knows have no end.
    fn dated(mut self) -> SharedAnswer {
        self.until_ms = match self.answer.as_str() {
            LATER => self.until_ms.min(self.at_ms.saturating_add(LATER_MOST)),
            YES | TAKEN_BACK | "no" => 0,
            _ => self.until_ms,
        };
        self
    }

    /// As it counts here when nothing honest can be stamped past `ceiling`. A yes from a wrong
    /// clock is the oldest word there is: held to the ceiling it would be newer in every list
    /// that names it, and beat each later tap.
    fn held_to(&self, ceiling: i64) -> SharedAnswer {
        let mut word = self.clone();
        if word.at_ms > ceiling {
            word.at_ms = if word.answer == YES { 1 } else { ceiling.max(1) };
        }
        word.dated()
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
            PRIMARY KEY (server, node_key, subject)
        )")?;
    // The row with an empty person says that the present state was taken as seen.
    ddl(conn, "removed_seen table",
        "CREATE TABLE IF NOT EXISTS removed_seen (
            server  TEXT    NOT NULL,
            person  TEXT    NOT NULL,
            device  TEXT    NOT NULL,
            seen_ms INTEGER NOT NULL,
            PRIMARY KEY (server, person, device)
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
/// Any other answer is [`TAKEN_BACK`].
pub(super) fn forget_server(conn: &Connection, server: &str) -> Result<(), String> {
    for sql in [
        "DELETE FROM server_nodes WHERE server = ?1 AND NOT (own = 1 AND kind = 'node')",
        "UPDATE server_nodes SET state = 'held' WHERE server = ?1 AND state <> 'held'",
        "DELETE FROM node_orders WHERE server = ?1",
        "DELETE FROM pool_losses WHERE server = ?1",
        "DELETE FROM removed_seen WHERE server = ?1",
        "DELETE FROM pool_passes WHERE server = ?1",
    ] {
        conn.execute(sql, params![server]).map_err(|e| format!("Failed to forget a server's boxes: {e}"))?;
    }
    conn.execute(
        "UPDATE box_choices SET answer = ?2, until_ms = 0, at_ms = MAX(?3, at_ms + 1) WHERE server = ?1 AND answer IN (?4, ?5)",
        params![server, TAKEN_BACK, frame_auth::now_ms(), YES, LATER],
    )
    .map(drop)
    .map_err(no("Failed to take a server's answers back"))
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
                "SELECT subject, order_id, since_ms, closed_ms IS NOT NULL FROM pool_losses
                  WHERE server = ?1 AND node_key = ?2 ORDER BY closed_ms IS NOT NULL, since_ms, subject",
            )
            .map_err(no("Failed to read losses"))?;
        let rows = st.query_map(params![server, node_key], |r| {
            Ok(LossRow { subject: r.get(0)?, order_id: r.get(1)?, since_ms: r.get(2)?, closed: r.get(3)? })
        });
        rows.and_then(|rows| rows.collect()).map_err(no("Failed to read losses"))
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
                self.removed_seen_add(server, person, device, now_ms)?;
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

    /// The person's answer about `c.person`'s boxes in `server`, tapped on this device: newer
    /// than what it replaces, whatever the clock says. In a full table an answer taken back
    /// makes room, then the oldest "Not now"; no yes or no is ever lost to a later one.
    pub(crate) fn box_choice_set(&self, server: &str, c: &BoxChoice, now_ms: i64) -> Result<(), String> {
        short(&[server, &c.person])?;
        in_write_tx(&self.conn, |conn| {
            let held = answer_row(conn, server, &c.person)?;
            let before = match &held {
                Some(h) => h.at_ms,
                None => self.answers_floor()?,
            };
            let word = SharedAnswer {
                server: server.to_owned(),
                person: c.person.clone(),
                answer: c.answer.name().to_owned(),
                until_ms: c.until_ms,
                at_ms: now_ms.max(before.saturating_add(1)),
            };
            if held.is_none() && !self.answer_room(&word, true)? {
                return Err("Too many answers about storage boxes are kept".into());
            }
            keep_answer(conn, &word.dated())
        })
    }

    pub(crate) fn box_choices(&self, server: &str) -> Result<Vec<BoxChoice>, String> {
        let mut st = self
            .conn
            .prepare_cached("SELECT person, answer, until_ms FROM box_choices WHERE server = ?1 AND answer <> ?2 ORDER BY person")
            .map_err(no("Failed to read the answers"))?;
        st.query_map(params![server, TAKEN_BACK], choice).and_then(|rows| rows.collect()).map_err(no("Failed to read the answers"))
    }

    pub(crate) fn box_choice(&self, server: &str, person: &str) -> Result<Option<BoxChoice>, String> {
        self.conn
            .query_row(
                "SELECT person, answer, until_ms FROM box_choices WHERE server = ?1 AND person = ?2 AND answer <> ?3",
                params![server, person, TAKEN_BACK],
                choice,
            )
            .optional()
            .map_err(no("Failed to read the answer"))
    }

    /// The answer is taken back: the person is asked again, a friend's box used again.
    pub(crate) fn box_choice_clear(&self, server: &str, person: &str, now_ms: i64) -> Result<(), String> {
        in_write_tx(&self.conn, |conn| match answer_row(conn, server, person)? {
            Some(held) if held.answer != TAKEN_BACK => {
                let at_ms = now_ms.max(held.at_ms.saturating_add(1));
                keep_answer(conn, &SharedAnswer { answer: TAKEN_BACK.into(), until_ms: 0, at_ms, ..held })
            }
            _ => Ok(()),
        })
    }

    /// Every answer, those taken back among them, newest first, as this person's devices tell
    /// each other.
    pub(crate) fn box_answers_shared(&self) -> Result<Vec<SharedAnswer>, String> {
        let mut st = self
            .conn
            .prepare_cached("SELECT server, person, answer, until_ms, at_ms FROM box_choices ORDER BY at_ms DESC, server, person")
            .map_err(no("Failed to read all answers"))?;
        st.query_map([], shared).and_then(|rows| rows.collect()).map_err(no("Failed to read all answers"))
    }

    pub(crate) fn box_answer_shared(&self, server: &str, person: &str) -> Result<Option<SharedAnswer>, String> {
        answer_row(&self.conn, server, person)
    }

    /// Takes what another device of this person said in a frame sealed at `sealed_ms`, and
    /// names the servers where an answer is another one now. Who may say it is `node/`'s to
    /// judge (`server_nodes/answers.rs`).
    pub(crate) fn box_answers_hear(&self, words: &[SharedAnswer], sealed_ms: i64, now_ms: i64) -> Result<BTreeSet<String>, String> {
        let ceiling = frame_auth::stamp_ceiling(sealed_ms);
        in_write_tx(&self.conn, |conn| {
            // Only while both clocks say the same: else the wrong one may be ours.
            if now_ms.abs_diff(sealed_ms) <= frame_auth::LIVE_SKEW_MS as u64 {
                self.answers_mend(now_ms)?;
            }
            let mut changed = BTreeSet::new();
            for word in words.iter().filter(|w| w.well_formed()).map(|w| w.held_to(ceiling)) {
                let held = answer_row(conn, &word.server, &word.person)?;
                if held.as_ref().is_some_and(|h| word.order() <= h.order()) {
                    continue;
                }
                // A newer row about him may have gone for room. A no that stands below the floor
                // came after that and proves nothing.
                let floor = self.answers_floor()?;
                let known = held.as_ref().is_some_and(|h| h.at_ms > floor || !h.refuses());
                if word.at_ms <= floor && !word.refuses() && !known {
                    continue;
                }
                if held.is_none() && !self.answer_room(&word, false)? {
                    continue;
                }
                keep_answer(conn, &word)?;
                if held.as_ref().map_or((TAKEN_BACK, 0), |h| (h.answer.as_str(), h.until_ms)) != (word.answer.as_str(), word.until_ms) {
                    changed.insert(word.server);
                }
            }
            Ok(changed)
        })
    }

    /// Rows this device stamped while its clock ran ahead. In doubt the no: a yes among them
    /// gives way to any word, the rest counts as said now.
    fn answers_mend(&self, now_ms: i64) -> Result<(), String> {
        let limit = frame_auth::stored_stamp_limit(now_ms);
        self.conn
            .execute(
                "UPDATE box_choices SET at_ms = CASE answer WHEN ?3 THEN 1 ELSE ?2 END,
                    until_ms = CASE answer WHEN ?4 THEN MIN(until_ms, ?5) ELSE until_ms END WHERE at_ms > ?1",
                params![limit, now_ms, YES, LATER, now_ms.saturating_add(LATER_MOST)],
            )
            .map_err(no("Failed to mend the dates of answers"))?;
        if self.answers_floor()? > limit {
            self.save_setting(CHOICES_FLOOR, &now_ms.to_string())?;
        }
        Ok(())
    }

    fn answers_floor(&self) -> Result<i64, String> {
        Ok(self.load_setting(CHOICES_FLOOR)?.and_then(|at| at.parse().ok()).unwrap_or(0))
    }

    fn raise_answers_floor(&self, at_ms: i64) -> Result<(), String> {
        if at_ms > self.answers_floor()? {
            self.save_setting(CHOICES_FLOOR, &at_ms.to_string())?;
        }
        Ok(())
    }

    /// Whether the table takes `word` as one more row; in a full one the oldest answer taken
    /// back goes for it, and the floor remembers its date. Only a tap here pushes a "Not now"
    /// out: that may have been a tap here too, which no flood from another device may take.
    fn answer_room(&self, word: &SharedAnswer, tapped: bool) -> Result<bool, String> {
        let (here, in_all) = if tapped { (MAX_CHOICES, MAX_CHOICES_IN_ALL) } else { (MAX_CHOICES_HEARD, MAX_CHOICES_HEARD_IN_ALL) };
        for (among, most) in [("server = ?1", here), ("?1 IS NOT NULL", in_all)] {
            if count(&self.conn, &format!("SELECT COUNT(*) FROM box_choices WHERE {among}"), &[&word.server])? < most {
                continue;
            }
            let oldest: Option<(i64, i64)> = self
                .conn
                .query_row(
                    &format!(
                        "SELECT rowid, at_ms FROM box_choices WHERE {among} AND (answer = ?2 OR (?3 AND answer = ?4))
                          ORDER BY answer = ?4, at_ms, server, person LIMIT 1"
                    ),
                    params![word.server, TAKEN_BACK, tapped, LATER],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )
                .optional()
                .map_err(no("Failed to look for room for an answer"))?;
            match oldest {
                Some((row, at_ms)) if word.answer != TAKEN_BACK || at_ms < word.at_ms => {
                    self.conn.execute("DELETE FROM box_choices WHERE rowid = ?1", params![row]).map_err(no("Failed to bound the answers"))?;
                    self.raise_answers_floor(at_ms)?;
                }
                _ => {
                    if word.answer == TAKEN_BACK {
                        self.raise_answers_floor(word.at_ms)?;
                    }
                    return Ok(false);
                }
            }
        }
        Ok(true)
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

fn shared(r: &rusqlite::Row<'_>) -> rusqlite::Result<SharedAnswer> {
    Ok(SharedAnswer { server: r.get(0)?, person: r.get(1)?, answer: r.get(2)?, until_ms: r.get(3)?, at_ms: r.get(4)? })
}

fn answer_row(conn: &Connection, server: &str, person: &str) -> Result<Option<SharedAnswer>, String> {
    conn.query_row(
        "SELECT server, person, answer, until_ms, at_ms FROM box_choices WHERE server = ?1 AND person = ?2",
        params![server, person],
        shared,
    )
    .optional()
    .map_err(no("Failed to read an answer"))
}

fn keep_answer(conn: &Connection, word: &SharedAnswer) -> Result<(), String> {
    conn.execute(
        "INSERT INTO box_choices (server, person, answer, until_ms, at_ms) VALUES (?1, ?2, ?3, ?4, ?5)
         ON CONFLICT(server, person) DO UPDATE SET answer = excluded.answer, until_ms = excluded.until_ms, at_ms = excluded.at_ms",
        params![word.server, word.person, word.answer, word.until_ms, word.at_ms],
    )
    .map(drop)
    .map_err(no("Failed to keep the answer"))
}
