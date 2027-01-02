//! Posts staff removed (`staff-removal/DESIGN.md`, section 3): what hiding, erasing and
//! putting back does to every place a post can lie in, and the doors no copy comes back
//! through. Whether a post is removed the removal log answers; `removed_posts` only keeps
//! the words for the Archive.

use std::collections::HashMap;
#[cfg(test)]
use std::sync::{Arc, LazyLock, RwLock};

use rusqlite::{params, Connection, OptionalExtension};
use serde_json::Value;

use super::{in_write_tx, MessageStore, DAY_MS, SERVED_CHANNEL_ROW};
use crate::node::removal_seam::{PostAt, RemovalLog, Target};
use crate::node::removal_types::{Evidence, MAX_EARLIER_VERSIONS};
use crate::node::removal_wire::{PostVersion, TextVersion, WireImprint};

/// [`SERVED_CHANNEL_ROW`] without the posts staff removed.
const SERVED_WITHOUT_REMOVED: &str = "message_id IS NOT NULL AND message_id <> '' AND removed_by IS NULL";

/// While it lives, the store serves, counts and digests no removed post: an app without a
/// removal log refuses the empty row, so it would fetch the same posts for ever.
pub(crate) struct Without<'a>(&'a MessageStore);

impl Drop for Without<'_> {
    fn drop(&mut self) {
        self.0.without_removed.set(false);
    }
}

impl MessageStore {
    pub(crate) fn serve_without_removed(&self) -> Without<'_> {
        self.without_removed.set(true);
        Without(self)
    }

    pub(super) fn served_row(&self) -> &'static str {
        if self.without_removed.get() { SERVED_WITHOUT_REMOVED } else { SERVED_CHANNEL_ROW }
    }

    /// [`Self::served_row`] for a query that joins the rows as `m`.
    pub(super) fn served_joined(&self) -> &'static str {
        if self.without_removed.get() {
            "m.message_id IS NOT NULL AND m.message_id <> '' AND m.removed_by IS NULL"
        } else {
            "m.message_id IS NOT NULL AND m.message_id <> ''"
        }
    }

    /// The days of `[from, until)` on which this channel holds a removed post.
    pub(super) fn days_with_removed(&self, server_id: &str, channel_id: &str, from: i64, until: i64) -> Result<Vec<i64>, String> {
        let err = |e: rusqlite::Error| format!("Failed to read the days with a removed post: {e}");
        let mut stmt = self
            .conn
            .prepare_cached(&format!(
                "SELECT DISTINCT timestamp / {DAY_MS} FROM channel_messages
                 WHERE server_id = ?1 AND channel_id = ?2 AND timestamp >= ?3 AND timestamp < ?4 AND removed_by IS NOT NULL"
            ))
            .map_err(err)?;
        let days = stmt.query_map(params![server_id, channel_id, from, until], |r| r.get(0)).map_err(err)?;
        days.collect::<Result<_, _>>().map_err(err)
    }
}

// -- Which log answers --

/// Logs put in by hand, by database path.
#[cfg(test)]
static LOGS: LazyLock<RwLock<HashMap<String, Arc<dyn RemovalLog + Send + Sync>>>> = LazyLock::new(Default::default);

#[cfg(test)]
pub(crate) fn install_log(store: &MessageStore, log: Arc<dyn RemovalLog + Send + Sync>) {
    if let Some(path) = store.db_path().filter(|p| !p.is_empty()) {
        LOGS.write().unwrap_or_else(|p| p.into_inner()).insert(path, log);
    }
}

#[cfg(test)]
fn log_at(path: Option<&str>) -> Option<Arc<dyn RemovalLog + Send + Sync>> {
    LOGS.read().unwrap_or_else(|p| p.into_inner()).get(path?).cloned()
}

/// The vault's doors, on its own connection to the same database: whether a manifest
/// belongs to a removed post. The eraser marks a post in the step that hides it, and one that
/// comes later leaves its mark and a job that drops what came before it.
pub(crate) fn manifest_refused(conn: &Connection, server: &str, channel: &str, manifest: &crate::vault::pipeline::VaultManifest) -> bool {
    let mid = manifest.message_id.as_str();
    let author = crate::node::resolver::resolve(&manifest.creator_peer_id);
    if mid.is_empty() {
        return false;
    }
    conn.prepare_cached(
        "SELECT 1 FROM removed_posts WHERE server_id = ?1 AND message_id = ?2 AND author = ?3 AND channel_id = ?4 AND entry_id IS NOT NULL
         UNION ALL SELECT 1 FROM channel_messages WHERE message_id = ?2 AND server_id = ?1 AND channel_id = ?4 AND removed_by IS NOT NULL",
    )
        .and_then(|mut s| s.exists([server, mid, &author, channel]))
        .unwrap_or(false)
}

/// Whether pieces of `cid` are only a removed post's: one is known to have had it, and no
/// standing card, nor the manifest of a post that stands, names it. The search of the marks
/// comes last: it reads them all.
pub(crate) fn piece_removed(conn: &Connection, server: &str, cid: &str) -> bool {
    let of_a_standing_post = |table: &str| {
        format!(
            "EXISTS(SELECT 1 FROM {table} v WHERE v.content_id = ?2 AND NOT EXISTS(
                 SELECT 1 FROM removed_posts r WHERE r.server_id = ?1 AND r.entry_id IS NOT NULL
                    AND json_valid(v.manifest_json) AND r.message_id = json_extract(v.manifest_json, '$.message_id')))"
        )
    };
    conn.prepare_cached(&format!(
        "SELECT NOT EXISTS(SELECT 1 FROM files WHERE content_id = ?2)
           AND NOT EXISTS(SELECT 1 FROM files WHERE json_valid(video_thumb_json) AND json_extract(video_thumb_json, '$.cid') = ?2)
           AND NOT {} AND NOT {}
           AND EXISTS(SELECT 1 FROM removed_posts WHERE server_id = ?1 AND entry_id IS NOT NULL AND row_json IS NOT NULL AND instr(row_json, ?2) > 0)",
        of_a_standing_post("vault_manifests"),
        of_a_standing_post("vault_heard_manifests"),
    ))
    .and_then(|mut s| s.query_row([server, cid], |r| r.get(0)))
    .unwrap_or(false)
}

// -- The row that stays --

/// `hidden_at` of a row staff removed and its author had not: a date no author's delete
/// has, so a put back knows what was hidden before.
pub(crate) const STAFF_HIDDEN: i64 = 0;

/// The columns an empty row keeps. Every other one is emptied, so a column a later build
/// adds can hold nothing back.
const EMPTY_ROW_KEEPS: [&str; 8] = ["id", "server_id", "channel_id", "sender_id", "is_mine", "timestamp", "message_id", "order_us"];

/// Tables that hang off a post by its id alone. Ids are sender-chosen: where a DM shares
/// one, its rows stay.
const BESIDE_THE_ROW: [&str; 4] = ["message_edits", "message_deletions", "message_reactions", "reaction_removals"];

/// Posts one batch of a whole person's removal moves.
pub(crate) const PERSON_BATCH: usize = 200;

/// `removal_erase_queue.step`.
const STEP_WORDS: i64 = 0;
const STEP_PERSON_FILES: i64 = 1;
const STEP_FILES: i64 = 2;
/// The search index still holds erased words in its old segments.
const STEP_COMPACT: i64 = 3;

type Row = serde_json::Map<String, Value>;

pub(crate) struct RemovedMark {
    pub author: String,
    pub ts: i64,
    /// 64 hex.
    pub entry: String,
    /// The evidence block the author's own imprint gave, in base64.
    pub block: Option<String>,
}

/// One post's identity for the eraser: an older id names neither server nor author.
struct Post<'a> {
    server: &'a str,
    mid: &'a str,
    author: &'a str,
}

/// What a waiting erase job asks the node to do with files and folders.
pub(crate) enum EraseJob {
    /// The files of one post, by their `files` rows as they were.
    Files { queue_id: i64, server: String, mid: String, author: String, file: Option<Row>, words: String },
    Done,
}

fn sql(what: &'static str) -> impl Fn(rusqlite::Error) -> String {
    move |e| format!("Staff removal, {what}: {e}")
}

fn rows_of(conn: &Connection, query: &str, args: &[&dyn rusqlite::ToSql]) -> Result<Vec<Row>, String> {
    use rusqlite::types::ValueRef;
    let mut stmt = conn.prepare(query).map_err(sql("read"))?;
    let names: Vec<String> = stmt.column_names().map(str::to_owned).collect();
    let rows = stmt
        .query_map(args, |r| {
            let mut row = Row::new();
            for (i, name) in names.iter().enumerate() {
                let value = match r.get_ref(i)? {
                    ValueRef::Null => Value::Null,
                    ValueRef::Integer(n) => n.into(),
                    ValueRef::Real(x) => x.into(),
                    ValueRef::Text(t) => String::from_utf8_lossy(t).into_owned().into(),
                    // None of these tables holds one.
                    ValueRef::Blob(_) => Value::Null,
                };
                row.insert(name.clone(), value);
            }
            Ok(row)
        })
        .map_err(sql("read"))?;
    rows.collect::<Result<_, _>>().map_err(sql("read"))
}

fn put_row(conn: &Connection, table: &str, row: &Row) -> Result<(), String> {
    use rusqlite::types::Value as Sql;
    let held = columns(conn, table)?;
    let row: Vec<(&String, Sql)> = row
        .iter()
        .filter(|(name, _)| held.contains(name))
        .map(|(name, value)| {
            let value = match value {
                Value::Number(n) => n.as_i64().map(Sql::Integer).or_else(|| n.as_f64().map(Sql::Real)).unwrap_or(Sql::Null),
                Value::String(s) => Sql::Text(s.clone()),
                _ => Sql::Null,
            };
            (name, value)
        })
        .collect();
    let names = row.iter().map(|(n, _)| n.as_str()).collect::<Vec<_>>().join(", ");
    let marks = (1..=row.len()).map(|i| format!("?{i}")).collect::<Vec<_>>().join(", ");
    conn.execute(&format!("INSERT OR IGNORE INTO {table} ({names}) VALUES ({marks})"), rusqlite::params_from_iter(row.into_iter().map(|(_, v)| v)))
        .map(|_| ())
        .map_err(sql("write"))
}

fn columns(conn: &Connection, table: &str) -> Result<Vec<String>, String> {
    let mut stmt = conn.prepare_cached("SELECT name FROM pragma_table_info(?1)").map_err(sql("columns"))?;
    let names = stmt.query_map([table], |r| r.get(0)).map_err(sql("columns"))?;
    names.collect::<Result<_, _>>().map_err(sql("columns"))
}

fn text_of<'r>(row: &'r Row, name: &str) -> Option<&'r str> {
    row.get(name).and_then(Value::as_str)
}

fn number_of(row: &Row, name: &str) -> Option<i64> {
    row.get(name).and_then(Value::as_i64)
}

/// Whether a channel row still holds its post: the empty row has neither words, signature
/// nor file. An old post may lack the signature, a picture post the words.
fn still_whole(row: &Row) -> bool {
    text_of(row, "text").is_some_and(|t| !t.is_empty()) || text_of(row, "signature").is_some() || text_of(row, "file_id").is_some()
}

const EMPTY: &str = "text = '' AND signature IS NULL AND file_id IS NULL";

fn a_dm_holds(conn: &Connection, mid: &str) -> Result<bool, String> {
    conn.query_row("SELECT EXISTS(SELECT 1 FROM messages WHERE message_id = ?1)", [mid], |r| r.get(0)).map_err(sql("DM look"))
}

/// The versions of a post as the text answer hands them on: words and salt where the
/// author's imprint proves them, else the post with the signature it came with.
fn versions_of(row: &Row, edits: &[Row]) -> Vec<TextVersion> {
    let (Some(mid), Some(sender), Some(ts)) = (text_of(row, "message_id"), text_of(row, "sender_id"), number_of(row, "timestamp")) else {
        return Vec::new();
    };
    let owned = |name: &str| text_of(row, name).map(str::to_owned);
    let card = text_of(row, "link_preview_json")
        .and_then(|j| serde_json::from_str::<crate::node::LinkPreviewRef>(j).ok())
        .map(|lp| crate::node::crypto_handler::link_preview_digest(&lp));
    let proof = owned("dev_device").zip(owned("dev_sig")).map(|(device, sig)| crate::crdt::operations::DevProof { device, sig });
    let version = |text: &str, edited_at: Option<i64>, imprint: Option<&str>, sig: Option<&str>, pk: Option<&str>, now: bool| {
        let im = imprint.and_then(|j| serde_json::from_str::<WireImprint>(j).ok()).filter(WireImprint::readable);
        if let Some(im) = im {
            return Some(TextVersion { edited_at, text: text.into(), tsalt: Some(im.tsalt), all: im.all, at: im.at, item: None });
        }
        let item = serde_json::json!({
            "s": sender, "t": text, "ts": ts, "sig": sig?, "pk": pk?, "mid": mid, "edited_at": edited_at,
            "reply_to": owned("reply_to_mid"), "file_id": owned("file_id"), "order_us": number_of(row, "order_us"),
            "lp_digest": card.as_ref().filter(|_| now), "album": owned("album_id"), "blob_pin": owned("blob_pin"),
            "msg_ext": text_of(row, "signed_ext").and_then(|j| serde_json::from_str::<Value>(j).ok()),
            "dev": proof.clone().filter(|_| now),
        });
        Some(TextVersion { edited_at, item: Some(Box::new(serde_json::from_value(item).ok()?)), ..TextVersion::default() })
    };
    let mut out: Vec<TextVersion> =
        version(text_of(row, "text").unwrap_or(""), number_of(row, "edited_at"), text_of(row, "imprint"), text_of(row, "signature"), text_of(row, "public_key"), true)
            .into_iter()
            .collect();
    let mut earlier: Vec<TextVersion> = edits
        .iter()
        .rev()
        .filter_map(|e| {
            let at = number_of(e, "prev_timestamp").filter(|at| *at != ts);
            version(text_of(e, "old_text")?, at, text_of(e, "prev_imprint"), text_of(e, "prev_signature"), text_of(e, "prev_public_key"), false)
        })
        .collect();
    // The post as first sent always stays: a threat is edited to "hello" before it is removed.
    if earlier.len() > MAX_EARLIER_VERSIONS {
        let first = earlier.pop();
        earlier.truncate(MAX_EARLIER_VERSIONS - 1);
        earlier.extend(first);
    }
    out.append(&mut earlier);
    out
}

/// The evidence block the author's own imprint gives for the removed version, in base64:
/// what a whole person's removal proves a post with. It names no salt, name or file id.
fn evidence_of(server: &str, channel: &str, author: &str, row: &Row) -> Option<String> {
    use base64::Engine as _;
    let im: WireImprint = serde_json::from_str(text_of(row, "imprint")?).ok()?;
    let (post, imprint) = im
        .of(&PostVersion {
            author,
            mid: text_of(row, "message_id")?,
            ts: number_of(row, "timestamp")?,
            edited_at: number_of(row, "edited_at"),
            order_us: number_of(row, "order_us"),
            reply_to: text_of(row, "reply_to_mid"),
            album: text_of(row, "album_id"),
            file_id: text_of(row, "file_id"),
            text: text_of(row, "text").unwrap_or(""),
        })
        .ok()?;
    imprint.holds(server, channel, author, &post).then(|| {
        let edited_at = imprint.edited_at;
        let block = Evidence { post, edited_at, imprint: Some(imprint), staff_name: None, earlier: Vec::new() };
        base64::engine::general_purpose::STANDARD.encode(block.encode())
    })
}

/// Empties channel row `id`; what it held goes back to the caller's transaction.
fn empty_row(conn: &Connection, id: i64, entry: &str) -> Result<(), String> {
    let set: Vec<String> = columns(conn, "channel_messages")?
        .into_iter()
        .filter(|c| !EMPTY_ROW_KEEPS.contains(&c.as_str()) && !["text", "hidden_at", "removed_by"].contains(&c.as_str()))
        .map(|c| format!("{c} = NULL"))
        .collect();
    conn.execute(
        &format!("UPDATE channel_messages SET text = '', hidden_at = {STAFF_HIDDEN}, removed_by = ?2, {} WHERE id = ?1", set.join(", ")),
        params![id, entry],
    )
    .map(|_| ())
    .map_err(sql("empty row"))
}

/// The mark: what removed this post, where. Of two channels an older id is named in the
/// lower stays; a removal fills in what the owner's erase could not name.
fn mark(conn: &Connection, post: &Post, channel: &str, entry: &str, ts: Option<i64>, now: i64) -> Result<(), String> {
    conn.execute(
        "INSERT INTO removed_posts (server_id, message_id, author, channel_id, entry_id, timestamp, removed_ms) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
         ON CONFLICT(server_id, message_id, author) DO UPDATE SET
           channel_id = MIN(COALESCE(channel_id, excluded.channel_id), excluded.channel_id),
           entry_id = COALESCE(entry_id, excluded.entry_id), timestamp = COALESCE(timestamp, excluded.timestamp)",
        params![post.server, post.mid, post.author, channel, entry, ts, now],
    )
    .map(|_| ())
    .map_err(sql("mark"))
}

/// Moves everything channel row `row` holds into its mark and empties it. The caller
/// matched server, channel and author.
fn move_out(conn: &Connection, post: &Post, row: &Row, entry: &str, now: i64) -> Result<(), String> {
    let (Some(id), Some(channel)) = (number_of(row, "id"), text_of(row, "channel_id")) else { return Ok(()) };
    mark(conn, post, channel, entry, number_of(row, "timestamp"), now)?;
    let erased: bool = conn
        .query_row(
            "SELECT text_erased IS NOT NULL FROM removed_posts WHERE server_id = ?1 AND message_id = ?2 AND author = ?3",
            [post.server, post.mid, post.author],
            |r| r.get(0),
        )
        .map_err(sql("mark"))?;
    let shared = a_dm_holds(conn, post.mid)?;
    let mut beside: HashMap<&str, Vec<Row>> = HashMap::new();
    for table in BESIDE_THE_ROW.iter().filter(|_| !shared) {
        beside.insert(table, rows_of(conn, &format!("SELECT * FROM {table} WHERE message_id = ?1 ORDER BY id"), &[&post.mid])?);
        conn.execute(&format!("DELETE FROM {table} WHERE message_id = ?1"), [post.mid]).map_err(sql("beside"))?;
    }
    let context = format!("{}:{channel}", post.server);
    let mut file = match text_of(row, "file_id") {
        Some(fid) => rows_of(
            conn,
            "SELECT * FROM files WHERE file_id = ?1 AND context_type = 'channel' AND context_id = ?2 AND (message_id IS NULL OR message_id = ?3)",
            &[&fid, &context, &post.mid],
        )?
        .pop()
        // An older file id is its sender's choice: a card of somebody else under it stays.
        .filter(|file| text_of(file, "sender_id").is_some_and(|s| crate::node::resolver::resolve(s) == post.author)),
        None => None,
    };
    if let Some(file) = &mut file {
        file.remove("thumb_b64");
        let fid = text_of(file, "file_id").unwrap_or_default();
        conn.execute("DELETE FROM file_chunks WHERE file_id = ?1", [fid]).map_err(sql("file"))?;
        conn.execute("DELETE FROM files WHERE file_id = ?1", [fid]).map_err(sql("file"))?;
    }
    let edits = beside.get("message_edits").cloned().unwrap_or_default();
    let versions = versions_of(row, &edits);
    let mut kept = serde_json::json!({ "row": row, "beside": beside, "file": file });
    if kept["row"]["hidden_at"].as_i64() == Some(STAFF_HIDDEN) {
        kept["row"]["hidden_at"] = Value::Null;
    }
    kept["row"]["removed_by"] = Value::Null;
    let evidence = evidence_of(post.server, channel, post.author, row);
    conn.execute(
        "UPDATE removed_posts SET file_id = COALESCE(file_id, ?4), imprint = COALESCE(imprint, ?5), text = ?6, versions = ?7, row_json = ?8
         WHERE server_id = ?1 AND message_id = ?2 AND author = ?3",
        params![
            post.server, post.mid, post.author,
            text_of(row, "file_id"), evidence, text_of(row, "text"), serde_json::to_string(&versions).ok(), kept.to_string()
        ],
    )
    .map_err(sql("words"))?;
    forget_kept_frames(conn, post, channel)?;
    empty_row(conn, id, entry)?;
    if erased { forget_words(conn, post) } else { Ok(()) }
}

/// Drops the plaintext a push fetch kept of this post and the changes to it. One that only
/// names it (a reply, a DM quoting the id) stays; a frame the fetch could not open is stopped
/// at the door when it is replayed.
fn forget_kept_frames(conn: &Connection, post: &Post, channel: &str) -> Result<(), String> {
    let named: Vec<(i64, Vec<u8>)> = conn
        .prepare("SELECT seq, opened FROM fetch_kept WHERE opened IS NOT NULL AND instr(CAST(opened AS TEXT), ?1) > 0")
        .and_then(|mut s| s.query_map([post.mid], |r| Ok((r.get(0)?, r.get(1)?)))?.collect())
        .map_err(sql("kept frames"))?;
    for (seq, opened) in named {
        let envelope: Value = serde_json::from_slice(&opened).unwrap_or_default();
        let says = |name: &str| envelope[name].as_str();
        if (says("mid"), says("sid"), says("cid")) == (Some(post.mid), Some(post.server), Some(channel)) {
            conn.execute("DELETE FROM fetch_kept WHERE seq = ?1", [seq]).map_err(sql("kept frames"))?;
        }
    }
    Ok(())
}

/// Everything that could say or confirm the words of a marked post: text, versions, salts,
/// signatures, file id and name. Its files are queued first, since only this names them.
fn forget_words(conn: &Connection, post: &Post) -> Result<(), String> {
    queue_files(conn, post)?;
    conn.execute(
        "UPDATE removed_posts SET text = NULL, versions = NULL, row_json = NULL, file_id = NULL WHERE server_id = ?1 AND message_id = ?2 AND author = ?3",
        [post.server, post.mid, post.author],
    )
    .map_err(sql("erase words"))?;
    conn.execute(
        "INSERT INTO removal_erase_queue (server_id, entry_id, author, step, queued_ms) SELECT ?1, '', '', ?2, ?3
         WHERE NOT EXISTS (SELECT 1 FROM removal_erase_queue WHERE step = ?2)",
        params![post.server, STEP_COMPACT, crate::node::frame_auth::now_ms()],
    )
    .map(|_| ())
    .map_err(sql("compact"))
}

/// Queues what a post's files row names. The clear's own list takes the names, so the
/// bytes go even when the words, and the name with them, are gone first.
fn queue_files(conn: &Connection, post: &Post) -> Result<(), String> {
    let at = "FROM removed_posts WHERE server_id = ?1 AND message_id = ?2 AND author = ?3 AND json_valid(row_json)
              AND json_extract(row_json, '$.file.file_id') IS NOT NULL AND json_extract(row_json, '$.file.erased') IS NULL";
    conn.execute(
        &format!("INSERT OR IGNORE INTO channel_cleared_files (file_id, file_ext) SELECT json_extract(row_json, '$.file.file_id'), json_extract(row_json, '$.file.file_ext') {at}"),
        [post.server, post.mid, post.author],
    )
    .map_err(sql("file names"))?;
    conn.execute(
        &format!(
            "INSERT OR IGNORE INTO channel_cleared_files (file_id, file_ext)
             SELECT substr(k, 1, 64), substr(k, 66) FROM (SELECT json_extract(row_json, '$.file.kept_video') AS k {at})
             WHERE k IS NOT NULL AND NOT EXISTS (SELECT 1 FROM files WHERE kept_video = k)"
        ),
        [post.server, post.mid, post.author],
    )
    .map(|_| ())
    .map_err(sql("file names"))
}

/// Drops the kept words a clear, this device's window or a server's retention takes, in
/// its own transaction; the marks stay. `wheres` names the posts over `removed_posts`.
pub(super) fn drop_kept_words(conn: &Connection, wheres: &str, args: &[&dyn rusqlite::ToSql]) -> Result<(), String> {
    let held = format!("SELECT server_id, message_id, author FROM removed_posts WHERE (text IS NOT NULL OR row_json IS NOT NULL OR versions IS NOT NULL) AND {wheres}");
    for row in rows_of(conn, &held, args)? {
        if let (Some(server), Some(mid), Some(author)) = (text_of(&row, "server_id"), text_of(&row, "message_id"), text_of(&row, "author")) {
            forget_words(conn, &Post { server, mid, author })?;
        }
    }
    Ok(())
}

/// Servers this identity is staff in, as the node last said: staff keeps the words of what
/// was removed through a clear and the window, and only the owner's retention takes them.
#[allow(dead_code)] // The removal log (T2) writes it.
pub(crate) const STAFF_SERVERS_KEY: &str = "removal_staff_servers";

pub(super) const NOT_STAFF: &str = "server_id NOT IN (SELECT value FROM json_each(COALESCE(
    (SELECT value FROM app_settings WHERE key = 'removal_staff_servers' AND json_valid(value)), '[]')))";

impl MessageStore {
    /// Asks the removal log of this database; `None` = this build has none, and the marks
    /// alone answer. SECURITY: the one place that names the log, for every door and page.
    pub(crate) fn ask_log<T>(&self, ask: impl FnOnce(&dyn RemovalLog) -> T) -> Option<T> {
        #[cfg(test)]
        if let Some(log) = log_at(self.conn.path()) {
            return Some(ask(log.as_ref()));
        }
        // T2's `removal_log::StoredLog(self)` stands here once it is merged.
        let _ = ask;
        None
    }

    /// THE question of every door: the entry (64 hex) that removes this post here.
    pub(crate) fn removed_here(&self, post: &PostAt) -> Option<String> {
        match self.ask_log(|log| log.covers(post)) {
            Some(entry) => entry.map(hex::encode),
            None => self
                .conn
                .prepare_cached("SELECT entry_id FROM removed_posts WHERE server_id = ?1 AND message_id = ?2 AND author = ?3 AND channel_id = ?4 AND entry_id IS NOT NULL")
                .and_then(|mut s| s.query_row([post.server, post.mid, post.author, post.channel], |r| r.get(0)))
                .ok(),
        }
    }

    /// Whether the owner erased this post's words, by the log or by the mark.
    pub(crate) fn words_erased(&self, server: &str, author: &str, mid: &str) -> bool {
        self.ask_log(|log| log.erased(server, author, mid)).flatten().is_some()
            || self
                .conn
                .prepare_cached("SELECT 1 FROM removed_posts WHERE server_id = ?1 AND message_id = ?2 AND author = ?3 AND text_erased IS NOT NULL")
                .and_then(|mut s| s.exists([server, mid, author]))
                .unwrap_or(false)
    }

    /// Whether channel row `mid` is removed, so nothing may change it any more.
    pub(crate) fn row_frozen(&self, mid: &str) -> bool {
        let row = self
            .conn
            .prepare_cached("SELECT server_id, channel_id, sender_id, timestamp, removed_by FROM channel_messages WHERE message_id = ?1")
            .and_then(|mut s| {
                s.query_row([mid], |r| {
                    Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?, r.get::<_, String>(2)?, r.get::<_, i64>(3)?, r.get::<_, Option<String>>(4)?))
                })
            });
        match row {
            Ok((server, channel, sender, ts, removed)) => {
                removed.is_some()
                    || self
                        .removed_here(&PostAt { server: &server, channel: &channel, author: &crate::node::resolver::resolve(&sender), mid, ts })
                        .is_some()
            }
            // A DM's id, or a change before its post: nothing of ours is removed there.
            Err(rusqlite::Error::QueryReturnedNoRows) => false,
            Err(_) => true,
        }
    }

    /// Whether a channel file belongs to a removed post, by its card's own words: its row
    /// may not be here yet, and its card names it under the channel `context` (`sid:cid`).
    pub(crate) fn file_removed(&self, mid: Option<&str>, context: &str, sender: &str, file_id: &str, at: i64) -> bool {
        let Some((server, channel)) = context.split_once(':') else { return false };
        let author = crate::node::resolver::resolve(sender);
        let by_file = self
            .conn
            .prepare_cached("SELECT 1 FROM removed_posts WHERE server_id = ?1 AND author = ?2 AND file_id = ?3 AND entry_id IS NOT NULL")
            .and_then(|mut s| s.exists([server, &author, file_id]))
            .unwrap_or(true);
        by_file
            || mid.is_some_and(|mid| self.post_removed(server, channel, &author, mid, at))
    }

    /// [`Self::removed_here`] for who knows a post by its id alone: dated as its row is, else
    /// `at`.
    pub(crate) fn post_removed(&self, server: &str, channel: &str, author: &str, mid: &str, at: i64) -> bool {
        let row: Option<i64> = self
            .conn
            .prepare_cached("SELECT timestamp FROM channel_messages WHERE message_id = ?1 AND server_id = ?2 AND channel_id = ?3")
            .and_then(|mut s| s.query_row([mid, server, channel], |r| r.get(0)))
            .ok();
        self.removed_here(&PostAt { server, channel, author, mid, ts: row.unwrap_or(at) }).is_some()
    }

    /// Server and channel of the removed post file `file_id` belonged to; `None` while a
    /// card stands under that id.
    pub(crate) fn removed_file_home(&self, file_id: &str) -> Option<(String, String)> {
        self.conn
            .prepare_cached(
                "SELECT server_id, channel_id FROM removed_posts WHERE file_id = ?1 AND entry_id IS NOT NULL AND channel_id IS NOT NULL
                   AND NOT EXISTS (SELECT 1 FROM files WHERE file_id = ?1)",
            )
            .and_then(|mut s| s.query_row([file_id], |r| Ok((r.get(0)?, r.get(1)?))))
            .ok()
    }

    /// Whether any card still standing has vault content `cid`, its own or its video's.
    pub(crate) fn content_has_a_card(&self, cid: &str) -> Result<bool, String> {
        self.conn
            .query_row(
                &format!("SELECT EXISTS(SELECT 1 FROM files WHERE {} OR kept_video LIKE ?1 || '.%') OR EXISTS(SELECT 1 FROM files WHERE {})", super::LINKED_TO_CONTENT, super::POSTER_OF_CONTENT),
                [cid],
                |r| r.get(0),
            )
            .map_err(sql("content"))
    }

    /// Puts a job whose files would not go behind the others, for the next run.
    pub(crate) fn requeue_erase_job(&self, queue_id: i64) -> Result<(), String> {
        self.conn
            .execute("UPDATE removal_erase_queue SET id = (SELECT MAX(id) + 1 FROM removal_erase_queue) WHERE id = ?1", [queue_id])
            .map(|_| ())
            .map_err(sql("queue"))
    }

    /// The files an entry's posts here had, so what still runs for them is stopped.
    pub(crate) fn removed_files_of(&self, entry: &str) -> Vec<String> {
        rows_of(&self.conn, "SELECT file_id FROM removed_posts WHERE entry_id = ?1 AND file_id IS NOT NULL", &[&entry])
            .unwrap_or_default()
            .iter()
            .filter_map(|r| text_of(r, "file_id").map(str::to_owned))
            .collect()
    }

    /// The entry that emptied row `mid`, if one did.
    pub(crate) fn row_removed_by(&self, mid: &str) -> Option<String> {
        self.conn
            .prepare_cached("SELECT removed_by FROM channel_messages WHERE message_id = ?1")
            .and_then(|mut s| s.query_row([mid], |r| r.get::<_, Option<String>>(0)))
            .ok()
            .flatten()
    }

    /// Leaves a removed post's empty row where none stands, and its mark. `ev` = the
    /// evidence block its page item brought. The caller judged the entry.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn insert_empty_row(&self, post: &PostAt, is_mine: bool, order_us: Option<i64>, entry: &str, ev: Option<&str>) -> Result<bool, String> {
        let now = crate::node::frame_auth::now_ms();
        let key = Post { server: post.server, mid: post.mid, author: post.author };
        // No transaction of its own: a page lands inside one.
        let rows = self
            .conn
            .execute(
                &format!(
                    "INSERT OR IGNORE INTO channel_messages (server_id, channel_id, sender_id, text, is_mine, timestamp, message_id, order_us, hidden_at, removed_by)
                     VALUES (?1, ?2, ?3, '', ?4, ?5, ?6, ?7, {STAFF_HIDDEN}, ?8)"
                ),
                params![post.server, post.channel, post.author, is_mine as i32, post.ts, post.mid, order_us, entry],
            )
            .map_err(sql("empty row"))?;
        mark(&self.conn, &key, post.channel, entry, Some(post.ts), now)?;
        if let Some(ev) = ev {
            self.conn
                .execute(
                    "UPDATE removed_posts SET imprint = COALESCE(imprint, ?4) WHERE server_id = ?1 AND message_id = ?2 AND author = ?3",
                    params![post.server, post.mid, post.author, ev],
                )
                .map_err(sql("evidence"))?;
        }
        if rows > 0 && !a_dm_holds(&self.conn, post.mid)? {
            for table in BESIDE_THE_ROW {
                self.conn.execute(&format!("DELETE FROM {table} WHERE message_id = ?1"), [post.mid]).map_err(sql("beside"))?;
            }
        }
        Ok(rows > 0)
    }

    /// Takes the empty row away for a full, verified copy that no counting entry removes. One
    /// whose own row is kept here waits for the put back, which brings more than the copy.
    pub(crate) fn drop_empty_row(&self, server: &str, mid: &str, author: &str) -> Result<(), String> {
        self.conn
            .execute(
                &format!(
                    "DELETE FROM channel_messages WHERE message_id = ?1 AND server_id = ?2 AND removed_by IS NOT NULL AND {EMPTY}
                       AND NOT EXISTS (SELECT 1 FROM removed_posts WHERE server_id = ?2 AND message_id = ?1 AND author = ?3 AND row_json IS NOT NULL)"
                ),
                [mid, server, author],
            )
            .map_err(sql("empty row"))?;
        self.conn
            .execute("DELETE FROM removed_posts WHERE server_id = ?1 AND message_id = ?2 AND author = ?3 AND text_erased IS NULL AND row_json IS NULL", [server, mid, author])
            .map(|_| ())
            .map_err(sql("mark"))
    }

    /// The removed rows among `mids` with the entry each names and the evidence block its
    /// author's imprint gave.
    pub(crate) fn removed_among(&self, mids: &[String]) -> HashMap<String, (String, Option<String>)> {
        let mut out = HashMap::new();
        let Ok(mut stmt) = self.conn.prepare_cached(
            "SELECT m.removed_by, r.imprint FROM channel_messages m
             LEFT JOIN removed_posts r ON r.server_id = m.server_id AND r.message_id = m.message_id AND r.channel_id = m.channel_id
             WHERE m.message_id = ?1 AND m.removed_by IS NOT NULL",
        ) else {
            return out;
        };
        for mid in mids {
            if let Ok(found) = stmt.query_row([mid], |r| Ok((r.get(0)?, r.get(1)?))) {
                out.insert(mid.clone(), found);
            }
        }
        out
    }

    // -- What the eraser does --

    /// [`crate::node::removal_seam::Eraser::hide`]. A whole person's posts leave every
    /// pane, search and page in one statement; their words move in batches after it.
    pub(crate) fn hide_removed(&self, server: &str, entry: &str, targets: &[Target]) -> Result<(), String> {
        let now = crate::node::frame_auth::now_ms();
        in_write_tx(&self.conn, |conn| {
            for target in targets {
                match target {
                    Target::Post { channel: Some(channel), mid, author } => {
                        let post = Post { server, mid, author };
                        mark(conn, &post, channel, entry, None, now)?;
                        let row = rows_of(
                            conn,
                            "SELECT * FROM channel_messages WHERE message_id = ?1 AND server_id = ?2 AND channel_id = ?3 AND removed_by IS NULL",
                            &[mid, &server, channel],
                        )?
                        .pop()
                        .filter(|row| text_of(row, "sender_id").is_some_and(|s| crate::node::resolver::resolve(s) == *author));
                        if let Some(row) = row {
                            move_out(conn, &post, &row, entry, now)?;
                        }
                    }
                    // A removal always names its channel.
                    Target::Post { channel: None, .. } => {}
                    Target::Person { person, from, through } => {
                        conn.execute(
                            &format!(
                                "WITH RECURSIVE chans(id) AS (
                                     SELECT (SELECT MIN(channel_id) FROM channel_messages WHERE server_id = ?1)
                                     UNION ALL
                                     SELECT (SELECT MIN(channel_id) FROM channel_messages WHERE server_id = ?1 AND channel_id > chans.id) FROM chans WHERE chans.id IS NOT NULL
                                 )
                                 UPDATE channel_messages SET removed_by = ?2, hidden_at = COALESCE(hidden_at, {STAFF_HIDDEN})
                                 WHERE server_id = ?1 AND channel_id IN (SELECT id FROM chans WHERE id IS NOT NULL) AND sender_id = ?3
                                   AND timestamp BETWEEN ?4 AND ?5 AND removed_by IS NULL"
                            ),
                            params![server, entry, person, from, through],
                        )
                        .map_err(sql("hide a person"))?;
                        conn.execute(
                            "INSERT INTO removal_erase_queue (server_id, entry_id, author, step, done_ts, done_mid, queued_ms) SELECT ?1, ?2, ?3, ?4, ?5, '', ?6
                             WHERE NOT EXISTS (SELECT 1 FROM removal_erase_queue WHERE entry_id = ?2 AND author = ?3 AND step = ?4)",
                            params![server, entry, person, STEP_WORDS, i64::MIN, now],
                        )
                        .map_err(sql("queue"))?;
                    }
                }
            }
            Ok(())
        })
    }

    /// [`crate::node::removal_seam::Eraser::erase_bytes`]: queued here, done by
    /// [`Self::next_erase_job`] off the event loop.
    pub(crate) fn queue_erase_bytes(&self, server: &str, entry: &str, targets: &[Target]) -> Result<(), String> {
        let now = crate::node::frame_auth::now_ms();
        in_write_tx(&self.conn, |conn| {
            for target in targets {
                let (author, mid, step) = match target {
                    Target::Post { mid, author, .. } => (author, Some(mid), STEP_FILES),
                    Target::Person { person, .. } => (person, None, STEP_PERSON_FILES),
                };
                conn.execute(
                    "INSERT INTO removal_erase_queue (server_id, entry_id, author, message_id, step, done_mid, queued_ms) SELECT ?1, ?2, ?3, ?4, ?5, '', ?6
                     WHERE NOT EXISTS (SELECT 1 FROM removal_erase_queue WHERE entry_id = ?2 AND author = ?3 AND message_id IS ?4 AND step = ?5)",
                    params![server, entry, author, mid, step, now],
                )
                .map_err(sql("queue"))?;
                // A post of his that another entry names as well: its mark is under that one.
                if let Target::Person { person, from, through } = target {
                    conn.execute(
                        "INSERT INTO removal_erase_queue (server_id, entry_id, author, message_id, step, done_mid, queued_ms)
                         SELECT server_id, ?2, author, message_id, ?6, '', ?7 FROM removed_posts
                         WHERE server_id = ?1 AND author = ?3 AND entry_id <> ?2 AND timestamp BETWEEN ?4 AND ?5",
                        params![server, entry, person, from, through, STEP_FILES, now],
                    )
                    .map_err(sql("queue"))?;
                }
            }
            Ok(())
        })
    }

    /// Does the next database step of the queue, or hands out the files of one post;
    /// [`Self::finish_erase_job`] closes that one once they are gone.
    pub(crate) fn next_erase_job(&self) -> Result<EraseJob, String> {
        loop {
            let next = rows_of(&self.conn, "SELECT * FROM removal_erase_queue ORDER BY id LIMIT 1", &[])?.pop();
            let Some(job) = next else { return Ok(EraseJob::Done) };
            let (id, step) = (number_of(&job, "id").unwrap_or(0), number_of(&job, "step").unwrap_or(0));
            let get = |name: &str| text_of(&job, name).unwrap_or_default().to_owned();
            let (server, entry, author) = (get("server_id"), get("entry_id"), get("author"));
            match step {
                STEP_WORDS => self.move_person_batch(id, &server, &entry, &author, (number_of(&job, "done_ts").unwrap_or(i64::MIN), &get("done_mid")))?,
                STEP_PERSON_FILES => in_write_tx(&self.conn, |conn| {
                    let marks = rows_of(
                        conn,
                        &format!("SELECT message_id FROM removed_posts WHERE server_id = ?1 AND entry_id = ?2 AND author = ?3 AND message_id > ?4 ORDER BY message_id LIMIT {PERSON_BATCH}"),
                        &[&server, &entry, &author, &get("done_mid")],
                    )?;
                    for mark in &marks {
                        conn.execute(
                            "INSERT INTO removal_erase_queue (server_id, entry_id, author, message_id, step, queued_ms) VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                            params![server, entry, author, text_of(mark, "message_id"), STEP_FILES, crate::node::frame_auth::now_ms()],
                        )
                        .map_err(sql("queue"))?;
                    }
                    match marks.last().and_then(|m| text_of(m, "message_id")) {
                        Some(last) => conn.execute("UPDATE removal_erase_queue SET done_mid = ?2 WHERE id = ?1", params![id, last]),
                        None => conn.execute("DELETE FROM removal_erase_queue WHERE id = ?1", [id]),
                    }
                    .map(|_| ())
                    .map_err(sql("queue"))
                })?,
                STEP_COMPACT => {
                    let _ = self.conn.execute_batch("INSERT INTO channel_messages_fts(channel_messages_fts) VALUES('optimize');");
                    self.conn.execute("DELETE FROM removal_erase_queue WHERE id = ?1", [id]).map_err(sql("queue"))?;
                    super::release_free_pages(&self.conn, None);
                    let _ = self.wal_checkpoint();
                }
                _ => {
                    let mid = get("message_id");
                    let mark: Option<(Option<String>, String, i64)> = self
                        .conn
                        .query_row(
                            "SELECT row_json, COALESCE(channel_id, ''), COALESCE(timestamp, 0) FROM removed_posts
                             WHERE server_id = ?1 AND message_id = ?2 AND author = ?3 AND entry_id IS NOT NULL",
                            [&server, &mid, &author],
                            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
                        )
                        .optional()
                        .map_err(sql("mark"))?;
                    // Asked once more right before the bytes go: a put back is known here before
                    // it is carried out, and nothing brings a file back.
                    let stands = mark.filter(|(_, channel, ts)| {
                        self.removed_here(&PostAt { server: &server, channel, author: &author, mid: &mid, ts: *ts }).is_some()
                    });
                    let Some((kept, ..)) = stands else {
                        self.conn.execute("DELETE FROM removal_erase_queue WHERE id = ?1", [id]).map_err(sql("queue"))?;
                        continue;
                    };
                    let kept: Value = kept.and_then(|j| serde_json::from_str(&j).ok()).unwrap_or_default();
                    let file = kept["file"].as_object().filter(|f| f.get("erased").is_none()).cloned();
                    let edits = kept["beside"]["message_edits"].as_array().into_iter().flatten().filter_map(|e| e["old_text"].as_str());
                    let words = std::iter::once(kept["row"]["text"].as_str().unwrap_or_default()).chain(edits).collect::<Vec<_>>().join("\n");
                    return Ok(EraseJob::Files { queue_id: id, server, mid, author, file, words });
                }
            }
        }
    }

    /// The post's bytes are gone: the kept row says so, and its card loses its picture.
    pub(crate) fn finish_erase_job(&self, queue_id: i64, server: &str, mid: &str, author: &str) -> Result<(), String> {
        let at = crate::node::frame_auth::now_ms();
        in_write_tx(&self.conn, |conn| {
            let kept: Option<String> = conn
                .query_row(
                    "SELECT row_json FROM removed_posts WHERE server_id = ?1 AND message_id = ?2 AND author = ?3",
                    [server, mid, author],
                    |r| r.get(0),
                )
                .optional()
                .map_err(sql("mark"))?
                .flatten();
            if let Some(mut kept) = kept.and_then(|j| serde_json::from_str::<Value>(&j).ok()) {
                if let Some(file) = kept["file"].as_object_mut().filter(|f| f.get("erased").is_none()) {
                    for gone in ["disk_path", "kept_video", "blob_json", "completed_at", "disk_bytes"] {
                        file.remove(gone);
                    }
                    file.insert("erased".into(), true.into());
                    file.insert("expired_at".into(), at.into());
                }
                let card = kept["row"]["link_preview_json"].as_str().and_then(|j| serde_json::from_str::<crate::node::LinkPreviewRef>(j).ok());
                if card.is_some_and(|c| c.thumb_webp_b64.is_some()) {
                    kept["row"]["link_preview_json"] = Value::Null;
                }
                conn.execute(
                    "UPDATE removed_posts SET row_json = ?4 WHERE server_id = ?1 AND message_id = ?2 AND author = ?3",
                    params![server, mid, author, kept.to_string()],
                )
                .map_err(sql("mark"))?;
            }
            conn.execute("DELETE FROM removal_erase_queue WHERE id = ?1", [queue_id]).map(|_| ()).map_err(sql("queue"))
        })
    }

    /// Moves the words of the next posts of a person flagged by `entry`, past the stored
    /// cursor: a crash repeats at most the batch it cut short.
    fn move_person_batch(&self, id: i64, server: &str, entry: &str, person: &str, after: (i64, &str)) -> Result<(), String> {
        in_write_tx(&self.conn, |conn| {
            let rows = rows_of(
                conn,
                &format!(
                    "SELECT * FROM channel_messages WHERE server_id = ?1 AND removed_by = ?2 AND sender_id = ?3 AND message_id IS NOT NULL
                       AND (timestamp, message_id) > (?4, ?5) ORDER BY timestamp, message_id LIMIT {PERSON_BATCH}"
                ),
                &[&server, &entry, &person, &after.0, &after.1],
            )?;
            for row in &rows {
                let mid = text_of(row, "message_id").unwrap_or_default();
                // Flagged by this entry and not moved yet; an empty row that came so is done.
                if still_whole(row) {
                    move_out(conn, &Post { server, mid, author: person }, row, entry, crate::node::frame_auth::now_ms())?;
                }
            }
            match rows.last() {
                Some(last) => conn.execute(
                    "UPDATE removal_erase_queue SET done_ts = ?2, done_mid = ?3 WHERE id = ?1",
                    params![id, number_of(last, "timestamp"), text_of(last, "message_id")],
                ),
                None => conn.execute("DELETE FROM removal_erase_queue WHERE id = ?1", [id]),
            }
            .map(|_| ())
            .map_err(sql("queue"))
        })
    }

    /// [`crate::node::removal_seam::Eraser::put_back`]. A post another counting entry
    /// covers stays removed under that one; one whose words the owner erased has nothing to
    /// come back with.
    pub(crate) fn put_back_removed(&self, server: &str, entry: &str, targets: &[Target]) -> Result<(), String> {
        for target in targets {
            match target {
                Target::Post { channel, mid, author } => in_write_tx(&self.conn, |conn| self.put_back_one(conn, &Post { server, mid, author }, channel.as_deref(), entry))?,
                Target::Person { person, .. } => {
                    let mut after = String::new();
                    loop {
                        let marks = rows_of(
                            &self.conn,
                            &format!(
                                "SELECT message_id AS mid FROM removed_posts WHERE server_id = ?1 AND author = ?2 AND entry_id = ?3 AND message_id > ?4
                                 UNION SELECT message_id FROM channel_messages WHERE server_id = ?1 AND sender_id = ?2 AND removed_by = ?3 AND message_id > ?4
                                 ORDER BY 1 LIMIT {PERSON_BATCH}"
                            ),
                            &[&server, person, &entry, &after],
                        )?;
                        let Some(last) = marks.last().and_then(|m| text_of(m, "mid")) else { break };
                        in_write_tx(&self.conn, |conn| {
                            marks.iter().filter_map(|m| text_of(m, "mid")).try_for_each(|mid| self.put_back_one(conn, &Post { server, mid, author: person }, None, entry))
                        })?;
                        after = last.to_owned();
                    }
                    self.conn
                        .execute("DELETE FROM removal_erase_queue WHERE entry_id = ?1 AND author = ?2 AND message_id IS NULL AND step <> ?3", params![entry, person, STEP_COMPACT])
                        .map_err(sql("queue"))?;
                }
            }
        }
        Ok(())
    }

    fn put_back_one(&self, conn: &Connection, post: &Post, channel: Option<&str>, entry: &str) -> Result<(), String> {
        let key: [&str; 3] = [post.server, post.mid, post.author];
        let held = rows_of(conn, "SELECT * FROM removed_posts WHERE server_id = ?1 AND message_id = ?2 AND author = ?3", &[&key[0], &key[1], &key[2]])?.pop();
        let row = rows_of(conn, "SELECT id, channel_id, timestamp, signature, text, file_id, removed_by, sender_id FROM channel_messages WHERE message_id = ?1 AND server_id = ?2", &[&post.mid, &post.server])?
            .pop()
            .filter(|r| text_of(r, "sender_id").is_some_and(|s| crate::node::resolver::resolve(s) == post.author));
        let by = |r: &Option<Row>, name: &str| r.as_ref().and_then(|r| text_of(r, name)).map(str::to_owned);
        if by(&held, "entry_id").as_deref() != Some(entry) && by(&row, "removed_by").as_deref() != Some(entry) {
            return Ok(());
        }
        let place = by(&row, "channel_id").or_else(|| by(&held, "channel_id")).or_else(|| channel.map(str::to_owned)).unwrap_or_default();
        let ts = row.as_ref().or(held.as_ref()).and_then(|r| number_of(r, "timestamp")).unwrap_or(0);
        if let Some(other) = self.removed_here(&PostAt { server: post.server, channel: &place, author: post.author, mid: post.mid, ts }).filter(|o| o != entry) {
            conn.execute("UPDATE removed_posts SET entry_id = ?4 WHERE server_id = ?1 AND message_id = ?2 AND author = ?3", params![key[0], key[1], key[2], other]).map_err(sql("mark"))?;
            return conn
                .execute("UPDATE channel_messages SET removed_by = ?3 WHERE message_id = ?1 AND server_id = ?2 AND removed_by IS NOT NULL", params![post.mid, post.server, other])
                .map(|_| ())
                .map_err(sql("row"));
        }
        conn.execute("DELETE FROM removal_erase_queue WHERE entry_id = ?1 AND message_id = ?2 AND author = ?3 AND step = ?4", params![entry, post.mid, post.author, STEP_FILES])
            .map_err(sql("queue"))?;
        let erased = held.as_ref().is_some_and(|h| number_of(h, "text_erased").is_some());
        let whole = row.as_ref().is_some_and(still_whole);
        if whole {
            // Flagged with its person and not moved yet: nothing left it.
            conn.execute(
                &format!("UPDATE channel_messages SET removed_by = NULL, hidden_at = NULLIF(hidden_at, {STAFF_HIDDEN}) WHERE message_id = ?1 AND server_id = ?2"),
                [post.mid, post.server],
            )
            .map_err(sql("row"))?;
        } else if let Some(id) = row.as_ref().filter(|r| text_of(r, "removed_by").is_some()).and_then(|r| number_of(r, "id")) {
            conn.execute("DELETE FROM channel_messages WHERE id = ?1", [id]).map_err(sql("row"))?;
        }
        // What this device cleared, or its window or the retention took, stays away.
        let gone = self.channel_floor_refuses(post.server, &place, ts, Some(post.mid));
        let kept: Value = by(&held, "row_json").filter(|_| !erased && !whole && !gone).and_then(|j| serde_json::from_str(&j).ok()).unwrap_or_default();
        if let Some(mut back) = kept["row"].as_object().cloned() {
            // A database that was rebuilt since may have given the old number away.
            let taken = number_of(&back, "id")
                .map(|id| conn.query_row("SELECT EXISTS(SELECT 1 FROM channel_messages WHERE id = ?1)", [id], |r| r.get::<_, bool>(0)))
                .transpose()
                .map_err(sql("row"))?;
            if taken != Some(false) {
                back.remove("id");
            }
            put_row(conn, "channel_messages", &back)?;
            for table in BESIDE_THE_ROW {
                for mut side in kept["beside"][table].as_array().into_iter().flatten().filter_map(|r| r.as_object().cloned()) {
                    side.remove("id");
                    put_row(conn, table, &side)?;
                }
            }
            if let Some(file) = kept["file"].as_object() {
                put_row(conn, "files", file)?;
            }
        }
        if erased {
            conn.execute("UPDATE removed_posts SET entry_id = NULL WHERE server_id = ?1 AND message_id = ?2 AND author = ?3", key)
        } else {
            conn.execute("DELETE FROM removed_posts WHERE server_id = ?1 AND message_id = ?2 AND author = ?3", key)
        }
        .map(|_| ())
        .map_err(sql("mark"))
    }

    /// [`crate::node::removal_seam::Eraser::erase_text`]. The mark is written on every
    /// device. Words go where a removal stands; a post still on show loses nothing until
    /// one does, since the act names no channel and an older id could mean another post.
    pub(crate) fn erase_removed_text(&self, server: &str, at_ms: i64, author: &str, mids: &[String]) -> Result<(), String> {
        in_write_tx(&self.conn, |conn| {
            for mid in mids {
                conn.execute(
                    "INSERT INTO removed_posts (server_id, message_id, author, text_erased, removed_ms) VALUES (?1, ?2, ?3, ?4, ?5)
                     ON CONFLICT(server_id, message_id, author) DO UPDATE SET text_erased = MIN(COALESCE(text_erased, excluded.text_erased), excluded.text_erased)",
                    params![server, mid, author, at_ms, crate::node::frame_auth::now_ms()],
                )
                .map_err(sql("erase"))?;
                // Flagged with its person and not moved yet: move it now, which drops the words.
                let waiting = rows_of(
                    conn,
                    "SELECT * FROM channel_messages WHERE message_id = ?1 AND server_id = ?2 AND sender_id = ?3 AND removed_by IS NOT NULL",
                    &[mid, &server, &author],
                )?;
                let post = Post { server, mid, author };
                for row in waiting.iter().filter(|row| still_whole(row)) {
                    move_out(conn, &post, row, text_of(row, "removed_by").unwrap_or_default(), crate::node::frame_auth::now_ms())?;
                }
                forget_words(conn, &post)?;
            }
            Ok(())
        })
    }

    /// Keeps the words of a removed post for the Archive, and touches nothing else: no row,
    /// index, unread count or event. The caller proved them and judged who may have them.
    /// `Ok(false)` = not removed here, erased, or held already.
    pub(crate) fn keep_removed_words(&self, server: &str, author: &str, mid: &str, versions: &[TextVersion]) -> Result<bool, String> {
        if self.words_erased(server, author, mid) {
            return Ok(false);
        }
        let Some(newest) = versions.first() else { return Ok(false) };
        let text = newest.item.as_ref().map_or(newest.text.as_str(), |item| item.t.as_str());
        self.conn
            .execute(
                "UPDATE removed_posts SET text = ?4, versions = ?5
                 WHERE server_id = ?1 AND message_id = ?2 AND author = ?3 AND entry_id IS NOT NULL AND text IS NULL AND text_erased IS NULL",
                params![server, mid, author, text, serde_json::to_string(versions).ok()],
            )
            .map(|rows| rows > 0)
            .map_err(sql("words"))
    }

    /// The kept words of a removed post as the text answer hands them on, with its channel
    /// and date.
    pub(crate) fn kept_words(&self, server: &str, channel: &str, mid: &str) -> Option<(String, i64, Vec<TextVersion>)> {
        let (author, ts, versions): (String, i64, String) = self
            .conn
            .query_row(
                "SELECT author, timestamp, versions FROM removed_posts
                 WHERE server_id = ?1 AND channel_id = ?2 AND message_id = ?3 AND versions IS NOT NULL AND timestamp IS NOT NULL AND text_erased IS NULL",
                [server, channel, mid],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .ok()?;
        Some((author, ts, serde_json::from_str(&versions).ok()?))
    }

    /// What this device knows of a removed post without its words.
    pub(crate) fn removed_mark(&self, server: &str, channel: &str, mid: &str) -> Option<RemovedMark> {
        self.conn
            .query_row(
                "SELECT author, timestamp, entry_id, imprint FROM removed_posts
                 WHERE server_id = ?1 AND channel_id = ?2 AND message_id = ?3 AND timestamp IS NOT NULL AND entry_id IS NOT NULL AND text_erased IS NULL",
                [server, channel, mid],
                |r| Ok(RemovedMark { author: r.get(0)?, ts: r.get(1)?, entry: r.get(2)?, block: r.get(3)? }),
            )
            .ok()
    }

    /// Whether this device's window or the server's retention keeps a post of `ts` out. Only
    /// looks: the insert's own refusal moves the window mark.
    pub(crate) fn history_refused(&self, server: &str, ts: i64) -> bool {
        let bounds = self.keep_bounds(server, crate::node::frame_auth::now_ms());
        bounds.window_refuses_below.is_some_and(|w| ts < w) || bounds.band.is_some_and(|(since, arm)| ts >= since && ts < arm)
    }

    /// The channels of a server with removed posts whose words this device lacks.
    pub(crate) fn wordless_channels(&self, server: &str, since: i64) -> Vec<String> {
        rows_of(
            &self.conn,
            "SELECT DISTINCT channel_id FROM removed_posts WHERE server_id = ?1 AND channel_id IS NOT NULL AND removed_ms >= ?2
               AND text IS NULL AND text_erased IS NULL AND entry_id IS NOT NULL AND timestamp IS NOT NULL",
            &[&server, &since],
        )
        .unwrap_or_default()
        .iter()
        .filter_map(|r| text_of(r, "channel_id").map(str::to_owned))
        .collect()
    }

    /// A file came with a late copy of a removed post: what the vault heard for it before
    /// goes with the next run of the queue.
    pub(super) fn queue_late_file(&self, post: &PostAt, entry: &str) -> Result<(), String> {
        self.conn
            .execute(
                "INSERT INTO removal_erase_queue (server_id, entry_id, author, message_id, step, done_mid, queued_ms) SELECT ?1, ?2, ?3, ?4, ?5, '', ?6
                 WHERE NOT EXISTS (SELECT 1 FROM removal_erase_queue WHERE entry_id = ?2 AND author = ?3 AND message_id = ?4 AND step = ?5)",
                params![post.server, entry, post.author, post.mid, STEP_FILES, crate::node::frame_auth::now_ms()],
            )
            .map(|_| ())
            .map_err(sql("queue"))
    }

    /// Removed posts of a channel whose words this device lacks, newest first: author, id
    /// and date.
    pub(crate) fn wordless_removed(&self, server: &str, channel: &str, since: i64, limit: usize) -> Result<Vec<(String, String, i64)>, String> {
        let mut stmt = self
            .conn
            .prepare_cached(
                "SELECT author, message_id, timestamp FROM removed_posts
                 WHERE server_id = ?1 AND channel_id = ?2 AND timestamp IS NOT NULL AND removed_ms >= ?3
                   AND text IS NULL AND text_erased IS NULL AND entry_id IS NOT NULL
                 ORDER BY timestamp DESC LIMIT ?4",
            )
            .map_err(sql("wordless"))?;
        let rows = stmt.query_map(params![server, channel, since, limit as i64], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?))).map_err(sql("wordless"))?;
        rows.collect::<Result<_, _>>().map_err(sql("wordless"))
    }

    /// Whether any visible post, DM, profile or collection still shows blob `hash`.
    pub(crate) fn blob_shown(&self, hash: &str) -> Result<bool, String> {
        if !crate::crdt::valid_emote_hash(hash) {
            return Ok(true);
        }
        self.conn
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM channel_messages WHERE hidden_at IS NULL AND (instr(text, ?1) > 0 OR instr(COALESCE(link_preview_json, ''), ?1) > 0))
                     OR EXISTS(SELECT 1 FROM messages WHERE hidden_at IS NULL AND instr(text, ?1) > 0)
                     OR EXISTS(SELECT 1 FROM message_reactions WHERE instr(emoji, ?1) > 0)
                     OR EXISTS(SELECT 1 FROM user_profiles WHERE instr(COALESCE(avatar_frame, '') || COALESCE(avatar_anim, '') || COALESCE(banner_anim, '') || COALESCE(showcase_board, ''), ?1) > 0)",
                [hash],
                |r| r.get(0),
            )
            .map_err(sql("blob"))
    }

    pub(crate) fn delete_asset_blob(&self, hash: &str) -> Result<(), String> {
        self.conn.execute("DELETE FROM emote_blobs WHERE hash = ?1", [hash]).map(|_| ()).map_err(sql("blob"))
    }
}

/// The tables that can hold words or bytes of a channel post, or name its file, with every
/// column judged by what [`MessageStore::hide_removed`] and the erase queue do about it.
/// Outside the database: `files/` with its dot temps, `audio_cache/`, `vault_cache/`,
/// `vault/`, and the app's own banner pictures in the temp folder.
#[cfg(test)]
const HOLDS_POSTS: &[(&str, &str)] = &[
    ("channel_messages", "id server_id channel_id sender_id text is_mine timestamp signature public_key message_id edited_at hidden_at reply_to_mid file_id link_preview_json lp_at order_us album_id blob_pin signed_ext dev_device dev_sig lp_dev updated_at imprint removed_by"),
    ("message_edits", "id message_id old_text new_text edited_at signature public_key prev_signature prev_public_key prev_timestamp prev_imprint"),
    ("message_deletions", "id message_id deleted_text deleted_at signature public_key dev"),
    ("message_reactions", "id message_id emoji peer_id added_at signature public_key dev"),
    ("reaction_removals", "id message_id emoji peer_id removed_at signature public_key dev"),
    ("files", "file_id file_name file_ext mime_type size_bytes chunk_count chunks_received is_image width height message_id context_type context_id sender_id is_mine created_at completed_at disk_path hidden_at video_thumb_json kept_video expired_at share_ref_json thumb_b64 sha256 meta_dev blob_json blob_dead node_only blob_lent content_id viewed_at evicted_at disk_bytes"),
    ("file_chunks", "file_id chunk_index received_at"),
    ("file_keys", "uid key nonce version created_at"),
    ("fetch_kept", "seq pool scope sender device room frame frame_sha body_sha opened weight kept_ms"),
    ("emote_blobs", "hash bytes animated added_at kind"),
    ("vault_shards", "shard_key server_id content_id shard_index k m shard_size total_data_size stored_at last_verified storage_tier data_hash"),
    ("vault_placement", "content_id shard_index target_peer server_id shard_key stored_at confirmed"),
    ("vault_manifests", "content_id server_id channel_id manifest_json k m original_size storage_tier created_at creator_peer_id"),
    ("vault_heard_manifests", "file_id source content_id server_id channel_id manifest_json heard_at"),
    ("removed_posts", "server_id message_id author channel_id entry_id timestamp file_id text imprint versions row_json text_erased removed_ms"),
    ("removal_erase_queue", "id server_id entry_id author message_id file_id step done_ts done_mid queued_ms"),
    ("channel_cleared_files", "file_id file_ext"),
];

/// Every other table: DMs, people, keys, settings and bare ids. `removal_log` is the log's
/// own, which drops the names it holds itself; `blob_placements` and `large_sends` serve
/// DMs alone ([`crate::node::removal_seam::erase_box_copies`]).
#[cfg(test)]
const HOLDS_NO_POST: &[&str] = &[
    "app_settings", "blob_placements", "blocked_peers", "call_records", "channel_change_keys", "channel_cleared_days", "channel_cleared_devices",
    "channel_cleared_ids", "channel_cleared_senders", "channel_cleared_tail", "channel_floors", "channel_history_known", "channel_posts_read",
    "channel_sync_holes", "channel_window_marks", "conferences", "cp_seen", "crdt_ops", "device_kinds", "device_labels", "device_links",
    "device_lists", "dm_change_keys", "dm_history_whole", "dm_sync_holes", "floor_pending", "friends", "hlc_state", "image_verdicts", "large_sends",
    "live_frame_nonces", "messages", "mid_sweep_gone", "mid_sweep_reask", "mls_identity", "mls_storage", "node_endpoint_signers", "node_endpoints_seen", "node_offers_in",
    "node_offers_out", "node_offers_out_history", "node_own_stmts", "olm_account", "olm_key_pins",
    "olm_read_marks", "olm_session_floors", "olm_sessions", "overlay_blobs", "overlay_people", "own_kept", "owned_art", "pending_server_joins",
    "personal_emotes", "personal_gifs", "personal_stickers", "profile_resets", "redeem_codes", "removal_log", "revoked_marks", "roster_asks_due",
    "roster_carry_device_confirms", "roster_confirms", "roster_dirty", "roster_dropped", "roster_pending_seen", "roster_removal_carried",
    "roster_statement_seen", "security_alerts", "server_blobs", "server_retention", "server_retention_seen", "server_rosters", "servers",
    "share_unseal_pending", "signed_cards", "support_creds_own", "user_profiles", "vault_member_status", "verified_peers",
];

#[cfg(test)]
#[path = "removals_tests.rs"]
mod tests;
