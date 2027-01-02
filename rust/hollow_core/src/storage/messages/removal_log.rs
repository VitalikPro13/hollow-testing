//! Rows of the removal log (`node::removal_log`). Signed bytes are kept as they came: what
//! counts is judged from them again at every start, and `state` and `counts_mark` hold only
//! what this device settled.

use rusqlite::{params, OptionalExtension, Row};

use super::{in_write_tx, MessageStore};

/// The chain our own device writes under in one server. A copy of the database starts its own
/// (`scrub_device_secrets`): two devices under one chain would use its numbers twice.
const OWN_CHAIN: &str = "removal_chain:";
/// Our own entries that never left this device.
const UNSENT: &str = "removal_unsent:";
const UNSENT_ROLE: &str = "removal_unsent_role:";
/// How many entries stood behind the `End` of a chain, by chain: all that is left of them.
const BEHIND: &str = "removal_behind:";

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct LogRow {
    pub entry_id: String,
    pub server: String,
    pub by: String,
    pub device: String,
    pub rank: u8,
    pub chain: String,
    pub n: u64,
    pub at_ms: i64,
    pub kind: u16,
    pub head: Vec<u8>,
    pub sig: Vec<u8>,
    pub device_sig: Vec<u8>,
    pub body: Option<Vec<u8>>,
    /// The `WirePost` list as JSON.
    pub posts: Option<String>,
    pub arrived_ms: i64,
    pub state: i64,
    pub counts_mark: Option<i64>,
}

const COLUMNS: &str = "entry_id, server_id, by_master, device, rank, chain, n, at_ms, kind, head, sig, device_sig, body, posts, arrived_ms, state, counts_mark";

fn read(r: &Row) -> rusqlite::Result<LogRow> {
    Ok(LogRow {
        entry_id: r.get(0)?, server: r.get(1)?, by: r.get(2)?, device: r.get(3)?, rank: r.get(4)?, chain: r.get(5)?,
        n: r.get::<_, i64>(6)?.unsigned_abs(), at_ms: r.get(7)?, kind: r.get(8)?, head: r.get(9)?, sig: r.get(10)?, device_sig: r.get(11)?,
        body: r.get(12)?, posts: r.get(13)?, arrived_ms: r.get(14)?, state: r.get(15)?, counts_mark: r.get(16)?,
    })
}

/// One removed version of a post as its row holds it, for the evidence of our own entry.
pub(crate) struct HeldVersion {
    pub text: String,
    /// `None` = the post as sent.
    pub edited_at: Option<i64>,
    pub imprint: Option<String>,
}

pub(crate) struct HeldPost {
    pub channel: String,
    /// The author's master, as the row names it.
    pub author: String,
    pub ts: i64,
    pub order_us: Option<i64>,
    pub reply_to: Option<String>,
    pub album: Option<String>,
    pub file_id: Option<String>,
    /// The version the row holds, then the ones edits replaced, newest first.
    pub versions: Vec<HeldVersion>,
}

fn err(what: &str) -> impl Fn(rusqlite::Error) -> String {
    let what = what.to_owned();
    move |e| format!("Removal log, {what}: {e}")
}

impl MessageStore {
    /// The database file, as SQLite names it: what the logs in memory are kept by.
    pub(crate) fn file(&self) -> String {
        self.conn.path().unwrap_or_default().to_owned()
    }

    pub(crate) fn removal_rows(&self, server: &str) -> Result<Vec<LogRow>, String> {
        let mut stmt = self.conn.prepare_cached(&format!("SELECT {COLUMNS} FROM removal_log WHERE server_id = ?1 ORDER BY seq")).map_err(err("read"))?;
        stmt.query_map([server], read).map_err(err("read"))?.collect::<Result<_, _>>().map_err(err("read"))
    }

    pub(crate) fn removal_row(&self, entry_id: &str) -> Result<Option<LogRow>, String> {
        self.conn.query_row(&format!("SELECT {COLUMNS} FROM removal_log WHERE entry_id = ?1"), [entry_id], read).optional().map_err(err("read one"))
    }

    /// New entries, and the body and posts of ones already held: all or nothing, so a crash
    /// never leaves a page half stored. SECURITY: bytes of a held entry are never replaced,
    /// only filled in where they were missing.
    pub(crate) fn removal_store(&self, added: &[LogRow], filled: &[LogRow]) -> Result<(), String> {
        in_write_tx(&self.conn, |conn| {
            for r in added {
                conn.prepare_cached(&format!("INSERT OR IGNORE INTO removal_log ({COLUMNS}) VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15,?16,?17)"))
                    .and_then(|mut s| s.execute(params![
                        r.entry_id, r.server, r.by, r.device, r.rank, r.chain, i64::try_from(r.n).unwrap_or(i64::MAX), r.at_ms, r.kind, r.head, r.sig, r.device_sig, r.body, r.posts,
                        r.arrived_ms, r.state, r.counts_mark,
                    ]))
                    .map_err(err("add"))?;
            }
            for r in filled {
                conn.prepare_cached("UPDATE removal_log SET body = COALESCE(body, ?2), posts = ?3 WHERE entry_id = ?1")
                    .and_then(|mut s| s.execute(params![r.entry_id, r.body, r.posts]))
                    .map_err(err("fill"))?;
            }
            Ok(())
        })
    }

    /// What settling changed: states with their marks, entries given up, the resets that stand
    /// in this server now, and the count behind each ended chain.
    pub(crate) fn removal_settle(&self, server: &str, states: &[(String, i64, Option<i64>)], gone: &[String], resets: &[ResetRow], behind: &[(String, u32)]) -> Result<(), String> {
        in_write_tx(&self.conn, |conn| {
            for (id, state, mark) in states {
                conn.prepare_cached("UPDATE removal_log SET state = ?2, counts_mark = ?3 WHERE entry_id = ?1").and_then(|mut s| s.execute(params![id, state, mark])).map_err(err("settle"))?;
            }
            for id in gone {
                conn.prepare_cached("DELETE FROM removal_log WHERE entry_id = ?1").and_then(|mut s| s.execute([id])).map_err(err("give up"))?;
            }
            conn.execute("DELETE FROM profile_resets WHERE server_id = ?1", [server]).map_err(err("resets"))?;
            for r in resets {
                conn.execute(
                    "INSERT INTO profile_resets (server_id, person, entry_id, parts, version_at, keep_off) VALUES (?1,?2,?3,?4,?5,?6)",
                    params![server, r.person, r.entry_id, r.parts, r.version_at, r.keep_off],
                )
                .map_err(err("resets"))?;
            }
            Ok(())
        })?;
        if behind.is_empty() {
            return Ok(());
        }
        let mut counts = self.removal_behind(server);
        for (chain, n) in behind {
            let slot = counts.entry(chain.clone()).or_default();
            *slot = slot.saturating_add(*n);
        }
        self.save_setting(&format!("{BEHIND}{server}"), &serde_json::to_string(&counts).unwrap_or_default())
    }

    pub(crate) fn removal_behind(&self, server: &str) -> std::collections::BTreeMap<String, u32> {
        self.load_setting(&format!("{BEHIND}{server}")).ok().flatten().and_then(|json| serde_json::from_str(&json).ok()).unwrap_or_default()
    }

    /// The newest mark any entry of `server` began to count at.
    pub(crate) fn removal_last_mark(&self, server: &str) -> Result<i64, String> {
        self.conn.query_row("SELECT COALESCE(MAX(counts_mark), 0) FROM removal_log WHERE server_id = ?1", [server], |r| r.get(0)).map_err(err("mark"))
    }

    pub(crate) fn removal_after_mark(&self, server: &str, mark: u64, limit: usize) -> Result<Vec<(u64, String)>, String> {
        let mut stmt = self.conn.prepare_cached("SELECT counts_mark, entry_id FROM removal_log WHERE server_id = ?1 AND counts_mark > ?2 ORDER BY counts_mark LIMIT ?3").map_err(err("counting"))?;
        let mark = i64::try_from(mark).unwrap_or(i64::MAX);
        stmt.query_map(params![server, mark, i64::try_from(limit).unwrap_or(i64::MAX)], |r| Ok((r.get::<_, i64>(0)?.unsigned_abs(), r.get(1)?)))
            .map_err(err("counting"))?
            .collect::<Result<_, _>>()
            .map_err(err("counting"))
    }

    pub(crate) fn removal_own_chain(&self, server: &str) -> Option<String> {
        self.load_setting(&format!("{OWN_CHAIN}{server}")).ok().flatten()
    }

    pub(crate) fn set_removal_own_chain(&self, server: &str, chain: Option<&str>) -> Result<(), String> {
        let key = format!("{OWN_CHAIN}{server}");
        chain.map_or_else(|| self.delete_setting(&key), |c| self.save_setting(&key, c))
    }

    pub(crate) fn removal_unsent(&self, server: &str) -> Vec<String> {
        self.load_setting(&format!("{UNSENT}{server}")).ok().flatten().and_then(|json| serde_json::from_str(&json).ok()).unwrap_or_default()
    }

    /// Our role as it stood when the first of [`Self::removal_unsent`] was written.
    pub(crate) fn removal_unsent_role(&self, server: &str) -> Option<String> {
        self.load_setting(&format!("{UNSENT_ROLE}{server}")).ok().flatten()
    }

    /// Notes `ids` as entries that never left, under the role we hold. Those noted before
    /// keep the role they were written under.
    pub(crate) fn add_removal_unsent(&self, server: &str, ids: &[String], own_role: &str) -> Result<(), String> {
        let held = self.removal_unsent(server);
        if held.is_empty() {
            self.save_setting(&format!("{UNSENT_ROLE}{server}"), own_role)?;
        }
        self.set_removal_unsent(server, &[held, ids.to_vec()].concat())
    }

    pub(crate) fn set_removal_unsent(&self, server: &str, ids: &[String]) -> Result<(), String> {
        let key = format!("{UNSENT}{server}");
        if ids.is_empty() { self.delete_setting(&key) } else { self.save_setting(&key, &serde_json::to_string(ids).unwrap_or_default()) }
    }

    /// Entries of our own that never left, gone with their chain's name.
    pub(crate) fn removal_forget(&self, server: &str, ids: &[String]) -> Result<(), String> {
        in_write_tx(&self.conn, |conn| {
            for id in ids {
                conn.execute("DELETE FROM removal_log WHERE entry_id = ?1 AND server_id = ?2", [id.as_str(), server]).map_err(err("forget"))?;
            }
            Ok(())
        })?;
        self.set_removal_own_chain(server, None)?;
        self.set_removal_unsent(server, &[])
    }

    /// The post a staff member removes, with every version this device holds.
    pub(crate) fn removal_post(&self, server: &str, mid: &str) -> Result<Option<HeldPost>, String> {
        let row = self
            .conn
            .query_row(
                "SELECT channel_id, sender_id, timestamp, order_us, reply_to_mid, album_id, file_id, text, edited_at, imprint
                 FROM channel_messages WHERE server_id = ?1 AND message_id = ?2",
                [server, mid],
                |r| {
                    Ok(HeldPost {
                        channel: r.get(0)?, author: r.get(1)?, ts: r.get(2)?, order_us: r.get(3)?, reply_to: r.get(4)?, album: r.get(5)?, file_id: r.get(6)?,
                        versions: vec![HeldVersion { text: r.get(7)?, edited_at: r.get(8)?, imprint: r.get(9)? }],
                    })
                },
            )
            .optional()
            .map_err(err("post"))?;
        let Some(mut post) = row else { return Ok(None) };
        let mut stmt = self.conn.prepare_cached("SELECT old_text, prev_timestamp, prev_imprint FROM message_edits WHERE message_id = ?1 ORDER BY edited_at DESC, id DESC").map_err(err("versions"))?;
        let edits: Vec<(String, Option<i64>, Option<String>)> =
            stmt.query_map([mid], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?))).map_err(err("versions"))?.collect::<Result<_, _>>().map_err(err("versions"))?;
        // An edit row keeps the words it replaced with the date they were signed at.
        let sent = post.ts;
        post.versions.extend(edits.into_iter().map(|(text, signed, imprint)| HeldVersion { text, edited_at: signed.filter(|ts| *ts != sent), imprint }));
        Ok(Some(post))
    }

    /// (posts, oldest date) of `person` in `server` that are not removed yet.
    pub(crate) fn removal_person_posts(&self, server: &str, person: &str, from: i64, through: i64) -> Result<(u32, i64), String> {
        self.conn
            .query_row(
                "SELECT COUNT(*), COALESCE(MIN(timestamp), 0) FROM channel_messages
                 WHERE server_id = ?1 AND sender_id = ?2 AND timestamp BETWEEN ?3 AND ?4 AND removed_by IS NULL",
                params![server, person, from, through],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .map_err(err("count"))
    }

    /// What the eraser marked for `entry_id`, oldest first.
    pub(crate) fn removal_marks(&self, entry_id: &str, limit: usize) -> Result<Vec<MarkRow>, String> {
        let mut stmt = self
            .conn
            .prepare_cached("SELECT message_id, COALESCE(channel_id, ''), author, COALESCE(timestamp, 0), text, text_erased, imprint FROM removed_posts WHERE entry_id = ?1 ORDER BY timestamp LIMIT ?2")
            .map_err(err("marks"))?;
        stmt.query_map(params![entry_id, i64::try_from(limit).unwrap_or(i64::MAX)], |r| {
            Ok(MarkRow { mid: r.get(0)?, channel: r.get(1)?, author: r.get(2)?, ts: r.get(3)?, text: r.get(4)?, erased_ms: r.get(5)?, evidence: r.get(6)? })
        })
        .map_err(err("marks"))?
        .collect::<Result<_, _>>()
        .map_err(err("marks"))
    }

    pub(crate) fn removal_mark(&self, server: &str, mid: &str, author: &str) -> Result<Option<MarkRow>, String> {
        self.conn
            .query_row(
                "SELECT message_id, COALESCE(channel_id, ''), author, COALESCE(timestamp, 0), text, text_erased, imprint FROM removed_posts WHERE server_id = ?1 AND message_id = ?2 AND author = ?3",
                [server, mid, author],
                |r| Ok(MarkRow { mid: r.get(0)?, channel: r.get(1)?, author: r.get(2)?, ts: r.get(3)?, text: r.get(4)?, erased_ms: r.get(5)?, evidence: r.get(6)? }),
            )
            .optional()
            .map_err(err("mark row"))
    }
}

/// What the Archive knows of one removed post.
pub(crate) struct MarkRow {
    pub mid: String,
    pub channel: String,
    pub author: String,
    pub ts: i64,
    pub text: Option<String>,
    pub erased_ms: Option<i64>,
    /// The evidence block the author's own imprint gave, in base64.
    pub evidence: Option<String>,
}

/// One `profile_resets` row.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ResetRow {
    pub person: String,
    pub entry_id: String,
    pub parts: u8,
    pub version_at: i64,
    pub keep_off: bool,
}
