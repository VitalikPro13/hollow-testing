//! The tables and columns of staff removal, FROZEN with `node::removal_types`. Additive:
//! an older database keeps its rows and gains empty ones.

use rusqlite::Connection;

use super::{ddl, migrate};

pub(super) fn create(conn: &Connection) -> Result<(), String> {
    // The imprint of the version the row holds, as JSON (`WireImprint`).
    migrate(conn, "ALTER TABLE channel_messages ADD COLUMN imprint TEXT;");
    // The entry (64 hex) that removed the post: the row is then empty and frozen.
    migrate(conn, "ALTER TABLE channel_messages ADD COLUMN removed_by TEXT;");
    // The imprint of the words an edit replaced, beside prev_signature.
    migrate(conn, "ALTER TABLE message_edits ADD COLUMN prev_imprint TEXT;");

    // `head`, `body` and the signatures are the signed bytes as they came. `body` is NULL
    // while withheld; `posts` = the `WirePost` list as JSON. `counts_mark` = when it began
    // to count here, a rising number; NULL while it waits or never will. `seq` never
    // repeats, so a deleted waiting entry's place is not handed out again.
    ddl(conn, "removal_log table",
        "CREATE TABLE IF NOT EXISTS removal_log (
            seq         INTEGER PRIMARY KEY AUTOINCREMENT,
            entry_id    TEXT    NOT NULL UNIQUE,
            server_id   TEXT    NOT NULL,
            by_master   TEXT    NOT NULL,
            device      TEXT    NOT NULL,
            rank        INTEGER NOT NULL,
            chain       TEXT    NOT NULL,
            n           INTEGER NOT NULL,
            at_ms       INTEGER NOT NULL,
            kind        INTEGER NOT NULL,
            head        BLOB    NOT NULL,
            sig         BLOB    NOT NULL,
            device_sig  BLOB    NOT NULL,
            body        BLOB,
            posts       TEXT,
            arrived_ms  INTEGER NOT NULL,
            state       INTEGER NOT NULL DEFAULT 0,
            counts_mark INTEGER
        )")?;
    // Not unique: a second entry at one number is kept as evidence of the fork.
    ddl(conn, "removal_log line index",
        "CREATE INDEX IF NOT EXISTS idx_removal_log_line ON removal_log (server_id, chain, n)")?;
    ddl(conn, "removal_log counting index",
        "CREATE UNIQUE INDEX IF NOT EXISTS idx_removal_log_counts ON removal_log (server_id, counts_mark) WHERE counts_mark IS NOT NULL")?;

    // What this device knows of a removed post, and the words the Archive shows. A cache:
    // whether a post is hidden or erased the log answers, asked with the channel
    // (`removal_seam::PostAt`). By server, id AND author:
    // an older id names no server and can be claimed by anybody, so another server's staff
    // would otherwise mark this post or take the place of its mark. `row_json` = what
    // `put_back` needs of the original row; `text`, `versions` and it are NULL when nobody
    // here held them or the owner erased them. `text_erased` = the date of that erase, NULL
    // without one; `channel_id` and `entry_id` are NULL while only it names the post, since
    // it names neither channel nor removal. Of two channels an older id is named in, the
    // lower id stays.
    ddl(conn, "removed_posts table",
        "CREATE TABLE IF NOT EXISTS removed_posts (
            server_id   TEXT    NOT NULL,
            message_id  TEXT    NOT NULL,
            author      TEXT    NOT NULL,
            channel_id  TEXT,
            entry_id    TEXT,
            timestamp   INTEGER,
            file_id     TEXT,
            text        TEXT,
            imprint     TEXT,
            versions    TEXT,
            row_json    TEXT,
            text_erased INTEGER,
            removed_ms  INTEGER NOT NULL,
            PRIMARY KEY (server_id, message_id, author)
        )")?;
    ddl(conn, "removed_posts channel index",
        "CREATE INDEX IF NOT EXISTS idx_removed_posts_channel ON removed_posts (server_id, channel_id, timestamp)")?;
    ddl(conn, "removed_posts entry index",
        "CREATE INDEX IF NOT EXISTS idx_removed_posts_entry ON removed_posts (entry_id)")?;
    ddl(conn, "removed_posts file index",
        "CREATE INDEX IF NOT EXISTS idx_removed_posts_file ON removed_posts (file_id) WHERE file_id IS NOT NULL")?;

    // What a crash must not lose: one post's files, or a person's posts up to a cursor.
    ddl(conn, "removal_erase_queue table",
        "CREATE TABLE IF NOT EXISTS removal_erase_queue (
            id         INTEGER PRIMARY KEY AUTOINCREMENT,
            server_id  TEXT    NOT NULL,
            entry_id   TEXT    NOT NULL,
            author     TEXT    NOT NULL,
            message_id TEXT,
            file_id    TEXT,
            step       INTEGER NOT NULL DEFAULT 0,
            done_ts    INTEGER,
            done_mid   TEXT,
            queued_ms  INTEGER NOT NULL
        )")?;

    // One row per resetting entry, so putting one back leaves the others standing.
    ddl(conn, "profile_resets table",
        "CREATE TABLE IF NOT EXISTS profile_resets (
            server_id  TEXT    NOT NULL,
            person     TEXT    NOT NULL,
            entry_id   TEXT    NOT NULL,
            parts      INTEGER NOT NULL,
            version_at INTEGER NOT NULL,
            keep_off   INTEGER NOT NULL DEFAULT 0,
            PRIMARY KEY (server_id, person, entry_id)
        )")
}

#[cfg(test)]
#[path = "removal_tables_tests.rs"]
mod tests;
