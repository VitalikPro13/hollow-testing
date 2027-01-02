//! The index beyond phase 1's tables: server scopes, holders, pins, and the running totals.
//!
//! Phase 1's tables (`blobs`, `uploaders`, `reservations`) keep their columns, and triggers
//! do all the bookkeeping, so hollow-blobd 0.16 still opens this index, counts right, and
//! lets the owner delete. What it deletes or evicts takes the holders and pins along. It
//! knows no scopes: under it a new file of the owner's can push out a server's.

use rusqlite::Connection;

use super::StoreErr;

/// Everything by name, in the order it is made. An index that lacks one of them (an older
/// one, or a table a later build made anew, whose triggers went with it) gets it at the next
/// open and is counted again. `REPLACE` would skip the delete triggers: never use it on any
/// of these tables. A total of another kind is one more row in [`SUMS`] and its triggers.
///
/// `holders.state`: 1 = live, 0 = its author deleted the post. `holders.own` = 1 for one's
/// own upload (always, in this version). `holders.files` and `pins.files` repeat
/// `blobs.files`, since their triggers also run after the blob's row went.
/// `gone.why`: 0 evicted, 1 deleted, 2 removed. An empty `scope` is the box's own.
/// `links`, `orders` and `marks` are written by the server authority alone.
const SCHEMA: &[(&str, &str)] = &[
    ("totals", "TABLE totals(k TEXT PRIMARY KEY, bytes INTEGER NOT NULL, items INTEGER NOT NULL) WITHOUT ROWID"),
    (
        "scopes",
        "TABLE scopes(h BLOB PRIMARY KEY, server TEXT NOT NULL, owner TEXT NOT NULL, bytes INTEGER NOT NULL,
           keep_days INTEGER NOT NULL, max_file INTEGER NOT NULL, created INTEGER NOT NULL, first_seen INTEGER NOT NULL,
           closing INTEGER NOT NULL DEFAULT 0, roster TEXT NOT NULL)",
    ),
    (
        "links",
        "TABLE links(h BLOB NOT NULL, n INTEGER NOT NULL, link TEXT NOT NULL, base_device TEXT, replaced_at INTEGER,
           PRIMARY KEY(h, n)) WITHOUT ROWID",
    ),
    (
        "orders",
        "TABLE orders(number INTEGER PRIMARY KEY AUTOINCREMENT, scope BLOB NOT NULL, id BLOB NOT NULL, subject BLOB NOT NULL,
           ln INTEGER NOT NULL, change_key BLOB NOT NULL, at INTEGER NOT NULL, letter TEXT NOT NULL,
           UNIQUE(scope, id, change_key))",
    ),
    (
        "marks",
        "TABLE marks(scope BLOB NOT NULL, slot BLOB NOT NULL, at INTEGER NOT NULL, o INTEGER NOT NULL DEFAULT 0,
           PRIMARY KEY(scope, slot)) WITHOUT ROWID",
    ),
    (
        "holders",
        "TABLE holders(blob BLOB NOT NULL, scope BLOB NOT NULL, slot BLOB NOT NULL, who BLOB NOT NULL, device BLOB NOT NULL,
           own INTEGER NOT NULL, state INTEGER NOT NULL CHECK(state IN (0, 1)), at INTEGER NOT NULL, files INTEGER NOT NULL,
           PRIMARY KEY(blob, scope, slot, who)) WITHOUT ROWID",
    ),
    ("holders_live", "INDEX holders_live ON holders(blob, scope, state)"),
    ("holders_age", "INDEX holders_age ON holders(scope, state, at, blob, slot, who)"),
    (
        "gone",
        "TABLE gone(scope BLOB NOT NULL, slot BLOB NOT NULL, blob BLOB NOT NULL, who BLOB NOT NULL, day INTEGER NOT NULL,
           why INTEGER NOT NULL, PRIMARY KEY(scope, slot, blob, who)) WITHOUT ROWID",
    ),
    ("gone_day", "INDEX gone_day ON gone(day)"),
    // The day (UTC) each person first stored something in a scope, as long as the scope is
    // there. A pass says since when its holder is a member, and whoever let him in can date
    // that back: the box can only know better from the first day on.
    (
        "seen",
        "TABLE seen(scope BLOB NOT NULL, who BLOB NOT NULL, day INTEGER NOT NULL, PRIMARY KEY(scope, who)) WITHOUT ROWID",
    ),
    (
        "pins",
        "TABLE pins(scope BLOB NOT NULL, owner_kind TEXT NOT NULL, owner_id BLOB NOT NULL, blob BLOB NOT NULL,
           at INTEGER NOT NULL, lineage TEXT NOT NULL, files INTEGER NOT NULL,
           PRIMARY KEY(scope, owner_kind, owner_id, blob)) WITHOUT ROWID",
    ),
    ("pins_blob", "INDEX pins_blob ON pins(blob, lineage)"),
    ("pins_age", "INDEX pins_age ON pins(owner_kind, at)"),
    // Pins whose blob went without them, for the device to send again.
    (
        "lost_pins",
        "TABLE lost_pins(owner_kind TEXT NOT NULL, owner_id BLOB NOT NULL, blob BLOB NOT NULL,
           PRIMARY KEY(owner_kind, owner_id, blob)) WITHOUT ROWID",
    ),
    // Whose a reservation will be, where that is not the box owner's own uploader entry.
    (
        "uploads_for",
        "TABLE uploads_for(upload BLOB PRIMARY KEY, scope BLOB NOT NULL, slot BLOB NOT NULL, who BLOB NOT NULL,
           pin_kind TEXT NOT NULL, pin_owner BLOB NOT NULL, lineage TEXT NOT NULL, bytes INTEGER NOT NULL) WITHOUT ROWID",
    ),
    ("uploads_at", "INDEX uploads_at ON uploads_for(scope, slot)"),
    // What the box's own scope may evict: its blobs without a pin, with what they cost it.
    (
        "own_blobs",
        "TABLE own_blobs(id BLOB PRIMARY KEY, upload_day INTEGER NOT NULL, last_read_day INTEGER NOT NULL,
           uploaded_at INTEGER NOT NULL, size INTEGER NOT NULL) WITHOUT ROWID",
    ),
    ("own_evict", "INDEX own_evict ON own_blobs(upload_day, last_read_day, uploaded_at, id)"),
    ("own_age", "INDEX own_age ON own_blobs(uploaded_at)"),
    (
        "blobs_in",
        "TRIGGER blobs_in AFTER INSERT ON blobs BEGIN
           UPDATE totals SET bytes = bytes + NEW.size, items = items + 1 WHERE k = 'blobs'; END",
    ),
    (
        "blobs_out",
        "TRIGGER blobs_out AFTER DELETE ON blobs BEGIN
           UPDATE totals SET bytes = bytes - OLD.size, items = items - 1 WHERE k = 'blobs'; END",
    ),
    // Beside `blobs_out`, which 0.16 made already: an existing trigger is never replaced. A row
    // goes with its pins when its files are damaged, and whenever 0.16 deletes or evicts: the
    // device has to hear of it, or its backup has a hole nobody knows.
    (
        "blobs_cleared",
        "TRIGGER blobs_cleared AFTER DELETE ON blobs BEGIN
           INSERT INTO lost_pins(owner_kind, owner_id, blob) SELECT owner_kind, owner_id, blob FROM pins WHERE blob = OLD.id
             ON CONFLICT(owner_kind, owner_id, blob) DO NOTHING;
           DELETE FROM holders WHERE blob = OLD.id;
           DELETE FROM pins WHERE blob = OLD.id;
           DELETE FROM own_blobs WHERE id = OLD.id; END",
    ),
    (
        "blobs_sized",
        "TRIGGER blobs_sized AFTER UPDATE OF size ON blobs BEGIN
           UPDATE totals SET bytes = bytes + NEW.size - OLD.size WHERE k = 'blobs'; END",
    ),
    (
        "blobs_moved",
        "TRIGGER blobs_moved AFTER UPDATE OF size, uploaded_at, upload_day, last_read_day ON blobs BEGIN
           UPDATE own_blobs SET size = NEW.size, uploaded_at = NEW.uploaded_at, upload_day = NEW.upload_day,
             last_read_day = NEW.last_read_day WHERE id = NEW.id; END",
    ),
    (
        "own_in",
        "TRIGGER own_in AFTER INSERT ON own_blobs BEGIN
           UPDATE totals SET bytes = bytes + NEW.size, items = items + 1 WHERE k = 'own_loose'; END",
    ),
    (
        "own_out",
        "TRIGGER own_out AFTER DELETE ON own_blobs BEGIN
           UPDATE totals SET bytes = bytes - OLD.size, items = items - 1 WHERE k = 'own_loose'; END",
    ),
    (
        "own_sized",
        "TRIGGER own_sized AFTER UPDATE OF size ON own_blobs BEGIN
           UPDATE totals SET bytes = bytes + NEW.size - OLD.size WHERE k = 'own_loose'; END",
    ),
    (
        "uploaders_in",
        "TRIGGER uploaders_in AFTER INSERT ON uploaders BEGIN
           UPDATE totals SET bytes = bytes + 64 WHERE k = 'own';
           UPDATE totals SET bytes = bytes + COALESCE((SELECT files FROM blobs WHERE id = NEW.id), 0), items = items + 1
             WHERE k = 'own' AND NOT EXISTS (SELECT 1 FROM uploaders WHERE id = NEW.id AND device != NEW.device)
               AND NOT EXISTS (SELECT 1 FROM pins WHERE blob = NEW.id);
           INSERT INTO own_blobs(id, upload_day, last_read_day, uploaded_at, size)
             SELECT id, upload_day, last_read_day, uploaded_at, size FROM blobs WHERE id = NEW.id
               AND NOT EXISTS (SELECT 1 FROM pins WHERE blob = NEW.id)
               AND NOT EXISTS (SELECT 1 FROM own_blobs WHERE id = NEW.id); END",
    ),
    (
        "uploaders_out",
        "TRIGGER uploaders_out AFTER DELETE ON uploaders BEGIN
           UPDATE totals SET bytes = bytes - 64 WHERE k = 'own';
           UPDATE totals SET bytes = bytes - COALESCE((SELECT files FROM blobs WHERE id = OLD.id), 0), items = items - 1
             WHERE k = 'own' AND NOT EXISTS (SELECT 1 FROM uploaders WHERE id = OLD.id)
               AND NOT EXISTS (SELECT 1 FROM pins WHERE blob = OLD.id);
           DELETE FROM own_blobs WHERE id = OLD.id AND NOT EXISTS (SELECT 1 FROM uploaders WHERE id = OLD.id); END",
    ),
    (
        "pins_in",
        "TRIGGER pins_in AFTER INSERT ON pins BEGIN
           UPDATE totals SET bytes = bytes + 64 WHERE k = 'own';
           UPDATE totals SET bytes = bytes + NEW.files, items = items + 1
             WHERE k = 'own' AND NOT EXISTS (SELECT 1 FROM uploaders WHERE id = NEW.blob)
               AND (SELECT COUNT(*) FROM (SELECT 1 FROM pins WHERE blob = NEW.blob LIMIT 2)) = 1;
           DELETE FROM own_blobs WHERE id = NEW.blob;
           UPDATE totals SET items = items + 1, bytes = bytes + 64
             + NEW.files * ((SELECT COUNT(*) FROM (SELECT 1 FROM pins WHERE blob = NEW.blob LIMIT 2)) = 1) WHERE k = 'pins';
           INSERT INTO totals(k, bytes, items) SELECT 'pin:' || NEW.lineage, 0, 0
             WHERE NOT EXISTS (SELECT 1 FROM totals WHERE k = 'pin:' || NEW.lineage);
           UPDATE totals SET items = items + 1, bytes = bytes + 64 + NEW.files
             * ((SELECT COUNT(*) FROM (SELECT 1 FROM pins WHERE blob = NEW.blob AND lineage = NEW.lineage LIMIT 2)) = 1)
             WHERE k = 'pin:' || NEW.lineage; END",
    ),
    (
        "pins_out",
        "TRIGGER pins_out AFTER DELETE ON pins BEGIN
           UPDATE totals SET bytes = bytes - 64 WHERE k = 'own';
           UPDATE totals SET bytes = bytes - OLD.files, items = items - 1
             WHERE k = 'own' AND NOT EXISTS (SELECT 1 FROM uploaders WHERE id = OLD.blob)
               AND NOT EXISTS (SELECT 1 FROM pins WHERE blob = OLD.blob);
           INSERT INTO own_blobs(id, upload_day, last_read_day, uploaded_at, size)
             SELECT id, upload_day, last_read_day, uploaded_at, size FROM blobs WHERE id = OLD.blob
               AND EXISTS (SELECT 1 FROM uploaders WHERE id = OLD.blob)
               AND NOT EXISTS (SELECT 1 FROM pins WHERE blob = OLD.blob);
           UPDATE totals SET items = items - 1, bytes = bytes - 64
             - OLD.files * (NOT EXISTS (SELECT 1 FROM pins WHERE blob = OLD.blob)) WHERE k = 'pins';
           UPDATE totals SET items = items - 1, bytes = bytes - 64
             - OLD.files * (NOT EXISTS (SELECT 1 FROM pins WHERE blob = OLD.blob AND lineage = OLD.lineage))
             WHERE k = 'pin:' || OLD.lineage;
           DELETE FROM totals WHERE k = 'pin:' || OLD.lineage AND items = 0; END",
    ),
    // `gone:` is the part of a scope that clearing it would free: a deleted holder's entry, and
    // the files of a blob nobody in the scope holds alive.
    (
        "holders_in",
        "TRIGGER holders_in AFTER INSERT ON holders BEGIN
           UPDATE totals SET items = items + 1, bytes = bytes + 64
             + NEW.files * ((SELECT COUNT(*) FROM (SELECT 1 FROM holders WHERE blob = NEW.blob AND scope = NEW.scope LIMIT 2)) = 1)
             WHERE k = 's:' || hex(NEW.scope);
           UPDATE totals SET items = items + 1, bytes = bytes + 64
             + NEW.files * ((SELECT COUNT(*) FROM (SELECT 1 FROM holders WHERE blob = NEW.blob AND scope = NEW.scope LIMIT 2)) = 1)
             WHERE k = 'gone:' || hex(NEW.scope) AND NEW.state = 0;
           UPDATE totals SET bytes = bytes - NEW.files WHERE k = 'gone:' || hex(NEW.scope) AND NEW.state = 1
             AND (SELECT COUNT(*) FROM (SELECT 1 FROM holders WHERE blob = NEW.blob AND scope = NEW.scope LIMIT 2)) = 2
             AND (SELECT COUNT(*) FROM (SELECT 1 FROM holders WHERE blob = NEW.blob AND scope = NEW.scope AND state = 1 LIMIT 2)) = 1;
           UPDATE totals SET items = items + 1 WHERE k = 'people:' || hex(NEW.scope)
             AND NOT EXISTS (SELECT 1 FROM totals WHERE k = 'who:' || hex(NEW.scope) || ':' || hex(NEW.who));
           INSERT INTO totals(k, bytes, items) SELECT 'who:' || hex(NEW.scope) || ':' || hex(NEW.who), 0, 0
             WHERE NOT EXISTS (SELECT 1 FROM totals WHERE k = 'who:' || hex(NEW.scope) || ':' || hex(NEW.who));
           UPDATE totals SET bytes = bytes + NEW.files + 64, items = items + 1
             WHERE k = 'who:' || hex(NEW.scope) || ':' || hex(NEW.who); END",
    ),
    (
        "holders_out",
        "TRIGGER holders_out AFTER DELETE ON holders BEGIN
           UPDATE totals SET items = items - 1, bytes = bytes - 64
             - OLD.files * (NOT EXISTS (SELECT 1 FROM holders WHERE blob = OLD.blob AND scope = OLD.scope))
             WHERE k = 's:' || hex(OLD.scope);
           UPDATE totals SET items = items - 1, bytes = bytes - 64
             - OLD.files * (NOT EXISTS (SELECT 1 FROM holders WHERE blob = OLD.blob AND scope = OLD.scope))
             WHERE k = 'gone:' || hex(OLD.scope) AND OLD.state = 0;
           UPDATE totals SET bytes = bytes + OLD.files WHERE k = 'gone:' || hex(OLD.scope) AND OLD.state = 1
             AND EXISTS (SELECT 1 FROM holders WHERE blob = OLD.blob AND scope = OLD.scope)
             AND NOT EXISTS (SELECT 1 FROM holders WHERE blob = OLD.blob AND scope = OLD.scope AND state = 1);
           UPDATE totals SET bytes = bytes - OLD.files - 64, items = items - 1
             WHERE k = 'who:' || hex(OLD.scope) || ':' || hex(OLD.who);
           UPDATE totals SET items = items - 1 WHERE k = 'people:' || hex(OLD.scope)
             AND EXISTS (SELECT 1 FROM totals WHERE k = 'who:' || hex(OLD.scope) || ':' || hex(OLD.who) AND items = 0);
           DELETE FROM totals WHERE k = 'who:' || hex(OLD.scope) || ':' || hex(OLD.who) AND items = 0; END",
    ),
    (
        "holders_marked",
        "TRIGGER holders_marked AFTER UPDATE OF state ON holders WHEN OLD.state = 1 AND NEW.state = 0 BEGIN
           UPDATE totals SET items = items + 1, bytes = bytes + 64
             + NEW.files * (NOT EXISTS (SELECT 1 FROM holders WHERE blob = NEW.blob AND scope = NEW.scope AND state = 1))
             WHERE k = 'gone:' || hex(NEW.scope); END",
    ),
    (
        "reservations_in",
        "TRIGGER reservations_in AFTER INSERT ON reservations BEGIN
           UPDATE totals SET bytes = bytes + NEW.bytes, items = items + 1 WHERE k = 'reservations'; END",
    ),
    (
        "reservations_out",
        "TRIGGER reservations_out AFTER DELETE ON reservations BEGIN
           UPDATE totals SET bytes = bytes - OLD.bytes, items = items - 1 WHERE k = 'reservations'; END",
    ),
    (
        "reservations_done",
        "TRIGGER reservations_done AFTER DELETE ON reservations BEGIN
           DELETE FROM uploads_for WHERE upload = OLD.upload; END",
    ),
    (
        "uploads_in",
        "TRIGGER uploads_in AFTER INSERT ON uploads_for BEGIN
           UPDATE totals SET bytes = bytes + NEW.bytes, items = items + 1 WHERE k = 'servers_res' AND NEW.scope != x'';
           UPDATE totals SET bytes = bytes + NEW.bytes, items = items + 1 WHERE k = 'res:' || hex(NEW.scope);
           UPDATE totals SET bytes = bytes + NEW.bytes, items = items + 1 WHERE k = 'pins_res' AND NEW.pin_kind != ''; END",
    ),
    (
        "uploads_out",
        "TRIGGER uploads_out AFTER DELETE ON uploads_for BEGIN
           UPDATE totals SET bytes = bytes - OLD.bytes, items = items - 1 WHERE k = 'servers_res' AND OLD.scope != x'';
           UPDATE totals SET bytes = bytes - OLD.bytes, items = items - 1 WHERE k = 'res:' || hex(OLD.scope);
           UPDATE totals SET bytes = bytes - OLD.bytes, items = items - 1 WHERE k = 'pins_res' AND OLD.pin_kind != ''; END",
    ),
];

/// What `own_blobs` has to hold.
const LOOSE: &str = "SELECT b.id, b.upload_day, b.last_read_day, b.uploaded_at, b.size FROM blobs b
     WHERE EXISTS (SELECT 1 FROM uploaders u WHERE u.id = b.id) AND NOT EXISTS (SELECT 1 FROM pins p WHERE p.blob = b.id)";

/// Every total as the sum of its rows. The kinds that every index has come first and are
/// there at zero too; the ones with a name behind the colon live as long as what they count,
/// those of a scope as long as the scope.
const SUMS: &str = "
    SELECT 'blobs' AS k, COALESCE(SUM(size), 0) AS bytes, COUNT(*) AS items FROM blobs
    UNION ALL SELECT 'reservations', COALESCE(SUM(bytes), 0), COUNT(*) FROM reservations
    UNION ALL SELECT 'servers_res', COALESCE(SUM(bytes), 0), COUNT(*) FROM uploads_for WHERE scope != x''
    UNION ALL SELECT 'pins_res', COALESCE(SUM(bytes), 0), COUNT(*) FROM uploads_for WHERE pin_kind != ''
    UNION ALL SELECT 'own_loose', COALESCE(SUM(size), 0), COUNT(*) FROM own_blobs
    UNION ALL SELECT 'own', COALESCE(SUM(files + 64 * n), 0), COUNT(*) FROM
      (SELECT b.files AS files, (SELECT COUNT(*) FROM uploaders u WHERE u.id = b.id) + (SELECT COUNT(*) FROM pins p WHERE p.blob = b.id) AS n
         FROM blobs b) WHERE n > 0
    UNION ALL SELECT 'pins', COALESCE(SUM(files + 64 * n), 0), COALESCE(SUM(n), 0) FROM
      (SELECT MAX(files) AS files, COUNT(*) AS n FROM pins GROUP BY blob)
    UNION ALL SELECT 'pin:' || lineage, SUM(files + 64 * n), SUM(n) FROM
      (SELECT lineage, MAX(files) AS files, COUNT(*) AS n FROM pins GROUP BY lineage, blob) GROUP BY lineage
    UNION ALL SELECT 's:' || hex(c.h), COALESCE(SUM(x.files + 64 * x.n), 0), COALESCE(SUM(x.n), 0) FROM scopes c LEFT JOIN
      (SELECT scope, MAX(files) AS files, COUNT(*) AS n FROM holders GROUP BY scope, blob) x ON x.scope = c.h GROUP BY c.h
    UNION ALL SELECT 'gone:' || hex(c.h), COALESCE(SUM(64 * x.n + CASE WHEN x.live = 0 THEN x.files ELSE 0 END), 0), COALESCE(SUM(x.n), 0)
      FROM scopes c LEFT JOIN (SELECT scope, MAX(files) AS files, SUM(state = 0) AS n, SUM(state = 1) AS live FROM holders
        GROUP BY scope, blob) x ON x.scope = c.h GROUP BY c.h
    UNION ALL SELECT 'people:' || hex(c.h), 0, COUNT(DISTINCT h.who) FROM scopes c LEFT JOIN holders h ON h.scope = c.h GROUP BY c.h
    UNION ALL SELECT 'res:' || hex(c.h), COALESCE(SUM(u.bytes), 0), COUNT(u.upload) FROM scopes c LEFT JOIN uploads_for u ON u.scope = c.h
      GROUP BY c.h
    UNION ALL SELECT 'who:' || hex(scope) || ':' || hex(who), SUM(files + 64), COUNT(*) FROM holders GROUP BY scope, who";

fn whole(db: &Connection) -> Result<bool, StoreErr> {
    let names: Vec<String> = SCHEMA.iter().map(|(name, _)| format!("'{name}'")).collect();
    let n: i64 = db.query_row(&format!("SELECT COUNT(*) FROM sqlite_master WHERE name IN ({})", names.join(",")), [], |r| r.get(0))?;
    Ok(n as usize == SCHEMA.len())
}

/// A blob nobody holds is one the reconcile erases. 0.16 kept such a one and served it until
/// its turn came, and it may be somebody's last copy: it goes back to the device that brought
/// it. An entry without its blob would let a device delete what others upload later. With both
/// right, a blob's size is its files and its entries again.
const WHOLE_SETS: &str = "
    INSERT INTO uploaders(id, device) SELECT b.id, b.uploader FROM blobs b
      WHERE NOT EXISTS (SELECT 1 FROM uploaders u WHERE u.id = b.id)
        AND NOT EXISTS (SELECT 1 FROM holders h WHERE h.blob = b.id) AND NOT EXISTS (SELECT 1 FROM pins p WHERE p.blob = b.id);
    DELETE FROM uploaders WHERE NOT EXISTS (SELECT 1 FROM blobs b WHERE b.id = uploaders.id);
    UPDATE blobs SET size = files + 64 * (SELECT COUNT(*) FROM uploaders u WHERE u.id = blobs.id)
      WHERE size != files + 64 * (SELECT COUNT(*) FROM uploaders u WHERE u.id = blobs.id);";

fn whole_sets() -> String {
    let mut sets = WHOLE_SETS.to_string();
    if crate::mutant(263) {
        sets = sets.replacen("FROM blobs b\n      WHERE NOT", "FROM blobs b\n      WHERE 0 AND NOT", 1);
    }
    if crate::mutant(264) {
        sets = sets.replacen("NOT EXISTS (SELECT 1 FROM holders h WHERE h.blob = b.id) AND ", "", 1);
    }
    if crate::mutant(265) {
        sets = sets.replacen(" AND NOT EXISTS (SELECT 1 FROM pins p WHERE p.blob = b.id)", "", 1);
    }
    if crate::mutant(266) {
        sets = sets.replacen("DELETE FROM uploaders WHERE NOT", "DELETE FROM uploaders WHERE 0 AND NOT", 1);
    }
    if crate::mutant(267) {
        sets = sets.replacen("WHERE size !=", "WHERE 0 AND size !=", 1);
    }
    sets
}

/// Undo proofs inside the triggers: number, trigger, text, what it becomes.
const CUTS: &[(u32, &str, &str, &str)] = &[
    (268, "blobs_in", r#"WHERE k = 'blobs'"#, r#"WHERE 0"#),
    (269, "blobs_out", r#"WHERE k = 'blobs'"#, r#"WHERE 0"#),
    (270, "blobs_sized", r#"WHERE k = 'blobs'"#, r#"WHERE 0"#),
    (271, "blobs_cleared", r#"blob FROM pins WHERE blob = OLD.id"#, r#"blob FROM pins WHERE 0"#),
    (272, "blobs_cleared", r#"DELETE FROM holders WHERE blob = OLD.id"#, r#"DELETE FROM holders WHERE 0"#),
    (273, "blobs_cleared", r#"DELETE FROM pins WHERE blob = OLD.id"#, r#"DELETE FROM pins WHERE 0"#),
    (274, "blobs_cleared", r#"DELETE FROM own_blobs WHERE id = OLD.id"#, r#"DELETE FROM own_blobs WHERE 0"#),
    (275, "blobs_moved", r#"WHERE id = NEW.id"#, r#"WHERE 0"#),
    (276, "own_in", r#"WHERE k = 'own_loose'"#, r#"WHERE 0"#),
    (277, "own_out", r#"WHERE k = 'own_loose'"#, r#"WHERE 0"#),
    (278, "own_sized", r#"WHERE k = 'own_loose'"#, r#"WHERE 0"#),
    (279, "uploaders_in", r#"bytes = bytes + 64 WHERE k = 'own'"#, r#"bytes = bytes + 64 WHERE 0"#),
    (280, "uploaders_in", r#"WHERE k = 'own' AND NOT EXISTS"#, r#"WHERE 0 AND NOT EXISTS"#),
    (281, "uploaders_in", r#"AND NOT EXISTS (SELECT 1 FROM uploaders WHERE id = NEW.id AND device != NEW.device)"#, r#""#),
    (282, "uploaders_in", r#"
               AND NOT EXISTS (SELECT 1 FROM pins WHERE blob = NEW.id);"#, r#";"#),
    (283, "uploaders_in", r#"size FROM blobs WHERE id = NEW.id"#, r#"size FROM blobs WHERE 0"#),
    (284, "uploaders_in", r#"AND NOT EXISTS (SELECT 1 FROM pins WHERE blob = NEW.id)
               "#, r#"
               "#),
    (285, "uploaders_out", r#"bytes = bytes - 64 WHERE k = 'own'"#, r#"bytes = bytes - 64 WHERE 0"#),
    (286, "uploaders_out", r#"WHERE k = 'own' AND NOT EXISTS"#, r#"WHERE 0 AND NOT EXISTS"#),
    (287, "uploaders_out", r#"AND NOT EXISTS (SELECT 1 FROM uploaders WHERE id = OLD.id)
               "#, r#"
               "#),
    (288, "uploaders_out", r#"AND NOT EXISTS (SELECT 1 FROM pins WHERE blob = OLD.id)"#, r#""#),
    (289, "uploaders_out", r#"DELETE FROM own_blobs WHERE id = OLD.id AND"#, r#"DELETE FROM own_blobs WHERE 0 AND"#),
    (290, "uploaders_out", r#"id = OLD.id AND NOT EXISTS (SELECT 1 FROM uploaders WHERE id = OLD.id); END"#, r#"id = OLD.id; END"#),
    (291, "pins_in", r#"bytes = bytes + 64 WHERE k = 'own'"#, r#"bytes = bytes + 64 WHERE 0"#),
    (292, "pins_in", r#"WHERE k = 'own' AND NOT EXISTS"#, r#"WHERE 0 AND NOT EXISTS"#),
    (293, "pins_in", r#"AND NOT EXISTS (SELECT 1 FROM uploaders WHERE id = NEW.blob)"#, r#""#),
    (294, "pins_in", r#"
               AND (SELECT COUNT(*) FROM (SELECT 1 FROM pins WHERE blob = NEW.blob LIMIT 2)) = 1;"#, r#";"#),
    (295, "pins_in", r#"DELETE FROM own_blobs WHERE id = NEW.blob"#, r#"DELETE FROM own_blobs WHERE 0"#),
    (296, "pins_in", r#"WHERE k = 'pins'"#, r#"WHERE 0"#),
    (297, "pins_in", r#"((SELECT COUNT(*) FROM (SELECT 1 FROM pins WHERE blob = NEW.blob LIMIT 2)) = 1) WHERE k = 'pins'"#, r#"1 WHERE k = 'pins'"#),
    (298, "pins_in", r#"WHERE NOT EXISTS (SELECT 1 FROM totals WHERE k = 'pin:' || NEW.lineage)"#, r#"WHERE 0"#),
    (299, "pins_in", r#"WHERE k = 'pin:' || NEW.lineage;"#, r#"WHERE 0;"#),
    (300, "pins_in", r#"((SELECT COUNT(*) FROM (SELECT 1 FROM pins WHERE blob = NEW.blob AND lineage = NEW.lineage LIMIT 2)) = 1)"#, r#"1"#),
    (301, "pins_out", r#"bytes = bytes - 64 WHERE k = 'own'"#, r#"bytes = bytes - 64 WHERE 0"#),
    (302, "pins_out", r#"WHERE k = 'own' AND NOT EXISTS"#, r#"WHERE 0 AND NOT EXISTS"#),
    (303, "pins_out", r#"AND NOT EXISTS (SELECT 1 FROM uploaders WHERE id = OLD.blob)"#, r#""#),
    (304, "pins_out", r#"AND NOT EXISTS (SELECT 1 FROM pins WHERE blob = OLD.blob);
           INSERT"#, r#";
           INSERT"#),
    (305, "pins_out", r#"size FROM blobs WHERE id = OLD.blob"#, r#"size FROM blobs WHERE 0"#),
    (306, "pins_out", r#"AND EXISTS (SELECT 1 FROM uploaders WHERE id = OLD.blob)"#, r#""#),
    (307, "pins_out", r#"AND NOT EXISTS (SELECT 1 FROM pins WHERE blob = OLD.blob);
           UPDATE"#, r#";
           UPDATE"#),
    (308, "pins_out", r#"WHERE k = 'pins'"#, r#"WHERE 0"#),
    (309, "pins_out", r#"(NOT EXISTS (SELECT 1 FROM pins WHERE blob = OLD.blob)) WHERE"#, r#"1 WHERE"#),
    (310, "pins_out", r#"
             WHERE k = 'pin:' || OLD.lineage;"#, r#"
             WHERE 0;"#),
    (311, "pins_out", r#"(NOT EXISTS (SELECT 1 FROM pins WHERE blob = OLD.blob AND lineage = OLD.lineage))"#, r#"1"#),
    (312, "pins_out", r#"AND items = 0; END"#, r#"AND 0; END"#),
    (313, "holders_in", r#"WHERE k = 's:' || hex(NEW.scope)"#, r#"WHERE 0"#),
    (314, "holders_in", r#"((SELECT COUNT(*) FROM (SELECT 1 FROM holders WHERE blob = NEW.blob AND scope = NEW.scope LIMIT 2)) = 1)
             WHERE k = 's:'"#, r#"1
             WHERE k = 's:'"#),
    (315, "holders_in", r#"WHERE k = 'gone:' || hex(NEW.scope) AND NEW.state = 0"#, r#"WHERE 0"#),
    (316, "holders_in", r#"AND NEW.state = 0"#, r#""#),
    (317, "holders_in", r#"((SELECT COUNT(*) FROM (SELECT 1 FROM holders WHERE blob = NEW.blob AND scope = NEW.scope LIMIT 2)) = 1)
             WHERE k = 'gone:'"#, r#"1
             WHERE k = 'gone:'"#),
    (318, "holders_in", r#"WHERE k = 'gone:' || hex(NEW.scope) AND NEW.state = 1"#, r#"WHERE 0"#),
    (319, "holders_in", r#"
             AND (SELECT COUNT(*) FROM (SELECT 1 FROM holders WHERE blob = NEW.blob AND scope = NEW.scope LIMIT 2)) = 2"#, r#""#),
    (320, "holders_in", r#"
             AND (SELECT COUNT(*) FROM (SELECT 1 FROM holders WHERE blob = NEW.blob AND scope = NEW.scope AND state = 1 LIMIT 2)) = 1"#, r#""#),
    (321, "holders_in", r#"WHERE k = 'people:' || hex(NEW.scope)"#, r#"WHERE 0"#),
    (322, "holders_in", r#"
             AND NOT EXISTS (SELECT 1 FROM totals WHERE k = 'who:' || hex(NEW.scope) || ':' || hex(NEW.who));"#, r#";"#),
    (323, "holders_in", r#"WHERE NOT EXISTS (SELECT 1 FROM totals WHERE k = 'who:' || hex(NEW.scope) || ':' || hex(NEW.who))"#, r#"WHERE 0"#),
    (324, "holders_in", r#"
             WHERE k = 'who:' || hex(NEW.scope) || ':' || hex(NEW.who); END"#, r#" WHERE 0; END"#),
    (325, "holders_out", r#"WHERE k = 's:' || hex(OLD.scope)"#, r#"WHERE 0"#),
    (326, "holders_out", r#"(NOT EXISTS (SELECT 1 FROM holders WHERE blob = OLD.blob AND scope = OLD.scope))
             WHERE k = 's:'"#, r#"1
             WHERE k = 's:'"#),
    (327, "holders_out", r#"WHERE k = 'gone:' || hex(OLD.scope) AND OLD.state = 0"#, r#"WHERE 0"#),
    (328, "holders_out", r#"AND OLD.state = 0"#, r#""#),
    (329, "holders_out", r#"(NOT EXISTS (SELECT 1 FROM holders WHERE blob = OLD.blob AND scope = OLD.scope))
             WHERE k = 'gone:'"#, r#"1
             WHERE k = 'gone:'"#),
    (330, "holders_out", r#"WHERE k = 'gone:' || hex(OLD.scope) AND OLD.state = 1"#, r#"WHERE 0"#),
    (331, "holders_out", r#"
             AND EXISTS (SELECT 1 FROM holders WHERE blob = OLD.blob AND scope = OLD.scope)"#, r#""#),
    (332, "holders_out", r#"
             AND NOT EXISTS (SELECT 1 FROM holders WHERE blob = OLD.blob AND scope = OLD.scope AND state = 1)"#, r#""#),
    (333, "holders_out", r#"
             WHERE k = 'who:' || hex(OLD.scope) || ':' || hex(OLD.who);"#, r#" WHERE 0;"#),
    (334, "holders_out", r#"WHERE k = 'people:' || hex(OLD.scope)"#, r#"WHERE 0"#),
    (335, "holders_out", r#"
             AND EXISTS (SELECT 1 FROM totals WHERE k = 'who:' || hex(OLD.scope) || ':' || hex(OLD.who) AND items = 0)"#, r#""#),
    (336, "holders_out", r#"hex(OLD.who) AND items = 0; END"#, r#"hex(OLD.who) AND 0; END"#),
    (337, "holders_marked", r#"WHERE k = 'gone:' || hex(NEW.scope)"#, r#"WHERE 0"#),
    (338, "holders_marked", r#"(NOT EXISTS (SELECT 1 FROM holders WHERE blob = NEW.blob AND scope = NEW.scope AND state = 1))"#, r#"1"#),
    (339, "holders_marked", r#"WHEN OLD.state = 1 AND NEW.state = 0"#, r#"WHEN 1"#),
    (340, "reservations_in", r#"WHERE k = 'reservations'"#, r#"WHERE 0"#),
    (341, "reservations_out", r#"WHERE k = 'reservations'"#, r#"WHERE 0"#),
    (342, "reservations_done", r#"WHERE upload = OLD.upload"#, r#"WHERE upload = OLD.upload AND scope != x''"#),
    (343, "uploads_in", r#"WHERE k = 'servers_res' AND NEW.scope != x''"#, r#"WHERE 0"#),
    (344, "uploads_in", r#" AND NEW.scope != x''"#, r#""#),
    (345, "uploads_in", r#"WHERE k = 'res:' || hex(NEW.scope)"#, r#"WHERE 0"#),
    (346, "uploads_in", r#"WHERE k = 'pins_res' AND NEW.pin_kind != ''"#, r#"WHERE 0"#),
    (347, "uploads_in", r#" AND NEW.pin_kind != ''"#, r#""#),
    (348, "uploads_out", r#"WHERE k = 'servers_res' AND OLD.scope != x''"#, r#"WHERE 0"#),
    (349, "uploads_out", r#" AND OLD.scope != x''"#, r#""#),
    (350, "uploads_out", r#"WHERE k = 'res:' || hex(OLD.scope)"#, r#"WHERE 0"#),
    (351, "uploads_out", r#"WHERE k = 'pins_res' AND OLD.pin_kind != ''"#, r#"WHERE 0"#),
    (352, "uploads_out", r#" AND OLD.pin_kind != ''"#, r#""#),
];

fn switched() -> Vec<(&'static str, String)> {
    let one = |(name, what): &(&'static str, &'static str)| {
        let mut what = what.to_string();
        for (n, at, from, to) in CUTS {
            if crate::mutant(*n) && at == name {
                assert!(what.contains(from), "{n}");
                what = what.replacen(from, to, 1);
            }
        }
        (*name, what)
    };
    SCHEMA.iter().map(one).collect()
}

/// Brings an index of any age to this version, in one commit or not at all.
pub(super) fn migrate(db: &mut Connection) -> Result<(), StoreErr> {
    if whole(db)? {
        return Ok(());
    }
    if crate::mutant(260) {
        for (_, what) in &switched() {
            let (kind, rest) = what.split_once(' ').unwrap_or((what.as_str(), ""));
            db.execute_batch(&format!("CREATE {kind} IF NOT EXISTS {rest}"))?;
        }
        db.execute_batch(WHOLE_SETS)?;
        mirror(db)?;
        recount(db)?;
        return Ok(());
    }
    let tx = db.transaction()?;
    // The CLI and the service may open an older index at the same moment.
    if !whole(&tx)? {
        for (name, what) in &switched() {
            let what = what.as_str();
            let (kind, rest) = what.split_once(' ').unwrap_or((what, ""));
            debug_assert!(rest.starts_with(name));
            tx.execute_batch(&format!("CREATE {kind} IF NOT EXISTS {rest}"))?;
        }
        tx.execute_batch(&whole_sets())?;
if !crate::mutant(261) {
        mirror(&tx)?;
}

if !crate::mutant(262) {
        recount(&tx)?;
}

    }
    tx.commit()?;
    Ok(())
}

/// Sets `own_blobs` right; changes nothing that is right already.
pub(super) fn mirror(db: &Connection) -> Result<(), StoreErr> {
    let off: bool = db.query_row(
        &format!(
            "SELECT EXISTS (SELECT * FROM ({LOOSE} EXCEPT SELECT id, upload_day, last_read_day, uploaded_at, size FROM own_blobs))
               OR EXISTS (SELECT * FROM (SELECT id, upload_day, last_read_day, uploaded_at, size FROM own_blobs EXCEPT {LOOSE}))"
        ),
        [],
        |r| r.get(0),
    )?;
    if off {
        db.execute_batch(&format!(
            "DELETE FROM own_blobs; INSERT INTO own_blobs(id, upload_day, last_read_day, uploaded_at, size) {LOOSE};"
        ))?;
    }
    Ok(())
}

/// Sets every total to the sum of its rows: how many were off.
pub(super) fn recount(db: &Connection) -> Result<usize, StoreErr> {
    let set = db.execute(
        &format!(
            "INSERT INTO totals(k, bytes, items) SELECT k, bytes, items FROM ({SUMS}) WHERE true
             ON CONFLICT(k) DO UPDATE SET bytes = excluded.bytes, items = excluded.items
               WHERE totals.bytes != excluded.bytes OR totals.items != excluded.items"
        ),
        [],
    )?;
    Ok(set + db.execute(&format!("DELETE FROM totals WHERE k NOT IN (SELECT k FROM ({SUMS}))"), [])?)
}

#[cfg(test)]
type Rows = Vec<(String, i64, i64)>;

/// The totals beside the sums they stand for, for the tests: (k, bytes, items) of each.
#[cfg(test)]
pub(super) fn both(db: &Connection) -> (Rows, Rows) {
    let read = |sql: &str| {
        let mut q = db.prepare(sql).unwrap();
        let rows = q.query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?))).unwrap();
        rows.collect::<Result<Vec<_>, _>>().unwrap()
    };
    (read("SELECT k, bytes, items FROM totals ORDER BY k"), read(&format!("SELECT k, bytes, items FROM ({SUMS}) ORDER BY k")))
}

#[cfg(test)]
mod tests {
    use std::path::Path;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicU64, Ordering};

    use rusqlite::types::Value;

    use super::*;
    use crate::it::pool_base::{old_program, put_016};
    use crate::it::test_root;

    /// Everything in the index: what it is made of, and every row.
    fn all_of(db: &Connection) -> Vec<String> {
        let read = |sql: &str| -> Vec<String> {
            let mut q = db.prepare(sql).unwrap();
            let n = q.column_count();
            let rows = q.query_map([], |r| Ok(format!("{:?}", (0..n).map(|i| r.get(i)).collect::<Result<Vec<Value>, _>>()?))).unwrap();
            rows.collect::<Result<_, _>>().unwrap()
        };
        let mut out = read("SELECT type, name, sql FROM sqlite_master ORDER BY type, name");
        let mut q = db.prepare("SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%' ORDER BY name").unwrap();
        let tables: Vec<String> = q.query_map([], |r| r.get(0)).unwrap().collect::<Result<_, _>>().unwrap();
        for table in tables {
            out.push(table.clone());
            out.extend(read(&format!("SELECT * FROM {table}")));
        }
        out
    }

    fn open(file: &Path) -> Connection {
        let mut db = Connection::open(file).unwrap();
        db.set_transaction_behavior(rusqlite::TransactionBehavior::Immediate);
        db
    }

    /// Stopped after any number of steps, an index is the old one in every row, and the next
    /// open finishes it as if nothing had been; once more changes nothing.
    #[test]
    fn a_migration_stopped_anywhere_changed_nothing() {
        let root = test_root("stopped");
        std::fs::create_dir_all(&root).unwrap();
        {
            let c = old_program(&root);
            for n in 1..6 {
                put_016(&c, &root, n, 100 * n, &[5, 6][..1 + (n % 2) as usize]);
            }
            c.execute_batch(
                "DELETE FROM uploaders WHERE id = (SELECT id FROM blobs ORDER BY id LIMIT 1);
                 INSERT INTO reservations VALUES(x'0a', x'0b', x'05', 164, 1, 100, x'00', 5, 5);
                 UPDATE totals SET bytes = 7 WHERE k = 'blobs';",
            )
            .unwrap();
        }
        let old = root.join("index.sqlite");
        let before = all_of(&open(&old));
        // On a copy: whether it got through, in how many steps, and the file.
        let migrated = |stop: u64| {
            let file = root.join(format!("copy-{stop}"));
            std::fs::copy(&old, &file).unwrap();
            let steps = Arc::new(AtomicU64::new(0));
            let seen = steps.clone();
            let mut db = open(&file);
            db.progress_handler(1, Some(move || seen.fetch_add(1, Ordering::Relaxed) + 1 == stop)).unwrap();
            let done = migrate(&mut db).is_ok();
            (done, steps.load(Ordering::Relaxed), file)
        };
        let (done, steps, file) = migrated(0);
        let after = all_of(&open(&file));
        assert!(done && steps > 200 && after != before, "{steps}");
        // The last steps are the commit: stopped in there it may be told as failed and be done.
        for i in 0..40 {
            let (done, _, file) = migrated(1 + (steps - 20) * i / 39);
            let mut db = open(&file);
            assert!(!done && all_of(&db) == before, "stopped at {i} of 40");
            for _ in 0..2 {
                migrate(&mut db).unwrap();
                assert!(all_of(&db) == after, "finished after {i} of 40");
            }
        }
    }

    /// A disk that is full at any point of the migration: the old index in every row, and the next
    /// open with room finishes it.
    #[test]
    fn a_full_disk_stops_a_migration_and_changes_nothing() {
        let root = test_root("fulldisk");
        std::fs::create_dir_all(&root).unwrap();
        {
            let c = old_program(&root);
            for n in 1..60 {
                put_016(&c, &root, n, 100 * n, &[5, 6][..1 + (n % 2) as usize]);
            }
        }
        let old = root.join("index.sqlite");
        let before = all_of(&open(&old));
        let (mut stopped, mut through) = (0, 0);
        for more in 0..200i64 {
            let file = root.join(format!("full-{more}"));
            std::fs::copy(&old, &file).unwrap();
            let mut db = open(&file);
            let pages: i64 = db.query_row("PRAGMA page_count", [], |r| r.get(0)).unwrap();
            db.query_row(&format!("PRAGMA max_page_count = {}", pages + more), [], |r| r.get::<_, i64>(0)).unwrap();
            let done = migrate(&mut db);
            drop(db);
            let mut db = open(&file);
            if done.is_ok() {
                assert!(whole(&db).unwrap());
                through += 1;
                break;
            }
            assert_eq!(done, Err(StoreErr::Io(std::io::ErrorKind::StorageFull)), "and the operator reads why");
            assert!(all_of(&db) == before, "{more} pages free");
            migrate(&mut db).unwrap();
            assert!(whole(&db).unwrap());
            stopped += 1;
        }
        assert!(stopped > 5 && through == 1, "{stopped} {through}");
    }
}
