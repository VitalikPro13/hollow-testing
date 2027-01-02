//! What servers keep on the box: their scopes, the holders in them, and the pins of the
//! owner's backup. A blob's file stays while it has an uploader, a holder or a pin.

use rusqlite::{Connection, OptionalExtension, params};

use super::{
    Budget, Dest, EVICT_STEP, Kind, Pin, Store, StoreErr, UPLOADER_COST, arr, charge, day_of, delete_reservation, holds_personally, kv_put,
};
use crate::blobfmt::BlobId;
use crate::node::pool_wire::{ERASE_PER_DAY, ERASE_PER_DAY_PERCENT};

/// Servers one box gives space to, at most.
pub const MAX_SCOPES: u64 = 64;
/// How long the box can say why something is gone.
pub const GONE_DAYS: u64 = 90;
/// The pin of a backup piece no list names yet, and how long it waits for one.
pub const WAITING_PIN: &str = "backup_wait";
pub const WAITING_PIN_S: u64 = 30 * super::DAY;
/// Rows without files one hold of the store lock removes at most.
const ROW_STEP: usize = 1024;

/// The totals every scope has for as long as it stands.
const TOTALS: [&str; 10] = ["s", "gone", "people", "res", "slots", "told", "seen", "marks", "erases", "voids"];

/// Rows of one kind that stand outside a server's space, at most: why a file is gone (the
/// oldest word goes first) and who was seen here (nobody new is noted). Whoever holds a change
/// key can invent any number of people.
pub(crate) const MAX_ROWS: u64 = 1_000_000;
/// People of one server who begin their day here, under one lock and in all: each costs rows
/// until tomorrow. By lock, so that the people somebody invents under one keep nobody out after
/// the next.
pub(crate) const PEOPLE_PER_DAY: [u64; 2] = [20_000, 200_000];

const EVICTED: i64 = 0;
const DELETED: i64 = 1;
/// `gone.why` of what staff had erased.
pub(crate) const REMOVED: i64 = 2;

/// A server's place on the box as its owner asked for it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ScopeRow {
    pub server: String,
    /// The SERVER owner's master id, and the roster beside it.
    pub owner: String,
    pub roster: String,
    pub bytes: u64,
    /// 0 = no limit but the space.
    pub max_file: u64,
    /// 0 = until the space is needed.
    pub keep_days: u64,
    pub created: u64,
}

/// Where a file belongs: a slot of a server, held for one person.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Seat {
    pub scope: [u8; 32],
    pub slot: [u8; 16],
    pub who: [u8; 16],
}

/// What the box has of one blob in one place.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum At {
    Here,
    /// Of `size` ciphertext bytes, `have` stand in parts that are whole and checked.
    Uploading { upload: [u8; 16], have: u64, size: u64 },
    Evicted,
    Deleted,
    Removed,
    Nothing,
}

/// The numbers of one scope.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ScopeNumbers {
    pub bytes: u64,
    pub max_file: u64,
    pub keep_days: u64,
    pub created: u64,
    pub used: u64,
    /// The part of `used` whose authors deleted the posts.
    pub deleted: u64,
    pub reserved: u64,
    pub writers: u64,
    /// Files' bytes taken in and sent out today.
    pub taken: u64,
    pub sent: u64,
    /// Nothing but what is in flight stands in the way of an upload.
    pub accepting: bool,
}

/// What a clearing took away.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Took {
    pub files: u64,
    pub bytes: u64,
}

/// One holder on its way out.
struct Leaving {
    blob: BlobId,
    slot: Vec<u8>,
    who: Vec<u8>,
    live: bool,
    files: u64,
}

fn key(kind: &str, scope: &[u8; 32]) -> String {
    format!("{kind}:{}", hex::encode_upper(scope))
}

/// A total of a scope, read in the caller's transaction: bytes and rows, zero where it is missing.
pub(crate) fn scope_total(db: &Connection, kind: &str, scope: &[u8; 32]) -> Result<(u64, u64), StoreErr> {
    let sql = "SELECT bytes, items FROM totals WHERE k = ?1";
    let row = db.query_row(sql, [key(kind, scope)], |r| Ok((r.get::<_, i64>(0)?, r.get::<_, i64>(1)?))).optional()?;
    Ok(row.map_or((0, 0), |(bytes, items)| (bytes.max(0) as u64, items.max(0) as u64)))
}

/// The people who began their day in a scope are counted anew.
pub(crate) fn forget_people(db: &Connection, scope: &[u8; 32]) -> Result<(), StoreErr> {
    let all = traffic("w", scope);
    db.execute("DELETE FROM usage WHERE key = ?1 OR (key > ?1 || ':' AND key < ?1 || ';')", [all])?;
    Ok(())
}

fn traffic(way: &str, scope: &[u8; 32]) -> String {
    format!("{way}:{}", hex::encode(scope))
}

impl Store {
    /// The most the owner's backup may hold. Nothing until this is said.
    pub fn set_backup(&mut self, bytes: u64) {
        self.backup = bytes;
    }

    /// Whether a scope takes and serves; one that is being removed is gone for everybody.
    pub fn has_scope(&self, h: &[u8; 32]) -> Result<bool, StoreErr> {
        Ok(self.of_scope::<i64>(h, "1")?.is_some())
    }

    /// The server's id.
    pub fn server_of(&self, h: &[u8; 32]) -> Result<Option<String>, StoreErr> {
        self.of_scope(h, "server")
    }

    /// The largest file a scope takes; 0 = no limit of its own.
    pub fn max_file(&self, h: &[u8; 32]) -> Result<u64, StoreErr> {
        Ok(self.of_scope::<i64>(h, "max_file")?.ok_or(StoreErr::NoScope)? as u64)
    }

    /// One thing about a scope. What requests need comes this way and not with the whole row,
    /// whose roster is up to 256 KiB.
    fn of_scope<T: rusqlite::types::FromSql>(&self, h: &[u8; 32], what: &str) -> Result<Option<T>, StoreErr> {
        let sql = format!("SELECT {what} FROM scopes WHERE h = ?1 AND closing = 0");
        Ok(self.db.query_row(&sql, [h.as_slice()], |r| r.get(0)).optional()?)
    }

    /// When this scope was made: what tells one from the next of the same server.
    pub fn created(&self, h: &[u8; 32]) -> Result<Option<u64>, StoreErr> {
        Ok(self.of_scope::<i64>(h, "created")?.map(|n| n as u64))
    }

    /// The scopes that take and serve.
    pub fn scopes(&self) -> Result<Vec<[u8; 32]>, StoreErr> {
        let mut q = self.db.prepare("SELECT h FROM scopes WHERE closing = 0 ORDER BY h")?;
        let rows: Vec<Vec<u8>> = q.query_map([], |r| r.get(0))?.collect::<Result<_, _>>()?;
        rows.into_iter().map(arr).collect()
    }

    /// Those that are on their way out.
    pub(crate) fn closing(&self) -> Result<Vec<[u8; 32]>, StoreErr> {
        let mut q = self.db.prepare("SELECT h FROM scopes WHERE closing = 1")?;
        let rows: Vec<Vec<u8>> = q.query_map([], |r| r.get(0))?.collect::<Result<_, _>>()?;
        rows.into_iter().map(arr).collect()
    }

    /// Writes an authority without an owner and, in the same commit, ends the space of every
    /// server ([`Store::close_scope`]): how many there were. The program may be running.
    pub(crate) fn give_away(&self, authority: &[u8]) -> Result<u64, StoreErr> {
        let tx = self.db.unchecked_transaction()?;
        kv_put(&tx, "authority", authority)?;
        let ended = tx.execute("UPDATE scopes SET closing = 1 WHERE closing = 0", [])?;
        tx.commit()?;
        Ok(ended as u64)
    }

    /// The index itself, for what the server authority keeps there (`links`, `orders`, `marks`).
    pub(crate) fn index(&self) -> &Connection {
        &self.db
    }

    /// One commit of the server authority's.
    pub(crate) fn change<T>(&mut self, f: impl FnOnce(&Connection) -> Result<T, StoreErr>) -> Result<T, StoreErr> {
        let tx = self.db.transaction()?;
        let out = f(&tx)?;
        tx.commit()?;
        Ok(out)
    }

    /// A whole scope, its roster included.
    pub fn scope(&self, h: &[u8; 32]) -> Result<Option<ScopeRow>, StoreErr> {
        Ok(self
            .db
            .query_row(
                "SELECT server, owner, roster, bytes, max_file, keep_days, created FROM scopes WHERE h = ?1 AND closing = 0",
                [h.as_slice()],
                |r| {
                    Ok(ScopeRow {
                        server: r.get(0)?,
                        owner: r.get(1)?,
                        roster: r.get(2)?,
                        bytes: r.get::<_, i64>(3)? as u64,
                        max_file: r.get::<_, i64>(4)? as u64,
                        keep_days: r.get::<_, i64>(5)? as u64,
                        created: r.get::<_, i64>(6)? as u64,
                    })
                },
            )
            .optional()?)
    }

    pub(super) fn scope_space(&self, h: &[u8; 32]) -> Result<u64, StoreErr> {
        Ok(self.of_scope::<i64>(h, "bytes")?.ok_or(StoreErr::NoScope)? as u64)
    }

    /// What the servers take away from the box's own space: what each was given, or what it
    /// holds while that is more (its space was made smaller, or it is being removed).
    fn given(&self, except: Option<&[u8; 32]>) -> Result<u64, StoreErr> {
        let except = except.map(|h| h.to_vec()).unwrap_or_default();
        let n: i64 = self.db.query_row(
            "SELECT COALESCE(SUM(MAX(CASE closing WHEN 0 THEN c.bytes ELSE 0 END,
               COALESCE((SELECT bytes FROM totals WHERE k = 's:' || hex(c.h)), 0)
               + COALESCE((SELECT bytes FROM totals WHERE k = 'res:' || hex(c.h)), 0))), 0) FROM scopes c WHERE c.h != ?1",
            [except],
            |r| r.get(0),
        )?;
        Ok(n.max(0) as u64)
    }

    /// The box's own space: the quota without what servers were given.
    pub fn space(&self) -> Result<u64, StoreErr> {
        Ok(self.quota()?.saturating_sub(self.given(None)?))
    }

    /// Servers were given what the owner's files and pins take: the operator lowered the quota,
    /// or 0.16, which knows no servers, filled it. What a server was promised and does not use
    /// is no reason to take a file away, so the owner's space takes nothing new then and evicts
    /// nothing. Without servers 0.16's rule stands: the oldest files make room.
    pub fn overgiven(&self) -> Result<bool, StoreErr> {
        let given = self.given(None)?;
        let (used, reserved) = self.used_reserved()?;
        Ok(given > 0 && used.saturating_add(reserved) > self.quota()?.saturating_sub(given))
    }

    /// The most a backup may hold, in files and in flight.
    pub fn backup_share(&self) -> Result<u64, StoreErr> {
        Ok(self.backup.min(self.space()?))
    }

    /// What one scope may be given: what the other scopes, the owner's own files and the
    /// backup's share leave. So no scope ever costs the owner a file.
    pub fn free_for(&self, h: Option<&[u8; 32]>) -> Result<u64, StoreErr> {
        let room = self.quota()?.saturating_sub(self.given(h)?);
        let (own, reserved) = self.used_reserved()?;
        let pinned = self.total("pins")?.0.saturating_add(self.total("pins_res")?.0);
        let files = own.saturating_add(reserved).saturating_sub(pinned);
        Ok(room.saturating_sub(files.saturating_add(self.backup.max(pinned))))
    }

    /// Makes a scope, or changes one: its date of birth, and whether it is new. Only free
    /// space is given and nothing is evicted for it; a smaller scope is always taken, and
    /// [`Store::shrink_step`] then brings it down to size. Not while one of this name is
    /// being removed ([`Store::close_step`]).
    pub fn put_scope(&mut self, h: &[u8; 32], row: &ScopeRow) -> Result<(u64, bool), StoreErr> {
        self.put_scope_with(h, row, |_| Ok(()))
    }

    /// [`Store::put_scope`] with what the server authority writes beside it, in one commit: a
    /// scope never stands with the owner or the links of another moment.
    pub(crate) fn put_scope_with(
        &mut self,
        h: &[u8; 32],
        row: &ScopeRow,
        also: impl FnOnce(&Connection) -> Result<(), StoreErr>,
    ) -> Result<(u64, bool), StoreErr> {
        let old = self.scope(h)?;
        if old.is_none() {
            let (n, closing): (i64, bool) = self.db.query_row(
                "SELECT COUNT(*), EXISTS (SELECT 1 FROM scopes WHERE h = ?1) FROM scopes",
                [h.as_slice()],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )?;
            if closing || n as u64 >= MAX_SCOPES {
                return Err(StoreErr::NoRoom);
            }
        }
        if old.as_ref().is_none_or(|o| row.bytes > o.bytes) && row.bytes > self.free_for(Some(h))? {
            return Err(StoreErr::NoRoom);
        }
        let created = old.as_ref().map_or(row.created, |o| o.created);
        let tx = self.db.transaction()?;
        tx.execute(
            "INSERT INTO scopes(h, server, owner, bytes, keep_days, max_file, created, first_seen, roster)
             VALUES(?1, ?2, ?3, ?4, ?5, ?6, ?7, ?7, ?8)
             ON CONFLICT(h) DO UPDATE SET owner = excluded.owner, bytes = excluded.bytes, keep_days = excluded.keep_days,
               max_file = excluded.max_file, roster = excluded.roster",
            params![
                h.as_slice(),
                row.server,
                row.owner,
                row.bytes as i64,
                row.keep_days as i64,
                row.max_file as i64,
                created as i64,
                row.roster
            ],
        )?;
        for kind in TOTALS {
            tx.execute("INSERT INTO totals(k, bytes, items) VALUES(?1, 0, 0) ON CONFLICT(k) DO NOTHING", [key(kind, h)])?;
        }
        also(&tx)?;
        tx.commit()?;
        Ok((created, old.is_none()))
    }

    /// One step of bringing a scope down to the space it has; `true` = there is more to do.
    pub fn shrink_step(&mut self, h: &[u8; 32], now: u64) -> Result<bool, StoreErr> {
        let space = self.scope_space(h)?;
        let over = self.in_scope(h)?.0.saturating_sub(space);
        Ok(over > 0 && self.evict_scope(h, over, None, now)?.0 > 0)
    }

    /// Takes a scope off the box: from now on nobody finds it, and [`Store::close_step`]
    /// removes what it holds. What it held, or `None` when there is none.
    pub fn close_scope(&mut self, h: &[u8; 32]) -> Result<Option<Took>, StoreErr> {
        if !self.has_scope(h)? {
            return Ok(None);
        }
        let (bytes, files) = self.total(&key("s", h))?;
        self.db.execute("UPDATE scopes SET closing = 1 WHERE h = ?1", [h.as_slice()])?;
        Ok(Some(Took { files, bytes }))
    }

    /// One step of removing a closed scope; `true` = there is more to do.
    pub fn close_step(&mut self, h: &[u8; 32]) -> Result<bool, StoreErr> {
        let closing: bool =
            self.db.query_row("SELECT EXISTS (SELECT 1 FROM scopes WHERE h = ?1 AND closing = 1)", [h.as_slice()], |r| r.get(0))?;
        if !closing {
            return Ok(false);
        }
        let uploads = self.uploads("SELECT upload FROM uploads_for WHERE scope = ?1 LIMIT 64", params![h.as_slice()])?;
        if !uploads.is_empty() {
            for u in &uploads {
                self.release(u)?;
            }
            return Ok(true);
        }
        if self.let_go(h, "state >= 0", i64::MAX, None, None)?.files > 0 {
            return Ok(true);
        }
        for (table, scope, pk) in
            [
                ("gone", "scope", "slot, blob, who"),
                ("seen", "scope", "who"),
                ("marks", "scope", "slot"),
                ("order_slots", "scope", "slot, sort, at, id, number"),
                ("orders", "scope", "number"),
                ("fallen", "scope", "ln, change_key"),
                ("links", "h", "n"),
            ]
        {
            let n = self.db.execute(
                &format!(
                    "DELETE FROM {table} WHERE {scope} = ?1 AND ({pk}) IN (SELECT {pk} FROM {table} WHERE {scope} = ?1 LIMIT {ROW_STEP})"
                ),
                [h.as_slice()],
            )?;
            if n > 0 {
                return Ok(true);
            }
        }
        let tx = self.db.transaction()?;
        for kind in TOTALS {
            tx.execute("DELETE FROM totals WHERE k = ?1", [key(kind, h)])?;
        }
        tx.execute("DELETE FROM scopes WHERE h = ?1", [h.as_slice()])?;
        tx.commit()?;
        Ok(false)
    }

    /// Bytes stored and in flight in one scope.
    pub(super) fn in_scope(&self, h: &[u8; 32]) -> Result<(u64, u64), StoreErr> {
        Ok((self.total(&key("s", h))?.0, self.total(&key("res", h))?.0))
    }

    /// What `blob` costs a scope already; 0 = it is not in there.
    fn costs_scope(&self, h: &[u8; 32], blob: &BlobId) -> Result<u64, StoreErr> {
        let (n, files): (i64, i64) = self.db.query_row(
            "SELECT COUNT(*), COALESCE(MAX(files), 0) FROM holders WHERE blob = ?1 AND scope = ?2",
            params![blob.0.as_slice(), h.as_slice()],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )?;
        Ok(if n == 0 { 0 } else { files as u64 + n as u64 * UPLOADER_COST })
    }

    /// What `dest` pays for a blob with `files` bytes of files, in its own space.
    pub(super) fn price(&self, dest: &Dest, blob: &BlobId, files: u64) -> Result<u64, StoreErr> {
        let there = match dest {
            Dest::Own | Dest::Pin(_) => holds_personally(&self.db, blob)?,
            Dest::Server(seat) => self.costs_scope(&seat.scope, blob)? > 0,
        };
        Ok(if there { UPLOADER_COST } else { files.saturating_add(UPLOADER_COST) })
    }

    /// How much `dest` must evict in its own space before `bytes` more fit there. Refused,
    /// before anything is evicted, when that cannot be enough: uploads in flight, pins and the
    /// blob `keep` stay, and no space ever takes from another.
    pub(super) fn short_by(&self, dest: &Dest, bytes: u64, keep: Option<&BlobId>) -> Result<u64, StoreErr> {
        if let Dest::Server(seat) = dest {
            let space = self.scope_space(&seat.scope)?;
            let (used, reserved) = self.in_scope(&seat.scope)?;
            let kept = keep.map_or(Ok(0), |id| self.costs_scope(&seat.scope, id))?;
            let least = reserved.saturating_add(kept).saturating_add(bytes);
            // The second half is only ever short after the operator lowered the quota under
            // what was given: nothing new until it fits again.
            let others = self.total("own")?.0 + self.total("reservations")?.0.saturating_sub(reserved) + self.held_by_scopes(Some(&seat.scope))?;
            if least > space || others.saturating_add(used.saturating_add(reserved).saturating_add(bytes).min(space)) > self.quota()? {
                return Err(StoreErr::NoRoom);
            }
            return Ok(used.saturating_add(reserved).saturating_add(bytes).saturating_sub(space));
        }
        if self.overgiven()? {
            return Err(StoreErr::NoRoom);
        }
        let space = self.space()?;
        let (used, reserved) = self.used_reserved()?;
        let kept = match keep {
            Some(id) => self.loose_size(id)?,
            None => 0,
        };
        let stays = used.saturating_sub(self.total("own_loose")?.0).saturating_add(kept);
        if reserved.saturating_add(stays).saturating_add(bytes) > space {
            return Err(StoreErr::NoRoom);
        }
        Ok(used.saturating_add(reserved).saturating_add(bytes).saturating_sub(space))
    }

    /// Bytes stored in every scope, or in all but one.
    fn held_by_scopes(&self, except: Option<&[u8; 32]>) -> Result<u64, StoreErr> {
        let except = except.map(|h| h.to_vec()).unwrap_or_default();
        let n: i64 = self.db.query_row(
            "SELECT COALESCE(SUM((SELECT bytes FROM totals WHERE k = 's:' || hex(c.h))), 0) FROM scopes c WHERE c.h != ?1",
            [except],
            |r| r.get(0),
        )?;
        Ok(n.max(0) as u64)
    }

    fn loose_size(&self, id: &BlobId) -> Result<u64, StoreErr> {
        let n: Option<i64> =
            self.db.query_row("SELECT size FROM own_blobs WHERE id = ?1", [id.0.as_slice()], |r| r.get(0)).optional()?;
        Ok(n.unwrap_or(0) as u64)
    }

    /// The backup's share, judged before anything is evicted: all pins together, and the
    /// devices of one lineage at most half of it.
    pub(super) fn within_backup(&self, pin: &Pin, blob: &BlobId, files: u64, in_flight: bool) -> Result<(), StoreErr> {
        let (pinned, by_mine): (bool, bool) = self.db.query_row(
            "SELECT EXISTS (SELECT 1 FROM pins WHERE blob = ?1), EXISTS (SELECT 1 FROM pins WHERE blob = ?1 AND lineage = ?2)",
            params![blob.0.as_slice(), pin.lineage],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )?;
        // An upload holds its files' space until it ends, whoever pinned the blob already.
        let cost = |there: bool| if there && !in_flight { UPLOADER_COST } else { files.saturating_add(UPLOADER_COST) };
        let share = self.backup_share()?;
        let all = self.total("pins")?.0.saturating_add(self.total("pins_res")?.0);
        // A lineage without a pin has no total.
        let mine: i64 = self.db.query_row(
            "SELECT COALESCE((SELECT bytes FROM totals WHERE k = 'pin:' || ?1), 0)
               + COALESCE((SELECT SUM(bytes) FROM uploads_for WHERE pin_kind != '' AND lineage = ?1), 0)",
            [&pin.lineage],
            |r| r.get(0),
        )?;
        let over = all.saturating_add(cost(pinned)) > share || (mine.max(0) as u64).saturating_add(cost(by_mine)) > share / 2;
        if over { Err(StoreErr::BackupFull) } else { Ok(()) }
    }

    /// Whether a file may come to this place: refused where staff removed the post, and where
    /// this person deleted it. Somebody else's deletion is no reason, or a stranger to the post
    /// could keep its author's file away.
    pub fn may_hold(&self, seat: &Seat, blob: &BlobId) -> Result<(), StoreErr> {
        self.scope_space(&seat.scope)?;
        if self.removed(&seat.scope, &seat.slot)? {
            return Err(StoreErr::Removed);
        }
        if self.own_word(seat, blob)? == Some(DELETED) { Err(StoreErr::Deleted) } else { Ok(()) }
    }

    /// Staff removed the post of this slot. While letters of a false key are still on their way
    /// out, a slot that any letter names is neither closed nor open: the mark may be theirs, and
    /// so may be that there is none.
    fn removed(&self, scope: &[u8; 32], slot: &[u8; 16]) -> Result<bool, StoreErr> {
        let sql = "SELECT EXISTS (SELECT 1 FROM marks WHERE scope = ?1 AND slot = ?2),
                     EXISTS (SELECT 1 FROM fallen WHERE scope = ?1) AND EXISTS (SELECT 1 FROM order_slots WHERE scope = ?1 AND slot = ?2)";
        let (marked, unsettled) = self.db.query_row(sql, params![scope.as_slice(), slot.as_slice()], |r| Ok((r.get(0)?, r.get(1)?)))?;
        if unsettled { Err(StoreErr::Unsettled) } else { Ok(marked) }
    }

    /// Whether letters of a false key wait to be taken away.
    fn falling(&self, scope: &[u8; 32]) -> Result<bool, StoreErr> {
        Ok(self.db.query_row("SELECT EXISTS (SELECT 1 FROM fallen WHERE scope = ?1)", [scope.as_slice()], |r| r.get(0))?)
    }

    /// Why this person's file is not in this place any more.
    fn own_word(&self, seat: &Seat, blob: &BlobId) -> Result<Option<i64>, StoreErr> {
        let at = params![blob.0.as_slice(), seat.scope.as_slice(), seat.slot.as_slice(), seat.who.as_slice()];
        let dead: bool = self.db.query_row(
            "SELECT EXISTS (SELECT 1 FROM holders WHERE blob = ?1 AND scope = ?2 AND slot = ?3 AND who = ?4 AND state = 0)",
            at,
            |r| r.get(0),
        )?;
        if dead {
            return Ok(Some(DELETED));
        }
        let why = "SELECT why FROM gone WHERE blob = ?1 AND scope = ?2 AND slot = ?3 AND who = ?4";
        Ok(self.db.query_row(why, at, |r| r.get(0)).optional()?)
    }

    /// What the box has of `blob` in this place. With `who`, a reason is told only where it is
    /// that person's own file that went: to its author, somebody else's copy that came and
    /// went says nothing.
    pub fn at_place(&self, scope: &[u8; 32], slot: &[u8; 16], blob: &BlobId, who: Option<&[u8; 16]>) -> Result<At, StoreErr> {
        let (b, s, p) = (blob.0.as_slice(), scope.as_slice(), slot.as_slice());
        if self.removed(scope, slot)? {
            return Ok(At::Removed);
        }
        let held = |state: i64| -> Result<bool, StoreErr> {
            let sql = "SELECT EXISTS (SELECT 1 FROM holders WHERE blob = ?1 AND scope = ?2 AND slot = ?3 AND state = ?4)";
            Ok(self.db.query_row(sql, params![b, s, p, state], |r| r.get(0))?)
        };
        if held(1)? {
            return Ok(At::Here);
        }
        let uploads = self.uploads(
            "SELECT f.upload FROM uploads_for f JOIN reservations r ON r.upload = f.upload
             WHERE f.scope = ?1 AND f.slot = ?2 AND r.blob_id = ?3 LIMIT 8",
            params![s, p, b],
        )?;
        let mut best: Option<(u64, u64, [u8; 16])> = None;
        for upload in uploads {
            let Some(r) = self.reservation(&upload)? else { continue };
            let part = |i: usize| crate::http::PART_SIZE.min(r.total.saturating_sub(i as u64 * crate::http::PART_SIZE));
            let have: u64 = match r.kind {
                Kind::Single => 0,
                Kind::Multipart => r.parts.iter().enumerate().filter(|(_, p)| **p == 1).map(|(i, _)| part(i)).sum(),
            };
            best = best.max(Some((have, r.total, upload)));
        }
        if let Some((have, size, upload)) = best {
            return Ok(At::Uploading { upload, have, size });
        }
        let why = match who {
            Some(who) => self.own_word(&Seat { scope: *scope, slot: *slot, who: *who }, blob)?,
            None if held(0)? => Some(DELETED),
            None => self.db.query_row(
                "SELECT MIN(why) FROM gone WHERE scope = ?1 AND slot = ?2 AND blob = ?3",
                params![s, p, b],
                |r| r.get::<_, Option<i64>>(0),
            )?,
        };
        Ok(went(why))
    }

    /// The author deleted the post, or (without `who`) the box owner's app saw that its author
    /// did: nobody gets the file any more, it is the first to go when space is needed, and an
    /// upload of it that still runs ends. What stands in the place for the asker afterwards;
    /// [`At::Deleted`] = done, also when it was before.
    pub fn mark_deleted(
        &mut self,
        scope: &[u8; 32],
        slot: &[u8; 16],
        blob: &BlobId,
        who: Option<&[u8; 16]>,
        now: u64,
    ) -> Result<At, StoreErr> {
        let (b, s, p) = (blob.0.as_slice(), scope.as_slice(), slot.as_slice());
        let (any, w) = (who.is_none(), who.map(|w| w.to_vec()).unwrap_or_default());
        let tx = self.db.transaction()?;
        let marked = tx.execute(
            "UPDATE holders SET state = 0 WHERE blob = ?1 AND scope = ?2 AND slot = ?3 AND state = 1 AND (?4 OR who = ?5)",
            params![b, s, p, any, w],
        )?;
        let running: Vec<(Vec<u8>, Vec<u8>)> = {
            let mut q = tx.prepare(
                "SELECT f.upload, f.who FROM uploads_for f JOIN reservations r ON r.upload = f.upload
                 WHERE f.scope = ?1 AND f.slot = ?2 AND r.blob_id = ?3 AND (?4 OR f.who = ?5)",
            )?;
            q.query_map(params![s, p, b, any, w], |r| Ok((r.get(0)?, r.get(1)?)))?.collect::<Result<_, _>>()?
        };
        let mut ended = Vec::new();
        for (upload, who) in running {
            let upload = arr(upload)?;
            delete_reservation(&tx, &upload)?;
            say_gone(&tx, scope, slot, blob, &who, now, DELETED)?;
            ended.push(upload);
        }
        tx.commit()?;
        for u in &ended {
            self.remove_tmp(u)?;
        }
        match who {
            _ if marked + ended.len() > 0 => Ok(At::Deleted),
            None => self.at_place(scope, slot, blob, None),
            Some(who) => match self.own_word(&Seat { scope: *scope, slot: *slot, who: *who }, blob)? {
                None if self.removed(scope, slot)? => Ok(At::Removed),
                why => Ok(went(why)),
            },
        }
    }

    /// Closes a place for this person's file before the file is there: the mark came while its
    /// upload still waited for its turn.
    pub fn close_place(&mut self, seat: &Seat, blob: &BlobId, now: u64) -> Result<(), StoreErr> {
        say_gone(&self.db, &seat.scope, &seat.slot, blob, &seat.who, now, DELETED)
    }

    /// Evicts inside one scope until `short` bytes are free there, at most [`EVICT_STEP`]
    /// entries in one commit: what its author deleted first, then the oldest. How many went,
    /// and the bytes that came free in the scope.
    pub(super) fn evict_scope(&mut self, h: &[u8; 32], short: u64, keep: Option<&BlobId>, now: u64) -> Result<(u64, u64), StoreErr> {
        let went = self.let_go(h, "state >= 0", i64::MAX, Some((short, keep)), Some(now))?;
        Ok((went.files, went.bytes))
    }

    /// One step of `POST /s/<h>/clear`: removes what authors deleted. Nothing = done.
    pub fn clear_step(&mut self, h: &[u8; 32], now: u64) -> Result<Took, StoreErr> {
        self.let_go(h, "state = 0", i64::MAX, None, Some(now))
    }

    /// Takes up to [`EVICT_STEP`] entries of a scope away, in the order of eviction: those that
    /// `which` names and that are older than `before`, until `until` bytes are free, never an
    /// entry of the blob beside it. With `now`, the box can say afterwards why they are gone.
    fn let_go(
        &mut self,
        h: &[u8; 32],
        which: &str,
        before: i64,
        until: Option<(u64, Option<&BlobId>)>,
        now: Option<u64>,
    ) -> Result<Took, StoreErr> {
        let (short, keep) = until.unwrap_or((u64::MAX, None));
        let keep = keep.map(|b| b.0.to_vec()).unwrap_or_default();
        let tx = self.db.transaction()?;
        let rows = {
            let mut q = tx.prepare(&format!(
                "SELECT blob, slot, who, state, files FROM holders WHERE scope = ?1 AND {which} AND at < ?2 AND blob != ?3
                 ORDER BY state ASC, at ASC, blob ASC, slot ASC, who ASC LIMIT {EVICT_STEP}"
            ))?;
            let rows = q.query_map(params![h.as_slice(), before, keep], |r| {
                Ok((r.get::<_, Vec<u8>>(0)?, r.get(1)?, r.get(2)?, r.get::<_, i64>(3)?, r.get::<_, i64>(4)?))
            })?;
            // No more than could be enough: an entry beside another of its blob frees less, and
            // then the next step goes on.
            let (mut out, mut most) = (Vec::new(), 0u64);
            for row in rows {
                if most >= short {
                    break;
                }
                let (blob, slot, who, state, files) = row?;
                most += files as u64 + UPLOADER_COST;
                out.push(Leaving { blob: BlobId(arr(blob)?), slot, who, live: state == 1, files: files as u64 });
            }
            out
        };
        let (mut took, mut free) = (Took::default(), Vec::new());
        for l in rows {
            tx.execute(
                "DELETE FROM holders WHERE blob = ?1 AND scope = ?2 AND slot = ?3 AND who = ?4",
                params![l.blob.0.as_slice(), h.as_slice(), l.slot, l.who],
            )?;
            let others: bool = tx.query_row(
                "SELECT EXISTS (SELECT 1 FROM holders WHERE blob = ?1 AND scope = ?2)",
                params![l.blob.0.as_slice(), h.as_slice()],
                |r| r.get(0),
            )?;
            took.files += 1;
            took.bytes += UPLOADER_COST + if others { 0 } else { l.files };
            if let Some(now) = now {
                say_gone(&tx, h, &l.slot, &l.blob, &l.who, now, if l.live { EVICTED } else { DELETED })?;
            }
            if drop_if_free(&tx, &l.blob)? {
                free.push(l.blob);
            }
        }
        if took.files == 0 {
            return Ok(took);
        }
        tx.commit()?;
        self.remove_all(&free)?;
        Ok(took)
    }

    /// One step of erasing what staff removed: at most [`EVICT_STEP`] entries in one commit, the
    /// owner's removals first. Without his signature so many slots a day lose their files for
    /// good; the others stay hidden until tomorrow. Only a slot that held something counts.
    /// Somebody else's entry for the same bytes stays, and the bytes with it. Nothing goes while a
    /// mark may still be a false key's: erased bytes do not come back. `true` = there may be more
    /// to do now.
    pub(crate) fn erase_step(&mut self, h: &[u8; 32], now: u64) -> Result<bool, StoreErr> {
        if !self.has_scope(h)? || self.falling(h)? {
            return Ok(false);
        }
        let (day, budget) = (day_of(now), traffic("e", h));
        let erased = self.spent(&budget, day)?.1;
        let most = ERASE_PER_DAY.max((self.total(&key("slots", h))?.1 + erased) * ERASE_PER_DAY_PERCENT / 100);
        for (own, most) in [(true, u64::MAX), (false, most.saturating_sub(erased))] {
            let slots: Vec<Vec<u8>> = {
                let mut q = self.db.prepare("SELECT slot FROM marks WHERE scope = ?1 AND o = ?2 AND due = 1 ORDER BY at LIMIT ?3")?;
                let rows = q.query_map(params![h.as_slice(), own, most.min(EVICT_STEP as u64) as i64], |r| r.get(0))?;
                rows.collect::<Result<_, _>>()?
            };
            if slots.is_empty() {
                continue;
            }
            let tx = self.db.transaction()?;
            let (mut room, mut emptied, mut free) = (EVICT_STEP, 0, Vec::new());
            for slot in slots {
                let rows: Vec<(Vec<u8>, Vec<u8>, bool)> = {
                    let mut q = tx.prepare("SELECT blob, who, state FROM holders WHERE scope = ?1 AND slot = ?2 LIMIT ?3")?;
                    let rows = q.query_map(params![h.as_slice(), slot, room as i64], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?;
                    rows.collect::<Result<_, _>>()?
                };
                room -= rows.len();
                let some = !rows.is_empty();
                for (blob, who, live) in rows {
                    let blob = BlobId(arr(blob)?);
                    tx.execute(
                        "DELETE FROM holders WHERE blob = ?1 AND scope = ?2 AND slot = ?3 AND who = ?4",
                        params![blob.0.as_slice(), h.as_slice(), slot, who],
                    )?;
                    // Its author's own word outlives a removal that is taken back.
                    say_gone(&tx, h, &slot, &blob, &who, now, if live { REMOVED } else { DELETED })?;
                    if drop_if_free(&tx, &blob)? {
                        free.push(blob);
                    }
                }
                let left = "SELECT EXISTS (SELECT 1 FROM holders WHERE scope = ?1 AND slot = ?2)";
                if !tx.query_row(left, params![h.as_slice(), slot], |r| r.get::<_, bool>(0))? {
                    tx.execute("UPDATE marks SET due = 0 WHERE scope = ?1 AND slot = ?2", params![h.as_slice(), slot])?;
                    emptied += u64::from(some);
                }
                if room == 0 {
                    break;
                }
            }
            if !own && emptied > 0 {
                charge(&tx, &budget, 0, emptied, day)?;
            }
            tx.commit()?;
            if let Err(e) = self.remove_all(&free) {
                crate::info!("files that staff removed are still on the disk and are tried again: {}", e.describe());
            }
            return Ok(true);
        }
        Ok(false)
    }

    /// Counts one signed request of a person against `asks`, and him as one of his server's
    /// people of the day with his first. All or none.
    pub(crate) fn count_person(&mut self, h: &[u8; 32], ln: u64, asks: Budget, day: u64) -> Result<(), StoreErr> {
        let new = self.spent(&asks.key, day)?.1 == 0;
        let mut budgets = vec![asks];
        if new {
            let all = traffic("w", h);
            for (key, writes) in [format!("{all}:{ln}"), all].into_iter().zip(PEOPLE_PER_DAY) {
                budgets.push(Budget { key, bytes: u64::MAX, writes });
            }
        }
        self.count_write(&budgets, day)
    }

    /// One step of what the clock asks for: scopes on their way out or too large, files past the days their
    /// scope keeps them, files of removed posts, backup pieces no list ever named, words about what
    /// is long gone.
    /// `true` = there may be more to do.
    pub fn tidy_step(&mut self, now: u64) -> Result<bool, StoreErr> {
        let closing: Option<Vec<u8>> = self.db.query_row("SELECT h FROM scopes WHERE closing = 1 LIMIT 1", [], |r| r.get(0)).optional()?;
        if let Some(h) = closing {
            self.close_step(&arr(h)?)?;
            return Ok(true);
        }
        // One that was made smaller, where the request that did it ended before its files went.
        for h in self.scopes()? {
            if self.shrink_step(&h, now)? || self.erase_step(&h, now)? {
                return Ok(true);
            }
        }
        let dated: Vec<(Vec<u8>, i64)> = {
            let mut q = self.db.prepare("SELECT h, keep_days FROM scopes WHERE keep_days > 0")?;
            q.query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?.collect::<Result<_, _>>()?
        };
        for (h, days) in dated {
            let (h, before) = (arr(h)?, now.saturating_sub((days as u64).saturating_mul(super::DAY)) as i64);
            for which in ["state = 0", "state = 1"] {
                if self.let_go(&h, which, before, None, Some(now))?.files > 0 {
                    return Ok(true);
                }
            }
        }
        if self.unpin_old(now)? {
            return Ok(true);
        }
        let day = day_of(now).saturating_sub(GONE_DAYS) as i64;
        let n = self.db.execute(
            &format!("DELETE FROM gone WHERE (scope, slot, blob, who) IN (SELECT scope, slot, blob, who FROM gone WHERE day < ?1 LIMIT {ROW_STEP})"),
            [day],
        )?;
        Ok(n > 0)
    }

    fn unpin_old(&mut self, now: u64) -> Result<bool, StoreErr> {
        let before = now.saturating_sub(WAITING_PIN_S) as i64;
        let tx = self.db.transaction()?;
        let old: Vec<(Vec<u8>, Vec<u8>)> = {
            let mut q = tx.prepare(&format!("SELECT owner_id, blob FROM pins WHERE owner_kind = ?1 AND at < ?2 LIMIT {EVICT_STEP}"))?;
            q.query_map(params![WAITING_PIN, before], |r| Ok((r.get(0)?, r.get(1)?)))?.collect::<Result<_, _>>()?
        };
        if old.is_empty() {
            return Ok(false);
        }
        let mut free = Vec::new();
        for (owner, blob) in old {
            let blob = BlobId(arr(blob)?);
            tx.execute(
                "DELETE FROM pins WHERE owner_kind = ?1 AND owner_id = ?2 AND blob = ?3",
                params![WAITING_PIN, owner, blob.0.as_slice()],
            )?;
            if drop_if_free(&tx, &blob)? {
                free.push(blob);
            }
        }
        tx.commit()?;
        self.remove_all(&free)?;
        Ok(true)
    }

    /// Whether this person's entry for the blob stands in this place, live or marked.
    pub(crate) fn holds(&self, seat: &Seat, blob: &BlobId) -> Result<bool, StoreErr> {
        Ok(self.db.query_row(
            "SELECT EXISTS (SELECT 1 FROM holders WHERE blob = ?1 AND scope = ?2 AND slot = ?3 AND who = ?4)",
            params![blob.0.as_slice(), seat.scope.as_slice(), seat.slot.as_slice(), seat.who.as_slice()],
            |r| r.get(0),
        )?)
    }

    pub fn is_pinned(&self, pin: &Pin, blob: &BlobId) -> Result<bool, StoreErr> {
        Ok(self.db.query_row(
            "SELECT EXISTS (SELECT 1 FROM pins WHERE scope = x'' AND owner_kind = ?1 AND owner_id = ?2 AND blob = ?3)",
            params![pin.kind, pin.owner, blob.0.as_slice()],
            |r| r.get(0),
        )?)
    }

    /// Takes one pin away, and the files with the last thing that keeps them. Whether it was there.
    pub fn unpin(&mut self, pin: &Pin, blob: &BlobId) -> Result<bool, StoreErr> {
        let tx = self.db.transaction()?;
        let n = tx.execute(
            "DELETE FROM pins WHERE scope = x'' AND owner_kind = ?1 AND owner_id = ?2 AND blob = ?3",
            params![pin.kind, pin.owner, blob.0.as_slice()],
        )?;
        let free = n > 0 && drop_if_free(&tx, blob)?;
        tx.commit()?;
        if free {
            self.remove_all(std::slice::from_ref(blob))?;
        }
        Ok(n > 0)
    }

    /// Pins of this owner whose files the last reconciles did not find, to be sent again.
    pub fn lost_pins(&self, kind: &str, owner: &[u8]) -> Result<Vec<BlobId>, StoreErr> {
        let mut q = self.db.prepare("SELECT blob FROM lost_pins WHERE owner_kind = ?1 AND owner_id = ?2 ORDER BY blob")?;
        let rows: Vec<Vec<u8>> = q.query_map(params![kind, owner], |r| r.get(0))?.collect::<Result<_, _>>()?;
        rows.into_iter().map(|b| Ok(BlobId(arr(b)?))).collect()
    }

    /// The numbers of a scope, with `sent` bytes that went out and are not in the index yet.
    /// Writes nothing: everybody may ask.
    pub fn scope_numbers(&self, h: &[u8; 32], sent: u64, now: u64) -> Result<Option<ScopeNumbers>, StoreErr> {
        let sql = "SELECT bytes, max_file, keep_days, created FROM scopes WHERE h = ?1 AND closing = 0";
        let terms: Option<[i64; 4]> = self.db.query_row(sql, [h.as_slice()], |r| Ok([r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?])).optional()?;
        let Some([space, max_file, keep_days, created]) = terms.map(|t| t.map(|n| n as u64)) else { return Ok(None) };
        let (used, reserved) = self.in_scope(h)?;
        let day = day_of(now);
        Ok(Some(ScopeNumbers {
            bytes: space,
            max_file,
            keep_days,
            created,
            used,
            deleted: self.total(&key("gone", h))?.0.min(used),
            reserved,
            writers: self.total(&key("people", h))?.1,
            taken: self.spent(&traffic("in", h), day)?.0,
            sent: self.spent(&traffic("out", h), day)?.0.saturating_add(sent),
            accepting: reserved < space && self.used_on_disk()? < self.quota()?,
        }))
    }

    /// Every total is the sum of its rows, and the disk holds the files of the rows and no others.
    #[cfg(test)]
    #[track_caller]
    pub(crate) fn assert_whole(&self) {
        let (totals, sums) = super::schema::both(&self.db);
        assert_eq!(totals, sums);
        let mut q = self.db.prepare("SELECT id, files FROM blobs").unwrap();
        let rows = q.query_map([], |r| Ok((r.get::<_, Vec<u8>>(0)?, r.get::<_, i64>(1)? as u64))).unwrap();
        let rows: Vec<_> = rows.map(|r| r.unwrap()).map(|(id, n)| (BlobId(id.try_into().unwrap()), n)).collect();
        let size = |p: &std::path::Path| std::fs::metadata(p).map_or(0, |m| m.len());
        for (id, files) in &rows {
            let p = self.blob_path(id);
            assert_eq!(size(&p) + size(&super::idx_path(&p)), *files);
            assert!(self.is_own(id).unwrap() || self.in_any_scope(id).unwrap(), "bytes nobody holds");
        }
        fn files(d: &std::path::Path) -> usize {
            std::fs::read_dir(d).unwrap().map(|e| e.unwrap().path()).map(|p| if p.is_dir() { files(&p) } else { 1 }).sum()
        }
        assert_eq!(files(&self.root.join("blobs")), 2 * rows.len(), "files without a row");
    }

    #[cfg(test)]
    pub(crate) fn raw(&self) -> &Connection {
        &self.db
    }

    #[cfg(test)]
    pub(crate) fn raw_mut(&mut self) -> &mut Connection {
        &mut self.db
    }

    /// Everything stored and in flight, each space for itself.
    fn used_on_disk(&self) -> Result<u64, StoreErr> {
        Ok(self.total("own")?.0 + self.total("reservations")?.0 + self.held_by_scopes(None)?)
    }

    pub fn count_sent(&self, h: &[u8; 32], bytes: u64, now: u64) -> Result<(), StoreErr> {
        if bytes == 0 { Ok(()) } else { count(&self.db, &traffic("out", h), bytes, now) }
    }
}

fn went(why: Option<i64>) -> At {
    match why {
        Some(EVICTED) => At::Evicted,
        Some(DELETED) => At::Deleted,
        Some(_) => At::Removed,
        None => At::Nothing,
    }
}

fn count(db: &Connection, key: &str, bytes: u64, now: u64) -> Result<(), StoreErr> {
    charge(db, key, bytes, 0, day_of(now))
}

/// Makes `seat` a holder of a blob the box has. The caller asked [`Store::may_hold`].
pub(super) fn seat_holder(tx: &Connection, blob: &BlobId, seat: &Seat, device: &[u8; 32], files: u64, now: u64) -> Result<(), StoreErr> {
    let at = params![blob.0.as_slice(), seat.scope.as_slice(), seat.slot.as_slice(), seat.who.as_slice()];
    tx.execute("DELETE FROM gone WHERE blob = ?1 AND scope = ?2 AND slot = ?3 AND who = ?4", at)?;
    tx.execute(
        "INSERT INTO holders(blob, scope, slot, who, device, own, state, at, files) SELECT ?1, ?2, ?3, ?4, ?5, 1, 1, ?6, ?7
         WHERE NOT EXISTS (SELECT 1 FROM holders WHERE blob = ?1 AND scope = ?2 AND slot = ?3 AND who = ?4)",
        params![
            blob.0.as_slice(),
            seat.scope.as_slice(),
            seat.slot.as_slice(),
            seat.who.as_slice(),
            device.as_slice(),
            now as i64,
            files as i64
        ],
    )?;
    tx.execute(
        "INSERT INTO seen(scope, who, day) SELECT ?1, ?2, ?3 WHERE ?4 ON CONFLICT(scope, who) DO NOTHING",
        params![seat.scope.as_slice(), seat.who.as_slice(), day_of(now) as i64, scope_total(tx, "seen", &seat.scope)?.1 < MAX_ROWS],
    )?;
    count(tx, &traffic("in", &seat.scope), files, now)
}

pub(super) fn pin_blob(tx: &Connection, blob: &BlobId, pin: &Pin, files: u64, now: u64) -> Result<(), StoreErr> {
    tx.execute(
        "INSERT INTO pins(scope, owner_kind, owner_id, blob, at, lineage, files) SELECT x'', ?1, ?2, ?3, ?4, ?5, ?6
         WHERE NOT EXISTS (SELECT 1 FROM pins WHERE scope = x'' AND owner_kind = ?1 AND owner_id = ?2 AND blob = ?3)",
        params![pin.kind, pin.owner, blob.0.as_slice(), now as i64, pin.lineage, files as i64],
    )?;
    tx.execute("DELETE FROM lost_pins WHERE owner_kind = ?1 AND owner_id = ?2 AND blob = ?3", params![pin.kind, pin.owner, blob.0.as_slice()])?;
    Ok(())
}

fn say_gone(tx: &Connection, scope: &[u8; 32], slot: &[u8], blob: &BlobId, who: &[u8], now: u64, why: i64) -> Result<(), StoreErr> {
    tx.execute(
        "INSERT INTO gone(scope, slot, blob, who, day, why) VALUES(?1, ?2, ?3, ?4, ?5, ?6)
         ON CONFLICT(scope, slot, blob, who) DO UPDATE SET day = excluded.day, why = excluded.why",
        params![scope.as_slice(), slot, blob.0.as_slice(), who, day_of(now) as i64, why],
    )?;
    let over = scope_total(tx, "told", scope)?.1.saturating_sub(MAX_ROWS);
    if over > 0 {
        // An eviction is the first to be forgotten; a deletion still keeps the file away.
        tx.execute(
            "DELETE FROM gone WHERE (scope, slot, blob, who) IN (SELECT scope, slot, blob, who FROM gone WHERE scope = ?1 ORDER BY why, day LIMIT ?2)",
            params![scope.as_slice(), over.min(ROW_STEP as u64) as i64],
        )?;
    }
    Ok(())
}

/// Removes the row of a blob nobody keeps; then its files go too, once the caller committed.
pub(super) fn drop_if_free(tx: &Connection, blob: &BlobId) -> Result<bool, StoreErr> {
    let n = tx.execute(
        "DELETE FROM blobs WHERE id = ?1 AND NOT EXISTS (SELECT 1 FROM uploaders WHERE id = ?1)
           AND NOT EXISTS (SELECT 1 FROM holders WHERE blob = ?1) AND NOT EXISTS (SELECT 1 FROM pins WHERE blob = ?1)",
        [blob.0.as_slice()],
    )?;
    Ok(n > 0)
}
