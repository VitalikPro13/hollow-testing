//! What staff ordered: who may no longer write, and which posts' files go. Everybody carries
//! the letters, since each proves itself, and the box keeps every one it takes with the key that
//! signed it. What holds is told from the letters that are there, never from the order in which
//! they came: when a key proves false its letters go, and what an honest one said before counts
//! again.
//!
//! What ends a pass is worked out when a scope is loaded. What closes a post's slot stands in
//! `marks`, which every read and every upload asks, and is set right with each letter about it.

// Handlers answer refusals as finished responses; boxing them buys nothing here.
#![allow(clippy::result_large_err)]

use std::cmp::Ordering;
use std::collections::{BTreeSet, HashMap, HashSet};
use std::ops::Range;
use std::sync::Arc;
use std::time::Duration;

use axum::body::Body;
use axum::extract::{Path, Request, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::Response;
use bytes::Bytes;
use rusqlite::{Connection, OptionalExtension, params};
use tokio::sync::OwnedSemaphorePermit;
use tokio::task::JoinHandle;

use crate::Node;
use crate::crypto::safety_number::pubkey_from_peer_id;
use crate::http::{ADMIN_SLOT_WAIT, Ctx, Held, Shared, authorize_member, db, no, raw_json, refused, store_err};
use crate::node::hbp_auth::verify;
use crate::node::pool_wire::{
    BUSY_S, Cursor, HaveSaid, MAX_ORDERS_WIRE, MAX_PAGE_LETTERS, MAX_PAGE_WIRE, ORDERS_PER_KEY_DAY, Order, OrderBody, OrderHeld, OrderSaid,
    OrdersPage, Pass2, PassNo, Refused, WireNo, orders_answer, read_orders,
};
use crate::server_auth::{Scope, ServerRights, off_the_loop, rights_of, settled_turn};
use crate::servers::{FEW, For, HAVE_STEP, no_body, rights, route, shown_body};
use crate::store::{REMOVED, Store, StoreErr, arr, charge, day_of, scope_total, spent};

/// `orders.kind`. The triggers of `store/schema.rs` know 4 and 5 by their numbers.
const VOID_WHO: i64 = 1;
const VOID_DEV: i64 = 2;
const MIN: i64 = 3;
const ERASE: i64 = 4;
const RESTORE: i64 = 5;
const RESTORE_DEV: i64 = 6;

/// What one hold of the store lock writes or takes away: a letter about a pass weighs 16, one
/// about slots as many as it names, and never less.
const STEP: usize = 256;
const LETTER: usize = 16;

/// Slots staff may have closed in one server. An older one is never opened to make room.
pub(crate) const MAX_MARKS: u64 = 1_000_000;
/// Bytes of letters about slots in one server. A restore may go beyond, so that what was closed
/// up to here can still be opened.
pub(crate) const MAX_ERASES: u64 = 128 << 20;
const RESTORES_MORE: u64 = 48 << 20;
/// What letters with the owner's signature may use beyond all that staff can: whoever fills the
/// rest, the owner can still act.
const OWNERS_MORE: u64 = 48 << 20;
const OWNERS_MARKS: u64 = 250_000;
/// Letters about passes in one server. Then the oldest go, and whoever still needs one sends it
/// again: a refusal would keep out the one that ends a flood.
pub(crate) const MAX_ENDS: u64 = 20_000;

/// How long an answer waits for the files of what it erased. What is left goes on by itself.
const ERASE_WAIT: Duration = Duration::from_secs(10);
/// Slots that are looked at, for one new letter, to find those it makes superfluous.
const SWEEP: usize = 1024;

/// Of a letter `o`: its key did not prove false.
const STANDS: &str = "NOT EXISTS (SELECT 1 FROM fallen f WHERE f.scope = o.scope AND f.ln = o.ln AND f.change_key = o.change_key)";

// ------------------------------------------------------------------ what holds

/// Date and id of a letter: of two about one thing the larger counts.
type Rank = Option<(i64, [u8; 32])>;

/// The dated letters about one device or one slot, as the latest of each sort. The same letters
/// make the same of it whatever came first.
#[derive(Clone, Copy, Default)]
pub(crate) struct Latest {
    closes: Rank,
    lifts: Rank,
    /// Those with the owner's signature alone: nobody else's lifts what one of them closed.
    owner_closes: Rank,
    owner_lifts: Rank,
}

impl Latest {
    pub(crate) fn take(&mut self, lifts: bool, own: bool, rank: (i64, [u8; 32])) {
        let (all, owners) = if lifts { (&mut self.lifts, &mut self.owner_lifts) } else { (&mut self.closes, &mut self.owner_closes) };
        *all = (*all).max(Some(rank));
        if own {
            *owners = (*owners).max(Some(rank));
        }
    }

    /// Whether it is closed, and if so since what date and whether by the owner.
    pub(crate) fn closed(&self) -> Option<(i64, bool)> {
        if !crate::mutant(52) && self.owner_closes > self.owner_lifts {
            self.owner_closes.map(|(at, _)| (at, true))
        } else if self.closes > self.lifts {
            self.closes.map(|(at, _)| (at, false))
        } else {
            None
        }
    }
}

/// Whose passes ended.
#[derive(Default)]
pub(crate) struct Ends {
    /// Everybody's under a lock below this.
    min: u64,
    /// A person's under a lock below this.
    people: HashMap<[u8; 16], u64>,
    /// All of a device's.
    devices: HashSet<[u8; 32]>,
}

impl Ends {
    pub(crate) fn read(db: &Connection, h: &[u8; 32]) -> Result<Ends, StoreErr> {
        let mut out = Ends::default();
        let mut q = db.prepare(&format!("SELECT subject, MAX(upto) FROM orders o WHERE scope = ?1 AND kind = ?2 AND {STANDS} GROUP BY subject"))?;
        for (kind, people) in [(MIN, false), (VOID_WHO, true)] {
            let rows = q.query_map(params![h.as_slice(), kind], |r| Ok((r.get::<_, Vec<u8>>(0)?, r.get::<_, i64>(1)? as u64)))?;
            for row in rows {
                let (who, upto) = row?;
                if people {
                    out.people.insert(arr(who)?, upto);
                } else {
                    out.min = out.min.max(upto);
                }
            }
        }
        let mut devices: HashMap<Vec<u8>, Latest> = HashMap::new();
        let mut q = db.prepare(&format!("SELECT subject, at, id, own FROM orders o WHERE scope = ?1 AND kind = ?2 AND ({} OR {STANDS})", crate::sql_mutant(53)))?;
        for kind in [VOID_DEV, RESTORE_DEV] {
            let rows = q.query_map(params![h.as_slice(), kind], |r| {
                Ok((r.get::<_, Vec<u8>>(0)?, r.get::<_, i64>(1)?, r.get::<_, Vec<u8>>(2)?, r.get::<_, bool>(3)?))
            })?;
            for row in rows {
                let (device, at, id, own) = row?;
                devices.entry(device).or_default().take(kind == RESTORE_DEV, own, (at, arr(id)?));
            }
        }
        for (device, latest) in devices {
            if latest.closed().is_some() {
                out.devices.insert(arr(device)?);
            }
        }
        Ok(out)
    }

    /// Whether a pass that is good in itself was ended. A device that is out hears that first:
    /// no other pass helps it.
    pub(crate) fn judge(&self, p: &Pass2) -> Result<(), PassNo> {
        if pubkey_from_peer_id(&p.sub).is_none_or(|d| !crate::mutant(54) && self.devices.contains(&d)) {
            return Err(PassNo::DeviceEnded);
        }
        if (!crate::mutant(55) && p.ln < self.min) || self.people.get(&p.who).is_some_and(|upto| !crate::mutant(56) && p.ln < *upto) { Err(PassNo::Ended) } else { Ok(()) }
    }
}

/// Id and date of each letter that `key` signed, for the mark of the link it stands in.
pub(crate) fn under_key(db: &Connection, h: &[u8; 32], key: &[u8; 32]) -> Result<Vec<([u8; 32], i64)>, StoreErr> {
    let mut q = db.prepare(&format!("SELECT id, at FROM orders o WHERE scope = ?1 AND change_key = ?2 AND {STANDS}"))?;
    let rows = q.query_map(params![h.as_slice(), key.as_slice()], |r| Ok((r.get::<_, Vec<u8>>(0)?, r.get::<_, i64>(1)?)))?;
    rows.map(|row| row.map_err(StoreErr::from).and_then(|(id, at)| Ok((arr(id)?, at)))).collect()
}

// ------------------------------------------------------------------ a key that proved false

/// From this commit on nothing holds that was signed as a lock's above `from`, but what `stands`
/// says of its number and key.
pub(crate) fn fell(tx: &Connection, h: &[u8; 32], from: u64, stands: impl Fn(u64, &[u8; 32]) -> bool) -> Result<(), StoreErr> {
    let keys: Vec<(i64, Vec<u8>)> = {
        let mut q = tx.prepare("SELECT DISTINCT ln, change_key FROM orders WHERE scope = ?1 AND ln > ?2")?;
        q.query_map(params![h.as_slice(), from as i64], |r| Ok((r.get(0)?, r.get(1)?)))?.collect::<Result<_, _>>()?
    };
    for (ln, key) in keys {
        if !stands(ln as u64, &arr(key.clone())?) {
            let sql = "INSERT INTO fallen(scope, ln, change_key) VALUES(?1, ?2, ?3) ON CONFLICT(scope, ln, change_key) DO NOTHING";
            tx.execute(sql, params![h.as_slice(), ln, key])?;
        }
    }
    Ok(())
}

/// Takes some letters of a false key away, and what they closed or opened is judged by those
/// that are left; `true` = there may be more.
pub(crate) fn fall_step(s: &mut Store, h: &[u8; 32]) -> Result<bool, StoreErr> {
    // The rows of one on its way out go with it.
    if !s.has_scope(h)? {
        return Ok(false);
    }
    let sql = "SELECT ln, change_key FROM fallen WHERE scope = ?1 LIMIT 1";
    let Some((ln, key)) = s.index().query_row(sql, [h.as_slice()], |r| Ok((r.get::<_, i64>(0)?, r.get::<_, Vec<u8>>(1)?))).optional()? else {
        return Ok(false);
    };
    s.change(|tx| {
        let most = STEP / LETTER;
        let letters: Vec<(i64, i64, String)> = {
            let mut q = tx.prepare("SELECT number, kind, letter FROM orders WHERE scope = ?1 AND change_key = ?2 AND ln = ?3 LIMIT ?4")?;
            let rows = q.query_map(params![h.as_slice(), key, ln, most as i64], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?;
            rows.collect::<Result<_, _>>()?
        };
        let (found, mut gone, mut done) = (letters.len(), 0, 0);
        for (number, kind, letter) in letters {
            if done >= STEP {
                break;
            }
            tx.execute("DELETE FROM orders WHERE number = ?1", [number])?;
            (gone, done) = (gone + 1, done + LETTER);
            if matches!(kind, ERASE | RESTORE) {
                done += forget_slots(tx, h, number, &letter)?;
            }
        }
        if gone == found && found < most {
if !crate::mutant(57) {
            tx.execute("DELETE FROM fallen WHERE scope = ?1 AND ln = ?2 AND change_key = ?3", params![h.as_slice(), ln, key])?;
}

        }
        Ok(true)
    })
}

/// What a letter the box keeps says about slots. It reads its own text, which it took as a good
/// letter.
fn kept_slots(letter: &str) -> Option<(Order, OrderBody)> {
    let order = Order::parse(letter.as_bytes()).ok()?;
    let body = order.read().ok()?;
    slots_of(&body).is_some().then_some((order, body))
}

/// A letter about slots is gone: how many it named.
fn forget_slots(tx: &Connection, h: &[u8; 32], number: i64, letter: &str) -> Result<usize, StoreErr> {
    let Some((order, body)) = kept_slots(letter) else { return Ok(0) };
    let Some((lifts, slots)) = slots_of(&body) else { return Ok(0) };
    for slot in slots {
if !crate::mutant(58) {
        unname(tx, h, slot, sort(lifts, order.o.is_some()), order.at_ms, number)?;
}

if !crate::mutant(59) {
        judge_slot(tx, h, slot)?;
}

    }
    Ok(slots.len())
}

fn unname(tx: &Connection, h: &[u8; 32], slot: &[u8; 16], sort: i64, at: i64, number: i64) -> Result<(), StoreErr> {
    let mut q = tx.prepare_cached("DELETE FROM order_slots WHERE scope = ?1 AND slot = ?2 AND sort = ?3 AND at = ?4 AND number = ?5")?;
    q.execute(params![h.as_slice(), slot.as_slice(), sort, at, number])?;
    Ok(())
}

// ------------------------------------------------------------------ slots

/// The slots a letter closes, or opens.
fn slots_of(body: &OrderBody) -> Option<(bool, &[[u8; 16]])> {
    match body {
        OrderBody::Erase { slots, .. } => Some((false, slots.as_slice())),
        OrderBody::RestoreSlots { slots } => Some((true, slots.as_slice())),
        _ => None,
    }
}

/// `order_slots.sort`.
fn sort(lifts: bool, own: bool) -> i64 {
    2 * i64::from(lifts) + i64::from(own)
}

/// Sets the mark of a slot by the letters there are about it. Opened again, the slot is as if
/// staff had never closed it: what is left of its files is served, and what was erased may come
/// again. What its author deleted stays deleted.
fn judge_slot(tx: &Connection, h: &[u8; 32], slot: &[u8; 16]) -> Result<(), StoreErr> {
    let mut latest = Latest::default();
    // Letters of a key that fell are not looked for: they are all gone before the next is taken.
    let mut q = tx.prepare_cached(&format!("SELECT at, id FROM order_slots WHERE scope = ?1 AND slot = ?2 AND sort = ?3 ORDER BY CASE WHEN {} THEN -at ELSE at END DESC, CASE WHEN {} THEN NULL ELSE id END DESC LIMIT 1", crate::sql_mutant(60), crate::sql_mutant(61)))?;
    for (lifts, own) in [(false, false), (false, true), (true, false), (true, true)] {
        let found: Option<(i64, Vec<u8>)> =
            q.query_row(params![h.as_slice(), slot.as_slice(), sort(lifts, own)], |r| Ok((r.get(0)?, r.get(1)?))).optional()?;
        if let Some((at, id)) = found {
            latest.take(lifts, own, (at, arr(id)?));
        }
    }
    if let Some((at, own)) = latest.closed() {
        tx.execute(
            "INSERT INTO marks(scope, slot, at, o, due) VALUES(?1, ?2, ?3, ?4, EXISTS (SELECT 1 FROM holders WHERE scope = ?1 AND slot = ?2))
             ON CONFLICT(scope, slot) DO UPDATE SET at = excluded.at, o = excluded.o, due = excluded.due",
            params![h.as_slice(), slot.as_slice(), at, own],
        )?;
    } else if tx.execute("DELETE FROM marks WHERE scope = ?1 AND slot = ?2", params![h.as_slice(), slot.as_slice()])? > 0 {
        tx.execute(&format!("DELETE FROM gone WHERE NOT {} AND scope = ?1 AND slot = ?2 AND ({} OR why = ?3)", crate::sql_mutant(62), crate::sql_mutant(63)), params![h.as_slice(), slot.as_slice(), REMOVED])?;
    }
    Ok(())
}

/// Whether a letter about slots finds room.
fn slots_fit(tx: &Connection, h: &[u8; 32], lifts: bool, own: bool, slots: &[[u8; 16]], bytes: usize) -> Result<bool, StoreErr> {
    let most = match (own, lifts) {
        (true, _) => MAX_ERASES + RESTORES_MORE + if crate::mutant(65) { 0 } else { OWNERS_MORE },
        (false, true) => MAX_ERASES + if crate::mutant(66) { 0 } else { RESTORES_MORE },
        (false, false) => MAX_ERASES,
    };
    let most_marks = if own && !crate::mutant(67) { MAX_MARKS + OWNERS_MARKS } else { MAX_MARKS };
    if !crate::mutant(64) && scope_total(tx, "erases", h)?.0 + bytes as u64 > most {
        return Ok(false);
    }
    let marks = scope_total(tx, "marks", h)?.1;
    if crate::mutant(68) || lifts || marks + slots.len() as u64 <= most_marks {
        return Ok(true);
    }
    let mut q = tx.prepare_cached("SELECT NOT EXISTS (SELECT 1 FROM marks WHERE scope = ?1 AND slot = ?2)")?;
    let mut new = 0;
    for slot in slots {
        new += u64::from(crate::mutant(69)) + u64::from(q.query_row(params![h.as_slice(), slot.as_slice()], |r| r.get::<_, bool>(0))?);
    }
    Ok(marks + new <= most_marks)
}

/// One sort of letters about slots under one key, and a place in the order of their dates.
struct Under<'a> {
    sort: i64,
    ln: u64,
    key: &'a [u8; 32],
    at: i64,
    id: &'a [u8],
}

/// Whether a later letter of the same sort and key decides each of these slots. Such a letter
/// counts for nothing, now or later: what outdoes it falls no sooner, since one key signed both.
/// Of each slot the next few letters are looked at; where they do not tell, the answer is no.
fn outdone(tx: &Connection, h: &[u8; 32], slots: &[[u8; 16]], u: &Under<'_>) -> Result<bool, StoreErr> {
    let mut q = tx.prepare_cached(&format!(
        "SELECT EXISTS (SELECT 1 FROM (SELECT number FROM order_slots WHERE scope = ?1 AND slot = ?2 AND sort = ?3 AND (at, id) > (?4, ?5)
           ORDER BY at, id LIMIT 8) s JOIN orders o ON o.number = s.number WHERE {} OR (o.ln = ?6 AND o.change_key = ?7))",
        crate::sql_mutant(70)
    ))?;
    for slot in slots {
        if !q.query_row(params![h.as_slice(), slot.as_slice(), u.sort, u.at, u.id, u.ln as i64, u.key.as_slice()], |r| r.get::<_, bool>(0))? {
            if crate::mutant(71) {
                continue;
            }
            return Ok(false);
        }
    }
    Ok(true)
}

/// Takes away the letters that a new one about these slots has made superfluous, so that saying
/// the same again and again fills nothing. No slot is judged anew, for none was decided by them.
fn sweep(tx: &Connection, h: &[u8; 32], slots: &[[u8; 16]], u: &Under<'_>) -> Result<(), StoreErr> {
    let mut before = BTreeSet::new();
    {
        let mut q = tx.prepare_cached(&format!(
            "SELECT o.number FROM (SELECT number FROM order_slots WHERE scope = ?1 AND slot = ?2 AND sort = ?3 AND (at, id) < (?4, ?5)
               ORDER BY at DESC, id DESC LIMIT 8) s JOIN orders o ON o.number = s.number WHERE {} OR (o.ln = ?6 AND o.change_key = ?7) LIMIT 1",
            crate::sql_mutant(72)
        ))?;
        for slot in slots {
            let at = params![h.as_slice(), slot.as_slice(), u.sort, u.at, u.id, u.ln as i64, u.key.as_slice()];
            before.extend(q.query_row(at, |r| r.get::<_, i64>(0)).optional()?);
        }
    }
    let mut looked = 0;
    for number in before {
        let sql = "SELECT letter, at, id FROM orders WHERE number = ?1";
        let (letter, at, id): (String, i64, Vec<u8>) = tx.query_row(sql, [number], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?;
        let Some((_, body)) = kept_slots(&letter) else { continue };
        let Some((_, named)) = slots_of(&body) else { continue };
        looked += named.len();
        if looked > SWEEP {
            break;
        }
        if outdone(tx, h, named, &Under { at, id: &id, ..*u })? {
            named.iter().try_for_each(|slot| unname(tx, h, slot, u.sort, at, number))?;
            tx.execute("DELETE FROM orders WHERE number = ?1", [number])?;
        }
    }
    Ok(())
}

// ------------------------------------------------------------------ taking one

/// A letter that may be kept.
pub(crate) struct Letter {
    order: Order,
    body: OrderBody,
    id: [u8; 32],
    /// The change key that signed it.
    key: [u8; 32],
}

impl Letter {
    /// What of a [`STEP`] it is.
    fn weight(&self) -> usize {
        slots_of(&self.body).map_or(LETTER, |(_, slots)| slots.len().max(LETTER))
    }
}

/// Every check of a letter that needs no index. Only the key of the newest lock orders: one of
/// an older lock may be anybody's who is staff no more.
fn read_letter(at: &ServerRights, s: &Scope, scope: &str, order: Order, now_s: i64) -> Result<Letter, Refused> {
    if !crate::mutant(75) && !at.removal && matches!(order.kind.as_str(), "erase" | "restore") {
        return Err(Refused::UnknownKind);
    }
    let body = order.read()?;
    let (ln, key) = s.lock().ok_or(Refused::UnknownLock)?;
    match order.ln.cmp(&ln) {
        Ordering::Less if !crate::mutant(76) => return Err(Refused::OldLock),
        Ordering::Less => {}
        Ordering::Greater => return Err(Refused::UnknownLock),
        Ordering::Equal => {}
    }
    if !crate::mutant(77) && order.ahead(now_s.saturating_mul(1000)) {
        return Err(Refused::DateAhead);
    }
    if let OrderBody::VoidWho { ln: upto, .. } | OrderBody::Min { ln: upto } = body
        && !crate::mutant(78)
        && upto > ln
    {
        return Err(Refused::LockAhead);
    }
    // Another key than the one held for this number: the links help, not another signature.
    if !crate::mutant(79) && !verify(&key, &order.bytes(scope), &order.c) {
        return Err(Refused::UnknownLock);
    }
    // A phone the owner removed keeps his master key: only a device he counts speaks for him.
    if (!crate::mutant(80) && !order.signed(scope, &key, &s.owner)) || (!crate::mutant(81) && order.o.is_some() && !s.owner_counts(&order.dev)) {
        return Err(Refused::BadSignature);
    }
    let id = order.id(scope);
    Ok(Letter { order, body, id, key })
}

/// Keeps one letter, in the caller's transaction.
fn keep(tx: &Connection, h: &[u8; 32], l: &Letter, now: u64) -> Result<OrderSaid, StoreErr> {
    let known = "SELECT EXISTS (SELECT 1 FROM orders WHERE scope = ?1 AND id = ?2 AND change_key = ?3)";
    if tx.query_row(known, params![h.as_slice(), l.id.as_slice(), l.key.as_slice()], |r| r.get::<_, bool>(0))? && !crate::mutant(82) {
        return Ok(OrderSaid::Known);
    }
    let (about, own) = (slots_of(&l.body), l.order.o.is_some());
    let under = about.map(|(lifts, _)| Under { sort: sort(lifts, own), ln: l.order.ln, key: &l.key, at: l.order.at_ms, id: &l.id });
    if let (Some((_, slots)), Some(u)) = (about, &under)
        && !crate::mutant(74)
        && outdone(tx, h, slots, u)?
    {
        return Ok(OrderSaid::Known);
    }
    // By key, so that a flood under one lock never keeps out the order that ends it under the
    // next, and the owner's for themselves, so that none under his own lock keeps his out.
    let (day, budget) = (day_of(now), format!("o:{}:{}{}", hex::encode(h), if crate::mutant(85) { String::new() } else { hex::encode(l.key) }, if own && !crate::mutant(83) { ":o" } else { "" }));
    if !crate::mutant(84) && spent(tx, &budget, day)?.1 >= u64::from(ORDERS_PER_KEY_DAY) {
        return Ok(OrderSaid::Refused(Refused::DailyOrders));
    }
    let letter = l.order.encode();
    if let Some((lifts, slots)) = about
        && !slots_fit(tx, h, lifts, own, slots, letter.len())?
    {
        return Ok(OrderSaid::Refused(Refused::MarksFull));
    }
    let device = |d: &str| pubkey_from_peer_id(d).map(|k| k.to_vec()).unwrap_or_default();
    let (kind, subject, upto) = match &l.body {
        OrderBody::VoidWho { who, ln } => (VOID_WHO, who.to_vec(), *ln),
        OrderBody::Min { ln } => (MIN, Vec::new(), *ln),
        OrderBody::VoidDev { dev, .. } => (VOID_DEV, device(dev), 0),
        OrderBody::RestoreDev { dev } => (RESTORE_DEV, device(dev), 0),
        OrderBody::Erase { .. } => (ERASE, Vec::new(), 0),
        OrderBody::RestoreSlots { .. } => (RESTORE, Vec::new(), 0),
    };
    charge(tx, &budget, 0, 1, day)?;
    tx.execute(
        "INSERT INTO orders(scope, id, subject, ln, change_key, at, letter, kind, upto, own) VALUES(?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
        params![
            h.as_slice(),
            l.id.as_slice(),
            subject,
            l.order.ln as i64,
            l.key.as_slice(),
            l.order.at_ms,
            letter,
            kind,
            upto as i64,
            own
        ],
    )?;
    let number = tx.last_insert_rowid();
    match (about, &under) {
        (Some((_, slots)), Some(u)) => {
            for slot in slots {
                tx.execute(
                    "INSERT INTO order_slots(scope, slot, sort, at, id, number) VALUES(?1, ?2, ?3, ?4, ?5, ?6)",
                    params![h.as_slice(), slot.as_slice(), u.sort, u.at, u.id, number],
                )?;
                judge_slot(tx, h, slot)?;
            }
if !crate::mutant(73) {
            sweep(tx, h, slots, u)?;
}

        }
        _ if crate::mutant(86) => {}
        _ => forget_ends(tx, h)?,
    }
    Ok(OrderSaid::Taken)
}

/// Makes room for a letter about a pass that is one too many: the oldest goes, a `min` last,
/// since everybody would need a new pass once it is sent again.
fn forget_ends(tx: &Connection, h: &[u8; 32]) -> Result<(), StoreErr> {
    for _ in MAX_ENDS..scope_total(tx, "voids", h)?.1 {
        let mut oldest: Option<i64> = None;
        for kind in [VOID_WHO, VOID_DEV, RESTORE_DEV, if crate::mutant(87) { MIN } else { RESTORE_DEV }] {
            let first = "SELECT MIN(number) FROM orders WHERE scope = ?1 AND kind = ?2";
            let first: Option<i64> = tx.query_row(first, params![h.as_slice(), kind], |r| r.get(0))?;
            oldest = oldest.into_iter().chain(first).min();
        }
        match oldest {
            Some(number) => tx.execute("DELETE FROM orders WHERE number = ?1", [number])?,
            None => tx.execute(
                "DELETE FROM orders WHERE number = (SELECT MIN(number) FROM orders WHERE scope = ?1 AND kind = ?2)",
                params![h.as_slice(), MIN],
            )?,
        };
    }
    Ok(())
}

// ------------------------------------------------------------------ /s/<h>/orders

/// `POST /s/<h>/orders`, from anybody: letters, and an answer for each.
pub(crate) async fn post(State(node): State<Shared>, Path(h): Path<String>, ctx: Ctx, req: Request) -> Response {
    match post_as(&node, &h, &ctx, req).await {
        Ok(r) | Err(r) => r,
    }
}

type Judged = Vec<Result<Letter, Refused>>;

async fn post_as(node: &Shared, h: &str, ctx: &Ctx, req: Request) -> Result<Response, Response> {
    let (scope, key) = route(node, h)?;
    let (raw, _) = shown_body(node, ctx, req, &scope, MAX_ORDERS_WIRE).await?;
    let sent: Vec<Result<Order, WireNo>> = read_orders(&raw).map_err(|e| refused(node, no(e.into())))?;
    // The lock they are judged under is the newest until they are written.
    let turn = settled_turn(node, key).await?;
    let now = (node.clock)();
    let (n, name) = (node.clone(), scope.clone());
    let judged = off_the_loop(move || -> Result<Result<Judged, Refused>, Response> {
        let at = rights(&n)?;
        let held = at.scope(&name);
        Ok(held.map(|s| {
            sent.into_iter().map(|o| o.map_err(Refused::from).and_then(|o| read_letter(at, &s, &name, o, now as i64))).collect()
        }))
    });
    let judged = judged.await??.map_err(|e| refused(node, no(e)))?;
    // A task of its own: once begun it ends, also when the request is dropped, so that what the
    // box has in memory is what the index says.
    let kept = tokio::spawn(keep_all(node.clone(), scope, key, judged, now, turn)).await;
    let (said, erasing) = kept.map_err(|_| no(Refused::Other(500)))?.map_err(|e| refused(node, store_err(&e)))?;
    if let Some(task) = erasing {
        let _ = tokio::time::timeout(ERASE_WAIT, task).await;
    }
    Ok(raw_json(StatusCode::OK, orders_answer(&said)))
}

/// The judged letters cut into what one hold of the store lock writes.
fn parts(judged: &Judged) -> Vec<Range<usize>> {
    let (mut out, mut from, mut weight) = (Vec::new(), 0, 0);
    for (i, l) in judged.iter().enumerate() {
        let w = l.as_ref().map_or(1, Letter::weight);
        if weight + w > STEP && i > from {
            out.push(from..i);
            (from, weight) = (i, 0);
        }
        weight += w;
    }
    out.push(from..judged.len());
    out
}

fn load(s: &Store, node: &Node, scope: &str) -> Result<(), StoreErr> {
    node.servers.as_deref().ok_or(StoreErr::NoScope)?.load(s.index(), scope)
}

type Kept = (Vec<OrderSaid>, Option<JoinHandle<()>>);

/// Keeps the letters that were found good, in the turn they were judged in. Where one closed a
/// slot, its files begin to go.
async fn keep_all(
    node: Shared,
    scope: String,
    key: [u8; 32],
    judged: Judged,
    now: u64,
    turn: OwnedSemaphorePermit,
) -> Result<Kept, StoreErr> {
    let judged = Arc::new(judged);
    let mut said = Vec::with_capacity(judged.len());
    let mut failed = None;
    for part in parts(&judged) {
        let (n, name, judged) = (node.clone(), scope.clone(), judged.clone());
        let kept = db(&node, move |s| {
            let part = &judged[part];
            // The operator's command may have ended it since they were judged.
            if !crate::mutant(88) && !s.has_scope(&key)? {
                return Err(StoreErr::NoScope);
            }
            let said: Vec<OrderSaid> = s.change(|tx| {
                part.iter()
                    .map(|l| match l {
                        Ok(l) => keep(tx, &key, l, now),
                        Err(e) => Ok(OrderSaid::Refused(*e)),
                    })
                    .collect()
            })?;
            // What ends a pass holds from here on. Of a letter about slots only its name is in
            // memory, and that has time until all are written.
            if part.iter().flatten().any(|l| slots_of(&l.body).is_none()) && said.contains(&OrderSaid::Taken) {
                load(s, &n, &name)?;
            }
            Ok::<_, StoreErr>(said)
        });
        match kept.await {
            Ok(part) => said.extend(part),
            Err(e) => {
                failed = Some(e);
                break;
            }
        }
    }
    // Letters that changed nothing cost no reading of all that is there.
    if !crate::mutant(89) && (crate::mutant(90) || failed.is_some() || said.contains(&OrderSaid::Taken)) {
        let n = node.clone();
        db(&node, move |s| load(s, &n, &scope)).await?;
    }
    drop(turn);
    let closes = |(l, said): (&Result<Letter, Refused>, &OrderSaid)| {
        *said == OrderSaid::Taken && l.as_ref().is_ok_and(|l| matches!(l.body, OrderBody::Erase { .. }))
    };
    let erasing = judged.iter().zip(&said).any(closes).then(|| tokio::spawn(erase(node, if crate::mutant(91) { [0; 32] } else { key }, now)));
    failed.map_or(Ok((said, erasing)), Err)
}

/// Erases what may go today. What fails here the housekeeping tries again.
async fn erase(node: Shared, key: [u8; 32], now: u64) {
    loop {
        match db(&node, move |s| s.erase_step(&key, now)).await {
            Ok(true) => {}
            Ok(false) => return,
            Err(e) => return crate::info!("erasing stopped: {}", e.describe()),
        }
    }
}

// ------------------------------------------------------------------ reading them

/// The letters behind the one that `after` names, as many as one page may hold and one more.
fn letters_after(s: &Store, h: &[u8; 32], after: &Cursor) -> Result<Option<Vec<(u64, String)>>, StoreErr> {
    if !s.has_scope(h)? {
        return Err(StoreErr::NoScope);
    }
    let db = s.index();
    if after.number > 0 {
        let sql = "SELECT id FROM orders WHERE scope = ?1 AND number = ?2";
        let id: Option<Vec<u8>> = db.query_row(sql, params![h.as_slice(), after.number as i64], |r| r.get(0)).optional()?;
        if !crate::mutant(92) && id.is_none_or(|id| !id.starts_with(&after.id)) {
            return Ok(None);
        }
    }
    let mut q = db.prepare(&format!("SELECT number, letter FROM orders o WHERE scope = ?1 AND number > ?2 AND {STANDS} ORDER BY number LIMIT ?3"))?;
    let mut rows = q.query(params![h.as_slice(), after.number as i64, MAX_PAGE_LETTERS as i64 + 1])?;
    let (mut out, mut bytes) = (Vec::new(), 0);
    while bytes <= MAX_PAGE_WIRE
        && let Some(r) = rows.next()?
    {
        let letter: String = r.get(1)?;
        bytes += letter.len();
        out.push((r.get::<_, i64>(0)? as u64, letter));
    }
    Ok(Some(out))
}

/// `GET /s/<h>/orders?after=`, with a pass: the letters the box holds, in the order they came.
pub(crate) async fn page(State(node): State<Shared>, Path(h): Path<String>, ctx: Ctx, headers: HeaderMap) -> Response {
    match page_as(&node, &h, &ctx, &headers).await {
        Ok(r) | Err(r) => r,
    }
}

async fn page_as(node: &Shared, h: &str, ctx: &Ctx, headers: &HeaderMap) -> Result<Response, Response> {
    let (scope, key) = route(node, h)?;
    rights(node)?;
    let after = Cursor::read_query(&ctx.query).ok_or_else(|| no(Refused::BadBody))?;
    no_body(headers)?;
    let who = authorize_member(node, ctx, headers, "GET", 0, &scope, For::Letters).await?;
    let busy = || refused(node, no(Refused::Busy { retry_s: BUSY_S }));
    let mine = Held::take(node, |n| &n.shown_bodies, &format!("{scope}:{}:pages", who.device), if crate::mutant(93) { u32::MAX } else { FEW }).ok_or_else(busy)?;
    let theirs = Held::take(node, |n| &n.shown_bodies, &format!("{scope}:pages"), if crate::mutant(94) { u32::MAX } else { crate::PAGES_PER_SERVER }).ok_or_else(busy)?;
    let Ok(Ok(place)) = tokio::time::timeout(ADMIN_SLOT_WAIT, node.pages.clone().acquire_owned()).await else { return Err(busy()) };
    let found = db(node, move |s| letters_after(s, &key, &after)).await.map_err(|e| store_err(&e))?;
    let found = found.ok_or_else(|| refused(node, no(Refused::UnknownCursor)))?;
    let text = off_the_loop(move || {
        let letters: Option<Vec<(u64, Order)>> = found.iter().map(|(n, l)| Order::parse(l.as_bytes()).ok().map(|o| (*n, o))).collect();
        OrdersPage::write(&scope, after, letters?)
    });
    let text = Bytes::from(text.await?.ok_or_else(|| no(Refused::Other(500)))?);
    let length = text.len();
    // The places are held until the last of it is on its way: a page waits in memory for a slow reader.
    let pieces = futures_util::stream::unfold((text, (mine, theirs, place)), |(mut text, held)| async move {
        let piece = text.split_to(text.len().min(32 * 1024));
        (!piece.is_empty()).then_some((Ok::<_, std::io::Error>(piece), (text, held)))
    });
    let mut r = Response::new(Body::from_stream(pieces));
    r.headers_mut().insert(header::CONTENT_TYPE, HeaderValue::from_static("application/json"));
    if let Ok(v) = HeaderValue::from_str(&length.to_string()) {
        r.headers_mut().insert(header::CONTENT_LENGTH, v);
    }
    Ok(r)
}

/// What the box has of an order: the same one can have come under several keys.
fn held(db: &Connection, h: &[u8; 32], id: &[u8; 32], newest: &[u8; 32]) -> Result<OrderHeld, StoreErr> {
    let sql = format!("SELECT MAX(change_key = ?3) FROM orders o WHERE scope = ?1 AND id = ?2 AND {STANDS}");
    let here: Option<bool> = db.query_row(&sql, params![h.as_slice(), id.as_slice(), if crate::mutant(95) { &id[..0] } else { newest.as_slice() }], |r| r.get(0))?;
    Ok(match here {
        Some(true) => OrderHeld::Here,
        Some(false) => OrderHeld::Older,
        None => OrderHeld::Unknown,
    })
}

/// `POST /s/<h>/have` about letters, once the pass and the body are good.
pub(crate) async fn have(node: &Shared, scope: &str, key: [u8; 32], ids: Vec<[u8; 32]>) -> Result<Response, Response> {
    rights(node)?;
    let mut said = Vec::with_capacity(ids.len());
    for step in ids.chunks(HAVE_STEP) {
        let (n, name, step) = (node.clone(), scope.to_string(), step.to_vec());
        let found = db(node, move |s| {
            let newest = rights_of(&n).and_then(|at| at.scope(&name).ok()?.lock()).ok_or(StoreErr::NoScope)?.1;
            step.iter().map(|id| held(s.index(), &key, id, &newest)).collect::<Result<Vec<_>, StoreErr>>()
        });
        said.extend(found.await.map_err(|e| store_err(&e))?);
    }
    Ok(raw_json(StatusCode::OK, HaveSaid::Orders(said).answer()))
}
