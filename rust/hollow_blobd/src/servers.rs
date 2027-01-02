//! Scopes of servers on the box: who asks about rights ([`ServerAuthority`]) and the routes
//! under `/s/<h>`, with the mark of a deleted post. What is stored where is the store's
//! business, and every body, answer and refusal is `pool_wire.rs`'s.
//!
//! A program without an authority serves no servers: each route, each upload with a place and
//! each read with one goes through [`servers`] first.

// Handlers answer refusals as finished responses; boxing them buys nothing here.
#![allow(clippy::result_large_err)]

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use axum::body::Body;
use axum::extract::{Path, Request, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode};
use axum::response::Response;
use rusqlite::{Connection, OptionalExtension};
use tokio::sync::OwnedSemaphorePermit;

use crate::blobfmt::{self, BlobId};
use crate::http::{
    ADMIN_SLOT_WAIT, Authed, Ctx, Draw, Held as Counted, Shared, admin_body, admin_length, authorize, authorize_as, authorize_member, body_slot,
    coming_to, content_length, db, no, raw_json, refused, store_err,
};
use crate::limits::AdminSlot;
use crate::node::hbp_auth::{HbpRequest, RosterAuthority, WriteAuthority, lower_hex};
use crate::node::pool_wire::{
    Absent, BUSY_S, Freed, Have, HaveSaid, Held, Inside, MAX_HAVE_WIRE, MAX_SCOPE_WIRE, Pass2, PassNo, Place, PutScope, Refused, ScopeMade,
    ScopeMark, ScopeState, marked_answer, read_challenge, scope_hex, scope_of_hex, who,
};
use crate::reads::absent;
use crate::server_auth::{self, ServerRights};
use crate::store::{At, ScopeRow, Seat, Store, StoreErr, Took};
use crate::{Node, envelope, orders};

/// A line nobody else stands in.
fn free_key() -> Vec<u8> {
    static N: AtomicU64 = AtomicU64::new(0);
    N.fetch_add(1, Ordering::Relaxed).to_le_bytes().to_vec()
}

/// What a request with a pass is for, so that a pass can one day be good for less than a
/// member's without a change of the routes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum For {
    /// Every step of an upload: its parts, its end, and giving it up.
    Upload,
    Have,
    Mark,
    State,
    /// Reading the letters that the box holds.
    Letters,
    /// Showing links, a roster or letters. Whoever may not write any more may still do that.
    Show,
}

/// Who may do what in the scopes of servers. The box asks it at every request and, for an
/// upload, once more before it commits; it remembers no answer.
///
/// The real one is [`ServerRights`]. It keeps what it is shown in the index (`links`, `orders`,
/// `marks`, and the owner and roster in `scopes`), and what it has in memory is a copy of that:
/// a box that was killed at any moment knows afterwards what its index says and nothing else.
/// The rows of a scope go with the scope, the authority deletes none.
pub(crate) trait ServerAuthority: Send + Sync {
    /// Whether the request's pass lets its device do `what` in `scope` now: the pass's shape and
    /// signatures, the lock it names, its times, `min` and every void (D 2.2).
    fn judge(&self, scope: &str, node_key: &[u8; 32], req: &HbpRequest<'_>, what: For, now_s: i64) -> Result<Pass2, PassNo>;
    /// Every check of the chain and the roster the box's owner brought; changes nothing. What
    /// it judges them against stays as it is until they are installed.
    fn admit(&self, scope: &str, put: &PutScope, now_s: i64) -> Result<(), Refused>;
    /// Writes what [`ServerAuthority::admit`] let through, in the transaction that gives the
    /// scope its space: both stand or neither. Nothing in memory changes here, since the commit
    /// can still fail.
    fn install(&self, tx: &Connection, scope: &str, put: &PutScope, now_s: i64) -> Result<(), StoreErr>;
    /// Makes what it has in memory of a scope what the index says: at the start, and in the same
    /// hold of the store as each commit about the scope. One that is gone or on its way out is
    /// forgotten. After an error it knows nothing of the scope and lets nobody in.
    fn load(&self, db: &Connection, scope: &str) -> Result<(), StoreErr>;
    /// What the box holds of the server's lock and orders (`Hbp-Scope`).
    fn mark(&self, scope: &str, now_s: i64) -> Option<ScopeMark>;
    /// The one that reads links, rosters and letters. A stand-in reads none, and the routes that
    /// take them are not there with it.
    fn rights(&self) -> Option<&ServerRights> {
        None
    }
}

/// The one gate of everything about servers: without an authority nothing passes.
pub(crate) fn servers(node: &Node) -> Result<&dyn ServerAuthority, Response> {
    node.servers.as_deref().ok_or_else(|| no(NOT_BUILT))
}

pub(crate) fn rights(node: &Node) -> Result<&ServerRights, Response> {
    servers(node)?.rights().ok_or_else(|| no(NOT_BUILT))
}

/// Of a route this program does not have.
const NOT_BUILT: Refused = Refused::Other(501);

/// A scope's key in the store: the 32 bytes its name stands for.
pub(crate) fn scope_key(scope: &str) -> Option<[u8; 32]> {
    lower_hex(scope_hex(scope)?)
}

/// The name of a scope the store holds.
pub(crate) fn scope_name(key: &[u8; 32]) -> String {
    scope_of_hex(&hex::encode(key)).unwrap_or_default()
}

/// The box's own file limit holds for everybody; this is the scope's beside it.
pub(crate) fn fits_scope(max_file: u64, ct_len: u64) -> bool {
    max_file == 0 || blobfmt::plain_len(ct_len).is_some_and(|p| p <= max_file)
}

/// Waits for a server's turn. Whoever needs the box's own ([`Node::scope_turn`]) too takes it after
/// this one: two that took them the other way round would wait for each other.
pub(crate) async fn turn_of(node: &Node, h: &[u8; 32]) -> Result<OwnedSemaphorePermit, Response> {
    node.server_turns.take(if crate::mutant(97) { &[0; 32] } else { h }).await.ok_or_else(|| no(Refused::Other(500)))
}

/// Forgets the rights in every server whose space ended, also where the operator's command ended
/// it behind the program's back.
pub(crate) fn forget_closed(node: &Node, s: &Store) -> Result<(), StoreErr> {
    let Some(at) = node.servers.as_deref() else { return Ok(()) };
    s.closing()?.iter().try_for_each(|h| at.load(s.index(), &scope_name(h)))
}

/// The name of a route's scope, where this box serves servers at all.
pub(crate) fn route(node: &Node, h: &str) -> Result<(String, [u8; 32]), Response> {
    servers(node)?;
    let scope = scope_of_hex(h).ok_or_else(|| no(Refused::Absent(Absent::NotFound)))?;
    let key = scope_key(&scope).ok_or_else(|| no(Refused::Absent(Absent::NotFound)))?;
    Ok((scope, key))
}

/// What `/status` says the box can do beyond its owner's own space.
pub(crate) fn features(node: &Node) -> Vec<&'static str> {
    let Some(at) = node.servers.as_deref() else { return Vec::new() };
    let removal = at.rights().is_some_and(|r| crate::mutant(98) || r.removal);
    if removal { vec!["server1", "removal1"] } else { vec!["server1"] }
}

pub(crate) fn no_body(headers: &HeaderMap) -> Result<(), Response> {
    match content_length(headers)? {
        None | Some(0) => Ok(()),
        Some(_) => Err(no(Refused::BadBody)),
    }
}

/// Reads a JSON body whose hash the request's signature binds. The caller holds a slot.
async fn bound_body(node: &Shared, who: &Authed, body: Body, cl: u64) -> Result<Vec<u8>, Response> {
    let (raw, hash) = admin_body(body, cl).await.map_err(|r| refused(node, r))?;
    if who.bound == Some(hash) { Ok(raw) } else { Err(refused(node, no(Refused::BodyHash))) }
}

/// Small bodies, and pages of letters, that one device may have on their way at once in one server;
/// all devices whose passes are over have as many bodies together.
pub(crate) const FEW: u32 = 2;

/// A member's place for a small body. By device and never by the person a pass names, for anybody
/// with a change key signs a pass in anybody's name.
pub(crate) struct MemberPlace {
    _mine: (Counted<String>, Option<Counted<String>>),
    _lines: (OwnedSemaphorePermit, Option<OwnedSemaphorePermit>),
    _place: OwnedSemaphorePermit,
}

/// Waits for one. `over` = the pass that came is out of time or was ended: whoever is staff no
/// more keeps old keys, and what he makes of them takes no more than half of his server's places.
async fn member_place(node: &Shared, ctx: &Ctx, scope: &str, device: &str, over: bool) -> Result<MemberPlace, Response> {
    let busy = || refused(node, no(Refused::Busy { retry_s: BUSY_S }));
    let few = |who: &str| Counted::take(node, |n| &n.shown_bodies, &format!("{scope}:{who}"), if crate::mutant(99) && who != "over" { u32::MAX } else { FEW }).ok_or_else(busy);
    let mine = (few(device)?, if over && !crate::mutant(100) { Some(few("over")?) } else { None });
    // What everybody shares comes last, so nobody holds it while he waits for his own server's.
    let places = async {
        let server = node.server_slots.take(if crate::mutant(101) { crate::servers::free_key() } else { scope.as_bytes().to_vec() }.as_slice()).await?;
        let address = match node.address(ctx.ip) {
            Some(_) if crate::mutant(102) => None,
            Some(share) => Some(node.address_slots.take(&share).await?),
            None => None,
        };
        Some(((server, address), node.member_slots.clone().acquire_owned().await.ok()?))
    };
    match tokio::time::timeout(ADMIN_SLOT_WAIT, places).await {
        Ok(Some((lines, place))) => Ok(MemberPlace { _mine: mine, _lines: lines, _place: place }),
        _ => Err(busy()),
    }
}

/// Where a body waits whose content proves itself.
enum ShownHold {
    Member(#[allow(dead_code)] MemberPlace),
    Stranger(#[allow(dead_code)] AdminSlot),
}

/// A pass of this server that came with such a body.
struct ShownPass {
    /// Whose signature was read.
    device: String,
    /// It is out of time or was ended.
    over: bool,
    /// The hash of the body it was signed over.
    bound: [u8; 32],
}

/// The body of a request that anybody may make, for a server the box has, and whether a pass of
/// that server came with it. A pass opens nothing here, it only waits in another line: so no
/// stranger can keep the members' apps from bringing what ends a thief's rights. Who uses that
/// line up shuts out the holders of a pass of his own server at most, and they can still come
/// without one. An address that had its refusals is still heard, for the links it brings may be
/// what its passes lack, and a refusal here counts nothing against it.
pub(crate) async fn shown_body(node: &Shared, ctx: &Ctx, req: Request, scope: &str, most: usize) -> Result<(Vec<u8>, bool), Response> {
    rights(node)?.scope(scope).map_err(|e| refused(node, no(e)))?;
    if !ctx.query.is_empty() {
        return Err(no(Refused::BadBody));
    }
    let (parts, body) = req.into_parts();
    let cl = admin_length(&parts.headers, most)?;
    ctx.about(scope);
    let now = (node.clock)() as i64;
    let shows = shows_pass(node, ctx, &parts.headers, cl, scope, now);
    let in_time = match &shows {
        Some(p) => {
            let (device, all) = (format!("{scope}:{}", p.device), format!("{scope}:{}", if p.over && !crate::mutant(106) { "over" } else { "good" }));
            // A device that is over its own minute uses up nothing of the others'.
            (crate::mutant(103) || !node.shown.over(device.as_bytes(), now)) && (crate::mutant(104) || node.shown_in_server.take(all.as_bytes(), now)) && (crate::mutant(105) || node.shown.take(device.as_bytes(), now))
        }
        // Behind a proxy a stranger has no address, and the few slots are all that bounds him.
        None => node.address(ctx.ip).is_none_or(|share| crate::mutant(107) || node.shown.take(&share, now)),
    };
    if !in_time {
        return Err(refused(node, no(Refused::SlowDown)));
    }
    let _hold = match &shows {
        Some(p) => ShownHold::Member(member_place(node, ctx, scope, &p.device, p.over).await?),
        None => {
            let slot = node.shown_slots.take(ctx.ip, ADMIN_SLOT_WAIT).await;
            ShownHold::Stranger(slot.ok_or_else(|| refused(node, no(Refused::Busy { retry_s: BUSY_S })))?)
        }
    };
    let (raw, hash) = admin_body(body, cl).await.map_err(|r| refused(node, r))?;
    match &shows {
        Some(p) if !crate::mutant(108) && p.bound != hash => Err(refused(node, no(Refused::BodyHash))),
        _ => Ok((raw, shows.is_some())),
    }
}

/// The pass of this server that came with a request, if its signatures hold. One that is out of
/// time or was ended will do, since the box can still check it; that of a device that is out will
/// not.
fn shows_pass(node: &Node, ctx: &Ctx, headers: &HeaderMap, cl: u64, scope: &str, now: i64) -> Option<ShownPass> {
    let env = envelope::parse(headers, now).ok()?;
    let bound = env.body_binding?;
    let req = env.request("POST", &ctx.path, &ctx.query, cl, Some(bound));
    match servers(node).ok()?.judge(scope, &node.node_pub, &req, For::Show, now) {
        Ok(p) => Some(ShownPass { device: p.sub, over: false, bound }),
        // Both signatures were read before any of these is said.
        Err(PassNo::Expired | PassNo::NotYetValid | PassNo::Ended) if !crate::mutant(109) => {
            Pass2::parse(&env.pass, crate::node::pool_wire::Class::Member).ok().map(|p| ShownPass { device: p.sub, over: true, bound })
        }
        Err(_) => None,
    }
}

/// `PUT /s/<h>`, by a device of the box's owner: gives a server space, other limits, or a
/// chain that replaces the held one. Only free space is given, and nothing is evicted for it.
pub(crate) async fn put_scope(State(node): State<Shared>, Path(h): Path<String>, ctx: Ctx, req: Request) -> Response {
    match put_scope_as(&node, &h, &ctx, req).await {
        Ok(r) | Err(r) => r,
    }
}

async fn put_scope_as(node: &Shared, h: &str, ctx: &Ctx, req: Request) -> Result<Response, Response> {
    let (scope, key) = route(node, h)?;
    if !ctx.query.is_empty() {
        return Err(no(Refused::BadBody));
    }
    let (parts, body) = req.into_parts();
    let cl = admin_length(&parts.headers, MAX_SCOPE_WIRE)?;
    let who = authorize_as(node, ctx, &parts.headers, "PUT", cl, Draw::Files, true).await?;
    ctx.about(&scope);
    let raw = {
        let _slot = body_slot(node, &who).await?;
        bound_body(node, &who, body, cl).await?
    };
    let put = PutScope::parse(&scope, &raw).map_err(|e| refused(node, no(e.into())))?;
    let now = (node.clock)();
    // Judged and written in one turn: of two chains the second is judged against the first. The
    // turns go along with the write, which goes on when this request is dropped.
    let mut first = if crate::mutant(111) { Some(Arc::new(node.scope_turn.clone().lock_owned().await)) } else { None };
    let server_turn = if crate::mutant(112) { None } else { Some(turn_of(node, &key).await?) };
    let turn = match first.take() {
        Some(turn) => turn,
        None => Arc::new(node.scope_turn.clone().lock_owned().await),
    };
    servers(node)?.admit(&scope, &put, now as i64).map_err(|e| refused(node, no(e)))?;
    let row = ScopeRow {
        server: put.server.clone(),
        owner: put.owner.clone(),
        roster: put.roster.text().to_string(),
        bytes: put.bytes,
        max_file: put.max_file,
        keep_days: put.keep_days,
        created: now,
    };
    // One of this name that is still on its way out goes first.
    loop {
        let n = node.clone();
        let more = db(node, move |s| {
            forget_closed(&n, s)?;
            s.close_step(&key)
        });
        if !more.await.map_err(|e| store_err(&e))? {
            break;
        }
    }
    let made = {
        let (n, turn, scope, put) = (node.clone(), turn.clone(), scope.clone(), put.clone());
        db(node, move |s| {
            let _turns = (server_turn, turn);
            let at = n.servers.as_deref().ok_or(StoreErr::NoScope)?;
            let made = s.put_scope_with(&key, &row, |tx| {
if !crate::mutant(113) {
                still_owned(tx, &n.node_pub)?;
}

                at.install(tx, &scope, &put, now as i64)
            })?;
            at.load(s.index(), &scope)?;
            server_auth::go_on_falling(&n, key);
            Ok::<_, StoreErr>(made)
        })
    };
    let (created, new) = made.await.map_err(|e| refused(node, store_err(&e)))?;
    while db(node, move |s| s.shrink_step(&key, now)).await.map_err(|e| store_err(&e))? {}
    node.forget_status();
    let by = node.authority().roster().map(|r| r.master.clone());
    let made = by.and_then(|by| ScopeMade::sign(&node.node_key, &put.server, &by, created as i64));
    let made = made.ok_or_else(|| no(Refused::Other(500)))?;
    Ok(raw_json(if new { StatusCode::CREATED } else { StatusCode::OK }, made.answer()))
}

/// The box has an owner at the moment this is written: the operator's command may have released
/// him, and with him every server, after his request was found good.
fn still_owned(tx: &Connection, node_key: &[u8; 32]) -> Result<(), StoreErr> {
    let saved: Option<Vec<u8>> = tx.query_row("SELECT v FROM kv WHERE k = 'authority'", [], |r| r.get(0)).optional()?;
    if RosterAuthority::new(*node_key, saved.as_deref()).scope().is_some() { Ok(()) } else { Err(StoreErr::NoScope) }
}

/// `DELETE /s/<h>`, by a device of the box's owner: the server's space and all it holds.
pub(crate) async fn delete_scope(State(node): State<Shared>, Path(h): Path<String>, ctx: Ctx, headers: HeaderMap) -> Response {
    match delete_scope_as(&node, &h, &ctx, &headers).await {
        Ok(r) | Err(r) => r,
    }
}

async fn delete_scope_as(node: &Shared, h: &str, ctx: &Ctx, headers: &HeaderMap) -> Result<Response, Response> {
    let (scope, key) = route(node, h)?;
    no_body(headers)?;
    authorize(node, ctx, headers, "DELETE", 0).await?;
    ctx.about(&scope);
    let server_turn = if crate::mutant(114) { None } else { Some(turn_of(node, &key).await?) };
    let box_turn = if crate::mutant(115) { Arc::new(tokio::sync::Mutex::new(())) } else { node.scope_turn.clone() };
    let turn = Arc::new(box_turn.lock_owned().await);
    let took = {
        let (n, turn) = (node.clone(), turn.clone());
        db(node, move |s| {
            let _turns = (server_turn, turn);
            let took = s.close_scope(&key)?;
            n.servers.as_deref().ok_or(StoreErr::NoScope)?.load(s.index(), &scope)?;
            Ok::<_, StoreErr>(took)
        })
    };
    let took = took.await.map_err(|e| store_err(&e))?.ok_or_else(|| no(Refused::Absent(Absent::NotFound)))?;
    // Nobody finds it from here on; if this request ends early, the maintenance goes on with it.
    while db(node, move |s| s.close_step(&key)).await.map_err(|e| store_err(&e))? {}
    node.sent.lock().unwrap_or_else(|e| e.into_inner()).remove(&key);
    node.forget_status();
    Ok(raw_json(StatusCode::OK, Freed { bytes: took.bytes, files: took.files }.answer()))
}

/// `POST /s/<h>/clear`, by a device of the box's owner: removes for good what authors deleted.
pub(crate) async fn clear_scope(State(node): State<Shared>, Path(h): Path<String>, ctx: Ctx, headers: HeaderMap) -> Response {
    match clear_scope_as(&node, &h, &ctx, &headers).await {
        Ok(r) | Err(r) => r,
    }
}

async fn clear_scope_as(node: &Shared, h: &str, ctx: &Ctx, headers: &HeaderMap) -> Result<Response, Response> {
    let (scope, key) = route(node, h)?;
    no_body(headers)?;
    authorize(node, ctx, headers, "POST", 0).await?;
    ctx.about(&scope);
    let now = (node.clock)();
    let mut all = Took::default();
    loop {
        // One step a turn: whoever brings links meanwhile waits for no long clearing.
        let _turn = if crate::mutant(116) { None } else { Some(turn_of(node, &key).await?) };
        let step = db(node, move |s| if s.has_scope(&key)? { s.clear_step(&key, now) } else { Err(StoreErr::NoScope) });
        let took = step.await.map_err(|e| store_err(&e))?;
        if took.files == 0 {
            return Ok(raw_json(StatusCode::OK, Freed { bytes: all.bytes, files: all.files }.answer()));
        }
        all.files += took.files;
        all.bytes += took.bytes;
    }
}

/// `GET /s/<h>/state?c=`: open, signed over the asker's challenge; who shows a pass reads the
/// numbers for members too, under the same signature.
pub(crate) async fn state(State(node): State<Shared>, Path(h): Path<String>, ctx: Ctx, headers: HeaderMap) -> Response {
    match state_as(&node, &h, &ctx, &headers).await {
        Ok(r) | Err(r) => r,
    }
}

async fn state_as(node: &Shared, h: &str, ctx: &Ctx, headers: &HeaderMap) -> Result<Response, Response> {
    let (scope, key) = route(node, h)?;
    let not_found = || no(Refused::Absent(Absent::NotFound));
    let c = read_challenge(&ctx.query).ok_or_else(|| no(Refused::BadBody))?;
    let member = headers.contains_key("hbp-pass");
    if member {
        authorize_member(node, ctx, headers, "GET", 0, &scope, For::State).await?;
    }
    let now = (node.clock)();
    let of = node.clone();
    let read = db(node, move |s| {
        // Under the store's lock, where the housekeeping moves it into the index: never told twice.
        let sent = of.sent.lock().unwrap_or_else(|e| e.into_inner()).get(&key).map_or(0, |n| n.load(Ordering::Relaxed));
        Ok::<_, StoreErr>(s.server_of(&key)?.zip(s.scope_numbers(&key, sent, now)?))
    });
    let (server, n) = read.await.map_err(|e| store_err(&e))?.ok_or_else(not_found)?;
    let mark = servers(node)?.mark(&scope, now as i64).ok_or_else(not_found)?;
    let master = node.authority().roster().map(|r| r.master.clone());
    let owner = master.and_then(|m| who(&server, &m)).ok_or_else(not_found)?;
    let state = ScopeState {
        scope,
        now: now as i64,
        mark,
        owner,
        quota: n.bytes,
        used: n.used,
        deleted: n.deleted,
        accepting: n.accepting,
        inside: member.then_some(Inside { writers: n.writers, taken: n.taken, sent: n.sent }),
    };
    let (body, sig) = state.sign(&node.node_key, &c).ok_or_else(|| no(Refused::Other(500)))?;
    let mut r = raw_json(StatusCode::OK, body);
    if let Ok(v) = HeaderValue::from_str(&hex::encode(sig)) {
        r.headers_mut().insert("hbp-sig", v);
    }
    Ok(r)
}

/// Files or letters of one `have` that one hold of the store lock looks up; readers wait for it.
pub(crate) const HAVE_STEP: usize = 32;

/// `POST /s/<h>/have`, with a pass: what became of the asker's files here, or which letters the
/// box holds.
pub(crate) async fn have(State(node): State<Shared>, Path(h): Path<String>, ctx: Ctx, req: Request) -> Response {
    match have_as(&node, &h, &ctx, req).await {
        Ok(r) | Err(r) => r,
    }
}

async fn have_as(node: &Shared, h: &str, ctx: &Ctx, req: Request) -> Result<Response, Response> {
    let (scope, key) = route(node, h)?;
    if !ctx.query.is_empty() {
        return Err(no(Refused::BadBody));
    }
    let (parts, body) = req.into_parts();
    let cl = admin_length(&parts.headers, MAX_HAVE_WIRE)?;
    let who = authorize_member(node, ctx, &parts.headers, "POST", cl, &scope, For::Have).await?;
    let person = who.server.as_ref().map(|m| m.who).ok_or_else(|| no(Refused::BadPass))?;
    let raw = {
        let _place = if crate::mutant(110) { None } else { Some(member_place(node, ctx, &scope, &who.device, false).await?) };
        bound_body(node, &who, body, cl).await?
    };
    let blobs = match Have::parse(&raw).map_err(|e| refused(node, no(e.into())))? {
        Have::Blobs(v) => v,
        Have::Orders(ids) => return orders::have(node, &scope, key, ids).await,
    };
    let mut said = Vec::with_capacity(blobs.len());
    for step in blobs.chunks(HAVE_STEP) {
        let step = step.to_vec();
        let found = db(node, move |s| {
            if !s.has_scope(&key)? {
                return Err(StoreErr::NoScope);
            }
            step.iter().map(|(id, slot)| s.at_place(&key, slot, &BlobId(*id), Some(&person))).collect::<Result<Vec<_>, StoreErr>>()
        });
        let found = found.await.map_err(|e| store_err(&e))?;
        said.extend(found.into_iter().map(|at| match absent(node, at) {
            None => Held::Here,
            Some(Absent::Uploading { have, size }) => Held::Uploading { have, size },
            Some(Absent::Gone(why)) => Held::Gone(why),
            Some(Absent::NotFound) => Held::Unknown,
        }));
    }
    Ok(raw_json(StatusCode::OK, HaveSaid::Blobs(said).answer()))
}

/// `POST /b/<id>/mark?s=<h>&slot=`: the post of this place was deleted by its author, says the
/// same person's pass, or a device of the box's owner, whose app has read the signed deletion.
pub(crate) async fn mark_blob(State(node): State<Shared>, Path(name): Path<String>, ctx: Ctx, headers: HeaderMap) -> Response {
    match mark_blob_as(&node, &name, &ctx, &headers).await {
        Ok(r) | Err(r) => r,
    }
}

async fn mark_blob_as(node: &Shared, name: &str, ctx: &Ctx, headers: &HeaderMap) -> Result<Response, Response> {
    servers(node)?;
    let not_found = || no(Refused::Absent(Absent::NotFound));
    let id = BlobId::parse(name).ok_or_else(not_found)?;
    let Place { scope, slot } = Place::read_query(&ctx.query).ok_or_else(|| no(Refused::BadBody))?;
    let key = scope_key(&scope).ok_or_else(not_found)?;
    no_body(headers)?;
    let person = if pass_server(headers).is_some() {
        let who = authorize_member(node, ctx, headers, "POST", 0, &scope, For::Mark).await?;
        Some(who.server.as_ref().map(|m| m.who).ok_or_else(|| no(Refused::BadPass))?)
    } else {
        authorize(node, ctx, headers, "POST", 0).await?;
        ctx.about(&scope);
        None
    };
    let now = (node.clock)();
    let of = node.clone();
    let at = db(node, move |s| {
        if !s.has_scope(&key)? {
            return Err(StoreErr::NoScope);
        }
        for who in coming_to(&of, &key, &slot, &id, person.as_ref()) {
            s.close_place(&Seat { scope: key, slot, who }, &id, now)?;
        }
        s.mark_deleted(&key, &slot, &id, person.as_ref(), now)
    });
    match at.await.map_err(|e| store_err(&e))? {
        At::Deleted => Ok(raw_json(StatusCode::OK, marked_answer())),
        // Somebody else's file, or one that still comes from somebody else: none of the asker's.
        At::Here | At::Uploading { .. } | At::Nothing => Err(refused(node, not_found())),
        gone => Err(no(Refused::Absent(absent(node, gone).unwrap_or(Absent::NotFound)))),
    }
}

/// The server a request's pass is for, if it is one of version 2. Its class and everything else
/// is judged later, by the authority.
pub(crate) fn pass_server(headers: &HeaderMap) -> Option<String> {
    let wire = envelope::single(headers, "hbp-pass").ok()??;
    Pass2::parse(wire, crate::node::pool_wire::Class::Member).ok().map(|p| p.scope)
}

/// One pass of the store's own housekeeping, step by step so that readers get their turn.
pub(crate) async fn tidy(node: &Shared) -> Result<(), StoreErr> {
    let now = (node.clock)();
    let sent: Vec<([u8; 32], Arc<AtomicU64>)> = {
        let mut m = node.sent.lock().unwrap_or_else(|e| e.into_inner());
        // A reader still holds the counter of a scope it is being served from.
        m.retain(|_, n| Arc::strong_count(n) > 1 || n.load(Ordering::Relaxed) > 0);
        m.iter().map(|(h, n)| (*h, n.clone())).collect()
    };
    db(node, move |s| {
        for (h, n) in sent {
            let there = s.has_scope(&h)?;
            let bytes = n.swap(0, Ordering::Relaxed);
            if there && let Err(e) = s.count_sent(&h, bytes, now) {
                n.fetch_add(bytes, Ordering::Relaxed);
                return Err(e);
            }
        }
        Ok::<_, StoreErr>(())
    })
    .await?;
    if !crate::mutant(117) {
        db(node, |s| s.remove_left()).await;
    }
    loop {
        let n = node.clone();
        // Forgotten in the hold that takes the first of its rows away, or a server given again
        // would be judged by what is left of it in memory.
        let more = db(node, move |s| {
            if !crate::mutant(118) {
                forget_closed(&n, s)?;
            }
            s.tidy_step(now)
        });
        if !more.await? {
            break;
        }
    }
    server_auth::tidy(node).await
}
