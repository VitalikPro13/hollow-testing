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
use rusqlite::Connection;

use crate::blobfmt::{self, BlobId};
use crate::http::{
    ADMIN_SLOT_WAIT, Authed, Ctx, Draw, Shared, admin_body, admin_length, authorize, authorize_as, authorize_member, body_slot,
    coming_to, content_length, db, no, raw_json, refused, store_err,
};
use crate::node::hbp_auth::{HbpRequest, lower_hex};
use crate::node::pool_wire::{
    Absent, BUSY_S, Freed, Have, HaveSaid, Held, Inside, MAX_HAVE_WIRE, MAX_SCOPE_WIRE, Pass2, PassNo, Place, PutScope, Refused, ScopeMade,
    ScopeMark, ScopeState, marked_answer, read_challenge, scope_hex, scope_of_hex, who,
};
use crate::reads::absent;
use crate::store::{At, ScopeRow, Seat, StoreErr, Took};
use crate::{Node, envelope};

/// What a request with a pass is for, so that a pass can one day be good for less than a
/// member's without a change of the routes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum For {
    /// Every step of an upload: its parts, its end, and giving it up.
    Upload,
    Have,
    Mark,
    State,
}

/// Who may do what in the scopes of servers. The box asks it at every request and, for an
/// upload, once more before it commits; it remembers no answer.
///
/// Track N builds the real one. It keeps what it is shown in the index (`links`, `orders`,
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
}

/// The one gate of everything about servers: without an authority nothing passes.
pub(crate) fn servers(node: &Node) -> Result<&dyn ServerAuthority, Response> {
    #[cfg(test)]
    if crate::mutant(1) && node.servers.is_none() {
        static ANY: std::sync::OnceLock<crate::test_servers::TestServers> = std::sync::OnceLock::new();
        return Ok(ANY.get_or_init(Default::default));
    }
    node.servers.as_deref().ok_or_else(|| no(NOT_BUILT))
}

/// Of a route this program does not have yet.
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

/// The name of a route's scope, where this box serves servers at all.
fn route(node: &Node, h: &str) -> Result<(String, [u8; 32]), Response> {
if !crate::mutant(2) {
    servers(node)?;
}

    let scope = scope_of_hex(h).ok_or_else(|| no(Refused::Absent(Absent::NotFound)))?;
    let key = scope_key(&scope).ok_or_else(|| no(Refused::Absent(Absent::NotFound)))?;
    Ok((scope, key))
}

/// `/lock`, `/orders`, and `have` for orders: with the real authority.
pub(crate) async fn not_built() -> Response {
    if crate::mutant(3) {
        return raw_json(StatusCode::OK, "{}".into());
    }
    no(NOT_BUILT)
}

fn no_body(headers: &HeaderMap) -> Result<(), Response> {
    match content_length(headers)? {
        None | Some(0) => Ok(()),
        Some(_) if crate::mutant(5) => Ok(()),
        Some(_) => Err(no(Refused::BadBody)),
    }
}

/// Reads a JSON body whose hash the request's signature binds. The caller holds a slot.
async fn bound_body(node: &Shared, who: &Authed, body: Body, cl: u64) -> Result<Vec<u8>, Response> {
    let (raw, hash) = admin_body(body, cl).await.map_err(|r| refused(node, r))?;
    if crate::mutant(6) || who.bound == Some(hash) { Ok(raw) } else { Err(refused(node, no(Refused::BodyHash))) }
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
    if !crate::mutant(7) && !ctx.query.is_empty() {
        return Err(no(Refused::BadBody));
    }
    let (parts, body) = req.into_parts();
    let cl = admin_length(&parts.headers, if crate::mutant(8) { usize::MAX } else { MAX_SCOPE_WIRE })?;
    let who = if crate::mutant(9) {
        crate::http::anybody(node, ctx, &parts.headers, "PUT", cl)?
    } else {
        authorize_as(node, ctx, &parts.headers, "PUT", cl, Draw::Files, true).await?
    };
    ctx.about(&scope);
    let raw = {
        let _slot = body_slot(node, &who).await?;
        bound_body(node, &who, body, cl).await?
    };
    let put = PutScope::parse(&scope, &raw).map_err(|e| refused(node, no(e.into())))?;
    let now = (node.clock)();
    // Judged and written in one turn: of two chains the second is judged against the first. The
    // turn goes along with the write, which goes on when this request is dropped.
    if crate::mutant(10) {
        servers(node)?.admit(&scope, &put, now as i64).map_err(|e| refused(node, no(e)))?;
    }
    let lock = if crate::mutant(11) { Arc::new(tokio::sync::Mutex::new(())) } else { node.scope_turn.clone() };
    let turn = Arc::new(lock.lock_owned().await);
    if !crate::mutant(12) {
        servers(node)?.admit(&scope, &put, now as i64).map_err(|e| refused(node, no(e)))?;
    }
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
    while !crate::mutant(13) && db(node, move |s| s.close_step(&key)).await.map_err(|e| store_err(&e))? {}
    let made = {
        let (n, turn, scope, put) = (node.clone(), turn.clone(), scope.clone(), put.clone());
        db(node, move |s| {
            let _turn = turn;
            let at = n.servers.as_deref().ok_or(StoreErr::NoScope)?;
            if crate::mutant(14) {
                at.install(s.index(), &scope, &put, now as i64)?;
            }
            let made = s.put_scope_with(&key, &row, |tx| if crate::mutant(15) { Ok(()) } else { at.install(tx, &scope, &put, now as i64) })?;
            if !crate::mutant(16) {
                at.load(s.index(), &scope)?;
            }
            Ok::<_, StoreErr>(made)
        })
    };
    let (created, new) = made.await.map_err(|e| refused(node, store_err(&e)))?;
    while !crate::mutant(17) && db(node, move |s| s.shrink_step(&key, now)).await.map_err(|e| store_err(&e))? {}
if !crate::mutant(18) {
    node.forget_status();
}

    let by = node.authority().roster().map(|r| r.master.clone());
    let made = by.and_then(|by| ScopeMade::sign(&node.node_key, &put.server, &by, created as i64));
    let made = made.ok_or_else(|| no(Refused::Other(500)))?;
    Ok(raw_json(if new { StatusCode::CREATED } else { StatusCode::OK }, made.answer()))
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
if !crate::mutant(19) {
    authorize(node, ctx, headers, "DELETE", 0).await?;
}

    ctx.about(&scope);
    let lock = if crate::mutant(20) { Arc::new(tokio::sync::Mutex::new(())) } else { node.scope_turn.clone() };
    let turn = Arc::new(lock.lock_owned().await);
    let took = {
        let (n, turn) = (node.clone(), turn.clone());
        db(node, move |s| {
            let _turn = turn;
            let took = s.close_scope(&key)?;
if !crate::mutant(21) {
            n.servers.as_deref().ok_or(StoreErr::NoScope)?.load(s.index(), &scope)?;
}

            Ok::<_, StoreErr>(took)
        })
    };
    let took = took.await.map_err(|e| store_err(&e))?.or_else(|| crate::mutant(22).then(Took::default)).ok_or_else(|| no(Refused::Absent(Absent::NotFound)))?;
    // Nobody finds it from here on; if this request ends early, the maintenance goes on with it.
    while !crate::mutant(23) && db(node, move |s| s.close_step(&key)).await.map_err(|e| store_err(&e))? {}
if !crate::mutant(24) {
    node.sent.lock().unwrap_or_else(|e| e.into_inner()).remove(&key);
}

if !crate::mutant(25) {
    node.forget_status();
}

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
if !crate::mutant(26) {
    authorize(node, ctx, headers, "POST", 0).await?;
}

    ctx.about(&scope);
    let _turn = if crate::mutant(27) { None } else { Some(node.scope_turn.lock().await) };
    let now = (node.clock)();
    let mut all = Took::default();
    loop {
        let step = db(node, move |s| if crate::mutant(28) || s.has_scope(&key)? { s.clear_step(&key, now) } else { Err(StoreErr::NoScope) });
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
    if member && !crate::mutant(29) {
        authorize_member(node, ctx, headers, "GET", 0, &scope, For::State).await?;
    }
    let now = (node.clock)();
    let of = node.clone();
    let read = db(node, move |s| {
        // Under the store's lock, where the housekeeping moves it into the index: never told twice.
        let sent = of.sent.lock().unwrap_or_else(|e| e.into_inner()).get(&key).filter(|_| !crate::mutant(31)).map_or(0, |n| n.load(Ordering::Relaxed));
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
        inside: (member || crate::mutant(30)).then_some(Inside { writers: n.writers, taken: n.taken, sent: n.sent }),
    };
    let (body, sig) = state.sign(&node.node_key, &c).ok_or_else(|| no(Refused::Other(500)))?;
    let mut r = raw_json(StatusCode::OK, body);
    if let Ok(v) = HeaderValue::from_str(&hex::encode(sig)) {
        r.headers_mut().insert("hbp-sig", v);
    }
    Ok(r)
}

/// Files of one `have` that one hold of the store lock looks up; readers wait for it.
const HAVE_STEP: usize = 32;

/// `POST /s/<h>/have`, with a pass: what became of the asker's files here.
pub(crate) async fn have(State(node): State<Shared>, Path(h): Path<String>, ctx: Ctx, req: Request) -> Response {
    match have_as(&node, &h, &ctx, req).await {
        Ok(r) | Err(r) => r,
    }
}

async fn have_as(node: &Shared, h: &str, ctx: &Ctx, req: Request) -> Result<Response, Response> {
    let (scope, key) = route(node, h)?;
    if !crate::mutant(32) && !ctx.query.is_empty() {
        return Err(no(Refused::BadBody));
    }
    let (parts, body) = req.into_parts();
    let cl = admin_length(&parts.headers, if crate::mutant(33) { usize::MAX } else { MAX_HAVE_WIRE })?;
    let who = authorize_member(node, ctx, &parts.headers, "POST", cl, &scope, For::Have).await?;
    let person = who.server.as_ref().map(|m| m.who).ok_or_else(|| no(Refused::BadPass))?;
    let raw = {
        let slots = if crate::mutant(34) { Arc::new(tokio::sync::Semaphore::new(1)) } else { node.member_slots.clone() };
        let slot = tokio::time::timeout(ADMIN_SLOT_WAIT, slots.acquire_owned()).await;
        let Ok(Ok(_slot)) = slot else { return Err(refused(node, no(Refused::Busy { retry_s: BUSY_S }))) };
        bound_body(node, &who, body, cl).await?
    };
    let blobs = match Have::parse(&raw).map_err(|e| refused(node, no(e.into())))? {
        Have::Blobs(v) => v,
        Have::Orders(_) if !crate::mutant(4) => return Err(no(NOT_BUILT)),
        Have::Orders(_) => Vec::new(),
    };
    let mut said = Vec::with_capacity(blobs.len());
    for step in blobs.chunks(HAVE_STEP) {
        let step = step.to_vec();
        let found = db(node, move |s| {
            if !crate::mutant(35) && !s.has_scope(&key)? {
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
if !crate::mutant(36) {
    servers(node)?;
}

    let not_found = || no(Refused::Absent(Absent::NotFound));
    let id = BlobId::parse(name).ok_or_else(not_found)?;
    let Place { scope, slot } = Place::read_query(&ctx.query).ok_or_else(|| no(Refused::BadBody))?;
    let key = scope_key(&scope).ok_or_else(not_found)?;
    no_body(headers)?;
    let person = if pass_server(headers).is_some() {
        let who = authorize_member(node, ctx, headers, "POST", 0, &scope, For::Mark).await?;
        Some(who.server.as_ref().map(|m| m.who).ok_or_else(|| no(Refused::BadPass))?)
    } else {
if !crate::mutant(37) {
        authorize(node, ctx, headers, "POST", 0).await?;
}

        ctx.about(&scope);
        None
    };
    let now = (node.clock)();
    let of = node.clone();
    let at = db(node, move |s| {
        if !crate::mutant(38) && !s.has_scope(&key)? {
            return Err(StoreErr::NoScope);
        }
        for who in coming_to(&of, &key, &slot, &id, person.as_ref()) {
if !crate::mutant(39) {
            s.close_place(&Seat { scope: key, slot, who }, &id, now)?;
}

        }
        s.mark_deleted(&key, &slot, &id, person.as_ref(), now)
    });
    match at.await.map_err(|e| store_err(&e))? {
        At::Deleted => Ok(raw_json(StatusCode::OK, marked_answer())),
        // Somebody else's file, or one that still comes from somebody else: none of the asker's.
        At::Here | At::Uploading { .. } | At::Nothing if crate::mutant(40) => Ok(raw_json(StatusCode::OK, marked_answer())),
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
            let bytes = if crate::mutant(42) { n.load(Ordering::Relaxed) } else { n.swap(0, Ordering::Relaxed) };
            if there && !crate::mutant(41) && let Err(e) = s.count_sent(&h, bytes, now) {
                n.fetch_add(bytes, Ordering::Relaxed);
                return Err(e);
            }
        }
        Ok::<_, StoreErr>(())
    })
    .await?;
    while db(node, move |s| s.tidy_step(now)).await? {}
    Ok(())
}
