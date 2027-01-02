//! Who may use a server's space, with real signatures throughout: links, rosters, passes and
//! letters as the apps make them, and as people make them who want the box to believe more.

use base64::Engine;
use base64::engine::general_purpose::{STANDARD as B64, URL_SAFE_NO_PAD};
use serde_json::{Value, json};

use super::*;
use crate::config::Shares;
use crate::crdt::anchor::derive_server_id;
use crate::http::db;
use crate::identity::roster::{sign_recovery, sign_removal};
use crate::node::pool_wire::{
    Absent, BUSY_S, Carried, Class, Cursor, Have, HaveSaid, Held, ORDERS_PER_KEY_DAY, Order, OrderBody, OrderHeld, OrderSaid, OrdersPage, Pass2,
    Place, PutScope, Refused, ScopeMark, ShowLock, UploadTo, Why, post_orders, post_slot, read_orders_answer, scope_hex, server_scope,
    sign_request, who,
};
use crate::orders::{MAX_ENDS, MAX_ERASES, MAX_MARKS};
use crate::server_auth::ServerRights;
use crate::store::{At, MAX_ROWS, PEOPLE_PER_DAY, Seat};

const DAY: u64 = 86_400;

// ------------------------------------------------------------------ a server and its people

/// A lock as the app that made it knows it.
#[derive(Clone)]
struct Lock {
    link: Value,
    change: [u8; 32],
}

impl Lock {
    fn n(&self) -> u64 {
        self.link["n"].as_u64().unwrap()
    }

    fn key(&self) -> NativeKeypair {
        NativeKeypair::from_secret_bytes(&self.change)
    }

    fn with(mut self, name: &str, v: Value) -> Lock {
        self.link[name] = v;
        self
    }

    fn without_proof(mut self) -> Lock {
        self.link.as_object_mut().unwrap().remove("dev");
        self
    }
}

fn key_text(k: &NativeKeypair) -> String {
    B64.encode(k.public_key_protobuf())
}

/// The bytes of `join_lock::LockLink::payload`, written down once more.
fn payload(server: &str, l: &Value) -> String {
    let head = format!("hollow-lock1\n{server}\n{}\n{}\n{}\n", l["n"], l["door"].as_str().unwrap(), l["change"].as_str().unwrap());
    match l["owner"].as_str() {
        Some(owner) => format!("{head}base\n{owner}\n{}", l["nonce"].as_str().unwrap_or("")),
        None => format!("{head}next"),
    }
}

struct Server {
    owner: NativeKeypair,
    nonce: String,
    id: String,
    scope: String,
}

/// The server owner's recovery phrase and his two devices.
fn phrase() -> NativeKeypair {
    kp(171)
}
fn first() -> NativeKeypair {
    kp(172)
}
fn second() -> NativeKeypair {
    kp(173)
}
/// A moderator and his device.
fn moderator() -> (NativeKeypair, NativeKeypair) {
    (kp(174), kp(175))
}
/// A member with one device.
fn person(n: u8) -> (NativeKeypair, NativeKeypair) {
    (kp(180 + n), kp(200 + n))
}

impl Server {
    fn new() -> Server {
        let (owner, nonce) = (kp(170), "00112233445566778899aabbccddeeff".to_string());
        let id = derive_server_id(&owner.peer_id(), &nonce);
        Server { scope: server_scope(&id).unwrap(), owner, nonce, id }
    }

    fn h(&self) -> &str {
        scope_hex(&self.scope).unwrap()
    }

    /// Both of the owner's devices.
    fn roster(&self) -> Roster {
        let mut r = Roster::genesis(&self.owner, &phrase(), &first(), (T0 as i64 - 9_000) * 1000);
        let m = self.owner.peer_id();
        r.add_consent(sign_consent(&second(), &m));
        r.add_vouch(sign_vouch(&first(), &m, &r.base(), &second().peer_id()));
        r
    }

    /// The same after the phrase was typed on one of them: only `kept` counts.
    fn recovered(&self, kept: &NativeKeypair, at: u64) -> Roster {
        let mut r = self.roster();
        r.recoveries = vec![sign_recovery(&self.owner, &phrase(), at as i64 * 1000, &[kept.peer_id()], false)];
        r
    }

    fn proven(&self, mut link: Value, master: &NativeKeypair, device: &NativeKeypair) -> Value {
        let sig = device.sign(format!("hollow-lock-dev1\n{}\n{}", master.peer_id(), payload(&self.id, &link)).as_bytes());
        link["dev"] = json!({ "device": key_text(device), "master": master.peer_id(), "sig": B64.encode(sig) });
        link
    }

    fn fresh(&self, n: u64, name: &str) -> Lock {
        let change: [u8; 32] = Sha256::digest(format!("change {name} {n}")).into();
        let door = URL_SAFE_NO_PAD.encode(Sha256::digest(format!("door {name} {n}")));
        let link = json!({ "n": n, "door": door, "change": key_text(&NativeKeypair::from_secret_bytes(&change)) });
        Lock { link, change }
    }

    /// The owner's own link for a lock, made by `device`.
    fn signed_over(&self, lock: &Lock, device: &NativeKeypair) -> Lock {
        let mut link = json!({
            "n": lock.link["n"], "door": lock.link["door"], "change": lock.link["change"], "owner": key_text(&self.owner), "nonce": self.nonce,
        });
        link["sig"] = json!(B64.encode(self.owner.sign(payload(&self.id, &link).as_bytes())));
        Lock { link: self.proven(link, &self.owner, device), change: lock.change }
    }

    /// A new lock that the owner signs.
    fn base(&self, n: u64, name: &str, device: &NativeKeypair) -> Lock {
        self.signed_over(&self.fresh(n, name), device)
    }

    /// The lock after `prev`, by whoever holds `prev`'s change key.
    fn next(&self, prev: &Lock, name: &str) -> Lock {
        let Lock { mut link, change } = self.fresh(prev.n() + 1, name);
        link["sig"] = json!(B64.encode(prev.key().sign(payload(&self.id, &link).as_bytes())));
        let (master, device) = moderator();
        Lock { link: self.proven(link, &master, &device), change }
    }

    /// `len` locks from `n` on, the first one the owner's.
    fn chain(&self, n: u64, len: usize, name: &str) -> Vec<Lock> {
        let mut out = vec![self.base(n, name, &first())];
        while out.len() < len {
            out.push(self.next(out.last().unwrap(), name));
        }
        out
    }

    fn key(&self) -> [u8; 32] {
        hex::decode(self.h()).unwrap().try_into().unwrap()
    }

    fn slots(&self, posts: &[&str]) -> Vec<[u8; 16]> {
        posts.iter().map(|p| post_slot(&self.scope, p).unwrap()).collect()
    }

    fn erase(&self, posts: &[&str]) -> OrderBody {
        OrderBody::Erase { slots: self.slots(posts), entries: vec![[7; 32]] }
    }

    fn restore(&self, posts: &[&str]) -> OrderBody {
        OrderBody::RestoreSlots { slots: self.slots(posts) }
    }

    fn who(&self, p: &(NativeKeypair, NativeKeypair)) -> [u8; 16] {
        who(&self.id, &p.0.peer_id()).unwrap()
    }

    /// A pass under `lock`, signed a minute before `now`.
    fn pass(&self, lock: &Lock, p: &(NativeKeypair, NativeKeypair), now: u64) -> Pass2 {
        let iat = now as i64 - 60;
        let exp = iat + 90 * DAY as i64;
        Pass2::mint(&lock.key(), lock.n(), &self.scope, self.who(p), &p.1.peer_id(), Class::Member, iat, iat, exp).unwrap()
    }

    /// A moderator's letter.
    fn letter(&self, lock: &Lock, at_ms: i64, body: OrderBody) -> Order {
        Order::sign(&lock.key(), &moderator().1, None, &self.scope, lock.n(), at_ms, body).unwrap()
    }

    /// The owner's letter, from one of his devices.
    fn owners(&self, lock: &Lock, device: &NativeKeypair, at_ms: i64, body: OrderBody) -> Order {
        Order::sign(&lock.key(), device, Some(&self.owner), &self.scope, lock.n(), at_ms, body).unwrap()
    }

    fn void(&self, p: &(NativeKeypair, NativeKeypair), ln: u64) -> OrderBody {
        OrderBody::VoidWho { who: self.who(p), ln }
    }

    fn void_device(&self, p: &(NativeKeypair, NativeKeypair)) -> OrderBody {
        OrderBody::VoidDev { dev: p.1.peer_id(), who: self.who(p), cut: 0 }
    }
}

/// Another server, whose owner has the same phones.
fn another() -> Server {
    let (owner, nonce) = (kp(160), "ffeeddccbbaa99887766554433221100".to_string());
    let id = derive_server_id(&owner.peer_id(), &nonce);
    Server { scope: server_scope(&id).unwrap(), owner, nonce, id }
}

fn restore_device(p: &(NativeKeypair, NativeKeypair)) -> OrderBody {
    OrderBody::RestoreDev { dev: p.1.peer_id() }
}

fn carried(links: &[&Lock]) -> Vec<Carried> {
    links.iter().map(|l| Carried::link(l.link.to_string().as_bytes()).unwrap()).collect()
}

fn carried_roster(r: &Roster) -> Carried {
    Carried::roster(&serde_json::to_vec(r).unwrap()).unwrap()
}

fn all(chain: &[Lock]) -> Vec<&Lock> {
    chain.iter().collect()
}

// ------------------------------------------------------------------ a box that checks rights

struct Real {
    n: TestNode,
    s: Server,
}

/// What a request with a pass was told.
fn said(r: &Resp) -> (u16, String) {
    (r.status, r.error())
}

#[track_caller]
fn refused_as(r: &Resp, want: Refused) {
    assert_eq!((r.status, String::from_utf8_lossy(&r.body).into_owned()), (want.status(), want.body()));
}

impl Real {
    async fn on(cfg: Config, removal: bool, claim: bool) -> Real {
        let now = Arc::new(AtomicU64::new(T0));
        let clock = now.clone();
        let key = crate::load_or_create_node_key(&cfg.node_key_file).unwrap();
        let clock = Arc::new(move || clock.load(Ordering::SeqCst));
        let node = Node::open_with_rights(cfg, Shares::default(), key, clock, removal).unwrap();
        let running = server::start(node.clone()).await.unwrap();
        let n = TestNode { addr: running.addr, node, now, running: Some(running) };
        if claim {
            let token = n.mint_token().await;
            let r = n.claim(&kp(3), &token, &owner_roster()).await;
            assert_eq!(r.status, 200, "claim: {}", r.error());
        }
        Real { n, s: Server::new() }
    }

    /// A claimed box that gave the server space, with this chain.
    async fn with(tag: &str, chain: &[Lock]) -> Real {
        let b = Real::on(config(tag), true, true).await;
        let r = b.give(&all(chain)).await;
        assert_eq!(r.status, 201, "{}", r.error());
        b
    }

    fn rights(&self) -> &ServerRights {
        self.n.node.servers.as_deref().unwrap().rights().unwrap()
    }

    fn links(&self) -> Vec<u64> {
        self.rights().links(&self.s.scope).0.iter().map(|l| l.0).collect()
    }

    async fn give(&self, links: &[&Lock]) -> Resp {
        self.give_with(links, &self.s.roster(), 16 * MIB).await
    }

    async fn give_with(&self, links: &[&Lock], roster: &Roster, bytes: u64) -> Resp {
        let put = PutScope {
            server: self.s.id.clone(),
            owner: self.s.owner.peer_id(),
            links: carried(links),
            roster: carried_roster(roster),
            bytes,
            max_file: 0,
            keep_days: 0,
        };
        self.give_body(put.encode().unwrap().as_bytes()).await
    }

    async fn give_body(&self, body: &[u8]) -> Resp {
        let path = format!("/s/{}", self.s.h());
        let h = self.n.signed_body(&device(1), &self.n.pass(&device(1)), "PUT", &path, body);
        self.n.req("PUT", &path, &h, body).await
    }

    /// Shows links and a roster as anybody can.
    async fn show(&self, links: &[&Lock], roster: Option<&Roster>) -> Resp {
        let show = ShowLock { links: carried(links), roster: roster.map(carried_roster) };
        self.n.req("POST", &format!("/s/{}/lock", self.s.h()), &[], show.encode().unwrap().as_bytes()).await
    }

    /// The same by a holder of a pass.
    async fn show_with(&self, p: &(NativeKeypair, NativeKeypair), pass: &Pass2, links: &[&Lock], roster: Option<&Roster>) -> Resp {
        let show = ShowLock { links: carried(links), roster: roster.map(carried_roster) }.encode().unwrap();
        self.ask(p, pass, "POST", &format!("/s/{}/lock", self.s.h()), show.as_bytes(), true, &[]).await
    }

    #[track_caller]
    fn lock_is(&self, r: &Resp, lock: &Lock) -> ScopeMark {
        assert_eq!(r.status, 200, "{}", r.error());
        let mark = ScopeMark::read_answer(&r.body).unwrap();
        assert_eq!(mark.ln, lock.n());
        mark
    }

    #[allow(clippy::too_many_arguments)]
    async fn ask(
        &self,
        p: &(NativeKeypair, NativeKeypair),
        pass: &Pass2,
        method: &str,
        path: &str,
        body: &[u8],
        bound: bool,
        more: &[(String, String)],
    ) -> Resp {
        let mut h = self.heads(p, pass, method, path, body, bound);
        h.extend_from_slice(more);
        self.n.req(method, path, &h, body).await
    }

    fn heads(
        &self,
        p: &(NativeKeypair, NativeKeypair),
        pass: &Pass2,
        method: &str,
        path: &str,
        body: &[u8],
        bound: bool,
    ) -> Vec<(String, String)> {
        let (bare, query) = path.split_once('?').unwrap_or((path, ""));
        let (nonce, time) = (TestNode::nonce(), self.n.now() as i64);
        let hash: Option<[u8; 32]> = bound.then(|| Sha256::digest(body).into());
        let sig = sign_request(&p.1, pass, &self.n.node_key(), method, bare, query, body.len() as u64, hash.as_ref(), time, &nonce);
        let mut h = vec![
            ("Hbp-Pass".to_string(), pass.encode()),
            ("Hbp-Sig".to_string(), hex::encode(sig)),
            ("Hbp-Time".to_string(), time.to_string()),
            ("Hbp-Nonce".to_string(), hex::encode(nonce)),
        ];
        h.extend(hash.map(|b| ("Hbp-Body".to_string(), hex::encode(b))));
        h
    }

    /// What the box says to a pass: a state with it costs nothing and goes through every check.
    async fn try_pass(&self, p: &(NativeKeypair, NativeKeypair), pass: &Pass2) -> Resp {
        self.ask(p, pass, "GET", &format!("/s/{}/state?c={}", self.s.h(), "00".repeat(16)), b"", false, &[]).await
    }

    /// The same for a pass under `lock` signed just now.
    async fn under(&self, lock: &Lock, p: &(NativeKeypair, NativeKeypair)) -> (u16, String) {
        said(&self.try_pass(p, &self.s.pass(lock, p, self.n.now())).await)
    }

    async fn order(&self, letters: &[&Order]) -> Vec<OrderSaid> {
        let owned: Vec<Order> = letters.iter().map(|o| (*o).clone()).collect();
        let (body, n) = post_orders(&owned).unwrap();
        assert_eq!(n, letters.len());
        let r = self.n.req("POST", &format!("/s/{}/orders", self.s.h()), &[], body.as_bytes()).await;
        assert_eq!(r.status, 200, "{}", r.error());
        read_orders_answer(&r.body, n).unwrap()
    }

    fn place(&self, post: &str) -> Place {
        Place { scope: self.s.scope.clone(), slot: post_slot(&self.s.scope, post).unwrap() }
    }

    async fn put(&self, lock: &Lock, p: &(NativeKeypair, NativeKeypair), post: &str, b: &Blob) -> Resp {
        let path = format!("/b/{}?{}", b.id, UploadTo::Server(self.place(post)).query(None).unwrap());
        let more = [("Hbp-Index".to_string(), b.index_b64())];
        self.ask(p, &self.s.pass(lock, p, self.n.now()), "PUT", &path, &b.body, false, &more).await
    }

    /// As if no letter had ever come.
    async fn forget_letters(&self) {
        let (n, scope) = (self.n.node.clone(), self.s.scope.clone());
        let done = db(&self.n.node, move |s| {
            s.raw().execute_batch("DELETE FROM orders; DELETE FROM order_slots; DELETE FROM marks;").unwrap();
            n.servers.as_deref().unwrap().load(s.index(), &scope)
        });
        done.await.unwrap();
    }

    async fn read(&self, post: &str, b: &Blob) -> Resp {
        self.n.get(&format!("/b/{}", b.id), &[("Hbp-Place", &self.place(post).header().unwrap())]).await
    }

    /// Waits until nothing of a false key is left: that goes on behind the answer.
    async fn settled(&self) {
        for _ in 0..1_000 {
            if self.number("SELECT COUNT(*) FROM fallen").await == 0 {
                return;
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        panic!("letters of a false key stay");
    }

    /// Makes what the box has in memory what the index says, after a test wrote there.
    async fn reload(&self) {
        let (n, scope) = (self.n.node.clone(), self.s.scope.clone());
        db(&self.n.node, move |s| n.servers.as_deref().unwrap().load(s.index(), &scope).unwrap()).await;
    }

    /// The same box, asked about another server.
    fn about(&self, s: Server) -> Real {
        Real { n: TestNode { addr: self.n.addr, node: self.n.node.clone(), now: self.n.now.clone(), running: None }, s }
    }

    /// The first number that `sql` finds in the index.
    async fn number(&self, sql: &str) -> i64 {
        let sql = sql.to_string();
        db(&self.n.node, move |s| s.raw().query_row(&sql, [], |r| r.get(0)).unwrap()).await
    }

    async fn sql(&self, sql: String) {
        db(&self.n.node, move |s| s.raw().execute_batch(&sql).unwrap()).await
    }

    async fn have(&self, lock: &Lock, p: &(NativeKeypair, NativeKeypair), have: Have) -> HaveSaid {
        let body = have.encode().unwrap();
        let r = self.ask(p, &self.s.pass(lock, p, self.n.now()), "POST", &format!("/s/{}/have", self.s.h()), body.as_bytes(), true, &[]).await;
        assert_eq!(r.status, 200, "{}", r.error());
        HaveSaid::read(&r.body, &have).unwrap()
    }

    /// What `p` hears of his file in a place.
    async fn has(&self, lock: &Lock, p: &(NativeKeypair, NativeKeypair), post: &str, b: &Blob) -> Held {
        let id = hex::decode(&b.id).unwrap().try_into().unwrap();
        let HaveSaid::Blobs(said) = self.have(lock, p, Have::Blobs(vec![(id, self.place(post).slot)])).await else { panic!() };
        said[0]
    }

    async fn holds(&self, lock: &Lock, letters: &[&Order]) -> Vec<OrderHeld> {
        let ids = letters.iter().map(|o| o.id(&self.s.scope)).collect();
        let HaveSaid::Orders(said) = self.have(lock, &person(8), Have::Orders(ids)).await else { panic!() };
        said
    }

    async fn page(&self, lock: &Lock, p: &(NativeKeypair, NativeKeypair), after: &str) -> Resp {
        self.ask(p, &self.s.pass(lock, p, self.n.now()), "GET", &format!("/s/{}/orders?{after}", self.s.h()), b"", false, &[]).await
    }

    /// Entries of a file each in slots of these numbers, without the files themselves.
    async fn fill(&self, slots: std::ops::Range<u64>) {
        let h = self.s.key();
        db(&self.n.node, move |s| {
            let tx = s.raw().unchecked_transaction().unwrap();
            for n in slots {
                let id = Sha256::digest(n.to_be_bytes()).to_vec();
                tx.execute("INSERT INTO blobs VALUES(?1, 36, 36, 1, 0, 0, x'05')", [&id]).unwrap();
                tx.execute(
                    "INSERT INTO holders(blob, scope, slot, who, device, own, state, at, files) VALUES(?1, ?2, ?3, ?4, x'05', 1, 1, 1, 36)",
                    rusqlite::params![id, h.as_slice(), slot_no(n).as_slice(), vec![9u8; 16]],
                )
                .unwrap();
            }
            tx.commit().unwrap();
        })
        .await;
    }

    /// Stops the box and starts it again on what it kept.
    async fn again(self) -> Real {
        let (cfg, now) = (self.n.node.cfg.clone(), self.n.now());
        self.n.stop().await;
        let b = Real::on(cfg, true, false).await;
        b.n.set_now(now);
        b
    }

    async fn stop(self) {
        db(&self.n.node, |s| s.assert_whole()).await;
        self.n.stop().await;
    }
}

fn slot_no(n: u64) -> [u8; 16] {
    let mut slot = [1; 16];
    slot[..8].copy_from_slice(&n.to_be_bytes());
    slot
}

const REMOVED: Refused = Refused::Absent(Absent::Gone(Why::Removed));
const NOT_FOUND: Refused = Refused::Absent(Absent::NotFound);

fn ok() -> (u16, String) {
    (200, String::new())
}

fn no(e: Refused) -> (u16, String) {
    let body: Value = serde_json::from_str(&e.body()).unwrap();
    (e.status(), body["error"].as_str().unwrap().to_string())
}

// ------------------------------------------------------------------ links

/// The chain that `join_lock.rs` and the relay pin is whole here too, and the numbers are theirs.
#[test]
fn a_link_is_what_the_app_and_the_relay_say() {
    let source = include_str!("../../../hollow_core/src/node/join_lock.rs").replace("\r\n", "\n");
    let pinned = |name: &str| {
        let (_, rest) = source.split_once(&format!("const {name}: &str = ")).unwrap();
        rest.trim_start_matches('r').trim_start_matches('#').trim_start_matches('"').split(['#', '\n']).next().unwrap().trim_end_matches(['"', ';']).to_string()
    };
    let (server, owner) = (pinned("PINNED_SERVER"), pinned("PINNED_OWNER"));
    let links = |name: &str| -> Vec<String> {
        let v: Vec<Value> = serde_json::from_str(&pinned(name)).unwrap();
        v.iter().map(|l| l.to_string()).collect()
    };
    let whole = |links: &[String], server: &str, owner: &str| crate::server_auth::chain_is_whole(server, owner, links);
    let good = links("PINNED_DEVICE_CHAIN");
    assert_eq!(good.len(), 2);
    assert!(whole(&good, &server, &owner));
    assert!(!whole(&good, &server, &pinned("PINNED_MOD")), "another owner than the one it speaks for");
    assert!(!whole(&good, &"ab".repeat(20), &owner), "another server");
    assert!(!whole(&links("PINNED_CHAIN"), &server, &owner), "the owner's link names no device");
    for (i, field) in [(0, "door"), (0, "nonce"), (1, "door"), (1, "change")] {
        let mut bad = good.clone();
        let mut v: Value = serde_json::from_str(&bad[i]).unwrap();
        v[field] = if field == "nonce" { json!("00") } else { serde_json::from_str::<Value>(&good[1 - i]).unwrap()[field].clone() };
        bad[i] = v.to_string();
        assert!(!whole(&bad, &server, &owner), "{i} {field}");
    }
    for says in ["RESET_STEP: u64 = 1 << 20;", "MAX_N: u64 = (1 << 53) - 1;", "FROZEN_FROM: u64 = MAX_N - RESET_STEP;", "MAX_CHAIN: usize = 256;"] {
        assert!(source.contains(says), "{says}");
    }
}

/// Rule 1: whoever brings the link that the newest held key signed, first come, first served.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_link_that_leads_on_is_taken_from_anybody() {
    let s = Server::new();
    let chain = s.chain(5, 4, "a");
    let b = Real::with("leadson", &chain[..2]).await;
    let me = person(1);
    assert_eq!(b.under(&chain[2], &me).await, no(Refused::UnknownLock), "not shown yet");
    let first = b.lock_is(&b.show(&[&chain[2]], None).await, &chain[2]);
    for lock in &chain[..3] {
        assert_eq!(b.under(lock, &me).await, ok(), "a pass under an older lock goes on");
    }
    // What it holds says nothing new, and the whole chain may be shown for one link.
    assert_eq!(b.lock_is(&b.show(&[&chain[1], &chain[2]], None).await, &chain[2]), first);
    b.lock_is(&b.show(&all(&chain), None).await, &chain[3]);

    let top = &chain[3];
    let other = s.next(&chain[2], "fork");
    let good = s.next(top, "b");
    let twisted = good.clone().with("door", chain[0].link["door"].clone());
    let (master, device) = person(9);
    let mut lied = good.clone();
    lied.link = s.proven(lied.link, &master, &device);
    lied.link["dev"]["master"] = json!(moderator().0.peer_id());
    let stranger = Lock { link: top.link.clone(), change: [77; 32] };
    for (what, link) in [
        ("a second link of a held number", &other),
        ("one further on", &s.next(&good, "c")),
        ("one that was changed", &twisted),
        ("one whose device proof is somebody's else", &lied),
        ("one another key signed", &s.next(&stranger, "d")),
    ] {
        refused_as(&b.show(&[link], None).await, Refused::BadLinks);
        assert_eq!(b.links(), [5, 6, 7, 8], "{what}");
    }
    refused_as(&b.show(&[&good, &twisted], None).await, Refused::BadLinks);
    refused_as(&b.show(&[&good, &s.next(&s.next(&good, "e"), "f")], None).await, Refused::BadLinks);
    assert_eq!(b.links(), [5, 6, 7, 8], "whole or not at all");
    // A quiet server still has links from before the proofs.
    let b2 = good.clone().without_proof();
    b.lock_is(&b.show(&[&b2], None).await, &good);
    assert_eq!(b.under(&good, &me).await, ok());

    let b = b.again().await;
    assert_eq!(b.links(), [5, 6, 7, 8, 9]);
    assert_eq!(b.under(&good, &me).await, ok());
    b.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn so_many_links_stand_on_one_of_the_owners() {
    let s = Server::new();
    let chain = s.chain(1, 258, "long");
    let b = Real::with("longchain", &chain[..1]).await;
    b.lock_is(&b.show(&all(&chain[1..200]), None).await, &chain[199]);
    refused_as(&b.show(&all(&chain[200..258]), None).await, Refused::BadLinks);
    b.lock_is(&b.show(&all(&chain[200..257]), None).await, &chain[256]);
    refused_as(&b.show(&[&chain[257]], None).await, Refused::BadLinks);
    let over = s.signed_over(&chain[256], &second());
    b.lock_is(&b.show(&[&over, &chain[257]], None).await, &chain[257]);
    b.stop().await;
}

/// Rule 2a: the owner folds the chain into one link for the same lock.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_owners_link_takes_the_place_of_the_same_lock() {
    let s = Server::new();
    let chain = s.chain(5, 3, "a");
    let b = Real::with("signedover", &chain).await;
    let of = |b: &Real| b.rights().links(&b.s.scope).0;
    let (one, two) = (first().peer_id(), second().peer_id());
    let before = b.lock_is(&b.show(&all(&chain), None).await, &chain[2]);
    let six = s.signed_over(&chain[1], &second());
    b.lock_is(&b.show(&[&six], None).await, &chain[2]);
    assert_eq!(of(&b), [(5, one.clone()), (6, two.clone()), (7, two.clone())], "what stands above stands on it now");
    // The newest is another link now, so the apps see that the box has it.
    let folded = s.signed_over(&chain[2], &first());
    let after = b.lock_is(&b.show(&[&folded], None).await, &chain[2]);
    assert_ne!(after.link, before.link);
    assert_eq!(of(&b), [(5, one.clone()), (6, two.clone()), (7, one.clone())]);
    // His other phone signs the same lock: both count, the one that is there stays.
    assert_eq!(b.lock_is(&b.show(&[&s.signed_over(&chain[2], &second())], None).await, &chain[2]), after);
    // A device of his that does not count changes nothing, and a false signature is told.
    let never = s.signed_over(&chain[1], &kp(99));
    assert_eq!(b.lock_is(&b.show(&[&never], None).await, &chain[2]), after);
    let b2 = Real::with("falselyover", &chain).await;
    let sig = chain[0].link["sig"].clone();
    refused_as(&b2.show(&[&folded.clone().with("sig", sig)], None).await, Refused::BadLinks);
    assert_eq!(b2.under(&chain[2], &person(1)).await, ok());
    let before = b2.lock_is(&b2.show(&[&chain[2]], None).await, &chain[2]);
    let never = s.signed_over(&chain[2], &kp(99));
    assert_eq!(b2.lock_is(&b2.show(&[&never], None).await, &chain[2]), before, "nor where no link of his stands yet");
    b2.stop().await;
    b.stop().await;
}

/// Rule 2b, and what an owner's link never does.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_owners_higher_link_is_put_on_top() {
    const STEP: u64 = 1 << 20;
    let s = Server::new();
    let chain = s.chain(5, 2, "a");
    let b = Real::with("ontop", &chain).await;
    let me = person(1);
    let nine = s.base(9, "b", &first());
    for (what, link) in [
        ("whose proof names another owner", Lock { link: s.proven(nine.link.clone(), &kp(160), &first()), ..nine.clone() }),
        ("with the proof of another link", { let mut l = nine.clone(); l.link["dev"]["sig"] = chain[0].link["dev"]["sig"].clone(); l }),
        ("further than any honest jump", s.base(6 + STEP + 1, "far", &first())),
        ("by a device he does not count", s.base(9, "b", &kp(99))),
        ("by no device", s.base(9, "b", &first()).without_proof()),
        ("older than what is held", s.base(3, "old", &second())),
        ("signed by somebody else", Server { owner: kp(160), ..Server::new() }.base(9, "b", &first())),
    ] {
        refused_as(&b.show(&[&link], None).await, Refused::BadLinks);
        assert_eq!(b.links(), [5, 6], "{what}");
    }
    let nine = s.base(9, "b", &second());
    b.lock_is(&b.show(&[&nine], None).await, &nine);
    assert_eq!(b.links(), [5, 6, 9]);
    for lock in [&chain[0], &chain[1], &nine] {
        assert_eq!(b.under(lock, &me).await, ok());
    }
    let far = s.base(9 + STEP, "far", &first());
    b.lock_is(&b.show(&[&far], None).await, &far);

    // Nothing above the line of a frozen lock.
    let (frozen, line) = (Server::new(), (1u64 << 53) - 1 - STEP);
    let b2 = Real::with("frozen", &[frozen.base(line, "x", &first())]).await;
    for link in [frozen.next(&frozen.base(line, "x", &first()), "x"), frozen.base(line + 1, "y", &first())] {
        refused_as(&b2.show(&[&link], None).await, Refused::BadLinks);
    }
    refused_as(&b2.give(&[&frozen.base(line + 1, "y", &first())]).await, Refused::BadLinks);
    b2.stop().await;
    b.stop().await;
}

/// An ex-moderator with an old key runs ahead of the lock: many links of his own and orders that
/// would shut everybody out. The owner's next link ends all of it, and what an honest key had
/// said before counts again (D 10, case 13).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_owners_next_link_ends_a_rival_and_all_he_signed() {
    let s = Server::new();
    let (five, six) = (s.base(5, "a", &first()), s.base(6, "a", &first()));
    let seven = s.next(&six, "a");
    let b = Real::with("rival", &[five.clone(), six.clone()]).await;
    let (me, other) = (person(1), person(2));
    assert_eq!(b.order(&[&s.letter(&six, 0, OrderBody::Min { ln: 6 })]).await, [OrderSaid::Taken]);
    assert_eq!(b.under(&five, &me).await, no(Refused::PassEnded));
    b.lock_is(&b.show(&[&seven], None).await, &seven);

    let mut his = vec![s.next(&seven, "his")];
    while his.len() < 50 {
        his.push(s.next(his.last().unwrap(), "his"));
    }
    let top = his.last().unwrap();
    b.lock_is(&b.show(&all(&his), None).await, top);
    let at = T0 as i64 * 1000;
    let letters = [
        s.letter(top, 0, OrderBody::Min { ln: top.n() }),
        s.letter(top, 0, s.void(&me, top.n())),
        s.letter(top, at, s.void_device(&me)),
        s.owners(top, &first(), at, s.void_device(&other)),
    ];
    assert_eq!(b.order(&letters.iter().collect::<Vec<_>>()).await, [OrderSaid::Taken; 4]);
    assert_eq!(b.under(&seven, &me).await, no(Refused::DeviceEnded));
    assert_eq!(b.under(&seven, &person(3)).await, no(Refused::PassEnded));

    let eight = s.base(8, "honest", &second());
    b.lock_is(&b.show(&[&eight], None).await, &eight);
    assert_eq!(b.links(), [5, 6, 8], "where he branched off nobody can say, so all goes down to the owner's own");
    for p in [&me, &other, &person(3)] {
        assert_eq!(b.under(&eight, p).await, ok());
        assert_eq!(b.under(&six, p).await, ok());
        assert_eq!(b.under(&five, p).await, no(Refused::PassEnded), "the honest min stands");
        for gone in [&seven, &his[0], &his[1], top] {
            assert_eq!(b.under(gone, p).await, no(Refused::UnknownLock));
        }
    }
    b.settled().await;
    assert_eq!(b.number("SELECT COUNT(*) FROM orders").await, 1, "and his letters are gone");
    let b = b.again().await;
    assert_eq!((b.under(&eight, &me).await, b.under(&five, &me).await), (ok(), no(Refused::PassEnded)));
    b.stop().await;
}

/// A removed phone of the owner's showed a link a million higher, and one more on top, before
/// the box heard of its removal (D 10, case 14).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_removed_phone_that_ran_ahead_does_not_keep_the_box() {
    let s = Server::new();
    let seven = s.base(7, "a", &first());
    let b = Real::with("ranahead", std::slice::from_ref(&seven)).await;
    let far = s.base(7 + (1 << 20), "thief", &second());
    let further = s.next(&far, "thief");
    b.lock_is(&b.show(&[&far, &further], None).await, &further);
    let eight = s.base(8, "a", &first());
    refused_as(&b.show(&[&eight], None).await, Refused::BadLinks);

    let mut r = s.roster();
    r.add_removal(sign_removal(&first(), &s.owner.peer_id(), &r.base(), &second().peer_id(), &[]));
    b.lock_is(&b.show(&[], Some(&r)).await, &further);
    assert_eq!(b.rights().solid(&s.scope), 7);
    refused_as(&b.show(&[&s.signed_over(&further, &second()), &s.base(far.n() + 5, "again", &second())], None).await, Refused::BadLinks);
    b.lock_is(&b.show(&[&eight], None).await, &eight);
    assert_eq!(b.links(), [7, 8]);
    assert_eq!(b.under(&far, &person(1)).await, no(Refused::UnknownLock));
    b.stop().await;
}

/// An ordinary change of phones: the old links still hold, an older one comes back for nobody,
/// and the new phone's link goes on (D 10, case 15).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_old_link_of_the_owners_brings_no_old_key_back() {
    let s = Server::new();
    let chain = s.chain(5, 3, "a");
    let b = Real::with("newphone", &chain).await;
    let me = person(1);
    b.lock_is(&b.show(&[], Some(&s.recovered(&second(), T0 - 100))).await, &chain[2]);
    assert_eq!(b.rights().solid(&s.scope), 4, "nothing held is sure any more");
    for n in [1, 3, 4] {
        let old = s.base(n, "old", &second());
        refused_as(&b.show(&[&old], None).await, Refused::BadLinks);
        assert_eq!(b.under(&old, &me).await, no(Refused::UnknownLock));
        assert_eq!(b.order(&[&s.letter(&old, 0, OrderBody::Min { ln: n })]).await, [OrderSaid::Refused(Refused::OldLock)]);
    }
    for lock in &chain {
        assert_eq!(b.under(lock, &me).await, ok(), "honest, and only the phone was replaced");
    }
    assert_eq!(b.order(&[&s.letter(&chain[2], 0, OrderBody::Min { ln: 6 })]).await, [OrderSaid::Taken]);
    let eight = s.base(8, "a", &second());
    b.lock_is(&b.show(&[&eight], None).await, &eight);
    assert_eq!(b.links(), [5, 6, 7, 8]);
    b.stop().await;
}

/// Links are kept for 91 days after the next one came, the newest for good, and what the box
/// was sure of it remembers.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn links_grow_old_and_their_number_stays() {
    let s = Server::new();
    let chain = s.chain(5, 3, "a");
    let b = Real::with("growold", &chain[..2]).await;
    let me = person(1);
    b.n.set_now(T0 + DAY);
    assert_eq!(b.order(&[&s.letter(&chain[1], 0, s.void(&person(2), 6))]).await, [OrderSaid::Taken]);
    b.lock_is(&b.show(&[&chain[2]], None).await, &chain[2]);
    b.n.set_now(T0 + 91 * DAY - 1);
    assert_eq!(b.under(&chain[0], &me).await, ok());
    b.n.set_now(T0 + 91 * DAY);
    assert_eq!(b.under(&chain[0], &me).await, no(Refused::UnknownLock), "also before the housekeeping came by");
    assert_eq!(b.under(&chain[1], &me).await, ok());
    crate::servers::tidy(&b.n.node).await.unwrap();
    assert_eq!((b.links(), b.rights().links(&s.scope).1), (vec![6, 7], 5));
    b.n.set_now(T0 + 400 * DAY);
    crate::servers::tidy(&b.n.node).await.unwrap();
    assert_eq!((b.links(), b.rights().links(&s.scope).1), (vec![7], 6));
    let b = b.again().await;
    assert_eq!(b.under(&chain[2], &me).await, ok());

    // The phone behind all of it goes: now the box is sure of what was old, and of no more.
    b.lock_is(&b.show(&[], Some(&s.recovered(&second(), T0 + 300 * DAY))).await, &chain[2]);
    assert_eq!(b.rights().solid(&s.scope), 6);
    refused_as(&b.show(&[&s.base(6, "old", &second())], None).await, Refused::BadLinks);
    let other = s.base(7, "other", &second());
    b.lock_is(&b.show(&[&other], None).await, &other);
    assert_eq!(b.links(), [7]);
    assert_eq!(b.under(&chain[2], &me).await, no(Refused::UnknownLock));
    b.stop().await;
}

/// Rule 3: the box's owner replaces what nothing else ends. An app of his that is a link behind
/// takes nothing away when it changes the space.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_boxs_owner_brings_any_whole_chain() {
    let s = Server::new();
    let chain = s.chain(5, 4, "a");
    let b = Real::with("anychain", &chain).await;
    let me = person(1);
    assert_eq!(b.order(&[&s.letter(&chain[3], 0, OrderBody::Min { ln: 7 })]).await, [OrderSaid::Taken]);
    for behind in [&chain[..1], &chain[..3], &[s.signed_over(&chain[2], &second())][..]] {
        assert_eq!(b.give_with(&all(behind), &s.roster(), 15 * MIB).await.status, 200);
        assert_eq!(b.links(), [5, 6, 7, 8]);
    }
    assert_eq!(b.under(&chain[1], &me).await, no(Refused::PassEnded));
    // A lock that the box never saw, through one that it holds.
    let fork = s.next(&chain[2], "other");
    refused_as(&b.show(&[&fork], None).await, Refused::BadLinks);
    assert_eq!(b.give(&[&chain[0], &chain[1], &chain[2], &fork]).await.status, 200);
    assert_eq!((b.links(), b.under(&chain[3], &me).await), (vec![5, 6, 7, 8], no(Refused::UnknownLock)));
    assert_eq!(b.under(&chain[1], &me).await, ok(), "the min fell with its key");
    // The server began again at a lower number.
    let anew = s.chain(1, 2, "anew");
    refused_as(&b.show(&all(&anew), None).await, Refused::BadLinks);
    assert_eq!(b.give(&all(&anew)).await.status, 200);
    assert_eq!((b.links(), b.under(&chain[0], &me).await, b.under(&anew[1], &me).await), (vec![1, 2], no(Refused::UnknownLock), ok()));

    for bad in [
        vec![&anew[1]],
        vec![&anew[0], &chain[1]],
        vec![&anew[0], &chain[2]],
        vec![&chain[0], &anew[0]],
    ] {
        refused_as(&b.give(&bad).await, Refused::BadLinks);
    }
    refused_as(&b.give(&[&anew[0].clone().without_proof()]).await, Refused::BadLinks);
    assert_eq!(b.links(), [1, 2]);
    b.stop().await;
}

// ------------------------------------------------------------------ the owner's roster

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_servers_roster_needs_its_phrase_and_keeps_it() {
    let s = Server::new();
    let (five, m) = (s.base(5, "a", &first()), s.owner.peer_id());
    let b = Real::on(config("whoseroster"), true, true).await;
    let legacy = Roster::legacy_for_test(&s.owner, &[&first()]);
    refused_as(&b.give_with(&[&five], &legacy, MIB).await, Refused::NoPhrase);
    let mut others = Roster::genesis(&kp(160), &kp(161), &first(), T0 as i64 * 1000);
    refused_as(&b.give_with(&[&five], &others, MIB).await, Refused::BadRoster);
    others.master = m.clone();
    refused_as(&b.give_with(&[&five], &others, MIB).await, Refused::NoPhrase);
    assert_eq!(b.give(&[&five]).await.status, 201);

    // The same identity under another phrase: whoever holds the master key can make one.
    let stolen = Roster::genesis(&s.owner, &kp(161), &kp(162), T0 as i64 * 1000);
    refused_as(&b.show(&[], Some(&stolen)).await, Refused::RecoveryKey);
    refused_as(&b.give_with(&[&five], &stolen, MIB).await, Refused::RecoveryKey);
    refused_as(&b.show(&[], Some(&Roster::genesis(&kp(160), &kp(161), &first(), T0 as i64 * 1000))).await, Refused::BadRoster);
    let mut many = s.roster();
    many.consents = (0..97u8).map(|i| sign_consent(&kp(i + 20), &m)).collect();
    refused_as(&b.show(&[], Some(&many)).await, Refused::BadRoster);
    let odd = Carried::roster(b"{\"master\":1}").unwrap();
    let odd = ShowLock { links: Vec::new(), roster: Some(odd) }.encode().unwrap();
    refused_as(&b.n.req("POST", &format!("/s/{}/lock", s.h()), &[], odd.as_bytes()).await, Refused::BadRoster);
    assert!(b.rights().scope(&s.scope).unwrap().owner_counts(&first().peer_id()));
    assert!(!b.rights().scope(&s.scope).unwrap().owner_counts(&kp(162).peer_id()));

    // An older roster that the box's owner sends along takes nothing back.
    b.lock_is(&b.show(&[], Some(&s.recovered(&second(), T0))).await, &five);
    assert_eq!(b.give(&[&five]).await.status, 200);
    let b = b.again().await;
    let held = b.rights().scope(&s.scope).unwrap();
    assert!(held.owner_counts(&second().peer_id()) && !held.owner_counts(&first().peer_id()));
    b.stop().await;
}

/// A stranger who sends the same old roster again and again keeps no honest one out, and one
/// who finds new ones to send keeps no member's out.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn nobody_keeps_the_newer_roster_out() {
    let s = Server::new();
    let five = s.base(5, "a", &first());
    let b = Real::with("rosterturn", std::slice::from_ref(&five)).await;
    let m = s.owner.peer_id();
    let vouched = |n: u8| {
        let mut r = s.roster();
        r.add_consent(sign_consent(&kp(n), &m));
        r.add_vouch(sign_vouch(&first(), &m, &r.base(), &kp(n).peer_id()));
        r
    };
    let counts = |b: &Real, n: u8| b.rights().scope(&s.scope).unwrap().owner_counts(&kp(n).peer_id());
    for i in 0..3 {
        b.n.set_now(T0 + i);
        b.lock_is(&b.show(&[], Some(&s.roster())).await, &five);
    }
    b.lock_is(&b.show(&[], Some(&vouched(20))).await, &five);
    assert!(counts(&b, 20), "merged at once");
    refused_as(&b.show(&[], Some(&vouched(21))).await, Refused::SlowDown);
    let me = person(1);
    let pass = s.pass(&five, &me, T0);
    b.lock_is(&b.show_with(&me, &pass, &[], Some(&vouched(22))).await, &five);
    assert!(!counts(&b, 21) && counts(&b, 22), "a member has a turn of his own");
    b.n.set_now(T0 + 2 + 9);
    refused_as(&b.show(&[], Some(&vouched(21))).await, Refused::SlowDown);
    b.n.set_now(T0 + 2 + 10);
    b.lock_is(&b.show(&[], Some(&vouched(21))).await, &five);
    assert!(counts(&b, 20) && counts(&b, 21) && counts(&b, 22));

    // The roster stays where the links beside it are refused.
    b.n.set_now(T0 + 60);
    refused_as(&b.show(&[&s.base(3, "old", &first())], Some(&vouched(23))).await, Refused::BadLinks);
    assert!(counts(&b, 23));
    b.stop().await;
}

// ------------------------------------------------------------------ the pass

/// Each way a pass is no good has its word, and the word comes with what the box holds.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_pass_is_refused_with_the_word_that_helps() {
    let s = Server::new();
    let chain = s.chain(5, 3, "a");
    let b = Real::with("passwords", &chain).await;
    let (me, day) = (person(1), DAY as i64);
    let dated = |lock: &Lock, iat: i64, life: i64| {
        Pass2::mint(&lock.key(), lock.n(), &s.scope, s.who(&me), &me.1.peer_id(), Class::Member, iat, iat, iat + life).unwrap()
    };
    let now = T0 as i64;
    let rival = Lock { link: chain[1].link.clone(), change: [66; 32] };
    for (what, pass, want) in [
        ("good", dated(&chain[1], now - 60, 90 * day), None),
        ("a day ahead", dated(&chain[1], now + day, 90 * day), None),
        ("more than a day ahead", dated(&chain[1], now + day + 1, 90 * day), Some(Refused::PassTime)),
        ("its last second", dated(&chain[1], now - 90 * day + 1, 90 * day), None),
        ("over", dated(&chain[1], now - 90 * day, 90 * day), Some(Refused::PassExpired)),
        ("a lock nobody showed", dated(&s.next(&chain[2], "b"), now, day), Some(Refused::UnknownLock)),
        ("another lock of that number", dated(&rival, now, day), Some(Refused::UnknownLock)),
    ] {
        let r = b.try_pass(&me, &pass).await;
        assert_eq!(said(&r), want.map_or(ok(), no), "{what}");
        assert!(ScopeMark::parse(r.h("hbp-scope").unwrap()).is_some_and(|m| m.ln == 7), "{what}");
    }
    let other = Server { nonce: "ff".into(), id: derive_server_id(&s.owner.peer_id(), "ff"), ..Server::new() };
    let foreign = Pass2 { scope: server_scope(&other.id).unwrap(), ..s.pass(&chain[2], &me, T0) };
    refused_as(&b.try_pass(&me, &foreign).await, Refused::WrongScope);
    refused_as(&b.try_pass(&(kp(181), kp(240)), &s.pass(&chain[2], &me, T0)).await, Refused::BadSignature);

    // What ends a pass.
    let end = async |body: OrderBody| {
        let at = if body.dated() { now * 1000 } else { 0 };
        assert_eq!(b.order(&[&s.letter(&chain[2], at, body)]).await, [OrderSaid::Taken]);
    };
    end(s.void(&me, 6)).await;
    assert_eq!(b.under(&chain[0], &me).await, no(Refused::PassEnded));
    assert_eq!((b.under(&chain[1], &me).await, b.under(&chain[0], &person(2)).await), (ok(), ok()));
    end(OrderBody::Min { ln: 7 }).await;
    assert_eq!((b.under(&chain[1], &person(2)).await, b.under(&chain[2], &me).await), (no(Refused::PassEnded), ok()));
    end(s.void_device(&me)).await;
    for lock in &chain {
        assert_eq!(b.under(lock, &me).await, no(Refused::DeviceEnded), "whatever its number");
    }
    let tablet = (kp(181), kp(241));
    assert_eq!(b.under(&chain[2], &tablet).await, ok(), "his other device is not meant");
    let b = b.again().await;
    assert_eq!(b.under(&chain[2], &me).await, no(Refused::DeviceEnded));
    assert_eq!(b.under(&chain[1], &tablet).await, no(Refused::PassEnded));
    b.stop().await;
}

/// A puppet device under a real member's name, used before the order that ends it, is refused
/// after it; the member himself needs a new pass once (D 10, case 5).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn min_ends_every_older_pass_without_exceptions() {
    let s = Server::new();
    let chain = s.chain(7, 2, "a");
    let b = Real::with("puppets", &chain[..1]).await;
    let (anna, puppet) = (person(1), (person(1).0, kp(242)));
    let file = blob_of_plain(1_000, 1);
    for p in [&anna, &puppet] {
        assert_eq!(b.put(&chain[0], p, "p", &file).await.status, 201);
    }
    b.lock_is(&b.show(&[&chain[1]], None).await, &chain[1]);
    assert_eq!(b.order(&[&s.letter(&chain[1], 0, OrderBody::Min { ln: 8 })]).await, [OrderSaid::Taken]);
    for p in [&anna, &puppet] {
        refused_as(&b.put(&chain[0], p, "q", &file).await, Refused::PassEnded);
    }
    assert_eq!(b.put(&chain[1], &anna, "q", &file).await.status, 201);
    b.stop().await;
}

/// He is removed while his file is on its way: it is not stored. With the pass he gets when he
/// is let in again it is.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_person_who_is_voided_in_the_middle_of_an_upload_stores_nothing() {
    let s = Server::new();
    let chain = s.chain(7, 2, "a");
    let b = Real::with("midupload", &chain[..1]).await;
    let (me, file) = (person(1), blob_of_plain(300_000, 2));
    let path = format!("/b/{}?{}", file.id, UploadTo::Server(b.place("p")).query(None).unwrap());
    let pass = s.pass(&chain[0], &me, T0);
    let nonce = TestNode::nonce();
    let (bare, query) = path.split_once('?').unwrap();
    let len = file.body.len();
    let sig = sign_request(&me.1, &pass, &b.n.node_key(), "PUT", bare, query, len as u64, None, T0 as i64, &nonce);
    let head = format!(
        "PUT {path} HTTP/1.1\r\nHost: x\r\nConnection: close\r\nContent-Length: {len}\r\nHbp-Pass: {}\r\nHbp-Sig: {}\r\nHbp-Time: {T0}\r\nHbp-Nonce: {}\r\nHbp-Index: {}\r\n\r\n",
        pass.encode(),
        hex::encode(sig),
        hex::encode(nonce),
        file.index_b64()
    );
    let mut sock = tokio::net::TcpStream::connect(b.n.addr).await.unwrap();
    sock.write_all(head.as_bytes()).await.unwrap();
    sock.write_all(&file.body[..1_000]).await.unwrap();
    for i in 0.. {
        let n: i64 = db(&b.n.node, |s| s.raw().query_row("SELECT COUNT(*) FROM reservations", [], |r| r.get(0)).unwrap()).await;
        if n == 1 {
            break;
        }
        assert!(i < 1_000, "the upload never began");
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
    b.lock_is(&b.show(&[&chain[1]], None).await, &chain[1]);
    assert_eq!(b.order(&[&s.letter(&chain[1], 0, s.void(&me, 8))]).await, [OrderSaid::Taken]);
    sock.write_all(&file.body[1_000..]).await.unwrap();
    let mut buf = Vec::new();
    sock.read_to_end(&mut buf).await.unwrap();
    refused_as(&parse_response(&buf, false), Refused::PassEnded);
    let place = b.place("p").header().unwrap();
    let read = async || b.n.get(&format!("/b/{}", file.id), &[("Hbp-Place", &place)]).await;
    refused_as(&read().await, Refused::Absent(Absent::NotFound));
    assert_eq!(b.put(&chain[1], &me, "p", &file).await.status, 201);
    assert_eq!(read().await.status, 200);
    b.stop().await;
}

// ------------------------------------------------------------------ letters about passes

/// What is wrong with a letter, each with its word; the good one beside it is taken.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_letter_is_judged_by_the_newest_lock() {
    let s = Server::new();
    let chain = s.chain(5, 3, "a");
    let b = Real::with("letters", &chain).await;
    let (top, now, me) = (&chain[2], T0 as i64 * 1000, person(1));
    let good = s.letter(top, 0, s.void(&me, 7));
    let rival = Lock { link: top.link.clone(), change: [66; 32] };
    let strange = s.letter(&s.next(top, "b"), 0, OrderBody::Min { ln: 5 });
    let min = |ln: u64| OrderBody::Min { ln };
    let twist = |mut o: Order, f: fn(&mut Order)| {
        f(&mut o);
        o
    };
    for (what, o, want) in [
        ("an older lock's key", s.letter(&chain[1], 0, min(5)), Refused::OldLock),
        ("a lock nobody showed", strange, Refused::UnknownLock),
        ("another key for that lock", s.letter(&rival, 0, min(5)), Refused::UnknownLock),
        ("a min above the lock", s.letter(top, 0, min(8)), Refused::LockAhead),
        ("a void above the lock", s.letter(top, 0, s.void(&me, 8)), Refused::LockAhead),
        ("dated eleven minutes ahead", s.letter(top, now + 660_000, s.void_device(&me)), Refused::DateAhead),
        ("files erased eleven minutes from now", s.letter(top, now + 660_000, s.erase(&["p"])), Refused::DateAhead),
        ("the device's signature wrong", twist(s.letter(top, 0, min(5)), |o| o.d[0] ^= 1), Refused::BadSignature),
        ("another device's name on it", twist(s.letter(top, 0, min(5)), |o| o.dev = kp(99).peer_id()), Refused::UnknownLock),
        ("the owner's signature wrong", twist(s.owners(top, &first(), now, s.void_device(&me)), |o| o.o.as_mut().unwrap()[0] ^= 1), Refused::BadSignature),
        ("the owner's, from a phone he does not count", s.owners(top, &kp(99), now, s.void_device(&me)), Refused::BadSignature),
        ("of a kind to come", twist(s.letter(top, 0, min(5)), |o| o.kind = "card".into()), Refused::UnknownKind),
    ] {
        assert_eq!(b.order(&[&o]).await, [OrderSaid::Refused(want)], "{what}");
    }
    assert_eq!(b.under(top, &me).await, ok(), "none of them did anything");
    let bad = s.letter(&chain[1], 0, min(5));
    let ten = s.letter(top, now + 600_000, s.void_device(&person(2)));
    assert_eq!(
        b.order(&[&bad, &good, &good, &ten]).await,
        [OrderSaid::Refused(Refused::OldLock), OrderSaid::Taken, OrderSaid::Known, OrderSaid::Taken]
    );
    let r = b.try_pass(&me, &s.pass(top, &me, T0)).await;
    let mark = ScopeMark::parse(r.h("hbp-scope").unwrap()).unwrap();
    let ids = [(good.id(&s.scope), 0), (ten.id(&s.scope), ten.at_ms)];
    assert_eq!(mark.orders, crate::node::pool_wire::orders_mark(&ids, now));
    // Without the app side of staff removal nobody restores anything.
    let b2 = Real::on(b.n.node.cfg.clone(), false, false);
    b.n.stop().await;
    let b2 = b2.await;
    for body in [restore_device(&person(2)), s.restore(&["p"]), s.erase(&["p"])] {
        assert_eq!(b2.order(&[&s.letter(top, now, body)]).await, [OrderSaid::Refused(Refused::UnknownKind)]);
    }
    assert_eq!(crate::servers::features(&b2.n.node), ["server1"]);
    b2.stop().await;
}

/// The same letters in any order make the same end, for a person, for a device and for all
/// (D 10, case 4), and what the owner closed only he opens.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn letters_say_the_same_in_every_order() {
    let s = Server::new();
    let chain = s.chain(5, 3, "a");
    let (top, now, me) = (&chain[2], T0 as i64 * 1000, person(1));
    let staff = |at: i64, body: OrderBody| s.letter(top, now + at, body);
    let owner = |at: i64, body: OrderBody| s.owners(top, &first(), now + at, body);
    let plain = |body: OrderBody| s.letter(top, 0, body);
    let closed = [no(Refused::DeviceEnded), no(Refused::DeviceEnded), no(Refused::DeviceEnded)];
    let open = [ok(), ok(), ok()];
    let below = |n: u64| [5u64, 6, 7].map(|ln| if ln < n { no(Refused::PassEnded) } else { ok() });
    let sets = [
        ([staff(1, s.void_device(&me)), staff(2, restore_device(&me)), staff(3, s.void_device(&me))], closed.clone()),
        ([staff(3, restore_device(&me)), staff(2, s.void_device(&me)), staff(1, s.void_device(&me))], open.clone()),
        ([owner(1, s.void_device(&me)), staff(2, restore_device(&me)), staff(3, restore_device(&me))], closed.clone()),
        ([owner(1, s.void_device(&me)), owner(2, restore_device(&me)), staff(0, s.void_device(&me))], open.clone()),
        ([owner(1, s.void_device(&me)), owner(2, restore_device(&me)), staff(3, s.void_device(&me))], closed),
        ([plain(s.void(&me, 6)), plain(s.void(&me, 7)), plain(s.void(&me, 5))], below(7)),
        ([plain(OrderBody::Min { ln: 6 }), plain(OrderBody::Min { ln: 5 }), plain(s.void(&person(2), 7))], below(6)),
    ];
    let orders = [[0, 1, 2], [0, 2, 1], [1, 0, 2], [1, 2, 0], [2, 0, 1], [2, 1, 0]];
    let b = Real::with("everyorder", &chain).await;
    for (i, (letters, want)) in sets.iter().enumerate() {
        for order in orders {
            b.forget_letters().await;
            for k in order {
                assert_eq!(b.order(&[&letters[k]]).await, [OrderSaid::Taken]);
            }
            let mut got = Vec::new();
            for lock in &chain {
                got.push(b.under(lock, &me).await);
            }
            assert_eq!(got, want, "set {i}, {order:?}");
        }
    }
    b.stop().await;
}

/// A flood under one lock is over with the day's number, and the lock that ends it starts anew.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_flood_of_letters_never_keeps_out_the_one_that_ends_it() {
    let s = Server::new();
    let chain = s.chain(7, 2, "a");
    let b = Real::with("flood", &chain[..1]).await;
    assert_eq!(b.order(&[&s.letter(&chain[0], 0, OrderBody::Min { ln: 1 })]).await, [OrderSaid::Taken]);
    let full = format!("UPDATE usage SET writes = {} WHERE key LIKE 'o:%' AND writes = 1", ORDERS_PER_KEY_DAY - 1);
    assert_eq!(db(&b.n.node, move |s| s.raw().execute(&full, []).unwrap()).await, 1);
    let min = |lock: &Lock, ln: u64| s.letter(lock, 0, OrderBody::Min { ln });
    let (last, over) = (min(&chain[0], 2), min(&chain[0], 3));
    assert_eq!(b.order(&[&last, &over, &last]).await, [OrderSaid::Taken, OrderSaid::Refused(Refused::DailyOrders), OrderSaid::Known]);
    b.lock_is(&b.show(&[&chain[1]], None).await, &chain[1]);
    let me = person(1);
    assert_eq!(b.order(&[&s.letter(&chain[1], 0, s.void(&me, 8))]).await, [OrderSaid::Taken]);
    assert_eq!(b.under(&chain[0], &me).await, no(Refused::PassEnded));
    b.stop().await;
}

// ------------------------------------------------------------------ who waits where

/// Links are heard from an address that had its refusals, and refusals here count for nothing
/// against it: the links may be just what its passes lack.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn links_are_heard_from_a_blocked_address() {
    let s = Server::new();
    let chain = s.chain(5, 2, "a");
    let mut cfg = config("heard");
    cfg.conns_per_ip = Some(64);
    let b = Real::on(cfg, true, true).await;
    assert_eq!(b.give(&[&chain[0]]).await.status, 201);
    let old = s.base(3, "old", &first());
    for _ in 0..40 {
        refused_as(&b.show(&[&old], None).await, Refused::BadLinks);
    }
    assert_eq!(b.under(&chain[0], &person(1)).await, ok(), "the house is not shut out for it");
    for _ in 0..32 {
        b.n.node.preauth.refused(Some("127.0.0.1".parse().unwrap()), T0 as i64);
    }
    refused_as(&b.try_pass(&person(1), &s.pass(&chain[0], &person(1), T0)).await, Refused::TooManyRefused);
    b.lock_is(&b.show(&[&chain[1]], None).await, &chain[1]);
    // It has a bound of its own, by the minute.
    for _ in 0..19 {
        b.lock_is(&b.show(&[&chain[1]], None).await, &chain[1]);
    }
    refused_as(&b.show(&[&chain[1]], None).await, Refused::SlowDown);
    b.lock_is(&b.show_with(&person(1), &s.pass(&chain[1], &person(1), T0), &[&chain[1]], None).await, &chain[1]);
    b.n.set_now(T0 + 60);
    b.lock_is(&b.show(&[&chain[1]], None).await, &chain[1]);
    b.n.stop().await;
}

/// Strangers wait in a line of their own, and a pass that is over still opens the members' one;
/// that of a device that is out does not.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn strangers_never_take_a_members_place() {
    let s = Server::new();
    let five = s.base(5, "a", &first());
    let b = Real::with("lines", std::slice::from_ref(&five)).await;
    let (me, thief) = (person(1), person(2));
    assert_eq!(b.order(&[&s.letter(&five, T0 as i64 * 1000, s.void_device(&thief))]).await, [OrderSaid::Taken]);
    let mut held = Vec::new();
    for _ in 0..crate::limits::ADMIN_BODY_SLOTS {
        let mut sock = tokio::net::TcpStream::connect(b.n.addr).await.unwrap();
        let head = format!("POST /s/{}/lock HTTP/1.1\r\nHost: x\r\nContent-Length: 300000\r\n\r\n", s.h());
        sock.write_all(head.as_bytes()).await.unwrap();
        held.push(sock);
    }
    tokio::time::sleep(std::time::Duration::from_millis(500)).await;
    let now = T0 as i64;
    let over = Pass2::mint(&five.key(), 5, &s.scope, s.who(&me), &me.1.peer_id(), Class::Member, 1, now - 91 * DAY as i64, now - DAY as i64).unwrap();
    let (links, his) = ([&five], s.pass(&five, &thief, T0));
    let (stranger, member, out, upload) = tokio::join!(
        b.show(&links, None),
        b.show_with(&me, &over, &links, None),
        b.show_with(&thief, &his, &links, None),
        async { b.n.put(&device(1), &blob_of_plain(100, 3)).await },
    );
    assert_eq!((stranger.status, out.status, upload.status), (503, 503, 201));
    assert!(stranger.h("retry-after").is_some());
    b.lock_is(&member, &five);
    drop(held);
    // A body that is not the one the pass's device signed is nobody's.
    let show = ShowLock { links: carried(&[&five]), roster: None }.encode().unwrap();
    let path = format!("/s/{}/lock", s.h());
    let (nonce, pass) = (TestNode::nonce(), s.pass(&five, &me, T0));
    let sig = sign_request(&me.1, &pass, &b.n.node_key(), "POST", &path, "", show.len() as u64, Some(&[1; 32]), now, &nonce);
    let h = [
        ("Hbp-Pass".to_string(), pass.encode()),
        ("Hbp-Sig".to_string(), hex::encode(sig)),
        ("Hbp-Time".to_string(), now.to_string()),
        ("Hbp-Nonce".to_string(), hex::encode(nonce)),
        ("Hbp-Body".to_string(), hex::encode([1; 32])),
    ];
    refused_as(&b.n.req("POST", &path, &h, show.as_bytes()).await, Refused::BodyHash);
    b.stop().await;
}

/// A server whose rows cannot be read lets nobody in and is tried again by itself.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_server_that_could_not_be_read_is_tried_again() {
    let s = Server::new();
    let chain = s.chain(5, 2, "a");
    let b = Real::with("unread", &chain[..1]).await;
    let me = person(1);
    let good = db(&b.n.node, |s| {
        let good: String = s.raw().query_row("SELECT link FROM links", [], |r| r.get(0)).unwrap();
        s.raw().execute("UPDATE links SET link = 'x'", []).unwrap();
        good
    });
    let good = good.await;
    let b = b.again().await;
    assert_eq!(b.under(&chain[0], &me).await, no(Refused::UnknownLock));
    for r in [b.show(&[&chain[1]], None).await, b.give(&[&chain[0]]).await] {
        refused_as(&r, Refused::Other(500));
    }
    // Nor does it say that it has no space of this server, or its owner's app would make one.
    let state = format!("/s/{}/state?c={}", s.h(), "00".repeat(16));
    refused_as(&b.n.get(&state, &[]).await, Refused::Other(500));
    crate::servers::tidy(&b.n.node).await.unwrap();
    assert_eq!(b.under(&chain[0], &me).await, no(Refused::UnknownLock));
    db(&b.n.node, move |s| s.raw().execute("UPDATE links SET link = ?1", [good]).unwrap()).await;
    crate::servers::tidy(&b.n.node).await.unwrap();
    assert_eq!(b.under(&chain[0], &me).await, ok());
    b.lock_is(&b.show(&[&chain[1]], None).await, &chain[1]);
    // Gone with its server.
    let path = super::pool_base::dated(&b.n, s.h());
    let h = b.n.signed(&device(1), &b.n.pass(&device(1)), "DELETE", &path, 0);
    assert_eq!(b.n.req("DELETE", &path, &h, b"").await.status, 200);
    refused_as(&b.show(&[&chain[1]], None).await, Refused::Absent(Absent::NotFound));
    b.stop().await;
}

// ------------------------------------------------------------------ letters about posts

/// A removed post is served to nobody from the moment the letter is taken, whoever held its files
/// there, and bytes that nothing else keeps leave the disk. Who holds the same bytes in another
/// place keeps them, and so does the box's owner (D 10, case 6). Taken back, the slot is as new.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn what_staff_removed_is_gone_for_everybody_and_from_the_disk() {
    let s = Server::new();
    let five = s.base(5, "a", &first());
    let b = Real::with("erased", std::slice::from_ref(&five)).await;
    let (me, ben, now) = (person(1), person(2), T0 as i64 * 1000);
    let [alone, shared, owners, deleted, late] = [1, 2, 3, 4, 5].map(|i| blob_of_plain(3_000, i));
    for file in [&alone, &shared, &owners, &deleted] {
        assert_eq!(b.put(&five, &me, "p", file).await.status, 201);
    }
    assert_eq!(b.put(&five, &ben, "p", &alone).await.status, 201);
    assert_eq!(b.put(&five, &ben, "q", &shared).await.status, 201);
    assert_eq!(b.n.put(&device(1), &owners).await.status, 200);
    for post in ["r1", "r2", "r3", "r4", "r5", "r6"] {
        assert_eq!(b.put(&five, &me, post, &late).await.status, 201);
    }
    let mark = format!("/b/{}/mark?{}", deleted.id, b.place("p").query().unwrap());
    assert_eq!(b.ask(&me, &s.pass(&five, &me, T0), "POST", &mark, b"", false, &[]).await.status, 200);
    let on_disk = |f: &Blob| b.n.node.store.lock().unwrap().blob_path(&crate::blobfmt::BlobId::parse(&f.id).unwrap()).exists();

    assert_eq!(b.order(&[&s.letter(&five, now, s.erase(&["never", "p"]))]).await, [OrderSaid::Taken]);
    for file in [&alone, &shared, &owners, &deleted, &late] {
        refused_as(&b.read("p", file).await, REMOVED);
    }
    assert_eq!([&alone, &shared, &owners, &deleted].map(on_disk), [false, true, true, false]);
    let slots = b.number("SELECT items FROM totals WHERE k LIKE 'slots:%'").await;
    assert_eq!(slots, 7, "a post with several files counts once, as it comes and as it goes");
    assert!(b.read("q", &shared).await.body == shared.body, "his place is another one");
    assert!(b.n.get(&format!("/b/{}", owners.id), &[]).await.body == owners.body);
    assert_eq!(b.number("SELECT SUM(due) FROM marks").await, 0);
    // Whoever sends it, whether the box ever had it or not.
    for (who, post, file) in [(&me, "p", &alone), (&ben, "p", &late), (&me, "never", &late)] {
        refused_as(&b.put(&five, who, post, file).await, REMOVED);
    }
    assert_eq!(b.has(&five, &me, "p", &alone).await, Held::Gone(Why::Removed));

    assert_eq!(b.order(&[&s.letter(&five, now + 1, s.restore(&["p"]))]).await, [OrderSaid::Taken]);
    refused_as(&b.read("p", &alone).await, NOT_FOUND);
    for who in [&me, &ben] {
        assert_eq!(b.has(&five, who, "p", &alone).await, Held::Unknown, "so his app sends it again");
    }
    assert_eq!(b.has(&five, &me, "p", &deleted).await, Held::Gone(Why::Deleted), "what he deleted himself nobody brings back");
    assert_eq!(b.put(&five, &me, "p", &alone).await.status, 201);
    assert_eq!(b.read("p", &alone).await.status, 200);
    refused_as(&b.put(&five, &me, "never", &late).await, REMOVED);
    let b = b.again().await;
    refused_as(&b.read("never", &late).await, REMOVED);
    b.stop().await;
}

/// D 10, case 4: the same letters about a post in any order make the same end, and what the owner
/// closed only he opens. Of two of one date the larger id counts.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn letters_about_a_post_say_the_same_in_every_order() {
    let s = Server::new();
    let five = s.base(5, "a", &first());
    let now = T0 as i64 * 1000;
    let b = Real::with("slotorder", std::slice::from_ref(&five)).await;
    let staff = |at: i64, body: OrderBody| s.letter(&five, now + at, body);
    let owner = |at: i64, body: OrderBody| s.owners(&five, &first(), now + at, body);
    let (erase, restore) = (|| s.erase(&["o", "p"]), || s.restore(&["p", "q"]));
    let other = || s.erase(&["p"]);
    // Three of one date whose ids stand in the order that is wanted.
    let twins = |wanted: fn([[u8; 32]; 3]) -> bool| {
        let all = (1..).map(|at| (at, [staff(at, erase()), staff(at, restore()), staff(at, other())]));
        let mut all = all.filter(|(_, t)| wanted([0, 1, 2].map(|i: usize| t[i].id(&s.scope))));
        all.next().unwrap()
    };
    let (between, (_, above)) = (twins(|[e, r, o]| e.min(o) < r && r < e.max(o)), twins(|[e, r, o]| r > e.max(o)));
    let sets = [
        ([staff(1, erase()), staff(2, restore()), staff(3, erase())], Some((3, 0))),
        ([staff(1, erase()), staff(2, other()), staff(3, restore())], None),
        ([owner(1, erase()), staff(2, restore()), staff(3, restore())], Some((1, 1))),
        ([owner(1, erase()), owner(2, restore()), staff(0, erase())], None),
        ([owner(1, erase()), owner(2, restore()), staff(3, erase())], Some((3, 0))),
        ([staff(5, erase()), owner(1, erase()), staff(6, restore())], Some((1, 1))),
        (between.1, Some((between.0, 0))),
        (above, None),
    ];
    let file = blob_of_plain(100, 1);
    for (i, (letters, want)) in sets.iter().enumerate() {
        for order in [[0, 1, 2], [0, 2, 1], [1, 0, 2], [1, 2, 0], [2, 0, 1], [2, 1, 0]] {
            b.forget_letters().await;
            for k in order {
                // One that says nothing beside those that are there is not kept.
                assert!(matches!(b.order(&[&letters[k]]).await[..], [OrderSaid::Taken | OrderSaid::Known]));
            }
            refused_as(&b.read("p", &file).await, if want.is_some() { REMOVED } else { NOT_FOUND });
            let slot = hex::encode(b.place("p").slot);
            let mark = db(&b.n.node, move |s| {
                let sql = format!("SELECT at, o FROM marks WHERE slot = x'{slot}'");
                let mut q = s.raw().prepare(&sql).unwrap();
                let rows: Vec<(i64, i64)> = q.query_map([], |r| Ok((r.get(0)?, r.get(1)?))).unwrap().map(|r| r.unwrap()).collect();
                rows
            });
            let want: Vec<(i64, i64)> = want.iter().map(|(at, own)| (now + at, *own)).collect();
            assert_eq!(mark.await, want, "set {i}, {order:?}");
            refused_as(&b.read("q", &file).await, NOT_FOUND);
        }
    }
    b.stop().await;
}

/// D 10, cases 3 and 13, for posts: with a false link go its removals, the owner's word on them
/// too. What was only hidden is served again, what was erased may be stored again, and what an
/// honest letter had closed is closed again.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn what_a_false_key_removed_comes_back() {
    let s = Server::new();
    let six = s.base(6, "a", &first());
    let b = Real::with("fallenslots", std::slice::from_ref(&six)).await;
    let (me, now) = (person(1), T0 as i64 * 1000);
    let [hidden, erased, honest] = [1, 2, 3].map(|i| blob_of_plain(3_000, i));
    for (post, file) in [("hidden", &hidden), ("erased", &erased), ("honest", &honest)] {
        assert_eq!(b.put(&six, &me, post, file).await.status, 201);
    }
    assert_eq!(b.order(&[&s.letter(&six, now, s.erase(&["honest"]))]).await, [OrderSaid::Taken]);

    let his = s.next(&six, "his");
    b.lock_is(&b.show(&[&his], None).await, &his);
    let owners = s.owners(&his, &first(), now + 1, s.erase(&["erased"]));
    assert_eq!(b.order(&[&owners, &s.letter(&his, now + 1, s.restore(&["honest"]))]).await, [OrderSaid::Taken; 2]);
    refused_as(&b.read("honest", &honest).await, NOT_FOUND);
    // His day is over: what he removes now is only hidden.
    b.sql(format!("UPDATE usage SET writes = 3000 WHERE key = 'e:{}'", s.h())).await;
    assert_eq!(b.order(&[&s.letter(&his, now + 1, s.erase(&["hidden"]))]).await, [OrderSaid::Taken]);
    for (post, file) in [("hidden", &hidden), ("erased", &erased)] {
        refused_as(&b.read(post, file).await, REMOVED);
    }
    assert_eq!(b.number("SELECT SUM(due) FROM marks").await, 1);

    let seven = s.base(7, "honest", &second());
    b.lock_is(&b.show(&[&seven], None).await, &seven);
    b.settled().await;
    assert!(b.read("hidden", &hidden).await.body == hidden.body);
    refused_as(&b.read("erased", &erased).await, NOT_FOUND);
    assert_eq!(b.has(&seven, &me, "erased", &erased).await, Held::Unknown);
    assert_eq!(b.put(&seven, &me, "erased", &erased).await.status, 201);
    refused_as(&b.read("honest", &honest).await, REMOVED);
    let left = "SELECT (SELECT COUNT(*) FROM marks) * 100 + (SELECT COUNT(*) FROM orders) * 10 + (SELECT COUNT(*) FROM order_slots)";
    assert_eq!(b.number(left).await, 111);
    b.stop().await;
}

/// Without the owner's signature so many slots lose their files for good in a day. The rest is
/// hidden at once and goes the next day; empty slots are free, and so is what the owner signs.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_day_erases_so_much_and_hides_without_end() {
    let s = Server::new();
    let five = s.base(5, "a", &first());
    let b = Real::with("eraseday", std::slice::from_ref(&five)).await;
    b.fill(0..3_100).await;
    // One more in which 130 people hold something counts once.
    let h = s.key();
    db(&b.n.node, move |st| {
        for n in 0..130u8 {
            st.raw()
                .execute(
                    "INSERT INTO holders(blob, scope, slot, who, device, own, state, at, files)
                     SELECT id, ?1, ?2, ?3, x'05', 1, 1, 1, 36 FROM blobs ORDER BY id LIMIT 1",
                    rusqlite::params![h.as_slice(), slot_no(900_000).as_slice(), vec![n; 16]],
                )
                .unwrap();
        }
    })
    .await;
    let send = async |slots: Vec<u64>, at: i64, own: bool| {
        let letters: Vec<Order> = slots
            .chunks(256)
            .map(|part| {
                let body = OrderBody::Erase { slots: part.iter().map(|n| slot_no(*n)).collect(), entries: Vec::new() };
                if own { s.owners(&five, &first(), at, body) } else { s.letter(&five, at, body) }
            })
            .collect();
        for some in letters.chunks(12) {
            assert_eq!(b.order(&some.iter().collect::<Vec<_>>()).await, vec![OrderSaid::Taken; some.len()]);
        }
        // An answer does not wait for ever, and these tests run on slow machines.
        for _ in 0..600 {
            let now = b.n.now();
            if !db(&b.n.node, move |st| st.erase_step(&h, now).unwrap()).await {
                return;
            }
        }
        panic!("it never ends");
    };
    let (day, now) = (format!("SELECT COALESCE(SUM(writes), 0) FROM usage WHERE key = 'e:{}' AND day = {}", s.h(), T0 / DAY), T0 as i64 * 1000);
    let held = "SELECT COUNT(DISTINCT slot) FROM holders";
    send((1_000_000..1_010_240).collect(), now, false).await;
    assert_eq!(b.number(&day).await, 0);
    send(vec![900_000], now, false).await;
    assert_eq!((b.number(&day).await, b.number(held).await), (1, 3_100));
    send((0..3_100).collect(), now + 1, false).await;
    assert_eq!((b.number(&day).await, b.number(held).await), (3_000, 101));
    let place = async |n: u64| {
        let id = crate::blobfmt::BlobId(Sha256::digest(n.to_be_bytes()).into());
        db(&b.n.node, move |st| st.at_place(&h, &slot_no(n), &id, None).unwrap()).await
    };
    let left: Vec<u64> = {
        let slots = db(&b.n.node, |st| {
            let mut q = st.raw().prepare("SELECT slot FROM marks WHERE due = 1 ORDER BY slot").unwrap();
            let rows: Vec<Vec<u8>> = q.query_map([], |r| r.get(0)).unwrap().map(|r| r.unwrap()).collect();
            rows
        });
        slots.await.iter().map(|s| u64::from_be_bytes(s[..8].try_into().unwrap())).collect()
    };
    assert_eq!(left.len(), 101);
    for n in &left {
        assert_eq!(place(*n).await, At::Removed, "hidden all the same");
    }
    // The owner's word is not counted; one that is taken back in time is served as if nothing was.
    send(left[..50].to_vec(), now + 2, true).await;
    assert_eq!((b.number(&day).await, b.number(held).await), (3_000, 51));
    let back = OrderBody::RestoreSlots { slots: vec![slot_no(left[50])] };
    assert_eq!(b.order(&[&s.letter(&five, now + 2, back)]).await, [OrderSaid::Taken]);
    assert_eq!(place(left[50]).await, At::Here);
    crate::servers::tidy(&b.n.node).await.unwrap();
    assert_eq!(b.number(held).await, 51);
    b.n.set_now(T0 + DAY);
    crate::servers::tidy(&b.n.node).await.unwrap();
    assert_eq!((b.number(held).await, place(left[50]).await), (1, At::Here));

    // Of many slots the twentieth part is more than that.
    b.n.set_now(T0 + 2 * DAY);
    b.fill(10_000..13_600).await;
    b.sql("UPDATE totals SET items = 70000 WHERE k LIKE 'slots:%'".into()).await;
    send((10_000..13_600).collect(), now, false).await;
    assert_eq!(b.number(held).await, 1 + 100);
    db(&b.n.node, |st| st.reconcile().unwrap()).await;
    b.stop().await;
}

/// What closes posts has its bounds in the index, and none of them keeps a post closed that staff
/// opens again. What ends passes is never refused: the oldest letter makes room, a `min` last.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn letters_have_a_bound_that_keeps_out_no_honest_one() {
    let s = Server::new();
    let five = s.base(5, "a", &first());
    let b = Real::with("lettersfull", std::slice::from_ref(&five)).await;
    let now = T0 as i64 * 1000;
    let erase = |at: i64, posts: &[&str]| s.letter(&five, now + at, s.erase(posts));
    let full = [OrderSaid::Refused(Refused::MarksFull)];
    let recount = async || db(&b.n.node, |st| st.reconcile().unwrap()).await;
    assert_eq!(b.order(&[&erase(0, &["a", "b"])]).await, [OrderSaid::Taken]);
    b.sql(format!("UPDATE totals SET items = {} WHERE k LIKE 'marks:%'", MAX_MARKS - 1)).await;
    assert_eq!(b.order(&[&erase(1, &["c", "d"])]).await, full);
    refused_as(&b.read("c", &blob_of_plain(10, 1)).await, NOT_FOUND);
    assert_eq!(b.order(&[&erase(1, &["a", "b", "c"])]).await, [OrderSaid::Taken], "one that is new");
    assert_eq!(b.order(&[&erase(2, &["a", "d"])]).await, full);
    assert_eq!(b.order(&[&s.letter(&five, now + 3, s.restore(&["a"]))]).await, [OrderSaid::Taken]);
    assert_eq!(b.order(&[&erase(2, &["d"])]).await, [OrderSaid::Taken], "and that made room");
    recount().await;
    b.sql(format!("UPDATE totals SET bytes = {MAX_ERASES} WHERE k LIKE 'erases:%'")).await;
    assert_eq!(b.order(&[&erase(4, &["a"])]).await, full);
    assert_eq!(b.order(&[&s.letter(&five, now + 4, s.restore(&["b"]))]).await, [OrderSaid::Taken]);
    recount().await;

    let void = |n: u8| s.letter(&five, 0, s.void(&person(n), 5));
    assert_eq!(b.order(&[&s.letter(&five, 0, OrderBody::Min { ln: 2 }), &void(1), &void(2)]).await, [OrderSaid::Taken; 3]);
    b.sql(format!("UPDATE totals SET items = {MAX_ENDS} WHERE k LIKE 'voids:%'")).await;
    assert_eq!(b.order(&[&void(3)]).await, [OrderSaid::Taken]);
    let min = s.letter(&five, 0, OrderBody::Min { ln: 2 });
    let (here, unknown) = (OrderHeld::Here, OrderHeld::Unknown);
    assert_eq!(b.holds(&five, &[&min, &void(1), &void(2), &void(3)]).await, [here, unknown, here, here]);
    recount().await;
    b.stop().await;
}

/// Whoever holds a change key can invent any number of people. What the box writes down about
/// them has an end, and under the next lock the honest ones get in again.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn invented_people_fill_no_table_and_keep_nobody_out_for_long() {
    let s = Server::new();
    let chain = s.chain(5, 3, "a");
    let b = Real::with("invented", &chain[..1]).await;
    let (me, h, day) = (person(1), s.key(), T0 / DAY);
    assert_eq!(b.under(&chain[0], &me).await, ok());
    let all = |lock: &str, n: u64| format!("INSERT INTO usage VALUES('w:{}{lock}', {day}, 0, {n}) ON CONFLICT(key, day) DO UPDATE SET writes = {n}", s.h());
    b.sql(all(":5", PEOPLE_PER_DAY[0])).await;
    assert_eq!(b.under(&chain[0], &person(2)).await, no(Refused::DailyWrites));
    assert_eq!(b.under(&chain[0], &me).await, ok(), "he was there before");
    b.lock_is(&b.show(&[&chain[1]], None).await, &chain[1]);
    assert_eq!(b.under(&chain[1], &person(2)).await, ok(), "a new lock has a day of its own");
    b.sql(all("", PEOPLE_PER_DAY[1])).await;
    assert_eq!(b.under(&chain[1], &person(3)).await, no(Refused::DailyWrites));
    // Those who came under a false lock do not count any more.
    let honest = s.base(6, "honest", &second());
    b.lock_is(&b.show(&[&honest], None).await, &honest);
    assert_eq!(b.under(&honest, &person(3)).await, ok());

    // Why files are gone: the oldest eviction is forgotten first. Who was seen: nobody new.
    let word = |n: u8, day: i64, why: i64| format!("INSERT INTO gone VALUES(x'{}', x'{}', x'05', x'05', {day}, {why});", s.h(), hex::encode([n; 16]));
    let today = day as i64;
    b.sql([word(1, today - 9, 1), word(2, today - 1, 0), word(3, today - 2, 0), format!("UPDATE totals SET items = {MAX_ROWS} WHERE k LIKE 'told:%' OR k LIKE 'seen:%'")].concat()).await;
    let seat = Seat { scope: h, slot: [4; 16], who: [4; 16] };
    db(&b.n.node, move |st| st.close_place(&seat, &crate::blobfmt::BlobId([4; 32]), T0).unwrap()).await;
    let slots = "SELECT SUM(CAST(substr(hex(slot), 2, 1) AS INTEGER)) FROM gone";
    assert_eq!(b.number(slots).await, 1 + 2 + 4);
    assert_eq!(b.put(&honest, &me, "p", &blob_of_plain(100, 1)).await.status, 201);
    assert_eq!(b.number("SELECT COUNT(*) FROM seen").await, 0);
    db(&b.n.node, |st| st.reconcile().unwrap()).await;
    assert_eq!(b.put(&honest, &me, "q", &blob_of_plain(100, 1)).await.status, 201);
    assert_eq!(b.number("SELECT COUNT(*) FROM seen").await, 1);
    b.stop().await;
}

/// The box tells an app what it has to send again: nothing that is in force under any key that
/// stands, however old, and everything that fell with its key.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_letter_is_here_or_older_or_unknown() {
    let s = Server::new();
    let chain = s.chain(7, 3, "a");
    let b = Real::with("whichletters", &chain[..2]).await;
    let (here, older, unknown) = (OrderHeld::Here, OrderHeld::Older, OrderHeld::Unknown);
    let min = |lock: &Lock, ln: u64| s.letter(lock, 0, OrderBody::Min { ln });
    let eight = min(&chain[1], 8);
    assert_eq!(b.holds(&chain[1], &[&eight]).await, [unknown]);
    assert_eq!(b.order(&[&eight]).await, [OrderSaid::Taken]);
    assert_eq!(b.holds(&chain[1], &[&eight, &min(&chain[1], 7)]).await, [here, unknown]);
    // A kick, and then a quarter of a year: the loss it closed stays closed.
    b.lock_is(&b.show(&[&chain[2]], None).await, &chain[2]);
    assert_eq!(b.holds(&chain[2], &[&eight]).await, [older]);
    b.n.set_now(T0 + 92 * DAY);
    crate::servers::tidy(&b.n.node).await.unwrap();
    assert_eq!((b.links(), b.holds(&chain[2], &[&eight]).await), (vec![9], vec![older]));
    assert_eq!(b.order(&[&min(&chain[2], 8)]).await, [OrderSaid::Taken]);
    assert_eq!(b.holds(&chain[2], &[&eight]).await, [here]);
    b.stop().await;

    // First under somebody's private lock 8, then under the owner's 9, and then the private one
    // falls: what was told under both holds on.
    let b = Real::with("twokeys", &chain[..1]).await;
    let (private, nine) = (s.next(&chain[0], "private"), s.base(9, "true", &second()));
    b.lock_is(&b.show(&[&private], None).await, &private);
    assert_eq!(b.order(&[&min(&private, 8), &min(&private, 6)]).await, [OrderSaid::Taken; 2]);
    b.lock_is(&b.show(&[&nine], None).await, &nine);
    assert_eq!(b.holds(&nine, &[&min(&private, 8)]).await, [older]);
    assert_eq!(b.order(&[&min(&nine, 8)]).await, [OrderSaid::Taken], "known, and not under this key");
    b.sql(format!("INSERT INTO fallen VALUES(x'{}', 8, x'{}')", s.h(), hex::encode(private.key().public_key_bytes()))).await;
    crate::servers::tidy(&b.n.node).await.unwrap();
    assert_eq!(b.number("SELECT COUNT(*) FROM orders").await, 1);
    assert_eq!(b.holds(&nine, &[&min(&nine, 8), &min(&nine, 6)]).await, [here, unknown]);
    assert_eq!(b.under(&chain[0], &person(1)).await, no(Refused::PassEnded));
    b.stop().await;
}

/// The letters come in the order the box took them, page by page to the end, and a place in
/// another box's list is no place in this one's.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_letters_are_read_in_pages() {
    let s = Server::new();
    let chain = s.chain(5, 2, "a");
    let b = Real::with("pages", &chain[..1]).await;
    let (me, now) = (person(1), T0 as i64 * 1000);
    let empty = b.page(&chain[0], &me, "after=0").await;
    assert_eq!((empty.status, empty.h("content-type")), (200, Some("application/json")));
    let page = OrdersPage::read(Cursor::START, &empty.body).unwrap();
    assert!(page.letters.is_empty() && page.next == Cursor::START && !page.more);

    let many = |k: u64| (0..256).map(|n| slot_no(k * 1_000 + n)).collect::<Vec<_>>();
    let mut sent = vec![s.letter(&chain[0], 0, OrderBody::Min { ln: 3 })];
    sent.extend((0..120).map(|k| s.letter(&chain[0], now + k as i64, OrderBody::RestoreSlots { slots: many(k) })));
    for some in sent.chunks(12) {
        assert_eq!(b.order(&some.iter().collect::<Vec<_>>()).await, vec![OrderSaid::Taken; some.len()]);
    }
    let (mut after, mut got, mut pages) = (Cursor::START, Vec::new(), 0);
    loop {
        let r = b.page(&chain[0], &me, &after.query()).await;
        assert_eq!(r.h("content-length").unwrap(), r.body.len().to_string());
        let page = OrdersPage::read(after, &r.body).unwrap();
        got.extend(page.letters.into_iter().map(|o| o.ok().unwrap()));
        (after, pages) = (page.next, pages + 1);
        if !page.more {
            break;
        }
    }
    assert!(got == sent && pages == 2, "{} letters in {pages} pages", got.len());
    let end = OrdersPage::read(after, &b.page(&chain[0], &me, &after.query()).await.body).unwrap();
    assert!(end.letters.is_empty() && end.next == after);

    for bad in ["", "after=", "after=1", "after=01.0000000000000000", "after=0&x=1"] {
        refused_as(&b.page(&chain[0], &me, bad).await, Refused::BadBody);
    }
    for wrong in [Cursor { number: after.number, id: [9; 8] }, Cursor { number: after.number + 1, ..after }] {
        refused_as(&b.page(&chain[0], &me, &wrong.query()).await, Refused::UnknownCursor);
    }
    refused_as(&b.n.get(&format!("/s/{}/orders?after=0", s.h()), &[]).await, Refused::BadPass);
    let ended = s.letter(&chain[0], now, s.void_device(&person(2)));
    assert_eq!(b.order(&[&ended]).await, [OrderSaid::Taken]);
    refused_as(&b.page(&chain[0], &person(2), "after=0").await, Refused::DeviceEnded);

    // A box set up anew has as many letters and more, and others under the same numbers.
    let anew = Real::with("pagesanew", &chain[..1]).await;
    let others: Vec<Order> = (0..130).map(|k| s.letter(&chain[0], now + k, s.void_device(&person(3)))).collect();
    for some in others.chunks(60) {
        anew.order(&some.iter().collect::<Vec<_>>()).await;
    }
    refused_as(&anew.page(&chain[0], &me, &after.query()).await, Refused::UnknownCursor);
    let all = OrdersPage::read(Cursor::START, &anew.page(&chain[0], &me, "after=0").await.body).unwrap();
    assert!(all.letters.into_iter().map(|o| o.ok().unwrap()).collect::<Vec<_>>() == others && !all.more);
    anew.stop().await;

    // So many pages of one device, of one server and of all are on their way at once.
    for (whose, most, others) in [(format!("{}:{}:pages", s.scope, me.1.peer_id()), 2, 200), (format!("{}:pages", s.scope), 16, 503)] {
        b.n.node.shown_bodies.lock().unwrap().insert(whose.clone(), most);
        refused_as(&b.page(&chain[0], &me, "after=0").await, Refused::Busy { retry_s: BUSY_S });
        assert_eq!(b.page(&chain[0], &(person(1).0, kp(244)), "after=0").await.status, others, "his other device");
        b.n.node.shown_bodies.lock().unwrap().insert(whose.clone(), most - 1);
        assert_eq!(b.page(&chain[0], &me, "after=0").await.status, 200);
        b.n.node.shown_bodies.lock().unwrap().remove(&whose);
    }
    let every = b.n.node.pages.clone().acquire_many_owned(crate::PAGES as u32).await.unwrap();
    refused_as(&b.page(&chain[0], &me, "after=0").await, Refused::Busy { retry_s: BUSY_S });
    drop(every);
    assert_eq!(b.page(&chain[0], &me, "after=0").await.status, 200);
    for i in 0.. {
        if b.n.node.shown_bodies.lock().unwrap().is_empty() && b.n.node.pages.available_permits() == crate::PAGES {
            break;
        }
        assert!(i < 1_000, "a page that is over keeps its place");
        tokio::time::sleep(std::time::Duration::from_millis(5)).await;
    }
    b.stop().await;
}

/// A box that was killed between the commit that took a false key's links and the removal of its
/// letters finishes that first: a new letter under a key that stands again holds.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn what_is_left_of_a_false_key_goes_before_the_next_letter() {
    let s = Server::new();
    let five = s.base(5, "a", &first());
    let b = Real::with("halffallen", std::slice::from_ref(&five)).await;
    let (me, ben, now) = (person(1), person(2), T0 as i64 * 1000);
    assert_eq!(b.order(&[&s.letter(&five, now, s.void_device(&me))]).await, [OrderSaid::Taken]);
    assert_eq!(b.under(&five, &me).await, no(Refused::DeviceEnded));
    let key = hex::encode(five.key().public_key_bytes());
    b.sql(format!("INSERT INTO fallen VALUES(x'{}', 5, x'{key}')", s.h())).await;
    let (n, scope) = (b.n.node.clone(), s.scope.clone());
    db(&b.n.node, move |st| n.servers.as_deref().unwrap().load(st.index(), &scope).unwrap()).await;
    assert_eq!(b.under(&five, &me).await, ok(), "nothing of it holds from the commit on");
    assert_eq!(b.order(&[&s.letter(&five, now, s.void_device(&ben))]).await, [OrderSaid::Taken]);
    assert_eq!((b.under(&five, &me).await, b.under(&five, &ben).await), (ok(), no(Refused::DeviceEnded)));
    assert_eq!(b.number("SELECT (SELECT COUNT(*) FROM orders) * 10 + (SELECT COUNT(*) FROM fallen)").await, 10);
    b.stop().await;
}

/// A file sent once more to where the same person's stands already needs no room and pushes
/// nobody out, however full the server is. Its bytes count as a part's sent again do.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_file_sent_once_more_pushes_nobody_out() {
    let s = Server::new();
    let five = s.base(5, "a", &first());
    let b = Real::on(config("oncemore"), true, true).await;
    let (me, one, two) = (person(1), blob_of_plain(2 * MIB, 1), blob_of_plain(2 * MIB, 2));
    let bytes = (one.body.len() + one.index.len()) as u64 + 64;
    assert_eq!(b.give_with(&[&five], &s.roster(), 2 * bytes + 100).await.status, 201);
    for (post, file) in [("p", &one), ("q", &two)] {
        assert_eq!(b.put(&five, &me, post, file).await.status, 201);
    }
    let day = format!("SELECT SUM(writes) FROM usage WHERE key LIKE 'f:{}:%'", s.h());
    for (post, file) in [("p", &one), ("q", &two)] {
        let r = b.put(&five, &me, post, file).await;
        assert_eq!((r.status, r.json()), (201, json!({ "stored": true })), "as the first time");
    }
    let start = format!("/m/{}?{}", one.id, UploadTo::Server(b.place("p")).query(Some(one.body.len() as u64)).unwrap());
    refused_as(&b.ask(&me, &s.pass(&five, &me, T0), "POST", &start, &one.index, false, &[]).await, Refused::NoRoom);
    for (post, file) in [("p", &one), ("q", &two)] {
        assert_eq!(b.read(post, file).await.status, 200, "{post}");
    }
    assert_eq!(b.number(&day).await, 2);
    let again = format!("SELECT SUM(bytes) FROM usage WHERE key LIKE 'p:{}:%'", s.h());
    assert_eq!(b.number(&again).await as usize, one.body.len() + two.body.len());
    // Damaged, it is refused as ever; somebody else's in the same place is a new one.
    let mut bad = blob_of_plain(2 * MIB, 1);
    bad.body[9] ^= 1;
    assert_eq!(b.put(&five, &me, "p", &bad).await.error(), "chunk_mismatch");
    b.sql(format!("UPDATE usage SET bytes = {} WHERE key LIKE 'p:{}:%'", 4u64 << 30, s.h())).await;
    refused_as(&b.put(&five, &me, "p", &one).await, Refused::DailyBytes);
    assert_eq!(b.put(&five, &person(2), "p", &one).await.status, 201);
    b.stop().await;
}

// ------------------------------------------------------------------ the crowd

/// What the routes of rights answer where nobody can read them: the program without an authority
/// and the stand-in of the tests have neither links nor letters.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn without_the_real_authority_there_are_no_links_and_no_letters() {
    let (s, none) = (Server::new(), Refused::Other(501));
    let n = TestNode::start(config("norights")).await;
    let body = |method: &str| if method == "GET" { &b""[..] } else { &b"{}"[..] };
    for (method, path) in [("POST", "lock"), ("POST", "orders"), ("GET", "orders?after=0"), ("POST", "have"), ("GET", "state")] {
        refused_as(&n.req(method, &format!("/s/{}/{path}", s.h()), &[], body(method)).await, none);
    }
    assert!(crate::servers::features(&n.node).is_empty());
    n.stop().await;
    let cfg = config("standin");
    let key = crate::load_or_create_node_key(&cfg.node_key_file).unwrap();
    let node = Node::open_with_test_servers(cfg, Shares::default(), key, Arc::new(|| T0), Default::default()).unwrap();
    let running = server::start(node.clone()).await.unwrap();
    for (method, path) in [("POST", "lock"), ("POST", "orders"), ("GET", "orders?after=0")] {
        let r = raw(running.addr, method, &format!("/s/{}/{path}", s.h()), &[], body(method), true).await;
        refused_as(&r, none);
    }
    running.shutdown().await;
    let b = Real::on(config("removal"), true, false).await;
    assert_eq!(crate::servers::features(&b.n.node), ["server1", "removal1"]);
    b.stop().await;
}

/// D 10, case 1: the box was off for a kick, the owner's app folded the chain meanwhile, and the
/// box's owner is not there. Any member brings the link, and the next pass and order are good.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_box_that_slept_through_a_kick_goes_on_with_anybodys_help() {
    let s = Server::new();
    let seven = s.base(7, "a", &first());
    let b = Real::with("slept", std::slice::from_ref(&seven)).await;
    let (kicked, me) = (person(1), person(2));
    let b = b.again().await;
    let eight = s.next(&seven, "kick");
    let folded = s.signed_over(&eight, &second());
    let (old, new) = (s.pass(&seven, &me, T0), s.pass(&folded, &me, T0));
    refused_as(&b.try_pass(&me, &new).await, Refused::UnknownLock);
    assert_eq!(b.order(&[&s.letter(&folded, 0, s.void(&kicked, 8))]).await, [OrderSaid::Refused(Refused::UnknownLock)]);
    b.lock_is(&b.show_with(&me, &old, &[&folded], None).await, &folded);
    assert_eq!(said(&b.try_pass(&me, &new).await), ok());
    // His pass was signed by a staff app that had not heard of the kick.
    assert_eq!(b.under(&seven, &kicked).await, ok());
    assert_eq!(b.order(&[&s.letter(&folded, 0, s.void(&kicked, 8))]).await, [OrderSaid::Taken]);
    assert_eq!((b.under(&seven, &kicked).await, b.under(&seven, &me).await), (no(Refused::PassEnded), ok()));
    b.stop().await;
}

/// One device has two small bodies under way at once, and that is nobody else's matter, not even
/// of the person its pass names.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_device_shows_two_bodies_at_once() {
    let s = Server::new();
    let five = s.base(5, "a", &first());
    let b = Real::with("twobodies", std::slice::from_ref(&five)).await;
    let (me, ben) = (person(1), person(2));
    let pass = s.pass(&five, &me, T0);
    let path = format!("/s/{}/lock", s.h());
    let body = ShowLock { links: carried(&[&five]), roster: None }.encode().unwrap();
    let mut held = Vec::new();
    for _ in 0..2 {
        let mut head = format!("POST {path} HTTP/1.1\r\nHost: x\r\nConnection: close\r\nContent-Length: {}\r\n", body.len());
        b.heads(&me, &pass, "POST", &path, body.as_bytes(), true).iter().for_each(|(k, v)| head.push_str(&format!("{k}: {v}\r\n")));
        let mut sock = tokio::net::TcpStream::connect(b.n.addr).await.unwrap();
        sock.write_all(format!("{head}\r\n{}", &body[..10]).as_bytes()).await.unwrap();
        held.push(sock);
    }
    for i in 0.. {
        if b.n.node.shown_bodies.lock().unwrap().values().sum::<u32>() == 2 {
            break;
        }
        assert!(i < 1_000, "they never began");
        tokio::time::sleep(std::time::Duration::from_millis(5)).await;
    }
    refused_as(&b.show_with(&me, &pass, &[&five], None).await, Refused::Busy { retry_s: BUSY_S });
    let tablet = (person(1).0, kp(243));
    b.lock_is(&b.show_with(&tablet, &s.pass(&five, &tablet, T0), &[&five], None).await, &five);
    // They stand in the members' line, and in their server's.
    for i in 0.. {
        if b.n.node.member_slots.available_permits() == crate::MEMBER_SLOTS - 2 {
            break;
        }
        assert!(i < 1_000, "a body without a place");
        tokio::time::sleep(std::time::Duration::from_millis(5)).await;
    }
    let free = [b.n.node.server_slots.take(s.scope.as_bytes()).await, b.n.node.server_slots.take(s.scope.as_bytes()).await];
    let fifth = tokio::time::timeout(std::time::Duration::from_millis(50), b.n.node.server_slots.take(s.scope.as_bytes())).await;
    assert!(fifth.is_err() && free.iter().all(|f| f.is_some()));
    drop((free, fifth));
    b.lock_is(&b.show_with(&ben, &s.pass(&five, &ben, T0), &[&five], None).await, &five);
    for mut sock in held {
        sock.write_all(&body.as_bytes()[10..]).await.unwrap();
        let mut buf = Vec::new();
        sock.read_to_end(&mut buf).await.unwrap();
        b.lock_is(&parse_response(&buf, false), &five);
    }
    b.lock_is(&b.show_with(&me, &pass, &[&five], None).await, &five);
    b.stop().await;
}

/// An app with an old pass asks forty times: its house is not shut out.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_pass_that_is_over_shuts_out_no_house() {
    let s = Server::new();
    let five = s.base(5, "a", &first());
    let mut cfg = config("oldpasses");
    cfg.conns_per_ip = Some(64);
    let b = Real::on(cfg, true, true).await;
    assert_eq!(b.give(&[&five]).await.status, 201);
    let (me, now, day) = (person(1), T0 as i64, DAY as i64);
    let over = Pass2::mint(&five.key(), 5, &s.scope, s.who(&me), &me.1.peer_id(), Class::Member, 1, now - 91 * day, now - day).unwrap();
    for _ in 0..40 {
        refused_as(&b.try_pass(&me, &over).await, Refused::PassExpired);
    }
    assert_eq!(b.under(&five, &me).await, ok());
    b.n.stop().await;
}

/// With every place taken a box still answers: a small thing at once, and for a file that it is
/// busy and when to come again. So nobody takes it for dead, and whoever comes back gets his file
/// (D 10, case 11, with 80 places instead of 1,024).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_full_box_says_busy_and_answers_small_questions() {
    let mut cfg = config("crowd");
    cfg.max_connections = 80;
    let n = TestNode::start(cfg).await;
    let (file, small, large) = (blob_of_plain(100_000, 1), blob_of_plain(1_000, 2), blob_of_plain(MIB, 3));
    assert_eq!(n.put(&device(1), &file).await.status, 201);
    let held = async |count: usize| {
        // Those that are over give their places back first.
        tokio::time::sleep(std::time::Duration::from_millis(300)).await;
        let mut out = Vec::new();
        for _ in 0..count {
            out.push(tokio::net::TcpStream::connect(n.addr).await.unwrap());
        }
        tokio::time::sleep(std::time::Duration::from_millis(300)).await;
        out
    };
    let places = held(80).await;
    let (path, index) = (format!("/b/{}", file.id), format!("/b/{}.idx", file.id));
    let one = format!("/b/{}.one", file.id);
    let asked = futures_util::future::join_all((0..6).map(|_| n.get(&path, &[]))).await;
    for r in asked.iter().chain([&n.get(&one, &[]).await, &n.put(&device(1), &large).await]) {
        refused_as(r, Refused::Busy { retry_s: BUSY_S });
        assert_eq!((r.h("retry-after"), r.h("connection")), (Some("10"), Some("close")));
        assert_eq!(r.h("cache-control"), Some("private, no-store"));
    }
    // Also to a client that would keep its connection: the next try has to get another.
    let mut sock = tokio::net::TcpStream::connect(n.addr).await.unwrap();
    sock.write_all(format!("GET {path} HTTP/1.1\r\nHost: x\r\n\r\n").as_bytes()).await.unwrap();
    let mut buf = Vec::new();
    let ended = tokio::time::timeout(std::time::Duration::from_secs(3), sock.read_to_end(&mut buf)).await;
    assert!(ended.is_ok() && parse_response(&buf, false).status == 503);
    let answers = futures_util::future::join_all((0..6).map(|_| n.get("/status", &[]))).await;
    assert!(answers.iter().all(|r| r.status == 200));
    assert_eq!(n.get(&index, &[]).await.body, file.index);
    assert_eq!(n.req("HEAD", &path, &[], b"").await.status, 200);
    assert_eq!(n.put(&device(1), &small).await.status, 201);

    // The crowd has an end too, and nobody in it stays for long.
    let crowd = held(20).await;
    let mut late = tokio::net::TcpStream::connect(n.addr).await.unwrap();
    let mut buf = Vec::new();
    let closed = tokio::time::timeout(std::time::Duration::from_secs(3), late.read_to_end(&mut buf)).await;
    assert!(closed.is_ok() && buf.is_empty(), "closed without a word");
    tokio::time::sleep(std::time::Duration::from_secs(8)).await;
    assert_eq!(n.get("/status", &[]).await.status, 200);
    drop((crowd, places));
    tokio::time::sleep(std::time::Duration::from_millis(500)).await;
    for r in futures_util::future::join_all((0..40).map(|_| n.get(&path, &[]))).await {
        assert!(r.status == 200 && r.body == file.body);
    }
    n.stop().await;
}

/// Whatever comes as a body, the box reads it or says no: it never breaks, and nobody's rights
/// are other ones afterwards.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn no_body_breaks_the_box() {
    let s = Server::new();
    let chain = s.chain(5, 3, "a");
    let b = Real::with("fuzz", &chain[..2]).await;
    let (me, now) = (person(1), T0 as i64 * 1000);
    let show = ShowLock { links: carried(&all(&chain[..2])), roster: Some(carried_roster(&s.roster())) }.encode().unwrap();
    let letters = [s.letter(&chain[1], 0, OrderBody::Min { ln: 3 }), s.letter(&chain[1], now, s.erase(&["p", "q"]))];
    let have = Have::Blobs(vec![([1; 32], [2; 16]), ([3; 32], [4; 16])]).encode().unwrap();
    let ids = Have::Orders(vec![[1; 32], [2; 32]]).encode().unwrap();
    let put = PutScope {
        server: s.id.clone(),
        owner: s.owner.peer_id(),
        links: carried(&all(&chain[..2])),
        roster: carried_roster(&s.roster()),
        bytes: 16 * MIB,
        max_file: 0,
        keep_days: 0,
    };
    let bodies = [("lock", show), ("orders", post_orders(&letters).unwrap().0), ("have", have), ("have", ids), ("", put.encode().unwrap())];
    let mut state = 0x9e37_79b9_7f4a_7c15u64;
    let mut random = |most: usize| {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        (state % most as u64) as usize
    };
    for round in 0..60 {
        for (route, good) in &bodies {
            let mut body = good.clone().into_bytes();
            for _ in 0..=random(3) {
                let at = random(body.len());
                match random(6) {
                    0 => body[at] = random(256) as u8,
                    1 => body.truncate(at),
                    2 => {
                        let piece = body[at..(at + 1 + random(200)).min(body.len())].to_vec();
                        body.splice(at..at, piece);
                    }
                    3 => {
                        body.splice(at..at, vec![b'['; 1 + random(300)]);
                    }
                    4 => body[at] = b"0123456789\"{}[],:-"[random(18)],
                    _ => {
                        body.splice(at..at, (0..random(40)).map(|_| b'9').collect::<Vec<_>>());
                    }
                }
                if body.is_empty() {
                    body.push(b'{');
                }
            }
            let path = format!("/s/{}/{route}", s.h());
            let r = match *route {
                "" => b.give_body(&body).await,
                "have" => b.ask(&me, &s.pass(&chain[1], &me, T0), "POST", &path, &body, true, &[]).await,
                _ => b.n.req("POST", &path, &[], &body).await,
            };
            // 507: a number grew, and the box has no such room.
            let good = (200..500).contains(&r.status) || r.status == 507;
            assert!(good, "round {round}, {route}: {} {}", r.status, String::from_utf8_lossy(&body));
        }
    }
    assert_eq!(b.links(), [5, 6]);
    for lock in &chain[..2] {
        assert_eq!(b.under(lock, &me).await, ok());
    }
    b.lock_is(&b.show(&[&chain[2]], None).await, &chain[2]);
    b.stop().await;
}

// ------------------------------------------------------------------ from the review

/// A phone of the owner's that is not removed yet shows more links than the box holds at once,
/// so the last honest one falls out of the list. The owner's next link still has to win.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_removed_phone_that_showed_a_thousand_links_does_not_keep_the_box() {
    let s = Server::new();
    let seven = s.base(7, "a", &first());
    let b = Real::with("thousandahead", std::slice::from_ref(&seven)).await;
    let his: Vec<Lock> = (0..1_100).map(|i| s.base(7 + (1 << 20) + i, "thief", &second())).collect();
    for some in his.chunks(256) {
        b.lock_is(&b.show(&all(some), None).await, some.last().unwrap());
    }
    let top = his.last().unwrap();
    let mut r = s.roster();
    r.add_removal(sign_removal(&first(), &s.owner.peer_id(), &r.base(), &second().peer_id(), &[]));
    b.lock_is(&b.show(&[], Some(&r)).await, top);
    let eight = s.base(8, "a", &first());
    b.lock_is(&b.show(&[&eight], None).await, &eight);
    assert_eq!(b.links().last(), Some(&8));
    assert_eq!(b.under(top, &person(1)).await, no(Refused::UnknownLock));
    b.stop().await;
}

/// The box heard of the removal, and then of nothing for a hundred days: what the removed phone
/// had shown is no more to be believed than on the first day.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_removed_phones_links_do_not_become_sure_with_time() {
    let s = Server::new();
    let seven = s.base(7, "a", &first());
    let b = Real::with("aheadandold", std::slice::from_ref(&seven)).await;
    let far = s.base(7 + (1 << 20), "thief", &second());
    let further = s.next(&far, "thief");
    b.lock_is(&b.show(&[&far, &further], None).await, &further);
    let mut r = s.roster();
    r.add_removal(sign_removal(&first(), &s.owner.peer_id(), &r.base(), &second().peer_id(), &[]));
    b.lock_is(&b.show(&[], Some(&r)).await, &further);
    b.n.set_now(T0 + 100 * DAY);
    crate::servers::tidy(&b.n.node).await.unwrap();
    let eight = s.base(8, "a", &first());
    b.lock_is(&b.show(&[&eight], None).await, &eight);
    b.stop().await;
}

/// Two kicks, each folded by the server's owner; the box saw the second alone. An app of the box
/// owner's that knows only the first changes the space: neither the lock nor the void may go.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_app_behind_a_folded_chain_takes_nothing_away() {
    let s = Server::new();
    let (ten, eleven, twelve) = (s.base(10, "a", &first()), s.base(11, "a", &first()), s.base(12, "a", &first()));
    let b = Real::with("foldedbehind", std::slice::from_ref(&ten)).await;
    b.lock_is(&b.show(&[&twelve], None).await, &twelve);
    let kicked = person(2);
    assert_eq!(b.order(&[&s.letter(&twelve, 0, s.void(&kicked, 12))]).await, [OrderSaid::Taken]);
    b.give_with(&[&eleven], &s.roster(), 15 * MIB).await;
    assert_eq!(b.links(), [10, 12]);
    assert_eq!(b.under(&ten, &kicked).await, no(Refused::PassEnded));
    assert_eq!(b.under(&twelve, &person(1)).await, ok());
    b.stop().await;
}

/// Who was staff can still sign a pass under an older lock for a device he invents and anybody's
/// name. It is ended, and it must not use up the minute of the one it names.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_ended_pass_in_her_name_does_not_silence_her() {
    let s = Server::new();
    let chain = s.chain(7, 2, "a");
    let b = Real::with("hername", &chain).await;
    assert_eq!(b.order(&[&s.letter(&chain[1], 0, OrderBody::Min { ln: 8 })]).await, [OrderSaid::Taken]);
    let (anna, puppet) = (person(1), (person(1).0, kp(242)));
    let over = s.pass(&chain[0], &puppet, T0);
    refused_as(&b.try_pass(&puppet, &over).await, Refused::PassEnded);
    for _ in 0..crate::limits::SHOWN_PER_MINUTE {
        b.show_with(&puppet, &over, &[&chain[1]], None).await;
    }
    b.lock_is(&b.show_with(&anna, &s.pass(&chain[1], &anna, T0), &[&chain[1]], None).await, &chain[1]);
    b.stop().await;
}

/// The staff of one server on the box has no say over the people of another.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn another_servers_staff_does_not_silence_her() {
    let one = Server::new();
    let five = one.base(5, "a", &first());
    let mut b = Real::on(config("otherstaff"), true, true).await;
    assert_eq!(b.give_with(&[&five], &one.roster(), MIB).await.status, 201);
    let (owner, nonce) = (kp(160), "ffeeddccbbaa99887766554433221100".to_string());
    let id = derive_server_id(&owner.peer_id(), &nonce);
    b.s = Server { scope: server_scope(&id).unwrap(), owner, nonce, id };
    let his = b.s.base(5, "b", &first());
    assert_eq!(b.give_with(&[&his], &b.s.roster(), MIB).await.status, 201);
    let (anna, puppet) = (person(1), (person(1).0, kp(242)));
    let iat = T0 as i64 - 60;
    let named = Pass2::mint(&his.key(), 5, &b.s.scope, one.who(&anna), &puppet.1.peer_id(), Class::Member, iat, iat, iat + DAY as i64).unwrap();
    for _ in 0..crate::limits::SHOWN_PER_MINUTE {
        b.show_with(&puppet, &named, &[&his], None).await;
    }
    b.s = one;
    b.lock_is(&b.show_with(&anna, &b.s.pass(&five, &anna, T0), &[&five], None).await, &five);
    b.stop().await;
}

/// Only whoever founded a server can have a box believe his links for it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_servers_links_are_its_founders() {
    let b = Real::on(config("founder"), true, true).await;
    let c = b.about(Server { owner: kp(160), ..Server::new() });
    refused_as(&c.give(&[&c.s.base(5, "a", &first())]).await, Refused::BadLinks);
    assert_eq!(b.give(&[&b.s.base(5, "a", &first())]).await.status, 201);
    b.stop().await;
}

/// A link that the list had no room for any more proves false with the others: nothing says so
/// but the letters it signed. What was said before the thief holds on.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn what_a_link_without_room_signed_falls_too() {
    let s = Server::new();
    let seven = s.base(7, "a", &first());
    let b = Real::with("noroom", std::slice::from_ref(&seven)).await;
    let (me, ben, now) = (person(1), person(2), T0 as i64 * 1000);
    assert_eq!(b.order(&[&s.letter(&seven, now, s.void_device(&ben))]).await, [OrderSaid::Taken]);
    let (his, top) = (s.base(9, "thief", &second()), s.base(10, "thief", &second()));
    b.lock_is(&b.show(&[&his], None).await, &his);
    assert_eq!(b.order(&[&s.owners(&his, &second(), now, s.void_device(&me))]).await, [OrderSaid::Taken]);
    b.lock_is(&b.show(&[&top], None).await, &top);
    // As if a thousand more had come behind it.
    b.sql("DELETE FROM links WHERE n = 9".into()).await;
    b.reload().await;
    assert_eq!((b.links(), b.under(&seven, &me).await), (vec![7, 10], no(Refused::DeviceEnded)));
    let mut r = s.roster();
    r.add_removal(sign_removal(&first(), &s.owner.peer_id(), &r.base(), &second().peer_id(), &[]));
    let eight = s.base(8, "a", &first());
    b.lock_is(&b.show(&[&eight], Some(&r)).await, &eight);
    assert_eq!((b.under(&seven, &me).await, b.under(&eight, &ben).await), (ok(), no(Refused::DeviceEnded)));
    b.settled().await;
    assert_eq!(b.number("SELECT COUNT(*) FROM orders").await, 1);
    b.stop().await;
}

/// Whatever part of the locks an app of the box owner's knows, folded or not, one or many behind:
/// while the box is sure of a later one, it changes the space and nothing else. What the server's
/// owner does not count makes nobody sure, and a server that begins anew at a low number can.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_older_view_of_the_locks_changes_nothing() {
    let s = Server::new();
    let of = |n: u64| s.base(n, "a", &first());
    let (ten, twelve, twenty) = (of(10), of(12), of(20));
    let b = Real::with("olderview", std::slice::from_ref(&ten)).await;
    b.lock_is(&b.show(&[&twelve], None).await, &twelve);
    b.lock_is(&b.show(&[&twenty], None).await, &twenty);
    let kicked = person(2);
    assert_eq!(b.order(&[&s.letter(&twenty, 0, s.void(&kicked, 20))]).await, [OrderSaid::Taken]);
    let long: Vec<Lock> = s.chain(13, 4, "a");
    let views = [vec![of(11)], vec![ten.clone(), s.next(&ten, "a")], vec![of(19)], long, vec![of(11), of(13)]];
    for (i, view) in views.iter().enumerate() {
        assert_eq!(b.give_with(&all(view), &s.roster(), (15 - i as u64) * MIB).await.status, 200);
        assert_eq!((b.links(), b.under(&twelve, &kicked).await), (vec![10, 12, 20], no(Refused::PassEnded)), "view {i}");
        assert_eq!(b.number("SELECT bytes FROM scopes").await as u64, (15 - i as u64) * MIB, "the space he asked for");
    }
    // Also where the lower one has grown old meanwhile.
    b.n.set_now(T0 + 100 * DAY);
    crate::servers::tidy(&b.n.node).await.unwrap();
    assert_eq!(b.links(), [20]);
    assert_eq!(b.give(&[&of(19)]).await.status, 200);
    assert_eq!(b.links(), [20]);
    for below in [3, 2] {
        let anew = s.base(below, "anew", &first());
        assert_eq!(b.give(&[&anew]).await.status, 200);
        assert_eq!(b.links(), [below], "a new start");
        assert_eq!(b.under(&anew, &kicked).await, ok(), "with nothing from before");
    }
    b.stop().await;

    // Somebody's own branch has no gap, and where the chains part the box owner's word counts.
    let chain = s.chain(5, 3, "a");
    let b = Real::with("branch", &chain[..2]).await;
    let out = person(3);
    assert_eq!(b.order(&[&s.letter(&chain[1], 0, s.void(&out, 6))]).await, [OrderSaid::Taken]);
    let his = s.next(&chain[1], "his");
    b.lock_is(&b.show(&[&his, &s.next(&his, "his")], None).await, &s.next(&his, "his"));
    assert_eq!(b.give(&[&s.signed_over(&chain[1], &first()), &chain[2]]).await.status, 200);
    assert_eq!((b.links(), b.under(&his, &kicked).await), (vec![5, 6, 7], no(Refused::UnknownLock)));
    assert_eq!(b.under(&chain[2], &kicked).await, ok());
    assert_eq!(b.under(&chain[0], &out).await, no(Refused::PassEnded), "what a key signed that stands in both holds on");
    // What grew old is the measure where nothing else is sure, however far below the next one.
    let nine = of(9);
    b.lock_is(&b.show(&[&nine], None).await, &nine);
    b.n.set_now(T0 + 100 * DAY);
    crate::servers::tidy(&b.n.node).await.unwrap();
    b.lock_is(&b.show(&[], Some(&s.recovered(&second(), T0 + 99 * DAY))).await, &nine);
    assert_eq!((b.links(), b.rights().solid(&s.scope)), (vec![9], 7));
    b.stop().await;

    // A moderator's private lock stood at the box when the owner's later one came. An app that
    // knows the real lock of that number is behind all the same.
    let b = Real::with("private", &chain[..1]).await;
    let private = s.next(&chain[0], "private");
    b.lock_is(&b.show(&[&private], None).await, &private);
    b.lock_is(&b.show(&[&twenty], None).await, &twenty);
    assert_eq!(b.give(&[&chain[0], &chain[1]]).await.status, 200);
    assert_eq!((b.links(), b.under(&twenty, &out).await), (vec![5, 6, 20], ok()));
    b.stop().await;

    // The later lock is a phone's that he counts no more, and so is the one that is shown.
    let b = Real::with("notsure", std::slice::from_ref(&ten)).await;
    let his = s.base(12, "b", &second());
    b.lock_is(&b.show(&[&his], None).await, &his);
    let kept = s.recovered(&first(), T0 - 100);
    b.lock_is(&b.show(&[], Some(&kept)).await, &his);
    assert_eq!(b.give_with(&[&s.base(11, "b", &second())], &kept, MIB).await.status, 200);
    assert_eq!(b.links(), [11]);
    b.stop().await;
}

/// While the letters of a false key are still on their way out, none of them closes a post,
/// opens one, or costs a file, also across a restart.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn what_hangs_on_a_false_key_counts_for_nobody_meanwhile() {
    let s = Server::new();
    let five = s.base(5, "a", &first());
    let b = Real::with("meanwhile", std::slice::from_ref(&five)).await;
    let (me, now, file) = (person(1), T0 as i64 * 1000, blob_of_plain(3_000, 1));
    for post in ["closed", "opened", "other"] {
        assert_eq!(b.put(&five, &me, post, &file).await.status, 201);
    }
    // The day is over, so the post is hidden and its file is there.
    let day = format!("INSERT INTO usage VALUES('e:{}', {}, 0, 3000)", s.h(), T0 / DAY);
    b.sql(day).await;
    assert_eq!(b.order(&[&s.letter(&five, now, s.erase(&["closed"])), &s.letter(&five, now, s.restore(&["opened"]))]).await, [OrderSaid::Taken; 2]);
    refused_as(&b.read("closed", &file).await, REMOVED);
    let turn = b.n.node.server_turns.take(&s.key()).await;
    b.sql(format!("INSERT INTO fallen VALUES(x'{}', 5, x'{}'); DELETE FROM usage", s.h(), hex::encode(five.key().public_key_bytes()))).await;
    let busy = Refused::Busy { retry_s: BUSY_S };
    for post in ["closed", "opened"] {
        refused_as(&b.read(post, &file).await, busy);
        refused_as(&b.put(&five, &person(2), post, &file).await, busy);
    }
    assert_eq!(b.read("other", &file).await.status, 200);
    let (h, t) = (s.key(), b.n.now());
    assert!(!db(&b.n.node, move |st| st.erase_step(&h, t).unwrap()).await);
    drop(turn);
    let b = b.again().await;
    b.settled().await;
    for post in ["closed", "opened", "other"] {
        assert!(b.read(post, &file).await.body == file.body, "{post}");
    }
    b.stop().await;
}

/// The links stand and are answered for even where what the false ones signed cannot be taken
/// away yet. New letters wait for that.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn links_are_answered_before_what_falls_is_gone() {
    let s = Server::new();
    let seven = s.base(7, "a", &first());
    let b = Real::with("behindit", std::slice::from_ref(&seven)).await;
    let (me, his) = (person(1), s.next(&seven, "his"));
    b.lock_is(&b.show(&[&his], None).await, &his);
    assert_eq!(b.order(&[&s.letter(&his, 0, s.void(&me, 8))]).await, [OrderSaid::Taken]);
    b.sql("UPDATE orders SET letter = x'ff'".into()).await;
    let eight = s.base(8, "true", &first());
    b.lock_is(&b.show(&[&eight], None).await, &eight);
    assert_eq!(b.under(&seven, &me).await, ok());
    let (body, _) = post_orders(&[s.letter(&eight, 0, s.void(&me, 8))]).unwrap();
    let path = format!("/s/{}/orders", s.h());
    assert_eq!(b.n.req("POST", &path, &[], body.as_bytes()).await.status, 500);
    b.sql("UPDATE orders SET letter = ''".into()).await;
    assert_eq!(b.order(&[&s.letter(&eight, 0, s.void(&me, 8))]).await, [OrderSaid::Taken]);
    assert_eq!((b.number("SELECT COUNT(*) FROM orders").await, b.under(&seven, &me).await), (1, no(Refused::PassEnded)));
    db(&b.n.node, |st| st.reconcile().unwrap()).await;
    b.stop().await;
}

/// Whoever is busy with one server keeps no other one waiting, and what shares out the box's
/// space keeps nobody waiting who wants none of it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn each_server_has_a_turn_of_its_own() {
    let (one, two) = (Server::new(), another());
    let (five, his) = (one.base(5, "a", &first()), two.chain(5, 3, "b"));
    let b = Real::on(config("ownturn"), true, true).await;
    let c = b.about(two);
    assert_eq!(b.give_with(&[&five], &b.s.roster(), MIB).await.status, 201);
    assert_eq!(c.give_with(&[&his[0]], &c.s.roster(), MIB).await.status, 201);
    let (soon, later) = (std::time::Duration::from_millis(2_500), std::time::Duration::from_millis(300));
    let delete = async |x: &Real| {
        let path = super::pool_base::dated(&x.n, x.s.h());
        let h = x.n.signed(&device(1), &x.n.pass(&device(1)), "DELETE", &path, 0);
        x.n.req("DELETE", &path, &h, b"").await.status
    };
    let clear = async |x: &Real| {
        let path = format!("/s/{}/clear", x.s.h());
        let h = x.n.signed(&device(1), &x.n.pass(&device(1)), "POST", &path, 0);
        x.n.req("POST", &path, &h, b"").await.status
    };
    let roster = b.s.roster();

    let turn = b.n.node.server_turns.take(&b.s.key()).await;
    let void = b.s.letter(&five, 0, OrderBody::Min { ln: 2 });
    // The others go on while each of these waits, the two that want the box's turn as well.
    let (lock, order, give, cleared, ()) = tokio::join!(
        tokio::time::timeout(soon, async { b.show(&[&b.s.next(&five, "a")], None).await }),
        tokio::time::timeout(soon, async { b.order(&[&void]).await }),
        tokio::time::timeout(soon, async { b.give_with(&[&five], &roster, 2 * MIB).await }),
        tokio::time::timeout(soon, clear(&b)),
        async {
            tokio::time::sleep(later).await;
            let others = async {
                c.lock_is(&c.show(&[&his[1]], None).await, &his[1]);
                assert_eq!(c.order(&[&c.s.letter(&his[1], 0, OrderBody::Min { ln: 2 })]).await, [OrderSaid::Taken]);
                assert_eq!(c.give_with(&[&his[0]], &c.s.roster(), 2 * MIB).await.status, 200);
                assert_eq!(clear(&c).await, 200);
            };
            tokio::time::timeout(soon - later, others).await.expect("another server waits");
        }
    );
    assert!(lock.is_err() && order.is_err() && give.is_err() && cleared.is_err());
    assert!(tokio::time::timeout(later, delete(&b)).await.is_err());
    // The box hears that they gave up, or the next to have the turn would be one of them.
    tokio::time::sleep(later).await;
    drop(turn);

    let turn = b.n.node.scope_turn.clone().lock_owned().await;
    c.lock_is(&c.show(&[&his[2]], None).await, &his[2]);
    assert_eq!(c.order(&[&c.s.letter(&his[2], 0, OrderBody::Min { ln: 3 })]).await, [OrderSaid::Taken]);
    assert_eq!(clear(&c).await, 200);
    let (give, gone) = tokio::join!(
        tokio::time::timeout(later, async { c.give_with(&[&his[0]], &c.s.roster(), MIB).await }),
        tokio::time::timeout(later, delete(&b))
    );
    assert!(give.is_err() && gone.is_err());
    drop(turn);
    b.stop().await;
}

/// Whoever holds a change key signs passes for any number of devices. That uses up the minute of
/// his own server's pass holders at most, who still have the line without one, and where his
/// passes are over it uses up nobody's whose pass is good.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn invented_devices_use_up_their_own_servers_minute() {
    let (one, two) = (Server::new(), another());
    let (chain, his) = (one.chain(7, 2, "a"), two.base(5, "b", &first()));
    let b = Real::on(config("devices"), true, true).await;
    let c = b.about(two);
    assert_eq!(b.give_with(&all(&chain), &b.s.roster(), MIB).await.status, 201);
    assert_eq!(c.give_with(&[&his], &c.s.roster(), MIB).await.status, 201);
    assert_eq!(b.order(&[&b.s.letter(&chain[1], 0, OrderBody::Min { ln: 8 })]).await, [OrderSaid::Taken]);
    let (anna, puppet, now) = (person(1), (person(1).0, kp(242)), T0 as i64);
    let (good, over, other) = (b.s.pass(&chain[1], &anna, T0), b.s.pass(&chain[0], &puppet, T0), c.s.pass(&his, &anna, T0));
    let minute = &b.n.node.shown_in_server;
    let key = |kind: &str| format!("{}:{kind}", b.s.scope).into_bytes();

    // One device that goes on and on is stopped, and its server hears nothing of what is too much.
    let mut last = 200;
    for _ in 0..crate::limits::SHOWN_PER_MINUTE + 3 {
        last = b.show_with(&puppet, &over, &[&chain[1]], None).await.status;
    }
    assert_eq!(last, 429);
    for _ in 0..crate::limits::SHOWN_PER_SERVER - crate::limits::SHOWN_PER_MINUTE {
        assert!(minute.take(&key("over"), now));
    }
    let third = (person(1).0, kp(243));
    refused_as(&b.show_with(&third, &b.s.pass(&chain[0], &third, T0), &[&chain[1]], None).await, Refused::SlowDown);
    b.lock_is(&b.show_with(&anna, &good, &[&chain[1]], None).await, &chain[1]);

    while minute.take(&key("good"), now) {}
    refused_as(&b.show_with(&anna, &good, &[&chain[1]], None).await, Refused::SlowDown);
    b.lock_is(&b.show(&[&chain[1]], None).await, &chain[1]);
    c.lock_is(&c.show_with(&anna, &other, &[&his], None).await, &his);
    b.n.set_now(T0 + 60);
    b.lock_is(&b.show_with(&anna, &good, &[&chain[1]], None).await, &chain[1]);

    // Of the places too: two bodies with passes that are over, whatever devices bring them.
    b.n.node.shown_bodies.lock().unwrap().insert(format!("{}:over", b.s.scope), 2);
    refused_as(&b.show_with(&puppet, &over, &[&chain[1]], None).await, Refused::Busy { retry_s: BUSY_S });
    b.lock_is(&b.show_with(&anna, &good, &[&chain[1]], None).await, &chain[1]);
    b.stop().await;
}

/// Of the members' places one server gets half and one house a quarter: who holds those shuts
/// nobody else out.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn one_server_or_one_house_never_has_every_place() {
    let busy = Refused::Busy { retry_s: BUSY_S };
    let anna = person(1);
    let servers = async {
        let (one, two) = (Server::new(), another());
        let (five, his) = (one.base(5, "a", &first()), two.base(5, "b", &first()));
        let b = Real::on(config("halfplaces"), true, true).await;
        let c = b.about(two);
        assert_eq!(b.give_with(&[&five], &b.s.roster(), MIB).await.status, 201);
        assert_eq!(c.give_with(&[&his], &c.s.roster(), MIB).await.status, 201);
        let mut all = Vec::new();
        for _ in 0..crate::MEMBER_SLOTS_PER_SERVER {
            all.push(b.n.node.server_slots.take(b.s.scope.as_bytes()).await.unwrap());
        }
        let (good, other) = (b.s.pass(&five, &anna, T0), c.s.pass(&his, &anna, T0));
        let (path, ask) = (format!("/s/{}/have", b.s.h()), Have::Blobs(vec![([1; 32], [2; 16])]).encode().unwrap());
        let (lock, have, theirs) = tokio::join!(
            async { b.show_with(&anna, &good, &[&five], None).await },
            b.ask(&anna, &good, "POST", &path, ask.as_bytes(), true, &[]),
            tokio::time::timeout(std::time::Duration::from_secs(3), async { c.show_with(&anna, &other, &[&his], None).await }),
        );
        refused_as(&lock, busy);
        refused_as(&have, busy);
        c.lock_is(&theirs.expect("another server waits"), &his);
        drop(all);
        b.lock_is(&b.show_with(&anna, &good, &[&five], None).await, &five);
        b.stop().await;
    };
    let houses = async {
        let s = Server::new();
        let five = s.base(5, "a", &first());
        let mut cfg = config("quarterplaces");
        cfg.conns_per_ip = Some(64);
        let b = Real::on(cfg, true, true).await;
        assert_eq!(b.give(&[&five]).await.status, 201);
        let share = b.n.node.address(Some("127.0.0.1".parse().unwrap())).unwrap();
        let mut all = Vec::new();
        for _ in 0..crate::MEMBER_SLOTS_PER_ADDRESS {
            all.push(b.n.node.address_slots.take(&share).await.unwrap());
        }
        let pass = s.pass(&five, &anna, T0);
        refused_as(&b.show_with(&anna, &pass, &[&five], None).await, busy);
        drop(all);
        b.lock_is(&b.show_with(&anna, &pass, &[&five], None).await, &five);
        b.stop().await;
    };
    tokio::join!(servers, houses);
}

/// Saying the same about the same posts again and again fills nothing: a letter goes once later
/// ones of its sort under its key decide every slot it names. One under another key stays, for
/// the two do not fall together, and so does one of another sort.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_letter_that_later_ones_outdo_goes() {
    let s = Server::new();
    let chain = s.chain(5, 2, "a");
    let b = Real::with("outdone", &chain[..1]).await;
    let now = T0 as i64 * 1000;
    let erase = |lock: &Lock, at: i64, posts: &[&str]| s.letter(lock, now + at, s.erase(posts));
    let count = async || (b.number("SELECT COUNT(*) FROM orders").await, b.number("SELECT COUNT(*) FROM order_slots").await);
    let both = erase(&chain[0], 1, &["a", "b"]);
    let own = s.owners(&chain[0], &first(), now, s.erase(&["a", "b"]));
    assert_eq!(b.order(&[&both, &own, &erase(&chain[0], 2, &["a"])]).await, [OrderSaid::Taken; 3]);
    assert_eq!(count().await, (3, 5), "nothing later about b yet");
    assert_eq!(b.order(&[&erase(&chain[0], 3, &["b"])]).await, [OrderSaid::Taken]);
    assert_eq!(count().await, (3, 4), "the two together outdo it");
    assert_eq!(b.order(&[&both]).await, [OrderSaid::Known], "and it does not come back");
    assert_eq!(count().await, (3, 4));
    for at in 4..40 {
        assert_eq!(b.order(&[&erase(&chain[0], at, &["a", "b"])]).await, [OrderSaid::Taken]);
    }
    assert_eq!(count().await, (2, 4));
    assert_eq!(b.order(&[&s.letter(&chain[0], now + 50, s.restore(&["a", "b"]))]).await, [OrderSaid::Taken]);
    assert_eq!(count().await, (3, 6), "another sort");
    b.lock_is(&b.show(&[&chain[1]], None).await, &chain[1]);
    assert_eq!(b.order(&[&erase(&chain[1], 10, &["a", "b"])]).await, [OrderSaid::Taken], "what is later stands under another key");
    assert_eq!(count().await, (4, 8));
    assert_eq!(b.order(&[&erase(&chain[1], 60, &["a", "b"])]).await, [OrderSaid::Taken]);
    assert_eq!(b.order(&[&erase(&chain[1], 30, &["a", "b"])]).await, [OrderSaid::Known], "an older one under the new key");
    assert_eq!(count().await, (4, 8), "another key");
    assert_eq!(b.number("SELECT COUNT(*) FROM orders WHERE ln = 5").await, 3, "and the letters under the old one are all there");
    b.stop().await;
}

/// However much staff said, there is room for what the owner says, and his day is his own.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn whatever_staff_filled_the_owner_can_act() {
    let s = Server::new();
    let five = s.base(5, "a", &first());
    let b = Real::with("ownersroom", std::slice::from_ref(&five)).await;
    let (now, me) = (T0 as i64 * 1000, person(1));
    let (taken, full) = ([OrderSaid::Taken], [OrderSaid::Refused(Refused::MarksFull)]);
    let owners = |at: i64, body: OrderBody| s.owners(&five, &first(), now + at, body);
    let set = async |marks: u64, bytes: u64| {
        b.sql(format!("UPDATE totals SET items = {marks} WHERE k LIKE 'marks:%'; UPDATE totals SET bytes = {bytes} WHERE k LIKE 'erases:%'")).await
    };
    // All that staff can use, what restores may have beyond it too.
    set(MAX_MARKS, MAX_ERASES + (48 << 20)).await;
    assert_eq!(b.order(&[&s.letter(&five, now, s.restore(&["p"]))]).await, full);
    assert_eq!(b.order(&[&owners(0, s.erase(&["p"]))]).await, taken);
    refused_as(&b.read("p", &blob_of_plain(10, 1)).await, REMOVED);
    assert_eq!(b.order(&[&owners(1, s.restore(&["p"]))]).await, taken);
    set(0, MAX_ERASES + (96 << 20)).await;
    assert_eq!(b.order(&[&owners(2, s.erase(&["q"]))]).await, full, "his has an end too");
    set(MAX_MARKS + 250_000, 0).await;
    assert_eq!(b.order(&[&owners(3, s.erase(&["q"]))]).await, full);
    db(&b.n.node, |st| st.reconcile().unwrap()).await;

    let day = format!("INSERT INTO usage VALUES('o:{}:{}', {}, 0, {ORDERS_PER_KEY_DAY})", s.h(), hex::encode(five.key().public_key_bytes()), T0 / DAY);
    b.sql(day).await;
    let daily = OrderSaid::Refused(Refused::DailyOrders);
    assert_eq!(b.order(&[&s.letter(&five, 0, s.void(&me, 5)), &owners(4, s.void_device(&me))]).await, [daily, OrderSaid::Taken]);
    b.stop().await;
}

/// A file that the disk would not let go when its post was erased goes with the housekeeping.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_file_that_would_not_go_is_tried_again() {
    let s = Server::new();
    let five = s.base(5, "a", &first());
    let b = Real::with("wouldnotgo", std::slice::from_ref(&five)).await;
    let files = [1, 2].map(|i| blob_of_plain(3_000, i));
    for file in &files {
        assert_eq!(b.put(&five, &person(1), "p", file).await.status, 201);
    }
    let path = b.n.node.store.lock().unwrap().blob_path(&crate::blobfmt::BlobId::parse(&files[0].id).unwrap());
    let index = crate::store::idx_path(&path);
    // A folder is no file: to remove it as one fails for everybody.
    std::fs::remove_file(&path).unwrap();
    std::fs::create_dir(&path).unwrap();
    assert_eq!(b.order(&[&s.letter(&five, T0 as i64 * 1000, s.erase(&["p"]))]).await, [OrderSaid::Taken]);
    assert_eq!(b.number("SELECT (SELECT SUM(due) FROM marks) + (SELECT COUNT(*) FROM blobs)").await, 0);
    crate::servers::tidy(&b.n.node).await.unwrap();
    assert!(index.exists(), "it still cannot go");
    std::fs::remove_dir(&path).unwrap();
    crate::servers::tidy(&b.n.node).await.unwrap();
    assert!(!index.exists());
    b.stop().await;
}

/// Letters that change nothing do not make the box read all of a server's letters again.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn letters_that_change_nothing_cost_no_reading() {
    let s = Server::new();
    let chain = s.chain(5, 2, "a");
    let b = Real::with("noreading", &chain).await;
    let known = s.letter(&chain[1], 0, OrderBody::Min { ln: 2 });
    assert_eq!(b.order(&[&known]).await, [OrderSaid::Taken]);
    let before = b.rights().scope(&s.scope).unwrap();
    let junk = s.letter(&chain[0], 0, OrderBody::Min { ln: 2 });
    assert_eq!(b.order(&[&known, &junk]).await, [OrderSaid::Known, OrderSaid::Refused(Refused::OldLock)]);
    assert!(Arc::ptr_eq(&before, &b.rights().scope(&s.scope).unwrap()));
    assert_eq!(b.order(&[&s.letter(&chain[1], T0 as i64 * 1000, s.erase(&["p"]))]).await, [OrderSaid::Taken]);
    assert!(!Arc::ptr_eq(&before, &b.rights().scope(&s.scope).unwrap()), "and what was taken is there at once");
    b.stop().await;
}

/// Whoever gets a box that its owner released gets none of the servers he gave space to: their
/// files, letters and uploads end with him, while the program runs, and nothing he still asks
/// for brings one back.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_box_given_away_takes_no_server_along() {
    let s = Server::new();
    let chain = s.chain(5, 2, "a");
    let cfg = config("givenaway");
    let b = Real::on(cfg.clone(), true, true).await;
    let c = b.about(another());
    assert_eq!(b.give(&[&chain[0]]).await.status, 201);
    let (me, kicked, file) = (person(1), person(2), blob_of_plain(3_000, 1));
    assert_eq!(b.put(&chain[0], &me, "p", &file).await.status, 201);
    let void = s.letter(&chain[0], T0 as i64 * 1000, s.void_device(&kicked));
    assert_eq!(b.order(&[&void]).await, [OrderSaid::Taken]);
    let big = blob_of_plain(2 * MIB, 2);
    let start = format!("/m/{}?{}", big.id, UploadTo::Server(b.place("q")).query(Some(big.body.len() as u64)).unwrap());
    let begun = b.ask(&me, &s.pass(&chain[0], &me, T0), "POST", &start, &big.index, false, &[]).await;
    assert!(begun.status < 300, "{}", begun.error());

    // The command is a program of its own, with its own hands on the same index.
    let cli = crate::store::Store::open(&cfg.data, cfg.quota_bytes).unwrap();
    assert_eq!(crate::release_owner(&cli, &b.n.node_key()), Ok(1));
    drop(cli);
    // Before this one has heard of it.
    assert!(b.rights().scope(&s.scope).is_ok());
    refused_as(&b.read("p", &file).await, NOT_FOUND);
    refused_as(&b.show(&[&chain[1]], None).await, NOT_FOUND);
    let (letters, _) = post_orders(&[s.letter(&chain[0], 0, OrderBody::Min { ln: 2 })]).unwrap();
    refused_as(&b.n.req("POST", &format!("/s/{}/orders", s.h()), &[], letters.as_bytes()).await, NOT_FOUND);
    refused_as(&c.give_with(&[&c.s.base(5, "b", &first())], &c.s.roster(), MIB).await, NOT_FOUND);
    assert_eq!(b.number("SELECT (SELECT COUNT(*) FROM scopes) * 100 + (SELECT COUNT(*) FROM links) * 10 + (SELECT COUNT(*) FROM orders)").await, 111);

    crate::servers::tidy(&b.n.node).await.unwrap();
    let tables = ["scopes", "links", "orders", "holders", "reservations", "uploads_for", "blobs", "gone", "seen"];
    let left = tables.map(|t| format!("(SELECT COUNT(*) FROM {t})")).join(" + ");
    assert_eq!(b.number(&format!("SELECT {left}")).await, 0);
    db(&b.n.node, |st| st.assert_whole()).await;

    // Its rights go with the first of its rows, or as soon as the program hears of the command.
    let cli = crate::store::Store::open(&cfg.data, cfg.quota_bytes).unwrap();
    for by_rows in [true, false] {
        let token = b.n.mint_token().await;
        assert_eq!(b.n.claim(&kp(3), &token, &owner_roster()).await.status, 200);
        assert_eq!(b.give(&[&chain[0]]).await.status, 201);
        assert_eq!(b.under(&chain[0], &kicked).await, ok(), "a server given again starts from nothing");
        refused_as(&b.read("p", &file).await, NOT_FOUND);
        assert_eq!(crate::release_owner(&cli, &b.n.node_key()), Ok(1));
        if by_rows {
            crate::servers::tidy(&b.n.node).await.unwrap();
        } else {
            b.n.node.reload_authority_if_changed().await;
        }
        assert!(b.rights().scope(&s.scope).is_err(), "{by_rows}");
    }
    assert_eq!(crate::release_owner(&cli, &b.n.node_key()), Ok(0));
    drop(cli);
    crate::servers::tidy(&b.n.node).await.unwrap();
    b.stop().await;
}

// ------------------------------------------------------------------ gaps in the list

/// The server owner's removed phone showed so many links that the box let go of some in the middle:
/// `first` first, then `own` of its own. What the box holds then, and the roster without the phone.
async fn flooded(tag: &str, s: &Server, eight: &Lock, first_shown: Vec<Lock>, own: u64) -> (Real, Roster) {
    let b = Real::with(tag, std::slice::from_ref(eight)).await;
    let from = first_shown.last().map_or(8, Lock::n) + 1;
    let his = (from..from + own).map(|n| s.base(n, "thief", &second())).collect::<Vec<_>>();
    for some in [first_shown, his].iter().flat_map(|l| l.chunks(256)) {
        b.lock_is(&b.show(&all(some), None).await, some.last().unwrap());
    }
    let held = b.links();
    assert!(held.len() == 1024 && held[0] == 8 && held[1] > 200, "{:?}", &held[..2]);
    let mut r = s.roster();
    r.add_removal(sign_removal(&first(), &s.owner.peer_id(), &r.base(), &second().peer_id(), &[]));
    (b, r)
}

/// As many locks as may stand on the owner's newest, each signed with the one before, as the
/// phone can make them that holds its change key.
fn on_top(s: &Server, lock: &Lock) -> Vec<Lock> {
    let mut out = vec![s.next(lock, "thief")];
    while out.len() < 256 {
        let next = s.next(out.last().unwrap(), "thief");
        out.push(next);
    }
    out
}

/// The phone's first 256 links stand on an honest one, and most of them had no room later. The
/// owner's next lock has a number the box holds nothing for, and is his word all the same.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_removed_phone_that_left_a_gap_does_not_keep_the_box() {
    let s = Server::new();
    let eight = s.base(8, "a", &first());
    let (b, r) = flooded("gap", &s, &eight, on_top(&s, &eight), 1_006).await;
    assert_eq!(b.show(&[], Some(&r)).await.status, 200);
    let nine = s.base(9, "a", &first());
    b.lock_is(&b.show(&[&nine], None).await, &nine);
    assert_eq!(b.links(), [8, 9]);
    b.stop().await;
}

/// The same, and the box's owner brings the lock: the last way out is open.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_boxs_owner_ends_what_left_a_gap() {
    let s = Server::new();
    let eight = s.base(8, "a", &first());
    let (b, r) = flooded("gapput", &s, &eight, on_top(&s, &eight), 1_006).await;
    let nine = s.base(9, "a", &first());
    assert_eq!(b.give_with(&[&nine], &r, 16 * MIB).await.status, 200);
    assert_eq!(b.links().last(), Some(&9));
    b.stop().await;
}

/// The phone signed the real lock over before its flood. An honest app that shows the owner's own
/// link for it, with the roster, makes none of the phone's links above it sure.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_honest_link_below_a_gap_vouches_for_nothing_above_it() {
    let s = Server::new();
    let eight = s.base(8, "a", &first());
    let b = Real::with("gapover", std::slice::from_ref(&eight)).await;
    let rival = s.base(8, "thief", &second());
    b.lock_is(&b.show(&[&rival], None).await, &rival);
    let over = s.signed_over(&eight, &second());
    b.lock_is(&b.show(&[&over], None).await, &over);
    let mut his = vec![s.base(1_000, "thief", &second())];
    while his.len() < 1_028 {
        let top = his.last().unwrap();
        let next = if his.len() % 257 == 0 { s.base(top.n() + 1, "thief", &second()) } else { s.next(top, "thief") };
        his.push(next);
    }
    for some in his.chunks(256) {
        b.lock_is(&b.show(&all(some), None).await, some.last().unwrap());
    }
    assert_eq!((b.links().len(), b.links()[0], b.links()[1]), (1024, 8, 1_005));
    let mut r = s.roster();
    r.add_removal(sign_removal(&first(), &s.owner.peer_id(), &r.base(), &second().peer_id(), &[]));
    b.lock_is(&b.show(&[&eight], Some(&r)).await, his.last().unwrap());
    let nine = s.base(9, "a", &first());
    b.lock_is(&b.show(&[&nine], None).await, &nine);
    assert_eq!(b.links(), [8, 9]);
    b.stop().await;
}
