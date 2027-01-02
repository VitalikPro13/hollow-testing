//! Servers and the backup on one box, in its storage: scopes, places, pins, and who never
//! pays for whom. Rights are the test double's here ([`TestServers`]): any link, any roster.

use std::collections::BTreeSet;

use base64::Engine;
use base64::engine::general_purpose::STANDARD as B64;
use rusqlite::Connection;

use super::*;
use crate::blobfmt::BlobId;
use crate::config::Shares;
use crate::http::{PART_SIZE, abort_idle_uploads, db};
use crate::node::pool_wire::{
    Absent, BUSY_S, Class, Freed, Have, HaveSaid, Held, Pass2, Place, Refused, ScopeMade, ScopeMark, ScopeState, UploadTo, Why, marked_answer,
    post_slot, read_marked, scope_hex, server_scope, sign_request, who,
};
use crate::store::{
    Ask, At, Budget, DAY, Dest, GONE_DAYS, Join, Kind, Leave, Pin, ScopeRow, Seat, Store, StoreErr, UPLOADER_COST, WAITING_PIN, WAITING_PIN_S,
    idx_path,
};
use crate::test_servers::TestServers;

// ------------------------------------------------------------------ a box with servers

struct Server {
    id: String,
    scope: String,
    change: NativeKeypair,
}

impl Server {
    fn new(n: u8) -> Server {
        let id = hex::encode([n; 20]);
        Server { scope: server_scope(&id).unwrap(), id, change: kp(200 + n) }
    }

    fn h(&self) -> &str {
        scope_hex(&self.scope).unwrap()
    }

    fn key(&self) -> [u8; 32] {
        hex::decode(self.h()).unwrap().try_into().unwrap()
    }

    fn place(&self, post: &str) -> Place {
        Place { scope: self.scope.clone(), slot: post_slot(&self.scope, post).unwrap() }
    }

    fn link(&self) -> serde_json::Value {
        let mut change = vec![0x08, 0x01, 0x12, 0x20];
        change.extend_from_slice(&self.change.public_key_bytes());
        serde_json::json!({ "n": 7, "door": "A".repeat(43), "change": B64.encode(change), "sig": B64.encode([0u8; 64]) })
    }

    fn who(&self, person: &NativeKeypair) -> [u8; 16] {
        who(&self.id, &person.peer_id()).unwrap()
    }

    /// As a staff app would sign it a minute ago.
    fn pass(&self, person: &NativeKeypair, dev: &NativeKeypair, now: u64) -> Pass2 {
        let iat = now as i64 - 60;
        Pass2::mint(&self.change, 7, &self.scope, self.who(person), &dev.peer_id(), Class::Member, iat - 1000, iat, iat + 90 * 86_400).unwrap()
    }
}

/// A person of a server with one device (100 + n); the persons of the box's owner are kp(1).
fn person(n: u8) -> (NativeKeypair, NativeKeypair) {
    (kp(80 + n), kp(100 + n))
}

async fn open(cfg: Config, shares: Shares, servers: &TestServers, claim: bool) -> TestNode {
    let now = Arc::new(AtomicU64::new(T0));
    let clock = now.clone();
    let key = crate::load_or_create_node_key(&cfg.node_key_file).unwrap();
    let node = Node::open_with_test_servers(cfg, shares, key, Arc::new(move || clock.load(Ordering::SeqCst)), servers.clone()).unwrap();
    let running = server::start(node.clone()).await.unwrap();
    let n = TestNode { addr: running.addr, node, now, running: Some(running) };
    if claim {
        let token = n.mint_token().await;
        let r = n.claim(&kp(3), &token, &owner_roster()).await;
        assert_eq!(r.status, 200, "claim: {}", r.error());
    }
    n
}

/// A claimed box of `quota` bytes that set nothing aside for a backup.
async fn box_of(tag: &str, quota: u64) -> TestNode {
    let mut cfg = config(tag);
    cfg.quota_bytes = quota;
    open(cfg, Shares { backup_bytes: Some(0), ..Shares::default() }, &TestServers::default(), true).await
}

impl TestNode {
    fn scope_body(&self, s: &Server, bytes: u64, max_file: u64, keep_days: u64) -> Vec<u8> {
        serde_json::to_vec(&serde_json::json!({
            "server": s.id, "owner": kp(9).peer_id(), "links": [s.link()], "roster": Roster::new(&kp(9).peer_id()),
            "bytes": bytes, "max_file": max_file, "keep_days": keep_days,
        }))
        .unwrap()
    }

    async fn give(&self, s: &Server, bytes: u64) -> Resp {
        self.give_with(s, bytes, 0, 0).await
    }

    async fn give_with(&self, s: &Server, bytes: u64, max_file: u64, keep_days: u64) -> Resp {
        let (path, body) = (format!("/s/{}", s.h()), self.scope_body(s, bytes, max_file, keep_days));
        let h = self.signed_body(&device(1), &self.pass(&device(1)), "PUT", &path, &body);
        self.req("PUT", &path, &h, &body).await
    }

    /// A request of the box owner's first device, without a body.
    async fn owner(&self, method: &str, path: &str) -> Resp {
        let h = self.signed(&device(1), &self.pass(&device(1)), method, path, 0);
        self.req(method, path, &h, b"").await
    }

    fn signed2(&self, dev: &NativeKeypair, pass: &Pass2, method: &str, path: &str, cl: u64, body: Option<&[u8]>) -> Vec<(String, String)> {
        let (p, query) = path.split_once('?').unwrap_or((path, ""));
        let (nonce, time) = (Self::nonce(), self.now() as i64);
        let hash: Option<[u8; 32]> = body.map(|b| Sha256::digest(b).into());
        let sig = sign_request(dev, pass, &self.node_key(), method, p, query, cl, hash.as_ref(), time, &nonce);
        let mut h = vec![
            ("Hbp-Pass".to_string(), pass.encode()),
            ("Hbp-Sig".to_string(), hex::encode(sig)),
            ("Hbp-Time".to_string(), time.to_string()),
            ("Hbp-Nonce".to_string(), hex::encode(nonce)),
        ];
        if let Some(b) = hash {
            h.push(("Hbp-Body".to_string(), hex::encode(b)));
        }
        h
    }

    async fn member(&self, s: &Server, p: &(NativeKeypair, NativeKeypair), method: &str, path: &str, body: &[u8]) -> Resp {
        let pass = s.pass(&p.0, &p.1, self.now());
        let h = self.signed2(&p.1, &pass, method, path, body.len() as u64, None);
        self.req(method, path, &h, body).await
    }

    async fn put_in(&self, s: &Server, p: &(NativeKeypair, NativeKeypair), post: &str, b: &Blob) -> Resp {
        let path = format!("/b/{}?{}", b.id, UploadTo::Server(s.place(post)).query(None).unwrap());
        let pass = s.pass(&p.0, &p.1, self.now());
        let mut h = self.signed2(&p.1, &pass, "PUT", &path, b.body.len() as u64, None);
        h.push(("Hbp-Index".into(), b.index_b64()));
        self.req("PUT", &path, &h, &b.body).await
    }

    async fn start_in(&self, s: &Server, p: &(NativeKeypair, NativeKeypair), post: &str, b: &Blob) -> String {
        let path = format!("/m/{}?{}", b.id, UploadTo::Server(s.place(post)).query(Some(b.body.len() as u64)).unwrap());
        let r = self.member(s, p, "POST", &path, &b.index).await;
        assert_eq!(r.status, 201, "{}", r.error());
        r.json()["upload"].as_str().unwrap().to_string()
    }

    async fn mark(&self, s: &Server, p: &(NativeKeypair, NativeKeypair), post: &str, b: &Blob) -> Resp {
        self.member(s, p, "POST", &format!("/b/{}/mark?{}", b.id, s.place(post).query().unwrap()), b"").await
    }

    async fn read(&self, s: &Server, post: &str, b: &Blob) -> Resp {
        self.read_as(s, post, &format!("/b/{}", b.id)).await
    }

    async fn read_as(&self, s: &Server, post: &str, path: &str) -> Resp {
        self.get(path, &[("Hbp-Place", &s.place(post).header().unwrap())]).await
    }

    async fn have(&self, s: &Server, p: &(NativeKeypair, NativeKeypair), asked: &[(&Blob, &str)]) -> Vec<Held> {
        let have = Have::Blobs(asked.iter().map(|(b, post)| (id_of(b).0, s.place(post).slot)).collect());
        let (path, body) = (format!("/s/{}/have", s.h()), have.encode().unwrap());
        let h = self.signed2(&p.1, &s.pass(&p.0, &p.1, self.now()), "POST", &path, body.len() as u64, Some(body.as_bytes()));
        let r = self.req("POST", &path, &h, body.as_bytes()).await;
        assert_eq!(r.status, 200, "{}", r.error());
        let HaveSaid::Blobs(said) = HaveSaid::read(&r.body, &have).unwrap() else { panic!() };
        said
    }

    async fn state(&self, s: &Server, p: Option<&(NativeKeypair, NativeKeypair)>) -> ScopeState {
        let c = [5u8; 16];
        let path = format!("/s/{}/state?{}", s.h(), crate::node::pool_wire::challenge_query(&c));
        let r = match p {
            Some(p) => self.member(s, p, "GET", &path, b"").await,
            None => self.get(&path, &[]).await,
        };
        assert_eq!(r.status, 200, "{}", r.error());
        let sig: [u8; 64] = hex::decode(r.h("hbp-sig").unwrap()).unwrap().try_into().unwrap();
        ScopeState::read(&self.node_key(), &c, &s.scope, &r.body, &sig).unwrap()
    }

    async fn status(&self) -> serde_json::Value {
        self.fresh_status();
        self.get("/status", &[]).await.json()
    }

    async fn whole(&self) {
        db(&self.node, |s| s.assert_whole()).await
    }
}

/// A member's signed request (`PUT <path>`) for `b`, with its head and the first bytes of
/// `body` sent.
async fn begin(n: &TestNode, s: &Server, p: &(NativeKeypair, NativeKeypair), line: &str, b: &Blob, body: &[u8], first: usize) -> tokio::net::TcpStream {
    let (method, path) = line.split_once(' ').unwrap();
    let mut h = n.signed2(&p.1, &s.pass(&p.0, &p.1, n.now()), method, path, body.len() as u64, None);
    h.push(("Hbp-Index".into(), b.index_b64()));
    let mut text = format!("{line} HTTP/1.1\r\nHost: x\r\nConnection: close\r\nContent-Length: {}\r\n", body.len());
    h.iter().for_each(|(k, v)| text.push_str(&format!("{k}: {v}\r\n")));
    let mut sock = tokio::net::TcpStream::connect(n.addr).await.unwrap();
    sock.write_all(format!("{text}\r\n").as_bytes()).await.unwrap();
    sock.write_all(&body[..first]).await.unwrap();
    sock
}

/// The rest of a body, and the answer.
async fn end(mut sock: tokio::net::TcpStream, rest: &[u8]) -> Resp {
    let _ = sock.write_all(rest).await;
    let mut buf = Vec::new();
    let _ = sock.read_to_end(&mut buf).await;
    parse_response(&buf, false)
}

/// Waits until the box is where the test needs it.
async fn until(what: &str, mut there: impl FnMut() -> bool) {
    for _ in 0..1_000 {
        if there() {
            return;
        }
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
    panic!("never: {what}");
}

fn id_of(b: &Blob) -> BlobId {
    BlobId::parse(&b.id).unwrap()
}

/// What a blob costs a space: its files, and its holder's entry.
fn cost(b: &Blob) -> u64 {
    (b.body.len() + b.index.len()) as u64 + UPLOADER_COST
}

#[track_caller]
fn refused_as(r: &Resp, want: Refused) {
    assert_eq!((r.status, String::from_utf8_lossy(&r.body).into_owned()), (want.status(), want.body()));
}

fn gone(why: Why) -> Refused {
    Refused::Absent(Absent::Gone(why))
}

const NOT_FOUND: Refused = Refused::Absent(Absent::NotFound);

// ------------------------------------------------------------------ the store alone

fn bid(n: u64) -> BlobId {
    let mut b = [0u8; 32];
    b[..8].copy_from_slice(&n.to_be_bytes());
    BlobId(b)
}

fn seat(scope: u8, slot: u8, who: u8) -> Dest {
    Dest::Server(Seat { scope: [scope; 32], slot: [slot; 16], who: [who; 16] })
}

fn pin(owner: u8, lineage: &str) -> Pin {
    Pin { kind: WAITING_PIN.into(), owner: vec![owner; 32], lineage: lineage.into() }
}

fn scope_row(bytes: u64) -> ScopeRow {
    ScopeRow { server: "00".repeat(20), owner: "owner".into(), roster: "{}".into(), bytes, max_file: 0, keep_days: 0, created: T0 }
}

fn upload_id(n: u64) -> [u8; 16] {
    let mut u = [7u8; 16];
    u[..8].copy_from_slice(&n.to_be_bytes());
    u
}

fn ask_for(n: u64, blob: &BlobId, files: u64, now: u64) -> Ask {
    Ask { upload: upload_id(n), blob: *blob, uploader: [5; 32], files, kind: Kind::Single, total: files, parts: 0, now, budgets: Vec::new() }
}

fn write_temps(s: &Store, a: &Ask) {
    std::fs::write(s.tmp_path(&a.upload, "part"), vec![0u8; a.files as usize - 1]).unwrap();
    std::fs::write(s.tmp_path(&a.upload, "idx"), [0u8]).unwrap();
}

/// One whole upload of `cost` bytes for `dest`: how many entries were evicted for it.
fn store_for(s: &mut Store, n: u64, blob: u64, cost: u64, dest: &Dest, now: u64) -> Result<u64, StoreErr> {
    let a = ask_for(n, &bid(blob), cost - UPLOADER_COST, now);
    let mut evicted = 0;
    loop {
        let step = s.reserve_for(&a, dest)?;
        evicted += step.evicted;
        if step.reserved {
            break;
        }
    }
    write_temps(s, &a);
    let done = s.commit(&a.upload, now);
    if done.is_err() {
        s.release(&a.upload).unwrap();
    }
    done.map(|()| evicted)
}

fn store_of(tag: &str, quota: u64, scopes: &[(u8, u64)]) -> Store {
    let mut s = Store::open(&test_root(tag), quota).unwrap();
    s.set_backup(0);
    for (h, bytes) in scopes {
        s.put_scope(&[*h; 32], &scope_row(*bytes)).unwrap();
    }
    s
}

/// Every entry of one owner kind or scope, to see that it stays.
fn entries(s: &Store, sql: &str) -> BTreeSet<Vec<u8>> {
    let mut q = s.raw().prepare(sql).unwrap();
    // What `||` joins is text to SQLite, whatever the bytes.
    q.query_map([], |r| Ok(r.get_ref(0)?.as_bytes()?.to_vec())).unwrap().collect::<Result<_, _>>().unwrap()
}

fn of_scope(s: &Store, h: u8) -> BTreeSet<Vec<u8>> {
    entries(s, &format!("SELECT blob || slot || who FROM holders WHERE scope = x'{}'", hex::encode([h; 32])))
}

fn owners_files(s: &Store) -> BTreeSet<Vec<u8>> {
    entries(s, "SELECT id || device FROM uploaders")
}

// ------------------------------------------------------------------ 0.16 and back

/// What hollow-blobd 0.16 runs when it opens an index, with its totals.
const OPEN_016: &str = "PRAGMA journal_mode=WAL;
     CREATE TABLE IF NOT EXISTS blobs(
       id BLOB PRIMARY KEY, size INTEGER NOT NULL, files INTEGER NOT NULL, uploaded_at INTEGER NOT NULL,
       upload_day INTEGER NOT NULL, last_read_day INTEGER NOT NULL DEFAULT 0,
       uploader BLOB NOT NULL) WITHOUT ROWID;
     CREATE INDEX IF NOT EXISTS blobs_evict ON blobs(upload_day, last_read_day, uploaded_at, id);
     CREATE INDEX IF NOT EXISTS blobs_age ON blobs(uploaded_at);
     CREATE TABLE IF NOT EXISTS uploaders(
       id BLOB NOT NULL, device BLOB NOT NULL, PRIMARY KEY(id, device)) WITHOUT ROWID;
     CREATE TABLE IF NOT EXISTS reservations(
       upload BLOB PRIMARY KEY, blob_id BLOB NOT NULL, uploader BLOB NOT NULL,
       bytes INTEGER NOT NULL, kind INTEGER NOT NULL, total INTEGER NOT NULL,
       parts BLOB NOT NULL, created_at INTEGER NOT NULL, last_activity INTEGER NOT NULL) WITHOUT ROWID;
     CREATE TABLE IF NOT EXISTS reservation_keys(
       key TEXT NOT NULL, upload BLOB NOT NULL, PRIMARY KEY(key, upload)) WITHOUT ROWID;
     CREATE TABLE IF NOT EXISTS usage(
       key TEXT NOT NULL, day INTEGER NOT NULL, bytes INTEGER NOT NULL, writes INTEGER NOT NULL,
       PRIMARY KEY(key, day)) WITHOUT ROWID;
     CREATE TABLE IF NOT EXISTS kv(k TEXT PRIMARY KEY, v BLOB NOT NULL);
     CREATE TABLE IF NOT EXISTS totals(k TEXT PRIMARY KEY, bytes INTEGER NOT NULL, items INTEGER NOT NULL) WITHOUT ROWID;
     CREATE TRIGGER IF NOT EXISTS blobs_in AFTER INSERT ON blobs BEGIN
       UPDATE totals SET bytes = bytes + NEW.size, items = items + 1 WHERE k = 'blobs'; END;
     CREATE TRIGGER IF NOT EXISTS blobs_out AFTER DELETE ON blobs BEGIN
       UPDATE totals SET bytes = bytes - OLD.size, items = items - 1 WHERE k = 'blobs'; END;
     CREATE TRIGGER IF NOT EXISTS blobs_sized AFTER UPDATE OF size ON blobs BEGIN
       UPDATE totals SET bytes = bytes + NEW.size - OLD.size WHERE k = 'blobs'; END;
     CREATE TRIGGER IF NOT EXISTS reservations_in AFTER INSERT ON reservations BEGIN
       UPDATE totals SET bytes = bytes + NEW.bytes, items = items + 1 WHERE k = 'reservations'; END;
     CREATE TRIGGER IF NOT EXISTS reservations_out AFTER DELETE ON reservations BEGIN
       UPDATE totals SET bytes = bytes - OLD.bytes, items = items - 1 WHERE k = 'reservations'; END;
     INSERT OR IGNORE INTO totals VALUES('blobs', 0, 0), ('reservations', 0, 0);";

pub(crate) fn old_program(root: &std::path::Path) -> Connection {
    let c = Connection::open(root.join("index.sqlite")).unwrap();
    c.execute_batch(OPEN_016).unwrap();
    c
}

fn files_of(root: &std::path::Path, id: &BlobId, files: u64) {
    let p = crate::store::blob_path(root, id);
    std::fs::create_dir_all(p.parent().unwrap()).unwrap();
    std::fs::write(&p, vec![0u8; files as usize - 1]).unwrap();
    std::fs::write(idx_path(&p), [0u8]).unwrap();
}

/// A blob as 0.16 stores it, statement by statement.
pub(crate) fn put_016(c: &Connection, root: &std::path::Path, n: u64, files: u64, devices: &[u8]) {
    let id = bid(n).0.to_vec();
    let at = (T0 + n) as i64;
    c.execute(
        "INSERT OR IGNORE INTO blobs(id, size, files, uploaded_at, upload_day, last_read_day, uploader) VALUES(?1, ?2, ?3, ?4, ?5, 0, ?6)",
        rusqlite::params![id, (files + 64) as i64, files as i64, at, at / DAY as i64, vec![devices[0]; 32]],
    )
    .unwrap();
    c.execute("INSERT OR IGNORE INTO uploaders(id, device) VALUES(?1, ?2)", rusqlite::params![id, vec![devices[0]; 32]]).unwrap();
    for d in &devices[1..] {
        c.execute("INSERT INTO uploaders(id, device) VALUES(?1, ?2)", rusqlite::params![id, vec![*d; 32]]).unwrap();
        c.execute("UPDATE blobs SET size = size + 64 WHERE id = ?1", [&id]).unwrap();
    }
    files_of(root, &bid(n), files);
}

/// `Store::leave_uploaders` of 0.16: whether the bytes went.
fn delete_016(c: &Connection, root: &std::path::Path, n: u64, device: u8) -> bool {
    let id = bid(n).0.to_vec();
    assert_eq!(c.execute("DELETE FROM uploaders WHERE id = ?1 AND device = ?2", rusqlite::params![id, vec![device; 32]]).unwrap(), 1);
    let left: i64 = c.query_row("SELECT COUNT(*) FROM uploaders WHERE id = ?1", [&id], |r| r.get(0)).unwrap();
    if left > 0 {
        c.execute("UPDATE blobs SET size = size - 64 WHERE id = ?1", [&id]).unwrap();
        return false;
    }
    c.execute("DELETE FROM uploaders WHERE id = ?1", [&id]).unwrap();
    assert_eq!(c.execute("DELETE FROM blobs WHERE id = ?1", [&id]).unwrap(), 1);
    let p = crate::store::blob_path(root, &bid(n));
    std::fs::remove_file(&p).unwrap();
    std::fs::remove_file(idx_path(&p)).unwrap();
    true
}

/// A store that holds people's only remote copy: what 0.16 wrote is all there afterwards, and
/// 0.16 opened on the new index still deletes the owner's files, with a server's beside them.
#[test]
fn a_016_index_opens_with_every_row_and_016_can_still_delete() {
    let root = test_root("from016");
    std::fs::create_dir_all(root.join("tmp")).unwrap();
    {
        let c = old_program(&root);
        put_016(&c, &root, 1, 100, &[5]);
        put_016(&c, &root, 2, 200, &[5, 6]);
        put_016(&c, &root, 3, 300, &[6]);
        c.execute_batch(&format!(
            "INSERT INTO reservations VALUES(x'{}', x'{}', x'{}', 364, 1, 300, x'0100', {T0}, {T0});
             INSERT INTO reservation_keys VALUES('d:x', x'{0}');
             INSERT INTO usage VALUES('d:x', 20833, 900, 4);
             INSERT INTO kv VALUES('authority', x'aa'), ('evicted', x'0300000000000000');",
            hex::encode(upload_id(9)),
            hex::encode(bid(9).0),
            hex::encode([5u8; 32]),
        ))
        .unwrap();
        for ext in ["part", "idx"] {
            std::fs::write(crate::store::tmp_path(&root, &upload_id(9), ext), b"x").unwrap();
        }
    }
    let mut s = Store::open(&root, 10_000).unwrap();
    assert_eq!(s.startup().unwrap(), (0, 0), "nothing to repair");
    s.assert_whole();
    let t = s.totals().unwrap();
    assert_eq!((t.blobs, t.used, t.reserved, t.evicted, t.oldest_upload), (3, 600 + 4 * 64, 364, 3, Some(T0 + 1)));
    for (n, device) in [(1, 5), (2, 5), (2, 6), (3, 6)] {
        assert!(s.is_uploader(&bid(n), &[device; 32]).unwrap());
    }
    let r = s.reservation(&upload_id(9)).unwrap().unwrap();
    assert_eq!((r.parts, r.total, r.dest), (vec![1, 0], 300, Dest::Own), "a half upload goes on");
    assert_eq!(s.kv_get("authority").unwrap(), Some(vec![0xaa]));
    // A server on it: one file of its own, and one the owner has too.
    s.set_backup(0);
    s.put_scope(&[1; 32], &scope_row(2_000)).unwrap();
    store_for(&mut s, 20, 4, 464, &seat(1, 1, 1), T0 + 50).unwrap();
    assert_eq!(s.join(&bid(3), &seat(1, 2, 1), &[9; 32], &[], T0 + 50).unwrap(), Join::Joined);
    s.assert_whole();
    drop(s);

    let c = old_program(&root);
    assert!(delete_016(&c, &root, 1, 5));
    assert!(!delete_016(&c, &root, 2, 5), "the other device still has it");
    assert!(delete_016(&c, &root, 3, 6), "0.16 knows of no server");
    put_016(&c, &root, 6, 50, &[5]);
    drop(c);

    let mut s = Store::open(&root, 10_000).unwrap();
    s.set_backup(0);
    s.assert_whole();
    assert_eq!(s.startup().unwrap(), (0, 0));
    assert!(!s.is_own(&bid(1)).unwrap() && s.is_own(&bid(2)).unwrap() && s.is_own(&bid(6)).unwrap());
    let at = |s: &Store, n: u64, slot: u8| s.at_place(&[1; 32], &[slot; 16], &bid(n), Some(&[1; 16])).unwrap();
    assert_eq!(at(&s, 4, 1), At::Here, "a start of 0.16 takes no file of the server's");
    assert_eq!(at(&s, 3, 2), At::Nothing, "lost, so its author's app sends it again");
    assert_eq!(s.leave_uploaders(&bid(2), &[6; 32]).unwrap(), Leave::Deleted);
    s.assert_whole();
}

/// What 0.16 served stays, though nobody holds it by the entries: it is its first device's
/// again. An entry without a blob gives nobody a right to one that comes later.
#[test]
fn a_016_blob_without_an_uploader_survives_the_migration() {
    let root = test_root("unheld");
    std::fs::create_dir_all(&root).unwrap();
    {
        let c = old_program(&root);
        put_016(&c, &root, 1, 100, &[5]);
        put_016(&c, &root, 2, 200, &[6]);
        put_016(&c, &root, 3, 300, &[5, 6]);
        let id = |n: u64| hex::encode(bid(n).0);
        c.execute_batch(&format!(
            "DELETE FROM uploaders WHERE id IN (x'{}', x'{}');
             UPDATE blobs SET size = files WHERE id = x'{0}';
             INSERT INTO uploaders VALUES(x'{}', x'{}');",
            id(1),
            id(2),
            id(4),
            hex::encode([6u8; 32]),
        ))
        .unwrap();
    }
    let mut s = Store::open(&root, 10_000).unwrap();
    assert_eq!(s.startup().unwrap(), (0, 0), "nothing of it is taken for junk");
    s.assert_whole();
    assert!(s.is_uploader(&bid(1), &[5; 32]).unwrap() && s.is_uploader(&bid(2), &[6; 32]).unwrap());
    let t = s.totals().unwrap();
    assert_eq!((t.blobs, t.used), (3, 600 + 4 * 64));
    for (n, size) in [(1, 164), (2, 264), (3, 428)] {
        assert_eq!(s.blob(&bid(n)).unwrap().unwrap().size, size);
    }
    // The stray entry: the blob comes, and it is not that device's.
    store_for(&mut s, 1, 4, 500, &Dest::Own, T0).unwrap();
    assert_eq!(s.leave_uploaders(&bid(4), &[6; 32]).unwrap(), Leave::NotAnUploader);
    assert_eq!(s.leave_uploaders(&bid(1), &[5; 32]).unwrap(), Leave::Deleted);
    // An index that is brought up again later gives a server's file to nobody.
    s.put_scope(&[1; 32], &scope_row(2_000)).unwrap();
    store_for(&mut s, 2, 5, 464, &seat(1, 1, 1), T0).unwrap();
    s.raw().execute_batch("DROP TRIGGER own_sized").unwrap();
    drop(s);
    let mut s = Store::open(&root, 10_000).unwrap();
    assert_eq!(s.startup().unwrap(), (0, 0));
    assert!(!s.is_own(&bid(5)).unwrap() && owners_files(&s).len() == 4);
    s.assert_whole();
}

/// Killed in the middle of the migration, an index is the old one still; and a second open
/// changes nothing.
#[test]
fn the_migration_is_one_commit() {
    let root = test_root("migrate");
    std::fs::create_dir_all(&root).unwrap();
    let c = old_program(&root);
    put_016(&c, &root, 1, 100, &[5]);
    // Somebody reads while it happens: he sees none of it, or all.
    let before: i64 = c.query_row("SELECT COUNT(*) FROM sqlite_master", [], |r| r.get(0)).unwrap();
    c.execute_batch("BEGIN").unwrap();
    let count = |c: &Connection| c.query_row("SELECT COUNT(*) FROM sqlite_master", [], |r| r.get::<_, i64>(0)).unwrap();
    assert_eq!(count(&c), before);
    let s = Store::open(&root, 10_000).unwrap();
    s.assert_whole();
    assert_eq!(count(&c), before, "nothing of it before its commit");
    c.execute_batch("COMMIT").unwrap();
    let after = count(&c);
    assert!(after > before + 20);
    let version = |c: &Connection| c.query_row("PRAGMA data_version", [], |r| r.get::<_, i64>(0)).unwrap();
    let v = version(&c);
    drop(s);
    Store::open(&root, 10_000).unwrap().assert_whole();
    assert_eq!((count(&c), version(&c)), (after, v), "a second open writes nothing");
}

// ------------------------------------------------------------------ who pays for whom

/// A scope that is full makes room in itself, whatever is oldest on the box.
#[test]
fn a_full_scope_evicts_its_own_oldest_and_nobody_elses() {
    let mut s = store_of("twoscopes", 10_000, &[(1, 1_000), (2, 1_000)]);
    store_for(&mut s, 1, 1, 400, &Dest::Own, T0).unwrap();
    store_for(&mut s, 2, 2, 400, &seat(2, 1, 1), T0 + 1).unwrap();
    for n in 0..2 {
        store_for(&mut s, 10 + n, 10 + n, 400, &seat(1, n as u8, 1), T0 + 10 + n).unwrap();
    }
    assert_eq!(store_for(&mut s, 12, 12, 400, &seat(1, 9, 1), T0 + 20).unwrap(), 1);
    assert!(s.blob(&bid(10)).unwrap().is_none(), "the scope's oldest, though the box has older ones");
    assert!([1, 2, 11, 12].iter().all(|n| s.blob(&bid(*n)).unwrap().is_some()));
    assert_eq!(s.at_place(&[1; 32], &[0; 16], &bid(10), None).unwrap(), At::Evicted);
    // What can never fit there is refused with everything still in place.
    assert_eq!(store_for(&mut s, 13, 13, 1_001, &seat(1, 9, 1), T0 + 20), Err(StoreErr::TooLarge));
    s.reserve_for(&Ask { kind: Kind::Multipart, ..ask_for(14, &bid(14), 636, T0 + 20) }, &seat(1, 8, 1)).unwrap();
    assert_eq!(store_for(&mut s, 15, 15, 400, &seat(1, 9, 1), T0 + 20), Err(StoreErr::NoRoom), "in flight is not evicted");
    s.assert_whole();
    assert_eq!((of_scope(&s, 2).len(), owners_files(&s).len()), (1, 1));
}

/// What its author deleted goes first, whatever its age; then the oldest.
#[test]
fn deleted_files_are_the_first_to_go() {
    let mut s = store_of("deletedfirst", 10_000, &[(1, 1_000)]);
    for n in 0..4u8 {
        store_for(&mut s, n as u64, n as u64, 250, &seat(1, n, 1), T0 + n as u64).unwrap();
    }
    assert_eq!(s.mark_deleted(&[1; 32], &[2; 16], &bid(2), Some(&[1; 16]), T0 + 9).unwrap(), At::Deleted);
    let n = s.scope_numbers(&[1; 32], 0, T0).unwrap().unwrap();
    assert_eq!((n.used, n.deleted, n.writers), (1_000, 250, 1), "it still takes its space");
    store_for(&mut s, 9, 9, 250, &seat(1, 9, 1), T0 + 10).unwrap();
    assert_eq!(s.at_place(&[1; 32], &[2; 16], &bid(2), None).unwrap(), At::Deleted);
    assert!(s.blob(&bid(0)).unwrap().is_some());
    store_for(&mut s, 10, 10, 250, &seat(1, 10, 1), T0 + 11).unwrap();
    assert_eq!(s.at_place(&[1; 32], &[0; 16], &bid(0), None).unwrap(), At::Evicted);
    s.assert_whole();
}

proptest::proptest! {
    #![proptest_config(proptest::prelude::ProptestConfig::with_cases(32))]
    /// Three servers, the owner's files and his backup on one box, and whatever comes in
    /// whatever order: nobody's file goes for somebody else's, no space holds more than it
    /// has, nothing pinned goes, and every number is the sum of its rows.
    #[test]
    fn nothing_of_one_scope_ever_goes_for_another(
        ops in proptest::collection::vec((0u8..14, 0u64..6, 0u8..3, 65u64..700), 1..70),
    ) {
        let root = test_root("threescopes");
        let quota = 6_000u64;
        let mut s = Store::open(&root, quota).unwrap();
        s.set_backup(1_000);
        let spaces = [1_200u64, 900, 1_500];
        for (i, b) in spaces.iter().enumerate() {
            s.put_scope(&[i as u8; 32], &scope_row(*b)).unwrap();
        }
        let mut seq = 0u64;
        let see = |s: &Store| -> Vec<BTreeSet<Vec<u8>>> {
            (0..3).map(|h| of_scope(s, h)).chain([owners_files(s), entries(s, "SELECT blob || owner_id FROM pins")]).collect()
        };
        for (i, (op, blob, h, size)) in ops.into_iter().enumerate() {
            let now = T0 + i as u64 * 7_200;
            seq += 1;
            let (slot, who) = ((size % 3) as u8, (size % 2) as u8);
            // A blob has one size, wherever it is.
            let cost = 200 + blob * 90;
            let before = see(&s);
            // The one owner that may lose something.
            let mut may = None;
            match op {
                0..=4 => {
                    let _ = store_for(&mut s, seq, blob, cost, &seat(h, slot, who), now);
                    may = Some(h as usize);
                }
                5 | 6 => {
                    let _ = store_for(&mut s, seq, blob, cost, &Dest::Own, now);
                    may = Some(3);
                }
                7 => {
                    let _ = store_for(&mut s, seq, blob, cost, &Dest::Pin(pin(who, ["a", "b"][who as usize])), now);
                    may = Some(3);
                }
                8 => {
                    let dest = if size % 2 == 0 { seat(h, slot, who) } else { Dest::Own };
                    while s.join(&bid(blob), &dest, &[6; 32], &[], now) == Ok(Join::MakingRoom) {}
                    may = Some(if size % 2 == 0 { h as usize } else { 3 });
                }
                9 => {
                    s.mark_deleted(&[h; 32], &[slot; 16], &bid(blob), (size % 4 != 0).then_some(&[who; 16]), now).unwrap();
                }
                10 => {
                    while s.clear_step(&[h; 32], now).unwrap().files > 0 {}
                    may = Some(h as usize);
                }
                11 => {
                    let _ = s.leave_uploaders(&bid(blob), &[5; 32]).unwrap();
                    may = Some(3);
                }
                12 => {
                    s.unpin(&pin(who, ""), &bid(blob)).unwrap();
                    may = Some(4);
                }
                _ => {
                    drop(s);
                    s = Store::open(&root, quota).unwrap();
                    s.set_backup(1_000);
                    assert_eq!(s.startup().unwrap(), (0, 0));
                }
            }
            s.assert_whole();
            for (k, (was, is)) in before.iter().zip(see(&s)).enumerate() {
                proptest::prop_assert!(Some(k) == may || was.is_subset(&is), "op {op} took something of {k}");
            }
            let mut all = 0;
            for (k, space) in spaces.iter().enumerate() {
                let n = s.scope_numbers(&[k as u8; 32], 0, now).unwrap().unwrap();
                proptest::prop_assert!(n.used + n.reserved <= *space && n.deleted <= n.used, "{n:?}");
                all += n.used;
            }
            let t = s.totals().unwrap();
            proptest::prop_assert!(t.quota == quota - 3_600 && t.used + t.reserved <= t.quota);
            proptest::prop_assert!(all + t.used <= quota);
        }
    }
}

/// Space comes from what is free and from nowhere else: not from the owner's files, not from
/// the share of his backup, not from another server.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_scope_larger_than_the_free_space_is_refused_and_evicts_nothing() {
    let n = box_of("free", 20 * MIB).await;
    let b = blob_of_plain(4 * MIB, 1);
    assert_eq!(n.put(&device(1), &b).await.status, 201);
    let free = 20 * MIB - cost(&b);
    assert_eq!(n.status().await["free_bytes"], free, "what the page tells the owner is what he can give");
    let (one, two) = (Server::new(1), Server::new(2));
    refused_as(&n.give(&one, free + 1).await, Refused::NoRoom);
    assert_eq!(n.status().await["evicted_count"], 0);
    assert_eq!(n.get(&format!("/b/{}", b.id), &[]).await.status, 200);
    let r = n.give(&one, free).await;
    assert_eq!(r.status, 201, "{}", r.error());
    let made = ScopeMade::read(&n.node_key(), &one.id, &master().peer_id(), &r.body).unwrap();
    assert_eq!(made.created, T0 as i64);
    assert!(ScopeMark::parse(r.h("hbp-scope").unwrap()).is_some_and(|m| m.ln == 7));
    // Nothing is left: neither for a second server nor for the owner, whose file stays.
    refused_as(&n.give(&two, 1).await, Refused::NoRoom);
    let s = n.status().await;
    assert_eq!((&s["free_bytes"], &s["quota_bytes"], &s["used_bytes"]), (&0.into(), &cost(&b).into(), &cost(&b).into()));
    assert_eq!(s["features"], serde_json::json!(["server1"]));
    refused_as(&n.put(&device(1), &blob_of_plain(5 * MIB, 2)).await, Refused::OverQuota);
    assert_eq!(n.get(&format!("/b/{}", b.id), &[]).await.status, 200);
    // A smaller one is always taken, keeps its birthday, and makes room for the second.
    n.set_now(T0 + 9);
    let r = n.give(&one, MIB).await;
    assert_eq!(r.status, 200);
    assert_eq!(ScopeMade::read(&n.node_key(), &one.id, &master().peer_id(), &r.body).unwrap().created, T0 as i64);
    refused_as(&n.give(&two, free - MIB + 1).await, Refused::NoRoom);
    assert_eq!(n.give(&two, free - MIB).await.status, 201);
    refused_as(&n.give(&one, MIB + 1).await, Refused::NoRoom);
    n.whole().await;
    n.stop().await;
}

/// The owner's share for the backup is not free, whether he set one or not.
#[test]
fn what_is_free_leaves_the_files_and_the_backup_their_room() {
    let mut s = store_of("freeshare", 10_000, &[]);
    store_for(&mut s, 1, 1, 1_000, &Dest::Own, T0).unwrap();
    assert_eq!(s.free_for(None).unwrap(), 9_000);
    s.set_backup(3_000);
    assert_eq!(s.free_for(None).unwrap(), 6_000);
    s.set_backup(4_000);
    store_for(&mut s, 2, 2, 2_000, &Dest::Pin(pin(1, "a")), T0).unwrap();
    assert_eq!(s.free_for(None).unwrap(), 5_000, "what it holds is part of its share");
    s.set_backup(1_500);
    assert_eq!(s.free_for(None).unwrap(), 7_000, "a backup that holds more than its share stays whole too");
    s.put_scope(&[1; 32], &scope_row(7_000)).unwrap();
    assert_eq!((s.space().unwrap(), s.backup_share().unwrap()), (3_000, 1_500));
    assert_eq!(s.put_scope(&[2; 32], &scope_row(1)), Err(StoreErr::NoRoom));
    s.assert_whole();
}

/// A box that does not offer the backup keeps nothing free for one and takes no piece of it.
/// A share the operator has set is kept and can be used.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_share_for_the_backup_is_the_operators_word_alone() {
    for set in [None, Some(8 * MIB)] {
        let mut cfg = config("shareword");
        cfg.quota_bytes = 20 * MIB;
        let n = open(cfg, Shares { backup_bytes: set, ..Shares::default() }, &TestServers::default(), true).await;
        let (file, piece) = (blob_of_plain(MIB, 220), blob_of_plain(MIB, 221));
        assert_eq!(n.put(&device(1), &file).await.status, 201);
        let free = 20 * MIB - cost(&file) - set.unwrap_or(0);
        assert_eq!(n.status().await["free_bytes"], free);
        refused_as(&n.give(&Server::new(1), free + 1).await, Refused::NoRoom);
        let path = format!("/b/{}?{}", piece.id, UploadTo::Backup.query(None).unwrap());
        let mut h = n.signed(&device(1), &n.pass(&device(1)), "PUT", &path, piece.body.len() as u64);
        h.push(("Hbp-Index".into(), piece.index_b64()));
        let r = n.req("PUT", &path, &h, &piece.body).await;
        if set.is_some() {
            assert_eq!(r.status, 201, "{}", r.error());
        } else {
            refused_as(&r, Refused::BackupFull);
        }
        assert_eq!(n.status().await["free_bytes"], free, "a piece takes of the share");
        assert_eq!(n.give(&Server::new(1), free).await.status, 201);
        n.whole().await;
        n.stop().await;
    }
}

fn first_day(s: &Store, scope: u8, who: u8) -> Option<u64> {
    s.raw()
        .query_row("SELECT day FROM seen WHERE scope = ?1 AND who = ?2", rusqlite::params![vec![scope; 32], vec![who; 16]], |r| r.get::<_, i64>(0))
        .ok()
        .map(|d| d as u64)
}

/// The day a person first stored something in a server stays as it was, whatever he stores or
/// deletes later, and goes with the scope.
#[test]
fn a_persons_first_day_goes_with_the_scope_and_not_before() {
    let root = test_root("firstday");
    let mut s = Store::open(&root, 10_000).unwrap();
    for h in [1, 2] {
        s.put_scope(&[h; 32], &scope_row(1_000)).unwrap();
    }
    let day = T0 / DAY;
    // Nothing stored yet: an upload that only began is none.
    let a = Ask { kind: Kind::Multipart, ..ask_for(1, &bid(1), 200, T0 - DAY) };
    s.reserve_for(&a, &seat(1, 1, 1)).unwrap();
    s.release(&a.upload).unwrap();
    assert_eq!(first_day(&s, 1, 1), None);
    store_for(&mut s, 2, 2, 250, &seat(1, 2, 1), T0).unwrap();
    store_for(&mut s, 3, 3, 250, &seat(1, 3, 1), T0 + 3 * DAY).unwrap();
    store_for(&mut s, 4, 4, 250, &seat(1, 4, 2), T0 + 3 * DAY).unwrap();
    assert_eq!(s.join(&bid(2), &seat(2, 2, 1), &[5; 32], &[], T0 + 4 * DAY).unwrap(), Join::Joined);
    let all = |s: &Store| [first_day(s, 1, 1), first_day(s, 1, 2), first_day(s, 2, 1), first_day(s, 2, 2)];
    let want = [Some(day), Some(day + 3), Some(day + 4), None];
    assert_eq!(all(&s), want);
    for (slot, blob) in [(2, 2), (3, 3)] {
        s.mark_deleted(&[1; 32], &[slot; 16], &bid(blob), Some(&[1; 16]), T0 + 5 * DAY).unwrap();
    }
    while s.clear_step(&[1; 32], T0 + 5 * DAY).unwrap().files > 0 {}
    while s.tidy_step(T0 + 300 * DAY).unwrap() {}
    drop(s);
    let mut s = Store::open(&root, 10_000).unwrap();
    s.startup().unwrap();
    assert_eq!(all(&s), want, "he has no file here any more, and came on that day still");
    s.close_scope(&[1; 32]).unwrap().unwrap();
    while s.close_step(&[1; 32]).unwrap() {}
    assert_eq!(all(&s), [None, None, Some(day + 4), None]);
    s.put_scope(&[1; 32], &scope_row(1_000)).unwrap();
    store_for(&mut s, 5, 5, 250, &seat(1, 1, 1), T0 + 9 * DAY).unwrap();
    assert_eq!(first_day(&s, 1, 1), Some(day + 9), "the same server later is a new one");
    s.assert_whole();
}

/// The operator gave away what he no longer has: whoever holds something keeps it, and nobody
/// gets anything new until it fits again.
#[test]
fn a_lowered_quota_takes_nothing_from_a_server_and_stops_new_files() {
    let root = test_root("lowered");
    let mut s = Store::open(&root, 10_000).unwrap();
    s.set_backup(0);
    s.put_scope(&[1; 32], &scope_row(6_000)).unwrap();
    store_for(&mut s, 1, 1, 4_000, &seat(1, 1, 1), T0).unwrap();
    store_for(&mut s, 2, 2, 3_000, &Dest::Own, T0).unwrap();
    drop(s);
    let mut s = Store::open(&root, 5_000).unwrap();
    s.startup().unwrap();
    assert_eq!(store_for(&mut s, 3, 3, 100, &seat(1, 2, 1), T0), Err(StoreErr::NoRoom));
    assert_eq!(store_for(&mut s, 4, 4, 100, &Dest::Own, T0), Err(StoreErr::TooLarge));
    assert_eq!((of_scope(&s, 1).len(), owners_files(&s).len()), (1, 1));
    assert!(!s.scope_numbers(&[1; 32], 0, T0).unwrap().unwrap().accepting);
    s.assert_whole();
}

/// Smaller than what it holds, a scope comes down to size in itself; taken away, everything of
/// it goes, its own upload in flight too, and nobody else's.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_scope_shrinks_and_goes_with_all_it_holds() {
    let n = box_of("shrink", 40 * MIB).await;
    let (one, two) = (Server::new(1), Server::new(2));
    for s in [&one, &two] {
        assert_eq!(n.give(s, 10 * MIB).await.status, 201);
    }
    let blobs: Vec<Blob> = (0..3).map(|i| blob_of_plain(2 * MIB, 10 + i)).collect();
    for (i, b) in blobs.iter().enumerate() {
        n.set_now(T0 + i as u64);
        assert_eq!(n.put_in(&one, &person(1), &format!("p{i}"), b).await.status, 201);
    }
    assert_eq!(n.put_in(&two, &person(1), "p2", &blobs[2]).await.status, 201);
    let up = n.start_in(&one, &person(1), "p9", &blob_of_plain(3 * MIB, 20)).await;
    assert_eq!(n.give(&one, 2 * cost(&blobs[0])).await.status, 200);
    refused_as(&n.read(&one, "p0", &blobs[0]).await, gone(Why::Evicted));
    assert_eq!(n.read(&one, "p1", &blobs[1]).await.status, 200);
    let r = n.owner("DELETE", &format!("/s/{}", one.h())).await;
    assert_eq!(r.status, 200, "{}", r.error());
    assert_eq!(Freed::read(&r.body).unwrap(), Freed { bytes: 2 * cost(&blobs[0]), files: 2 });
    for path in [format!("/s/{}/state?c={}", one.h(), "00".repeat(16)), format!("/b/{}", blobs[1].id)] {
        refused_as(&n.read_as(&one, "p1", &path).await, NOT_FOUND);
    }
    refused_as(&n.owner("DELETE", &format!("/s/{}", one.h())).await, NOT_FOUND);
    refused_as(&n.put_in(&one, &person(1), "p1", &blobs[1]).await, NOT_FOUND);
    let path = format!("/m/{}/{up}/done", blob_of_plain(3 * MIB, 20).id);
    refused_as(&n.member(&one, &person(1), "POST", &path, b"").await, NOT_FOUND);
    assert_eq!(n.read(&two, "p2", &blobs[2]).await.body, blobs[2].body, "the same bytes in another server stay");
    n.whole().await;
    let left = db(&n.node, |s| {
        let count = |sql: &str| s.raw().query_row(sql, [], |r| r.get::<_, i64>(0)).unwrap();
        (count("SELECT COUNT(*) FROM reservations"), count("SELECT COUNT(*) FROM gone"), count("SELECT COUNT(*) FROM scopes"))
    });
    assert_eq!(left.await, (0, 0, 1));
    // The same server may come back, as a new one.
    n.set_now(T0 + 100);
    let r = n.give(&one, 10 * MIB).await;
    assert_eq!(ScopeMade::read(&n.node_key(), &one.id, &master().peer_id(), &r.body).unwrap().created, T0 as i64 + 100);
    n.stop().await;
}

/// The program died in the middle of taking a scope away: nobody finds it, its space is not
/// free yet, and the housekeeping ends what was begun.
#[test]
fn a_scope_half_taken_away_is_finished_by_the_housekeeping() {
    let root = test_root("halfgone");
    let mut s = Store::open(&root, 100_000).unwrap();
    s.set_backup(0);
    s.put_scope(&[1; 32], &scope_row(50_000)).unwrap();
    for n in 0..70u8 {
        store_for(&mut s, n as u64, n as u64, 100, &seat(1, n, n % 5), T0).unwrap();
    }
    assert_eq!(s.close_scope(&[1; 32]).unwrap().map(|t| (t.files, t.bytes)), Some((70, 7_000)));
    assert!(s.close_step(&[1; 32]).unwrap());
    drop(s);
    let mut s = Store::open(&root, 100_000).unwrap();
    s.set_backup(0);
    s.startup().unwrap();
    s.assert_whole();
    assert_eq!((s.scope(&[1; 32]).unwrap(), s.space().unwrap()), (None, 100_000 - 600));
    assert_eq!(s.put_scope(&[1; 32], &scope_row(100)), Err(StoreErr::NoRoom), "not before it is off");
    while s.tidy_step(T0).unwrap() {}
    assert_eq!(s.space().unwrap(), 100_000);
    s.assert_whole();
    s.put_scope(&[1; 32], &scope_row(100)).unwrap();
}

// ------------------------------------------------------------------ the backup's pins

/// Killed after the files were renamed and before the row, for an upload that ends in a pin:
/// no bytes outside the index, no space held, no uploader entry, and the next try works.
#[test]
fn an_upload_for_a_pin_killed_between_bytes_and_row_leaves_nothing() {
    for kind in [Kind::Single, Kind::Multipart] {
        let root = test_root("pinkill");
        let mut s = Store::open(&root, 10_000).unwrap();
        s.set_backup(5_000);
        let (dest, files) = (Dest::Pin(pin(1, "a")), 936);
        let a = Ask { kind, parts: usize::from(kind == Kind::Multipart), ..ask_for(1, &bid(1), files, T0) };
        assert!(s.reserve_for(&a, &dest).unwrap().reserved);
        assert_eq!(s.reservation(&a.upload).unwrap().unwrap().dest, dest);
        write_temps(&s, &a);
        let to = s.blob_path(&bid(1));
        std::fs::create_dir_all(to.parent().unwrap()).unwrap();
        std::fs::rename(s.tmp_path(&a.upload, "idx"), idx_path(&to)).unwrap();
        std::fs::rename(s.tmp_path(&a.upload, "part"), &to).unwrap();
        drop(s);
        let mut s = Store::open(&root, 10_000).unwrap();
        s.set_backup(5_000);
        s.startup().unwrap();
        s.assert_whole();
        let t = s.totals().unwrap();
        assert_eq!((t.used, t.reserved, t.blobs), (0, 0, 0), "{kind:?}");
        store_for(&mut s, 2, 1, files + UPLOADER_COST, &dest, T0).unwrap();
        assert!(s.is_pinned(&pin(1, "a"), &bid(1)).unwrap() && owners_files(&s).is_empty(), "a pin keeps it and no uploader");
        s.assert_whole();
    }
}

/// The share is judged before the first file goes, and one lineage has half of it.
#[test]
fn a_backup_over_its_share_is_refused_before_anything_is_evicted() {
    let mut s = store_of("share", 10_000, &[]);
    s.set_backup(4_000);
    for n in 0..10 {
        store_for(&mut s, n, n, 1_000, &Dest::Own, T0 + n).unwrap();
    }
    let mut pin_it = |n: u64, cost: u64, lineage: &str| store_for(&mut s, 100 + n, 100 + n, cost, &Dest::Pin(pin(n as u8, lineage)), T0 + 50);
    assert_eq!(pin_it(1, 2_001, "a"), Err(StoreErr::BackupFull), "half the share for one lineage");
    assert_eq!(pin_it(2, 5_000, "a"), Err(StoreErr::BackupFull));
    assert_eq!(pin_it(3, 1_500, "a"), Ok(2), "inside it, files give way");
    assert_eq!(pin_it(4, 600, "a"), Err(StoreErr::BackupFull), "another device of the lineage shares its half");
    assert_eq!(pin_it(5, 2_000, "b"), Ok(2));
    assert_eq!(pin_it(6, 501, "c"), Err(StoreErr::BackupFull), "and all of them the whole");
    assert_eq!(pin_it(7, 500, "c"), Ok(0), "exactly the whole");
    let t = s.totals().unwrap();
    assert_eq!((t.evicted, t.blobs), (4, 9), "no refusal took a file");
    // In flight counts as held: two uploads at once do not both fit.
    s.set_backup(6_000);
    s.reserve_for(&Ask { kind: Kind::Multipart, ..ask_for(200, &bid(200), 1_000, T0) }, &Dest::Pin(pin(8, "c"))).unwrap();
    let again = ask_for(201, &bid(201), 1_500, T0);
    assert_eq!(s.reserve_for(&again, &Dest::Pin(pin(9, "c"))), Err(StoreErr::BackupFull));
    // Nor is a pin ever evicted, by the owner's files or by anything.
    for n in 300..320 {
        store_for(&mut s, n, n, 1_000, &Dest::Own, T0 + 90 + n).unwrap();
    }
    assert!([103, 105, 107].iter().all(|n| s.blob(&bid(*n)).unwrap().is_some()));
    let pinned = 1_500 + 2_000 + 500 + 1_064;
    assert_eq!(store_for(&mut s, 400, 400, 10_000 - pinned + 1, &Dest::Own, T0), Err(StoreErr::NoRoom), "refused, not evicted for");
    s.assert_whole();
}

/// Pin, file and place each keep the bytes; the last of them takes them along.
#[test]
fn the_bytes_go_with_the_last_of_uploader_holder_and_pin() {
    let keep: [&dyn Fn(&mut Store); 3] = [
        &|s| assert!(matches!(s.leave_uploaders(&bid(1), &[5; 32]).unwrap(), Leave::Left | Leave::Deleted)),
        &|s| assert!(s.unpin(&pin(1, "a"), &bid(1)).unwrap()),
        &|s| {
            s.mark_deleted(&[1; 32], &[1; 16], &bid(1), None, T0).unwrap();
            assert_eq!(s.clear_step(&[1; 32], T0).unwrap().files, 1);
        },
    ];
    for order in [[0, 1, 2], [0, 2, 1], [1, 0, 2], [1, 2, 0], [2, 0, 1], [2, 1, 0]] {
        let mut s = store_of("last", 10_000, &[(1, 1_000)]);
        s.set_backup(4_000);
        store_for(&mut s, 1, 1, 500, &Dest::Own, T0).unwrap();
        assert_eq!(s.join(&bid(1), &seat(1, 1, 1), &[7; 32], &[], T0).unwrap(), Join::Joined);
        assert_eq!(s.join(&bid(1), &Dest::Pin(pin(1, "a")), &[5; 32], &[], T0).unwrap(), Join::Joined);
        assert_eq!((s.totals().unwrap().used, s.scope_numbers(&[1; 32], 0, T0).unwrap().unwrap().used), (500 + 64, 500), "each space pays once");
        for (i, k) in order.iter().enumerate() {
            assert!(s.blob(&bid(1)).unwrap().is_some());
            keep[*k](&mut s);
            s.assert_whole();
            assert_eq!(s.blob(&bid(1)).unwrap().is_some(), i < 2, "{order:?}");
        }
    }
}

/// Whatever takes something away, alone and after everything else, and on a blob that the
/// owner's devices, his backup and two servers hold at once: every number is the sum of its
/// rows, and the disk has the files of the rows.
#[test]
fn every_way_out_leaves_the_numbers_right() {
    let filled = || {
        let mut s = store_of("waysout", 10_000, &[(1, 2_000), (2, 2_000)]);
        s.set_backup(4_000);
        store_for(&mut s, 1, 1, 500, &Dest::Own, T0).unwrap();
        s.add_uploader(&bid(1), &[6; 32]).unwrap();
        for (scope, slot, who) in [(1, 1, 1), (1, 2, 1), (1, 1, 2), (2, 1, 1)] {
            assert_eq!(s.join(&bid(1), &seat(scope, slot, who), &[7; 32], &[], T0).unwrap(), Join::Joined);
        }
        for (owner, lineage) in [(1, "a"), (2, "a"), (3, "b")] {
            assert_eq!(s.join(&bid(1), &Dest::Pin(pin(owner, lineage)), &[5; 32], &[], T0).unwrap(), Join::Joined);
        }
        store_for(&mut s, 2, 2, 300, &seat(1, 3, 1), T0).unwrap();
        store_for(&mut s, 3, 3, 300, &Dest::Own, T0).unwrap();
        s.mark_deleted(&[1; 32], &[2; 16], &bid(1), Some(&[1; 16]), T0).unwrap();
        for (n, dest) in [(50, Dest::Own), (51, Dest::Pin(pin(1, "a"))), (52, seat(1, 9, 1))] {
            s.reserve_for(&Ask { kind: Kind::Multipart, ..ask_for(n, &bid(n), 200, T0) }, &dest).unwrap();
        }
        s.assert_whole();
        s
    };
    // As 0.16 removes a blob: its entries, its row, its files.
    let old_way = |s: &mut Store, n: u64| {
        let id = bid(n).0;
        s.raw().execute("DELETE FROM uploaders WHERE id = ?1", [id.as_slice()]).unwrap();
        if s.raw().execute("DELETE FROM blobs WHERE id = ?1", [id.as_slice()]).unwrap() > 0 {
            std::fs::remove_file(s.blob_path(&bid(n))).unwrap();
            std::fs::remove_file(idx_path(&s.blob_path(&bid(n)))).unwrap();
        }
    };
    let ways: [(&str, &dyn Fn(&mut Store)); 11] = [
        ("one device leaves", &|s| { s.leave_uploaders(&bid(1), &[6; 32]).unwrap(); }),
        ("the other leaves", &|s| { s.leave_uploaders(&bid(1), &[5; 32]).unwrap(); }),
        ("one pin goes", &|s| { s.unpin(&pin(1, "a"), &bid(1)).unwrap(); }),
        ("the waiting pins run out", &|s| while s.tidy_step(T0 + WAITING_PIN_S + 1).unwrap() {}),
        ("the box owner marks", &|s| { s.mark_deleted(&[1; 32], &[1; 16], &bid(1), None, T0).unwrap(); }),
        ("he clears", &|s| while s.clear_step(&[1; 32], T0).unwrap().files > 0 {}),
        ("a scope goes", &|s| {
            s.close_scope(&[1; 32]).unwrap();
            while s.close_step(&[1; 32]).unwrap() {}
        }),
        ("the quota is lowered", &|s| { s.set_quota(0).unwrap(); }),
        ("uploads are given up", &|s| (50..53).for_each(|n| s.release(&upload_id(n)).unwrap())),
        ("the files are damaged", &|s| { s.remove_blob(&bid(1)).unwrap(); }),
        ("0.16 deletes", &|s| (1..4).for_each(|n| old_way(s, n))),
    ];
    for first in 0..ways.len() {
        let mut s = filled();
        for i in 0..ways.len() {
            let (what, way) = ways[(first + i) % ways.len()];
            way(&mut s);
            println!("{what}, as number {i}");
            s.assert_whole();
        }
        let left = s.raw().query_row("SELECT (SELECT COUNT(*) FROM blobs) + (SELECT COUNT(*) FROM holders) + (SELECT COUNT(*) FROM pins)", [], |r| r.get::<_, i64>(0));
        assert_eq!(left.unwrap(), 0);
    }
}

/// An upload in flight when its scope goes: it can neither end nor be seen, it is released with
/// the scope, also over a restart in between, and a new scope of the name knows nothing of it.
#[test]
fn no_upload_outlives_its_scope() {
    let root = test_root("outlives");
    let mut s = Store::open(&root, 10_000).unwrap();
    s.put_scope(&[1; 32], &scope_row(2_000)).unwrap();
    let a = Ask { kind: Kind::Multipart, parts: 1, ..ask_for(1, &bid(1), 936, T0) };
    s.reserve_for(&a, &seat(1, 1, 1)).unwrap();
    write_temps(&s, &a);
    assert_eq!(s.close_scope(&[1; 32]).unwrap().unwrap().bytes, 0, "nothing was stored yet");
    assert_eq!(s.commit(&a.upload, T0), Err(StoreErr::NoScope));
    assert_eq!(s.reserve_for(&ask_for(2, &bid(2), 100, T0), &seat(1, 1, 1)), Err(StoreErr::NoScope));
    assert_eq!(s.still_open(&a.upload, &seat(1, 1, 1), &bid(1)), Ok(()), "it holds its space until it is released");
    assert_eq!(s.space().unwrap(), 9_000);
    drop(s);
    let mut s = Store::open(&root, 10_000).unwrap();
    s.startup().unwrap();
    assert_eq!(s.commit(&a.upload, T0), Err(StoreErr::NoScope));
    while s.tidy_step(T0).unwrap() {}
    assert_eq!(s.space().unwrap(), 10_000);
    assert!(s.reservation(&a.upload).unwrap().is_none() && !s.tmp_path(&a.upload, "part").exists());
    assert_eq!(s.still_open(&a.upload, &seat(1, 1, 1), &bid(1)), Err(StoreErr::NoScope));
    s.put_scope(&[1; 32], &scope_row(2_000)).unwrap();
    assert_eq!(s.commit(&a.upload, T0), Err(StoreErr::NoUpload));
    assert_eq!(s.still_open(&a.upload, &seat(1, 1, 1), &bid(1)), Err(StoreErr::NoUpload));
    assert_eq!(s.at_place(&[1; 32], &[1; 16], &bid(1), None).unwrap(), At::Nothing);
    s.assert_whole();
}

/// Each way into a place asks for itself whether it is closed, by staff or by this person, and
/// the end of an upload does it again.
#[test]
fn a_closed_place_is_closed_at_every_door_of_the_store() {
    let mut s = store_of("closeddoors", 10_000, &[(1, 5_000)]);
    store_for(&mut s, 1, 1, 200, &Dest::Own, T0).unwrap();
    for slot in [1u8, 2] {
        let want = || Err(if slot == 1 { StoreErr::Removed } else { StoreErr::Deleted });
        let a = Ask { kind: Kind::Multipart, ..ask_for(10 + slot as u64, &bid(2), 200, T0) };
        s.reserve_for(&a, &seat(1, slot, 1)).unwrap();
        write_temps(&s, &a);
        for blob in [1, 2] {
            let (scope, at, who) = (hex::encode([1u8; 32]), hex::encode([slot; 16]), hex::encode([1u8; 16]));
            let sql = match (slot, blob) {
                (1, 1) => format!("INSERT INTO marks(scope, slot, at) VALUES(x'{scope}', x'{at}', 1)"),
                (1, _) => continue,
                _ => format!("INSERT INTO gone VALUES(x'{scope}', x'{at}', x'{}', x'{who}', 1, 1)", hex::encode(bid(blob).0)),
            };
            s.raw().execute_batch(&sql).unwrap();
        }
        assert_eq!(s.commit(&a.upload, T0), want());
        s.release(&a.upload).unwrap();
        assert_eq!(s.reserve_for(&ask_for(20, &bid(2), 200, T0), &seat(1, slot, 1)).map(|_| ()), want());
        assert_eq!(s.join(&bid(1), &seat(1, slot, 1), &[5; 32], &[], T0).map(|_| ()), want());
    }
    assert!(of_scope(&s, 1).is_empty());
    s.assert_whole();
}

/// So many servers and no more; one that is still being removed is one of them.
#[test]
fn a_box_has_room_for_so_many_servers() {
    let most = crate::store::MAX_SCOPES as u8;
    let mut s = store_of("manyscopes", 100_000, &[]);
    for h in 1..=most {
        s.put_scope(&[h; 32], &scope_row(100)).unwrap();
    }
    assert_eq!(s.put_scope(&[200; 32], &scope_row(100)), Err(StoreErr::NoRoom));
    assert_eq!(s.put_scope(&[most; 32], &scope_row(200)), Ok((T0, false)), "one that is there can change");
    s.close_scope(&[1; 32]).unwrap();
    assert_eq!(s.put_scope(&[200; 32], &scope_row(100)), Err(StoreErr::NoRoom));
    while s.close_step(&[1; 32]).unwrap() {}
    assert_eq!(s.put_scope(&[200; 32], &scope_row(100)), Ok((T0, true)));
}

/// Bytes the box has already: making room for one more entry never takes the file itself, and
/// what a server held for long is new to the owner on the day he brings it.
#[test]
fn a_blob_that_gets_another_keeper_stays_and_is_new_to_him() {
    let mut s = store_of("joining", 10_000, &[(1, 1_000)]);
    for n in [1, 2] {
        store_for(&mut s, n, n, 464, &seat(1, n as u8, 1), T0 + n).unwrap();
    }
    let join = |s: &mut Store, blob: u64, dest: Dest, now: u64| loop {
        match s.join(&bid(blob), &dest, &[5; 32], &[], now).unwrap() {
            Join::MakingRoom => continue,
            done => break done,
        }
    };
    assert_eq!(join(&mut s, 1, seat(1, 8, 1), T0 + 3), Join::Joined);
    assert_eq!(join(&mut s, 1, seat(1, 9, 1), T0 + 4), Join::Joined, "the scope is full now, and this is its oldest file");
    assert!(s.blob(&bid(1)).unwrap().is_some() && s.blob(&bid(2)).unwrap().is_none());
    assert_eq!(of_scope(&s, 1).len(), 3);
    s.assert_whole();
    // Not the owner's: nothing of it is his to delete.
    assert_eq!(s.leave_uploaders(&bid(1), &[5; 32]).unwrap(), Leave::NotFound);
    store_for(&mut s, 11, 11, 4_000, &Dest::Own, T0 + 10).unwrap();
    assert_eq!(join(&mut s, 1, Dest::Own, T0 + 20), Join::Joined);
    assert_eq!(store_for(&mut s, 12, 12, 4_600, &Dest::Own, T0 + 30), Ok(1));
    assert!(s.is_own(&bid(1)).unwrap() && !s.is_own(&bid(11)).unwrap(), "the older of his went");
    s.assert_whole();
    // Bytes that nobody holds are junk, which no change of the store leaves behind.
    s.raw().execute("DELETE FROM uploaders WHERE id = ?1", [bid(12).0.as_slice()]).unwrap();
    assert_eq!(s.reconcile().unwrap(), (1, 0));
    s.assert_whole();
}

/// A piece of a backup that no list named within 30 days goes by itself.
#[test]
fn a_waiting_pin_waits_thirty_days() {
    let mut s = Store::open(&test_root("waiting"), 10_000).unwrap();
    s.set_backup(5_000);
    store_for(&mut s, 1, 1, 500, &Dest::Pin(pin(1, "a")), T0).unwrap();
    let listed = Pin { kind: "backup_head".into(), ..pin(1, "a") };
    s.join(&bid(1), &Dest::Pin(listed.clone()), &[5; 32], &[], T0).unwrap();
    store_for(&mut s, 2, 2, 500, &Dest::Pin(pin(1, "a")), T0).unwrap();
    while s.tidy_step(T0 + WAITING_PIN_S).unwrap() {}
    assert!(s.is_pinned(&pin(1, "a"), &bid(2)).unwrap());
    while s.tidy_step(T0 + WAITING_PIN_S + 1).unwrap() {}
    assert!(s.blob(&bid(2)).unwrap().is_none());
    assert!(s.is_pinned(&listed, &bid(1)).unwrap() && !s.is_pinned(&pin(1, "a"), &bid(1)).unwrap());
    s.assert_whole();
}

/// Files the disk lost: a pin is named, a place reads as unknown, so both are sent again.
#[test]
fn a_reconcile_names_what_vanished() {
    let mut s = store_of("vanished", 10_000, &[(1, 2_000)]);
    s.set_backup(4_000);
    store_for(&mut s, 1, 1, 500, &Dest::Pin(pin(1, "a")), T0).unwrap();
    store_for(&mut s, 2, 2, 500, &seat(1, 1, 1), T0).unwrap();
    for n in [1, 2] {
        std::fs::remove_file(s.blob_path(&bid(n))).unwrap();
    }
    assert_eq!(s.reconcile().unwrap(), (2, 0));
    assert!(s.lost_pins(WAITING_PIN, &[1; 32]).unwrap() == vec![bid(1)] && s.lost_pins(WAITING_PIN, &[2; 32]).unwrap().is_empty());
    assert_eq!(s.at_place(&[1; 32], &[1; 16], &bid(2), Some(&[1; 16])).unwrap(), At::Nothing);
    s.assert_whole();
    store_for(&mut s, 3, 1, 500, &Dest::Pin(pin(1, "a")), T0).unwrap();
    assert!(s.lost_pins(WAITING_PIN, &[1; 32]).unwrap().is_empty());
}

/// Over HTTP a backup piece is the owner's upload with `k=1`: the same resume, a pin at the
/// end, read without a place, never deleted as a file, and a day of its own.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_backup_piece_ends_in_a_pin_and_uses_its_own_day() {
    let mut cfg = config("backup");
    cfg.quota_bytes = 100 * MIB;
    cfg.budgets.device_writes = 4;
    let n = open(cfg, Shares { backup_bytes: Some(60 * MIB), ..Shares::default() }, &TestServers::default(), true).await;
    let (dev, b, small) = (device(1), blob_of_plain(20 * MIB, 50), blob_of_plain(MIB, 51));
    let pass = n.pass(&dev);
    let put = async |b: &Blob| {
        let path = format!("/b/{}?{}", b.id, UploadTo::Backup.query(None).unwrap());
        let mut h = n.signed(&dev, &pass, "PUT", &path, b.body.len() as u64);
        h.push(("Hbp-Index".into(), b.index_b64()));
        n.req("PUT", &path, &h, &b.body).await
    };
    let path = format!("/m/{}?{}", b.id, UploadTo::Backup.query(Some(b.body.len() as u64)).unwrap());
    let r = n.req("POST", &path, &n.signed(&dev, &pass, "POST", &path, b.index.len() as u64), &b.index).await;
    assert_eq!(r.status, 201, "{}", r.error());
    let up = r.json()["upload"].as_str().unwrap().to_string();
    for (i, part) in b.body.chunks(PART_SIZE as usize).enumerate() {
        let path = format!("/m/{}/{up}/{i}", b.id);
        let r = n.req("PUT", &path, &n.signed(&dev, &pass, "PUT", &path, part.len() as u64), part).await;
        assert_eq!(r.status, 200, "{}", r.error());
    }
    let path = format!("/m/{}/{up}/done", b.id);
    assert_eq!(n.req("POST", &path, &n.signed(&dev, &pass, "POST", &path, 0), b"").await.status, 201);
    // Four requests were the device's whole day for backups. Its files have theirs still.
    refused_as(&put(&small).await, Refused::DailyWrites);
    assert_eq!(n.put(&dev, &small).await.status, 201);
    assert!(n.get(&format!("/b/{}", b.id), &[]).await.body == b.body, "a restore reads it like a file");
    assert_eq!(n.owner("DELETE", &format!("/b/{}", b.id)).await.error(), "not_an_uploader");
    let held = db(&n.node, {
        let id = id_of(&b);
        move |s| (s.is_own(&id).unwrap(), owners_files(s).len())
    });
    assert_eq!(held.await, (true, 1));
    n.whole().await;
    n.stop().await;
}

// ------------------------------------------------------------------ passes and places

/// Neither pass opens the other's door.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_pass_of_a_server_is_no_pass_of_the_owners_and_the_other_way_round() {
    let n = box_of("twopasses", 40 * MIB).await;
    let s = Server::new(1);
    assert_eq!(n.give(&s, 10 * MIB).await.status, 201);
    let b = blob_of_plain(MIB, 60);
    let wire = s.pass(&person(1).0, &person(1).1, T0).encode();
    assert!(crate::node::hbp_auth::parse_pass(&wire).is_err(), "the parser of 0.16");
    // Even the box owner's own counted device, with a pass of the server, for its own space.
    let own = (master(), device(1));
    for path in [format!("/b/{}", b.id), format!("/b/{}?k=1", b.id)] {
        let pass = s.pass(&own.0, &own.1, T0);
        let mut h = n.signed2(&own.1, &pass, "PUT", &path, b.body.len() as u64, None);
        h.push(("Hbp-Index".into(), b.index_b64()));
        let r = n.req("PUT", &path, &h, &b.body).await;
        assert_eq!((r.status, r.error().as_str()), (400, "bad_pass"), "{path}");
    }
    for (method, path) in [("DELETE", format!("/s/{}", s.h())), ("POST", format!("/s/{}/clear", s.h())), ("GET", "/admin/roster".into())] {
        assert_eq!(n.member(&s, &own, method, &path, b"").await.error(), "bad_pass", "{method} {path}");
    }
    let path = format!("/b/{}?{}", b.id, s.place("p").query().unwrap());
    let mut h = n.signed(&device(1), &n.pass(&device(1)), "PUT", &path, b.body.len() as u64);
    h.push(("Hbp-Index".into(), b.index_b64()));
    refused_as(&n.req("PUT", &path, &h, &b.body).await, Refused::BadPass);
    // A pass of another server, good there.
    let other = Server::new(2);
    assert_eq!(n.give(&other, 10 * MIB).await.status, 201);
    let pass = other.pass(&person(1).0, &person(1).1, T0);
    let mut h = n.signed2(&person(1).1, &pass, "PUT", &path, b.body.len() as u64, None);
    h.push(("Hbp-Index".into(), b.index_b64()));
    refused_as(&n.req("PUT", &path, &h, &b.body).await, Refused::WrongScope);
    assert_eq!(n.put_in(&s, &own, "p", &b).await.status, 201, "and with the right one it writes");
    n.stop().await;
}

/// The part after the upload's id says no scope; the pass does, and it has to be the one the
/// upload began with, for the same person.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_multipart_begun_in_one_scope_ends_in_no_other() {
    let n = box_of("mpscope", 100 * MIB).await;
    let (one, two) = (Server::new(1), Server::new(2));
    for s in [&one, &two] {
        assert_eq!(n.give(s, 30 * MIB).await.status, 201);
    }
    let (me, b) = ((kp(81), device(1)), blob_of_plain(20 * MIB, 70));
    let up = n.start_in(&one, &me, "p", &b).await;
    let parts: Vec<&[u8]> = b.body.chunks(PART_SIZE as usize).collect();
    let (part, done, abort) = (format!("/m/{}/{up}/0", b.id), format!("/m/{}/{up}/done", b.id), format!("/m/{}/{up}", b.id));
    // The same device: with a pass of the other server, as another person of this one, and as the box owner's.
    let other = (kp(82), device(1));
    for (method, path, body) in [("PUT", &part, parts[0]), ("POST", &done, b""), ("DELETE", &abort, b"")] {
        for r in [n.member(&two, &me, method, path, body).await, n.member(&one, &other, method, path, body).await] {
            assert_eq!((r.status, r.error().as_str()), (404, "no_upload"), "{method}");
        }
        let h = n.signed(&device(1), &n.pass(&device(1)), method, path, body.len() as u64);
        assert_eq!(n.req(method, path, &h, body).await.error(), "no_upload");
    }
    for (i, p) in parts.iter().enumerate() {
        assert_eq!(n.member(&one, &me, "PUT", &format!("/m/{}/{up}/{i}", b.id), p).await.status, 200);
    }
    assert_eq!(n.member(&two, &me, "POST", &done, b"").await.error(), "no_upload", "whole, and still not for the other");
    assert_eq!(n.member(&one, &me, "POST", &done, b"").await.status, 201);
    assert!(n.read(&one, "p", &b).await.body == b.body);
    refused_as(&n.read(&two, "p", &b).await, NOT_FOUND);
    // And one of the owner's own ends with no pass of a server.
    let path = format!("/m/{}?size={}", b.id, b.body.len());
    let r = n.req("POST", &path, &n.signed(&device(1), &n.pass(&device(1)), "POST", &path, b.index.len() as u64), &b.index).await;
    let path = format!("/m/{}/{}", b.id, r.json()["upload"].as_str().unwrap());
    assert_eq!(n.member(&one, &me, "DELETE", &path, b"").await.error(), "no_upload");
    assert_eq!(n.owner("DELETE", &path).await.status, 200);
    n.whole().await;
    n.stop().await;
}

/// A read is answered by exactly the place it names, and without one by the box's own space.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_read_finds_only_what_its_place_holds() {
    let mut cfg = config("places");
    cfg.quota_bytes = 100 * MIB;
    let n = open(cfg, Shares { backup_bytes: Some(20 * MIB), ..Shares::default() }, &TestServers::default(), true).await;
    let (one, two) = (Server::new(1), Server::new(2));
    for s in [&one, &two] {
        assert_eq!(n.give(s, 30 * MIB).await.status, 201);
    }
    let b = blob_of_plain(MIB + 9, 80);
    let path = format!("/b/{}", b.id);
    assert_eq!(n.put_in(&one, &person(1), "p", &b).await.status, 201);
    assert!(n.read(&one, "p", &b).await.body == b.body);
    // A false slot, another scope's holder, and no place at all.
    refused_as(&n.read(&one, "q", &b).await, NOT_FOUND);
    refused_as(&n.read(&two, "p", &b).await, NOT_FOUND);
    for suffix in ["", ".idx", ".one"] {
        assert_eq!(n.get(&format!("{path}{suffix}"), &[]).await.status, 404);
        assert_eq!(n.req("HEAD", &format!("{path}{suffix}"), &[], b"").await.status, 404);
    }
    // The owner's file and his pin keep the bytes and answer for no server.
    assert_eq!(n.put(&device(1), &b).await.status, 200);
    let pinned = format!("{path}?k=1");
    let mut h = n.signed(&device(1), &n.pass(&device(1)), "PUT", &pinned, b.body.len() as u64);
    h.push(("Hbp-Index".into(), b.index_b64()));
    assert_eq!(n.req("PUT", &pinned, &h, &b.body).await.status, 201);
    assert!(n.get(&path, &[]).await.body == b.body);
    refused_as(&n.read(&one, "q", &b).await, NOT_FOUND);
    refused_as(&n.read(&two, "p", &b).await, NOT_FOUND);
    read_marked(&n.mark(&one, &person(1), "p", &b).await.body).unwrap();
    refused_as(&n.read(&one, "p", &b).await, gone(Why::Deleted));
    // Without the file, the pin alone.
    assert_eq!(n.owner("DELETE", &path).await.status, 200);
    assert!(n.get(&path, &[]).await.body == b.body);
    refused_as(&n.read(&one, "p", &b).await, gone(Why::Deleted));
    // A place that is none is never read as "no place".
    let good = one.place("p").header().unwrap();
    for bad in ["x".to_string(), good.to_uppercase(), good.replace('.', "/"), format!("{good}0"), format!("server:{good}")] {
        refused_as(&n.get(&path, &[("Hbp-Place", &bad)]).await, Refused::BadBody);
    }
    refused_as(&n.get(&path, &[("Hbp-Place", &good), ("Hbp-Place", &good)]).await, Refused::BadBody);
    n.whole().await;
    n.stop().await;
}

/// `.one` is index and bytes in one answer, for small blobs; ranges belong to the blob alone.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn one_answer_brings_index_and_bytes_of_a_small_blob() {
    let n = box_of("one", 100 * MIB).await;
    let s = Server::new(1);
    assert_eq!(n.give(&s, 50 * MIB).await.status, 201);
    // The largest whose ciphertext is 4 MiB, and the next.
    let (fits, over) = (blob_of_plain(4 * MIB - 4 * 16, 90), blob_of_plain(4 * MIB - 4 * 16 + 1, 91));
    assert_eq!(fits.body.len() as u64, 4 * MIB);
    for (post, b) in [("a", &fits), ("b", &over)] {
        assert_eq!(n.put_in(&s, &person(1), post, b).await.status, 201);
    }
    let r = n.read_as(&s, "a", &format!("/b/{}.one", fits.id)).await;
    assert_eq!((r.status, r.h("content-length")), (200, Some((4 * MIB + fits.index.len() as u64).to_string().as_str())));
    assert!(r.body == [&fits.index[..], &fits.body].concat());
    refused_as(&n.read_as(&s, "b", &format!("/b/{}.one", over.id)).await, Refused::BodyTooLarge);
    let place = s.place("a").header().unwrap();
    for (suffix, status, len) in [("", 206, 10), (".one", 200, 4 * MIB + fits.index.len() as u64), (".idx", 200, fits.index.len() as u64)] {
        let r = n.get(&format!("/b/{}{suffix}", fits.id), &[("Hbp-Place", &place), ("Range", "bytes=0-9")]).await;
        assert_eq!((r.status, r.body.len() as u64), (status, len), "{suffix}");
    }
    let head = n.req("HEAD", &format!("/b/{}.one", fits.id), &[("Hbp-Place".into(), place)], b"").await;
    assert_eq!((head.status, head.h("content-length")), (200, Some((4 * MIB + fits.index.len() as u64).to_string().as_str())));
    // The scope counts what it sent, and nobody else's reads.
    let inside = n.state(&s, Some(&person(1))).await.inside.unwrap();
    let all = 2 * (4 * MIB + fits.index.len() as u64) + 10 + fits.index.len() as u64;
    assert_eq!((inside.sent, inside.writers), (all, 1));
    assert_eq!(inside.taken, cost(&fits) + cost(&over) - 2 * UPLOADER_COST);
    n.stop().await;
}

/// While it runs, readers hear how far it is: the number moves with each checked chunk of a
/// part, and stands still when nothing comes.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_running_upload_says_how_far_it_is() {
    let n = box_of("progress", 100 * MIB).await;
    let s = Server::new(1);
    assert_eq!(n.give(&s, 50 * MIB).await.status, 201);
    let (b, me) = (blob_of_plain(20 * MIB, 100), person(1));
    let size = b.body.len() as u64;
    let up = n.start_in(&s, &me, "p", &b).await;
    let uploading = |have: u64| Refused::Absent(Absent::Uploading { have, size });
    refused_as(&n.read(&s, "p", &b).await, uploading(0));
    refused_as(&n.read(&s, "q", &b).await, NOT_FOUND);
    let parts: Vec<&[u8]> = b.body.chunks(PART_SIZE as usize).collect();
    assert_eq!(n.member(&s, &me, "PUT", &format!("/m/{}/{up}/1", b.id), parts[1]).await.status, 200);
    let one = parts[1].len() as u64;
    refused_as(&n.read(&s, "p", &b).await, uploading(one));
    // The first part comes slowly: three chunks and a half, and then no more.
    let path = format!("/m/{}/{up}/0", b.id);
    let head = n.signed2(&me.1, &s.pass(&me.0, &me.1, T0), "PUT", &path, parts[0].len() as u64, None);
    let mut sock = tokio::net::TcpStream::connect(n.addr).await.unwrap();
    let mut text = format!("PUT {path} HTTP/1.1\r\nHost: x\r\nConnection: close\r\nContent-Length: {}\r\n", parts[0].len());
    head.iter().for_each(|(k, v)| text.push_str(&format!("{k}: {v}\r\n")));
    sock.write_all(format!("{text}\r\n").as_bytes()).await.unwrap();
    let chunk = CHUNK_CT as usize;
    sock.write_all(&parts[0][..3 * chunk + chunk / 2]).await.unwrap();
    let mut r = n.read(&s, "p", &b).await;
    for _ in 0..500 {
        if r.json()["have"] == one + 3 * CHUNK_CT {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        r = n.read(&s, "p", &b).await;
    }
    refused_as(&r, uploading(one + 3 * CHUNK_CT));
    tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    refused_as(&n.read(&s, "p", &b).await, uploading(one + 3 * CHUNK_CT));
    assert_eq!(n.have(&s, &me, &[(&b, "p")]).await, [Held::Uploading { have: one + 3 * CHUNK_CT, size }]);
    // The connection breaks: what was not a whole part does not count.
    drop(sock);
    for _ in 0..500 {
        if n.node.arriving.lock().unwrap().is_empty() {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
    refused_as(&n.read(&s, "p", &b).await, uploading(one));
    assert_eq!(n.member(&s, &me, "PUT", &path, parts[0]).await.status, 200);
    refused_as(&n.read(&s, "p", &b).await, uploading(size));
    assert_eq!(n.member(&s, &me, "POST", &format!("/m/{}/{up}/done", b.id), b"").await.status, 201);
    assert!(n.read(&s, "p", &b).await.body == b.body);
    // One that stays unfinished is nobody's reason to wait for ever.
    let late = blob_of_plain(20 * MIB, 101);
    n.start_in(&s, &me, "late", &late).await;
    n.set_now(T0 + crate::http::IDLE_UPLOAD_SECS + 1);
    assert_eq!(abort_idle_uploads(&n.node).await, 1);
    refused_as(&n.read(&s, "late", &late).await, NOT_FOUND);
    n.whole().await;
    n.stop().await;
}

// ------------------------------------------------------------------ gone, and why

/// Each reason as a reader gets it and as the author hears it in `have`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn what_is_gone_says_why() {
    let n = box_of("why", 60 * MIB).await;
    let s = Server::new(1);
    let (anna, ben) = (person(1), person(2));
    let blobs: Vec<Blob> = (0..4).map(|i| blob_of_plain(2 * MIB, 110 + i)).collect();
    assert_eq!(n.give(&s, 3 * cost(&blobs[0])).await.status, 201);
    for (i, post) in ["old", "deleted", "removed"].iter().enumerate() {
        n.set_now(T0 + i as u64);
        assert_eq!(n.put_in(&s, &anna, post, &blobs[i]).await.status, 201);
    }
    assert_eq!(n.have(&s, &anna, &[(&blobs[0], "old"), (&blobs[1], "old")]).await, [Held::Here, Held::Unknown]);
    // Deleted by another: refused, and it is served on. By a second device of hers: taken.
    refused_as(&n.mark(&s, &ben, "deleted", &blobs[1]).await, NOT_FOUND);
    refused_as(&n.mark(&s, &anna, "old", &blobs[1]).await, NOT_FOUND);
    assert_eq!(n.read(&s, "deleted", &blobs[1]).await.status, 200);
    let second = (kp(81), kp(150));
    for who in [&second, &anna] {
        let r = n.mark(&s, who, "deleted", &blobs[1]).await;
        assert_eq!((r.status, String::from_utf8(r.body).unwrap()), (200, marked_answer()), "and again is as good");
    }
    refused_as(&n.read(&s, "deleted", &blobs[1]).await, gone(Why::Deleted));
    let st = n.state(&s, None).await;
    assert_eq!((st.used, st.deleted, st.inside), (3 * cost(&blobs[0]), cost(&blobs[0]), None));
    // Staff's mark, as track N will write it.
    let (key, slot) = (s.key(), s.place("removed").slot);
    db(&n.node, move |st| {
        let at = rusqlite::params![key.as_slice(), slot.as_slice(), T0 as i64];
        st.raw().execute("INSERT INTO marks(scope, slot, at) VALUES(?1, ?2, ?3)", at).unwrap();
    })
    .await;
    refused_as(&n.read(&s, "removed", &blobs[2]).await, gone(Why::Removed));
    refused_as(&n.put_in(&s, &anna, "removed", &blobs[2]).await, gone(Why::Removed));
    refused_as(&n.put_in(&s, &ben, "removed", &blobs[3]).await, gone(Why::Removed));
    // Two more files: the deleted one goes first, then the oldest.
    for post in ["new", "newer"] {
        assert_eq!(n.put_in(&s, &ben, post, &blob_of_plain(2 * MIB, post.len() as u8)).await.status, 201);
    }
    refused_as(&n.read(&s, "old", &blobs[0]).await, gone(Why::Evicted));
    refused_as(&n.read(&s, "deleted", &blobs[1]).await, gone(Why::Deleted));
    let asked = [(&blobs[0], "old"), (&blobs[1], "deleted"), (&blobs[2], "removed"), (&blobs[3], "never")];
    let why = [Held::Gone(Why::Evicted), Held::Gone(Why::Deleted), Held::Gone(Why::Removed), Held::Unknown];
    assert_eq!(n.have(&s, &anna, &asked).await, why);
    assert_eq!(n.have(&s, &ben, &asked[..2]).await, [Held::Unknown, Held::Unknown], "his own were never there");
    refused_as(&n.mark(&s, &anna, "old", &blobs[0]).await, gone(Why::Evicted));
    // What its author deleted comes back for nobody of hers; an evicted one may.
    refused_as(&n.put_in(&s, &second, "deleted", &blobs[1]).await, gone(Why::Deleted));
    assert_eq!(n.put_in(&s, &anna, "old", &blobs[0]).await.status, 201);
    assert_eq!(n.have(&s, &anna, &asked[..1]).await, [Held::Here]);
    n.whole().await;
    // The box remembers for 90 days.
    n.set_now(T0 + (GONE_DAYS + 1) * DAY);
    crate::servers::tidy(&n.node).await.unwrap();
    refused_as(&n.read(&s, "deleted", &blobs[1]).await, NOT_FOUND);
    n.stop().await;
}

/// The box owner's app marks what a signed deletion covers, whoever stored it; then he can
/// clear it. A member cannot do either for him.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_box_owner_marks_for_an_author_and_clears() {
    let n = box_of("ownermark", 60 * MIB).await;
    let s = Server::new(1);
    assert_eq!(n.give(&s, 30 * MIB).await.status, 201);
    let (a, b) = (blob_of_plain(MIB, 120), blob_of_plain(MIB, 121));
    for who in [person(1), person(2)] {
        assert_eq!(n.put_in(&s, &who, "p", &a).await.status, 201);
    }
    assert_eq!(n.put_in(&s, &person(1), "q", &b).await.status, 201);
    let clear = format!("/s/{}/clear", s.h());
    assert_eq!(Freed::read(&n.owner("POST", &clear).await.body).unwrap(), Freed { bytes: 0, files: 0 });
    let mark = format!("/b/{}/mark?{}", a.id, s.place("p").query().unwrap());
    read_marked(&n.owner("POST", &mark).await.body).unwrap();
    refused_as(&n.read(&s, "p", &a).await, gone(Why::Deleted));
    // A removed device of his is nobody, and so is a stranger.
    let h = n.signed(&kp(199), &n.pass(&kp(199)), "POST", &mark, 0);
    assert_eq!(n.req("POST", &mark, &h, b"").await.error(), "not_counted");
    for bad in [format!("/b/{}/mark", a.id), format!("{mark}&k=1"), format!("/b/{}/mark?slot=00&s={}", a.id, s.h())] {
        refused_as(&n.owner("POST", &bad).await, Refused::BadBody);
    }
    let r = n.owner("POST", &clear).await;
    assert_eq!(Freed::read(&r.body).unwrap(), Freed { bytes: cost(&a) + UPLOADER_COST, files: 2 });
    assert_eq!(n.state(&s, None).await.used, cost(&b));
    assert!(!n.node.store.lock().unwrap().blob_path(&id_of(&a)).exists());
    refused_as(&n.read(&s, "p", &a).await, gone(Why::Deleted));
    assert_eq!(n.read(&s, "q", &b).await.status, 200);
    n.whole().await;
    n.stop().await;
}

/// Two people under one slot and blob: the one cannot take the other's file down, nor keep it
/// away by deleting his own first.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_stranger_to_a_post_cannot_close_its_place() {
    let n = box_of("closeplace", 60 * MIB).await;
    let s = Server::new(1);
    assert_eq!(n.give(&s, 30 * MIB).await.status, 201);
    let (author, troll, b) = (person(1), person(2), blob_of_plain(MIB, 130));
    assert_eq!(n.put_in(&s, &troll, "p", &b).await.status, 201);
    read_marked(&n.mark(&s, &troll, "p", &b).await.body).unwrap();
    refused_as(&n.read(&s, "p", &b).await, gone(Why::Deleted));
    assert_eq!(n.have(&s, &author, &[(&b, "p")]).await, [Held::Unknown], "to the author it was never there, so he sends it");
    assert_eq!(n.put_in(&s, &author, "p", &b).await.status, 201);
    assert!(n.read(&s, "p", &b).await.body == b.body);
    read_marked(&n.mark(&s, &troll, "p", &b).await.body).unwrap();
    assert_eq!(n.read(&s, "p", &b).await.status, 200);
    n.whole().await;
    n.stop().await;
}

/// The post was deleted while its file was on the way: the upload ends with it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_mark_ends_the_upload_that_still_runs() {
    let n = box_of("markrun", 100 * MIB).await;
    let s = Server::new(1);
    assert_eq!(n.give(&s, 50 * MIB).await.status, 201);
    let (b, me) = (blob_of_plain(MIB, 140), person(1));
    let up = n.start_in(&s, &me, "p", &b).await;
    assert_eq!(n.member(&s, &me, "PUT", &format!("/m/{}/{up}/0", b.id), &b.body).await.status, 200);
    refused_as(&n.mark(&s, &person(2), "p", &b).await, NOT_FOUND);
    read_marked(&n.mark(&s, &me, "p", &b).await.body).unwrap();
    assert_eq!(n.member(&s, &me, "POST", &format!("/m/{}/{up}/done", b.id), b"").await.status, 404);
    refused_as(&n.read(&s, "p", &b).await, gone(Why::Deleted));
    refused_as(&n.put_in(&s, &me, "p", &b).await, gone(Why::Deleted));
    // Removed by staff while it runs: whole, and refused at the end, with its space back.
    let c = blob_of_plain(MIB, 141);
    let up = n.start_in(&s, &me, "q", &c).await;
    assert_eq!(n.member(&s, &me, "PUT", &format!("/m/{}/{up}/0", c.id), &c.body).await.status, 200);
    let (key, slot) = (s.key(), s.place("q").slot);
    db(&n.node, move |st| {
        st.raw().execute("INSERT INTO marks(scope, slot, at) VALUES(?1, ?2, 1)", rusqlite::params![key.as_slice(), slot.as_slice()]).unwrap();
    })
    .await;
    refused_as(&n.member(&s, &me, "POST", &format!("/m/{}/{up}/done", c.id), b"").await, gone(Why::Removed));
    assert_eq!(n.state(&s, None).await.used, 0);
    n.whole().await;
    let left = db(&n.node, |s| s.raw().query_row("SELECT COUNT(*) FROM reservations", [], |r| r.get::<_, i64>(0)).unwrap());
    assert_eq!(left.await, 0);
    n.stop().await;
}

/// The place went while the upload was on its way, in each moment of it: nobody hears that it
/// began or ended, nothing is stored in the scope that came after, and no file stays behind.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_upload_whose_place_went_is_told_so() {
    let n = box_of("placewent", 200 * MIB).await;
    let (s, me, b) = (Server::new(1), person(1), blob_of_plain(20 * MIB, 142));
    assert_eq!(n.give(&s, 100 * MIB).await.status, 201);
    let scope = format!("/s/{}", s.h());
    let uploads = || n.node.store.lock().unwrap().raw().query_row("SELECT COUNT(*) FROM reservations", [], |r| r.get::<_, i64>(0)).unwrap();
    let temps = || std::fs::read_dir(n.node.root.join("tmp")).unwrap().count();
    let start = |post: &str| format!("POST /m/{}?{}", b.id, UploadTo::Server(s.place(post)).query(Some(b.body.len() as u64)).unwrap());

    // While the index comes: the post is deleted, the scope goes, the scope goes and comes back.
    let sock = begin(&n, &s, &me, &start("p"), &b, &b.index, 40).await;
    until("the upload is there", || uploads() == 1).await;
    read_marked(&n.mark(&s, &me, "p", &b).await.body).unwrap();
    refused_as(&end(sock, &b.index[40..]).await, gone(Why::Deleted));
    assert_eq!((uploads(), temps()), (0, 0));
    for again in [false, true] {
        let sock = begin(&n, &s, &me, &start("q"), &b, &b.index, 40).await;
        until("the upload is there", || uploads() == 1).await;
        assert_eq!(n.owner("DELETE", &scope).await.status, 200);
        if again {
            assert_eq!(n.give(&s, 100 * MIB).await.status, 201);
        }
        let r = end(sock, &b.index[40..]).await;
        if again {
            assert_eq!((r.status, r.error().as_str()), (404, "no_upload"));
        } else {
            refused_as(&r, NOT_FOUND);
            assert_eq!(n.give(&s, 100 * MIB).await.status, 201);
        }
        assert_eq!((uploads(), temps()), (0, 0));
    }

    // While a part comes, and while a whole file does.
    let up = n.start_in(&s, &me, "q", &b).await;
    let part = &b.body[..PART_SIZE as usize];
    let sock = begin(&n, &s, &me, &format!("PUT /m/{}/{up}/0", b.id), &b, part, 2 * CHUNK_CT as usize).await;
    until("a chunk arrives", || !n.node.arriving.lock().unwrap().is_empty()).await;
    assert_eq!(n.owner("DELETE", &scope).await.status, 200);
    assert_eq!(n.give(&s, 100 * MIB).await.status, 201);
    let r = end(sock, &part[2 * CHUNK_CT as usize..]).await;
    assert_eq!((r.status, r.error().as_str()), (410, "upload_expired"));
    let r = n.member(&s, &me, "POST", &format!("/m/{}/{up}/done", b.id), b"").await;
    assert_eq!((r.status, r.error().as_str()), (404, "no_upload"));
    let small = blob_of_plain(2 * MIB, 143);
    let line = format!("PUT /b/{}?{}", small.id, s.place("q").query().unwrap());
    let sock = begin(&n, &s, &me, &line, &small, &small.body, MIB as usize).await;
    until("the upload is there", || uploads() == 1).await;
    assert_eq!(n.owner("DELETE", &scope).await.status, 200);
    assert_eq!(n.give(&s, 100 * MIB).await.status, 201);
    let r = end(sock, &small.body[MIB as usize..]).await;
    assert_eq!((r.status, r.error().as_str()), (404, "no_upload"));
    refused_as(&n.read(&s, "q", &small).await, NOT_FOUND);
    assert_eq!((uploads(), temps(), n.state(&s, None).await.used), (0, 0, 0));
    n.whole().await;
    n.stop().await;
}

/// A scope with a date lets go what is older, and tells it as made room for.
#[test]
fn a_scope_keeps_files_for_the_days_it_was_given() {
    let mut s = store_of("keepdays", 10_000, &[(2, 1_000)]);
    s.put_scope(&[1; 32], &ScopeRow { keep_days: 30, ..scope_row(5_000) }).unwrap();
    for (scope, n, at) in [(1, 1, T0), (1, 2, T0 + 5 * DAY), (2, 3, T0)] {
        store_for(&mut s, n, n, 200, &seat(scope, n as u8, 1), at).unwrap();
    }
    while s.tidy_step(T0 + 30 * DAY).unwrap() {}
    assert_eq!(of_scope(&s, 1).len(), 2, "its last day is still its own");
    while s.tidy_step(T0 + 30 * DAY + 1).unwrap() {}
    assert_eq!(s.at_place(&[1; 32], &[1; 16], &bid(1), None).unwrap(), At::Evicted);
    assert_eq!((of_scope(&s, 1).len(), of_scope(&s, 2).len()), (1, 1));
    s.assert_whole();
}

// ------------------------------------------------------------------ a person's day, a pass's end

/// The day belongs to the person, whatever device he takes, in each server apart; the owner's
/// own days know nothing of it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_persons_day_is_his_and_one_servers() {
    let mut cfg = config("memberday");
    cfg.quota_bytes = 100 * MIB;
    let shares = Shares { backup_bytes: Some(0), member_bytes: 5 * MIB, member_files: 3 };
    let n = open(cfg, shares, &TestServers::default(), true).await;
    let (one, two) = (Server::new(1), Server::new(2));
    for s in [&one, &two] {
        assert_eq!(n.give(s, 40 * MIB).await.status, 201);
    }
    let (phone, pc) = ((kp(81), kp(101)), (kp(81), kp(102)));
    let b = |i: u8| blob_of_plain(2 * MIB, 150 + i);
    assert_eq!(n.put_in(&one, &phone, "a", &b(0)).await.status, 201);
    assert_eq!(n.put_in(&one, &pc, "b", &b(1)).await.status, 201);
    refused_as(&n.put_in(&one, &pc, "c", &b(2)).await, Refused::DailyBytes);
    assert_eq!(n.put_in(&one, &person(2), "c", &b(2)).await.status, 201);
    assert_eq!(n.put_in(&two, &pc, "c", &b(2)).await.status, 201);
    // Files are counted too, one for each, held already or not, whatever requests it took.
    let tiny = |i: u8| blob_of_plain(100, 160 + i);
    assert_eq!(n.put_in(&one, &phone, "d", &tiny(0)).await.status, 201);
    refused_as(&n.put_in(&one, &phone, "e", &tiny(1)).await, Refused::DailyWrites);
    refused_as(&n.put_in(&one, &phone, "e", &tiny(0)).await, Refused::DailyWrites);
    assert_eq!(n.have(&one, &phone, &[(&tiny(0), "d")]).await, [Held::Here], "asking is no file");
    let used: i64 = db(&n.node, |s| {
        s.raw().query_row("SELECT COUNT(*) FROM usage WHERE key LIKE 'd:%' OR key LIKE 's:%' OR key LIKE 'l:%'", [], |r| r.get(0)).unwrap()
    })
    .await;
    assert_eq!(used, 3, "the device, lineage and scope of the two gifts");
    n.set_now(T0 + DAY);
    assert_eq!(n.put_in(&one, &phone, "e", &tiny(1)).await.status, 201);
    n.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_scopes_file_limit_is_its_own() {
    let n = box_of("maxfile", 100 * MIB).await;
    let s = Server::new(1);
    assert_eq!(n.give_with(&s, 40 * MIB, 2 * MIB, 0).await.status, 201);
    assert_eq!(n.put_in(&s, &person(1), "a", &blob_of_plain(2 * MIB, 170)).await.status, 201);
    let over = blob_of_plain(2 * MIB + 1, 171);
    refused_as(&n.put_in(&s, &person(1), "b", &over).await, Refused::FileLimit);
    let path = format!("/m/{}?{}", over.id, UploadTo::Server(s.place("b")).query(Some(over.body.len() as u64)).unwrap());
    refused_as(&n.member(&s, &person(1), "POST", &path, &over.index).await, Refused::FileLimit);
    assert_eq!(n.put(&device(1), &over).await.status, 201, "the owner's own space has the box's limit");
    n.stop().await;
}

/// The operator's limit is for every file on the box, whoever sends it and whatever its server
/// allows: `/status` tells it, and the owner's app has to list no larger one.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_boxs_file_limit_holds_in_every_server() {
    let mut cfg = config("boxlimit");
    (cfg.quota_bytes, cfg.max_file_bytes) = (100 * MIB, Some(2 * MIB));
    let n = open(cfg, Shares::default(), &TestServers::default(), true).await;
    assert_eq!(n.status().await["max_file_bytes"], 2 * MIB);
    let (fits, over) = (blob_of_plain(2 * MIB, 172), blob_of_plain(2 * MIB + 1, 173));
    for (s, max_file) in [(Server::new(1), 0), (Server::new(2), 9 * MIB)] {
        assert_eq!(n.give_with(&s, 40 * MIB, max_file, 0).await.status, 201);
        assert_eq!(n.put_in(&s, &person(1), "a", &fits).await.status, 201);
        refused_as(&n.put_in(&s, &person(1), "b", &over).await, Refused::FileLimit);
        let path = format!("/m/{}?{}", over.id, UploadTo::Server(s.place("b")).query(Some(over.body.len() as u64)).unwrap());
        refused_as(&n.member(&s, &person(1), "POST", &path, &over.index).await, Refused::FileLimit);
    }
    n.stop().await;
}

// ------------------------------------------------------------------ what the app counts on

/// What has no body binds none, as the app sends it, or the empty one, and no other. The
/// routes of the box's owner and his mark take the pass of his own space, and what is done
/// answers 200 or 201.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_request_without_a_body_binds_none_or_the_empty_one() {
    let n = box_of("nobody", 100 * MIB).await;
    let (s, me, dev, b) = (Server::new(1), person(1), device(1), blob_of_plain(MIB, 210));
    let member = async |method: &str, path: &str, bound: Option<&[u8]>| {
        let h = n.signed2(&me.1, &s.pass(&me.0, &me.1, T0), method, path, 0, bound);
        n.req(method, path, &h, b"").await
    };
    let owner = async |method: &str, path: &str, bound: Option<&[u8]>| {
        let hash = bound.map(|b| <[u8; 32]>::from(Sha256::digest(b)));
        let h = n.signed_full(&dev, &n.pass(&dev), method, path, 0, hash, T0 as i64, &TestNode::nonce());
        n.req(method, path, &h, b"").await
    };
    let (scope, clear) = (format!("/s/{}", s.h()), format!("/s/{}/clear", s.h()));
    let mark = format!("/b/{}/mark?{}", b.id, s.place("p").query().unwrap());
    let state = format!("/s/{}/state?c={}", s.h(), "00".repeat(16));
    for bound in [None, Some(&b""[..])] {
        assert_eq!(n.give(&s, 50 * MIB).await.status, 201);
        assert_eq!(n.give(&s, 50 * MIB).await.status, 200, "the same again");
        let other = Some(&b"x"[..]);
        let up = n.start_in(&s, &me, "p", &b).await;
        assert_eq!(n.member(&s, &me, "PUT", &format!("/m/{}/{up}/0", b.id), &b.body).await.status, 200);
        let done = format!("/m/{}/{up}/done", b.id);
        refused_as(&member("POST", &done, other).await, Refused::BodyHash);
        assert_eq!(member("POST", &done, bound).await.status, 201);
        let up = n.start_in(&s, &me, "q", &b).await;
        let abort = format!("/m/{}/{up}", b.id);
        refused_as(&member("DELETE", &abort, other).await, Refused::BodyHash);
        assert_eq!(member("DELETE", &abort, bound).await.status, 200);
        assert_eq!(member("GET", &state, bound).await.status, 200);
        refused_as(&member("POST", &mark, other).await, Refused::BodyHash);
        assert_eq!(n.read(&s, "p", &b).await.status, 200, "and nothing was marked");
        for r in [member("POST", &mark, bound).await, owner("POST", &mark, bound).await] {
            assert_eq!((r.status, String::from_utf8(r.body).unwrap()), (200, marked_answer()));
        }
        refused_as(&owner("POST", &clear, other).await, Refused::BodyHash);
        let r = owner("POST", &clear, bound).await;
        assert_eq!((r.status, Freed::read(&r.body).unwrap().files), (200, 1));
        refused_as(&owner("DELETE", &scope, other).await, Refused::BodyHash);
        assert_eq!(owner("DELETE", &scope, bound).await.status, 200);
    }
    // And a body where none belongs is refused, whatever it binds.
    assert_eq!(n.give(&s, 50 * MIB).await.status, 201);
    for (method, path) in [("POST", &clear), ("DELETE", &scope), ("POST", &mark)] {
        let h = n.signed_body(&dev, &n.pass(&dev), method, path, b"{}");
        refused_as(&n.req(method, path, &h, b"{}").await, Refused::BadBody);
    }
    n.stop().await;
}

/// An upload for a place has the statuses and the words of one of the owner's own, where it
/// goes wrong too: the app reads both with the same code.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_upload_for_a_place_speaks_the_words_of_phase_1() {
    let n = box_of("words", 200 * MIB).await;
    let s = Server::new(1);
    assert_eq!(n.give(&s, 150 * MIB).await.status, 201);
    let (me, ben) = (person(1), person(2));
    let (b, small) = (blob_of_plain(20 * MIB, 230), blob_of_plain(MIB, 231));
    let said = |r: &Resp| (r.status, r.error());
    let word = |status: u16, w: &str| (status, w.to_string());
    let single = format!("/b/{}?{}", b.id, s.place("p").query().unwrap());
    let long = [("Content-Length".to_string(), (crate::http::SINGLE_PUT_MAX + 1).to_string())];
    assert_eq!(said(&raw(n.addr, "PUT", &single, &long, b"", false).await), word(413, "use_multipart"));
    let up = n.start_in(&s, &me, "p", &b).await;
    let (at, parts) = (format!("/m/{}/{up}", b.id), b.body.chunks(PART_SIZE as usize).collect::<Vec<_>>());
    let r = n.member(&s, &me, "POST", &format!("{at}/done"), b"").await;
    assert_eq!((said(&r), r.json()["missing"].clone()), (word(409, "parts_missing"), serde_json::json!([0, 1])));
    let r = n.member(&s, &me, "PUT", &format!("{at}/0"), parts[0]).await;
    assert_eq!((r.status, r.json()["received"].as_u64()), (200, Some(1)));
    for (method, last, body) in [("PUT", "0", parts[0]), ("POST", "done", &b""[..])] {
        let nobodys = format!("/m/{}/{}/{last}", b.id, "00".repeat(16));
        assert_eq!(said(&n.member(&s, &me, method, &nobodys, body).await), word(404, "no_upload"));
    }
    // Given up while a part is on its way.
    let sock = begin(&n, &s, &me, &format!("PUT {at}/1"), &b, parts[1], 2 * CHUNK_CT as usize).await;
    until("a chunk arrives", || !n.node.arriving.lock().unwrap().is_empty()).await;
    let r = n.member(&s, &me, "DELETE", &at, b"").await;
    assert_eq!((r.status, r.json()["aborted"].as_bool()), (200, Some(true)));
    assert_eq!(said(&end(sock, &parts[1][2 * CHUNK_CT as usize..]).await), word(410, "upload_expired"));
    assert_eq!(said(&n.member(&s, &me, "DELETE", &at, b"").await), word(404, "no_upload"));
    // The bytes the box had already leave it while they come again for another place.
    assert_eq!(n.put_in(&s, &ben, "q", &small).await.status, 201);
    let path = format!("PUT /b/{}?{}", small.id, s.place("p").query().unwrap());
    let sock = begin(&n, &s, &me, &path, &small, &small.body, 1_000).await;
    until("the body has its slot", || n.node.device_bodies.lock().unwrap().values().sum::<u32>() == 1).await;
    read_marked(&n.mark(&s, &ben, "q", &small).await.body).unwrap();
    assert_eq!(Freed::read(&n.owner("POST", &format!("/s/{}/clear", s.h())).await.body).unwrap().files, 1);
    assert_eq!(said(&end(sock, &small.body[1_000..]).await), word(409, "gone"));
    assert_eq!(n.put_in(&s, &me, "p", &small).await.status, 201, "a new one");
    assert_eq!(n.put_in(&s, &me, "p", &small).await.status, 200, "one that is there");
    n.whole().await;
    n.stop().await;
}

/// The authority is asked again when the bytes are there, in both kinds of upload.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_pass_that_ends_while_the_body_comes_stores_nothing() {
    let servers = TestServers::default();
    let n = open(config("passends"), Shares { backup_bytes: Some(0), ..Shares::default() }, &servers, true).await;
    let s = Server::new(1);
    assert_eq!(n.give(&s, 30 * MIB).await.status, 201);
    let (b, held, me) = (blob_of_plain(2 * MIB, 180), blob_of_plain(2 * MIB, 181), person(1));
    assert_eq!(n.put_in(&s, &person(2), "h", &held).await.status, 201);
    let up = n.start_in(&s, &me, "m", &b).await;
    let bodies = [
        (format!("/b/{}?{}", b.id, s.place("p").query().unwrap()), &b),
        (format!("/b/{}?{}", held.id, s.place("p").query().unwrap()), &held),
        (format!("/m/{}/{up}/0", b.id), &b),
    ];
    let mut open_bodies = Vec::new();
    for (path, b) in &bodies {
        let mut h = n.signed2(&me.1, &s.pass(&me.0, &me.1, T0), "PUT", path, b.body.len() as u64, None);
        h.push(("Hbp-Index".into(), b.index_b64()));
        let mut text = format!("PUT {path} HTTP/1.1\r\nHost: x\r\nConnection: close\r\nContent-Length: {}\r\n", b.body.len());
        h.iter().for_each(|(k, v)| text.push_str(&format!("{k}: {v}\r\n")));
        let mut sock = tokio::net::TcpStream::connect(n.addr).await.unwrap();
        sock.write_all(format!("{text}\r\n").as_bytes()).await.unwrap();
        sock.write_all(&b.body[..MIB as usize]).await.unwrap();
        open_bodies.push(sock);
    }
    // Each has passed its first judgement: it holds its slot.
    for _ in 0..500 {
        if n.node.device_bodies.lock().unwrap().values().sum::<u32>() == 3 {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
    servers.end_every_pass(&s.scope);
    for (mut sock, (path, b)) in open_bodies.into_iter().zip(&bodies) {
        sock.write_all(&b.body[MIB as usize..]).await.unwrap();
        let mut buf = Vec::new();
        sock.read_to_end(&mut buf).await.unwrap();
        let r = parse_response(&buf, false);
        refused_as(&r, Refused::UnknownLock);
        assert!(!path.is_empty());
    }
    refused_as(&n.read(&s, "p", &b).await, NOT_FOUND);
    refused_as(&n.read(&s, "p", &held).await, NOT_FOUND);
    refused_as(&n.read(&s, "m", &b).await, Refused::Absent(Absent::Uploading { have: 0, size: b.body.len() as u64 }));
    n.whole().await;
    n.stop().await;
}

/// A request counts once, and a person has so many a day, whatever he asks.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_members_request_counts_once_and_for_his_day() {
    let n = box_of("requests", 60 * MIB).await;
    let (s, me) = (Server::new(1), person(1));
    assert_eq!(n.give(&s, 30 * MIB).await.status, 201);
    let path = format!("/s/{}/state?c={}", s.h(), "00".repeat(16));
    let h = n.signed2(&me.1, &s.pass(&me.0, &me.1, T0), "GET", &path, 0, None);
    assert_eq!(n.req("GET", &path, &h, b"").await.status, 200);
    refused_as(&n.req("GET", &path, &h, b"").await, Refused::BadSignature);
    let key = format!("q:{}:{}", s.h(), hex::encode(s.who(&me.0)));
    let changed = db(&n.node, move |s| s.raw().execute("UPDATE usage SET writes = 20000 WHERE key = ?1 AND writes = 1", [key]).unwrap());
    assert_eq!(changed.await, 1, "the one that was no copy");
    let second = (kp(81), kp(150));
    for who in [&me, &second] {
        refused_as(&n.member(&s, who, "GET", &path, b"").await, Refused::DailyWrites);
    }
    assert_eq!(n.member(&s, &person(2), "GET", &path, b"").await.status, 200);
    n.set_now(T0 + DAY);
    assert_eq!(n.member(&s, &me, "GET", &path, b"").await.status, 200);
    n.stop().await;
}

/// Eight bodies at once are a person's, whatever devices he takes, and the small questions of
/// members wait in a line of their own.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_persons_bodies_are_bounded_over_his_devices() {
    let n = box_of("bodiesatonce", 100 * MIB).await;
    let s = Server::new(1);
    assert_eq!(n.give(&s, 50 * MIB).await.status, 201);
    let mine = |device: u8| (kp(81), kp(device));
    let mut open_bodies = Vec::new();
    for i in 0..8u8 {
        let b = blob_of_plain(MIB, 240 + i);
        let line = format!("PUT /b/{}?{}", b.id, s.place("p").query().unwrap());
        open_bodies.push(begin(&n, &s, &mine(101 + i / 4), &line, &b, &b.body, 10).await);
    }
    until("eight bodies are open", || n.node.device_bodies.lock().unwrap().values().sum::<u32>() == 8).await;
    let b = blob_of_plain(100, 239);
    refused_as(&n.put_in(&s, &mine(103), "q", &b).await, Refused::TooManyUploads);
    assert_eq!(n.put_in(&s, &person(2), "q", &b).await.status, 201);
    drop(open_bodies);

    let all = n.node.member_slots.clone().acquire_many_owned(crate::MEMBER_SLOTS as u32).await.unwrap();
    let (path, body) = (format!("/s/{}/have", s.h()), Have::Blobs(vec![([1; 32], [2; 16])]).encode().unwrap());
    let ben = person(2);
    let h = n.signed2(&ben.1, &s.pass(&ben.0, &ben.1, T0), "POST", &path, body.len() as u64, Some(body.as_bytes()));
    let r = n.req("POST", &path, &h, body.as_bytes()).await;
    refused_as(&r, Refused::Busy { retry_s: BUSY_S });
    assert_eq!(r.h("retry-after"), Some(BUSY_S.to_string().as_str()));
    assert_eq!(n.put_in(&s, &ben, "r", &b).await.status, 201, "a file needs none of these");
    drop(all);
    assert_eq!(n.have(&s, &ben, &[(&b, "q")]).await, [Held::Here]);
    n.stop().await;
}

/// That a place is closed is said before the body comes, where the box has the bytes too.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_closed_place_is_told_before_the_body_comes() {
    let n = box_of("earlyword", 60 * MIB).await;
    let (s, me, b) = (Server::new(1), person(1), blob_of_plain(MIB, 238));
    assert_eq!(n.give(&s, 30 * MIB).await.status, 201);
    for (who, post) in [(&me, "p"), (&person(2), "q")] {
        assert_eq!(n.put_in(&s, who, post, &b).await.status, 201);
    }
    read_marked(&n.mark(&s, &me, "p", &b).await.body).unwrap();
    let line = format!("PUT /b/{}?{}", b.id, s.place("p").query().unwrap());
    let sock = begin(&n, &s, &me, &line, &b, &b.body, 0).await;
    refused_as(&end(sock, b"").await, gone(Why::Deleted));
    n.stop().await;
}

/// An app that comes back with an old pass asks for a new one; the house it stands in is not
/// shut out for it. Strangers' junk still is.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_old_pass_does_not_block_its_address() {
    let mut cfg = config("oldpass");
    cfg.conns_per_ip = Some(64);
    let n = open(cfg, Shares { backup_bytes: Some(0), ..Shares::default() }, &TestServers::default(), true).await;
    let (s, me, b) = (Server::new(1), person(1), blob_of_plain(100, 190));
    assert_eq!(n.give(&s, 30 * MIB).await.status, 201);
    let mut iat = T0 as i64 - 91 * 86_400;
    let path = format!("/b/{}/mark?{}", b.id, s.place("p").query().unwrap());
    for _ in 0..40 {
        iat += 1;
        let old = Pass2::mint(&s.change, 7, &s.scope, s.who(&me.0), &me.1.peer_id(), Class::Member, iat, iat, iat + 90 * 86_400).unwrap();
        refused_as(&n.req("POST", &path, &n.signed2(&me.1, &old, "POST", &path, 0, None), b"").await, Refused::PassExpired);
    }
    let strange = Pass2 { ln: 8, ..s.pass(&me.0, &me.1, T0) };
    refused_as(&n.req("POST", &path, &n.signed2(&me.1, &strange, "POST", &path, 0, None), b"").await, Refused::UnknownLock);
    assert_eq!(n.put_in(&s, &me, "p", &b).await.status, 201);
    // Signed by another device than the pass names.
    for i in 0..33 {
        let h = n.signed2(&kp(250), &s.pass(&me.0, &me.1, T0), "POST", &path, 0, None);
        let want = if i < 32 { Refused::BadSignature } else { Refused::TooManyRefused };
        refused_as(&n.req("POST", &path, &h, b"").await, want);
    }
    n.stop().await;
}

// ------------------------------------------------------------------ bodies, and what is not there yet

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn bodies_about_servers_are_bound_and_bounded() {
    let n = box_of("bodies", 100 * MIB).await;
    let (s, me) = (Server::new(1), person(1));
    let path = format!("/s/{}", s.h());
    let good = n.scope_body(&s, MIB, 0, 0);
    let owner = async |body: &[u8], signed: &[u8]| {
        let h = n.signed_body(&device(1), &n.pass(&device(1)), "PUT", &path, signed);
        n.req("PUT", &path, &h, body).await
    };
    let other = n.scope_body(&s, 2 * MIB, 0, 0);
    assert_eq!(good.len(), other.len());
    refused_as(&owner(&good, &other).await, Refused::BodyHash);
    let unbound = n.signed(&device(1), &n.pass(&device(1)), "PUT", &path, good.len() as u64);
    refused_as(&n.req("PUT", &path, &unbound, &good).await, Refused::BodyHash);
    let of_another = n.scope_body(&Server::new(2), MIB, 0, 0);
    for bad in [&b"{}"[..], b"junk", &of_another, &good[..good.len() - 1]] {
        refused_as(&owner(bad, bad).await, Refused::BadBody);
    }
    let no_key = serde_json::to_string(&serde_json::from_slice::<serde_json::Value>(&good).unwrap()).unwrap().replace("\"n\":7", "\"m\":7");
    refused_as(&owner(no_key.as_bytes(), no_key.as_bytes()).await, Refused::BadLinks);
    let h = n.signed_body(&me.1, &n.pass(&me.1), "PUT", &path, &good);
    assert_eq!(n.req("PUT", &path, &h, &good).await.error(), "not_counted", "nobody but the box's owner gives its space");
    assert_eq!(db(&n.node, { let k = s.key(); move |s| s.scope(&k).unwrap() }).await, None);
    assert_eq!(owner(&good, &good).await.status, 201);

    let have = format!("/s/{}/have", s.h());
    let ask = Have::Blobs(vec![([1; 32], [2; 16])]).encode().unwrap();
    let member = async |body: &[u8], signed: &[u8]| {
        let h = n.signed2(&me.1, &s.pass(&me.0, &me.1, T0), "POST", &have, body.len() as u64, Some(signed));
        n.req("POST", &have, &h, body).await
    };
    let twist = ask.replace("0101", "0102");
    refused_as(&member(twist.as_bytes(), ask.as_bytes()).await, Refused::BodyHash);
    refused_as(&member(b"{\"blobs\":[]}", b"{\"blobs\":[]}").await, Refused::BadBody);
    let orders = Have::Orders(vec![[1; 32]]).encode().unwrap();
    assert_eq!(member(orders.as_bytes(), orders.as_bytes()).await.status, 501);
    let r = member(ask.as_bytes(), ask.as_bytes()).await;
    assert_eq!(HaveSaid::read(&r.body, &Have::Blobs(vec![([1; 32], [2; 16])])), Ok(HaveSaid::Blobs(vec![Held::Unknown])));
    assert!(ScopeMark::parse(r.h("hbp-scope").unwrap()).is_some_and(|m| m.ln == 7));
    let too_long = vec![b' '; 64 * 1024 + 1];
    refused_as(&member(&too_long, &too_long).await, Refused::BodyTooLarge);
    for (method, path) in [("POST", "lock"), ("POST", "orders"), ("GET", "orders?after=0")] {
        let r = n.req(method, &format!("/s/{}/{path}", s.h()), &[], b"{}").await;
        assert_eq!((r.status, Refused::read(r.status, None, &r.body)), (501, Some(Refused::Other(501))), "{method} {path}");
    }
    // A state needs its question, and nobody gets the inside without a pass.
    for q in ["", "?c=00", &format!("?c={}&x=1", "00".repeat(16))] {
        refused_as(&n.get(&format!("/s/{}/state{q}", s.h()), &[]).await, Refused::BadBody);
    }
    let q = format!("/s/{}/state?c={}", s.h(), "00".repeat(16));
    let h = n.signed2(&kp(250), &s.pass(&me.0, &me.1, T0), "GET", &q, 0, None);
    refused_as(&n.req("GET", &q, &h, b"").await, Refused::BadSignature);
    assert_eq!(n.state(&s, Some(&me)).await.owner, s.who(&master()));
    n.stop().await;
}

/// The node every program makes takes no servers, whatever is asked of it and by whom, and
/// this build is no exception: the double has to be asked for by its name.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_node_without_an_authority_refuses_every_server() {
    let n = TestNode::start(config("noservers")).await;
    let (s, me, b) = (Server::new(1), person(1), blob_of_plain(100, 200));
    assert!(n.node.servers.is_none());
    assert_eq!(n.status().await["features"], serde_json::json!([]));
    let (h, place) = (s.h().to_string(), s.place("p"));
    let mut seen = vec![n.give(&s, MIB).await, n.put_in(&s, &me, "p", &b).await, n.mark(&s, &me, "p", &b).await, n.read(&s, "p", &b).await];
    let mark = format!("/b/{}/mark?{}", b.id, place.query().unwrap());
    seen.push(n.owner("POST", &mark).await);
    seen.push(n.owner("DELETE", &format!("/s/{h}")).await);
    for (method, path) in [("POST", format!("/s/{h}/clear")), ("POST", format!("/s/{h}/have")), ("GET", format!("/s/{h}/state?c={}", "00".repeat(16)))] {
        seen.push(n.member(&s, &me, method, &path, b"").await);
    }
    let start = format!("/m/{}?{}", b.id, UploadTo::Server(place).query(Some(b.body.len() as u64)).unwrap());
    seen.push(n.member(&s, &me, "POST", &start, &b.index).await);
    seen.push(n.member(&s, &me, "PUT", &format!("/m/{}/{}/0", b.id, "00".repeat(16)), &b.body).await);
    for r in seen {
        refused_as(&r, Refused::Other(501));
    }
    let rows = db(&n.node, |s| s.raw().query_row("SELECT (SELECT COUNT(*) FROM scopes) + (SELECT COUNT(*) FROM holders)", [], |r| r.get::<_, i64>(0)).unwrap());
    assert_eq!(rows.await, 0);
    n.stop().await;
}

/// Nothing a request about a server does may take longer the more the box holds.
#[test]
fn a_request_about_a_server_costs_no_more_on_a_full_box() {
    let cost = |blobs: u64| {
        let mut s = store_of("servercost", blobs * 400 + 10_000, &[(1, blobs * 100), (2, 1_000)]);
        {
            let tx = s.raw().unchecked_transaction().unwrap();
            for n in 0..blobs {
                let id = bid(n).0.to_vec();
                let at = (T0 + n) as i64;
                tx.execute("INSERT INTO blobs VALUES(?1, 36, 36, ?2, 0, 0, x'05')", rusqlite::params![id, at]).unwrap();
                tx.execute(
                    "INSERT INTO holders(blob, scope, slot, who, device, own, state, at, files) VALUES(?1, ?2, ?3, ?4, x'05', 1, 1, ?5, 36)",
                    rusqlite::params![id, vec![1u8; 32], id[..16].to_vec(), vec![(n % 7) as u8; 16], at],
                )
                .unwrap();
            }
            tx.commit().unwrap();
        }
        let steps = |s: &mut Store, f: &mut dyn FnMut(&mut Store)| {
            let n = Arc::new(AtomicU64::new(0));
            let c = n.clone();
            s.raw_mut()
                .progress_handler(
                    1,
                    Some(move || {
                        c.fetch_add(1, Ordering::Relaxed);
                        false
                    }),
                )
                .unwrap();
            f(s);
            s.raw_mut().progress_handler(0, None::<fn() -> bool>).unwrap();
            n.load(Ordering::Relaxed)
        };
        let (new, mid) = (1_000_000, blobs / 2);
        let slot = |n: u64| -> [u8; 16] { bid(n).0[..16].try_into().unwrap() };
        vec![
            ("an upload that evicts one", steps(&mut s, &mut |s| assert_eq!(store_for(s, new, new, 100, &seat(1, 9, 9), T0 + new), Ok(1)))),
            ("a read by its place", steps(&mut s, &mut |s| assert_eq!(s.at_place(&[1; 32], &slot(mid), &bid(mid), None).unwrap(), At::Here))),
            ("one that finds nothing", steps(&mut s, &mut |s| assert_eq!(s.at_place(&[2; 32], &slot(mid), &bid(mid), None).unwrap(), At::Nothing))),
            ("a mark", steps(&mut s, &mut |s| assert_eq!(s.mark_deleted(&[1; 32], &slot(mid), &bid(mid), None, T0).unwrap(), At::Deleted))),
            ("a clearing", steps(&mut s, &mut |s| assert_eq!(s.clear_step(&[1; 32], T0).unwrap().files, 1))),
            ("a state", steps(&mut s, &mut |s| assert!(s.scope_numbers(&[1; 32], 0, T0).unwrap().is_some()))),
            ("the owner's own upload", steps(&mut s, &mut |s| assert_eq!(store_for(s, new + 1, new + 1, 100, &Dest::Own, T0), Ok(0)))),
            ("what is free", steps(&mut s, &mut |s| assert!(s.free_for(None).unwrap() > 0))),
            ("a file in two places", steps(&mut s, &mut |s| {
                assert_eq!(s.join(&bid(mid + 1), &seat(2, 1, 1), &[1; 32], &[Budget { key: "f".into(), bytes: 999, writes: 9 }], T0), Ok(Join::Joined))
            })),
        ]
    };
    for ((what, few), (_, many)) in cost(20).into_iter().zip(cost(3_000)) {
        assert!(few > 0 && many <= few + few / 4, "{what}: {few} steps beside 20 files, {many} beside 3000");
    }
}
