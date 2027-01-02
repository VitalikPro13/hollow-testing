//! Server storage boxes, the app's HTTP client (`hbp_client::AtBox`), against a stand-in
//! box that answers by the formats of `pool_wire` and lies where a test makes it: other
//! people run the real ones. Runs on every platform; the real box joins with its own tests.

use std::net::IpAddr;
use std::sync::atomic::{AtomicBool, AtomicI64, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use base64::Engine;
use ed25519_dalek::SigningKey;
use sha2::{Digest, Sha256};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio_rustls::rustls;
use tokio_rustls::rustls::pki_types::pem::PemObject;

use super::blob::{self, BlobError, BlobIndex, CHUNK_CIPHER, CHUNK_PLAIN};
use super::box_allowed::Allowed;
use super::hbp_auth::{self, lower_hex, lp, HbpRequest};
use super::hbp_client::tests::{client, http, quick, tls, MapLookup, TlsMat};
use super::hbp_client::{
    AtBox, BlobMaterial, BoxNo, CipherSource, HbpClient, HbpError, Hint, Multipart, NoObserver, NodeTarget, ServerBox, Stored, UploadObserver, Verdict, Writer,
    HOME,
};
use super::node_offer::tests::{kp, now, Ident};
use super::node_offer::NodeAddr;
use super::pool_wire::{
    self, Carried, Class, Cursor, Freed, Have, HaveSaid, Held, Inside, NodeBody, Order, OrderBody, OrderHeld, OrderSaid, OrdersPage, Pass2, PassNo,
    Place, PutScope, Refused, ScopeMade, ScopeMark, ScopeState, ShowLock, Statement, StatementBody, UploadTo, Why,
};
use super::storage_nodes::{self, PassOf, Signer};
use crate::identity::native_identity::NativeKeypair;

const SERVER: &str = "5e1f5e1f5e1f5e1f5e1f5e1f5e1f5e1f5e1f5e1f";
const OTHER: &str = "0a1b0a1b0a1b0a1b0a1b0a1b0a1b0a1b0a1b0a1b";
const POST: &str = "m10a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a";
const LOCK: u64 = 8;
const UPLOAD: &str = "abababababababababababababababab";
/// When the space on the box was made.
const MADE: i64 = 1_796_544_000;

// ── a stand-in box ──────────────────────────────────────────────────────────

/// One request as it came, body and all.
#[derive(Clone)]
struct Got {
    method: String,
    path: String,
    query: String,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

impl Got {
    fn head(&self, name: &str) -> Option<&str> {
        let mut all = self.headers.iter().filter(|(k, _)| k == name);
        let first = all.next().map(|(_, v)| v.as_str());
        assert!(all.next().is_none(), "{name} came twice");
        first
    }

    /// Method, path and query in one text.
    fn line(&self) -> String {
        let q = if self.query.is_empty() { String::new() } else { format!("?{}", self.query) };
        format!("{} {}{q}", self.method, self.path)
    }
}

enum Out {
    Say(Vec<u8>),
    /// This head, then zeros for as long as somebody reads.
    Endless(Vec<u8>),
    /// This head, then one blank every 200 ms for as long as somebody reads.
    Drip(Vec<u8>),
    /// After so long, this.
    Late(Duration, Vec<u8>),
    /// This head, then so many blanks. Counts those that went out.
    Pour(Vec<u8>, usize, Arc<AtomicUsize>),
}

type Script = Arc<dyn Fn(&Got) -> Option<Out> + Send + Sync>;

/// What every stand-in knows: its key, its clock, the file it has and who it belongs to.
struct Honest {
    key: SigningKey,
    /// Seconds its clock runs ahead of ours.
    ahead: AtomicI64,
    /// The one who runs it, a master id.
    by: String,
    ct: Vec<u8>,
    index: Vec<u8>,
    status: serde_json::Value,
    letters: Vec<Order>,
}

fn scope() -> String {
    pool_wire::server_scope(SERVER).unwrap()
}

fn h() -> String {
    pool_wire::scope_hex(&scope()).unwrap().to_string()
}

fn mark_of(ln: u64) -> ScopeMark {
    ScopeMark { ln, link: [0xab; 8], orders: [0xcd; 8] }
}

fn say(status: &str, body: &str) -> Out {
    Out::Say(http(status, &[("Hbp-Scope", mark_of(LOCK).header())], body.as_bytes()))
}

impl Honest {
    fn clock(&self) -> i64 {
        now() / 1000 + self.ahead.load(Ordering::SeqCst)
    }

    fn state(&self, inside: bool) -> ScopeState {
        ScopeState {
            scope: scope(),
            now: self.clock(),
            mark: mark_of(LOCK),
            owner: pool_wire::who(SERVER, &self.by).unwrap(),
            quota: 100 << 30,
            used: 5,
            deleted: 1,
            accepting: true,
            created: 1_800_000_000,
            max_file: 0,
            keep_days: 0,
            inside: inside.then_some(Inside { writers: 2, taken: 3, sent: 4 }),
        }
    }

    /// The signed answer to a question for the state, `s` standing for what it says.
    fn sign(&self, by: &SigningKey, s: &ScopeState, query: &str) -> Out {
        let (body, sig) = s.sign(by, &pool_wire::read_challenge(query).expect("a state is asked for with a challenge")).unwrap();
        Out::Say(http("200 OK", &[("Hbp-Sig", hex::encode(sig)), ("Hbp-Scope", s.mark.header())], body.as_bytes()))
    }

    fn answer(&self, r: &Got) -> Out {
        let s = format!("/s/{}", h());
        let parts: Vec<&str> = r.path.trim_start_matches('/').split('/').collect();
        match (r.method.as_str(), parts.as_slice()) {
            ("GET", ["status"]) => {
                let c = hex::decode(r.query.strip_prefix("c=").unwrap()).unwrap();
                let (body, at) = (self.status.to_string(), self.clock());
                let sig = hbp_auth::sign_status(&self.key, &c, at, body.as_bytes());
                Out::Say(http("200 OK", &[("Hbp-Time", at.to_string()), ("Hbp-Sig", hex::encode(sig))], body.as_bytes()))
            }
            ("GET", ["s", _, "state"]) => self.sign(&self.key, &self.state(r.head("hbp-pass").is_some()), &r.query),
            ("POST", ["s", _, "have"]) => {
                let said = match Have::parse(&r.body).expect("a question a box reads") {
                    Have::Blobs(v) => HaveSaid::Blobs(vec![Held::Here; v.len()]),
                    Have::Orders(v) => HaveSaid::Orders(vec![OrderHeld::Here; v.len()]),
                };
                say("200 OK", &said.answer())
            }
            ("POST", ["s", _, "lock"]) => {
                ShowLock::parse(&r.body).expect("links a box reads");
                say("200 OK", &mark_of(LOCK).answer())
            }
            ("POST", ["s", _, "orders"]) => {
                let n = pool_wire::read_orders(&r.body).expect("letters a box reads").len();
                say("200 OK", &pool_wire::orders_answer(&vec![OrderSaid::Taken; n]))
            }
            ("GET", ["s", _, "orders"]) => {
                let after = Cursor::read_query(&r.query).expect("a cursor a box reads");
                let rest = (1u64..).zip(self.letters.iter().cloned()).filter(|(n, _)| *n > after.number);
                say("200 OK", &OrdersPage::write(&scope(), after, rest).unwrap())
            }
            ("PUT", ["s", _]) => {
                let p = PutScope::parse(&scope(), &r.body).expect("terms a box reads");
                say("201 Created", &ScopeMade::sign(&self.key, &p.server, &self.by, MADE).unwrap().answer())
            }
            ("DELETE", ["s", _]) | ("POST", ["s", _, "clear"]) => {
                assert!(r.path.starts_with(&s));
                assert_eq!(pool_wire::read_created(&r.query), (r.method == "DELETE").then_some(MADE));
                say("200 OK", &Freed { bytes: 7, files: 2 }.answer())
            }
            ("POST", ["b", _, "mark"]) => say("200 OK", &pool_wire::marked_answer()),
            ("PUT", ["b", _]) => say("201 Created", r#"{"stored":true}"#),
            ("POST", ["m", _]) => {
                let size = UploadTo::read_start(&r.query).expect("a start a box reads").1;
                let parts = size.div_ceil(CHUNK_CIPHER);
                say("201 Created", &serde_json::json!({ "upload": UPLOAD, "part_size": CHUNK_CIPHER, "parts": parts }).to_string())
            }
            ("PUT", ["m", ..]) => say("200 OK", r#"{"received":1,"parts":3}"#),
            ("POST", ["m", _, _, "done"]) => say("201 Created", r#"{"stored":true}"#),
            ("DELETE", ["m", ..]) => say("200 OK", r#"{"aborted":true}"#),
            ("DELETE", ["b", _]) => say("200 OK", r#"{"deleted":true}"#),
            ("POST", ["admin", "roster"]) => say("200 OK", r#"{"digest":"d"}"#),
            ("HEAD", ["b", _]) => Out::Say(http("200 OK", &[("Content-Length", self.ct.len().to_string())], b"")),
            ("GET", ["b", file]) if file.ends_with(".idx") => bytes("200 OK", &[], &self.index),
            ("GET", ["b", file]) if file.ends_with(".one") => bytes("200 OK", &[], &[&self.index[..], &self.ct].concat()),
            ("GET", ["b", _]) => {
                let (a, b) = r.head("range").and_then(|v| v.strip_prefix("bytes=")).and_then(|v| v.split_once('-')).expect("a range");
                let (a, b): (usize, usize) = (a.parse().unwrap(), b.parse().unwrap());
                bytes("206 Partial Content", &[("Content-Range", format!("bytes {a}-{b}/{}", self.ct.len()))], &self.ct[a..=b])
            }
            _ => panic!("no route for {}", r.line()),
        }
    }
}

fn bytes(status: &str, headers: &[(&str, String)], body: &[u8]) -> Out {
    let mut headers = headers.to_vec();
    headers.push(("Hbp-Scope", mark_of(LOCK).header()));
    Out::Say(http(status, &headers, body))
}

struct StandIn {
    port: u16,
    accepts: Arc<AtomicUsize>,
    seen: Arc<Mutex<Vec<Got>>>,
}

impl StandIn {
    /// What came since the last look, without the questions for the status.
    fn lines(&self) -> Vec<String> {
        self.asked().iter().map(Got::line).collect()
    }

    fn asked(&self) -> Vec<Got> {
        std::mem::take(&mut *self.seen.lock().unwrap()).into_iter().filter(|r| r.path != "/status").collect()
    }

    fn every(&self) -> Vec<String> {
        std::mem::take(&mut *self.seen.lock().unwrap()).iter().map(|r| format!("{} {}", r.method, r.path)).collect()
    }
}

async fn read_request(s: &mut (impl AsyncReadExt + Unpin)) -> Option<Got> {
    let mut head = Vec::new();
    while !head.ends_with(b"\r\n\r\n") {
        head.push(s.read_u8().await.ok()?);
    }
    let head = String::from_utf8(head).ok()?;
    let mut lines = head.split("\r\n");
    let mut first = lines.next()?.split(' ');
    let (method, target) = (first.next()?.to_string(), first.next()?.to_string());
    let (path, query) = target.split_once('?').map_or((target.clone(), String::new()), |(p, q)| (p.to_string(), q.to_string()));
    let headers: Vec<(String, String)> =
        lines.filter_map(|l| l.split_once(':')).map(|(k, v)| (k.to_ascii_lowercase(), v.trim().to_string())).collect();
    let len = headers.iter().find(|(k, _)| k == "content-length").and_then(|(_, v)| v.parse().ok()).unwrap_or(0);
    let mut body = vec![0; len];
    s.read_exact(&mut body).await.ok()?;
    Some(Got { method, path, query, headers, body })
}

/// Serves over TLS: `script` first, what it leaves alone honestly.
async fn stand_in(t: &TlsMat, honest: &Arc<Honest>, script: Script) -> StandIn {
    let cert = rustls::pki_types::CertificateDer::from_pem_file(&t.cert).unwrap();
    let key = rustls::pki_types::PrivateKeyDer::from_pem_file(&t.key).unwrap();
    let config = rustls::ServerConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![cert], key)
        .unwrap();
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(config));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let (accepts, seen) = (Arc::new(AtomicUsize::new(0)), Arc::new(Mutex::new(Vec::new())));
    let (a, s, honest) = (accepts.clone(), seen.clone(), honest.clone());
    tokio::spawn(async move {
        loop {
            let Ok((tcp, _)) = listener.accept().await else { return };
            a.fetch_add(1, Ordering::SeqCst);
            let (acceptor, seen, honest, script) = (acceptor.clone(), s.clone(), honest.clone(), script.clone());
            tokio::spawn(async move {
                let Ok(mut tls) = acceptor.accept(tcp).await else { return };
                let Some(got) = read_request(&mut tls).await else { return };
                seen.lock().unwrap().push(got.clone());
                match script(&got).unwrap_or_else(|| honest.answer(&got)) {
                    Out::Say(raw) => {
                        let _ = tls.write_all(&raw).await;
                        let _ = tls.shutdown().await;
                    }
                    Out::Endless(head) => {
                        let _ = tls.write_all(&head).await;
                        while tls.write_all(&[b' '; 32 * 1024]).await.is_ok() {}
                    }
                    Out::Drip(head) => {
                        let _ = tls.write_all(&head).await;
                        while tls.write_all(b" ").await.is_ok() && tls.flush().await.is_ok() {
                            tokio::time::sleep(Duration::from_millis(200)).await;
                        }
                    }
                    Out::Late(wait, raw) => {
                        tokio::time::sleep(wait).await;
                        let _ = tls.write_all(&raw).await;
                        let _ = tls.shutdown().await;
                    }
                    Out::Pour(head, most, out) => {
                        let _ = tls.write_all(&head).await;
                        while out.load(Ordering::SeqCst) < most && tls.write_all(&[b' '; 32 * 1024]).await.is_ok() {
                            out.fetch_add(32 * 1024, Ordering::SeqCst);
                        }
                        let _ = tls.shutdown().await;
                    }
                }
            });
        }
    });
    StandIn { port, accepts, seen }
}

fn honestly() -> Script {
    Arc::new(|_: &Got| None)
}

/// `status` and `body` for every request but the one for the status, the rest honest.
fn always(raw: Vec<u8>) -> Script {
    Arc::new(move |r: &Got| (r.path != "/status").then(|| Out::Say(raw.clone())))
}

/// Head of an answer with no length, ended by the connection.
fn open_ended(status: &str) -> Vec<u8> {
    format!("HTTP/1.1 {status}\r\nConnection: close\r\n\r\n").into_bytes()
}

// ── the app's side ──────────────────────────────────────────────────────────

struct File {
    plain: Vec<u8>,
    ct: Arc<Vec<u8>>,
    index: BlobIndex,
    m: BlobMaterial,
}

fn seal(size: u64, seed: u8) -> File {
    let plain: Vec<u8> = (0..size).map(|i| (i as u8).wrapping_mul(29).wrapping_add(seed) ^ ((i >> 12) as u8)).collect();
    let mut ct = Vec::new();
    let s = blob::encrypt(&plain[..], size, |_, c| {
        ct.extend_from_slice(c);
        Ok(())
    })
    .unwrap();
    File { plain, ct: Arc::new(ct), index: s.index, m: BlobMaterial { id: s.id, key: s.key, prefix: s.prefix, size } }
}

/// One member of [`SERVER`], a box of somebody else there and one of his own.
struct Rig {
    t: TlsMat,
    lookup: Arc<MapLookup>,
    c: HbpClient,
    me: Ident,
    other: Ident,
    change: NativeKeypair,
    pass: Pass2,
    /// Of every box here.
    key: SigningKey,
    f: File,
}

impl Rig {
    /// Everybody is allowed.
    fn new(tag: u8) -> Rig {
        let r = Rig::shut(tag);
        r.c.let_boxes(Arc::new(|_: &str, _: &str, _: &str| true));
        r
    }

    /// As the app is: `node/box_allowed.rs` is asked.
    fn shut(tag: u8) -> Rig {
        let t = tls();
        let lookup = Arc::new(MapLookup::default());
        let c = client(&t, &lookup, quick());
        let (me, other, change) = (Ident::new(tag, 2), Ident::new(tag + 10, 1), kp(tag + 20));
        let pass = pass_for(&change, SERVER, &me, 0);
        let key = SigningKey::from_bytes(&[tag + 0x60; 32]);
        Rig { t, lookup, c, me, other, change, pass, key, f: seal(2 * CHUNK_PLAIN + 9, tag) }
    }

    fn pass(&self) -> PassOf<'_> {
        PassOf { device: &self.me.d[0], pass: &self.pass }
    }

    fn writer(&self) -> Writer {
        Writer { device: self.me.d[0].clone(), master: self.me.master(), roster_digest: None }
    }

    /// A box run by `by`.
    fn honest(&self, by: &Ident) -> Honest {
        Honest {
            key: self.key.clone(),
            ahead: AtomicI64::new(1_000),
            by: by.master(),
            ct: self.f.ct.to_vec(),
            index: self.f.index.as_bytes().to_vec(),
            status: serde_json::json!({ "v": 1, "accepting": true }),
            letters: (1..=3).map(|ln| self.letter(ln)).collect(),
        }
    }

    fn letter(&self, ln: u64) -> Order {
        Order::sign(&self.change, &self.me.d[0], None, &scope(), LOCK, 0, OrderBody::Min { ln }).unwrap()
    }

    fn addr(&self, host: &str, port: u16) -> NodeAddr {
        NodeAddr { key: hex::encode(self.key.verifying_key().to_bytes()), endpoint: format!("https://{host}:{port}/") }
    }

    /// What `by` signs to list a box of his, with the proof `proved_by` gave him.
    fn lists(&self, by: &Ident, host: &str, port: u16, proved_by: &SigningKey) -> Statement {
        let made = ScopeMade::sign(proved_by, SERVER, &by.master(), MADE).unwrap();
        let body = NodeBody {
            endpoint: self.addr(host, port).endpoint,
            active: true,
            quota: 100 << 30,
            max_file: 0,
            keep_days: 365,
            created: made.created,
            proof: made.proof,
        };
        Statement::sign(&by.m, &by.d[0], SERVER, self.key.verifying_key().to_bytes(), now(), &StatementBody::Node(body)).unwrap()
    }

    fn box_at(&self, by: &Ident, host: &str, port: u16) -> ServerBox {
        ServerBox::new(SERVER, &self.lists(by, host, port, &self.key), &self.me.master()).unwrap()
    }

    /// A box that said today whose it is, as it is for most requests.
    fn at(&self, by: &Ident, host: &str, port: u16) -> AtBox {
        let b = self.box_at(by, host, port);
        self.c.note_theirs_for_test(&b, now());
        self.c.at(&b)
    }

    /// Somebody else's box behind `script`.
    async fn theirs(&self, script: Script) -> (StandIn, AtBox) {
        let s = stand_in(&self.t, &Arc::new(self.honest(&self.other)), script).await;
        let at = self.at(&self.other, "friend.test", s.port);
        (s, at)
    }

    /// Our own box behind `script`.
    async fn ours(&self, script: Script) -> (StandIn, AtBox) {
        let s = stand_in(&self.t, &Arc::new(self.honest(&self.me)), script).await;
        let at = self.at(&self.me, "own.test", s.port);
        (s, at)
    }

    fn src(&self) -> Arc<dyn CipherSource> {
        Arc::new(self.f.ct.to_vec())
    }

    async fn put(&self, at: &AtBox, resume: &mut Option<Multipart>) -> Result<Stored, BoxNo> {
        at.put(self.pass(), slot(), &self.f.index, self.src(), resume, Arc::new(NoObserver)).await
    }

    fn terms(&self) -> PutScope {
        PutScope {
            server: SERVER.into(),
            owner: self.other.master(),
            links: vec![Carried::link(br#"{"n":8}"#).unwrap()],
            roster: Carried::roster(b"{}").unwrap(),
            bytes: 5 << 30,
            max_file: 0,
            keep_days: 365,
        }
    }

    /// Every request there is, one after the other, and how each ended.
    async fn everything(&self, at: &AtBox) -> Vec<(&'static str, Result<(), BoxNo>)> {
        let (p, w, m) = (self.pass(), self.writer(), &self.f.m);
        let opener = blob::BlobOpener::new(&m.id, &m.key, &m.prefix, m.size, self.f.index.as_bytes().to_vec()).unwrap();
        let mut sink = |_: &[u8]| -> Result<(), String> { Ok(()) };
        let blobs = Have::Blobs(vec![(*m.id.as_bytes(), slot())]);
        let links = ShowLock { links: vec![Carried::link(br#"{"n":8}"#).unwrap()], roster: None };
        let mut resume = Some(Multipart { upload: UPLOAD.into(), part_size: CHUNK_CIPHER, parts: 3 });
        vec![
            ("state", at.state(None).await.map(drop)),
            ("state with a pass", at.state(Some(p)).await.map(drop)),
            ("have", at.have(p, &blobs).await.map(drop)),
            ("orders", at.orders(p, Cursor::START).await.map(drop)),
            ("show_lock", at.show_lock(None, &links).await.map(drop)),
            ("show_lock with a pass", at.show_lock(Some(p), &links).await.map(drop)),
            ("post_orders", at.post_orders(None, &[self.letter(1)]).await.map(drop)),
            ("post_orders with a pass", at.post_orders(Some(p), &[self.letter(1)]).await.map(drop)),
            ("mark", at.mark(&Signer::Member(p), slot(), &m.id).await),
            ("head", at.head(slot(), &m.id).await.map(drop)),
            ("open", at.open(slot(), m).await.map(drop)),
            ("read_span", at.read_span(slot(), m, &opener, 0, 5, &mut sink).await.map_err(|b| b.why)),
            ("one", at.one(slot(), m).await.map(drop)),
            ("put", self.put(at, &mut None).await.map(drop)),
            ("put, resumed", self.put(at, &mut resume).await.map(drop)),
            ("abort_upload", at.abort_upload(p, &m.id, UPLOAD).await.map(drop)),
            ("put_scope", at.put_scope(&w, &self.terms()).await.map(drop)),
            ("drop_scope", at.drop_scope(&w, MADE).await.map(drop)),
            ("clear", at.clear(&w).await.map(drop)),
        ]
    }
}

fn pass_for(change: &NativeKeypair, server: &str, who: &Ident, device: usize) -> Pass2 {
    let (scope, at) = (pool_wire::server_scope(server).unwrap(), now() / 1000);
    let group = pool_wire::who(server, &who.master()).unwrap();
    Pass2::mint(change, LOCK, &scope, group, &who.dev(device), Class::Member, at - 5_000, at, at + pool_wire::PASS2_LIFE_S).unwrap()
}

fn slot() -> [u8; 16] {
    pool_wire::post_slot(&scope(), POST).unwrap()
}

/// The box's judgement of a member's request, by the code it has for it.
fn judged(r: &Rig, got: &Got, body_bound: bool) -> Result<Pass2, PassNo> {
    let hex32 = |v: &str| lower_hex::<32>(v).unwrap();
    let req = HbpRequest {
        method: &got.method,
        path: &got.path,
        query: &got.query,
        content_length: got.body.len() as u64,
        body_binding: got.head("hbp-body").map(hex32),
        body_hash: body_bound.then(|| Sha256::digest(&got.body).into()),
        hbp_time: got.head("hbp-time").unwrap().parse().unwrap(),
        nonce: lower_hex(got.head("hbp-nonce").unwrap()).unwrap(),
        pass: got.head("hbp-pass").unwrap(),
        sig: lower_hex(got.head("hbp-sig").unwrap()).unwrap(),
    };
    let node = r.key.verifying_key().to_bytes();
    let lock = r.change.public_key_bytes();
    pool_wire::judge_pass(&req, &node, &scope(), Class::Member, now() / 1000, |ln| (ln == LOCK).then_some(lock))
}

fn failed(why: HbpError) -> BoxNo {
    BoxNo::Failed(why)
}

fn hinted(at: &AtBox) -> Option<ScopeMark> {
    at.hint().as_ref().map(Hint::unproven).cloned()
}

/// What only the box's owner asks.
fn of_its_owner(what: &str) -> bool {
    matches!(what, "put_scope" | "drop_scope" | "clear")
}

// ── the door ────────────────────────────────────────────────────────────────

/// Until this person allows the one who runs a box, no request of any kind reaches it: no
/// status, not even a connection. Nor where nobody can say, as here before a test's gate: no
/// node runs in this process.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn sn_f0a_box_gets_nothing_without_a_yes() {
    let r = Rig::shut(11);
    let (s, at) = r.ours(honestly()).await;
    for (what, end) in r.everything(&at).await {
        assert_eq!(end, Err(BoxNo::NotKnown), "{what}");
    }
    assert_eq!(s.accepts.load(Ordering::SeqCst), 0, "not one connection");

    // The question names the server, the person and the box, each time anew.
    let asked = Arc::new(Mutex::new(Vec::new()));
    let (a, by, key) = (asked.clone(), r.me.master(), r.addr("", 0).key);
    r.c.let_boxes(Arc::new(move |server: &str, by: &str, key: &str| {
        a.lock().unwrap().push((server.to_string(), by.to_string(), key.to_string()));
        true
    }));
    for (what, end) in r.everything(&at).await {
        assert_eq!(end, Ok(()), "{what}");
    }
    let asked = asked.lock().unwrap().clone();
    assert!(asked.iter().all(|(s, b, k)| s == SERVER && *b == by && *k == key), "asked about this person's box in this server");
    assert!(asked.len() >= s.lines().len(), "asked before every request");
    r.c.let_boxes(Arc::new(|_: &str, _: &str, _: &str| false));
    for (what, end) in r.everything(&at).await {
        assert_eq!(end, Err(BoxNo::NotAllowed), "{what}, after the yes was taken back");
    }
    assert!(s.every().is_empty(), "nothing more");
}

/// A yes taken back while the box still answers the status ends there, and one taken back
/// in the middle of an upload ends it at the part that runs.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn sn_f0a_box_gets_nothing_more_once_the_yes_is_taken_back() {
    let r = Rig::shut(12);
    let open = Arc::new(AtomicBool::new(true));
    let o = open.clone();
    r.c.let_boxes(Arc::new(move |_: &str, _: &str, _: &str| o.load(Ordering::SeqCst)));
    let shuts_at = |path: &'static str| -> Script {
        let open = open.clone();
        Arc::new(move |got: &Got| {
            if got.path.starts_with(path) && got.method != "POST" {
                open.store(false, Ordering::SeqCst);
            }
            None
        })
    };
    let (s, at) = r.theirs(shuts_at("/status")).await;
    assert_eq!(at.have(r.pass(), &Have::Orders(vec![[1; 32]])).await, Err(BoxNo::NotAllowed));
    assert_eq!(s.every(), ["GET /status"]);

    open.store(true, Ordering::SeqCst);
    let (s, at) = r.theirs(shuts_at("/m/")).await;
    let mut resume = Some(Multipart { upload: UPLOAD.into(), part_size: CHUNK_CIPHER, parts: 3 });
    let id = r.f.m.id.hex();
    let end = at.put(r.pass(), slot(), &r.f.index, r.src(), &mut resume, Arc::new(NoObserver)).await;
    assert_eq!(end, Ok(Stored::New), "premise: with nothing missing an upload only says it is done");
    assert_eq!(s.lines(), [format!("POST /m/{id}/{UPLOAD}/done")]);
    let mut small = r.honest(&r.other);
    small.status = serde_json::json!({ "v": 1, "single_put_max": 1 });
    let s = stand_in(&r.t, &Arc::new(small), shuts_at("/m/")).await;
    let at = r.at(&r.other, "friend.test", s.port);
    assert_eq!(r.put(&at, &mut None).await, Err(BoxNo::NotAllowed));
    let got = s.lines();
    assert_eq!(got.len(), 2, "the start and one part: {got:?}");
    assert!(got[1].ends_with(&format!("{UPLOAD}/0")), "{got:?}");
}

/// The address rules of a friend's box hold for a member's: public addresses only, every
/// one of a name's, no redirect followed, and nothing at all from an address whose key is
/// another one. Our own box may live at home.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn sn_f0a_box_is_reached_by_the_address_rules() {
    let r = Rig::new(13);
    let (s, _) = r.theirs(honestly()).await;
    r.lookup.set("lan.test", &["192.168.1.4"]);
    r.lookup.set_ips("mixed.test", vec!["93.184.216.34".parse::<IpAddr>().unwrap(), "10.0.0.9".parse().unwrap()]);
    for (host, why) in [("lan.test", HOME), ("mixed.test", HOME), ("own.test", HOME), ("127.0.0.1", "address"), ("nas.local", "address")] {
        let at = r.at(&r.other, host, s.port);
        for (what, end) in r.everything(&at).await {
            // The owner's requests end before: this is not his box.
            let why = if of_its_owner(what) { "not our node" } else { why };
            assert_eq!(end, Err(failed(HbpError::Refused(why))), "{what} at {host}");
        }
    }
    assert_eq!(s.accepts.load(Ordering::SeqCst), 0, "no connection into a home network");
    assert!(r.at(&r.me, "own.test", s.port).have(r.pass(), &Have::Orders(vec![[1; 32]])).await.is_ok(), "our own at home");

    let (s, at) = r.ours(Arc::new(|got: &Got| {
        (got.path != "/status").then(|| Out::Say(http("302 Found", &[("Location", "https://own.test/elsewhere".into())], b"{}")))
    }))
    .await;
    for (what, end) in r.everything(&at).await {
        assert_eq!(end, Err(failed(HbpError::Refused("redirect"))), "{what}");
    }
    assert!(!s.lines().iter().any(|l| l.contains("elsewhere")), "nothing follows it");

    // Another key at the address: refused for everything from then on.
    let mut swapped = r.honest(&r.me);
    swapped.key = SigningKey::from_bytes(&[0x0e; 32]);
    swapped.status = serde_json::json!({ "v": 1, "node": hex::encode(swapped.key.verifying_key().to_bytes()) });
    let s = stand_in(&r.t, &Arc::new(swapped), honestly()).await;
    for (what, end) in r.everything(&r.at(&r.me, "own.test", s.port)).await {
        assert_eq!(end, Err(failed(HbpError::KeyChanged)), "{what}");
    }
    assert_eq!(s.every(), ["GET /status"]);
}

// ── who signs ───────────────────────────────────────────────────────────────

/// Each request of a member is signed by his device over exactly what goes out, with the
/// pass of this server in the box's own time; what needs no pass shows none unless asked to.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn sn_f0a_box_requests_carry_the_servers_pass() {
    let r = Rig::new(14);
    let (s, at) = r.theirs(honestly()).await;
    let (p, h, id) = (r.pass(), h(), r.f.m.id.hex());
    let place = format!("s={h}&slot={}", hex::encode(slot()));
    let blobs = Have::Blobs(vec![(*r.f.m.id.as_bytes(), slot())]);
    let links = ShowLock { links: vec![Carried::link(br#"{"n":8}"#).unwrap()], roster: None };
    let letters = [r.letter(1), r.letter(2)];

    assert_eq!(at.have(p, &blobs).await, Ok(HaveSaid::Blobs(vec![Held::Here])));
    assert_eq!(at.have(p, &Have::Orders(vec![[1; 32], [2; 32]])).await, Ok(HaveSaid::Orders(vec![OrderHeld::Here; 2])));
    assert_eq!(at.show_lock(Some(p), &links).await.map(|h| h.unproven().clone()), Ok(mark_of(LOCK)));
    assert_eq!(at.post_orders(Some(p), &letters).await, Ok(vec![OrderSaid::Taken; 2]));
    assert_eq!(at.mark(&Signer::Member(p), slot(), &r.f.m.id).await, Ok(()));
    let read = at.orders(p, Cursor::START).await.unwrap();
    assert!(!read.more && !read.anew && read.next.number == 3);
    assert!(read.unjudged.into_iter().collect::<Result<Vec<_>, _>>().unwrap() == [r.letter(1), r.letter(2), r.letter(3)]);
    let inside = at.state(Some(p)).await.unwrap().inside;
    assert_eq!(inside, Some(Inside { writers: 2, taken: 3, sent: 4 }));
    assert_eq!(r.put(&at, &mut None).await, Ok(Stored::New));
    assert_eq!(at.abort_upload(p, &r.f.m.id, UPLOAD).await, Ok(true));
    let got = s.asked();
    let want = [
        (format!("POST /s/{h}/have"), true),
        (format!("POST /s/{h}/have"), true),
        (format!("POST /s/{h}/lock"), true),
        (format!("POST /s/{h}/orders"), true),
        (format!("POST /b/{id}/mark?{place}"), false),
        (format!("GET /s/{h}/orders?after=0"), false),
        (format!("GET /s/{h}/state?{}", got[6].query), false),
        (format!("PUT /b/{id}?{place}"), false),
        (format!("DELETE /m/{id}/{UPLOAD}"), false),
    ];
    assert_eq!(got.iter().map(Got::line).collect::<Vec<_>>(), want.iter().map(|(l, _)| l.clone()).collect::<Vec<_>>());
    for (g, (line, bound)) in got.iter().zip(&want) {
        assert_eq!(g.head("hbp-body").is_some(), *bound, "{line}: a JSON body is bound");
        assert!(judged(&r, g, *bound) == Ok(r.pass.clone()), "{line}: {:?}", judged(&r, g, *bound).err());
        let ahead = g.head("hbp-time").unwrap().parse::<i64>().unwrap() - now() / 1000;
        assert!((990..=1_010).contains(&ahead), "{line}: stamped by the box's clock, {ahead}");
    }
    let index = base64::engine::general_purpose::STANDARD.encode(r.f.index.as_bytes());
    assert_eq!((got[7].head("hbp-index"), &got[7].body), (Some(index.as_str()), &*r.f.ct));

    at.state(None).await.unwrap();
    at.show_lock(None, &links).await.unwrap();
    at.post_orders(None, &letters).await.unwrap();
    let open = s.asked();
    assert_eq!(open.len(), 3);
    for g in open {
        assert!(!g.headers.iter().any(|(k, _)| k.starts_with("hbp-")), "{}: says nothing of who asks", g.line());
    }
}

/// A pass of another server, or one for another device, never leaves: it would tell this
/// box of that membership.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn sn_f0a_box_never_sees_a_pass_from_elsewhere() {
    let r = Rig::new(15);
    let (s, at) = r.theirs(honestly()).await;
    let (elsewhere, sibling) = (pass_for(&r.change, OTHER, &r.me, 0), pass_for(&r.change, SERVER, &r.me, 1));
    for pass in [&elsewhere, &sibling] {
        let p = PassOf { device: &r.me.d[0], pass };
        let no = Err(failed(HbpError::Local("pass".into())));
        assert_eq!(at.have(p, &Have::Orders(vec![[1; 32]])).await.map(drop), no);
        assert_eq!(at.state(Some(p)).await.map(drop), no);
        assert_eq!(at.orders(p, Cursor::START).await.map(drop), no);
        assert_eq!(at.show_lock(Some(p), &ShowLock { links: vec![], roster: Some(Carried::roster(b"{}").unwrap()) }).await.map(drop), no);
        assert_eq!(at.post_orders(Some(p), &[r.letter(1)]).await.map(drop), no);
        assert_eq!(at.mark(&Signer::Member(p), slot(), &r.f.m.id).await, no);
        assert_eq!(at.put(p, slot(), &r.f.index, r.src(), &mut None, Arc::new(NoObserver)).await.map(drop), no);
        assert_eq!(at.abort_upload(p, &r.f.m.id, UPLOAD).await.map(drop), no);
    }
    assert_eq!(s.accepts.load(Ordering::SeqCst), 0);
}

/// What only a box's owner may do goes to his own box alone, with the pass he has there
/// for his own files.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn sn_f0a_box_is_ruled_by_its_owner_alone() {
    let r = Rig::new(16);
    let (w, h, id) = (r.writer(), h(), r.f.m.id.hex());
    let (s, at) = r.ours(honestly()).await;
    let made = at.put_scope(&w, &r.terms()).await.unwrap();
    assert_eq!(made.created, MADE);
    assert_eq!(at.clear(&w).await, Ok(Freed { bytes: 7, files: 2 }));
    assert_eq!(at.mark(&Signer::Owner(&w), slot(), &r.f.m.id).await, Ok(()));
    assert_eq!(at.drop_scope(&w, MADE).await, Ok(Freed { bytes: 7, files: 2 }));
    let got = s.asked();
    let lines = [
        format!("PUT /s/{h}"),
        format!("POST /s/{h}/clear"),
        format!("POST /b/{id}/mark?s={h}&slot={}", hex::encode(slot())),
        format!("DELETE /s/{h}?created={MADE}"),
    ];
    assert_eq!(got.iter().map(Got::line).collect::<Vec<_>>(), lines);
    let key = r.key.verifying_key().to_bytes();
    for g in &got {
        assert_signed_v1(g, &key, &w, !g.body.is_empty());
    }
    let mut elsewhere = r.terms();
    elsewhere.server = OTHER.into();
    assert_eq!(at.put_scope(&w, &elsewhere).await.err(), Some(failed(HbpError::Local("scope".into()))), "the terms of another server");

    // Somebody else's box gets none of it, and a sibling identity's writer signs nothing here.
    let (s2, theirs) = r.theirs(honestly()).await;
    let stranger = Writer { device: r.other.d[0].clone(), master: r.other.master(), roster_digest: None };
    let no = Some(failed(HbpError::Refused("not our node")));
    for (at, w) in [(&theirs, &w), (&theirs, &stranger), (&at, &stranger)] {
        assert_eq!(at.put_scope(w, &r.terms()).await.err(), no);
        assert_eq!(at.clear(w).await.err(), no);
        assert_eq!(at.drop_scope(w, MADE).await.err(), no);
        assert_eq!(at.mark(&Signer::Owner(w), slot(), &r.f.m.id).await.err(), no);
    }
    assert_eq!((s.every().len(), s2.accepts.load(Ordering::SeqCst)), (0, 0));

    // A proof nobody would take is no success.
    let forged = ScopeMade::sign(&SigningKey::from_bytes(&[0x0e; 32]), SERVER, &r.me.master(), MADE).unwrap().answer();
    let (_s, at) = r.ours(always(http("201 Created", &[], forged.as_bytes()))).await;
    assert_eq!(at.put_scope(&w, &r.terms()).await.err(), Some(failed(HbpError::BadStatus)));
}

/// A personal pass of version 1 by `w`'s device, and its signature over `g` as it came.
fn assert_signed_v1(g: &Got, node: &[u8; 32], w: &Writer, bound: bool) {
    let raw = base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(g.head("hbp-pass").unwrap()).unwrap();
    let pass: serde_json::Value = serde_json::from_slice(&raw).unwrap();
    let me = w.device.peer_id();
    let text = |k: &str| pass[k].as_str().unwrap().to_string();
    assert_eq!(pass.as_object().unwrap().len(), 10, "{pass}");
    assert_eq!((pass["v"].as_u64(), text("class").as_str()), (Some(1), "owner"));
    assert_eq!((text("iss"), text("sub")), (me.clone(), me.clone()));
    assert_eq!((text("node"), text("scope")), (hex::encode(node), hbp_auth::personal_scope(&w.master)));
    let (iat, exp) = (pass["iat"].as_i64().unwrap(), pass["exp"].as_i64().unwrap());
    assert_eq!(exp - iat, 30 * 86_400);

    // Both layouts written out here, so that no change of `hbp_auth` moves them unseen.
    let key = w.device.public_key_bytes();
    let mut p = b"hollow-hbp-pass1".to_vec();
    for x in [text("scope").as_bytes(), node, text("iss").as_bytes(), text("sub").as_bytes(), b"owner"] {
        lp(&mut p, x);
    }
    p.extend(iat.to_be_bytes());
    p.extend(exp.to_be_bytes());
    lp(&mut p, &hex::decode(text("n")).unwrap());
    assert!(hbp_auth::verify(&key, &p, &lower_hex(&text("sig")).unwrap()), "{}: the pass", g.line());

    let body = g.head("hbp-body").map(|b| hex::decode(b).unwrap());
    assert_eq!(body, bound.then(|| Sha256::digest(&g.body).to_vec()), "{}", g.line());
    let mut m = b"hollow-hbp-req1".to_vec();
    for x in [&node[..], g.method.as_bytes(), g.path.as_bytes(), g.query.as_bytes()] {
        lp(&mut m, x);
    }
    m.extend((g.body.len() as u64).to_be_bytes());
    lp(&mut m, &body.unwrap_or_default());
    m.extend(g.head("hbp-time").unwrap().parse::<i64>().unwrap().to_be_bytes());
    lp(&mut m, &hex::decode(g.head("hbp-nonce").unwrap()).unwrap());
    lp(&mut m, &Sha256::digest(&p));
    assert!(hbp_auth::verify(&key, &m, &lower_hex(g.head("hbp-sig").unwrap()).unwrap()), "{}: the request", g.line());
}

/// The personal path is as 0.16 shipped it: the requests, their order, every header, the
/// pass of version 1 and both signed layouts.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn sn_f0a_box_personal_requests_keep_their_bytes() {
    let r = Rig::shut(17);
    let (w, m, id, len) = (r.writer(), &r.f.m, r.f.m.id.hex(), r.f.ct.len());
    let s = stand_in(&r.t, &Arc::new(r.honest(&r.me)), honestly()).await;
    let key = r.key.verifying_key().to_bytes();
    let target = NodeTarget { addr: NodeAddr { key: hex::encode(key), endpoint: format!("https://own.test:{}/", s.port) }, own: true };
    let index = r.f.index.as_bytes();

    assert_eq!(r.c.put(&target, &w, &r.f.index, r.src(), &mut None).await, Ok(Stored::New));
    assert_eq!(r.c.put_multipart(&target, &w, &r.f.index, r.src(), &mut None).await, Ok(Stored::New));
    assert_eq!(r.c.delete(&target, &w, &m.id).await, Ok(true));
    assert_eq!(r.c.abort_multipart(&target, &w, &m.id, UPLOAD).await, Ok(true));
    assert_eq!(storage_nodes::push_roster(&r.c, &w.device, &target.addr, &r.me.roster()).await, Ok("d".to_string()));
    assert_eq!(r.c.head(&target, &m.id).await, Ok(Some(len as u64)));
    let opener = r.c.open(&target, m).await.unwrap();
    r.c.read_span(&target, m, &opener, 5, 9, &mut |_: &[u8]| Ok(())).await.unwrap();

    let b64 = base64::engine::general_purpose::STANDARD.encode(index);
    let cc = CHUNK_CIPHER as usize;
    let want: Vec<(String, Vec<(&str, String)>, usize, bool)> = vec![
        (format!("PUT /b/{id}"), vec![("hbp-index", b64)], len, false),
        (format!("POST /m/{id}?size={len}"), vec![], index.len(), false),
        (format!("PUT /m/{id}/{UPLOAD}/0"), vec![], cc, false),
        (format!("PUT /m/{id}/{UPLOAD}/1"), vec![], cc, false),
        (format!("PUT /m/{id}/{UPLOAD}/2"), vec![], len - 2 * cc, false),
        (format!("POST /m/{id}/{UPLOAD}/done"), vec![], 0, false),
        (format!("DELETE /b/{id}"), vec![], 0, false),
        (format!("DELETE /m/{id}/{UPLOAD}"), vec![], 0, false),
        ("POST /admin/roster".into(), vec![], serde_json::to_vec(&r.me.roster()).unwrap().len(), true),
    ];
    let reads = [(format!("HEAD /b/{id}"), None), (format!("GET /b/{id}.idx"), None), (format!("GET /b/{id}"), Some(format!("bytes=0-{}", cc - 1)))];
    let got = s.asked();
    let lines: Vec<String> = want.iter().map(|(l, ..)| l.clone()).chain(reads.iter().map(|(l, _)| l.clone())).collect();
    assert_eq!(got.iter().map(Got::line).collect::<Vec<_>>(), lines);

    let carriers = ["host", "accept", "user-agent"];
    let ours = |g: &Got| {
        let mut v: Vec<(String, String)> = g.headers.iter().filter(|(k, _)| !carriers.contains(&k.as_str())).cloned().collect();
        v.sort();
        v
    };
    for (g, (line, extra, body_len, bound)) in got.iter().zip(&want) {
        assert_eq!(g.body.len(), *body_len, "{line}");
        assert_signed_v1(g, &key, &w, *bound);
        assert_eq!(g.head("user-agent"), Some("hollow-hbp/1"), "{line}");
        let mut all: Vec<(String, String)> = extra.iter().map(|(k, v)| (k.to_string(), v.clone())).collect();
        // Whether a request without a body says "0" or nothing is the HTTP library's.
        if *body_len > 0 || g.head("content-length").is_some() {
            all.push(("content-length".into(), body_len.to_string()));
        }
        let signed = if *bound { &["hbp-pass", "hbp-sig", "hbp-time", "hbp-nonce", "hbp-body"][..] } else { &["hbp-pass", "hbp-sig", "hbp-time", "hbp-nonce"][..] };
        all.extend(signed.iter().map(|k| (k.to_string(), g.head(k).unwrap_or_default().to_string())));
        all.sort();
        assert_eq!(ours(g), all, "{line}");
    }
    for (g, (line, range)) in got[want.len()..].iter().zip(&reads) {
        let all: Vec<(String, String)> = range.iter().map(|v| ("range".to_string(), v.clone())).collect();
        assert_eq!(ours(g), all, "{line}: an open read says nothing of who asks");
    }
}

// ── reads by place ──────────────────────────────────────────────────────────

/// Every read names the post's place in a header, never in the query, and shows no pass.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn sn_f0a_box_reads_name_their_place() {
    let r = Rig::new(18);
    let (s, at) = r.theirs(honestly()).await;
    let (m, id) = (&r.f.m, r.f.m.id.hex());
    assert_eq!(at.head(slot(), &m.id).await, Ok(r.f.ct.len() as u64));
    let opener = at.open(slot(), m).await.unwrap();
    let mut got = Vec::new();
    let mut sink = |b: &[u8]| {
        got.extend_from_slice(b);
        Ok(())
    };
    at.read_span(slot(), m, &opener, CHUNK_PLAIN - 3, CHUNK_PLAIN + 4, &mut sink).await.unwrap();
    assert!(got == r.f.plain[CHUNK_PLAIN as usize - 3..CHUNK_PLAIN as usize + 4]);
    assert!(at.one(slot(), m).await.unwrap() == r.f.plain, "index and bytes in one answer");
    let seen = s.asked();
    let want = [format!("HEAD /b/{id}"), format!("GET /b/{id}.idx"), format!("GET /b/{id}"), format!("GET /b/{id}.one")];
    assert_eq!(seen.iter().map(Got::line).collect::<Vec<_>>(), want);
    let place = Place { scope: scope(), slot: slot() }.header().unwrap();
    for g in &seen {
        assert_eq!(g.head("hbp-place"), Some(place.as_str()), "{}", g.line());
        assert_eq!(g.headers.iter().filter(|(k, _)| k.starts_with("hbp-")).count(), 1, "{}", g.line());
    }
}

/// `.one` is taken only when its index is the blob's and its bytes are the index's, each of
/// them, and only for a file that is small enough.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn sn_f0a_box_a_lying_one_hands_up_nothing() {
    let r = Rig::new(19);
    let (index, ct, other) = (r.f.index.as_bytes().to_vec(), r.f.ct.to_vec(), seal(r.f.m.size, 99));
    let mut flipped = ct.clone();
    flipped[CHUNK_CIPHER as usize + 40] ^= 1;
    let exact = blob::Geometry::exact(r.f.m.size).unwrap().cipher_len() as usize;
    assert!(exact < ct.len(), "premise: this file is padded");
    let join = |a: &[u8], b: &[u8]| [a, b].concat();
    let wrong = |e: BlobError| failed(HbpError::WrongBytes(e));
    for (what, status, body, want) in [
        ("another blob whole", "200 OK", join(other.index.as_bytes(), &other.ct), wrong(BlobError::IdMismatch)),
        ("another blob's index", "200 OK", join(other.index.as_bytes(), &ct), wrong(BlobError::IdMismatch)),
        ("another blob's bytes", "200 OK", join(&index, &other.ct), wrong(BlobError::ChunkHash)),
        ("one bit", "200 OK", join(&index, &flipped), wrong(BlobError::ChunkHash)),
        ("a byte short", "200 OK", join(&index, &ct[..ct.len() - 1]), wrong(BlobError::BadCipherLen)),
        ("a byte long", "200 OK", join(&index, &join(&ct, b"x")), wrong(BlobError::BadCipherLen)),
        ("cut where no padding begins", "200 OK", join(&index, &ct[..exact]), wrong(BlobError::BadChunkLen)),
        ("bytes first", "200 OK", join(&ct, &index), wrong(BlobError::IdMismatch)),
        ("no index", "200 OK", ct.clone(), wrong(BlobError::BadCipherLen)),
        ("nothing", "200 OK", Vec::new(), wrong(BlobError::BadCipherLen)),
        ("a refusal as a success", "200 OK", br#"{"error":"gone","why":"removed"}"#.to_vec(), wrong(BlobError::BadCipherLen)),
        ("a part of something", "206 Partial Content", join(&index, &ct), failed(HbpError::BadAnswer("status"))),
    ] {
        let (_s, at) = r.theirs(always(http(status, &[], &body))).await;
        assert_eq!(at.one(slot(), &r.f.m).await, Err(want), "{what}");
    }
    let (_s, at) = r.theirs(endless("200 OK")).await;
    assert_eq!(at.one(slot(), &r.f.m).await, Err(wrong(BlobError::BadCipherLen)), "without end");

    // 4 MiB of ciphertext, whichever way it was sealed.
    assert!(AtBox::fits_one(3 * CHUNK_PLAIN) && !AtBox::fits_one(4 * CHUNK_PLAIN));
    let edge = (1..4 * CHUNK_PLAIN).rev().step_by(4096).find(|n| AtBox::fits_one(*n)).unwrap();
    assert!(blob::Geometry::for_size(edge).unwrap().cipher_len() <= pool_wire::MAX_ONE_BYTES);
    let big = seal(4 * CHUNK_PLAIN, 3);
    let (s, at) = r.theirs(honestly()).await;
    assert!(matches!(at.one(slot(), &big.m).await, Err(BoxNo::Failed(HbpError::Local(_)))));
    assert_eq!(s.accepts.load(Ordering::SeqCst), 0, "not even asked for");
}

fn endless(status: &'static str) -> Script {
    Arc::new(move |r: &Got| (r.path != "/status").then(|| Out::Endless(open_ended(status))))
}

// ── what it says ────────────────────────────────────────────────────────────

/// Each word under its own status becomes its own answer, and the same one for a read, a
/// question and an upload. A word that is new or stands under another status is a refusal
/// and nothing more.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn sn_f0a_box_every_word_has_one_meaning() {
    let r = Rig::new(20);
    let other = |s: u16| BoxNo::Other(Refused::Other(s));
    let after = |v: &str| vec![("Retry-After", v.to_string())];
    let none = Vec::new;
    let rows: Vec<(&str, Vec<(&str, String)>, &str, BoxNo)> = vec![
        ("404 Not Found", none(), r#"{"error":"not_found"}"#, BoxNo::NotFound),
        ("404 Not Found", none(), r#"{"error":"uploading","have":5,"size":9}"#, BoxNo::Uploading { have: 5, size: 9 }),
        ("410 Gone", none(), r#"{"error":"gone","why":"evicted"}"#, BoxNo::Gone(Why::Evicted)),
        ("410 Gone", none(), r#"{"error":"gone","why":"deleted"}"#, BoxNo::Gone(Why::Deleted)),
        ("410 Gone", none(), r#"{"error":"gone","why":"removed"}"#, BoxNo::Gone(Why::Removed)),
        ("410 Gone", none(), r#"{"error":"gone","why":"sold"}"#, BoxNo::Gone(Why::Other)),
        ("503 Service Unavailable", after("7"), r#"{"error":"busy"}"#, BoxNo::Busy { secs: 7 }),
        ("503 Service Unavailable", after("31536000"), r#"{"error":"busy"}"#, BoxNo::Busy { secs: pool_wire::MAX_BUSY_S }),
        ("503 Service Unavailable", after("-1"), r#"{"error":"busy"}"#, BoxNo::Busy { secs: pool_wire::BUSY_S }),
        ("503 Service Unavailable", [after("7"), after("9")].concat(), r#"{"error":"busy"}"#, BoxNo::Busy { secs: pool_wire::BUSY_S }),
        ("409 Conflict", none(), r#"{"error":"unknown_lock"}"#, BoxNo::UnknownLock),
        ("403 Forbidden", none(), r#"{"error":"pass_time"}"#, BoxNo::PassTime),
        ("401 Unauthorized", none(), r#"{"error":"pass_expired"}"#, BoxNo::PassExpired),
        ("403 Forbidden", none(), r#"{"error":"pass_ended"}"#, BoxNo::PassEnded),
        ("403 Forbidden", none(), r#"{"error":"device_ended"}"#, BoxNo::DeviceEnded),
        ("507 Insufficient Storage", none(), r#"{"error":"no_room"}"#, BoxNo::Other(Refused::NoRoom)),
        ("429 Too Many Requests", none(), r#"{"error":"daily_bytes"}"#, BoxNo::Other(Refused::DailyBytes)),
        // A status under which the word means nothing.
        ("404 Not Found", none(), r#"{"error":"gone","why":"removed"}"#, other(404)),
        ("410 Gone", none(), r#"{"error":"not_found"}"#, other(410)),
        ("403 Forbidden", none(), r#"{"error":"unknown_lock"}"#, other(403)),
        ("403 Forbidden", none(), r#"{"error":"pass_expired"}"#, other(403)),
        ("500 Internal Server Error", none(), r#"{"error":"busy"}"#, other(500)),
        // Nothing the box would write: a proxy, a later version, an upload with more than all.
        ("404 Not Found", none(), "<html>", other(404)),
        ("404 Not Found", none(), "", other(404)),
        ("410 Gone", none(), "{}", other(410)),
        ("503 Service Unavailable", after("7"), "", other(503)),
        ("404 Not Found", none(), r#"{"error":"uploading","have":10,"size":9}"#, other(404)),
        ("451 Unavailable", none(), r#"{"error":"asleep"}"#, other(451)),
    ];
    for (status, headers, body, want) in rows {
        let what = format!("{status} {body}");
        let (s, at) = r.theirs(always(http(status, &headers, body.as_bytes()))).await;
        assert_eq!(at.open(slot(), &r.f.m).await.err(), Some(want.clone()), "a read: {what}");
        assert_eq!(at.one(slot(), &r.f.m).await.err(), Some(want.clone()), "the one answer: {what}");
        assert_eq!(at.have(r.pass(), &Have::Orders(vec![[1; 32]])).await.err(), Some(want.clone()), "a question: {what}");
        // Nothing is left to mark where the file never was or went.
        let marked = Some(want.clone()).filter(|w| !matches!(w, BoxNo::NotFound | BoxNo::Gone(_)));
        assert_eq!(at.mark(&Signer::Member(r.pass()), slot(), &r.f.m.id).await.err(), marked, "a mark: {what}");
        assert_eq!(r.put(&at, &mut None).await.err(), Some(want.clone()), "an upload: {what}");
        let opener = blob::BlobOpener::new(&r.f.m.id, &r.f.m.key, &r.f.m.prefix, r.f.m.size, r.f.index.as_bytes().to_vec()).unwrap();
        let broke = at.read_span(slot(), &r.f.m, &opener, 0, 9, &mut |_: &[u8]| Ok(())).await.unwrap_err();
        assert_eq!((broke.why, broke.delivered), (want, 0), "a range: {what}");
        assert_eq!(s.lines().len(), 6, "{what}: nothing is asked twice");
        // An answer to HEAD has no word, so it never says "gone" or "not here".
        assert_eq!(at.head(slot(), &r.f.m.id).await, Err(other(status[..3].parse().unwrap())), "a HEAD: {what}");
    }
    assert!(BoxNo::PassEnded.wants_new_pass() && BoxNo::PassExpired.wants_new_pass() && BoxNo::PassTime.wants_new_pass());
    assert!(!BoxNo::DeviceEnded.wants_new_pass() && !BoxNo::UnknownLock.wants_new_pass(), "a new pass helps neither");
}

/// A success is one only with the answer that belongs to it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn sn_f0a_box_a_success_needs_its_answer() {
    let r = Rig::new(21);
    for (status, body) in [
        ("200 OK", r#"{"error":"gone","why":"removed"}"#),
        ("201 Created", r#"{"error":"not_found"}"#),
        ("204 No Content", ""),
        ("202 Accepted", r#"{"is":"deleted","bytes":1,"files":1,"stored":true}"#),
        ("200 OK", "{}"),
        ("201 Created", "{}"),
    ] {
        let (_s, at) = r.ours(always(http(status, &[], body.as_bytes()))).await;
        // All of an answer to HEAD is its length.
        for (what, end) in r.everything(&at).await.into_iter().filter(|(what, _)| *what != "head") {
            assert!(end.is_err(), "{what} took {status} {body}");
            assert!(!matches!(end, Err(BoxNo::Gone(_) | BoxNo::NotFound)), "{what}: {end:?} from {status} {body}");
        }
    }
    // An upload, step by step: what was done has its word.
    let held = || Some(Multipart { upload: UPLOAD.into(), part_size: CHUNK_CIPHER, parts: 3 });
    for (step, status, body, word) in [
        ("/b/", "201 Created", r#"{"stored":false}"#, "stored"),
        ("/b/", "200 OK", r#"{"stored":"true"}"#, "stored"),
        ("/b/", "201 Created", r#"{"stored":true,"error":"no_room"}"#, "status"),
        ("/0", "200 OK", r#"{"received":0,"parts":3}"#, "received"),
        ("/0", "200 OK", r#"{"stored":true}"#, "received"),
        ("/done", "201 Created", r#"{"received":3}"#, "stored"),
    ] {
        let script: Script = Arc::new(move |got: &Got| match got.path.as_str() {
            "/status" => None,
            path if path.starts_with(step) || path.ends_with(step) => Some(say(status, body)),
            path if path.ends_with("/done") => Some(say("409 Conflict", r#"{"error":"parts_missing","missing":[0]}"#)),
            _ => None,
        });
        let (_s, at) = r.theirs(script).await;
        let end = r.put(&at, &mut if step == "/b/" { None } else { held() }).await;
        assert_eq!(end, Err(failed(HbpError::BadAnswer(word))), "{step}: {body}");
    }
    let (_s, at) = r.theirs(always(http("200 OK", &[], br#"{"aborted":false}"#))).await;
    assert_eq!(at.abort_upload(r.pass(), &r.f.m.id, UPLOAD).await, Err(failed(HbpError::BadAnswer("aborted"))));
    // Right in form, and the answer to another question.
    let short = HaveSaid::Orders(vec![OrderHeld::Here]).answer();
    let (_s, at) = r.theirs(always(http("200 OK", &[], short.as_bytes()))).await;
    let json = Some(failed(HbpError::BadAnswer("json")));
    assert_eq!(at.have(r.pass(), &Have::Orders(vec![[1; 32], [2; 32]])).await.err(), json);
    assert_eq!(at.have(r.pass(), &Have::Blobs(vec![([1; 32], slot())])).await.err(), json);
    let one = pool_wire::orders_answer(&[OrderSaid::Taken]);
    let (_s, at) = r.theirs(always(http("200 OK", &[], one.as_bytes()))).await;
    assert_eq!(at.post_orders(None, &[r.letter(1), r.letter(2)]).await.err(), json);
}

/// No answer is read past its bound, with a length that promises more or with none.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn sn_f0a_box_answers_without_end_are_cut() {
    let r = Rig::new(22);
    let declared = format!("HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: {}\r\n\r\n", 1u64 << 40).into_bytes();
    let huge: Script = Arc::new(move |r: &Got| (r.path != "/status").then(|| Out::Endless(declared.clone())));
    for script in [endless("200 OK"), huge] {
        let (_s, at) = r.ours(script).await;
        let all = tokio::time::timeout(Duration::from_secs(60), r.everything(&at)).await.expect("each ends by itself");
        for (what, end) in all {
            let want = match what {
                "open" | "one" | "read_span" => matches!(end, Err(BoxNo::Failed(HbpError::WrongBytes(_) | HbpError::BadAnswer(_)))),
                "head" => true,
                _ => end == Err(failed(HbpError::BadAnswer("too large"))),
            };
            assert!(want, "{what}: {end:?}");
        }
    }
    // To the byte: the same answer, filled up with blanks.
    for (len, want) in [(pool_wire::MAX_SMALL_WIRE, Ok(())), (pool_wire::MAX_SMALL_WIRE + 1, Err(failed(HbpError::BadAnswer("too large"))))] {
        let body = format!("{:len$}", pool_wire::marked_answer());
        let (_s, at) = r.theirs(always(http("200 OK", &[], body.as_bytes()))).await;
        assert_eq!(at.mark(&Signer::Member(r.pass()), slot(), &r.f.m.id).await, want, "{len} bytes");
    }
    // A refusal without end still says by its status that it is one.
    let (_s, at) = r.ours(endless("410 Gone")).await;
    for (what, end) in tokio::time::timeout(Duration::from_secs(60), r.everything(&at)).await.expect("each ends by itself") {
        assert_eq!(end, Err(BoxNo::Other(Refused::Other(410))), "{what}");
    }
}

/// A request refused for its time is stamped anew from a fresh status and sent once more,
/// and only once.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn sn_f0a_box_a_wrong_time_is_corrected_once() {
    let r = Rig::new(23);
    let honest = Arc::new(r.honest(&r.other));
    let (h2, lies) = (honest.clone(), Arc::new(AtomicUsize::new(1)));
    let left = lies.clone();
    let script: Script = Arc::new(move |got: &Got| {
        if got.path == "/status" || left.fetch_update(Ordering::SeqCst, Ordering::SeqCst, |n| n.checked_sub(1)).is_err() {
            return None;
        }
        h2.ahead.store(50_000, Ordering::SeqCst);
        Some(say("401 Unauthorized", r#"{"error":"time"}"#))
    });
    let s = stand_in(&r.t, &honest, script).await;
    let at = r.at(&r.other, "friend.test", s.port);
    let ask = Have::Orders(vec![[1; 32]]);
    assert!(at.have(r.pass(), &ask).await.is_ok());
    let got = s.seen.lock().unwrap().clone();
    let (route, status) = (format!("/s/{}/have", h()), "/status".to_string());
    assert_eq!(got.iter().map(|g| g.path.clone()).collect::<Vec<_>>(), [status.clone(), route.clone(), status, route]);
    let ahead = |g: &Got| g.head("hbp-time").unwrap().parse::<i64>().unwrap() - now() / 1000;
    assert!((990..1_010).contains(&ahead(&got[1])) && (49_990..50_010).contains(&ahead(&got[3])), "the box's clock, read again");
    assert_ne!(got[1].head("hbp-nonce"), got[3].head("hbp-nonce"));

    s.every();
    lies.store(usize::MAX, Ordering::SeqCst);
    assert_eq!(at.have(r.pass(), &ask).await.err(), Some(BoxNo::Other(Refused::RequestTime)));
    assert_eq!(s.lines().len(), 2, "once more and no further");
    assert_eq!(at.open(slot(), &r.f.m).await.err(), Some(BoxNo::Other(Refused::RequestTime)), "a read has no time");
    assert_eq!(s.lines().len(), 1);
}

/// `Hbp-Scope` of any answer reaches the caller, a refusal's above all, and nothing else
/// comes of it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn sn_f0a_box_hands_its_hint_on() {
    let r = Rig::new(24);
    let next = Arc::new(Mutex::new(None::<String>));
    let n = next.clone();
    let script: Script = Arc::new(move |got: &Got| {
        let mark = n.lock().unwrap().clone().filter(|_| got.path != "/status")?;
        Some(Out::Say(http("409 Conflict", &[("Hbp-Scope", mark)], br#"{"error":"unknown_lock"}"#)))
    });
    let (s, at) = r.theirs(script).await;
    assert!(at.hint().is_none(), "nothing heard yet");
    at.head(slot(), &r.f.m.id).await.unwrap();
    assert!(at.hint().is_none(), "an answer without one");
    at.have(r.pass(), &Have::Orders(vec![[1; 32]])).await.unwrap();
    assert!(hinted(&at) == Some(mark_of(LOCK)));
    *next.lock().unwrap() = Some(mark_of(12).header());
    assert_eq!(at.have(r.pass(), &Have::Orders(vec![[1; 32]])).await.err(), Some(BoxNo::UnknownLock));
    assert!(hinted(&at) == Some(mark_of(12)), "from a refusal");
    *next.lock().unwrap() = Some("99.nonsense".into());
    assert!(at.open(slot(), &r.f.m).await.is_err());
    assert!(hinted(&at) == Some(mark_of(12)), "nothing else is one");
    assert_eq!(s.lines().len(), 4, "and no request follows from it");
}

// ── the state ───────────────────────────────────────────────────────────────

/// A state counts only when the listed key signed it over our own challenge, for this
/// server, and only while it names the person who listed the box.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn sn_f0a_box_a_state_is_signed_for_our_question() {
    let r = Rig::new(25);
    let honest = Arc::new(r.honest(&r.other));
    let asks = |f: fn(&Honest, &str) -> Out| -> Script {
        let h = honest.clone();
        Arc::new(move |got: &Got| got.path.ends_with("/state").then(|| f(&h, &got.query)))
    };
    let (s, at) = r.theirs(honestly()).await;
    let (a, b) = (at.state(None).await.unwrap(), at.state(None).await.unwrap());
    assert!(a.owner == b.owner && a.used == 5 && a.inside.is_none());
    let asked = s.asked();
    assert_ne!(asked[0].query, asked[1].query, "each question has a challenge of its own");

    let no = HbpError::BadStatus;
    for (what, lie, want) in [
        ("yesterday's answer", asks(|h, _| h.sign(&h.key, &h.state(false), &format!("c={}", "07".repeat(16)))), failed(no.clone())),
        ("another key", asks(|h, q| h.sign(&SigningKey::from_bytes(&[0x0e; 32]), &h.state(false), q)), failed(no.clone())),
        (
            "another server's",
            asks(|h, q| h.sign(&h.key, &ScopeState { scope: pool_wire::server_scope(OTHER).unwrap(), ..h.state(false) }, q)),
            failed(no.clone()),
        ),
        (
            "a word changed on the way",
            asks(|h, q| {
                let Out::Say(raw) = h.sign(&h.key, &h.state(false), q) else { unreachable!() };
                Out::Say(String::from_utf8(raw).unwrap().replace("\"used\":5", "\"used\":6").into_bytes())
            }),
            failed(no.clone()),
        ),
        ("no signature", asks(|h, _| say("200 OK", &h.state(false).sign(&h.key, &[1; 16]).unwrap().0)), failed(no.clone())),
        (
            "a box that was given away",
            asks(|h, q| h.sign(&h.key, &ScopeState { owner: [9; 16], ..h.state(false) }, q)),
            BoxNo::NotTheirs,
        ),
    ] {
        let (_s, at) = r.theirs(lie).await;
        assert_eq!(at.state(None).await.err(), Some(want), "{what}");
    }
}

// ── letters ─────────────────────────────────────────────────────────────────

/// A page with one letter behind `after` that promises more.
fn and_more(r_letter: &Order, after: Cursor) -> Out {
    let page = OrdersPage::write(&scope(), after, [(after.number + 1, r_letter.clone())]).unwrap();
    say("200 OK", &page.replace("\"more\":false", "\"more\":true"))
}

/// A box that always has another page is left after eight, with what came and where to go
/// on. A page that leads nowhere is refused.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn sn_f0a_box_pages_of_letters_end() {
    let r = Rig::new(26);
    let letter = r.letter(1);
    let script = |f: Arc<dyn Fn(&Cursor) -> Option<Out> + Send + Sync>| -> Script {
        Arc::new(move |got: &Got| if got.path.ends_with("/orders") { f(&Cursor::read_query(&got.query).unwrap()) } else { None })
    };
    let l = letter.clone();
    let (s, at) = r.theirs(script(Arc::new(move |after: &Cursor| Some(and_more(&l, *after))))).await;
    let read = at.orders(r.pass(), Cursor::START).await.unwrap();
    assert_eq!((read.unjudged.len(), read.next.number, read.more, s.lines().len()), (8, 8, true, 8));
    let read = at.orders(r.pass(), read.next).await.unwrap();
    assert_eq!((read.unjudged.len(), read.next.number, read.more), (8, 16, true), "goes on from there");

    let (s, at) = r.theirs(script(Arc::new(|_: &Cursor| Some(say("200 OK", r#"{"more":true,"next":"0","orders":[]}"#))))).await;
    assert_eq!(at.orders(r.pass(), Cursor::START).await.err(), Some(failed(HbpError::BadAnswer("json"))));
    assert_eq!(s.lines().len(), 1);

    // What came before a failure is not lost.
    let l = letter.clone();
    let busy = script(Arc::new(move |after: &Cursor| {
        Some(if after.number < 2 { and_more(&l, *after) } else { say("503 Service Unavailable", r#"{"error":"busy"}"#) })
    }));
    let (_s, at) = r.theirs(busy).await;
    let read = at.orders(r.pass(), Cursor::START).await.unwrap();
    assert_eq!((read.unjudged.len(), read.next.number, read.more), (2, 2, true));
    assert_eq!(at.orders(r.pass(), read.next).await.err(), Some(BoxNo::Busy { secs: pool_wire::BUSY_S }), "and asked again it says why");
}

/// A box set up anew does not know the old cursor: read from the first letter, once.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn sn_f0a_box_a_new_box_is_read_from_the_start() {
    let r = Rig::new(27);
    let old = Cursor::of(40, &[7; 32]);
    let unknown = || say("409 Conflict", r#"{"error":"unknown_cursor"}"#);
    let (s, at) = r.theirs(Arc::new(move |got: &Got| (got.query == old.query()).then(unknown))).await;
    let read = at.orders(r.pass(), old).await.unwrap();
    assert_eq!((read.unjudged.len(), read.next.number, read.more, read.anew), (3, 3, false, true), "and the caller hears of it");
    let route = format!("GET /s/{}/orders?", h());
    assert_eq!(s.lines(), [format!("{route}{}", old.query()), format!("{route}after=0")]);

    let (s, at) = r.theirs(Arc::new(move |got: &Got| got.path.ends_with("/orders").then(unknown))).await;
    assert_eq!(at.orders(r.pass(), old).await.err(), Some(BoxNo::Other(Refused::UnknownCursor)));
    assert_eq!(s.lines().len(), 2, "no circle");
}

// ── uploads ─────────────────────────────────────────────────────────────────

/// A large upload names its place at the start and its parts nowhere, and goes on from a
/// kept one with what the box still misses.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn sn_f0a_box_takes_an_upload_in_parts() {
    let r = Rig::new(28);
    let (id, len) = (r.f.m.id.hex(), r.f.ct.len());
    let mut small = r.honest(&r.other);
    let stored = len as u64 - 16 * (len as u64).div_ceil(CHUNK_CIPHER);
    small.status = serde_json::json!({ "v": 1, "single_put_max": len - 1, "max_file_bytes": stored });
    let small = Arc::new(small);
    let s = stand_in(&r.t, &small, honestly()).await;
    let at = r.at(&r.other, "friend.test", s.port);
    assert_eq!(r.put(&at, &mut None).await, Ok(Stored::New), "as large as the box takes them");
    let got = s.asked();
    let place = format!("s={}&slot={}", h(), hex::encode(slot()));
    let mut want = vec![format!("POST /m/{id}?{place}&size={len}")];
    want.extend((0..3).map(|n| format!("PUT /m/{id}/{UPLOAD}/{n}")));
    want.push(format!("POST /m/{id}/{UPLOAD}/done"));
    assert_eq!(got.iter().map(Got::line).collect::<Vec<_>>(), want);
    for g in &got {
        assert!(judged(&r, g, false) == Ok(r.pass.clone()), "{}", g.line());
    }
    assert!(got[0].body == r.f.index.as_bytes() && got[1..4].iter().flat_map(|g| g.body.clone()).collect::<Vec<_>>() == *r.f.ct);

    // One byte over the box's limit: known from its status, so nothing of it is sent.
    let mut less = r.honest(&r.other);
    less.status = serde_json::json!({ "v": 1, "max_file_bytes": stored - 1 });
    let s = stand_in(&r.t, &Arc::new(less), honestly()).await;
    let at = r.at(&r.other, "friend.test", s.port);
    let held = Multipart { upload: UPLOAD.into(), part_size: CHUNK_CIPHER, parts: 3 };
    for mut resume in [None, Some(held)] {
        assert_eq!(r.put(&at, &mut resume).await, Err(BoxNo::Other(Refused::FileLimit)));
    }
    assert_eq!(s.every(), ["GET /status"]);

    let missing = Arc::new(AtomicBool::new(true));
    let m = missing.clone();
    let misses_one: Script = Arc::new(move |got: &Got| {
        (got.path.ends_with("/done") && m.swap(false, Ordering::SeqCst)).then(|| say("409 Conflict", r#"{"error":"parts_missing","missing":[1]}"#))
    });
    let (s, at) = r.theirs(misses_one).await;
    let held = Multipart { upload: UPLOAD.into(), part_size: CHUNK_CIPHER, parts: 3 };
    assert_eq!(r.put(&at, &mut Some(held)).await, Ok(Stored::New));
    let done = format!("POST /m/{id}/{UPLOAD}/done");
    assert_eq!(s.lines(), [done.clone(), format!("PUT /m/{id}/{UPLOAD}/1"), done]);

    // A box that wants parts after all gets them.
    let (s, at) = r.theirs(Arc::new(|got: &Got| got.path.starts_with("/b/").then(|| say("413 Payload Too Large", r#"{"error":"use_multipart"}"#)))).await;
    assert_eq!(r.put(&at, &mut None).await, Ok(Stored::New));
    assert_eq!(s.lines().len(), 6);
}

struct CannotSave;

impl UploadObserver for CannotSave {
    fn started<'a>(&'a self, _: &'a Multipart) -> std::pin::Pin<Box<dyn Future<Output = Result<(), String>> + Send + 'a>> {
        Box::pin(async { Err("disk".into()) })
    }
}

/// An upload the box lets go starts over once and then fails as itself: nothing says that
/// the file is gone. A slot that staff emptied says so, at the start and at a part.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn sn_f0a_box_an_upload_that_ends_tells_why() {
    let r = Rig::new(29);
    let held = || Some(Multipart { upload: UPLOAD.into(), part_size: CHUNK_CIPHER, parts: 3 });
    for (status, word) in [("404 Not Found", "no_upload"), ("410 Gone", "upload_expired")] {
        let body = format!(r#"{{"error":"{word}"}}"#);
        let (s, at) = r.theirs(Arc::new(move |got: &Got| got.path.ends_with("/done").then(|| say(status, &body)))).await;
        assert_eq!(r.put(&at, &mut held()).await, Err(BoxNo::Other(Refused::Other(410))), "{word}");
        let starts = s.lines().iter().filter(|l| l.contains("&size=")).count();
        assert_eq!(starts, 1, "{word}: started over once");
    }
    let removed = r#"{"error":"gone","why":"removed"}"#;
    for at_part in [false, true] {
        let (s, at) = r.theirs(Arc::new(move |got: &Got| match (got.method.as_str(), got.path.ends_with("/done")) {
            ("PUT", _) => Some(say("410 Gone", removed)),
            ("POST", true) if at_part => Some(say("409 Conflict", r#"{"error":"parts_missing","missing":[0,1]}"#)),
            _ => None,
        }))
        .await;
        let end = r.put(&at, &mut if at_part { held() } else { None }).await;
        assert_eq!(end, Err(BoxNo::Gone(Why::Removed)), "at a part: {at_part}");
        assert_eq!(s.lines().iter().filter(|l| l.starts_with("PUT")).count(), 1, "nothing is sent after it");
    }

    for (status, body, want) in [
        ("404 Not Found", r#"{"error":"no_upload"}"#, Ok(false)),
        ("410 Gone", r#"{"error":"upload_expired"}"#, Ok(false)),
        ("404 Not Found", r#"{"error":"not_found"}"#, Err(BoxNo::NotFound)),
        ("404 Not Found", "<html>", Err(BoxNo::Other(Refused::Other(404)))),
    ] {
        let (_s, at) = r.theirs(always(http(status, &[], body.as_bytes()))).await;
        assert_eq!(at.abort_upload(r.pass(), &r.f.m.id, UPLOAD).await, want, "{body}");
    }

    // An upload whose resume point cannot be kept is given up at the box at once.
    let (s, at) = r.theirs(Arc::new(|got: &Got| got.path.starts_with("/b/").then(|| say("413 Payload Too Large", r#"{"error":"use_multipart"}"#)))).await;
    let end = at.put(r.pass(), slot(), &r.f.index, r.src(), &mut None, Arc::new(CannotSave)).await;
    assert_eq!(end, Err(failed(HbpError::Local("disk".into()))));
    let got = s.asked();
    assert_eq!(got.last().map(Got::line), Some(format!("DELETE /m/{}/{UPLOAD}", r.f.m.id.hex())));
    assert!(judged(&r, got.last().unwrap(), false).is_ok(), "signed like the rest");
}

/// A box that names a part it took as missing, over and over, gets it no more often than an
/// honest one could need: each time costs the sender the whole part.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn sn_f0a_box_rv_a_part_is_not_sent_over_and_over() {
    let r = Rig::new(31);
    let f = seal(9, 31);
    let mut wants_parts = r.honest(&r.other);
    wants_parts.status = serde_json::json!({ "v": 1, "single_put_max": 1 });
    let script: Script = Arc::new(|got: &Got| {
        got.path.ends_with("/done").then(|| {
            let same = vec!["0"; 64].join(",");
            say("409 Conflict", &format!(r#"{{"error":"parts_missing","missing":[{same}]}}"#))
        })
    });
    let s = stand_in(&r.t, &Arc::new(wants_parts), script).await;
    let at = r.at(&r.other, "friend.test", s.port);
    let end = at.put(r.pass(), slot(), &f.index, Arc::new(f.ct.to_vec()), &mut None, Arc::new(NoObserver)).await;
    let sent = s.lines().iter().filter(|l| l.starts_with("PUT")).count();
    assert_eq!(sent, 1, "the only part");
    assert_eq!(end, Err(failed(HbpError::BadAnswer("missing"))));

    // Gone on with, and the same part twice in one list: once is right, twice is not.
    let twice: Script = Arc::new(|got: &Got| {
        got.path.ends_with("/done").then(|| say("409 Conflict", r#"{"error":"parts_missing","missing":[1,1]}"#))
    });
    let held = || Some(Multipart { upload: UPLOAD.into(), part_size: CHUNK_CIPHER, parts: 3 });
    let (s, at) = r.theirs(twice).await;
    assert_eq!(r.put(&at, &mut held()).await, Err(failed(HbpError::BadAnswer("missing"))));
    let (id, done) = (r.f.m.id.hex(), format!("POST /m/{}/{UPLOAD}/done", r.f.m.id.hex()));
    assert_eq!(s.lines(), [done.clone(), format!("PUT /m/{id}/{UPLOAD}/1")]);

    // Our own node is believed, as in 0.16.
    let first = Arc::new(AtomicBool::new(true));
    let once: Script = Arc::new(move |got: &Got| {
        (got.path.ends_with("/done") && first.swap(false, Ordering::SeqCst)).then(|| say("409 Conflict", r#"{"error":"parts_missing","missing":[1,1]}"#))
    });
    let s = stand_in(&r.t, &Arc::new(r.honest(&r.me)), once).await;
    let target = NodeTarget { addr: r.addr("own.test", s.port), own: true };
    assert_eq!(r.c.put(&target, &r.writer(), &r.f.index, r.src(), &mut held()).await, Ok(Stored::New));
    let part = format!("PUT /m/{id}/{UPLOAD}/1");
    assert_eq!(s.lines(), [done.clone(), part.clone(), part, done]);
}

/// The answer to an upload that drips ends by its own limit, not after the time the whole
/// upload may take. A refusal that drips still says by its status that it is one.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn sn_f0a_box_rv_a_dripping_answer_ends() {
    let r = Rig::new(32);
    for (status, want) in [("201 Created", failed(HbpError::Unreachable("slow"))), ("410 Gone", BoxNo::Other(Refused::Other(410)))] {
        let (_s, at) = r.theirs(Arc::new(move |got: &Got| (got.path != "/status").then(|| Out::Drip(open_ended(status))))).await;
        let end = tokio::time::timeout(Duration::from_secs(15), r.put(&at, &mut None)).await.expect("ends by itself");
        assert_eq!(end, Err(want), "{status}");
    }
}

/// The real box refuses an upload by its head with the body unread: it ends its own side, then
/// throws away what still comes for up to 2 s or 8 MiB. The word has to arrive: without it the app takes the box for a dead one and never asks for
/// a new pass.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn sn_f0a_box_rv_a_refusal_before_the_body_is_heard() {
    let r = Rig::new(33);
    let honest = Arc::new(r.honest(&r.other));
    let cert = rustls::pki_types::CertificateDer::from_pem_file(&r.t.cert).unwrap();
    let key = rustls::pki_types::PrivateKeyDer::from_pem_file(&r.t.key).unwrap();
    let config = rustls::ServerConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![cert], key)
        .unwrap();
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(config));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        loop {
            let Ok((tcp, _)) = listener.accept().await else { return };
            let (acceptor, honest) = (acceptor.clone(), honest.clone());
            tokio::spawn(async move {
                let Ok(mut tls) = acceptor.accept(tcp).await else { return };
                let mut head = Vec::new();
                while !head.ends_with(b"\r\n\r\n") {
                    let Ok(b) = tls.read_u8().await else { return };
                    head.push(b);
                }
                let target = String::from_utf8(head).unwrap().split(' ').nth(1).unwrap().to_string();
                let out = match target.split_once('?') {
                    Some(("/status", q)) => {
                        honest.answer(&Got { method: "GET".into(), path: "/status".into(), query: q.into(), headers: Vec::new(), body: Vec::new() })
                    }
                    _ => say("403 Forbidden", r#"{"error":"pass_ended"}"#),
                };
                let Out::Say(raw) = out else { return };
                let _ = tls.write_all(&raw).await;
                let _ = tls.shutdown().await;
                let mut rest = tls.into_inner().0.take(8 << 20);
                let _ = tokio::time::timeout(Duration::from_secs(2), tokio::io::copy(&mut rest, &mut tokio::io::sink())).await;
            });
        }
    });
    let at = r.at(&r.other, "friend.test", port);
    for n in 0..20 {
        assert_eq!(r.put(&at, &mut None).await, Err(BoxNo::PassEnded), "try {n}");
    }
}

/// A box that lets the file go while it streams is sent it once more, and only once.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn sn_f0a_box_a_file_gone_meanwhile_is_sent_once_more() {
    let r = Rig::new(34);
    for (lies, want, puts) in [(1, Ok(Stored::New), 2), (9, Err(BoxNo::Other(Refused::Other(409))), 2)] {
        let left = AtomicUsize::new(lies);
        let script: Script = Arc::new(move |got: &Got| {
            let lie = got.method == "PUT" && left.fetch_update(Ordering::SeqCst, Ordering::SeqCst, |n| n.checked_sub(1)).is_ok();
            lie.then(|| say("409 Conflict", r#"{"error":"gone"}"#))
        });
        let (s, at) = r.theirs(script).await;
        assert_eq!(r.put(&at, &mut None).await, want);
        let got = s.asked();
        assert_eq!(got.len(), puts);
        assert!(got.iter().all(|g| g.body == *r.f.ct), "whole each time");
    }
}

/// Nothing is read past its bound: a box that has 32 MiB to say keeps most of it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn sn_f0a_box_reads_no_further_than_it_must() {
    const OFFERED: usize = 32 << 20;
    let r = Rig::new(35);
    for (status, path) in [("200 OK", ".one"), ("410 Gone", "/mark")] {
        let out = Arc::new(AtomicUsize::new(0));
        let o = out.clone();
        let (_s, at) = r.theirs(Arc::new(move |got: &Got| got.path.ends_with(path).then(|| Out::Pour(open_ended(status), OFFERED, o.clone())))).await;
        if path == ".one" {
            assert_eq!(at.one(slot(), &r.f.m).await, Err(failed(HbpError::WrongBytes(BlobError::BadCipherLen))));
        } else {
            assert_eq!(at.mark(&Signer::Member(r.pass()), slot(), &r.f.m.id).await, Err(BoxNo::Other(Refused::Other(410))));
        }
        // What the system takes on its own stays well below.
        let went = out.load(Ordering::SeqCst);
        assert!(went < OFFERED / 2, "{path}: {went} bytes went out");
    }
}

/// Watches an upload and, once `most` bytes of a body went out, takes the yes back or gives
/// the upload up.
struct Until {
    most: u64,
    gives_up: bool,
    open: Arc<AtomicBool>,
    went: AtomicU64,
}

impl UploadObserver for Until {
    fn sent(&self, bytes: u64) {
        self.went.store(bytes, Ordering::SeqCst);
        if bytes >= self.most && !self.gives_up {
            self.open.store(false, Ordering::SeqCst);
        }
    }
    fn cancelled(&self) -> bool {
        self.gives_up && self.went.load(Ordering::SeqCst) >= self.most
    }
    fn piece_size(&self) -> u64 {
        64 * 1024
    }
}

/// A yes taken back ends a body that is on its way, in both directions: one request can run
/// for many minutes.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn sn_f0a_box_a_no_ends_a_body_on_its_way() {
    let r = Rig::shut(36);
    let open = Arc::new(AtomicBool::new(true));
    let o = open.clone();
    r.c.let_boxes(Arc::new(move |_: &str, _: &str, _: &str| o.load(Ordering::SeqCst)));
    let (_s, at) = r.theirs(honestly()).await;
    for (gives_up, want) in [(false, BoxNo::NotAllowed), (true, failed(HbpError::Local("cancelled".into())))] {
        open.store(true, Ordering::SeqCst);
        let obs = Arc::new(Until { most: 5 * 64 * 1024, gives_up, open: open.clone(), went: AtomicU64::new(0) });
        let end = at.put(r.pass(), slot(), &r.f.index, r.src(), &mut None, obs.clone()).await;
        assert_eq!(end, Err(want));
        assert_eq!(obs.went.load(Ordering::SeqCst), obs.most, "not one piece more of {}", r.f.ct.len());
    }

    // A range that stalls behind its first chunk, which arrived right.
    let (first, all) = (r.f.ct[..CHUNK_CIPHER as usize].to_vec(), r.f.ct.len());
    let stalls: Script = Arc::new(move |got: &Got| {
        let out = match got.path.as_str() {
            "/status" => return None,
            path if path.ends_with(".one") || path.ends_with("/have") => open_ended("200 OK"),
            _ => {
                let range = format!("Content-Range: bytes 0-{}/{all}", 2 * CHUNK_CIPHER - 1);
                [format!("HTTP/1.1 206 Partial Content\r\nConnection: close\r\n{range}\r\n\r\n").into_bytes(), first.clone()].concat()
            }
        };
        Some(Out::Drip(out))
    });
    let (_s, at) = r.theirs(stalls).await;
    let m = &r.f.m;
    let opener = blob::BlobOpener::new(&m.id, &m.key, &m.prefix, m.size, r.f.index.as_bytes().to_vec()).unwrap();
    let soon = Duration::from_secs(8);
    open.store(true, Ordering::SeqCst);
    let (o, mut handed) = (open.clone(), 0);
    let mut sink = |b: &[u8]| -> Result<(), String> {
        handed += b.len() as u64;
        o.store(false, Ordering::SeqCst);
        Ok(())
    };
    let broke = tokio::time::timeout(soon, at.read_span(slot(), m, &opener, 0, 2 * CHUNK_PLAIN, &mut sink)).await.expect("ends soon").unwrap_err();
    assert_eq!((broke.why, broke.delivered, handed), (BoxNo::NotAllowed, CHUNK_PLAIN, CHUNK_PLAIN));

    let shuts = || {
        open.store(true, Ordering::SeqCst);
        let o = open.clone();
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(300)).await;
            o.store(false, Ordering::SeqCst);
        });
    };
    shuts();
    assert_eq!(tokio::time::timeout(soon, at.one(slot(), m)).await.expect("ends soon"), Err(BoxNo::NotAllowed));
    shuts();
    let orders = Have::Orders(vec![[1; 32]]);
    let asked = at.have(r.pass(), &orders);
    assert_eq!(tokio::time::timeout(soon, asked).await.expect("ends soon"), Err(BoxNo::NotAllowed));
}

// ── whose box it is, and whose fault ────────────────────────────────────────

/// A box comes from a statement that its person, his device and the box itself signed for
/// this server, and from nothing less. Only our own box may be one before it is listed.
#[test]
fn sn_f0a_box_comes_from_a_signed_statement() {
    let r = Rig::new(37);
    let me = r.me.master();
    let good = r.lists(&r.other, "friend.test", 443, &r.key);
    let b = ServerBox::new(SERVER, &good, &me).unwrap();
    assert!(b.scope() == scope() && format!("{b:?}").contains("own: false"));
    let mine = ServerBox::new(SERVER, &r.lists(&r.me, "own.test", 443, &r.key), &me).unwrap();
    assert!(format!("{mine:?}").contains("own: true"));
    assert!(format!("{:?}", ServerBox::mine(SERVER, r.addr("own.test", 443), &me).unwrap()).contains("own: true"));

    let (mut sig, mut dsig, mut by) = (good.clone(), good.clone(), good.clone());
    sig.sig[0] ^= 1;
    dsig.dsig[0] ^= 1;
    by.by = me.clone();
    let gone = Statement::sign(&r.other.m, &r.other.d[0], SERVER, good.key, now(), &StatementBody::Gone).unwrap();
    let not_his = r.lists(&r.other, "friend.test", 443, &SigningKey::from_bytes(&[0x0e; 32]));
    for (what, listed) in [("his signature", &sig), ("his device's", &dsig), ("another person", &by), ("no box", &gone), ("no proof of the box", &not_his)] {
        assert!(ServerBox::new(SERVER, listed, &me).is_none(), "{what}");
    }
    assert!(ServerBox::new(OTHER, &good, &me).is_none(), "listed in another server");
}

/// Before the first read or upload, and before a member's pass is shown, the box says whose
/// it is, once a day. One that was given away gets nothing more.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn sn_f0a_box_given_away_is_not_used() {
    let r = Rig::new(38);
    let (h, id) = (h(), r.f.m.id.hex());
    let honest = Arc::new(r.honest(&r.me));
    let h2 = honest.clone();
    let sold: Script = Arc::new(move |got: &Got| {
        got.path.ends_with("/state").then(|| h2.sign(&h2.key, &ScopeState { owner: [9; 16], ..h2.state(false) }, &got.query))
    });
    let s = stand_in(&r.t, &honest, sold).await;
    let at = r.c.at(&r.box_at(&r.me, "own.test", s.port));
    for (what, end) in r.everything(&at).await {
        // The owner's own requests need no state: the first of them makes it.
        let want = if of_its_owner(what) { Ok(()) } else { Err(BoxNo::NotTheirs) };
        assert_eq!(end, want, "{what}");
    }
    let got = s.asked();
    let paths: Vec<String> = got.iter().map(|g| format!("{} {}", g.method, g.path)).collect();
    assert_eq!(paths, [format!("GET /s/{h}/state"), format!("PUT /s/{h}"), format!("DELETE /s/{h}"), format!("POST /s/{h}/clear")]);
    assert!(got[0].head("hbp-pass").is_none(), "asked before a pass is shown");

    let (state, idx) = (format!("/s/{h}/state"), format!("/b/{id}.idx"));
    let paths = |s: &StandIn| s.asked().into_iter().map(|g| g.path).collect::<Vec<_>>();
    let s = stand_in(&r.t, &Arc::new(r.honest(&r.other)), honestly()).await;
    let b = r.box_at(&r.other, "friend.test", s.port);
    r.c.at(&b).open(slot(), &r.f.m).await.unwrap();
    assert_eq!(paths(&s), [state.clone(), idx.clone()]);
    r.c.at(&b).open(slot(), &r.f.m).await.unwrap();
    assert_eq!(paths(&s), [idx.clone()], "not before every read");
    r.c.note_theirs_for_test(&b, now() - 86_400_000);
    r.c.at(&b).open(slot(), &r.f.m).await.unwrap();
    assert_eq!(paths(&s), [state.clone(), idx], "again after a day");
    r.c.note_theirs_for_test(&b, now() - 86_400_000);
    r.c.at(&b).state(Some(r.pass())).await.unwrap();
    assert_eq!(paths(&s), [state.clone(), state.clone()], "a pass comes second");

    // A box that has no such server says so there.
    let none: Script = Arc::new(|got: &Got| got.path.ends_with("/state").then(|| say("404 Not Found", r#"{"error":"not_found"}"#)));
    let s = stand_in(&r.t, &Arc::new(r.honest(&r.other)), none).await;
    let at = r.c.at(&r.box_at(&r.other, "friend.test", s.port));
    assert_eq!(at.open(slot(), &r.f.m).await.err(), Some(BoxNo::NotFound));
    assert_eq!(at.mark(&Signer::Member(r.pass()), slot(), &r.f.m.id).await, Ok(()), "nothing is left to mark");
    assert_eq!(paths(&s), [state.clone(), state]);
}

/// A box that does not answer, one that is busy, one that says no and a fault of our own are
/// four things: files move on from the first alone. A proxy that answers for a box that is
/// off is no answer of the box.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn sn_f0a_box_tells_whose_fault_it_was() {
    let other = |s: u16| BoxNo::Other(Refused::Other(s));
    for (want, ends) in [
        (
            Verdict::Silent,
            vec![
                failed(HbpError::Unreachable("timeout")),
                failed(HbpError::BadStatus),
                failed(HbpError::KeyChanged),
                failed(HbpError::Refused("redirect")),
                other(502),
                other(503),
                other(504),
            ],
        ),
        (Verdict::Busy, vec![BoxNo::Busy { secs: 3 }]),
        (Verdict::NotKnown, vec![BoxNo::NotKnown]),
        (
            Verdict::Refused,
            vec![
                BoxNo::NotFound,
                BoxNo::Gone(Why::Evicted),
                BoxNo::Uploading { have: 1, size: 2 },
                BoxNo::UnknownLock,
                BoxNo::PassEnded,
                BoxNo::NotTheirs,
                BoxNo::Denied { status: 403, code: "not_counted".into() },
                BoxNo::Other(Refused::NoRoom),
                other(404),
                other(500),
                failed(HbpError::BadAnswer("json")),
                failed(HbpError::WrongBytes(BlobError::ChunkHash)),
            ],
        ),
        (
            Verdict::Ours,
            vec![
                BoxNo::NotAllowed,
                failed(HbpError::Local("disk".into())),
                failed(HbpError::BadRef(BlobError::KeyMismatch)),
                failed(HbpError::Refused(HOME)),
                failed(HbpError::Refused("address")),
            ],
        ),
    ] {
        for end in ends {
            assert_eq!(end.verdict(), want, "{end:?}");
        }
    }

    let r = Rig::new(39);
    let ask = Have::Orders(vec![[1; 32]]);
    let (_s, at) = r.theirs(always(http("502 Bad Gateway", &[], b"<html>"))).await;
    assert_eq!(at.have(r.pass(), &ask).await.unwrap_err().verdict(), Verdict::Silent);
    for (status, body, want) in [
        ("502 Bad Gateway", "<html>", failed(HbpError::BadStatus)),
        ("404 Not Found", "404 page not found", failed(HbpError::BadStatus)),
        ("503 Service Unavailable", r#"{"error":"busy"}"#, BoxNo::Busy { secs: pool_wire::BUSY_S }),
    ] {
        let (s, at) = r.theirs(Arc::new(move |_: &Got| Some(say(status, body)))).await;
        assert_eq!(at.have(r.pass(), &ask).await, Err(want), "a status refused with {status}");
        assert_eq!(s.every(), ["GET /status"]);
    }
    let nobody = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap().local_addr().unwrap().port();
    let end = r.at(&r.other, "friend.test", nobody).have(r.pass(), &ask).await.unwrap_err();
    assert_eq!(end.verdict(), Verdict::Silent, "{end:?}");
}

/// A box that refuses its owner does it in the words phase 1 has for his pass, and no staff
/// is asked for another one. Its words about servers stay what they are.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn sn_f0a_box_refuses_its_owner_in_his_own_words() {
    let r = Rig::new(40);
    let w = r.writer();
    let his = |status: u16, code: &str| BoxNo::Denied { status, code: code.into() };
    for (status, word, want, (not_ours, not_counted)) in [
        ("403 Forbidden", "not_counted", his(403, "not_counted"), (false, true)),
        ("403 Forbidden", "unclaimed", his(403, "unclaimed"), (true, false)),
        ("403 Forbidden", "wrong_scope", his(403, "wrong_scope"), (true, false)),
        ("403 Forbidden", "pass_expired", his(403, "pass_expired"), (false, false)),
        ("403 Forbidden", "pass_time", his(403, "pass_time"), (false, false)),
        ("401 Unauthorized", "bad_signature", his(401, "bad_signature"), (false, false)),
        ("401 Unauthorized", "time", his(401, "time"), (false, false)),
        ("507 Insufficient Storage", "no_room", BoxNo::Other(Refused::NoRoom), (false, false)),
        ("403 Forbidden", "no_phrase", BoxNo::Other(Refused::NoPhrase), (false, false)),
        ("404 Not Found", "not_found", BoxNo::NotFound, (false, false)),
        ("503 Service Unavailable", "busy", BoxNo::Busy { secs: pool_wire::BUSY_S }, (false, false)),
        ("403 Forbidden", "<b>", BoxNo::Other(Refused::Other(403)), (false, false)),
    ] {
        let (_s, at) = r.ours(always(http(status, &[], format!(r#"{{"error":"{word}"}}"#).as_bytes()))).await;
        for end in [at.put_scope(&w, &r.terms()).await.err(), at.drop_scope(&w, MADE).await.err(), at.clear(&w).await.err()] {
            let end = end.unwrap();
            assert_eq!(end, want, "{word}");
            assert_eq!((end.not_ours(), end.not_counted(), end.wants_new_pass()), (not_ours, not_counted, false), "{word}");
        }
    }
}

/// The box answers the erasing of many files when they are gone, which takes longer than any
/// other small answer may.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn sn_f0a_box_has_time_to_erase() {
    let r = Rig::new(41);
    let (w, honest) = (r.writer(), Arc::new(r.honest(&r.me)));
    let h2 = honest.clone();
    let late: Script = Arc::new(move |got: &Got| match h2.answer(got) {
        Out::Say(raw) if got.path != "/status" => Some(Out::Late(Duration::from_secs(5), raw)),
        _ => None,
    });
    let s = stand_in(&r.t, &honest, late).await;
    let at = r.at(&r.me, "own.test", s.port);
    let (signer, terms) = (Signer::Owner(&w), r.terms());
    let (made, dropped, cleared, marked) =
        tokio::join!(at.put_scope(&w, &terms), at.drop_scope(&w, MADE), at.clear(&w), at.mark(&signer, slot(), &r.f.m.id));
    let freed = Ok(Freed { bytes: 7, files: 2 });
    assert!(made.is_ok(), "{:?}", made.err());
    assert_eq!((dropped, cleared), (freed.clone(), freed));
    assert_eq!(marked, Err(failed(HbpError::Unreachable("timeout"))), "premise: too long for all else");
}

// ── logs ────────────────────────────────────────────────────────────────────

/// What a log line could print of a box and its answers names no server, person, place or
/// address.
#[test]
fn sn_f0a_box_prints_nothing_of_itself() {
    let r = Rig::new(30);
    let b = r.box_at(&r.other, "friend.test", 443);
    let at = r.c.at(&b);
    let ends = [BoxNo::NotAllowed, BoxNo::NotKnown, BoxNo::Gone(Why::Removed), BoxNo::NotTheirs, BoxNo::Other(Refused::OldLock), failed(HbpError::Refused(HOME))];
    let printed = [format!("{b:?}"), format!("{at:?}"), format!("{ends:?}"), ends.iter().map(BoxNo::kind).collect::<Vec<_>>().join(" ")];
    let secret = [SERVER.to_string(), h(), b.scope().to_string(), r.other.master(), hex::encode(slot()), "friend.test".into(), b.slot(POST).map(hex::encode).unwrap()];
    for p in &printed {
        assert!(secret.iter().all(|s| !p.contains(s.as_str())), "{p}");
    }
    assert!(ServerBox::mine("conf:1", r.addr("own.test", 443), &r.me.master()).is_none(), "a meeting has no box");
}

// ── the door, asked of the store (F0a, commit 4) ────────────────────────────

/// Without a test's gate the client asks `node/box_allowed.rs`, and looks anew before every
/// request: a friend's listed box gets ours, and the first one after "Don't use" never goes.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[allow(clippy::await_holding_lock)]
async fn sn_f0a4_the_client_asks_the_store_before_each_request() {
    use super::node_offer::tests as off;
    use crate::storage::messages::server_boxes::{BoxAnswer, BoxChoice, StatementRow, StatementState};
    let _g = off::guard();
    super::box_allowed::reset_for_test();
    let r = Rig::shut(13);
    let (s, at) = r.theirs(honestly()).await;
    let ask = async || at.have(r.pass(), &Have::Orders(vec![[1; 32]])).await;
    assert_eq!(ask().await, Err(BoxNo::NotKnown), "no node runs here, so nobody can say");

    let w = off::world(Ident::new(13, 2), &[&r.other]);
    let db = w._tmp.path().join("node_offer.db").to_string_lossy().into_owned();
    let (tx, _rx) = tokio::sync::mpsc::channel(8);
    super::box_allowed::open(&r.me.dev(0), &r.me.master(), &tx, &db, &"ab".repeat(32));
    assert_eq!(ask().await, Err(BoxNo::NotAllowed), "a friend's box, and not in the list");
    let st = r.lists(&r.other, "friend.test", s.port, &r.key);
    let row = StatementRow {
        kind: st.kind.clone(),
        node_key: hex::encode(st.key),
        by: st.by.clone(),
        at_ms: st.at_ms,
        id: hex::encode(st.id(SERVER)),
        text: st.encode(),
        state: StatementState::Counts,
        own: false,
    };
    w.store.server_statement_put(SERVER, &row, 1).unwrap();
    assert!(s.every().is_empty(), "nothing until now");
    assert!(ask().await.is_ok());
    assert!(!s.every().is_empty());

    w.store.box_choice_set(SERVER, &BoxChoice { person: r.other.master(), answer: BoxAnswer::No, until_ms: 0 }, 1).unwrap();
    assert_eq!(ask().await, Err(BoxNo::NotAllowed), "at once, with a yes read a moment ago");
    assert!(s.every().is_empty());

    super::box_allowed::lose_store_for_test(&r.me.dev(0));
    assert_eq!(ask().await, Err(BoxNo::NotKnown), "a store that does not open");
    assert!(s.every().is_empty());
    super::box_allowed::reset_for_test();
}

/// A device that cannot read whether a box is allowed sends nothing, and says so in a word of
/// its own: never "not allowed", which puts a file aside until a yes that was given long ago,
/// and nothing that would count against the box.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn sn_f0a4_not_known_is_a_word_of_its_own() {
    let r = Rig::shut(14);
    let (s, at) = r.ours(honestly()).await;
    r.c.boxes_say(Arc::new(|_: &str, _: &str, _: &str| Allowed::NotKnown));
    for (what, end) in r.everything(&at).await {
        assert_eq!(end, Err(BoxNo::NotKnown), "{what}");
    }
    assert_eq!(s.accepts.load(Ordering::SeqCst), 0, "not one connection");

    // In the middle of a body, for one moment: the upload ends there all the same, and the
    // cut is not taken for the box's silence.
    let (_s, at) = r.theirs(honestly()).await;
    let (open, times) = (Arc::new(AtomicBool::new(true)), Arc::new(AtomicUsize::new(0)));
    let (o, n) = (open.clone(), times.clone());
    r.c.boxes_say(Arc::new(move |_: &str, _: &str, _: &str| {
        if o.swap(true, Ordering::SeqCst) {
            return Allowed::Yes;
        }
        n.fetch_add(1, Ordering::SeqCst);
        Allowed::NotKnown
    }));
    let obs = Arc::new(Until { most: 5 * 64 * 1024, gives_up: false, open: open.clone(), went: AtomicU64::new(0) });
    let end = at.put(r.pass(), slot(), &r.f.index, r.src(), &mut None, obs.clone()).await;
    assert_eq!(times.load(Ordering::SeqCst), 1, "premise: known again right after");
    assert_eq!(end, Err(BoxNo::NotKnown));
    assert_eq!(obs.went.load(Ordering::SeqCst), obs.most, "not one piece more");
}
