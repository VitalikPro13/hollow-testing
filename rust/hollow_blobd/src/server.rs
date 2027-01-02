//! The listener: TLS (rustls, the operator's certificate pair, reloaded when the
//! files change) or plain HTTP for a reverse proxy, a connection cap, header and
//! handshake timeouts, an idle limit and a maximum age per connection (HTTP/1 and
//! HTTP/2 alike), and the maintenance loop (idle uploads, pruning, reconcile).

use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::{Arc, Mutex, RwLock};
use std::task::{Context, Poll, ready};
use std::time::{Duration, Instant, SystemTime};

use hyper_util::rt::{TokioExecutor, TokioIo, TokioTimer};
use hyper_util::server::conn::auto;
use hyper_util::service::TowerToHyperService;
use rustls_pki_types::pem::PemObject;
use rustls_pki_types::{CertificateDer, PrivateKeyDer};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;
use tokio_rustls::rustls;

use crate::config::Tls;
use crate::{Node, http};

const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
const HEADER_TIMEOUT: Duration = Duration::from_secs(20);
const MAINTAIN_EVERY: Duration = Duration::from_secs(60);
const RECONCILE_EVERY: u64 = 7 * 86_400;
/// How often a connection checks its idle limit and age.
const CONN_TICK: Duration = Duration::from_secs(1);
/// After a graceful close starts, requests in flight get this long before the socket drops.
const CLOSE_GRACE: Duration = Duration::from_secs(30 * 60);
const SHUTDOWN_GRACE: Duration = Duration::from_secs(10);
/// How long, and for how many bytes, a connection whose answer came before the end of the
/// request's body is read on once our side of it is over ([`Linger`]). What a client has under way
/// when it is refused is its send buffer and a round trip of its line, several MiB on an ordinary one.
const LINGER: Duration = Duration::from_secs(2);
const LINGER_BYTES: u64 = 8 * 1024 * 1024;
/// Connections beyond the cap that still get an answer: a small one, or `busy` where a file is
/// asked for. A box that closed the door would read as dead. Each has a moment only, so that
/// the next in the crowd has his. One for every so many of the places.
const CROWD: usize = 4;
const CROWD_IDLE: Duration = Duration::from_secs(5);
const CROWD_AGE: Duration = Duration::from_secs(30);
/// HTTP/2 flow-control windows: the most a peer can park in RAM per connection.
const H2_WINDOW: u32 = 256 * 1024;
/// Streams per HTTP/2 connection; each open read holds a file and a send buffer.
const H2_STREAMS: u32 = 16;
const H2_SEND_BUF: usize = 32 * 1024;

pub struct Running {
    pub addr: SocketAddr,
    stop: watch::Sender<bool>,
    task: tokio::task::JoinHandle<()>,
}

impl Running {
    pub async fn shutdown(self) {
        let _ = self.stop.send(true);
        let _ = self.task.await;
    }
}

struct TlsState {
    cert: PathBuf,
    key: PathBuf,
    stamp: Option<(SystemTime, SystemTime)>,
    config: Arc<rustls::ServerConfig>,
}

fn mtime(p: &Path) -> Option<SystemTime> {
    std::fs::metadata(p).and_then(|m| m.modified()).ok()
}

pub fn load_tls(cert: &Path, key: &Path) -> Result<Arc<rustls::ServerConfig>, String> {
    let certs: Vec<CertificateDer<'static>> = CertificateDer::pem_file_iter(cert)
        .map_err(|_| "cannot read the certificate file".to_string())?
        .collect::<Result<_, _>>()
        .map_err(|_| "the certificate file is not PEM".to_string())?;
    if certs.is_empty() {
        return Err("the certificate file holds no certificate".into());
    }
    let key = PrivateKeyDer::from_pem_file(key).map_err(|_| "cannot read the private key file".to_string())?;
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut cfg = rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|_| "TLS setup failed".to_string())?
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .map_err(|_| "the certificate and key do not match".to_string())?;
    cfg.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    Ok(Arc::new(cfg))
}

/// Binds and serves until `shutdown`. The maintenance loop runs alongside.
pub async fn start(node: Arc<Node>) -> Result<Running, String> {
    let listener = TcpListener::bind(node.cfg.listen).await.map_err(|e| format!("cannot listen: {:?}", e.kind()))?;
    let addr = listener.local_addr().map_err(|_| "no local address".to_string())?;
    let tls = match &node.cfg.tls {
        Tls::Rustls { cert, key } => Some(Arc::new(RwLock::new(TlsState {
            cert: cert.clone(),
            key: key.clone(),
            stamp: mtime(cert).zip(mtime(key)),
            config: load_tls(cert, key)?,
        }))),
        Tls::Off => None,
    };
    let (stop, stop_rx) = watch::channel(false);
    tokio::spawn(watch_authority(node.clone(), stop_rx.clone()));
    let task = tokio::spawn(run(node, listener, tls, stop_rx));
    Ok(Running { addr, stop, task })
}

async fn run(node: Arc<Node>, listener: TcpListener, tls: Option<Arc<RwLock<TlsState>>>, mut stop: watch::Receiver<bool>) {
    let app = http::router(node.clone());
    let conns = Arc::new(tokio::sync::Semaphore::new(node.cfg.max_connections));
    let beyond = (node.cfg.max_connections / CROWD).max(1);
    let crowd = Arc::new(tokio::sync::Semaphore::new(beyond));
    let per_ip_map: Arc<Mutex<HashMap<IpKey, usize>>> = Arc::new(Mutex::new(HashMap::new()));
    let maint = tokio::spawn(maintain(node.clone(), tls.clone(), stop.clone()));
    loop {
        let accepted = tokio::select! {
            a = listener.accept() => a,
            _ = stop.changed() => break,
        };
        let Ok((sock, peer)) = accepted else { continue };
        // At an address's cap, or with the crowd full too, a new connection is closed at once:
        // the caps are the RAM bound.
        let (permit, crowded) = match conns.clone().try_acquire_owned() {
            Ok(p) => (p, false),
            Err(_) if crate::mutant(153) => continue,
            Err(_) => match crowd.clone().try_acquire_owned() {
                Ok(p) => (p, true),
                Err(_) => continue,
            },
        };
        let Some(per_ip) = PerIp::take(&per_ip_map, node.cfg.conns_per_ip, peer.ip()) else { continue };
        let _ = sock.set_nodelay(true);
        let act = Arc::new(Activity::new());
        let svc = TowerToHyperService::new(
            app.clone()
                .layer(axum::Extension(http::PeerIp(peer.ip())))
                .layer(axum::Extension(http::Crowd(crowded)))
                .layer(axum::middleware::from_fn_with_state(act.clone(), track)),
        );
        let tls_cfg = tls.as_ref().map(|t| t.read().unwrap_or_else(|e| e.into_inner()).config.clone());
        let limits = if crowded {
            Limits { idle: node.cfg.conn_idle.min(if crate::mutant(154) { Duration::from_secs(60) } else { CROWD_IDLE }), max_age: node.cfg.conn_max_age.min(CROWD_AGE), grace: CROWD_AGE }
        } else {
            Limits { idle: node.cfg.conn_idle, max_age: node.cfg.conn_max_age, grace: CLOSE_GRACE }
        };
        let stop = stop.clone();
        tokio::spawn(async move {
            let _permit = (permit, per_ip);
            serve_conn(sock, tls_cfg, svc, act, limits, stop).await;
        });
    }
    maint.abort();
    // Every connection holds a permit until it ends: all back = all closed.
    let all = |n: usize| u32::try_from(n).unwrap_or(u32::MAX);
    let ended = async { tokio::join!(conns.acquire_many(all(node.cfg.max_connections)), crowd.acquire_many(all(beyond))) };
    let _ = tokio::time::timeout(SHUTDOWN_GRACE + CONN_TICK, ended).await;
}

/// How long a connection may do nothing and how old it gets, and what is in flight then gets
/// this much more.
#[derive(Clone, Copy)]
struct Limits {
    idle: Duration,
    max_age: Duration,
    grace: Duration,
}

/// Requests (and response bodies) in flight on one connection, and when the last ended.
struct Activity {
    born: Instant,
    inflight: AtomicUsize,
    last_ms: AtomicU64,
    /// A request was answered with some of its body unread: the connection ends with it.
    unread: AtomicBool,
}

impl Activity {
    fn new() -> Activity {
        Activity { born: Instant::now(), inflight: AtomicUsize::new(0), last_ms: AtomicU64::new(0), unread: AtomicBool::new(false) }
    }

    fn idle_for(&self) -> Option<Duration> {
        if self.inflight.load(Ordering::SeqCst) > 0 {
            return None;
        }
        let last = Duration::from_millis(self.last_ms.load(Ordering::SeqCst));
        Some(self.born.elapsed().saturating_sub(last))
    }
}

/// One request in flight; ends when its response body is done or dropped.
struct InFlight(Arc<Activity>);

impl InFlight {
    fn begin(a: &Arc<Activity>) -> InFlight {
        a.inflight.fetch_add(1, Ordering::SeqCst);
        InFlight(a.clone())
    }
}

impl Drop for InFlight {
    fn drop(&mut self) {
        self.0.last_ms.store(self.0.born.elapsed().as_millis() as u64, Ordering::SeqCst);
        self.0.inflight.fetch_sub(1, Ordering::SeqCst);
    }
}

/// A response body that keeps its request counted as in flight until it is sent.
struct Tracked {
    inner: axum::body::Body,
    _req: InFlight,
}

impl hyper::body::Body for Tracked {
    type Data = bytes::Bytes;
    type Error = axum::Error;

    fn poll_frame(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Option<Result<hyper::body::Frame<Self::Data>, Self::Error>>> {
        std::pin::Pin::new(&mut self.inner).poll_frame(cx)
    }

    fn is_end_stream(&self) -> bool {
        self.inner.is_end_stream()
    }

    fn size_hint(&self) -> hyper::body::SizeHint {
        self.inner.size_hint()
    }
}

/// The body of an HTTP/1 request, to know whether all of it was read.
struct Arrives {
    inner: axum::body::Body,
    act: Arc<Activity>,
    ended: bool,
}

impl hyper::body::Body for Arrives {
    type Data = bytes::Bytes;
    type Error = axum::Error;

    fn poll_frame(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Result<hyper::body::Frame<Self::Data>, Self::Error>>> {
        let frame = ready!(Pin::new(&mut self.inner).poll_frame(cx));
        self.ended |= frame.is_none();
        Poll::Ready(frame)
    }

    fn is_end_stream(&self) -> bool {
        self.inner.is_end_stream()
    }

    fn size_hint(&self) -> hyper::body::SizeHint {
        self.inner.size_hint()
    }
}

impl Drop for Arrives {
    fn drop(&mut self) {
        if !self.ended && !hyper::body::Body::is_end_stream(&self.inner) {
            self.act.unread.store(true, Ordering::SeqCst);
        }
    }
}

/// The socket of a connection. Closing one that still receives makes some systems throw away
/// the answer on the other side, and the app reads "unreachable" where the box said why. So
/// where a request was refused before its body was read, our side ends first and what still
/// comes is thrown away for a moment.
struct Linger {
    sock: TcpStream,
    act: Arc<Activity>,
    ending: Option<(Pin<Box<tokio::time::Sleep>>, u64)>,
}

impl AsyncRead for Linger {
    fn poll_read(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.sock).poll_read(cx, buf)
    }
}

impl AsyncWrite for Linger {
    fn poll_write(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<std::io::Result<usize>> {
        Pin::new(&mut self.sock).poll_write(cx, buf)
    }

    fn poll_write_vectored(mut self: Pin<&mut Self>, cx: &mut Context<'_>, bufs: &[std::io::IoSlice<'_>]) -> Poll<std::io::Result<usize>> {
        Pin::new(&mut self.sock).poll_write_vectored(cx, bufs)
    }

    fn is_write_vectored(&self) -> bool {
        self.sock.is_write_vectored()
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.sock).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        let this = self.get_mut();
        if this.ending.is_none() {
            ready!(Pin::new(&mut this.sock).poll_shutdown(cx))?;
            if !this.act.unread.load(Ordering::SeqCst) {
                return Poll::Ready(Ok(()));
            }
        }
        let (until, left) = this.ending.get_or_insert_with(|| (Box::pin(tokio::time::sleep(LINGER)), LINGER_BYTES));
        let mut junk = [0u8; 8 * 1024];
        while *left > 0 && until.as_mut().poll(cx).is_pending() {
            let mut buf = ReadBuf::new(&mut junk);
            // An error or the other side's end: nothing more comes.
            if ready!(Pin::new(&mut this.sock).poll_read(cx, &mut buf)).is_err() || buf.filled().is_empty() {
                break;
            }
            *left = left.saturating_sub(buf.filled().len() as u64);
        }
        Poll::Ready(Ok(()))
    }
}

async fn track(
    axum::extract::State(act): axum::extract::State<Arc<Activity>>,
    req: axum::extract::Request,
    next: axum::middleware::Next,
) -> axum::response::Response {
    let held = InFlight::begin(&act);
    // An HTTP/2 stream ends by itself and its connection goes on.
    let req = if req.version() <= axum::http::Version::HTTP_11 {
        req.map(|b| axum::body::Body::new(Arrives { inner: b, act: act.clone(), ended: false }))
    } else {
        req
    };
    let r = next.run(req).await;
    r.map(|b| axum::body::Body::new(Tracked { inner: b, _req: held }))
}

/// An address as the per-address cap counts it: a v4 address (v4-mapped v6 unmapped
/// first), or a v6 /64. Held in RAM for the connection's life only, never logged.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub enum IpKey {
    V4([u8; 4]),
    V6([u8; 8]),
}

pub fn ip_key(ip: IpAddr) -> IpKey {
    match ip {
        IpAddr::V4(v4) => IpKey::V4(v4.octets()),
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => IpKey::V4(v4.octets()),
            None => {
                let mut p = [0u8; 8];
                p.copy_from_slice(&v6.octets()[..8]);
                IpKey::V6(p)
            }
        },
    }
}

/// One address's share of the connection slots; at most one map entry per open
/// connection, so the map is bounded by the connection cap.
pub struct PerIp {
    key: Option<IpKey>,
    map: Arc<Mutex<HashMap<IpKey, usize>>>,
}

impl PerIp {
    pub fn take(map: &Arc<Mutex<HashMap<IpKey, usize>>>, cap: Option<usize>, ip: IpAddr) -> Option<PerIp> {
        let Some(cap) = cap else { return Some(PerIp { key: None, map: map.clone() }) };
        let key = ip_key(ip);
        let mut m = map.lock().unwrap_or_else(|e| e.into_inner());
        let c = m.entry(key).or_insert(0);
        if *c >= cap {
            return None;
        }
        *c += 1;
        Some(PerIp { key: Some(key), map: map.clone() })
    }
}

impl Drop for PerIp {
    fn drop(&mut self) {
        if let Some(k) = self.key {
            let mut m = self.map.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(c) = m.get_mut(&k) {
                *c = c.saturating_sub(1);
                if *c == 0 {
                    m.remove(&k);
                }
            }
        }
    }
}

fn builder() -> auto::Builder<TokioExecutor> {
    let mut b = auto::Builder::new(TokioExecutor::new());
    b.http1().timer(TokioTimer::new()).header_read_timeout(HEADER_TIMEOUT).max_buf_size(64 * 1024);
    b.http2()
        .timer(TokioTimer::new())
        .max_concurrent_streams(H2_STREAMS)
        .initial_stream_window_size(H2_WINDOW)
        .initial_connection_window_size(H2_WINDOW)
        .max_send_buf_size(H2_SEND_BUF)
        .max_header_list_size(64 * 1024)
        .keep_alive_interval(Some(Duration::from_secs(30)))
        .keep_alive_timeout(Duration::from_secs(20));
    b
}

async fn serve_conn(
    sock: TcpStream,
    tls: Option<Arc<rustls::ServerConfig>>,
    svc: TowerToHyperService<axum::Router>,
    act: Arc<Activity>,
    limits: Limits,
    stop: watch::Receiver<bool>,
) {
    let sock = Linger { sock, act: act.clone(), ending: None };
    match tls {
        None => drive(TokioIo::new(sock), svc, act, limits, stop).await,
        Some(cfg) => {
            let acceptor = tokio_rustls::TlsAcceptor::from(cfg);
            let Ok(Ok(stream)) = tokio::time::timeout(HANDSHAKE_TIMEOUT, acceptor.accept(sock)).await else { return };
            drive(TokioIo::new(stream), svc, act, limits, stop).await
        }
    }
}

/// Serves one connection until it ends. A connection with nothing in flight for
/// `idle`, or older than `max_age`, is closed gracefully (HTTP/2 GOAWAY, HTTP/1 after
/// the current response); what is still in flight gets `grace`, then the
/// socket drops. HTTP/2 pings never count as activity.
async fn drive<I>(io: I, svc: TowerToHyperService<axum::Router>, act: Arc<Activity>, limits: Limits, mut stop: watch::Receiver<bool>)
where
    I: hyper::rt::Read + hyper::rt::Write + Unpin + Send + 'static,
{
    let Limits { idle, max_age, grace } = limits;
    let b = builder();
    let conn = b.serve_connection_with_upgrades(io, svc);
    tokio::pin!(conn);
    let mut tick = tokio::time::interval(CONN_TICK);
    let mut deadline: Option<Instant> = None;
    let mut stopping = false;
    loop {
        tokio::select! {
            _ = conn.as_mut() => return,
            _ = tick.tick() => {
                if deadline.is_some_and(|d| Instant::now() >= d) {
                    return;
                }
                let quiet = act.idle_for().is_some_and(|d| d >= idle);
                if deadline.is_none() && (quiet || act.born.elapsed() >= max_age) {
                    conn.as_mut().graceful_shutdown();
                    deadline = Some(Instant::now() + grace);
                }
            }
            r = stop.changed(), if !stopping => {
                stopping = true;
                if r.is_ok() || *stop.borrow() {
                    if deadline.is_none() {
                        conn.as_mut().graceful_shutdown();
                    }
                    let soon = Instant::now() + SHUTDOWN_GRACE;
                    deadline = Some(deadline.map_or(soon, |d| d.min(soon)));
                }
            }
        }
    }
}

async fn maintain(node: Arc<Node>, tls: Option<Arc<RwLock<TlsState>>>, mut stop: watch::Receiver<bool>) {
    let mut last_stats = (node.clock)();
    loop {
        node.nonces.prune((node.clock)() as i64);
        let aborted = http::abort_idle_uploads(&node).await;
        let now = (node.clock)();
        let due = http::db(&node, move |s| {
            s.prune(now)?;
            let last = s.kv_get("reconciled_at")?.and_then(|v| v.try_into().ok()).map(u64::from_le_bytes).unwrap_or(0);
            if now.saturating_sub(last) < RECONCILE_EVERY {
                return Ok(None);
            }
            let r = s.reconcile()?;
            s.kv_set("reconciled_at", &now.to_le_bytes())?;
            Ok::<_, crate::store::StoreErr>(Some(r))
        })
        .await;
        match due {
            Ok(Some((rows, files))) => crate::info!("reconcile: {rows} index rows and {files} files repaired"),
            Ok(None) => {}
            Err(e) => crate::info!("maintenance failed: {}", if let crate::store::StoreErr::Io(k) = e { format!("{k:?}") } else { "index".into() }),
        }
        if let Err(e) = crate::servers::tidy(&node).await {
            crate::info!("housekeeping failed: {}", e.describe());
        }
        if aborted > 0 {
            crate::info!("aborted {aborted} idle uploads");
        }
        if let Some(t) = &tls {
            reload_tls(t);
        }
        if now.saturating_sub(last_stats) >= 3600 {
            last_stats = now;
            let s = &node.stats;
            crate::info!(
                "last hour: {} reads, {} stored, {} refused",
                s.reads.swap(0, Ordering::Relaxed),
                s.stored.swap(0, Ordering::Relaxed),
                s.refused.swap(0, Ordering::Relaxed)
            );
        }
        tokio::select! {
            _ = tokio::time::sleep(MAINTAIN_EVERY) => {}
            _ = stop.changed() => return,
        }
    }
}

/// Picks up the operator CLI's writes to the authority (a setup token, a release):
/// every 2 s while unclaimed, so a fresh token works at once, every 30 s after.
async fn watch_authority(node: Arc<Node>, mut stop: watch::Receiver<bool>) {
    loop {
        node.reload_authority_if_changed().await;
        let wait = if node.authority().scope().is_none() { Duration::from_secs(2) } else { Duration::from_secs(30) };
        tokio::select! {
            _ = tokio::time::sleep(wait) => {}
            _ = stop.changed() => return,
        }
    }
}

/// certbot renews in place; a changed pair is picked up for new connections.
fn reload_tls(t: &RwLock<TlsState>) {
    let (cert, key, stamp) = {
        let s = t.read().unwrap_or_else(|e| e.into_inner());
        (s.cert.clone(), s.key.clone(), s.stamp)
    };
    let now = mtime(&cert).zip(mtime(&key));
    if now.is_none() || now == stamp {
        return;
    }
    match load_tls(&cert, &key) {
        Ok(cfg) => {
            let mut s = t.write().unwrap_or_else(|e| e.into_inner());
            s.config = cfg;
            s.stamp = now;
            crate::info!("certificate reloaded");
        }
        // A half-written pair keeps the old one; the next pass tries again.
        Err(e) => crate::info!("certificate reload failed: {e}"),
    }
}

#[cfg(test)]
mod tests {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    use super::*;
    use crate::it::{TestNode, config, parse_response};

    /// A refusal that needs no body reaches a client that goes on sending it: no reset, which
    /// some systems answer by throwing away what the box said. And the box waits for the rest
    /// for a moment only.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_refusal_reaches_a_client_that_is_still_sending() {
        let n = TestNode::start(config("linger")).await;
        let begin = async || {
            let mut sock = TcpStream::connect(n.addr).await.unwrap();
            let head = format!("PUT /b/{} HTTP/1.1\r\nHost: x\r\nContent-Length: 600016\r\n\r\n", "ab".repeat(32));
            sock.write_all(head.as_bytes()).await.unwrap();
            sock.write_all(&[0u8; 100_000]).await.unwrap();
            // By now the box has answered and ended its side.
            tokio::time::sleep(Duration::from_millis(500)).await;
            sock
        };
        let mut sock = begin().await;
        for _ in 0..5 {
            sock.write_all(&[0u8; 100_000]).await.expect("still taken");
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        let mut buf = Vec::new();
        sock.read_to_end(&mut buf).await.expect("an end and no reset");
        let r = parse_response(&buf, false);
        assert_eq!((r.status, r.error().as_str()), (400, "index_required"));

        let mut sock = begin().await;
        let born = Instant::now();
        while sock.write_all(b"x").await.is_ok() {
            assert!(born.elapsed() < Duration::from_secs(15), "a trickle holds the connection");
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        n.stop().await;
    }

    #[test]
    fn addresses_count_by_v4_or_v6_slash_64_and_mapped_v4_unmaps() {
        let a: IpAddr = "2001:db8:1:2:aaaa::1".parse().unwrap();
        let b: IpAddr = "2001:db8:1:2:bbbb::9".parse().unwrap();
        let c: IpAddr = "2001:db8:1:3::1".parse().unwrap();
        assert_eq!(ip_key(a), ip_key(b));
        assert_ne!(ip_key(a), ip_key(c));
        let v4: IpAddr = "192.0.2.7".parse().unwrap();
        let mapped: IpAddr = "::ffff:192.0.2.7".parse().unwrap();
        assert_eq!(ip_key(v4), ip_key(mapped));
    }

    #[test]
    fn the_per_address_cap_holds_and_frees() {
        let map = Arc::new(Mutex::new(HashMap::new()));
        let ip: IpAddr = "192.0.2.7".parse().unwrap();
        let held: Vec<_> = (0..3).map(|_| PerIp::take(&map, Some(3), ip).unwrap()).collect();
        assert!(PerIp::take(&map, Some(3), ip).is_none());
        assert!(PerIp::take(&map, Some(3), "192.0.2.8".parse().unwrap()).is_some());
        drop(held);
        assert!(map.lock().unwrap().is_empty(), "entries leave with their connections");
        assert!(PerIp::take(&map, Some(3), ip).is_some());
        assert!(PerIp::take(&map, None, ip).is_some());
    }
}
