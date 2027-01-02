//! Open reads. One that names a place (`Hbp-Place`) is answered by the live holders of exactly
//! that place, one without it by the box's own scope alone, and neither ever by the other:
//! the slot is its uploader's word, so a blob under a false one is nowhere to be found, and
//! the owner's backup of a file never keeps it up in a server that removed it.

use std::io::SeekFrom;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use axum::body::Body;
use axum::extract::{Path, State};
use axum::http::{HeaderMap, HeaderValue, Method, StatusCode, header};
use axum::response::Response;
use bytes::Bytes;
use futures_util::StreamExt;
use tokio::io::{AsyncReadExt, AsyncSeekExt};

use crate::blobfmt::BlobId;
use crate::http::{Shared, db, err, no, store_err};
use crate::node::pool_wire::{Absent, MAX_ONE_BYTES, Place, Refused, Why};
use crate::range::{self, RangeReq};
use crate::servers::{scope_key, servers};
use crate::store::{At, StoreErr, idx_path};
use crate::{Node, envelope};

/// What of a blob is asked for.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Part {
    Blob,
    Index,
    /// The index and the bytes behind it, for a small blob.
    One,
}

/// Bytes of one upload that were checked while their body still comes, for `have`: a reader
/// waits for the box as long as that number moves, and a part alone can take minutes.
pub(crate) struct Arriving {
    node: Shared,
    upload: [u8; 16],
    bytes: u64,
}

impl Arriving {
    pub(crate) fn new(node: &Shared, upload: &[u8; 16]) -> Arriving {
        Arriving { node: node.clone(), upload: *upload, bytes: 0 }
    }

    pub(crate) fn add(&mut self, n: u64) {
        self.bytes += n;
        *self.node.arriving.lock().unwrap_or_else(|e| e.into_inner()).entry(self.upload).or_insert(0) += n;
    }
}

impl Drop for Arriving {
    fn drop(&mut self) {
        let mut m = self.node.arriving.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(n) = m.get_mut(&self.upload) {
            *n = n.saturating_sub(if crate::mutant(54) { 0 } else { self.bytes });
            if *n == 0 {
                m.remove(&self.upload);
            }
        }
    }
}

/// What the box says instead of the bytes; `None` = it has them.
pub(crate) fn absent(node: &Node, at: At) -> Option<Absent> {
    Some(match at {
        At::Here => return None,
        At::Uploading { upload, have, size } => {
            let coming = node.arriving.lock().unwrap_or_else(|e| e.into_inner()).get(&upload).copied().unwrap_or(0);
            Absent::Uploading { have: have.saturating_add(if crate::mutant(52) { 0 } else { coming }).min(if crate::mutant(53) { u64::MAX } else { size }), size }
        }
        At::Evicted => Absent::Gone(Why::Evicted),
        At::Deleted => Absent::Gone(Why::Deleted),
        At::Removed => Absent::Gone(Why::Removed),
        At::Nothing => Absent::NotFound,
    })
}

/// Counts what a scope sends, until the maintenance or a state asks for it.
fn sent_by(node: &Node, scope: [u8; 32]) -> Arc<AtomicU64> {
    node.sent.lock().unwrap_or_else(|e| e.into_inner()).entry(scope).or_default().clone()
}

pub(crate) async fn get_blob(State(node): State<Shared>, Path(name): Path<String>, method: Method, headers: HeaderMap) -> Response {
    let not_found = || no(Refused::Absent(Absent::NotFound));
    let (stem, part) = match name.rsplit_once('.') {
        Some((s, "idx")) => (s, Part::Index),
        Some((s, "one")) => (s, Part::One),
        _ => (name.as_str(), Part::Blob),
    };
    let Some(id) = BlobId::parse(stem) else { return not_found() };
    let place = match envelope::single(&headers, "hbp-place") {
        Ok(None) => None,
        Ok(Some(v)) => match Place::parse(v) {
            Some(p) => Some(p),
            None if crate::mutant(43) => None,
            None => return no(Refused::BadBody),
        },
        Err(_) if crate::mutant(44) => None,
        Err(_) => return no(Refused::BadBody),
    };
    let (found, sent) = match place {
        Some(p) => {
            if let Err(r) = servers(&node)
                && !crate::mutant(45)
            {
                return r;
            }
            let Some(h) = scope_key(&p.scope) else { return not_found() };
            let at = db(&node, move |s| {
                if crate::mutant(46) {
                    s.touch_read(&id, 20_900 * 86_400)?;
                }
                let at = if crate::mutant(47) || s.has_scope(&h)? { s.at_place(&h, &p.slot, &id, None)? } else { At::Nothing };
                Ok::<_, StoreErr>((at, s.blob_path(&id)))
            })
            .await;
            match at {
                Ok((at, path)) => match absent(&node, at) {
                    None => (path, Some(sent_by(&node, h))),
                    Some(a) => return no(Refused::Absent(a)),
                },
                Err(e) => return store_err(&e),
            }
        }
        None => {
            let now = (node.clock)();
            let own = db(&node, move |s| {
                let own = s.is_own(&id)? || (crate::mutant(48) && s.blob(&id)?.is_some());
                if own && part != Part::Index {
                    // A disk too full to note the day still serves the bytes.
                    let _ = s.touch_read(&id, now);
                }
                Ok::<_, StoreErr>(own.then(|| s.blob_path(&id)))
            })
            .await;
            match own {
                Ok(Some(path)) => (path, None),
                Ok(None) => return not_found(),
                Err(e) => return store_err(&e),
            }
        }
    };
    let open = async |path: std::path::PathBuf| {
        let file = tokio::fs::File::open(&path).await.ok()?;
        let len = file.metadata().await.ok()?.len();
        Some((file, len))
    };
    let first = if part == Part::Blob { found.clone() } else { idx_path(&found) };
    let Some((mut file, mut len)) = open(first).await else { return not_found() };
    let mut rest = None;
    if part == Part::One {
        let Some((body, n)) = open(found).await else { return not_found() };
        if (!crate::mutant(50) && n > MAX_ONE_BYTES) || (crate::mutant(51) && n == MAX_ONE_BYTES) {
            return no(Refused::BodyTooLarge);
        }
        len += n;
        rest = Some(body);
    }
    let etag = format!("\"{}\"", id.hex());
    let range_header = headers.get(header::RANGE).map(|v| v.as_bytes());
    let mut req = if (part != Part::Blob && !crate::mutant(49)) || len == 0 { RangeReq::Full } else { range::parse(range_header, len) };
    if matches!(req, RangeReq::Partial { .. })
        && headers.get(header::IF_RANGE).is_some_and(|v| v.as_bytes() != etag.as_bytes())
    {
        req = RangeReq::Full;
    }
    if headers.get_all(header::RANGE).iter().count() > 1 {
        req = RangeReq::Refused;
    }
    node.stats.reads.fetch_add(1, Ordering::Relaxed);
    let (status, start, count) = match req {
        RangeReq::Full => (StatusCode::OK, 0, len),
        RangeReq::Partial { start, end } => (StatusCode::PARTIAL_CONTENT, start, end - start + 1),
        RangeReq::Unsatisfiable | RangeReq::Refused => {
            let mut r = err(StatusCode::RANGE_NOT_SATISFIABLE, if req == RangeReq::Refused { "one_range_only" } else { "range" });
            if let Ok(v) = HeaderValue::from_str(&format!("bytes */{len}")) {
                r.headers_mut().insert(header::CONTENT_RANGE, v);
            }
            return r;
        }
    };
    let body = if method == Method::HEAD {
        Body::empty()
    } else {
        if start > 0 && file.seek(SeekFrom::Start(start)).await.is_err() {
            return err(StatusCode::INTERNAL_SERVER_ERROR, "storage");
        }
        match rest {
            Some(rest) => Body::from_stream(file_stream(file, sent.clone()).chain(file_stream(rest, sent))),
            None => Body::from_stream(file_stream(file.take(count), sent)),
        }
    };
    let mut r = Response::new(body);
    *r.status_mut() = status;
    let h = r.headers_mut();
    h.insert(header::CONTENT_TYPE, HeaderValue::from_static("application/octet-stream"));
    h.insert(header::ACCEPT_RANGES, HeaderValue::from_static(if part == Part::Blob { "bytes" } else { "none" }));
    h.insert("x-content-type-options", HeaderValue::from_static("nosniff"));
    if let Ok(v) = HeaderValue::from_str(&etag) {
        h.insert(header::ETAG, v);
    }
    if let Ok(v) = HeaderValue::from_str(&count.to_string()) {
        h.insert(header::CONTENT_LENGTH, v);
    }
    if status == StatusCode::PARTIAL_CONTENT
        && let Ok(v) = HeaderValue::from_str(&format!("bytes {start}-{}/{len}", start + count - 1))
    {
        h.insert(header::CONTENT_RANGE, v);
    }
    r
}

/// A file reader as a body stream of 32 KiB frames, each counted as it goes out.
fn file_stream<R: tokio::io::AsyncRead + Unpin + Send + 'static>(
    reader: R,
    sent: Option<Arc<AtomicU64>>,
) -> impl futures_util::Stream<Item = Result<Bytes, std::io::Error>> + Send {
    futures_util::stream::unfold((reader, vec![0u8; 32 * 1024], sent), |(mut r, mut buf, sent)| async move {
        match r.read(&mut buf).await {
            Ok(0) => None,
            Ok(n) => {
                if let Some(s) = &sent {
                    s.fetch_add(if crate::mutant(55) { 0 } else { n as u64 }, Ordering::Relaxed);
                }
                Some((Ok(Bytes::copy_from_slice(&buf[..n])), (r, buf, sent)))
            }
            Err(e) => Some((Err(e), (r, buf, sent))),
        }
    })
}
