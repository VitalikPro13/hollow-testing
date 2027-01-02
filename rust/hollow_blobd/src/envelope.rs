//! The write envelope's node half (S3 DESIGN_V2 A6 steps 1, 2 and 8): strict header
//! parsing, the node-time window, and the nonce cache. The pass and signature checks
//! (steps 3-7) live in the shared `hbp_auth` so the app and the node agree byte for byte.
//!
//! Headers: `Hbp-Pass` (the pass wire form), `Hbp-Sig` (128 lowercase hex), `Hbp-Time`
//! (unix seconds in NODE time, decimal), `Hbp-Nonce` (32 lowercase hex), `Hbp-Body`
//! (64 lowercase hex, SHA-256 of a JSON body, admin routes only).

use std::collections::HashMap;
use std::sync::Mutex;

use axum::http::HeaderMap;

use crate::node::hbp_auth::{CLOCK_WINDOW_S, HbpRequest, MAX_PASS_WIRE, NONCE_LEN};

/// A nonce is kept this long, past the window on both sides of its stamp.
pub const NONCE_KEEP_S: i64 = 600;
/// Nonces one device may hold at once; a full cache refuses, never forgets one early.
pub const NONCES_PER_DEVICE: usize = 4096;
/// And the devices of one server's people together: whoever holds its change key can sign
/// passes for any number of them. Past half of it only devices with few in there get more, so
/// that some busy ones keep nobody out.
pub const NONCES_PER_SERVER: usize = 100_000;
const FEW_NONCES: usize = 16;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EnvRefusal {
    /// A header is missing, repeated or not in its exact form.
    Malformed,
    /// No `Hbp-Pass` at all.
    Unauthenticated,
    /// `Hbp-Time` more than five minutes from the node's clock.
    Time,
}

/// One header, present exactly once, visible ASCII.
pub fn single<'a>(headers: &'a HeaderMap, name: &str) -> Result<Option<&'a str>, EnvRefusal> {
    let mut it = headers.get_all(name).iter();
    let Some(v) = it.next() else { return Ok(None) };
    if it.next().is_some() {
        return Err(EnvRefusal::Malformed);
    }
    let s = v.to_str().map_err(|_| EnvRefusal::Malformed)?;
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_graphic()) {
        return Err(EnvRefusal::Malformed);
    }
    Ok(Some(s))
}

/// Decimal, no sign, no leading zero, at most 19 digits (fits u64 without wrapping).
pub fn parse_decimal(s: &str) -> Option<u64> {
    if s.is_empty() || s.len() > 19 || !s.bytes().all(|b| b.is_ascii_digit()) || (s.len() > 1 && s.starts_with('0')) {
        return None;
    }
    s.parse().ok()
}

pub fn lower_hex<const N: usize>(s: &str) -> Option<[u8; N]> {
    if s.len() != 2 * N || !s.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)) {
        return None;
    }
    let mut out = [0u8; N];
    hex::decode_to_slice(s, &mut out).ok()?;
    Some(out)
}

/// The parsed envelope, owning what [`HbpRequest`] borrows.
#[derive(Debug, Clone)]
pub struct Envelope {
    pub pass: String,
    pub sig: [u8; 64],
    pub time: i64,
    pub nonce: [u8; NONCE_LEN],
    pub body_binding: Option<[u8; 32]>,
}

/// Steps 1 and 2: every header in its exact form, then the stamp within five
/// minutes of the node's own clock.
pub fn parse(headers: &HeaderMap, node_now: i64) -> Result<Envelope, EnvRefusal> {
    let pass = single(headers, "hbp-pass")?.ok_or(EnvRefusal::Unauthenticated)?;
    if pass.len() > MAX_PASS_WIRE {
        return Err(EnvRefusal::Malformed);
    }
    let sig = lower_hex::<64>(single(headers, "hbp-sig")?.ok_or(EnvRefusal::Malformed)?).ok_or(EnvRefusal::Malformed)?;
    let time = parse_decimal(single(headers, "hbp-time")?.ok_or(EnvRefusal::Malformed)?)
        .filter(|t| *t <= i64::MAX as u64)
        .ok_or(EnvRefusal::Malformed)? as i64;
    let nonce =
        lower_hex::<NONCE_LEN>(single(headers, "hbp-nonce")?.ok_or(EnvRefusal::Malformed)?).ok_or(EnvRefusal::Malformed)?;
    let body_binding = match single(headers, "hbp-body")? {
        None => None,
        Some(v) => Some(lower_hex::<32>(v).ok_or(EnvRefusal::Malformed)?),
    };
    if time.abs_diff(node_now) > CLOCK_WINDOW_S as u64 {
        return Err(EnvRefusal::Time);
    }
    Ok(Envelope { pass: pass.to_string(), sig, time, nonce, body_binding })
}

impl Envelope {
    pub(crate) fn request<'a>(&'a self, method: &'a str, path: &'a str, query: &'a str, cl: u64, body_hash: Option<[u8; 32]>) -> HbpRequest<'a> {
        HbpRequest {
            method,
            path,
            query,
            content_length: cl,
            body_binding: self.body_binding,
            body_hash,
            hbp_time: self.time,
            nonce: self.nonce,
            pass: &self.pass,
            sig: self.sig,
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
pub enum NonceErr {
    Replay,
    Full,
}

/// Step 8: used nonces per device, RAM only, entered only after the signatures held
/// (so a stranger fills nothing). Lost at a restart: every write is idempotent (A10).
#[derive(Default)]
pub struct NonceCache {
    m: Mutex<Nonces>,
}

type Seen = HashMap<[u8; NONCE_LEN], i64>;

#[derive(Default)]
struct Nonces {
    /// By the server of the pass, `None` for the box's owner, and the device.
    by_device: HashMap<(Option<[u8; 32]>, String), Seen>,
    /// How many each server's devices have in there.
    by_server: HashMap<[u8; 32], usize>,
}

impl Nonces {
    fn less(&mut self, server: &Option<[u8; 32]>, n: usize) {
        if let Some(server) = server
            && let Some(all) = self.by_server.get_mut(server)
        {
            *all = all.saturating_sub(n);
            if *all == 0 {
                self.by_server.remove(server);
            }
        }
    }
}

/// Forgets what is over: how many went.
fn forget(seen: &mut Seen, now: i64) -> usize {
    let before = seen.len();
    seen.retain(|_, until| *until > now);
    before - seen.len()
}

impl NonceCache {
    pub fn check_and_insert(&self, device: &str, nonce: &[u8; NONCE_LEN], stamp: i64, now: i64) -> Result<(), NonceErr> {
        self.take(None, device, nonce, stamp, now)
    }

    /// The same for a device with a pass of a server.
    pub fn take(
        &self,
        server: Option<[u8; 32]>,
        device: &str,
        nonce: &[u8; NONCE_LEN],
        stamp: i64,
        now: i64,
    ) -> Result<(), NonceErr> {
        let mut m = self.m.lock().unwrap_or_else(|e| e.into_inner());
        let (key, mut held) = ((server, device.to_string()), 0);
        if let Some(seen) = m.by_device.get_mut(&key) {
            let gone = forget(seen, now);
            held = seen.len();
            let verdict = if seen.contains_key(nonce) {
                Err(NonceErr::Replay)
            } else if seen.len() >= NONCES_PER_DEVICE {
                Err(NonceErr::Full)
            } else {
                Ok(())
            };
            m.less(&server, if crate::mutant(142) { 0 } else { gone });
            verdict?;
        }
        if let Some(server) = server {
            let all = m.by_server.entry(server).or_insert(0);
            if (!crate::mutant(140) && *all >= NONCES_PER_SERVER) || (!crate::mutant(141) && *all >= NONCES_PER_SERVER / 2 && held >= FEW_NONCES) {
                return Err(NonceErr::Full);
            }
            *all += 1;
        }
        m.by_device.entry(key).or_default().insert(*nonce, stamp.max(now).saturating_add(NONCE_KEEP_S));
        Ok(())
    }

    pub fn prune(&self, now: i64) {
        let mut m = self.m.lock().unwrap_or_else(|e| e.into_inner());
        let mut went = Vec::new();
        m.by_device.retain(|(server, _), seen| {
            went.push((*server, forget(seen, now)));
            !seen.is_empty()
        });
        for (server, n) in went {
            m.less(&server, if crate::mutant(143) { 0 } else { n });
        }
    }

    /// Nonces of a device of the box's owner.
    pub fn len(&self, device: &str) -> usize {
        self.m.lock().unwrap_or_else(|e| e.into_inner()).by_device.get(&(None, device.to_string())).map_or(0, |s| s.len())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const NOW: i64 = 1_800_000_000;

    fn headers(pairs: &[(&str, String)]) -> HeaderMap {
        let mut h = HeaderMap::new();
        for (k, v) in pairs {
            h.append(axum::http::HeaderName::from_bytes(k.as_bytes()).unwrap(), v.parse().unwrap());
        }
        h
    }

    fn good() -> Vec<(&'static str, String)> {
        vec![
            ("Hbp-Pass", "eyJ2IjoxfQ".into()),
            ("Hbp-Sig", "ab".repeat(64)),
            ("Hbp-Time", NOW.to_string()),
            ("Hbp-Nonce", "cd".repeat(16)),
        ]
    }

    #[test]
    fn a_well_formed_envelope_parses() {
        let e = parse(&headers(&good()), NOW).unwrap();
        assert_eq!((e.time, e.nonce, e.body_binding), (NOW, [0xcd; 16], None));
        let mut with_body = good();
        with_body.push(("Hbp-Body", "ef".repeat(32)));
        assert_eq!(parse(&headers(&with_body), NOW).unwrap().body_binding, Some([0xef; 32]));
    }

    #[test]
    fn five_minutes_of_node_time() {
        for (t, ok) in [(NOW - 300, true), (NOW + 300, true), (NOW - 301, false), (NOW + 301, false)] {
            let mut h = good();
            h[2].1 = t.to_string();
            assert_eq!(parse(&headers(&h), NOW).err(), if ok { None } else { Some(EnvRefusal::Time) });
        }
    }

    #[test]
    fn header_shapes_are_exact() {
        let upper = "AB".repeat(64);
        let long_pass = "A".repeat(MAX_PASS_WIRE + 1);
        for (name, bad) in [
            ("Hbp-Time", "+1800000000"),
            ("Hbp-Time", "01800000000"),
            ("Hbp-Time", "1800000000.0"),
            ("Hbp-Time", "99999999999999999999"),
            ("Hbp-Time", "9999999999999999999"),
            ("Hbp-Nonce", "0303"),
            ("Hbp-Nonce", &"cd".repeat(17)),
            ("Hbp-Nonce", &"CD".repeat(16)),
            ("Hbp-Sig", "00"),
            ("Hbp-Sig", &upper),
            ("Hbp-Body", "00"),
            ("Hbp-Pass", &long_pass),
        ] {
            let mut h: Vec<(&str, String)> = good().into_iter().filter(|(k, _)| *k != name).collect();
            h.push((name, bad.to_string()));
            assert_eq!(parse(&headers(&h), NOW).unwrap_err(), EnvRefusal::Malformed, "{name}: {bad}");
        }
        let mut dup = good();
        dup.push(dup[3].clone());
        assert_eq!(parse(&headers(&dup), NOW).unwrap_err(), EnvRefusal::Malformed);
        let no_pass: Vec<_> = good().into_iter().skip(1).collect();
        assert_eq!(parse(&headers(&no_pass), NOW).unwrap_err(), EnvRefusal::Unauthenticated);
        for missing in 1..4 {
            let mut h = good();
            h.remove(missing);
            assert_eq!(parse(&headers(&h), NOW).unwrap_err(), EnvRefusal::Malformed);
        }
    }

    #[test]
    fn the_nonce_cache_refuses_replays_and_when_full_evicts_nothing() {
        let c = NonceCache::default();
        c.check_and_insert("d", &[1; 16], NOW, NOW).unwrap();
        assert_eq!(c.check_and_insert("d", &[1; 16], NOW, NOW + 10), Err(NonceErr::Replay));
        c.check_and_insert("e", &[1; 16], NOW, NOW).unwrap();
        for i in 1..NONCES_PER_DEVICE as u32 {
            let mut n = [0u8; 16];
            n[..4].copy_from_slice(&i.to_be_bytes());
            n[15] = 9;
            c.check_and_insert("d", &n, NOW, NOW).unwrap();
        }
        assert_eq!(c.check_and_insert("d", &[2; 16], NOW, NOW + 1), Err(NonceErr::Full));
        assert_eq!(c.check_and_insert("d", &[1; 16], NOW, NOW + 1), Err(NonceErr::Replay), "nothing was evicted");
        // Another device has its own room.
        c.check_and_insert("e", &[2; 16], NOW, NOW + 1).unwrap();
        // Once the window passes, entries age out and the device writes again.
        c.check_and_insert("d", &[2; 16], NOW + NONCE_KEEP_S, NOW + NONCE_KEEP_S).unwrap();
        c.prune(NOW + 10 * NONCE_KEEP_S);
        assert_eq!(c.len("d"), 0);
    }

    /// However many devices somebody invents for one server, they have so much room together and
    /// take none of another server's or of the owner's, and it comes back with time.
    #[test]
    fn the_devices_of_one_server_share_a_bound() {
        let c = NonceCache::default();
        let (one, two) = (Some([1; 32]), Some([2; 32]));
        c.take(one, "first", &[7; 16], NOW, NOW).unwrap();
        for i in 1..NONCES_PER_SERVER {
            c.take(one, &format!("puppet {}", i / 2), &[(i % 2) as u8; 16], NOW, NOW).unwrap();
        }
        assert_eq!(c.take(one, "another", &[1; 16], NOW, NOW), Err(NonceErr::Full));
        assert_eq!(c.take(one, "first", &[7; 16], NOW, NOW), Err(NonceErr::Replay), "and nothing was forgotten for it");
        c.take(two, "first", &[7; 16], NOW, NOW).unwrap();
        c.check_and_insert("first", &[7; 16], NOW, NOW).unwrap();
        // What a device's own next request forgets is counted back, and so is what the housekeeping does.
        let later = NOW + NONCE_KEEP_S;
        c.take(one, "first", &[7; 16], later, later).unwrap();
        assert_eq!(c.take(one, "another", &[1; 16], later, later), Err(NonceErr::Full));
        c.prune(later);
        for i in 1..NONCES_PER_SERVER {
            c.take(one, &format!("new {i}"), &[2; 16], later, later).unwrap();
        }
        assert_eq!(c.take(one, "another", &[1; 16], later, later), Err(NonceErr::Full));
        // Past the half a device that has many waits, and one that has few does not.
        let last = later + 2 * NONCE_KEEP_S;
        c.prune(last);
        for i in 0..NONCES_PER_SERVER / 2 {
            c.take(one, &format!("crowd {}", i / FEW_NONCES), &[(i % FEW_NONCES) as u8; 16], last, last).unwrap();
        }
        assert_eq!(c.take(one, "crowd 0", &[200; 16], last, last), Err(NonceErr::Full));
        c.take(one, "quiet", &[200; 16], last, last).unwrap();
        c.prune(last + NONCE_KEEP_S);
        let m = c.m.lock().unwrap();
        assert!(m.by_device.is_empty() && m.by_server.is_empty());
    }

    proptest::proptest! {
        #[test]
        fn random_header_values_never_panic(
            name in proptest::sample::select(vec!["Hbp-Pass", "Hbp-Sig", "Hbp-Time", "Hbp-Nonce", "Hbp-Body"]),
            value in "[ -~]{1,300}",
        ) {
            let mut h: Vec<(&str, String)> = good().into_iter().filter(|(k, _)| *k != name).collect();
            let v = value.trim().to_string();
            proptest::prop_assume!(!v.is_empty());
            h.push((name, v));
            let _ = parse(&headers(&h), NOW);
        }

        #[test]
        fn decimal_parser_matches_its_model(s in "[0-9+\\- ]{0,22}") {
            let model = !s.is_empty() && s.len() <= 19 && s.bytes().all(|b| b.is_ascii_digit())
                && !(s.len() > 1 && s.starts_with('0'));
            proptest::prop_assert_eq!(parse_decimal(&s).is_some(), model);
        }
    }
}
