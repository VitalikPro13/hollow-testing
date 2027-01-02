//! A stand-in for the authority over servers, for tests alone: it takes any chain of links and
//! any roster, and then any pass that one of those links' change keys signed. No link is
//! checked, no order exists, nobody's right ever ends but with the links.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use crate::node::hbp_auth::HbpRequest;
use crate::node::pool_wire::{Carried, Class, LinkFields, Pass2, PassNo, PutScope, Refused, ScopeMark, change_key, judge_pass, link_hash, orders_mark};
use crate::servers::ServerAuthority;

/// (number, change key, start of its hash) of each link, in the order they were shown.
type Locks = Vec<(u64, [u8; 32], [u8; 8])>;

/// Shared by its clones, so a test can start its box again and find the links still there.
#[derive(Clone, Default)]
pub struct TestServers(Arc<Mutex<HashMap<String, Locks>>>);

impl TestServers {
    fn with<T>(&self, f: impl FnOnce(&mut HashMap<String, Locks>) -> T) -> T {
        f(&mut self.0.lock().unwrap_or_else(|e| e.into_inner()))
    }

    /// From now on no pass of this server counts, as after a `min`.
    pub fn end_every_pass(&self, scope: &str) {
        self.with(|all| all.insert(scope.to_string(), Vec::new()));
    }
}

fn lock_of(link: &Carried) -> Option<(u64, [u8; 32], [u8; 8])> {
    let v: serde_json::Value = serde_json::from_str(link.text()).ok()?;
    let text = |k: &str| v[k].as_str();
    let (n, change) = (v["n"].as_u64()?, text("change")?);
    let fields =
        LinkFields { n, door: text("door").unwrap_or(""), change, owner: text("owner"), nonce: text("nonce"), dev: v["dev"]["device"].as_str() };
    let mut hash = [0; 8];
    hash.copy_from_slice(&link_hash(&fields)[..8]);
    Some((n, change_key(change)?, hash))
}

impl ServerAuthority for TestServers {
    fn judge(&self, scope: &str, node_key: &[u8; 32], req: &HbpRequest<'_>, now_s: i64) -> Result<Pass2, PassNo> {
        let locks = self.with(|all| all.get(scope).cloned().unwrap_or_default());
        judge_pass(req, node_key, scope, Class::Member, now_s, |n| locks.iter().find(|l| l.0 == n).map(|l| l.1))
    }

    fn admit(&self, _scope: &str, put: &PutScope, _now_s: i64) -> Result<(), Refused> {
        if put.links.iter().all(|l| lock_of(l).is_some()) { Ok(()) } else { Err(Refused::BadLinks) }
    }

    fn install(&self, scope: &str, put: &PutScope) {
        self.with(|all| all.insert(scope.to_string(), put.links.iter().filter_map(lock_of).collect()));
    }

    fn forget(&self, scope: &str) {
        self.with(|all| all.remove(scope));
    }

    fn mark(&self, scope: &str, now_s: i64) -> Option<ScopeMark> {
        let (ln, _, link) = self.with(|all| all.get(scope)?.last().copied())?;
        Some(ScopeMark { ln, link, orders: orders_mark(&[], now_s.saturating_mul(1000)) })
    }
}
