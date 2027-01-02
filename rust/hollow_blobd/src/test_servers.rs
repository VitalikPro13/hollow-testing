//! A stand-in for the authority over servers, for tests alone: it takes any chain of links and
//! any roster, and then any pass that one of those links' change keys signed. No link is
//! checked, no order exists, nobody's right ever ends but with the links. Like the real one it
//! keeps them in the index, and in memory only what it read there.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use rusqlite::{Connection, params};

use crate::node::hbp_auth::HbpRequest;
use crate::node::pool_wire::{Class, LinkFields, Pass2, PassNo, PutScope, Refused, ScopeMark, change_key, judge_pass, link_hash, orders_mark};
use crate::servers::{For, ServerAuthority, scope_key};
use crate::store::StoreErr;

/// (number, change key, start of its hash) of each link, in the order they were shown.
type Locks = Vec<(u64, [u8; 32], [u8; 8])>;

#[derive(Default)]
struct Inner {
    locks: HashMap<String, Locks>,
    /// What no pass is good for.
    not_for: Vec<For>,
    /// A chain cannot be written.
    fail: bool,
    #[cfg(test)]
    admitted: u32,
}

/// Shared by its clones, so a test can still turn it once the box has it.
#[derive(Clone, Default)]
pub struct TestServers(Arc<Mutex<Inner>>);

impl TestServers {
    fn with<T>(&self, f: impl FnOnce(&mut Inner) -> T) -> T {
        f(&mut self.0.lock().unwrap_or_else(|e| e.into_inner()))
    }

    /// From now on no pass of this server counts, as after a `min`.
    pub fn end_every_pass(&self, scope: &str) {
        self.with(|t| t.locks.insert(scope.to_string(), Vec::new()));
    }

    #[cfg(test)]
    pub(crate) fn refuse(&self, what: &[For]) {
        self.with(|t| t.not_for = what.to_vec());
    }

    #[cfg(test)]
    pub(crate) fn fail_to_write(&self, yes: bool) {
        self.with(|t| t.fail = yes);
    }

    /// Chains it was asked about so far.
    #[cfg(test)]
    pub(crate) fn admitted(&self) -> u32 {
        self.with(|t| t.admitted)
    }

    #[cfg(test)]
    pub(crate) fn knows(&self, scope: &str) -> bool {
        self.with(|t| t.locks.contains_key(scope))
    }
}

fn lock_of(link: &str) -> Option<(u64, [u8; 32], [u8; 8])> {
    let v: serde_json::Value = serde_json::from_str(link).ok()?;
    let text = |k: &str| v[k].as_str();
    let (n, change) = (v["n"].as_u64()?, text("change")?);
    let fields =
        LinkFields { n, door: text("door").unwrap_or(""), change, owner: text("owner"), nonce: text("nonce"), dev: v["dev"]["device"].as_str() };
    let mut hash = [0; 8];
    hash.copy_from_slice(&link_hash(&fields)[..8]);
    Some((n, change_key(change)?, hash))
}

impl ServerAuthority for TestServers {
    fn judge(&self, scope: &str, node_key: &[u8; 32], req: &HbpRequest<'_>, what: For, now_s: i64) -> Result<Pass2, PassNo> {
        let (locks, no) = self.with(|t| (t.locks.get(scope).cloned().unwrap_or_default(), t.not_for.contains(&what)));
        if no {
            return Err(PassNo::Class);
        }
        judge_pass(req, node_key, scope, Class::Member, now_s, |n| locks.iter().find(|l| l.0 == n).map(|l| l.1))
    }

    fn admit(&self, _scope: &str, put: &PutScope, _now_s: i64) -> Result<(), Refused> {
        #[cfg(test)]
        self.with(|t| t.admitted += 1);
        if put.links.iter().all(|l| lock_of(l.text()).is_some()) { Ok(()) } else { Err(Refused::BadLinks) }
    }

    fn install(&self, tx: &Connection, scope: &str, put: &PutScope, _now_s: i64) -> Result<(), StoreErr> {
        let h = scope_key(scope).ok_or(StoreErr::NoScope)?;
        tx.execute("DELETE FROM links WHERE h = ?1", [h.as_slice()])?;
        for link in &put.links {
            let n = lock_of(link.text()).map_or(0, |l| l.0);
            tx.execute("INSERT INTO links(h, n, link) VALUES(?1, ?2, ?3)", params![h.as_slice(), n as i64, link.text()])?;
        }
        if self.with(|t| t.fail) { Err(StoreErr::Io(std::io::ErrorKind::Other)) } else { Ok(()) }
    }

    fn load(&self, db: &Connection, scope: &str) -> Result<(), StoreErr> {
        self.with(|t| t.locks.remove(scope));
        let h = scope_key(scope).ok_or(StoreErr::NoScope)?;
        let mut q = db.prepare(
            "SELECT link FROM links WHERE h = ?1 AND EXISTS (SELECT 1 FROM scopes WHERE h = ?1 AND closing = 0) ORDER BY n",
        )?;
        let links: Vec<String> = q.query_map([h.as_slice()], |r| r.get(0))?.collect::<Result<_, _>>()?;
        if !links.is_empty() {
            self.with(|t| t.locks.insert(scope.to_string(), links.iter().filter_map(|l| lock_of(l)).collect()));
        }
        Ok(())
    }

    fn mark(&self, scope: &str, now_s: i64) -> Option<ScopeMark> {
        let (ln, _, link) = self.with(|t| t.locks.get(scope)?.last().copied())?;
        Some(ScopeMark { ln, link, orders: orders_mark(&[], now_s.saturating_mul(1000)) })
    }
}
