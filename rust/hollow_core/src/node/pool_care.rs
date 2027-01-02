//! What this app does for its files on servers' storage boxes while nobody looks: whether a
//! box still has them, and where they go when it does not. Track C3 fills this in; the
//! event loop's one call for all of it is here.

use std::collections::HashMap;
use std::sync::{Mutex, OnceLock, PoisonError};
use std::time::{Duration, Instant};

use super::lock_keeper::LockKeeper;
use super::server_nodes::Around;
use crate::storage::MessageStore;

/// How often rows of a deleted server and letters past their days are looked for.
const TIDY_EVERY: Duration = Duration::from_secs(60 * 60);

/// Whether `device` has not tidied within the last hour; it counts as having done so now.
fn due(device: &str) -> bool {
    static LAST: OnceLock<Mutex<HashMap<String, Instant>>> = OnceLock::new();
    let mut last = LAST.get_or_init(Default::default).lock().unwrap_or_else(PoisonError::into_inner);
    if last.get(device).is_some_and(|at| at.elapsed() < TIDY_EVERY) {
        return false;
    }
    last.insert(device.to_owned(), Instant::now());
    true
}

/// The event loop's timer, every 30 seconds. It starts what is due and waits for none of it.
pub(crate) fn tick(around: &Around<'_>, _locks: &LockKeeper) {
    let device = around.device.peer_id();
    super::box_allowed::open(&device, around.local_master, around.event_tx, around.db_path, around.db_passphrase);
    if !due(&device) {
        return;
    }
    // A server we left took its rows along; a deleted one stays as a shell.
    let deleted: Vec<String> = around.server_states.iter().filter(|(_, s)| s.is_deleted()).map(|(id, _)| id.clone()).collect();
    let (db_path, db_passphrase) = (around.db_path.to_owned(), around.db_passphrase.to_owned());
    drop(tokio::task::spawn_blocking(move || tidy(&db_path, &db_passphrase, &deleted)));
}

pub(super) fn tidy(db_path: &str, db_passphrase: &str, deleted: &[String]) {
    // A lease on a wiped store would make an empty one.
    if !super::media_budget::store_alive(db_path) && !crate::node::box_allowed::mutant(29) {
        return;
    }
    let Ok(store) = MessageStore::lease(db_path, db_passphrase) else { return };
    let gone = deleted.iter().filter(|_| !crate::node::box_allowed::mutant(30)).try_for_each(|server| store.server_boxes_forget(server));
    if let Err(why) = gone.and_then(|()| if crate::node::box_allowed::mutant(31) { Ok(()) } else { store.node_orders_prune(super::types::now_ms()).map(drop) }) {
        hollow_log!("[HOLLOW-STORAGE] old rows of storage boxes stay until the next hour: {why}");
    }
}
