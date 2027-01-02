//! The eraser the removal log calls (`removal_seam::Eraser`): the store hides, puts back
//! and forgets words at once; files, vault pieces and stickers go from a stored queue, off
//! the event loop, so a crash repeats a step and never loses one.

use std::collections::HashSet;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{LazyLock, Mutex, TryLockError};
use std::time::{Duration, Instant};

use super::removal_seam::{erase_box_copies, EntryId, Eraser, Target};
use super::NodeCommand;
use crate::storage::messages::removals::EraseJob;
use crate::storage::messages::ClearedHistory;
use crate::storage::MessageStore;

pub(crate) struct StoreEraser {
    db_path: String,
    passphrase: String,
    /// Stops what still runs for a removed file; `None` in a process without a node.
    node: Option<tokio::sync::mpsc::Sender<NodeCommand>>,
}

impl StoreEraser {
    #[allow(dead_code)] // The removal log (T2) makes one.
    pub(crate) fn new(db_path: &str, passphrase: &str, node: Option<tokio::sync::mpsc::Sender<NodeCommand>>) -> Self {
        Self { db_path: db_path.into(), passphrase: passphrase.into(), node }
    }

    fn store(&self) -> Result<crate::storage::store_pool::StoreLease, String> {
        MessageStore::lease(&self.db_path, &self.passphrase)
    }
}

impl Eraser for StoreEraser {
    fn hide(&self, server: &str, entry: &EntryId, targets: &[Target]) -> Result<(), String> {
        let (store, entry) = (self.store()?, hex::encode(entry));
        store.hide_removed(server, &entry, targets)?;
        stop_downloads(self.node.as_ref(), store.removed_files_of(&entry));
        start(&self.db_path, &self.passphrase, self.node.as_ref());
        Ok(())
    }

    fn erase_bytes(&self, server: &str, entry: &EntryId, targets: &[Target]) -> Result<(), String> {
        self.store()?.queue_erase_bytes(server, &hex::encode(entry), targets)?;
        start(&self.db_path, &self.passphrase, self.node.as_ref());
        Ok(())
    }

    fn put_back(&self, server: &str, entry: &EntryId, targets: &[Target]) -> Result<(), String> {
        self.store()?.put_back_removed(server, &hex::encode(entry), targets)
    }

    fn erase_text(&self, server: &str, _: &EntryId, at_ms: i64, author: &str, mids: &[String]) -> Result<(), String> {
        self.store()?.erase_removed_text(server, at_ms, author, mids)?;
        start(&self.db_path, &self.passphrase, self.node.as_ref());
        Ok(())
    }
}

/// Ends the pulls of these files. What is already on its way finds no card when it ends, so
/// its bytes are not kept either.
fn stop_downloads(node: Option<&tokio::sync::mpsc::Sender<NodeCommand>>, files: Vec<String>) {
    if let Some(node) = node.filter(|_| !files.is_empty()) {
        let _ = node.try_send(NodeCommand::ForgetFileAsks { file_ids: Some(files) });
    }
}

/// The wipe began: nothing here opens the database again in this process.
static STOPPED: AtomicBool = AtomicBool::new(false);
/// Held for one job, so the wipe lets a job under way end before it takes the files.
static AT_WORK: Mutex<()> = Mutex::new(());

/// The wipe: an open after it would put a new, empty database where the old one was.
pub(crate) fn stop_for_wipe() {
    STOPPED.store(true, Ordering::SeqCst);
    let until = Instant::now() + Duration::from_secs(1);
    while matches!(AT_WORK.try_lock(), Err(TryLockError::WouldBlock)) && Instant::now() < until {
        std::thread::sleep(Duration::from_millis(5));
    }
}

#[cfg(test)]
pub(crate) fn reset_for_test() {
    STOPPED.store(false, Ordering::SeqCst);
}

/// Waits until no thread of ours works on `db_path`, before a test deletes it.
#[cfg(test)]
pub(crate) fn idle_for_test(db_path: &str) {
    let until = Instant::now() + Duration::from_secs(20);
    while RUNNING.lock().unwrap_or_else(|p| p.into_inner()).contains(db_path) && Instant::now() < until {
        std::thread::sleep(Duration::from_millis(2));
    }
}

static RUNNING: LazyLock<Mutex<HashSet<String>>> = LazyLock::new(Default::default);

/// Works the queue of one database off on a thread of its own, one runner at a time. Called
/// at node start too: that finishes what a crash cut short.
pub(crate) fn start(db_path: &str, passphrase: &str, node: Option<&tokio::sync::mpsc::Sender<NodeCommand>>) {
    let mut running = RUNNING.lock().unwrap_or_else(|p| p.into_inner());
    if STOPPED.load(Ordering::SeqCst) || !running.insert(db_path.to_owned()) {
        return;
    }
    drop(running);
    let (path, pass, node) = (db_path.to_owned(), passphrase.to_owned(), node.cloned());
    let spawned = std::thread::Builder::new().name("removal-erase".into()).spawn(move || {
        let _done = Done(path.clone());
        if let Err(e) = run(&path, &pass, node.as_ref()) {
            hollow_log!("[HOLLOW-REMOVAL] The erase queue stopped and goes on at the next start: {e}");
        }
    });
    if spawned.is_err() {
        RUNNING.lock().unwrap_or_else(|p| p.into_inner()).remove(db_path);
    }
}

/// Frees the runner's place also when it panics.
struct Done(String);

impl Drop for Done {
    fn drop(&mut self) {
        RUNNING.lock().unwrap_or_else(|p| p.into_inner()).remove(&self.0);
    }
}

/// Every job that can be done now. A post whose file will not go (in use on Windows) is put
/// behind the others and met again once: then the rest waits for the next run.
pub(crate) fn run(db_path: &str, passphrase: &str, node: Option<&tokio::sync::mpsc::Sender<NodeCommand>>) -> Result<(), String> {
    let mut stuck: HashSet<(String, String, String)> = HashSet::new();
    loop {
        let _job = AT_WORK.lock().unwrap_or_else(|p| p.into_inner());
        if STOPPED.load(Ordering::SeqCst) {
            return Ok(());
        }
        // A lease per job: nothing waits behind a long queue.
        let store = MessageStore::lease(db_path, passphrase)?;
        match store.next_erase_job()? {
            EraseJob::Done => break,
            EraseJob::Files { queue_id, server, mid, author, file, words } => {
                // A whole person's files are only known now that their words have moved.
                stop_downloads(node, file.iter().filter_map(|f| f.get("file_id")?.as_str().map(str::to_owned)).collect());
                let post = (server, mid, author);
                let (server, mid, author) = (post.0.as_str(), post.1.as_str(), post.2.as_str());
                let gone = erase_files(&store, db_path, passphrase, (server, mid, author), file.as_ref())
                    .and_then(|()| release_blobs(&store, &words))
                    .and_then(|()| erase_box_copies(server, mid, author));
                match gone {
                    Ok(()) => store.finish_erase_job(queue_id, server, mid, author)?,
                    Err(e) if stuck.contains(&post) => return Err(e),
                    Err(_) => {
                        store.requeue_erase_job(queue_id)?;
                        stuck.insert(post);
                    }
                }
            }
        }
    }
    let _job = AT_WORK.lock().unwrap_or_else(|p| p.into_inner());
    if STOPPED.load(Ordering::SeqCst) {
        return Ok(());
    }
    // Names the clears and the owner's erase left behind them.
    let store = MessageStore::lease(db_path, passphrase)?;
    let files = store.pruned_files()?;
    if !files.is_empty() {
        let (_, settled) = crate::api::storage::unlink_cleared_files(&ClearedHistory { files, ..ClearedHistory::default() });
        store.forget_cleared_files(&settled)?;
    }
    Ok(())
}

type Row = serde_json::Map<String, serde_json::Value>;

/// The bytes of one post: its own file and temps, and the vault copies a manifest ties to
/// this very post. SECURITY: anybody may post a picture again or claim its content, so what
/// a standing card or another post's manifest names stays, and so does a piece nobody here
/// can place.
fn erase_files(store: &MessageStore, db_path: &str, passphrase: &str, (server, mid, author): (&str, &str, &str), file: Option<&Row>) -> Result<(), String> {
    let vault_dir = crate::identity::data_dir()?.join("vault");
    let vault = crate::vault::content_store::ContentStore::open(db_path, passphrase, &vault_dir)?;
    for cid in vault.contents_of_post(server, mid, author)? {
        if !store.content_has_a_card(&cid)? && !vault.named_by_another_post(&cid, mid, author)? {
            vault.delete_content(server, &cid)?;
            vault.delete_placements(server, &cid)?;
            remove_named(&crate::vault::pipeline::vault_cache_dir(), |name| name.contains(cid.as_str()))?;
        }
    }
    // Last, since only these say whose the pieces were.
    vault.forget_post(server, mid, author)?;
    let Some(file) = file else { return Ok(()) };
    let get = |name: &str| file.get(name).and_then(|v| v.as_str()).filter(|s| !s.is_empty());
    let Some(file_id) = get("file_id") else { return Ok(()) };
    let mut names = vec![(file_id.to_owned(), get("file_ext").unwrap_or_default().to_owned())];
    if let Some((cid, ext)) = get("kept_video").and_then(|k| k.split_once('.'))
        && !store.content_has_a_card(cid)?
    {
        names.push((cid.to_owned(), ext.to_owned()));
    }
    let wanted = names.len();
    let (_, settled) = crate::api::storage::unlink_cleared_files(&ClearedHistory { files: names, ..ClearedHistory::default() });
    if settled.len() < wanted {
        return Err(format!("file {file_id} is still in use"));
    }
    // A file id is its sender's choice: a short one would match temps of other files.
    if file_id.len() >= TEMP_NAME_MIN {
        remove_named(&crate::node::file_transfer::files_dir(), |name| name.starts_with('.') && name.contains(file_id))?;
    }
    vault.forget_heard_card(file_id)
}

/// The shortest file id any build makes (32 hex, or a UUID).
const TEMP_NAME_MIN: usize = 32;

fn remove_named(dir: &std::path::Path, hit: impl Fn(&str) -> bool) -> Result<(), String> {
    let Ok(entries) = std::fs::read_dir(dir) else { return Ok(()) };
    for entry in entries.flatten() {
        if entry.file_name().to_str().is_some_and(&hit) {
            crate::node::at_rest::remove(&entry.path())?;
        }
    }
    Ok(())
}

/// Stickers, GIFs and emotes the post showed, unless a standing post, a server's set or an
/// own collection still shows them.
fn release_blobs(store: &MessageStore, words: &str) -> Result<(), String> {
    let hashes: HashSet<&str> = words
        .split('[')
        .skip(1)
        .filter_map(|rest| rest.split(']').next())
        .filter(|token| token.starts_with("e:") || token.starts_with("a:"))
        .flat_map(|token| token.split(':'))
        .filter(|part| crate::crdt::valid_emote_hash(part))
        .collect();
    if hashes.is_empty() {
        return Ok(());
    }
    let kept = crate::api::storage::referenced_asset_hashes(store);
    for hash in hashes {
        if !kept.contains(hash) && !store.blob_shown(hash)? {
            store.delete_asset_blob(hash)?;
        }
    }
    Ok(())
}
