//! A person's answers about storage boxes count on all of his devices, the newest tap first.
//! They travel in the friend list those share, as blocks do: a tap at once to the ones
//! online ([`tell`]), all answers whenever two of them meet ([`share`]). Whoever hears them
//! sends nothing, and a person without answers sends nothing either.
//!
//! What a yes opens is our address, to whoever runs the box. So a word counts only from a
//! device our roster counts now, and the store takes none in doubt for a yes.

use std::collections::BTreeSet;

use super::{with_book, Around};
use crate::node::frame_auth;
use crate::node::node_offer::counted_for;
use crate::node::olm_lane::{carry, carry_to_own_siblings, NoSession};
use crate::node::removal_wire::Each;
use crate::node::types::{HavenMessage, NetworkEvent};
use crate::node::ws_client::WsCommand;
use crate::storage::messages::server_boxes::SharedAnswer;
use crate::storage::store_pool::StoreLease;
use crate::storage::MessageStore;

/// Answers in one message, about 50 KB.
pub(crate) const IN_A_MESSAGE: usize = 256;
pub(crate) type Shared = Each<SharedAnswer, IN_A_MESSAGE>;

/// Friend lists that hold answers alone: beside friends they would count against what one
/// frame carries of those.
pub(crate) fn messages(words: &[SharedAnswer]) -> Vec<HavenMessage> {
    words
        .chunks(IN_A_MESSAGE)
        .map(|part| HavenMessage::FriendListSync { friends: Vec::new(), removed: Vec::new(), blocks: Vec::new(), box_answers: part.to_vec().into() })
        .collect()
}

/// A lease on a wiped store would make an empty one.
fn open(db_path: &str, db_passphrase: &str) -> Option<StoreLease> {
    crate::node::media_budget::store_alive(db_path).then(|| MessageStore::lease(db_path, db_passphrase).ok()).flatten()
}

/// The answer just given here, to our other devices that are online.
pub(crate) async fn tell(around: &Around<'_>, server: String, person: String) {
    let (db, pass) = (around.db_path.to_owned(), around.db_passphrase.to_owned());
    let read = tokio::task::spawn_blocking(move || open(&db, &pass)?.box_answer_shared(&server, &person).ok().flatten());
    let Ok(Some(word)) = read.await else { return };
    for msg in messages(&[word]) {
        carry_to_own_siblings(around.ws_cmd_tx, around.ws_room_peers, around.local_master, &around.device.peer_id(), &msg, NoSession::Queue);
    }
}

/// Every answer, to one device of ours. Returns how many there are.
pub(crate) fn share(ws_cmd_tx: &tokio::sync::mpsc::UnboundedSender<WsCommand>, sibling: &str, db_path: &str, db_passphrase: &str) -> usize {
    let words = open(db_path, db_passphrase).and_then(|store| store.box_answers_shared().ok()).unwrap_or_default();
    for msg in messages(&words) {
        carry(ws_cmd_tx, sibling, None, &msg, NoSession::Queue);
    }
    words.len()
}

/// What `from` said, if our roster counts it now: the gate in the event loop knows that it is
/// one of ours and not removed, but also lets a device through that only waits. Our own box
/// needs no answer.
pub(crate) fn take(store: &MessageStore, me: &str, from: &str, words: &Shared, sealed_ms: i64, now_ms: i64) -> BTreeSet<String> {
    if !counted_for(store, me, from) {
        hollow_log!("[HOLLOW-SECURITY] Dropped answers about storage boxes from {from}: our roster does not count it");
        return BTreeSet::new();
    }
    let words: Vec<SharedAnswer> = words.kept.iter().filter(|w| w.person != me).cloned().collect();
    store.box_answers_hear(&words, sealed_ms, now_ms).unwrap_or_else(|why| {
        hollow_log!("[HOLLOW-STORAGE] answers about storage boxes from {from} wait for its next list: {why}");
        BTreeSet::new()
    })
}

/// Answers from `from`, in a frame sealed at `sealed_ms`. Stored, and nothing sent.
pub(crate) async fn hear(around: &Around<'_>, from: &str, sealed_ms: i64, words: Shared) {
    if words.is_empty() {
        return;
    }
    let (me, from) = (around.local_master.to_owned(), from.to_owned());
    let (db, pass, now) = (around.db_path.to_owned(), around.db_passphrase.to_owned(), frame_auth::now_ms());
    let taken = tokio::task::spawn_blocking(move || open(&db, &pass).map(|store| take(&store, &me, &from, &words, sealed_ms, now)));
    let Ok(Some(changed)) = taken.await else { return };
    // A yes can bring a box into this person's own list, as in `answer`.
    with_book(&around.device.peer_id(), |b| {
        for server in &changed {
            b.settled.remove(server);
        }
    });
    for server_id in changed.into_iter().filter(|s| around.server_states.contains_key(s)) {
        let _ = around.event_tx.send(NetworkEvent::ServerUpdated { server_id }).await;
    }
}
