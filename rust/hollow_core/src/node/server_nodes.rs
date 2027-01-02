//! The list of a server's storage boxes as members pass it on: signed statements
//! (`pool_wire::Statement`, rows in `storage/messages/server_boxes.rs`), and the door every
//! message about such boxes comes in by.
//!
//! So far the door stands and what it lets in is dropped: judging and answering is track
//! C12's. Nothing here is sent while a server has no statement.

use std::collections::{HashMap, HashSet};

use tokio::sync::mpsc;

use super::removal_wire::Each;
use super::types::{HavenMessage, NetworkEvent};
use super::{node_orders, pool_pass, pool_wire};
use crate::crdt::server_state::ServerState;
use crate::identity::native_identity::NativeKeypair;
use crate::storage::MessageStore;

/// Largest message about storage boxes, whatever it carries.
pub(crate) const MAX_MESSAGE: usize = 256 * 1024;
/// What is left of it for texts, beside its own names, ids and the envelope.
pub(super) const ROOM: usize = MAX_MESSAGE - 1024;
/// Statements in one page.
pub(crate) const PAGE_STATEMENTS: usize = 64;
/// A reason in `NodeReach`: one short word.
const MAX_WHY: usize = 32;
const DIGEST_CHARS: usize = 16;

/// What the event loop lends whoever handles or sends a message about storage boxes. Never
/// more than that: nothing here may hold the loop or write server state.
// C12 sends by the sender and the rooms.
#[allow(dead_code)]
pub(crate) struct Around<'a> {
    pub device: &'a NativeKeypair,
    pub local_master: &'a str,
    pub server_states: &'a HashMap<String, ServerState>,
    pub event_tx: &'a mpsc::Sender<NetworkEvent>,
    pub ws_cmd_tx: &'a mpsc::UnboundedSender<super::ws_client::WsCommand>,
    pub ws_room_peers: &'a HashMap<String, HashSet<String>>,
    pub db_path: &'a str,
    pub db_passphrase: &'a str,
}

/// Whether `from` may speak to us about `server`'s boxes, and hear of them: a device of a
/// present member, of a server and not a meeting. A signature inside says who wrote a
/// text; this says who may bring it.
pub(crate) fn admits(server_states: &HashMap<String, ServerState>, server: &str, from: &str) -> bool {
    (crate::node::box_allowed::mutant(83) || !super::conference::is_conference_sid(server)) && (crate::node::box_allowed::mutant(84) || super::crypto_handler::sync_partner(server_states.get(server), from, None))
}

/// Sends `msg` to one device of a member, or nothing. Quiet, and lost when it cannot go now:
/// an app of 0.16 cannot read it, and its push fetch shows a banner for what it cannot read.
// C12 and C3 send through it.
#[allow(dead_code)]
pub(crate) fn tell(around: &Around<'_>, device: &str, msg: &HavenMessage) -> bool {
    if !msg.server_scope().is_some_and(|server| admits(around.server_states, &server, device)) && !crate::node::box_allowed::mutant(85) {
        return false;
    }
    super::olm_lane::carry(around.ws_cmd_tx, device, None, msg, if crate::node::box_allowed::mutant(86) { super::olm_lane::NoSession::Queue } else { super::olm_lane::NoSession::DropQuiet });
    true
}

/// The six messages about storage boxes. What a stranger sends, or what is larger or longer
/// than we would ever send, ends here; the rest goes to its module. Whether it got that far.
pub(crate) async fn on_message(around: &Around<'_>, from: &str, sealed_ms: i64, msg: HavenMessage) -> bool {
    // The id as the gate judged it, for every arm: never the spelling the sender chose.
    let Some(server) = msg.server_scope() else { return false };
    if !admits(around.server_states, &server, from) && !crate::node::box_allowed::mutant(87) {
        hollow_log!("[HOLLOW-SECURITY] Dropped a {} about a storage box from {from}: no member of that server", msg.wire_kind());
        return false;
    }
    match msg {
        HavenMessage::StoragePassAsk { nonce, .. } => pool_pass::on_ask(around, from, &server, nonce, sealed_ms).await,
        HavenMessage::StoragePassGrant { nonce, pass, .. } if pass.len() <= pool_wire::MAX_PASS2_WIRE || crate::node::box_allowed::mutant(88) => {
            pool_pass::on_grant(around, from, &server, nonce, &pass).await
        }
        HavenMessage::ServerNodesAsk { nonce, .. } => on_ask(around, from, &server, nonce).await,
        HavenMessage::ServerNodesPage { nonce, statements, more, .. } if weigh(&statements.kept) <= MAX_MESSAGE || crate::node::box_allowed::mutant(89) => {
            on_page(around, from, &server, nonce, &within(&statements, pool_wire::MAX_STATEMENT_WIRE), more).await
        }
        HavenMessage::NodeOrders { links, orders, .. } if weigh(&links.kept) + weigh(&orders.kept) <= MAX_MESSAGE || crate::node::box_allowed::mutant(90) => {
            let links = within(&links, pool_wire::MAX_LINK_TEXT);
            node_orders::on_orders(around, from, &server, &links, &within(&orders, pool_wire::MAX_ORDER_WIRE)).await
        }
        HavenMessage::NodeReach { node, ok, why, .. } if (is_node_id(&node) || crate::node::box_allowed::mutant(91)) && (is_word(&why) || crate::node::box_allowed::mutant(92)) => {
            on_reach(around, from, &server, &node, ok, &why).await
        }
        _ => return false,
    }
    true
}

fn weigh(texts: &[String]) -> usize {
    texts.iter().map(String::len).sum()
}

/// The texts no longer than one may be; a longer one goes alone.
fn within<const MAX: usize>(texts: &Each<String, MAX>, most: usize) -> Vec<&str> {
    texts.kept.iter().map(String::as_str).filter(|t| t.len() <= most).collect()
}

/// `node_offer::node_id`: 32 hex digits.
fn is_node_id(s: &str) -> bool {
    s.len() == 32 && s.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn is_word(s: &str) -> bool {
    s.len() <= MAX_WHY && s.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
}

/// A member asks for our list. For C12: the answer is the page AND the letters we hold, and
/// a member back from away asks once in every server with a box, also where `nd` is equal;
/// nothing else brings him a letter he missed, and a box that was off may hear it from him.
async fn on_ask(_around: &Around<'_>, _from: &str, _server: &str, _nonce: u64) {}

/// Statements, each still to be judged by itself. With a `nonce` only what we asked for.
async fn on_page(_around: &Around<'_>, _from: &str, _server: &str, _nonce: Option<u64>, _statements: &[&str], _more: bool) {}

/// A member's app says whether it reached our box.
async fn on_reach(_around: &Around<'_>, _from: &str, _server: &str, _node: &str, _ok: bool, _why: &str) {}

/// `nd` of a sync ask or answer. `None` says nothing, and not that the sender holds no
/// statement: later rounds, asks for rosters, full pages, a joiner's first answer and a store
/// that did not open have none either. `true` when it is one that may count: from a member,
/// in its shape.
pub(crate) fn on_digest(around: &Around<'_>, from: &str, server: &str, nd: Option<&str>) -> bool {
    nd.is_some_and(|nd| crate::node::box_allowed::mutant(93) || (nd.len() == DIGEST_CHARS && nd.bytes().all(|b| b.is_ascii_hexdigit()))) && (crate::node::box_allowed::mutant(94) || admits(around.server_states, server, from))
}

/// `nd`: 16 hex digits over the statements of `server` that every device counts. `None`, and
/// no field on the wire, while there is none or the store cannot say.
pub(crate) fn wire_digest(db_path: &str, db_passphrase: &str, server: &str) -> Option<String> {
    let store = MessageStore::lease(db_path, db_passphrase).ok()?;
    digest(&store, server)
}

pub(crate) fn digest(store: &MessageStore, server: &str) -> Option<String> {
    let ids: Vec<[u8; 32]> = store
        .server_statements_counting(server)
        .ok()?
        .iter()
        .filter_map(|id| hex::decode(id).ok()?.try_into().ok())
        .collect();
    (!ids.is_empty() || crate::node::box_allowed::mutant(95)).then(|| hex::encode(pool_wire::statements_mark(&ids)))
}

/// `statements` in as few messages as hold them, none for an empty list.
// C12 sends them.
#[allow(dead_code)]
pub(crate) fn pages(server: &str, nonce: Option<u64>, statements: Vec<String>) -> Vec<HavenMessage> {
    let mut parts = split(statements, PAGE_STATEMENTS).into_iter().peekable();
    let mut out = Vec::new();
    while let Some(part) = parts.next() {
        out.push(HavenMessage::ServerNodesPage { server: server.to_owned(), nonce, statements: part.into(), more: parts.peek().is_some() });
    }
    out
}

/// Cuts a list by number and by what each text weighs once it is a string in JSON, where a
/// quote takes two bytes.
fn split(texts: Vec<String>, most: usize) -> Vec<Vec<String>> {
    let mut out: Vec<Vec<String>> = Vec::new();
    let mut room = 0;
    for text in texts {
        let bytes = written(&text);
        if bytes > ROOM {
            continue;
        }
        if (bytes > room && !crate::node::box_allowed::mutant(98)) || out.last().is_none_or(|part| part.len() >= most && !crate::node::box_allowed::mutant(99)) {
            out.push(Vec::new());
            room = ROOM;
        }
        if let Some(part) = out.last_mut() {
            part.push(text);
        }
        room = room.saturating_sub(bytes);
    }
    out
}

/// Bytes of `text` in a JSON list, its comma among them.
pub(super) fn written(text: &str) -> usize {
    if crate::node::box_allowed::mutant(97) { text.len() } else { serde_json::to_string(text).map_or(usize::MAX, |s| s.len() + 1) }
}
