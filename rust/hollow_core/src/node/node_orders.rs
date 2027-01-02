//! Staff's orders to a server's storage boxes (`pool_wire::Order`): what a box should have,
//! made from facts and never signed again for somebody else, and the letters every member
//! carries, because the first app to reach a box that was off may be anybody's.
//!
//! So far only the message: deriving, judging and showing orders is track C12's.

use super::server_nodes::{written, Around, ROOM};
use super::types::HavenMessage;
use crate::storage::MessageStore;

/// Letters in one message. Bytes cut it earlier: eight of the longest would be 960 KiB.
pub(crate) const MESSAGE_ORDERS: usize = 8;

/// Letters and the links under them, each still to be judged by itself.
pub(super) async fn on_orders(_around: &Around<'_>, _from: &str, _server: &str, _links: &[&str], _orders: &[&str]) {}

/// The letters we hold for `server`, for a member who asks for our list. The links under
/// them are stage 2's, which also writes the first letter.
pub(super) fn held(store: &MessageStore, server: &str) -> Vec<HavenMessage> {
    let letters = store.node_orders(server).unwrap_or_default();
    messages(server, Vec::new(), letters.into_iter().map(|r| r.text).collect())
}

/// `links`, then `orders`, in as few messages as hold them and in that order, so whoever
/// reads along has each letter's link before the letter.
pub(crate) fn messages(server: &str, links: Vec<String>, orders: Vec<String>) -> Vec<HavenMessage> {
    let mut out: Vec<(Vec<String>, Vec<String>)> = Vec::new();
    let mut room = 0;
    let texts = links.into_iter().map(|t| (true, t)).chain(orders.into_iter().map(|t| (false, t)));
    for (link, text) in texts {
        let bytes = written(&text);
        if bytes > ROOM {
            continue;
        }
        let fits = bytes <= room
            && out.last().is_some_and(|(l, o)| if link { l.len() < super::pool_wire::MAX_LINKS } else { o.len() < MESSAGE_ORDERS });
        if !fits {
            out.push(Default::default());
            room = ROOM;
        }
        if let Some((l, o)) = out.last_mut() {
            if link { l.push(text) } else { o.push(text) }
        }
        room -= bytes;
    }
    out.into_iter().map(|(links, orders)| HavenMessage::NodeOrders { server: server.to_owned(), links: links.into(), orders: orders.into() }).collect()
}
