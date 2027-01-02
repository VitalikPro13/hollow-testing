//! Staff's orders to a server's storage boxes (`pool_wire::Order`): what a box should have,
//! made from facts and never signed again for somebody else, and the letters every member
//! carries, because the first app to reach a box that was off may be anybody's.
//!
//! So far only the message: deriving, judging and showing orders is track C12's.

use super::server_nodes::{written, Around, ROOM};
use super::types::HavenMessage;

/// Letters in one message. Bytes cut it earlier: eight of the longest would be 960 KiB.
pub(crate) const MESSAGE_ORDERS: usize = 8;

/// Letters and the links under them, each still to be judged by itself.
pub(super) async fn on_orders(_around: &Around<'_>, _from: &str, _server: &str, _links: &[&str], _orders: &[&str]) {}

/// `links`, then `orders`, in as few messages as hold them and in that order, so whoever
/// reads along has each letter's link before the letter.
// C12 sends them.
#[allow(dead_code)]
pub(crate) fn messages(server: &str, links: Vec<String>, orders: Vec<String>) -> Vec<HavenMessage> {
    let mut out: Vec<(Vec<String>, Vec<String>)> = Vec::new();
    let mut room = 0;
    let texts = links.into_iter().map(|t| (true, t)).chain(orders.into_iter().map(|t| (false, t)));
    for (link, text) in texts {
        let bytes = written(&text);
        if bytes > ROOM {
            continue;
        }
        let fits = (bytes <= room || crate::node::box_allowed::mutant(100))
            && out.last().is_some_and(|(l, o)| if link { l.len() < super::pool_wire::MAX_LINKS || crate::node::box_allowed::mutant(101) } else { o.len() < MESSAGE_ORDERS || crate::node::box_allowed::mutant(102) });
        if !fits {
            out.push(Default::default());
            room = ROOM;
        }
        if let Some((l, o)) = out.last_mut() {
            if link { l.push(text) } else { o.push(text) }
        }
        room = room.saturating_sub(bytes);
    }
    out.into_iter().map(|(links, orders)| HavenMessage::NodeOrders { server: server.to_owned(), links: links.into(), orders: orders.into() }).collect()
}
