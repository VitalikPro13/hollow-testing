//! One visit to one storage box: the owner's roster, the links, then the letters it lacks. A
//! staff device also asks what became of its own orders and reads what others ordered.
//!
//! Everything goes by what the box signed (its state) or said of each id (`have`). Its unsigned
//! header is at most a reason to come.

use std::collections::{BTreeSet, HashMap};
use std::hash::{DefaultHasher, Hash, Hasher};
use std::sync::Arc;

use super::{facts, hash_of, staff_of, sure_of, HOUR, STAFF_EVERY, WAITS};
use crate::node::hbp_client::{fresh_status_body, AtBox, BoxNo, NodeTarget, ServerBox, Verdict};
use crate::node::node_offer::NodeAddr;
use crate::node::pool_wire::{self, orders_mark, Cursor, Have, HaveSaid, Order, OrderHeld, OrderSaid, Pass2, Refused, ScopeMark};
use crate::node::server_nodes::own::{better_without, in_store, ready, show, No, Ready};
use crate::node::server_nodes::{list::Listed, random_below, with_book, Hand};
use crate::node::storage_nodes::PassOf;
use crate::node::types::now_ms;
use crate::node::{node_offer_wire, pool_pass};
use crate::storage::messages::server_boxes::{BOX_READ, BOX_SHOWN};
use crate::storage::MessageStore;

/// Letters one visit posts. More of them wait for the next one.
const MOST_LETTERS: usize = 512;

const REFUSED: No = "refused";
const NO_SPACE: No = "no space there";

pub(crate) struct Visit {
    /// The box's key, 64 hex.
    pub key: String,
    pub listed: Listed,
    /// The links and letters it is for (`ours`).
    pub what: String,
    pub staff: bool,
    /// What staff's facts say the box should have.
    pub orders: Vec<Order>,
}

type Id = [u8; 32];

/// What the store gives for a visit.
struct Kit {
    ready: Ready,
    /// First 8 bytes of our newest link's hash.
    link: [u8; 8],
    scope: String,
    pass: Option<Pass2>,
    /// The letters under our newest lock.
    letters: Vec<(Id, Order)>,
    /// Our own orders, and the lock under which this box took each that it is known to have
    /// taken.
    wants: Vec<(Id, Order, u64)>,
    after: Cursor,
}

/// How a visit ended.
enum End {
    Done(Option<String>),
    /// The box knows a newer lock than we and the relay do.
    Above(u64),
    /// Nobody answered: a longer wait each time.
    Silent,
    /// Anything else that did not work.
    Later(No),
}

pub(super) async fn go(hand: &Arc<Hand>, server: &str, v: Visit) {
    let device = hand.device.peer_id();
    let end = visit(hand, server, &v).await.unwrap_or_else(|no| no);
    // A member's app does not come again with what the box did not want; staff does.
    let settled = matches!(end, End::Done(_)) || (!v.staff && matches!(end, End::Above(_) | End::Later(REFUSED | NO_SPACE)));
    if settled {
        let (setting, what) = (format!("{BOX_SHOWN}{server}:{}", v.key), v.what.clone());
        let _ = in_store(hand, move |_, s| s.save_setting(&setting, &what).map_err(|_| "store")).await;
    }
    if let End::Later(why) = end {
        hollow_log!("[HOLLOW-STORAGE] a server's storage box could not be told the newest orders: {why}");
    }
    with_book(&device, |b| {
        let b = &mut b.orders;
        match end {
            End::Above(ln) => drop(b.above.insert(server.to_owned(), ln)),
            End::Done(_) => drop(b.above.remove(server)),
            _ => {}
        }
        let Some(l) = b.looks.get_mut(&(server.to_owned(), v.key.clone())) else { return };
        l.busy = false;
        // Something new came up meanwhile, and its time is set.
        if l.for_what != v.what {
            return;
        }
        let silent = matches!(end, End::Silent);
        l.misses = if silent { l.misses + 1 } else { 0 };
        if let End::Done(Some(header)) = end {
            l.ours = Some(header);
        }
        let wait = if silent { WAITS[(l.misses - 1).min(WAITS.len() - 1)] } else if v.staff { STAFF_EVERY } else { HOUR };
        l.due = (!settled || v.staff).then(|| now_ms() + wait + random_below(wait / 2));
    });
}

impl From<BoxNo> for End {
    fn from(no: BoxNo) -> End {
        match no.verdict() {
            Verdict::Silent => End::Silent,
            Verdict::Busy => End::Later("busy"),
            Verdict::NotKnown | Verdict::Ours => End::Later("not allowed"),
            Verdict::Refused if no == BoxNo::NotFound => End::Later(NO_SPACE),
            Verdict::Refused => End::Later(REFUSED),
        }
    }
}

impl From<No> for End {
    fn from(no: No) -> End {
        End::Later(no)
    }
}

fn kit(h: &Hand, store: &MessageStore, server: &str, key: &str, addr: NodeAddr, orders: Vec<Order>) -> Result<Kit, No> {
    let state = sure_of(h, store, server)?;
    let device = h.device.peer_id();
    let scope = pool_wire::server_scope(server).ok_or("not_member")?;
    let link = state.join_lock.chain().pop().ok_or("not_ready")?;
    let pass = match staff_of(h, store, &state, server, now_ms(), 0) {
        Some(s) => pool_pass::of_staff(store, &state, server, s.ln, &s.change, &h.me, &device),
        None => pool_pass::usable(store, server, &device),
    };
    let change = pool_wire::change_key(&link.change).map(hex::encode).ok_or("not_ready")?;
    let rows = store.node_orders(server).map_err(|_| "store")?;
    let letters = rows.iter().filter(|r| r.change_key == change).filter_map(|r| Order::parse(r.text.as_bytes()).ok());
    let sent: HashMap<String, u64> = store.pool_losses(server, key).map_err(|_| "store")?.into_iter().map(|l| (l.order_id, l.ln)).collect();
    // Those signed under the lock of a moment ago are made anew by the next look.
    let wants = orders.into_iter().filter(|o| o.ln == link.n).map(|o| {
        let id = o.id(&scope);
        let under = sent.get(&hex::encode(id)).copied().unwrap_or(0);
        (id, o, under)
    });
    let after = store.load_setting(&format!("{BOX_READ}{server}:{key}")).map_err(|_| "store")?;
    let mut head = [0; 8];
    head.copy_from_slice(&hash_of(&link)[..8]);
    Ok(Kit {
        link: head,
        pass,
        letters: letters.map(|o| (o.id(&scope), o)).collect(),
        wants: wants.collect(),
        after: after.and_then(|q| Cursor::read_query(&q)).unwrap_or(Cursor::START),
        ready: ready(h, store, &state, server, addr)?,
        scope,
    })
}

async fn visit(hand: &Arc<Hand>, server: &str, v: &Visit) -> Result<End, End> {
    let device = hand.device.peer_id();
    let client = node_offer_wire::connect_client(&device).ok_or("not_running")?;
    let b = ServerBox::new(server, &v.listed.statement, &hand.me).ok_or("not in the list")?;
    let addr = NodeAddr { key: v.key.clone(), endpoint: v.listed.body.endpoint.clone() };
    let target = NodeTarget { addr: addr.clone(), own: v.listed.statement.by == hand.me };
    let (of, key, orders) = (server.to_owned(), v.key.clone(), v.orders.clone());
    let k = in_store(hand, move |h, s| kit(h, s, &of, &key, addr, orders)).await?;
    let at = client.at(&b);
    let state = at.state(None).await?;
    let pass = k.pass.as_ref().map(|pass| PassOf { device: &hand.device, pass });
    let (ln, link) = (k.ready.ln, k.link);
    if state.mark.ln > ln && !crate::node::node_orders::mutant(30) {
        return Ok(End::Above(state.mark.ln));
    }
    let same_link = state.mark.ln == ln && state.mark.link == link;
    if !same_link && !crate::node::node_orders::mutant(29) {
        show(&at, pass, k.ready).await?;
    }

    // What this box said it does not know stays out of the mark and is not sent, until it can
    // do more than it did then.
    let mut h = DefaultHasher::new();
    fresh_status_body(&target, i64::MAX).and_then(|s| s.get("features").map(|f| f.to_string())).hash(&mut h);
    let features = h.finish();
    let look = (server.to_owned(), v.key.clone());
    let unknown = with_book(&device, |b| {
        let u = &mut b.orders.looks.entry(look.clone()).or_default().unknown;
        if u.0 != features {
            *u = (features, BTreeSet::new());
        }
        u.1.clone()
    });
    let letters: Vec<&(Id, Order)> = k.letters.iter().filter(|(id, _)| !unknown.contains(id)).collect();
    let marked: Vec<(Id, i64)> = letters.iter().map(|(id, o)| (*id, o.at_ms)).collect();
    // By the box's clock on both sides.
    let mark = ScopeMark { ln, link, orders: orders_mark(&marked, state.now.saturating_mul(1000)) };
    let all_there = same_link && state.mark.orders == mark.orders;

    let mut ids: Vec<Id> = k.wants.iter().map(|(id, ..)| *id).collect();
    if !all_there {
        ids.extend(letters.iter().map(|(id, _)| *id));
    }
    ids.sort_unstable();
    ids.dedup();
    let said = match pass {
        Some(pass) => have(&at, pass, &ids).await?,
        None => None,
    };
    note(hand, server, v, &k.wants, said.as_ref()).await?;
    let lacks = |id: &Id| said.as_ref().is_none_or(|s| s.get(id) != Some(&OrderHeld::Here));
    // An order that it took under this very lock and has no more was pushed out by a flood:
    // the next lock ends that, and sending it again and again does not.
    let lost = |id: &Id, under: u64| under < ln && !unknown.contains(id) && said.as_ref().is_some_and(|s| s.get(id) == Some(&OrderHeld::Unknown));
    let gone_under_this: BTreeSet<Id> = k.wants.iter().filter(|(_, _, under)| *under >= ln).map(|(id, ..)| *id).collect();
    let mut send: Vec<(Id, Order)> = k.wants.iter().filter(|(id, _, under)| lost(id, *under)).map(|(id, o, _)| (*id, o.clone())).collect();
    if !all_there {
        let mine: BTreeSet<Id> = send.iter().map(|(id, _)| *id).collect();
        send.extend(letters.iter().filter(|(id, _)| lacks(id) && !mine.contains(id) && !gone_under_this.contains(id)).map(|l| (*l).clone()));
    }
    send.truncate(MOST_LETTERS);
    let posted = post(&at, pass, &send).await;
    let refused: Vec<Id> = posted.said.iter().filter(|(_, s)| matches!(s, OrderSaid::Refused(Refused::UnknownKind))).map(|(id, _)| *id).collect();
    if !refused.is_empty() {
        with_book(&device, |b| b.orders.looks.entry(look).or_default().unknown.1.extend(refused));
    }
    let taken: Vec<Id> = posted.said.iter().filter(|(_, s)| matches!(s, OrderSaid::Taken | OrderSaid::Known)).map(|(id, _)| *id).collect();
    if let Some(pass) = pass.filter(|_| v.staff) {
        // Only `have` closes a loss: what the box answered to the letter tells nothing of what
        // it holds afterwards.
        let fresh: Vec<Id> = k.wants.iter().map(|(id, ..)| *id).filter(|id| taken.contains(id)).collect();
        if !fresh.is_empty() {
            took(hand, server, &v.key, &fresh, ln).await?;
            note(hand, server, v, &k.wants, have(&at, pass, &fresh).await?.as_ref()).await?;
        }
        read(hand, server, v, &at, pass, k.after).await?;
    }
    match posted.ended {
        Some(no) => Err(no.into()),
        None => Ok(End::Done(Some(mark.header()))),
    }
}

/// What the box has of `ids`; `None` = it has no time for that question, and whoever has
/// letters sends them unasked.
async fn have(at: &AtBox, pass: PassOf<'_>, ids: &[Id]) -> Result<Option<HashMap<Id, OrderHeld>>, End> {
    let mut out = HashMap::new();
    for part in ids.chunks(pool_wire::MAX_HAVE) {
        match at.have(pass, &Have::Orders(part.to_vec())).await {
            Ok(HaveSaid::Orders(said)) => out.extend(part.iter().copied().zip(said)),
            Ok(HaveSaid::Blobs(_)) => return Err(REFUSED.into()),
            Err(no) if better_without(&no) => return Ok(None),
            Err(no) => return Err(no.into()),
        }
    }
    Ok(Some(out))
}

/// Writes down which of our orders the box has: `here` and `older` close a loss, `unknown`
/// opens it again. An id it was not asked about changes nothing.
async fn note(hand: &Arc<Hand>, server: &str, v: &Visit, wants: &[(Id, Order, u64)], said: Option<&HashMap<Id, OrderHeld>>) -> Result<(), End> {
    let Some(said) = said.filter(|_| v.staff) else { return Ok(()) };
    let found: Vec<(String, bool)> = wants.iter().filter_map(|(id, ..)| said.get(id).map(|h| (hex::encode(id), *h != OrderHeld::Unknown))).collect();
    let (of, key) = (server.to_owned(), v.key.clone());
    Ok(in_store(hand, move |_, s| {
        let now = now_ms();
        let held: HashMap<String, bool> = s.pool_losses(&of, &key).map_err(|_| "store")?.into_iter().map(|l| (l.order_id, l.closed)).collect();
        for (id, there) in found {
            if held.get(&id) == Some(&there) {
                continue;
            }
            // A full table is not a reason to order less: the letter goes all the same.
            let noted = held.contains_key(&id) && there || s.pool_loss_open(&of, &key, &id, &id, now).map_err(|_| "store")?;
            if there && noted {
                s.pool_loss_close(&of, &key, &id, now).map_err(|_| "store")?;
            }
        }
        Ok(())
    })
    .await?)
}

async fn took(hand: &Arc<Hand>, server: &str, key: &str, ids: &[Id], ln: u64) -> Result<(), End> {
    let (of, key, ids) = (server.to_owned(), key.to_owned(), ids.iter().map(hex::encode).collect::<Vec<_>>());
    Ok(in_store(hand, move |_, s| ids.iter().try_for_each(|id| s.pool_loss_sent(&of, &key, id, ln)).map_err(|_| "store")).await?)
}

#[derive(Default)]
struct Posted {
    said: Vec<(Id, OrderSaid)>,
    ended: Option<BoxNo>,
}

/// Posts the letters from the front. They prove themselves, so a pass that stands in the way is
/// left out.
async fn post(at: &AtBox, pass: Option<PassOf<'_>>, letters: &[(Id, Order)]) -> Posted {
    let (mut out, mut pass) = (Posted::default(), pass);
    while out.said.len() < letters.len() {
        let rest: Vec<Order> = letters[out.said.len()..].iter().map(|(_, o)| o.clone()).collect();
        match at.post_orders(pass, &rest).await {
            Ok(said) if said.is_empty() => break,
            Ok(said) => {
                // Of a lock the box does not hold as ours none is taken: links come first again.
                let stop = said.iter().any(|s| matches!(s, OrderSaid::Refused(Refused::UnknownLock | Refused::OldLock | Refused::DailyOrders)));
                let from = out.said.len();
                out.said.extend(said.into_iter().enumerate().map(|(i, s)| (letters[from + i].0, s)));
                if stop {
                    break;
                }
            }
            Err(no) if pass.is_some() && better_without(&no) => pass = None,
            Err(no) => {
                out.ended = Some(no);
                break;
            }
        }
    }
    out
}

/// Reads what the box took since the last time. Letters under our newest lock are kept like a
/// member's; of all the others only what they say is noted.
async fn read(hand: &Arc<Hand>, server: &str, v: &Visit, at: &AtBox, pass: PassOf<'_>, after: Cursor) -> Result<(), End> {
    let page = match at.orders(pass, after).await {
        Ok(page) => page,
        Err(no) if better_without(&no) => return Ok(()),
        Err(no) => return Err(no.into()),
    };
    if page.unjudged.is_empty() && !page.anew {
        return Ok(());
    }
    let device = hand.device.peer_id();
    let (of, setting) = (server.to_owned(), format!("{BOX_READ}{server}:{}", v.key));
    in_store(hand, move |h, s| {
        let state = sure_of(h, s, &of)?;
        let (scope, owner) = (pool_wire::server_scope(&of).ok_or("not_member")?, state.current_owner().ok_or("not_ready")?);
        let chain = state.join_lock.chain();
        let (me, now) = (h.device.peer_id(), now_ms());
        // One that nobody here can check may have come under somebody's private lock, and stand
        // there all the same. Only facts of ours are ever said because of it.
        for o in page.unjudged.into_iter().flatten().filter(|o| o.dev != me) {
            let link = chain.iter().find(|l| l.n == o.ln).and_then(|l| pool_wire::change_key(&l.change));
            let checked = link.is_some_and(|change| o.signed(&scope, &change, &owner));
            facts::hear(s, &state, &of, &o, checked, now).map_err(|_| "store")?;
            if checked {
                super::take(s, &state, &of, &o.encode(), now).map_err(|_| "store")?;
            }
        }
        s.save_setting(&setting, &page.next.query()).map_err(|_| "store")
    })
    .await?;
    // What was read may have to be answered, and there may be more of it.
    with_book(&device, |b| b.orders.wake(server));
    Ok(())
}
