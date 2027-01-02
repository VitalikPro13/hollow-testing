//! A box of this person's own in a server: giving the space and listing it, its terms kept
//! fresh, and the space taken back when he leaves. Every request runs in a task of its own
//! and reads the store before and after it, never across it.
//!
//! What can go wrong is one word each, for the page to put in a sentence:
//!
//! | Word | Meaning |
//! |---|---|
//! | `not_running`, `store`, `busy` | this app cannot do it at the moment |
//! | `no_box` | no box is connected in Settings |
//! | `home_only` | its address lies in the home network, where no member reaches it |
//! | `no_anchor` | a server from before its state could prove itself |
//! | `not_member` | no member of it, or it was deleted |
//! | `not_ready` | this app has not caught up with the server, or the box knows a newer lock |
//! | `owner_update` | the server's owner has no recovery phrase in his roster yet |
//! | `too_many` | this person lists two boxes here |
//! | `full` | the list has its 16 |
//! | `removed` | staff took this box off the list |
//! | `update_box`, `no_room`, `not_yours`, `clock`, `silent`, `refused` | the box |

use std::collections::HashMap;
use std::sync::Arc;

use super::list::{self, Devices, Judge};
use super::{due, hand, tip, with_book, Around, Hand};
use crate::crdt::member_right::member_right;
use crate::crdt::server_state::{Anchor, ServerState};
use crate::node::hbp_client::{BoxNo, HbpClient, NodeTarget, ServerBox, Verdict, Writer};
use crate::node::node_offer::{self, NodeAddr};
use crate::node::pool_wire::{Carried, NodeBody, PutScope, Refused, ScopeMade, StatementBody, MAX_BOXES, MAX_BOXES_PER_PERSON};
use crate::node::types::now_ms;
use crate::node::{node_addr, node_offer_wire, roster_book};
use crate::storage::messages::server_boxes::StatementState as State;
use crate::storage::MessageStore;

type No = &'static str;

const HOUR: i64 = 60 * 60 * 1000;
/// One look after our own boxes of a server.
const CARE_EVERY: i64 = HOUR;
/// And their terms, with the newest links and roster, this often.
const REFRESH_EVERY: i64 = 24 * HOUR;
/// A server has to be over for so long before its files go: an app that just started may
/// still hear that we came back.
const OVER_FOR: i64 = HOUR;

/// The space this person gives a server. Bytes; `max_file` and `keep_days` 0 = no limit of
/// his own.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Terms {
    pub bytes: u64,
    pub max_file: u64,
    pub keep_days: u64,
}

#[derive(Default)]
pub(crate) struct Book {
    cared: HashMap<String, i64>,
    refreshed: HashMap<(String, String), i64>,
    /// (server, the box's key) -> since when this run saw that the server is over.
    over: HashMap<(String, String), i64>,
    /// Servers with a request of ours on its way.
    busy: std::collections::HashSet<String>,
}

impl Book {
    #[cfg(test)]
    pub(super) fn age_for_test(&mut self, ms: i64) {
        self.cared.values_mut().chain(self.refreshed.values_mut()).chain(self.over.values_mut()).for_each(|at| *at -= ms);
    }

    /// The next tick looks after every server.
    #[cfg(test)]
    pub(crate) fn look_again_for_test(&mut self) {
        self.cared.clear();
    }
}

/// One at a time for each server: two would sign two lists and give the space twice.
struct Turn {
    device: String,
    server: String,
}

impl Turn {
    fn take(device: &str, server: &str) -> Option<Turn> {
        with_book(device, |b| b.own.busy.insert(server.to_owned())).then(|| Turn { device: device.to_owned(), server: server.to_owned() })
    }
}

impl Drop for Turn {
    fn drop(&mut self) {
        with_book(&self.device, |b| b.own.busy.remove(&self.server));
    }
}

/// The server as the store has it; `None` = we hold no such server.
pub(super) fn state_of(store: &MessageStore, server: &str) -> Result<Option<ServerState>, No> {
    let Some(json) = store.load_server_state(server).map_err(|_| "store")? else { return Ok(None) };
    serde_json::from_str(&json).map(Some).map_err(|_| "store")
}

async fn in_store<T: Send + 'static>(hand: &Arc<Hand>, f: impl FnOnce(&Hand, &MessageStore) -> Result<T, No> + Send + 'static) -> Result<T, No> {
    let hand = hand.clone();
    tokio::task::spawn_blocking(move || f(&hand, &*hand.store().ok_or("store")?)).await.map_err(|_| "store")?
}

/// The smaller of two limits where 0 means none. Never 0 while the box has one, or members
/// would send files it refuses at the end.
pub(crate) fn smaller(a: u64, b: u64) -> u64 {
    match (a, b) {
        (0, x) | (x, 0) => x,
        (a, b) => a.min(b),
    }
}

/// What goes to the box, and what its answer is compared with.
struct Ready {
    addr: NodeAddr,
    put: PutScope,
    roster_digest: Option<String>,
    /// Our newest lock.
    ln: u64,
}

fn ready(hand: &Hand, store: &MessageStore, server: &str, terms: Terms) -> Result<Ready, No> {
    let state = state_of(store, server)?.ok_or("not_member")?;
    if state.anchor() == Anchor::Legacy {
        return Err("no_anchor");
    }
    member_right(&state, &hand.me, 0).ok_or("not_member")?;
    let addr = node_offer::own_node(store, &hand.me).ok_or("no_box")?;
    if node_addr::endpoint_canonical(&addr.endpoint, true).as_deref() != Ok(addr.endpoint.as_str()) {
        return Err("home_only");
    }
    if !list::lock_is_current(&state, tip(&hand.device.peer_id(), server).as_ref()) {
        return Err("not_ready");
    }
    let rows = list::every(store, server).map_err(|_| "store")?;
    let listed = |l: &&list::Listed| l.body.active && matches!(l.state, State::Counts | State::Mine);
    let this = rows.iter().find(|l| l.statement.by == hand.me && hex::encode(l.statement.key) == addr.key);
    if this.is_some_and(|l| l.state == State::Removed) {
        return Err("removed");
    }
    if this.filter(listed).is_none() {
        if rows.iter().filter(listed).filter(|l| l.statement.by == hand.me).count() >= MAX_BOXES_PER_PERSON {
            return Err("too_many");
        }
        if rows.iter().filter(listed).filter(|l| l.state == State::Counts).count() >= MAX_BOXES {
            return Err("full");
        }
    }
    let owner = state.current_owner().ok_or("not_ready")?;
    let roster = roster_book::load(store, &owner).ok_or("not_ready")?;
    let chain = state.join_lock.chain();
    let ln = chain.last().ok_or("not_ready")?.n;
    let links: Option<Vec<Carried>> = chain.iter().map(|l| Carried::link(&serde_json::to_vec(l).ok()?).ok()).collect();
    let roster = serde_json::to_vec(&roster).ok().and_then(|r| Carried::roster(&r).ok());
    let put = PutScope {
        server: server.to_owned(),
        owner,
        links: links.ok_or("not_ready")?,
        roster: roster.ok_or("not_ready")?,
        bytes: terms.bytes,
        max_file: terms.max_file,
        keep_days: terms.keep_days,
    };
    Ok(Ready { addr, put, roster_digest: roster_book::load(store, &hand.me).map(|r| r.digest()), ln })
}

fn word(no: &BoxNo) -> No {
    match no {
        no if no.revoked() => "not_yours",
        BoxNo::NotTheirs => "not_yours",
        BoxNo::Other(Refused::NoRoom) => "no_room",
        BoxNo::Other(Refused::NoPhrase) => "owner_update",
        BoxNo::NotKnown | BoxNo::Busy { .. } => "busy",
        no if no.verdict() == Verdict::Silent => "silent",
        _ => "refused",
    }
}

/// "Add", and a change of the terms: the space on the box connected in Settings first, then
/// the statement that lists it, which goes to the members at the next tick.
#[allow(dead_code)] // for U1's page
pub(crate) async fn place(device: &str, server: &str, terms: Terms) -> Result<(), No> {
    let _turn = Turn::take(device, server).ok_or("busy")?;
    let hand = hand(device).ok_or("not_running")?;
    place_in_turn(&hand, server, terms).await?;
    // Nothing to look after right behind it.
    with_book(device, |b| b.own.cared.insert(server.to_owned(), now_ms()));
    Ok(())
}

async fn place_in_turn(hand: &Arc<Hand>, server: &str, terms: Terms) -> Result<(), No> {
    let device = hand.device.peer_id();
    let client = node_offer_wire::connect_client(&device).ok_or("not_running")?;
    let of = server.to_owned();
    let mut r = in_store(hand, move |h, s| ready(h, s, &of, terms)).await?;
    let b = ServerBox::mine(server, r.addr.clone(), &hand.me).ok_or("refused")?;
    let at = client.at(&b);
    // The state first: a box that knows a newer lock than ours would take our older chain
    // for a server that starts its locks anew, and somebody's removal would be undone.
    match at.state(None).await {
        Ok(s) if s.mark.ln > r.ln => return Err("not_ready"),
        Ok(_) | Err(BoxNo::NotFound) => {}
        Err(no) => return Err(ended(hand, server, &r.addr, &no).await),
    }
    let limit = box_limit(&client, &r.addr).await?;
    r.put.max_file = smaller(limit, terms.max_file);
    let w = Writer { device: hand.device.clone(), master: hand.me.clone(), roster_digest: r.roster_digest.clone() };
    let mut made = at.put_scope(&w, &r.put).await;
    if let Ok(m) = &made
        && !since_we_came(hand, server, m.created).await?
    {
        // The space of an earlier membership, which nobody would take in a list.
        match at.drop_scope(&w).await {
            Ok(_) | Err(BoxNo::NotFound) => {}
            Err(no) => return Err(word(&no)),
        }
        made = at.put_scope(&w, &r.put).await;
    }
    let made = match made {
        Ok(m) => m,
        Err(no) => return Err(ended(hand, server, &r.addr, &no).await),
    };
    if !since_we_came(hand, server, made.created).await? {
        return Err("clock");
    }
    let (of, addr, put) = (server.to_owned(), r.addr, r.put);
    in_store(hand, move |h, s| list_it(h, s, &of, &addr, &put, &made)).await
}

/// The box's own limit for one file, 0 = none, and whether it serves servers at all.
async fn box_limit(client: &HbpClient, addr: &NodeAddr) -> Result<u64, No> {
    let status = client.status(&NodeTarget { addr: addr.clone(), own: true }).await.map_err(|e| word(&BoxNo::from(e)))?;
    let serves = status.body.get("features").and_then(|f| f.as_array()).is_some_and(|f| f.iter().any(|x| x.as_str() == Some("server1")));
    if serves { Ok(status.body.get("max_file_bytes").and_then(|n| n.as_u64()).unwrap_or(0)) } else { Err("update_box") }
}

async fn since_we_came(hand: &Arc<Hand>, server: &str, created: i64) -> Result<bool, No> {
    let of = server.to_owned();
    in_store(hand, move |h, s| {
        let state = state_of(s, &of)?.ok_or("not_member")?;
        Ok(list::made_since(&state, &h.me, created, now_ms()))
    })
    .await
}

fn list_it(hand: &Hand, store: &MessageStore, server: &str, addr: &NodeAddr, put: &PutScope, made: &ScopeMade) -> Result<(), No> {
    let body = NodeBody {
        endpoint: addr.endpoint.clone(),
        active: true,
        quota: put.bytes,
        max_file: put.max_file,
        keep_days: put.keep_days,
        created: made.created,
        proof: made.proof,
    };
    // The same terms again need no new word.
    if list::every(store, server)
        .map_err(|_| "store")?
        .iter()
        .any(|l| l.statement.by == hand.me && hex::encode(l.statement.key) == addr.key && l.body == body && node_offer::counted_for(store, &hand.me, &l.statement.dev))
    {
        return Ok(());
    }
    sign(hand, store, server, addr.key_bytes().ok_or("no_box")?, body)
}

/// Lists, in our name and by this device, a box of ours with `body`.
fn sign(hand: &Hand, store: &MessageStore, server: &str, key: [u8; 32], body: NodeBody) -> Result<(), No> {
    let state = state_of(store, server)?.ok_or("not_member")?;
    let device = hand.device.peer_id();
    let current = list::lock_is_current(&state, tip(&device, server).as_ref());
    let j = Judge { store, server, state: &state, me: &hand.me, current, now_ms: now_ms() };
    let at = list::next_date(&j, &hex::encode(key), false).map_err(|_| "store")?;
    let text = list::say(&j, hand.keys(), key, at, &StatementBody::Node(body)).map_err(|_| "store")?.ok_or("refused")?;
    list::settle(&j, &mut Devices::new(store)).map_err(|_| "store")?;
    with_book(&device, |b| b.said(server, &hand.me, Some(text)));
    Ok(())
}

/// "Stop giving storage": the box stays in the list and takes nothing new, its files stay
/// for those who read them. `key` = 64 hex.
#[allow(dead_code)] // for U1's page
pub(crate) fn retire(device: &str, server: &str, key: &str) -> Result<(), No> {
    let hand = hand(device).ok_or("not_running")?;
    let store = hand.store().ok_or("store")?;
    retire_in(&hand, &store, server, key)
}

fn retire_in(hand: &Hand, store: &MessageStore, server: &str, key: &str) -> Result<(), No> {
    let mine = list::every(store, server).map_err(|_| "store")?.into_iter().find(|l| l.statement.by == hand.me && hex::encode(l.statement.key) == key);
    let mine = mine.ok_or("no_box")?;
    if !mine.body.active {
        return Ok(());
    }
    sign(hand, store, server, mine.statement.key, NodeBody { active: false, ..mine.body })
}

/// What `no` means for the row of our box. One that says it is no longer ours is not listed
/// by us any more: the members hear that it takes nothing new, and our own row goes.
async fn ended(hand: &Arc<Hand>, server: &str, addr: &NodeAddr, no: &BoxNo) -> No {
    let word = word(no);
    if word == "not_yours" {
        let (of, key) = (server.to_owned(), addr.key.clone());
        let _ = in_store(hand, move |h, s| {
            let _ = retire_in(h, s, &of, &key);
            list::forget_own(s, &of, &key, &h.me, now_ms()).map_err(|_| "store")
        })
        .await;
        with_book(&hand.device.peer_id(), |b| b.said(server, &hand.me, None));
    }
    word
}

// ── looked after by the timer ───────────────────────────────────────────────

/// What a box of ours in one server needs.
enum Need {
    /// We left, or it was deleted, or the space is from an earlier membership.
    TakeBack { key: String, at: NodeAddr, id: String },
    /// Listed by a device of ours that counts no more.
    SignAgain { key: [u8; 32] },
    Refresh { key: String, terms: Terms },
}

fn needs(hand: &Hand, store: &MessageStore, server: &str) -> Result<Vec<Need>, No> {
    let state = state_of(store, server)?;
    let over = state.as_ref().is_none_or(|s| member_right(s, &hand.me, 0).is_none());
    let connected = node_offer::own_node(store, &hand.me);
    let rows = store.server_statements(server).map_err(|_| "store")?;
    let mut out = Vec::new();
    for l in list::every(store, server).map_err(|_| "store")?.into_iter().filter(|l| l.statement.by == hand.me) {
        let addr = NodeAddr { key: hex::encode(l.statement.key), endpoint: l.body.endpoint.clone() };
        let counted = node_offer::counted_for(store, &hand.me, &l.statement.dev);
        let here = connected.as_ref() == Some(&addr);
        if over || state.as_ref().is_some_and(|s| !list::made_since(s, &hand.me, l.body.created, now_ms())) {
            if let Some(row) = rows.iter().find(|r| r.own && r.kind == "node" && r.node_key == addr.key) {
                out.push(Need::TakeBack { key: addr.key.clone(), at: addr, id: row.id.clone() });
            }
        } else if !counted {
            // Only the box of Settings, where a removed device's word ended with it: else a
            // thief's box, listed while his phone still counted, would be made ours.
            if here {
                out.push(Need::SignAgain { key: l.statement.key });
            }
        } else if here && l.body.active && matches!(l.state, State::Counts | State::Mine) {
            out.push(Need::Refresh { key: addr.key, terms: Terms { bytes: l.body.quota, max_file: l.body.max_file, keep_days: l.body.keep_days } });
        }
    }
    Ok(out)
}

/// Starts what is due for our own boxes. In servers where this person lists none it costs
/// nothing.
pub(super) fn tick(around: &Around<'_>) {
    let (device, now) = (around.device.peer_id(), now_ms());
    let Some(hand) = hand(&device) else { return };
    let servers: Vec<String> = with_book(&device, |b| {
        let mine: Vec<String> = b.people.iter().flatten().filter(|(_, p)| p.contains(&hand.me)).map(|(s, _)| s.clone()).collect();
        mine.into_iter().filter(|s| due(&mut b.own.cared, s.clone(), now, CARE_EVERY)).collect()
    });
    for server in servers {
        let hand = hand.clone();
        drop(tokio::spawn(async move { care(&hand, &server).await }));
    }
}

async fn care(hand: &Arc<Hand>, server: &str) {
    let device = hand.device.peer_id();
    let Some(_turn) = Turn::take(&device, server) else { return };
    let of = server.to_owned();
    let Ok(all) = in_store(hand, move |h, s| needs(h, s, &of)).await else { return };
    // A server that is ours again after all starts its hour anew.
    let over: Vec<String> = all.iter().filter_map(|n| if let Need::TakeBack { key, .. } = n { Some(key.clone()) } else { None }).collect();
    with_book(&device, |b| b.own.over.retain(|(s, key), _| s != server || over.contains(key)));
    for need in all {
        let done = match need {
            Need::SignAgain { key } => sign_again(hand, server, key).await,
            Need::Refresh { key, terms } => {
                let line = (server.to_owned(), key);
                if !with_book(&device, |b| due(&mut b.own.refreshed, line.clone(), now_ms(), REFRESH_EVERY)) {
                    continue;
                }
                let done = place_in_turn(hand, server, terms).await;
                if done.is_err() {
                    // Again at the next look.
                    with_book(&device, |b| b.own.refreshed.remove(&line));
                }
                done
            }
            Need::TakeBack { key, at, id } => {
                let since = with_book(&device, |b| *b.own.over.entry((server.to_owned(), key)).or_insert_with(now_ms));
                if now_ms() - since < OVER_FOR { Ok(()) } else { take_back(hand, server, at, id).await }
            }
        };
        if let Err(why) = done {
            hollow_log!("[HOLLOW-STORAGE] our own storage box in a server could not be looked after: {why}");
        }
    }
}

async fn sign_again(hand: &Arc<Hand>, server: &str, key: [u8; 32]) -> Result<(), No> {
    let of = server.to_owned();
    in_store(hand, move |h, s| {
        let mine = list::every(s, &of).map_err(|_| "store")?.into_iter().find(|l| l.statement.by == h.me && l.statement.key == key);
        sign(h, s, &of, key, mine.ok_or("no_box")?.body)
    })
    .await
}

/// Takes the server's space off our box, its files with it, and then our row.
async fn take_back(hand: &Arc<Hand>, server: &str, addr: NodeAddr, id: String) -> Result<(), No> {
    let client = node_offer_wire::connect_client(&hand.device.peer_id()).ok_or("not_running")?;
    let b = ServerBox::mine(server, addr, &hand.me).ok_or("refused")?;
    let digest = in_store(hand, |h, s| Ok(roster_book::load(s, &h.me).map(|r| r.digest()))).await?;
    let w = Writer { device: hand.device.clone(), master: hand.me.clone(), roster_digest: digest };
    match client.at(&b).drop_scope(&w).await {
        Ok(_) | Err(BoxNo::NotFound) => {}
        Err(no) if word(&no) == "not_yours" => {}
        Err(no) => return Err(word(&no)),
    }
    let of = server.to_owned();
    in_store(hand, move |_, s| s.server_statement_drop(&of, &id).map(drop).map_err(|_| "store")).await
}
