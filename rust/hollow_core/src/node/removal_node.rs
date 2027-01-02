//! The removal log in a running node: one worker that checks, stores and judges off the event
//! loop, and on the loop what needs the server states, the rooms and the groups.

use std::collections::{BTreeSet, HashMap, HashSet};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use tokio::sync::{mpsc, oneshot};

use super::olm_lane::NoSession;
use super::removal_judge::{Facts, Settled, Verdict, ADMIN_RANK};
use super::removal_log::{self, Notice, Ours, Outcome, Taken};
use super::removal_seam::Eraser;
use super::removal_sync::{self, Asked, LogAsks, Page, Peer, Served, Sight};
use super::removal_types::*;
use super::removal_wire::{Line, LineAsk, WireEntry, WireHead, WirePost};
use super::removal_write::{self, Keys, Wish, Writer};
use super::types::*;
use super::ws_client::WsCommand;
use crate::crdt::operations::{MemberRole, Permission};
use crate::crdt::server_state::ServerState;
use crate::crypto::{CryptoStore, MlsManager};
use crate::identity::native_identity::NativeKeypair;
use crate::storage::MessageStore;

/// The ring every member's entries ride: heads of every chain and the acts that name no
/// channel. No older build pulls it, so none hears a frame twice and asks for a resync.
pub(crate) const REMOVALS_TOPIC: &str = "~removals";

/// How much of the ring before the newest entry we took is asked for again.
const RING_OVERLAP_SECS: i64 = 1800;
const LOOK_EVERY: Duration = Duration::from_millis(if cfg!(test) { 200 } else { 1000 });
/// A log with entries over the pace, or work the eraser could not finish, is judged again.
const AGAIN_AFTER: Duration = Duration::from_secs(if cfg!(test) { 2 } else { 60 });
/// Between two rounds asked of our own other device.
const SIBLING_GAP: Duration = Duration::from_secs(if cfg!(test) { 2 } else { 60 });
/// Between two looks whether our daily word is due, each spread over as long again.
const WORD_GAP: Duration = Duration::from_secs(if cfg!(test) { 2 } else { 1800 });
/// Length of a log digest on the wire.
const DIGEST_CHARS: usize = 16;
/// Jobs waiting for the worker past which what members send unasked is dropped: the digest
/// brings it later.
const BACKLOG: usize = 64;
/// How long a device waits before it adds an imprint, spread so that one does and the others
/// see it: a tenth of a second per member online.
const ADD_SPREAD_MS: u64 = if cfg!(test) { 10 } else { 100 };
const ADD_SPREAD_MAX_MS: u64 = 60_000;
/// Setting: what the owner was told, and when.
const TOLD: &str = "removal_told:";
/// Setting: the servers this identity is staff in, as a JSON list.
const STAFF_SERVERS: &str = "removal_staff_servers";

/// The eraser over one store. Nothing is erased before T3's stands here.
pub(crate) fn with_eraser<R>(store: &MessageStore, work: impl FnOnce(&dyn Eraser) -> R) -> R {
    #[cfg(test)]
    if let Some(spy) = spies::of(&store.file()) {
        return work(&*spy);
    }
    let _ = store;
    work(&NotBuilt)
}

struct NotBuilt;

impl Eraser for NotBuilt {
    fn hide(&self, _: &str, _: &Hash, _: &[super::removal_seam::Target]) -> Result<(), String> {
        Ok(())
    }
    fn erase_bytes(&self, _: &str, _: &Hash, _: &[super::removal_seam::Target]) -> Result<(), String> {
        Ok(())
    }
    fn put_back(&self, _: &str, _: &Hash, _: &[super::removal_seam::Target]) -> Result<(), String> {
        Ok(())
    }
    fn erase_text(&self, _: &str, _: &Hash, _: i64, _: &str, _: &[String]) -> Result<(), String> {
        Ok(())
    }
}

/// A spy per database, for tests over several nodes.
#[cfg(test)]
pub(crate) mod spies {
    use super::super::removal_seam::doubles::SpyEraser;
    use std::collections::HashMap;
    use std::sync::{Arc, LazyLock, Mutex};

    static SPIES: LazyLock<Mutex<HashMap<String, Arc<SpyEraser>>>> = LazyLock::new(Mutex::default);

    pub(crate) fn watch(file: &str) -> Arc<SpyEraser> {
        SPIES.lock().unwrap().entry(file.to_owned()).or_default().clone()
    }
    pub(crate) fn of(file: &str) -> Option<Arc<SpyEraser>> {
        SPIES.lock().unwrap().get(file).cloned()
    }
}

pub(crate) type WishReply = oneshot::Sender<Result<(Vec<Hash>, bool), String>>;

/// What reaches the node for the log.
#[allow(clippy::large_enum_variant)] // one a job, moved once
pub(crate) enum RemovalCmd {
    Wish { server: String, wish: Wish, reply: Option<WishReply> },
    Done(Done),
}

/// What the worker finished.
#[allow(clippy::large_enum_variant)] // one a job, moved once
pub(crate) enum Done {
    TakenIn { server: String, page: Option<Page>, taken: Taken, lacks: Vec<Hash>, completed: Vec<Hash>, settled: Settling },
    Settled { server: String, settled: Settling },
    Answer { server: String, device: String, page: Box<HavenMessage> },
    Written { server: String, out: Vec<Outgoing>, ids: Vec<Hash>, settled: Settling },
    /// Entries to hand to everybody: our own that waited for a connection, or an imprint we add.
    ToSend { server: String, out: Vec<Outgoing>, sent: Vec<String> },
    /// A wish, or the look for what never left, ended without an answer.
    Failed { server: String, write: bool },
}

#[derive(Default)]
pub(crate) struct Settling {
    outcome: Outcome,
    notices: Vec<Notice>,
    failed: bool,
}

/// An entry with the channel it belongs to, `""` = every member gets the body.
pub(crate) struct Outgoing {
    channel: String,
    entry: WireEntry,
}

struct Work {
    server: String,
    facts: Facts,
    sight: Sight,
    job: Job,
}

enum Job {
    TakeIn { entries: Vec<WireEntry>, page: Option<Page> },
    Settle,
    Answer { device: String, nonce: u64, asked: Asked },
    Write { wish: Wish, reply: Option<WishReply> },
    /// Our own entries that never left.
    Unsent,
    Sent { ids: Vec<String> },
    Added { id: Hash },
}

/// What the loop lends for one call.
pub(crate) struct Ctx<'a> {
    pub server_states: &'a HashMap<String, ServerState>,
    pub ws_room_peers: &'a HashMap<String, HashSet<String>>,
    pub ws_cmd_tx: &'a mpsc::UnboundedSender<WsCommand>,
    pub event_tx: &'a mpsc::Sender<NetworkEvent>,
    pub mls: &'a mut Option<MlsManager>,
    pub crypto_store: &'a CryptoStore,
    pub local_master: &'a str,
}

#[derive(Default)]
pub(crate) struct RemovalNode {
    worker: Option<mpsc::UnboundedSender<Work>>,
    backlog: Arc<AtomicUsize>,
    db: Option<(String, String)>,
    device: String,
    asks: LogAsks,
    served: Served,
    /// Whether our copy of a server is caught up, as the last look found it.
    caught_up: HashMap<String, bool>,
    /// What each log was last judged with.
    judged_with: HashMap<String, Facts>,
    sights: HashMap<String, Sight>,
    again_at: HashMap<String, Instant>,
    word_at: HashMap<String, Instant>,
    sending: HashSet<String>,
    /// Wishes the worker has not answered yet.
    writing: HashMap<String, u32>,
    /// Imprints this device holds and nobody added yet.
    to_add: HashMap<(String, Hash), Instant>,
    looked: Option<Instant>,
    /// Server rooms we stand in and see. `ws_room_peers` forgets a room once we are alone there.
    rooms: HashSet<String>,
    /// When a device of our own identity was last asked a round, by server.
    sibling_asked: HashMap<String, Instant>,
    /// Servers where something waits for us to be caught up and nobody was heard yet.
    wants_round: Vec<String>,
    /// The frame in hand came by our own ring.
    on_ring: bool,
    /// What the setting [`STAFF_SERVERS`] says.
    staff_servers: Option<String>,
}

impl RemovalNode {
    /// Starts the worker. It holds only a weak way back, so it ends with the node.
    pub(crate) fn start(&mut self, cmd_tx: &mpsc::Sender<NodeCommand>, db_path: &str, db_passphrase: &str, master: &NativeKeypair, device: &NativeKeypair) {
        let (tx, mut rx) = mpsc::unbounded_channel::<Work>();
        let back = cmd_tx.downgrade();
        let keys = Arc::new(Keys { master: master.clone(), device: device.clone() });
        let (path, pass, backlog) = (db_path.to_owned(), db_passphrase.to_owned(), self.backlog.clone());
        if let Ok(store) = MessageStore::lease(db_path, db_passphrase) {
            removal_log::forget(&store);
        }
        self.db = Some((path.clone(), pass.clone()));
        self.device = device.peer_id();
        self.worker = Some(tx);
        tokio::spawn(async move {
            while let Some(work) = rx.recv().await {
                let (path, pass, keys) = (path.clone(), pass.clone(), keys.clone());
                // What the loop waits for hears of a failure too, else it waits for good.
                let failed = match work.job {
                    Job::Write { .. } => Some(Done::Failed { server: work.server.clone(), write: true }),
                    Job::Unsent => Some(Done::Failed { server: work.server.clone(), write: false }),
                    _ => None,
                };
                let done = tokio::task::spawn_blocking(move || {
                    let store = MessageStore::lease(&path, &pass).inspect_err(|e| hollow_log!("[HOLLOW-REMOVAL] No store: {e}")).ok()?;
                    run(&store, &keys, work)
                })
                .await;
                backlog.fetch_sub(1, Ordering::Relaxed);
                let Some(back) = back.upgrade() else { return };
                if let Some(done) = done.ok().flatten().or(failed) {
                    let _ = back.send(NodeCommand::Removal(Box::new(RemovalCmd::Done(done)))).await;
                }
            }
        });
    }

    fn give(&self, server: &str, facts: Facts, sight: Sight, job: Job) {
        let Some(worker) = &self.worker else { return };
        self.backlog.fetch_add(1, Ordering::Relaxed);
        if worker.send(Work { server: server.to_owned(), facts, sight, job }).is_err() {
            self.backlog.fetch_sub(1, Ordering::Relaxed);
        }
    }

    /// Always false outside tests, where some nodes stand for a build without a log.
    fn is_old_build(&self) -> bool {
        #[cfg(test)]
        return self.db.as_ref().is_some_and(|(path, _)| removal_log::old_build::is(path));
        #[cfg(not(test))]
        false
    }

    fn store(&self) -> Option<crate::storage::store_pool::StoreLease> {
        let (path, pass) = self.db.as_ref()?;
        MessageStore::lease(path, pass).ok()
    }

    /// The facts about everybody who wrote in this log, plus `more` writers.
    fn facts(&self, state: &ServerState, more: &[(String, String)], local_master: &str) -> Facts {
        let now_ms = now_ms();
        let mut writers: BTreeSet<(String, String)> = more.iter().cloned().collect();
        writers.insert((local_master.to_owned(), self.device.clone()));
        if let Some(log) = self.store().and_then(|s| removal_log::log_of(&s, &state.server_id).ok()) {
            writers.extend(log.items.iter().map(|i| (i.by.clone(), i.device.clone())));
        }
        let gate = state.post_gate();
        let mut facts = Facts { now_ms, owner: state.anchor_owner().or_else(|| state.current_owner()), caught_up: self.caught_up.get(&state.server_id).copied().unwrap_or(false), ..Facts::default() };
        for (master, role) in &state.roles {
            if *role.read() != MemberRole::Member && state.members.contains_key(master) {
                facts.ranks.insert(master.clone(), rank_of(role.read()));
            }
        }
        let hlc = |h: &crate::crdt::hlc::HlcTimestamp| format!("{h:?}");
        facts.own_role = format!("{:?} {:?}", state.roles.get(local_master).map(|r| hlc(r.hlc())), state.member_since(local_master));
        for (master, device) in writers {
            if state.members.contains_key(&master) || state.member_record.contains_key(&master) {
                facts.known.insert(master.clone());
            }
            if state.members.contains_key(&master) {
                facts.ranks.entry(master.clone()).or_insert(0);
                if state.has_permission(&master, Permission::KICK_MEMBERS) {
                    facts.may_kick.insert(master.clone());
                }
            }
            let gone = super::resolver::is_revoked(&device) || state.authority.entry(&master).and_then(|e| e.auth.as_ref()).is_some_and(|a| a.removed.contains_key(&device));
            let pair = (master, device);
            if gone {
                facts.removed.insert(pair);
            } else if !super::resolver::disowns(&pair.0, &pair.1) && gate.allows(&pair.0, Some(&pair.1), now_ms) {
                facts.counted.insert(pair);
            }
        }
        facts
    }

    // -- The ring --

    /// Asks the relay for what members wrote while we were away, before the channels' posts.
    /// Once per connection and server, as `done` notes.
    pub(crate) fn pull_ring(&mut self, ws_cmd_tx: &mpsc::UnboundedSender<WsCommand>, state: Option<&ServerState>, done: &mut HashSet<(String, String)>) {
        let Some(state) = state.filter(|s| !s.is_deleted()) else { return };
        let server = state.server_id.as_str();
        self.rooms.insert(server.to_owned());
        if state.relay_catchup_secs() <= 0 {
            return;
        }
        if !done.insert((server.to_owned(), REMOVALS_TOPIC.to_owned())) {
            return;
        }
        // What we wrote ourselves says nothing of what we missed.
        let newest = self.store().and_then(|s| removal_log::log_of(&s, server).ok()).and_then(|log| log.items.iter().filter(|i| i.device != self.device).map(|i| i.arrived_ms).max());
        let max_age_secs = newest.map_or(0, |ms| (now_ms().saturating_sub(ms) / 1000).max(0).saturating_add(RING_OVERLAP_SECS));
        hollow_log!("[HOLLOW-TOPIC] Catch-up request (removals) {server} max_age={max_age_secs}s");
        let _ = ws_cmd_tx.send(WsCommand::TopicCatchup { room_code: server.to_owned(), channel_id: super::ring_auth::topic(state, REMOVALS_TOPIC), max_age_secs, end: false });
    }

    /// Notes by which topic the frame came that is read next.
    pub(crate) fn frame_on(&mut self, topic: Option<&str>) {
        self.on_ring = topic.is_some_and(|t| t.ends_with(REMOVALS_TOPIC));
    }

    /// A group frame from `peer` that gave no words. `true` = it came by our ring, so no
    /// channel misses anything; one that is no replay makes us ask `peer` for its log.
    pub(crate) fn unread(&mut self, server: &str, peer: &str, replay: bool) -> bool {
        if self.on_ring && !replay {
            self.asks.wanted_from(server, peer);
        }
        self.on_ring
    }

    // -- What arrives --

    /// Entries a member sent unasked. `sender` passed the server's gate.
    pub(crate) fn on_entries(&mut self, ctx: &Ctx, sid: &str, sender: &str, entries: Vec<WireEntry>, odd: usize) {
        if self.is_old_build() {
            return;
        }
        let Some(state) = ctx.server_states.get(sid).filter(|s| super::crypto_handler::sync_partner(Some(s), sender, None)) else {
            hollow_log!("[HOLLOW-SECURITY] Dropped removal entries from {sender}: no member of {sid}");
            return;
        };
        if odd > 0 {
            hollow_log!("[HOLLOW-REMOVAL] {odd} odd elements in the entries {sender} sent");
        }
        if self.backlog.load(Ordering::Relaxed) >= BACKLOG {
            hollow_log!("[HOLLOW-REMOVAL] Too much to check: entries from {sender} wait for the next log ask");
            return;
        }
        for entry in entries.iter().filter(|e| e.posts.iter().any(|p| p.im.is_some())) {
            if let Some(head) = removal_log::peek_head(entry) {
                self.to_add.remove(&(sid.to_owned(), head.id()));
            }
        }
        self.take_in(ctx, state, entries, None);
    }

    fn take_in(&self, ctx: &Ctx, state: &ServerState, mut entries: Vec<WireEntry>, page: Option<Page>) {
        removal_log::drop_uncounted(&mut entries, &state.post_gate());
        let writers: Vec<(String, String)> = entries.iter().filter_map(removal_log::peek_head).map(|h| (h.by, h.device)).collect();
        let (facts, sight) = (self.facts(state, &writers, ctx.local_master), Sight::of(state, ctx.local_master));
        self.give(&state.server_id, facts, sight, Job::TakeIn { entries, page });
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn on_ask(&mut self, ctx: &Ctx, peer: &str, sid: &str, nonce: u64, heads: &[WireHead], line: Option<&LineAsk>, want: &[String]) {
        #[cfg(test)]
        if let Some((path, _)) = self.db.as_ref().filter(|_| self.is_old_build()) {
            return removal_log::old_build::note_ask(path);
        }
        let Some(state) = ctx.server_states.get(sid).filter(|s| super::crypto_handler::sync_partner(Some(s), peer, None)) else {
            hollow_log!("[HOLLOW-SECURITY] Gave no removal log of {sid} to {peer}: no member");
            return;
        };
        let room = self.backlog.load(Ordering::Relaxed) < BACKLOG;
        let Some(asked) = Asked::read(heads, line, want).filter(|_| room && self.served.allows(peer, Instant::now())) else {
            hollow_log!("[HOLLOW-SECURITY] Refused a removal log ask from {peer}: out of shape, or too many");
            return;
        };
        self.give(sid, Facts::default(), Sight::of(state, peer), Job::Answer { device: peer.to_owned(), nonce, asked });
    }

    /// Counts only as the answer to our own open ask.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn on_page(&mut self, ctx: &Ctx, peer: &str, sid: &str, nonce: u64, entries: Vec<WireEntry>, odd: usize, heads: &[WireHead], line: Option<&Line>, more: bool) {
        let state = ctx.server_states.get(sid).filter(|s| super::crypto_handler::sync_partner(Some(s), peer, None));
        let Some(state) = state.filter(|_| self.asks.take_answer(sid, peer, nonce)) else {
            hollow_log!("[HOLLOW-SECURITY] Dropped a removal page from {peer} nobody asked for");
            return;
        };
        let Some(page) = Page::read(&entries, odd, heads, line, more) else {
            hollow_log!("[HOLLOW-SECURITY] Refused a removal page from {peer}: an odd head or hash");
            self.asks.give_up(sid);
            return;
        };
        self.take_in(ctx, state, entries, Some(page));
    }

    /// `rl` of a sync request or answer: who has a log, and whether it differs from ours.
    pub(crate) fn on_digest(&mut self, server_states: &HashMap<String, ServerState>, sid: &str, peer: &str, rl: Option<&str>) {
        let Some(rl) = rl.filter(|rl| rl.len() == DIGEST_CHARS && super::crypto_handler::sync_partner(server_states.get(sid), peer, None)) else { return };
        let Some((path, pass)) = self.db.clone() else { return };
        let ours = removal_log::wire_digest(&path, &pass, sid).unwrap_or_default();
        let peer = Peer { device: peer.to_owned(), master: super::resolver::resolve(peer) };
        self.asks.heard_digest(sid, &peer, Some(rl), &ours, Instant::now());
    }

    pub(crate) fn on_left(&mut self, room: &str) {
        self.rooms.remove(room);
    }

    pub(crate) fn on_lost(&mut self) {
        self.rooms.clear();
        self.asks.lost();
        self.caught_up.clear();
        if let Some(store) = self.store() {
            removal_log::lose_connection(&store);
        }
    }

    // -- Commands and results --

    pub(crate) async fn on_command(&mut self, ctx: &mut Ctx<'_>, cmd: RemovalCmd) {
        match cmd {
            RemovalCmd::Wish { server, wish, reply } => match ctx.server_states.get(&server) {
                Some(state) => {
                    // Until it is written and sent, nothing looks for entries that never left.
                    *self.writing.entry(server.clone()).or_default() += 1;
                    self.give(&server, self.facts(state, &[], ctx.local_master), Sight::of(state, ctx.local_master), Job::Write { wish, reply });
                }
                None => {
                    if let Some(reply) = reply {
                        let _ = reply.send(Err("This server is not on this device".into()));
                    }
                }
            },
            RemovalCmd::Done(done) => self.on_done(ctx, done).await,
        }
    }

    async fn on_done(&mut self, ctx: &mut Ctx<'_>, done: Done) {
        match done {
            Done::Answer { server, device, page } => super::olm_lane::carry(ctx.ws_cmd_tx, &device, Some(&server), &page, NoSession::Reach),
            Done::Settled { server, settled } => self.settled(ctx, &server, settled, false).await,
            Done::TakenIn { server, page, taken, lacks, completed, settled } => {
                let news = !taken.new.is_empty() || !taken.filled.is_empty();
                if let Some(page) = page
                    && let Some(log) = self.store().and_then(|s| removal_log::log_of(&s, &server).ok())
                {
                    if let Some((device, ask)) = self.asks.landed(&server, &log, &page, &taken, Instant::now()) {
                        super::olm_lane::carry(ctx.ws_cmd_tx, &device, Some(&server), &ask, NoSession::Reach);
                    }
                } else {
                    self.asks.want(&server, lacks);
                }
                let online = ctx.ws_room_peers.get(&server).map_or(0, HashSet::len) as u64;
                for id in completed {
                    let wait = super::roster_check::random_u64() % (online * ADD_SPREAD_MS).clamp(1, ADD_SPREAD_MAX_MS);
                    self.to_add.insert((server.clone(), id), Instant::now() + Duration::from_millis(wait));
                }
                self.settled(ctx, &server, settled, news).await;
            }
            Done::Failed { server, write: true } => self.written(&server),
            Done::Failed { server, write: false } => {
                self.sending.remove(&server);
            }
            Done::Written { server, out, ids, settled } => {
                self.written(&server);
                if !out.is_empty() && self.may_send(ctx, &server) {
                    self.send(ctx, &server, &out);
                    self.give(&server, Facts::default(), Sight::default(), Job::Sent { ids: ids.iter().map(hex::encode).collect() });
                }
                self.settled(ctx, &server, settled, true).await;
            }
            Done::ToSend { server, out, sent } => {
                self.sending.remove(&server);
                self.send(ctx, &server, &out);
                if !sent.is_empty() {
                    self.give(&server, Facts::default(), Sight::default(), Job::Sent { ids: sent });
                }
            }
        }
    }

    fn written(&mut self, server: &str) {
        if let Some(n) = self.writing.get_mut(server) {
            *n = n.saturating_sub(1);
        }
    }

    async fn settled(&mut self, ctx: &Ctx<'_>, server: &str, settled: Settling, news: bool) {
        if settled.outcome.again || settled.failed {
            self.again_at.insert(server.to_owned(), Instant::now() + AGAIN_AFTER);
        }
        if news || !settled.outcome.began.is_empty() || !settled.outcome.ended.is_empty() {
            let _ = ctx.event_tx.send(NetworkEvent::RemovalLogChanged { server_id: server.to_owned() }).await;
        }
        for notice in settled.notices {
            let (kind, person, count) = match notice {
                Notice::Many { by, posts } => ("many", by, posts),
                Notice::Waiting { by, entries } => ("waiting", by, entries),
                Notice::Twice { by } => ("twice", by, 0),
                Notice::Unanswered { by, entries } => ("unanswered", by, entries),
            };
            let _ = ctx.event_tx.send(NetworkEvent::RemovalNotice { server_id: server.to_owned(), kind: kind.into(), person, count }).await;
        }
    }

    // -- Sending --

    /// Our own entries leave once we know that nobody took our right meanwhile: our copy is
    /// caught up, or nobody else is here to tell us and the ring takes them.
    fn may_send(&self, ctx: &Ctx, server: &str) -> bool {
        if !self.rooms.contains(server) {
            return false;
        }
        let others = ctx.ws_room_peers.get(server).is_some_and(|room| room.iter().any(|p| !super::resolver::same_identity(p, ctx.local_master)));
        self.caught_up.get(server).copied().unwrap_or(false) || !others
    }

    /// To every member: whole entries where all may read them, heads alone of a restricted
    /// channel, whose own group alone gets the rest.
    fn send(&self, ctx: &mut Ctx, server: &str, out: &[Outgoing]) {
        let Some(state) = ctx.server_states.get(server) else { return };
        // Of a deleted channel nobody can say any more who may see it.
        let restricted = |channel: &str| !channel.is_empty() && (state.channel_uses_subgroup(channel) || !state.channels.contains_key(channel));
        let everyone = for_everyone(out, &restricted);
        let mut hidden: BTreeSet<&str> = BTreeSet::new();
        hidden.extend(out.iter().map(|o| o.channel.as_str()).filter(|c| restricted(c)));
        self.broadcast(ctx, state, None, &everyone);
        for channel in hidden {
            let inside: Vec<WireEntry> = out.iter().filter(|o| o.channel == channel).map(|o| o.entry.clone()).collect();
            self.broadcast(ctx, state, Some(channel), &inside);
        }
    }

    /// By MLS as a topic frame only, which the ring keeps and no push buffer does; by Olm only
    /// to devices in the server's room now and THROUGH that room: an older phone rings loudly
    /// for an envelope it cannot read, and a friend's first room may be the DM room.
    fn broadcast(&self, ctx: &mut Ctx, state: &ServerState, channel: Option<&str>, entries: &[WireEntry]) {
        let server = state.server_id.as_str();
        let topic = channel.unwrap_or(REMOVALS_TOPIC);
        let group = channel.map_or_else(|| server.to_owned(), |c| crate::crypto::subgroup_id(server, c));
        let envelopes = removal_sync::envelopes(server, channel, entries);
        let leafless = super::crypto_handler::leafless_member_devices_where(ctx.mls, &group, state, ctx.ws_room_peers, ctx.local_master, |m| channel.is_none_or(|c| state.can_see_channel(m, c)));
        let here: Vec<&String> = leafless.iter().filter(|d| ctx.ws_room_peers.get(server).is_some_and(|room| room.contains(*d))).collect();
        for envelope in envelopes {
            if let Some(mls) = ctx.mls.as_mut().filter(|m| m.has_group(&group)) {
                let ring = super::ring_auth::topic(state, topic);
                if let Err(e) = super::crypto_handler::send_mls_broadcast_topic(mls, ctx.ws_cmd_tx, server, topic, &ring, channel.is_some(), &envelope, ctx.crypto_store, Some(state)) {
                    hollow_log!("[HOLLOW-REMOVAL] Entries not broadcast, members get them by the log ask: {e}");
                }
            }
            let Ok(json) = serde_json::to_string(&envelope) else { continue };
            for device in &here {
                super::olm_lane::carry_json(ctx.ws_cmd_tx, device, Some(server), json.clone(), NoSession::Drop);
            }
        }
    }

    // -- The look --

    /// Runs on the loop's short tick and returns at once between its own looks. `heard` = a
    /// round of the server state ended with somebody on this connection, `lock_n` = the
    /// relay's newest join lock.
    pub(crate) fn look(&mut self, ctx: &mut Ctx, heard: &dyn Fn(&str) -> bool, lock_n: &dyn Fn(&str) -> Option<u64>, hidden: bool) {
        let now = Instant::now();
        if self.worker.is_none() || self.is_old_build() || self.looked.is_some_and(|at| now.duration_since(at) < LOOK_EVERY) {
            return;
        }
        self.looked = Some(now);
        self.wants_round.clear();
        let Some(store) = self.store() else { return };
        for (server, device) in removal_log::take_wanted(&store) {
            self.asks.wanted_from(&server, &device);
        }
        self.note_staff(&store, ctx);
        for (server, state) in ctx.server_states {
            if state.is_deleted() {
                continue;
            }
            let Ok(log) = removal_log::log_of(&store, server) else { continue };
            let ours = state.join_lock.chain().last().map_or(0, |l| l.n);
            let heard = heard(server);
            // A joiner stood in the room before it held the server.
            if ctx.ws_room_peers.contains_key(server) {
                self.rooms.insert(server.clone());
            }
            self.caught_up.insert(server.clone(), heard && lock_n(server).is_none_or(|n| n <= ours));
            let sight = Sight::of(state, ctx.local_master);
            if self.sights.get(server).is_some_and(|old| *old != sight) {
                self.asks.access_changed(server);
            }
            self.sights.insert(server.clone(), sight.clone());

            // A backgrounded phone asks nobody: the answer would be lost with the next sleep.
            if !hidden && let Some(room) = ctx.ws_room_peers.get(server) {
                // Found here rather than at the room's listing: a parked join holds the server
                // only later.
                if !self.asks.is_connected(server) {
                    self.asks.connected(server);
                }
                let online: Vec<Peer> = room
                    .iter()
                    .filter(|d| **d != self.device && super::crypto_handler::sync_partner(Some(state), d, None))
                    .map(|d| Peer { device: d.clone(), master: super::resolver::resolve(d) })
                    .collect();
                let others = state.members.keys().filter(|m| m.as_str() != ctx.local_master).count();
                if let Some((device, ask)) = self.asks.next(server, &log, &online, others, now) {
                    super::olm_lane::carry(ctx.ws_cmd_tx, &device, Some(server), &ask, NoSession::Reach);
                }
                removal_log::set_caught_up(&store, server, self.asks.caught_up(server, others));
            }
            if log.items.is_empty() {
                continue;
            }
            let unsent = !store.removal_unsent(server).is_empty();
            if !heard && (unsent || log.items.iter().any(|i| i.settled == Settled::Hidden)) {
                self.wants_round.push(server.clone());
            }
            let facts = self.facts(state, &[], ctx.local_master);
            let writes = self.writing.get(server).is_some_and(|n| *n > 0);
            if unsent && !writes && !self.sending.contains(server) && self.may_send(ctx, server) {
                self.sending.insert(server.clone());
                self.give(server, facts.clone(), sight.clone(), Job::Unsent);
            }
            let changed = self.judged_with.get(server).is_none_or(|old| !same_people(old, &facts));
            let waits = log.judged.verdicts.values().any(|v| matches!(v, Verdict::Waits(super::removal_judge::Wait::Pace)));
            let due = self.again_at.get(server).is_some_and(|at| *at <= now);
            if changed || due {
                self.again_at.remove(server);
                self.judged_with.insert(server.clone(), facts.clone());
                self.give(server, facts.clone(), sight.clone(), Job::Settle);
            }
            if waits {
                self.again_at.entry(server.clone()).or_insert(now + AGAIN_AFTER);
            }
            if facts.caught_up && facts.may_kick.contains(ctx.local_master) {
                self.word(server, &log, facts, sight, now);
            }
        }
        let due: Vec<(String, Hash)> = self.to_add.iter().filter(|(_, at)| **at <= now).map(|(key, _)| key.clone()).collect();
        for key in due {
            self.to_add.remove(&key);
            if let Some(state) = ctx.server_states.get(&key.0) {
                self.give(&key.0, Facts::default(), Sight::of(state, ctx.local_master), Job::Added { id: key.1 });
            }
        }
    }

    /// Who was here first never asks who comes later, so a device alone at its start would stay
    /// behind for as long as it is online. What waits for it asks a round of its own.
    pub(crate) fn ask_rounds(
        crdt_resync: &mut super::crdt_resync::CrdtResync, server_states: &HashMap<String, ServerState>, ws_room_peers: &HashMap<String, HashSet<String>>,
        frame_budget: &mut super::frame_budget::FrameBudget, ws_cmd_tx: &mpsc::UnboundedSender<WsCommand>, local_master: &str, device: &str,
    ) {
        for server in std::mem::take(&mut crdt_resync.op_sync.removal.wants_round) {
            let Some(state) = server_states.get(&server) else { continue };
            let room = ws_room_peers.get(&server);
            let mut picked = crdt_resync.op_sync.witness_round(state, room, local_master, Instant::now());
            // With none but our own devices here, one of them can say what we missed.
            let alone = !room.into_iter().flatten().any(|d| state.keeps_peer(d) && !super::resolver::same_identity(d, local_master));
            let asked = &mut crdt_resync.op_sync.removal.sibling_asked;
            if alone && asked.get(&server).is_none_or(|at| at.elapsed() >= SIBLING_GAP) {
                picked.extend(room.into_iter().flatten().filter(|d| d.as_str() != device && state.keeps_peer(d)).min().cloned());
                asked.insert(server.clone(), Instant::now());
            }
            for peer in picked {
                let ask = crdt_resync.sync_ask(state, &peer, None, None);
                super::frame_budget::pace_carried(frame_budget, ws_cmd_tx, device, &peer, &ask);
            }
        }
    }

    /// Tells the store where we are staff: such a device keeps removed words past a clear.
    fn note_staff(&mut self, store: &MessageStore, ctx: &Ctx) {
        let staff: BTreeSet<&str> = ctx.server_states.iter().filter(|(_, s)| !s.is_deleted() && s.is_member(ctx.local_master) && s.has_permission(ctx.local_master, Permission::KICK_MEMBERS)).map(|(id, _)| id.as_str()).collect();
        let json = serde_json::to_string(&staff).unwrap_or_default();
        if self.staff_servers.as_ref() != Some(&json) && store.save_setting(STAFF_SERVERS, &json).is_ok() {
            self.staff_servers = Some(json);
        }
    }

    /// Once a day: what others wrote and this device applied a day ago.
    fn word(&mut self, server: &str, log: &removal_log::ServerLog, facts: Facts, sight: Sight, now: Instant) {
        let spread = || WORD_GAP + Duration::from_millis(super::roster_check::random_u64() % WORD_GAP.as_millis() as u64);
        let at = *self.word_at.entry(server.to_owned()).or_insert_with(|| now + spread());
        if at > now {
            return;
        }
        self.word_at.insert(server.to_owned(), now + spread());
        if removal_write::word_due(log, &self.device, facts.now_ms) {
            *self.writing.entry(server.to_owned()).or_default() += 1;
            self.give(server, facts, sight, Job::Write { wish: Wish::Confirm, reply: None });
        }
    }
}

/// What the whole server gets: of a restricted channel the heads alone.
fn for_everyone(out: &[Outgoing], restricted: &dyn Fn(&str) -> bool) -> Vec<WireEntry> {
    out.iter().map(|o| if restricted(&o.channel) { o.entry.head_alone() } else { o.entry.clone() }).collect()
}

/// The time alone is no news: what waits for it is looked at again by itself.
fn same_people(a: &Facts, b: &Facts) -> bool {
    Facts { now_ms: 0, ..a.clone() } == Facts { now_ms: 0, ..b.clone() }
}

// -- The worker --

fn run(store: &MessageStore, keys: &Keys, work: Work) -> Option<Done> {
    let Work { server, facts, sight, job } = work;
    let sees = |channel: &str| sight.sees(channel);
    let (master, device) = (keys.master.peer_id(), keys.device.peer_id());
    let settle = |eraser: &dyn Eraser| settling(store, &server, &facts, &master, removal_log::settle(store, &server, &facts, eraser));
    match job {
        Job::TakeIn { entries, page } => {
            let ours = Ours { master: &master, device: &device, sees: &sees };
            let taken = removal_log::take_in(store, &server, &entries, &facts, &ours)
                .inspect_err(|e| hollow_log!("[HOLLOW-REMOVAL] Entries of {server} were not stored: {e}"))
                .unwrap_or_default();
            // Before the post is hidden: its row still holds the imprint.
            let completed = taken.new.iter().filter(|id| complete(store, &server, id, &facts, &ours)).copied().collect();
            let settled = with_eraser(store, settle);
            let log = removal_log::log_of(store, &server).ok()?;
            let lacks = removal_sync::lacks_names(&log, store, &taken.new);
            Some(Done::TakenIn { page, taken, lacks, completed, settled, server })
        }
        Job::Settle => {
            let settled = with_eraser(store, settle);
            Some(Done::Settled { settled, server })
        }
        Job::Answer { device, nonce, asked } => {
            let page = removal_sync::answer(store, &server, nonce, &asked, &sight).inspect_err(|e| hollow_log!("[HOLLOW-REMOVAL] No page for {device}: {e}")).ok()?;
            Some(Done::Answer { server, device, page: Box::new(page) })
        }
        Job::Write { wish, reply } => {
            let writer = Writer { store, server: &server, facts: &facts, keys, sees: &sees };
            let written = with_eraser(store, |eraser| writer.write(&wish, eraser));
            let (written, result) = match written {
                Ok(w) => {
                    let result = Ok((w.ids.clone(), w.counts));
                    (Some(w), result)
                }
                Err(e) => (None, Err(e)),
            };
            if let Some(reply) = reply {
                let _ = reply.send(result);
            } else if let Err(e) = result {
                hollow_log!("[HOLLOW-REMOVAL] Our own entry for {server} was not written: {e}");
            }
            let written = written?;
            let log = removal_log::log_of(store, &server).unwrap_or_default();
            let channel = |id: &Hash| log.item(id).map_or(String::new(), |i| i.channel().to_owned());
            let out = written.entries.into_iter().zip(&written.ids).map(|(entry, id)| Outgoing { channel: channel(id), entry }).collect();
            let settled = settling(store, &server, &facts, &master, Ok(written.outcome));
            Some(Done::Written { out, ids: written.ids, settled, server })
        }
        Job::Unsent => unsent(store, &server, &facts, &sight, &master),
        Job::Sent { ids } => {
            let left: Vec<String> = store.removal_unsent(&server).into_iter().filter(|id| !ids.contains(id)).collect();
            let _ = store.set_removal_unsent(&server, &left);
            None
        }
        Job::Added { id } => {
            let out = outgoing(store, &server, &[hex::encode(id)], &sight);
            Some(Done::ToSend { out, sent: Vec::new(), server })
        }
    }
}

/// Our own entries nobody heard yet, unless our right or role changed since we wrote them.
fn unsent(store: &MessageStore, server: &str, facts: &Facts, sight: &Sight, master: &str) -> Option<Done> {
    let ids = store.removal_unsent(server);
    let log = removal_log::log_of(store, server).ok()?;
    // Compared as written, never by two clocks: the role's date is another device's.
    let moved = store.removal_unsent_role(server).is_some_and(|role| role != facts.own_role);
    let void = ids.iter().filter_map(|id| log.item(&removal_log::hash_of(id)?)).any(|i| facts.ranks.get(master).is_none_or(|rank| *rank < i.rank));
    if moved || void {
        hollow_log!("[HOLLOW-REMOVAL] {} entries of ours never left and our role changed since: taken back", ids.len());
        let gone = with_eraser(store, |eraser| removal_log::withdraw_unsent(store, server, facts, eraser));
        if let Err(e) = gone {
            hollow_log!("[HOLLOW-REMOVAL] {e}");
        }
        return Some(Done::ToSend { server: server.to_owned(), out: Vec::new(), sent: Vec::new() });
    }
    Some(Done::ToSend { server: server.to_owned(), out: outgoing(store, server, &ids, sight), sent: ids })
}

fn outgoing(store: &MessageStore, server: &str, ids: &[String], sight: &Sight) -> Vec<Outgoing> {
    let Ok(log) = removal_log::log_of(store, server) else { return Vec::new() };
    ids.iter()
        .filter_map(|id| {
            let row = store.removal_row(id).ok()??;
            let channel = log.item(&removal_log::hash_of(id)?)?.channel().to_owned();
            Some(Outgoing { channel, entry: removal_sync::wire_of(&row, &log, sight) })
        })
        .collect()
}

/// Adds the imprints our own copies hold to an entry that came without them. Leaving one out
/// gains its writer nothing.
fn complete(store: &MessageStore, server: &str, id: &Hash, facts: &Facts, ours: &Ours) -> bool {
    let Ok(log) = removal_log::log_of(store, server) else { return false };
    let Some(item) = log.item(id) else { return false };
    let Ok(Some(row)) = store.removal_row(&hex::encode(id)) else { return false };
    let mut posts = removal_log::posts_of(&row);
    let mut added = false;
    for (at, post) in posts.iter_mut().enumerate().filter(|(_, p)| p.im.is_none()) {
        let Some(staff) = post.ev.as_deref().and_then(removal_log::block_of) else { continue };
        if let Some(more) = removal_write::complete_from_ours(store, server, item, at, &staff) {
            *post = WirePost { ev: post.ev.take(), ..more };
            added = true;
        }
    }
    if !added {
        return false;
    }
    let mut entry = removal_sync::wire_of(&row, &log, &Sight::default());
    entry.body = row.body.as_ref().map(|b| base64::Engine::encode(&base64::engine::general_purpose::STANDARD, b));
    (entry.no_body, entry.posts) = (None, posts);
    removal_log::take_in(store, server, &[entry], facts, ours).is_ok_and(|taken| !taken.filled.is_empty())
}

fn settling(store: &MessageStore, server: &str, facts: &Facts, master: &str, outcome: Result<Outcome, String>) -> Settling {
    let failed = outcome.as_ref().is_err_and(|e| {
        hollow_log!("[HOLLOW-REMOVAL] The log of {server} is not settled: {e}");
        true
    });
    Settling { outcome: outcome.unwrap_or_default(), notices: fresh_notices(store, server, facts, master), failed }
}

/// What is not told yet today. Kept in the database, so a restart repeats nothing.
fn fresh_notices(store: &MessageStore, server: &str, facts: &Facts, master: &str) -> Vec<Notice> {
    let Ok(log) = removal_log::log_of(store, server) else { return Vec::new() };
    let rank = facts.ranks.get(master).copied().unwrap_or(0);
    if rank < ADMIN_RANK || !facts.caught_up {
        return Vec::new();
    }
    let key = format!("{TOLD}{server}");
    let mut told: HashMap<String, i64> = store.load_setting(&key).ok().flatten().and_then(|json| serde_json::from_str(&json).ok()).unwrap_or_default();
    told.retain(|_, at| *at > facts.now_ms.saturating_sub(SETTLE_MS));
    let fresh: Vec<Notice> = removal_log::notices(&log, facts, rank).into_iter().filter(|n| !told.contains_key(&n.key())).collect();
    if !fresh.is_empty() {
        told.extend(fresh.iter().map(|n| (n.key(), facts.now_ms)));
        let _ = store.save_setting(&key, &serde_json::to_string(&told).unwrap_or_default());
    }
    fresh
}

#[cfg(test)]
mod tests {
    use super::super::removal_log::tests::bench::*;
    use super::*;

    #[test]
    fn everybody_gets_the_head_of_a_restricted_channels_entry() {
        let mia = Node::new(MIA, 0);
        let m = post(&mia, ALEX, 1, &plain("a"));
        let entry = mia.remove(&[&m]).remove(0);
        let out = [Outgoing { channel: "staff".into(), entry: entry.clone() }, Outgoing { channel: "general".into(), entry: entry.clone() }, Outgoing { channel: String::new(), entry }];
        let sent = for_everyone(&out, &|c| c == "staff");
        assert_eq!(sent.iter().map(|e| (e.body.is_some(), e.posts.is_empty())).collect::<Vec<_>>(), [(false, true), (true, false), (true, false)]);
    }

    /// A server we do not hold, somebody who is no member, a digest of another length: none of
    /// them leaves anything behind here.
    #[test]
    fn a_digest_is_kept_only_from_a_member() {
        let _g = crate::node::resolver::test_lock();
        let mia = Node::new(MIA, 0);
        let mut state = ServerState::new(SERVER.into(), "Crew".into(), id(OLGA));
        state.members.insert(id(MIA), crate::crdt::server_state::MemberInfo { peer_id: id(MIA), display_name: "Mia".into() });
        let states: HashMap<String, ServerState> = [(SERVER.to_owned(), state)].into();
        let mut node = RemovalNode { db: Some((mia.store.file(), "5a".repeat(32))), ..RemovalNode::default() };
        let rl = "0123456789abcdef";
        for (server, peer, rl) in [("elsewhere", id(MIA), rl), (SERVER, id(BEN), rl), (SERVER, id(MIA), "0123")] {
            node.on_digest(&states, server, &peer, Some(rl));
            assert!(!node.asks.has_log(server, &peer), "{server} {rl}");
        }
        node.on_digest(&states, SERVER, &id(MIA), Some(rl));
        assert!(node.asks.has_log(SERVER, &id(MIA)));
    }
}
