//! What a person's devices know and decided about their support marks, and the one rule that
//! merges two words on it.
//!
//! That the shop signed a credential ([`super::support_creds`]) is a FACT: it proves itself and
//! nothing takes it back, so facts unite. Removing one, hiding them all and showing the badge
//! beside the name are CHOICES: each has a time, and the later one wins.
//!
//! Our own devices hand each other the whole state ([`Marks`]), what was removed or hidden
//! included, in `HavenMessage::SupportMarksSync`. Everybody else gets the list as it shows now:
//! the released pair (`support_creds` and its signature), and beside it the list's `cut` under
//! a signature of its own (`support_creds_at`), since the pair has no room for it. Each entry
//! says since when it is held (`CredentialEntry::at`). Of two lists the one with the later cut
//! leads, and from the other only marks YOUNGER than that cut are added ([`Shown::join`]). So a
//! device that missed a redemption cannot take the mark off a profile, and one that missed a
//! removal cannot put it back.
//!
//! 0.16.0 and older sign whatever they hold for whichever edit they hold, and say no time.
//! Their list ranks below every dated one, and among themselves by the profile's stamp
//! ([`undated`]), so a person with nothing but old apps still changes their marks.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use super::support_creds::{self, CredentialEntry, T_ITEM, T_SUPPORTER, T_TWITCH_OWNER};
use super::types::ChosenAt;
use crate::identity::native_identity::NativeKeypair;
use crate::storage::MessageStore;

/// Domain of the signature over a list's cut.
const AT_DOMAIN: &str = "hollow-support-creds-at1";

/// Times here are in ticks, so that a step past another time stays inside its millisecond: a
/// cut later than the profile it rides is refused.
const TICKS: i64 = 1_000;
/// The latest millisecond a time may name; keeps every sum below inside an `i64`.
const MAX_MS: i64 = 1 << 48;
/// Before every time there is, and the cut of a list nobody ever shortened.
const NEVER: i64 = -(1 << 60);
/// The least a choice made on a dated device counts for: past all an older app can say, and
/// before every mark redeemed on a dated one.
const CHOSEN: i64 = 1;
const DAY_MS: i64 = 86_400_000;

/// [`undated`] of a row's own stamp, for the migration that first ranks the rows a 0.16.0 app
/// wrote.
pub(crate) const UNDATED_SQL: &str = "-1152921504606846976 + MIN(MAX(updated_at, 0), 281474976710656) * 1000";

/// `app_settings` key of our own [`Marks`], as JSON.
pub(crate) const STATE_SETTING: &str = "support_marks";
/// The largest state read from a device of ours, measured before it is parsed.
const MAX_STATE_BYTES: usize = 512 * 1024;
/// The most marks a state keeps, the removed among them.
const MAX_MARKS: usize = 256;

// What 0.16.0 and older kept instead, read once by `from_an_older_version`.
/// Whether the badge sits next to the name; only an explicit "0" is off.
const OLD_BADGE_SETTING: &str = "support_badge";
/// "1" while that device held the marks back.
const OLD_HIDDEN_SETTING: &str = "support_hidden";
/// The list it published before it hid.
const OLD_SHELF_SETTING: &str = "support_creds_shelf";
/// A JSON array of the items removed on it.
const OLD_REMOVED_SETTING: &str = "support_creds_removed";

/// The time of something an app that gives none said in the profile stamped `stamp_ms`.
fn undated(stamp_ms: i64) -> i64 {
    NEVER + stamp_ms.clamp(0, MAX_MS) * TICKS
}

fn dated(ms: i64) -> i64 {
    ms.clamp(0, MAX_MS) * TICKS
}

/// The latest time a profile stamped `stamp_ms` may speak of.
fn last_tick(stamp_ms: i64) -> i64 {
    dated(stamp_ms) + TICKS - 1
}

fn day_of(ms: i64) -> i64 {
    ms - ms.rem_euclid(DAY_MS)
}

fn sane(at: i64) -> i64 {
    at.clamp(NEVER, last_tick(MAX_MS))
}

fn never() -> i64 {
    NEVER
}

/// A switch of the holder's and when it was last turned.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct Switch {
    #[serde(default)]
    on: bool,
    #[serde(default = "never")]
    at: i64,
}

impl Default for Switch {
    fn default() -> Self {
        Self { on: false, at: NEVER }
    }
}

impl Switch {
    /// The one turned later; of two at one time the one that shows less.
    fn join(self, other: Self) -> Self {
        if (other.at, other.on) > (self.at, self.on) { other } else { self }
    }

    fn turn(&mut self, on: bool, now_ms: i64) {
        *self = Self { on, at: dated(now_ms).max(self.at.saturating_add(1)) };
    }
}

/// One mark as our devices know it.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
struct Mark {
    /// Since when it is held, or gone.
    #[serde(default = "never")]
    at: i64,
    #[serde(default)]
    gone: bool,
    #[serde(default)]
    t: u8,
    /// `None` once its holder removed it. A mark an older app merely left out of its list is
    /// `gone` with the entry kept: such an app may never have heard of it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    entry: Option<CredentialEntry>,
}

impl Mark {
    /// The entry as the shop signed it: its time and its badge are this state's to say.
    fn held(entry: CredentialEntry, at: i64) -> Self {
        Self { at, gone: false, t: entry.t, entry: Some(CredentialEntry { at: 0, badge: false, ..entry }) }
    }

    fn removed(&self) -> bool {
        self.gone && self.entry.is_none()
    }

    /// The order two words on one item are taken in. At one time a removal stands, but of two
    /// old apps the one that lists the mark is believed.
    fn rank(&self) -> (i64, bool, &str) {
        (self.at, self.gone == (self.at >= 0), self.entry.as_ref().map_or("", |e| e.sig.as_str()))
    }

    /// Whether "Hide my supporter badges" covers it: a verified Twitch account is another
    /// claim on the same field, with a control of its own.
    fn hideable(&self) -> bool {
        matches!(self.t, T_ITEM | T_SUPPORTER)
    }
}

/// Everything this identity's devices know about its marks.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct Marks {
    /// By item.
    #[serde(default)]
    marks: BTreeMap<String, Mark>,
    #[serde(default)]
    hidden: Switch,
    /// No badge beside the name. Kept as the "off", so an untouched one is the default.
    #[serde(default)]
    bare: Switch,
    /// The cut of the list we publish: later than every mark left out of it.
    #[serde(default = "never")]
    cut: i64,
}

impl Default for Marks {
    fn default() -> Self {
        Self { marks: BTreeMap::new(), hidden: Switch::default(), bare: Switch::default(), cut: NEVER }
    }
}

impl Marks {
    /// Whether this device ever heard of a mark or decided about them. One that did not says
    /// nothing, and receivers keep what they hold.
    fn heard(&self) -> bool {
        !self.marks.is_empty() || self.cut > NEVER
    }

    pub(crate) fn hidden(&self) -> bool {
        self.hidden.on
    }

    pub(crate) fn badge(&self) -> bool {
        !self.bare.on
    }

    /// Every credential held, newest first, one an older app left out included.
    pub(crate) fn held(&self) -> Vec<&CredentialEntry> {
        let mut out: Vec<(&i64, &CredentialEntry)> = self.marks.values().filter_map(|m| Some((&m.at, m.entry.as_ref()?))).collect();
        out.sort_by(|a, b| b.0.cmp(a.0).then_with(|| a.1.item.cmp(&b.1.item)));
        out.into_iter().map(|(_, e)| e).collect()
    }

    pub(crate) fn holds(&self, item: &str) -> bool {
        self.marks.get(item).is_some_and(|m| m.entry.is_some())
    }

    /// The shop just signed `entry` for us.
    ///
    /// Dated by the DAY: the shop logs when a code was spent, and the exact time, kept on the
    /// profile for good, would tell it which identity it had signed blindly for. Well past the
    /// cut, or the next removal on a device that missed this would take it along.
    pub(crate) fn redeem(&mut self, entry: CredentialEntry, now_ms: i64) {
        let before = self.marks.get(&entry.item).map_or(NEVER, |m| m.at);
        let at = dated(day_of(now_ms)).max(before.saturating_add(1)).max(self.cut.saturating_add(TICKS));
        self.marks.insert(entry.item.clone(), Mark::held(entry, at));
        self.settle();
    }

    /// Remove `item` for good. The cut reaches this mark and no further: a mark another
    /// device redeemed meanwhile is not ours to drop.
    pub(crate) fn remove(&mut self, item: &str, now_ms: i64) {
        let Some(mark) = self.marks.get_mut(item).filter(|m| !m.removed()) else { return };
        self.cut = self.cut.saturating_add(1).max(CHOSEN).max(mark.at);
        *mark = Mark { at: dated(now_ms).max(mark.at.saturating_add(1)), gone: true, t: mark.t, entry: None };
        self.settle();
    }

    /// Remove every verified Twitch account but `keep`: the profile shows one.
    pub(crate) fn remove_other_twitch(&mut self, keep: Option<&str>, now_ms: i64) {
        let others: Vec<String> = self
            .marks
            .iter()
            .filter(|(item, m)| m.t == T_TWITCH_OWNER && Some(item.as_str()) != keep)
            .map(|(item, _)| item.clone())
            .collect();
        for item in others {
            self.remove(&item, now_ms);
        }
    }

    /// Hide every shop mark, or show them all again, those an older app left out too.
    pub(crate) fn hide(&mut self, on: bool, now_ms: i64) {
        if on == self.hidden.on && (on || !self.marks.values().any(|m| m.gone && m.entry.is_some())) {
            return;
        }
        self.hidden.turn(on, now_ms);
        if on {
            // Hiding speaks of every mark there is, one this device never heard of included.
            self.cut = self.cut.saturating_add(1).max(self.hidden.at);
        } else {
            for m in self.marks.values_mut().filter(|m| m.gone && m.entry.is_some()) {
                (m.gone, m.at) = (false, self.hidden.at);
            }
        }
        self.settle();
    }

    /// Show the badge beside the name, or not. Every mark we list moves by a tick and the cut
    /// stays, so this takes nobody's unseen mark down.
    pub(crate) fn set_badge(&mut self, show: bool, now_ms: i64) {
        if show == self.badge() {
            return;
        }
        self.bare.turn(!show, now_ms);
        for m in self.marks.values_mut().filter(|m| !m.gone) {
            m.at = sane(m.at.saturating_add(1)).max(CHOSEN);
        }
        self.settle();
    }

    /// Whether to renew the verified Twitch account `user_id` with nobody asking: never one
    /// its holder removed or changed for another on any device.
    pub(crate) fn may_renew_twitch(&self, user_id: &str) -> bool {
        match self.held().into_iter().find(|e| e.t == T_TWITCH_OWNER) {
            Some(shown) => shown.parts.first().is_some_and(|id| id == user_id),
            None => !self.marks.values().any(|m| m.t == T_TWITCH_OWNER),
        }
    }

    /// Hold what must always be so: bounded, and the cut past every mark the list leaves out.
    fn settle(&mut self) {
        while self.marks.len() > MAX_MARKS {
            // Removals first, the oldest first.
            let Some(item) = self.marks.iter().min_by_key(|(_, m)| (!m.removed(), m.at)).map(|(i, _)| i.clone()) else { break };
            self.marks.remove(&item);
        }
        if self.hidden.on {
            let newest = self.marks.values().filter(|m| m.hideable() && !m.removed()).map(|m| m.at).max();
            self.cut = self.cut.max(newest.unwrap_or(NEVER));
        }
        self.cut = sane(self.cut);
    }

    fn same_choices(&self, other: &Self) -> bool {
        let gone = |s: &Self| s.marks.iter().filter(|(_, m)| m.gone).map(|(i, m)| (i.clone(), m.at)).collect::<Vec<_>>();
        self.hidden == other.hidden && self.bare == other.bare && gone(self) == gone(other)
    }

    /// What both know, the same whoever joins whom.
    ///
    /// Two states can carry one cut for different choices. Their union takes a later one than
    /// either, or a receiver that holds one list would never let go of what only the other
    /// choice took off.
    fn join(&self, other: &Self) -> Self {
        let mut out = Self {
            marks: self.marks.clone(),
            hidden: self.hidden.join(other.hidden),
            bare: self.bare.join(other.bare),
            cut: self.cut.max(other.cut),
        };
        let mut taken_off = NEVER;
        for (item, theirs) in &other.marks {
            let Some(ours) = out.marks.get(item) else {
                out.marks.insert(item.clone(), theirs.clone());
                continue;
            };
            let (won, lost) = if theirs.rank() > ours.rank() { (theirs, ours) } else { (ours, theirs) };
            if won.gone && !lost.gone {
                taken_off = taken_off.max(lost.at);
            }
            let mut won = won.clone();
            if won.t == 0 {
                won.t = lost.t;
            }
            out.marks.insert(item.clone(), won);
        }
        let outgrown = |s: &Self| s.cut == out.cut && !s.same_choices(&out);
        if outgrown(self) || outgrown(other) {
            out.cut = out.cut.saturating_add(1);
        }
        out.cut = out.cut.max(taken_off);
        out.settle();
        out
    }

    fn hear_mark(&mut self, item: String, word: Mark) {
        if self.marks.get(&item).is_none_or(|ours| word.rank() > ours.rank()) {
            self.marks.insert(item, word);
        }
    }

    /// The list an older app of ours signed for the profile stamped `stamp_ms`: a word on the
    /// marks nobody dated, and news of any it redeemed itself.
    fn hear_undated(&mut self, listed: Vec<CredentialEntry>, stamp_ms: i64) {
        if listed.is_empty() && !self.heard() {
            return;
        }
        let at = undated(stamp_ms);
        for (item, m) in &mut self.marks {
            if !m.gone && m.at < at && !listed.iter().any(|e| e.item == *item) {
                (m.gone, m.at) = (true, at);
            }
        }
        for entry in listed {
            self.hear_mark(entry.item.clone(), Mark::held(entry, at));
        }
        self.cut = self.cut.max(at);
        self.settle();
    }

    /// The list as it shows now, not yet verified: newest first, which decides who is left out
    /// past the cap, so every device and every receiver leaves out the same ones.
    fn listed(&self) -> Vec<CredentialEntry> {
        let mut out: Vec<CredentialEntry> = self
            .marks
            .values()
            .filter(|m| !m.gone && !(self.hidden.on && m.hideable()))
            .filter_map(|m| Some(CredentialEntry { at: m.at, badge: self.badge(), ..m.entry.clone()? }))
            .collect();
        newest_first(&mut out);
        out
    }

    fn published(&self, master: &str) -> String {
        let kept = support_creds::keep_verified(self.listed(), master, &support_creds::root_verifying_key());
        support_creds::encode_entries(&kept)
    }

    /// What a receiver can tell apart, so a state that only learned more stays quiet.
    fn face(&self) -> (Vec<(String, String, bool)>, i64) {
        (face_of(&self.listed()), self.cut.max(0))
    }

    /// Whether any of it has a time, and so outranks what an older app says.
    fn has_dates(&self) -> bool {
        self.cut >= 0 || self.hidden.at >= 0 || self.bare.at >= 0 || self.marks.values().any(|m| m.at >= 0)
    }
}

fn newest_first(entries: &mut [CredentialEntry]) {
    entries.sort_by(|a, b| b.at.cmp(&a.at).then_with(|| a.item.cmp(&b.item)));
}

fn face_of(entries: &[CredentialEntry]) -> Vec<(String, String, bool)> {
    let mut face: Vec<_> = entries.iter().map(|e| (e.item.clone(), e.sig.clone(), e.badge)).collect();
    face.sort();
    face
}

/// Whether the shop signed `entry` for `master`, in its window or out of it: a Twitch window
/// that closed is judged where the mark is shown, not where it is remembered.
fn genuine(entry: &CredentialEntry, master: &str) -> bool {
    support_creds::verify_entry_at(entry, master, &support_creds::root_verifying_key(), entry.period).is_ok()
}

// ── Our own state on disk ─────────────────────────────────────────────

/// What this device knows. A state is built from what 0.16.0 kept until one is saved.
pub(crate) fn load(ms: &MessageStore, master: &str) -> Marks {
    let saved = ms.load_setting(STATE_SETTING).ok().flatten().and_then(|raw| serde_json::from_str::<Marks>(&raw).ok());
    let mut state = saved.unwrap_or_else(|| from_an_older_version(ms, master));
    // What this device redeemed stands in its own table too, whatever became of the state.
    for (item, json, _, _, _, redeemed_at) in ms.list_own_support_creds().unwrap_or_default() {
        if let Some(entry) = serde_json::from_str::<CredentialEntry>(&json).ok().filter(|e| e.item == item) {
            state.hear_mark(item, Mark::held(entry, dated(day_of(redeemed_at))));
        }
    }
    state.settle();
    state
}

/// Whether the marks are hidden and whether the badge shows, for a caller that runs before
/// the node has told us who we are.
pub(crate) fn switches(ms: &MessageStore) -> (bool, bool) {
    let setting = |key: &str| ms.load_setting(key).ok().flatten();
    match setting(STATE_SETTING).and_then(|raw| serde_json::from_str::<Marks>(&raw).ok()) {
        Some(state) => (state.hidden(), state.badge()),
        None => (setting(OLD_HIDDEN_SETTING).as_deref() == Some("1"), setting(OLD_BADGE_SETTING).as_deref() != Some("0")),
    }
}

/// The state a 0.16.0 database amounts to. Its choices have no time of their own; they were
/// made no later than the profile the row holds.
fn from_an_older_version(ms: &MessageStore, master: &str) -> Marks {
    let setting = |key: &str| ms.load_setting(key).ok().flatten().unwrap_or_default();
    let (row, stamp) = ms
        .load_profile_light(master)
        .ok()
        .flatten()
        .map(|p| (support_creds::parse_stored(&p.support_creds), p.updated_at))
        .unwrap_or_default();
    let (hidden, badge) = switches(ms);
    let then = dated(stamp).max(1);
    let mut state = Marks::default();
    let shelf = if hidden { support_creds::parse_stored(&setting(OLD_SHELF_SETTING)) } else { Vec::new() };
    for entry in row.iter().chain(&shelf).filter(|e| genuine(e, master)) {
        let at = if entry.at == 0 { undated(stamp) } else { sane(entry.at) };
        state.hear_mark(entry.item.clone(), Mark::held(entry.clone(), at));
        state.cut = undated(stamp);
    }
    // One the row shows again was brought back by another device, and removing is final: it
    // stays as its holder sees it today.
    for item in serde_json::from_str::<Vec<String>>(&setting(OLD_REMOVED_SETTING)).unwrap_or_default() {
        if crate::crdt::valid_emote_hash(&item) && !row.iter().any(|e| e.item == item) {
            state.marks.insert(item, Mark { at: then, gone: true, ..Default::default() });
        }
    }
    if hidden {
        state.hidden = Switch { on: true, at: then };
        state.cut = state.cut.max(then);
    }
    if !badge && !row.iter().any(|e| e.badge) {
        state.bare = Switch { on: true, at: then };
    }
    state
}

/// Change our state and write the list it makes onto our own profile row, as one write: the
/// app and the node both do. Returns what `change` returned and whether the list looks
/// different to others.
pub(crate) fn edit<T>(ms: &MessageStore, master: &str, change: impl FnOnce(&mut Marks) -> T) -> Result<(T, bool), String> {
    ms.in_one_write(|| {
        let mut state = load(ms, master);
        let before = state.face();
        let out = change(&mut state);
        if state.heard() {
            ms.save_setting(STATE_SETTING, &serde_json::to_string(&state).map_err(|e| e.to_string())?)?;
            if ms.profile_stamp_sig(master).is_none() {
                ms.save_profile(master, "", "", "", 0, None, None, "", None, None, None, None, None, None, None)?;
            }
        }
        ms.set_support_creds(master, &state.published(master), state.heard().then_some(state.cut))?;
        Ok((out, state.face() != before))
    })
}

/// Bring our own row in line with what this device knows, before the node says anything.
pub(crate) fn settle_own_row(ms: &MessageStore, master: &str) {
    if let Err(e) = edit(ms, master, |_| ()) {
        hollow_log!("[HOLLOW-PROFILE] Could not read our support marks: {e}");
    }
}

/// Keep the entries of a list our own app asks to publish that this device never heard of.
pub(crate) fn take_new(ms: &MessageStore, master: &str, list: &str, now_ms: i64) {
    let new: Vec<CredentialEntry> = support_creds::parse_stored(list).into_iter().filter(|e| genuine(e, master)).collect();
    let _ = edit(ms, master, |state| {
        for entry in new {
            if !state.marks.contains_key(&entry.item) {
                state.redeem(entry, now_ms);
            }
        }
    });
}

// ── The field everybody gets ──────────────────────────────────────────

/// The field of a profile as it arrived, nothing of it checked.
#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct Received<'a> {
    pub value: Option<&'a str>,
    pub sig: Option<&'a str>,
    pub cut: Option<&'a ChosenAt>,
}

/// The field of a profile we send: list, signature, cut.
pub(crate) type Sent = (Option<String>, Option<String>, Option<Box<ChosenAt>>);

/// The words the cut's signature covers. The list is among them, or a cut could be moved onto
/// another list signed for the same profile; `cut` is a number, so its first `:` ends it.
fn cut_words(cut: i64, list: &str) -> String {
    format!("{cut}:{list}")
}

/// OUR field as our row holds it, for the profile signed `profile_sig`; nothing at all while
/// this device never heard of a mark.
pub(crate) fn own_field(
    kp: &NativeKeypair,
    master: &str,
    updated_at: i64,
    profile_sig: Option<&str>,
    (list, cut): (&str, Option<i64>),
) -> Sent {
    let (Some(cut), Some(profile_sig)) = (cut, profile_sig) else {
        return (None, None, None);
    };
    let cut = cut.min(last_tick(updated_at));
    let sig = super::signed_field::sign(AT_DOMAIN, kp, master, updated_at, profile_sig, &cut_words(cut, list));
    (
        Some(list.to_string()),
        super::crypto_handler::sign_support_creds(kp, master, updated_at, Some(list)),
        Some(Box::new(ChosenAt { at: cut, sig })),
    )
}

/// The marks a receiver shows for somebody: verified entries, and the cut of the list that
/// leads.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Shown {
    entries: Vec<CredentialEntry>,
    cut: i64,
}

impl Shown {
    fn stored(list: &str, cut: Option<i64>) -> Self {
        let cut = cut.unwrap_or(NEVER);
        let mut entries = support_creds::parse_stored(list);
        for e in entries.iter_mut().filter(|e| e.at == 0) {
            e.at = cut.min(-1); // from a row 0.16.0 wrote
        }
        Self { entries, cut }
    }

    /// This one after `heard` arrived. The later cut leads; the other adds only marks younger
    /// than it, which whoever set that cut may not have known.
    fn join(self, heard: Self) -> Self {
        let tied = self.cut == heard.cut;
        let (lead, other) = if self.cut > heard.cut { (self, heard) } else { (heard, self) };
        let mut entries = lead.entries;
        for e in other.entries.into_iter().filter(|e| tied || e.at > lead.cut) {
            match entries.iter_mut().find(|held| held.item == e.item) {
                None => entries.push(e),
                Some(held) if held.at < e.at => *held = e,
                Some(_) => {}
            }
        }
        newest_first(&mut entries);
        Self { entries: support_creds::within_caps(entries), cut: lead.cut }
    }
}

/// The ONE ingest gate of a received `support_creds` (wiki `security_write_gates.md`).
/// `profile_sig` and `profile_pk` are what the profile itself verified under.
///
/// `None` = PRESERVE, which every refusal is: absent, past the size limit, no valid signature
/// of the master over exactly this list (`""` included, or a strip in flight would be a
/// clear), or a cut that is unsigned or later than its profile. The entries that are not the
/// shop's word about THIS master are left out.
fn gated(master: &str, updated_at: i64, profile_sig: &str, profile_pk: &str, field: Received<'_>) -> Option<Shown> {
    let list = field.value?;
    if list.len() > support_creds::MAX_CREDS_JSON_BYTES {
        return refused(master, "it is too long");
    }
    if !super::crypto_handler::verify_support_creds_sig(master, updated_at, list, field.sig, Some(profile_pk)) {
        return refused(master, "no valid signature over it");
    }
    let latest = last_tick(updated_at);
    if let Some(c) = field.cut
        && (c.at > latest || c.at < NEVER
            || !super::signed_field::verify(
                AT_DOMAIN, master, updated_at, profile_sig, &cut_words(c.at, list), Some(&c.sig), Some(profile_pk),
            ))
    {
        return refused(master, "no valid signature over its cut");
    }
    let mut entries = support_creds::read_incoming(list, master)?;
    for e in &mut entries {
        e.at = if field.cut.is_some() { e.at.clamp(NEVER, latest) } else { undated(updated_at) };
    }
    Some(Shown { entries, cut: field.cut.map_or(undated(updated_at), |c| c.at) })
}

/// One log line per master, so a reconnect storm cannot flood the log.
fn refused(master: &str, why: &str) -> Option<Shown> {
    static SEEN: std::sync::OnceLock<std::sync::Mutex<std::collections::HashSet<String>>> = std::sync::OnceLock::new();
    if let Ok(mut seen) = SEEN.get_or_init(Default::default).lock()
        && seen.insert(master.to_string())
    {
        hollow_log!("[HOLLOW-SECURITY] REFUSED the support marks of {master}: {why}; keeping what we stored");
    }
    None
}

/// Take a received field onto `master`'s row. It is ordered by its own cut, never by the
/// profile it came with, so copies may arrive in any order.
pub(crate) fn hear(ms: &MessageStore, master: &str, updated_at: i64, profile_sig: &str, profile_pk: &str, field: Received<'_>) {
    let Some(heard) = gated(master, updated_at, profile_sig, profile_pk, field) else { return };
    let _ = ms.in_one_write(|| {
        let Some((list, cut)) = ms.support_creds_row(master)? else { return Ok(()) };
        let held = Shown::stored(&list, cut);
        let next = held.join(heard);
        let next_list = support_creds::encode_entries(&next.entries);
        if (next_list.as_str(), Some(next.cut)) != (list.as_str(), cut) {
            ms.set_support_creds(master, &next_list, Some(next.cut))?;
        }
        Ok(())
    });
}

// ── Our own devices ───────────────────────────────────────────────────

/// What came of a word from another device of ours.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct Heard {
    /// Our list looks different to others now.
    pub changed: bool,
    /// That device showed something else and should hear ours.
    pub missed: bool,
}

/// Our own profile came from another device of ours. An updated one tells us all it knows in
/// a message of its own, so only an older app's list is read here.
pub(crate) fn own_list_arrived(ms: &MessageStore, master: &str, sent: &super::profile_background::FromSibling<'_>) -> Heard {
    // Our row is written from our state alone: the gate for everybody's rows ran on it too.
    let field = if sent.marks.cut.is_none() { sent.marks } else { Received::default() };
    let list = gated(master, sent.updated_at, sent.profile_sig, sent.profile_pk, field);
    let theirs = list.as_ref().map(|l| face_of(&l.entries));
    let taken = edit(ms, master, |state| {
        if let Some(l) = list {
            state.hear_undated(l.entries, sent.updated_at);
        }
        state.has_dates()
    });
    let Ok((has_dates, changed)) = taken else { return Heard::default() };
    let ours = ms.support_creds_row(master).ok().flatten().map(|(l, _)| face_of(&support_creds::parse_stored(&l)));
    Heard { changed, missed: has_dates && theirs.is_some() && theirs != ours }
}

/// Our state for another device of ours, `None` while there is nothing to tell.
fn to_tell(db_path: &str, db_passphrase: &str, master: &str, answer: bool) -> Option<super::types::HavenMessage> {
    let ms = MessageStore::lease(db_path, db_passphrase).ok()?;
    let state = load(&ms, master);
    if !state.heard() {
        return None;
    }
    Some(super::types::HavenMessage::SupportMarksSync { state: serde_json::to_string(&state).ok()?, answer })
}

/// Tell one sibling, through our inbox so that an away one hears it on return.
pub(crate) fn share_with_sibling(
    ws_cmd_tx: &super::types::WsCmdTx,
    sibling: &str,
    local_master: &str,
    answer: bool,
    db_path: &str,
    db_passphrase: &str,
) {
    if let Some(msg) = to_tell(db_path, db_passphrase, local_master, answer) {
        let own_inbox = format!("inbox:{local_master}");
        super::olm_lane::carry(ws_cmd_tx, sibling, Some(&own_inbox), &msg, super::olm_lane::NoSession::Queue);
    }
}

/// Tell every other device of ours what was just decided here.
pub(crate) fn share_with_own_devices(
    ws_cmd_tx: &super::types::WsCmdTx,
    ws_room_peers: &super::types::WsRoomPeers,
    local_master: &str,
    local_device: &str,
    db_path: &str,
    db_passphrase: &str,
) {
    if let Some(msg) = to_tell(db_path, db_passphrase, local_master, false) {
        super::olm_lane::carry_to_every_own_device(ws_cmd_tx, ws_room_peers, local_master, local_device, &msg);
    }
}

/// A state from another device of ours, parsed and cleared of what the shop never signed.
fn read_state(raw: &str, master: &str, known: &Marks) -> Option<Marks> {
    if raw.len() > MAX_STATE_BYTES {
        return None;
    }
    let mut state: Marks = serde_json::from_str(raw).ok()?;
    state.marks.retain(|item, m| {
        let Some(entry) = &mut m.entry else { return m.gone && crate::crdt::valid_emote_hash(item) };
        (entry.at, entry.badge) = (0, false);
        let held = known.marks.get(item).and_then(|k| k.entry.as_ref());
        entry.item == *item && (held == Some(entry) || genuine(entry, master))
    });
    for m in state.marks.values_mut() {
        m.at = sane(m.at);
        m.t = m.entry.as_ref().map_or(m.t, |e| e.t);
    }
    state.hidden.at = sane(state.hidden.at);
    state.bare.at = sane(state.bare.at);
    state.settle();
    Some(state)
}

/// Take a `SupportMarksSync`, from a counted device of ours alone: it says what is removed
/// and hidden. `None` when it was refused.
pub(crate) fn take_from_sibling(sender: &str, local_master: &str, raw: &str, db_path: &str, db_passphrase: &str) -> Option<Heard> {
    if !super::resolver::is_own_unrevoked_device(sender, local_master) {
        hollow_log!("[HOLLOW-SECURITY] Dropped the support marks {sender} sent: not a device of ours");
        return None;
    }
    let ms = MessageStore::lease(db_path, db_passphrase).ok()?;
    let theirs = read_state(raw, local_master, &load(&ms, local_master))?;
    let (missed, changed) = edit(&ms, local_master, |state| {
        *state = state.join(&theirs);
        *state != theirs
    })
    .ok()?;
    Some(Heard { changed, missed })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::node::support_creds::{encode_entries, parse_stored, testing};
    use base64::Engine;

    /// One profile of a person, and another they could have signed at the same stamp.
    const PS: &str = "cHJvZmlsZS1h";
    const PS2: &str = "cHJvZmlsZS1i";
    const DAY: i64 = DAY_MS;
    /// A day all the times below are near.
    const D: i64 = 20_000 * DAY_MS;

    fn hash(b: u8) -> String {
        hex::encode([b; 32])
    }

    /// An entry no shop signed, for the rules that never look at its signature.
    fn entry(b: u8) -> CredentialEntry {
        CredentialEntry { t: T_ITEM, item: hash(b), sig: format!("sig-{b}"), ..Default::default() }
    }

    fn account(b: u8, user: &str) -> CredentialEntry {
        CredentialEntry { t: T_TWITCH_OWNER, parts: vec![user.into(), "login".into()], ..entry(b) }
    }

    /// What a receiver takes from `m`, its signatures aside.
    fn says(m: &Marks) -> Shown {
        Shown { entries: support_creds::within_caps(m.listed()), cut: m.cut }
    }

    fn old_says(marks: &[CredentialEntry], stamp: i64) -> Shown {
        let at = undated(stamp);
        Shown { entries: marks.iter().map(|e| CredentialEntry { at, ..e.clone() }).collect(), cut: at }
    }

    fn nothing() -> Shown {
        Shown::stored("", None)
    }

    fn items(s: &Shown) -> Vec<String> {
        let mut out: Vec<String> = s.entries.iter().map(|e| e.item.clone()).collect();
        out.sort();
        out
    }

    fn of(bs: &[u8]) -> Vec<String> {
        bs.iter().map(|b| hash(*b)).collect()
    }

    /// Every order of `words` heard by somebody who knew nothing ends in the same list.
    fn in_every_order(words: &[Shown]) -> Shown {
        fn orders(n: usize) -> Vec<Vec<usize>> {
            if n == 0 {
                return vec![vec![]];
            }
            orders(n - 1).iter().flat_map(|o| (0..n).map(move |i| [&o[..i], &[n - 1], &o[i..]].concat())).collect()
        }
        let mut ends = orders(words.len()).into_iter().map(|o| o.into_iter().fold(nothing(), |held, i| held.join(words[i].clone())));
        let first = ends.next().unwrap();
        for end in ends {
            assert_eq!((items(&end), end.cut), (items(&first), first.cut), "the order mattered");
        }
        first
    }

    #[test]
    fn sup_marks_a_list_that_missed_a_choice_undoes_it_in_no_order() {
        let mut old = Marks::default();
        old.redeem(entry(1), D);
        let missed = says(&old);
        let after = |change: &dyn Fn(&mut Marks)| {
            let mut m = old.clone();
            change(&mut m);
            in_every_order(&[missed.clone(), says(&m), missed.clone()])
        };
        assert_eq!(items(&after(&|m| m.redeem(entry(2), D + DAY))), of(&[1, 2]), "redeemed");
        assert_eq!(items(&after(&|m| m.remove(&hash(1), D + DAY))), of(&[]), "removed");
        assert_eq!(items(&after(&|m| m.hide(true, D + DAY))), of(&[]), "hidden");
        let bare = after(&|m| m.set_badge(false, D + DAY));
        assert!(items(&bare) == of(&[1]) && !bare.entries[0].badge, "{bare:?}");

        // Shown again, and redeemed again: the later word, over the empty list too.
        let mut back = old.clone();
        back.hide(true, D + DAY);
        let hidden = says(&back);
        back.hide(false, D + 2 * DAY);
        assert_eq!(items(&in_every_order(&[missed.clone(), hidden, says(&back)])), of(&[1]));
        let mut again = old.clone();
        again.remove(&hash(1), D + DAY);
        let removed = says(&again);
        again.redeem(CredentialEntry { sig: "second".into(), ..entry(1) }, D + DAY);
        let end = in_every_order(&[missed, removed, says(&again)]);
        assert_eq!((items(&end), end.entries[0].sig.as_str()), (of(&[1]), "second"), "redeemed a second time, on the day it was removed");
    }

    /// A device decides about the marks it knows: one it never heard of stays, unless it hides
    /// them all.
    #[test]
    fn sup_marks_a_choice_spares_a_mark_its_device_never_heard_of() {
        let mut pc = Marks::default();
        pc.redeem(entry(1), D);
        let mut phone = pc.clone();
        phone.redeem(entry(2), D + 3 * DAY);
        let cases: [(&str, &dyn Fn(&mut Marks), &[u8]); 5] = [
            ("redeem", &|m| m.redeem(entry(3), D + 5 * DAY), &[1, 2, 3]),
            ("remove", &|m| m.remove(&hash(1), D + 5 * DAY), &[2]),
            ("badge", &|m| m.set_badge(false, D + 5 * DAY), &[1, 2]),
            ("account", &|m| m.remove_other_twitch(None, D + 5 * DAY), &[1, 2]),
            ("hide", &|m| m.hide(true, D + 5 * DAY), &[]),
        ];
        for (what, change, want) in cases {
            let mut pc = pc.clone();
            change(&mut pc);
            assert_eq!(items(&in_every_order(&[says(&pc), says(&phone)])), of(want), "{what}, before they met");
            let met = pc.join(&phone);
            assert_eq!(met, phone.join(&pc), "{what}: whoever joins whom");
            assert_eq!(items(&in_every_order(&[says(&pc), says(&phone), says(&met)])), of(want), "{what}, after");
            assert_eq!((met.join(&pc), met.join(&phone)), (met.clone(), met.clone()), "{what}: nothing left to tell");
        }
    }

    /// Two devices turn the switch at one cut, or remove different marks: once they have met,
    /// a friend who held either list lets go of what the other took off.
    #[test]
    fn sup_marks_two_choices_under_one_cut_both_land() {
        let mut both = Marks::default();
        both.redeem(entry(1), D);
        both.redeem(entry(2), D);
        let (mut a, mut b) = (both.clone(), both.clone());
        a.remove(&hash(1), D + DAY);
        b.remove(&hash(2), D + DAY);
        assert_eq!(a.cut, b.cut, "precondition");
        let met = a.join(&b);
        assert_eq!(items(&in_every_order(&[says(&a), says(&b), says(&met)])), of(&[]), "{met:?}");
        // The later switch counts, and of two at one time the one that shows less.
        let (mut a, mut b) = (both.clone(), both.clone());
        a.hide(true, D + DAY);
        b.hide(true, D + DAY);
        b.hide(false, D + DAY);
        assert!(!a.join(&b).hidden() && !b.join(&a).hidden());
        let (on, off) = (Switch { on: true, at: 5 }, Switch { on: false, at: 5 });
        assert!(on.join(off).on && off.join(on).on);
    }

    /// Redeemed on the day the marks were hidden and shown again: a removal on a device that
    /// missed it takes only its own mark.
    #[test]
    fn sup_marks_a_mark_redeemed_after_that_days_choice_is_spared_too() {
        let mut pc = Marks::default();
        pc.redeem(entry(1), D);
        pc.hide(true, D + 5_000);
        pc.hide(false, D + 6_000);
        let mut phone = pc.clone();
        pc.redeem(entry(2), D + 7_000);
        phone.remove(&hash(1), D + 8_000);
        assert_eq!(items(&in_every_order(&[says(&pc), says(&phone)])), of(&[2]));
    }

    /// Times from a clock that ran ahead: what is decided after it is set right still lands.
    #[test]
    fn sup_marks_a_clock_once_ahead_keeps_no_choice_from_landing() {
        let mut m = Marks::default();
        m.hide(true, D + 400 * DAY);
        for b in 1..=3 {
            m.redeem(entry(b), D);
        }
        let hidden = says(&m);
        m.hide(false, D + 1);
        let shown = says(&m);
        assert_eq!(items(&in_every_order(&[hidden.clone(), shown.clone()])), of(&[1, 2, 3]));
        m.hide(true, D + 2);
        assert_eq!(items(&in_every_order(&[hidden, shown, says(&m)])), of(&[]));
    }

    /// At one time a removal stands; of two lists older apps signed for one stamp the one that
    /// has the mark is believed.
    #[test]
    fn sup_marks_two_words_at_one_time_settle_the_same_way_for_both() {
        let word = |at: i64, gone: bool| {
            let mut m = Marks::default();
            let entry = (at < 0 || !gone).then(|| entry(1));
            m.marks.insert(hash(1), Mark { at, gone, t: T_ITEM, entry });
            m
        };
        for (at, held) in [(dated(D), false), (undated(D), true)] {
            let (a, b) = (word(at, true).join(&word(at, false)), word(at, false).join(&word(at, true)));
            assert_eq!(a, b);
            assert_eq!(items(&says(&a)), of(if held { &[1] } else { &[] }), "{at}");
        }
    }

    /// Any devices, any choices, meeting and announcing in any order: once all have met they
    /// hold the same, and a friend who then hears any one of them shows exactly that.
    #[test]
    fn sup_marks_any_devices_in_any_order_end_the_same() {
        for seed in 0..3_000u64 {
            let mut x = seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1;
            let mut pick = |n: u64| {
                x ^= x << 13;
                x ^= x >> 7;
                x ^= x << 17;
                x % n
            };
            let mut devices = vec![Marks::default(); 3];
            let mut friends = vec![nothing(); 2];
            let mut said: Vec<Shown> = Vec::new();
            // Days apart, the last word on each item and switch is known; minutes apart only
            // the agreement is checked.
            let step = if seed % 2 == 0 { DAY } else { 40_000 };
            let (mut now, mut held, mut hidden, mut bare) = (D, std::collections::BTreeSet::new(), false, false);
            for _ in 0..pick(18) + 2 {
                now += step;
                let d = pick(3) as usize;
                let item = pick(4) as u8 + 1;
                match pick(8) {
                    0 | 1 => {
                        devices[d].redeem(entry(item), now);
                        held.insert(hash(item));
                    }
                    2 if devices[d].holds(&hash(item)) => {
                        devices[d].remove(&hash(item), now);
                        held.remove(&hash(item));
                    }
                    3 | 4 => {
                        let on = pick(2) == 0;
                        if on != devices[d].hidden() {
                            devices[d].hide(on, now);
                            hidden = on;
                        }
                    }
                    5 => {
                        let show = pick(2) == 0;
                        if show != devices[d].badge() {
                            devices[d].set_badge(show, now);
                            bare = !show;
                        }
                    }
                    _ => {
                        let other = pick(3) as usize;
                        devices[d] = devices[d].join(&devices[other].clone());
                    }
                }
                said.push(says(&devices[d]));
                let (f, w) = (pick(2) as usize, pick(said.len() as u64) as usize);
                friends[f] = friends[f].clone().join(said[w].clone());
            }
            for _ in 0..3 {
                for (to, from) in [(0, 1), (1, 2), (2, 0), (1, 0)] {
                    devices[to] = devices[to].join(&devices[from].clone());
                }
            }
            assert!(devices[0] == devices[1] && devices[1] == devices[2], "seed {seed}: {devices:?}");
            let want = says(&devices[0]);
            if seed % 2 == 0 {
                let all: std::collections::BTreeSet<String> = devices[0].held().iter().map(|e| e.item.clone()).collect();
                assert_eq!((all, devices[0].hidden(), !devices[0].badge()), (held, hidden, bare), "seed {seed}");
            }
            for friend in &mut friends {
                let mut shown = friend.clone().join(want.clone());
                assert_eq!(face_of(&shown.entries), face_of(&want.entries), "seed {seed}: {friend:?}");
                for stale in &said {
                    shown = shown.join(stale.clone());
                }
                assert_eq!(items(&shown), items(&want), "seed {seed}: an old word moved it");
            }
        }
    }

    #[test]
    fn sup_marks_an_older_app_orders_only_what_nobody_dated() {
        // Among old apps the later profile wins, as it always did.
        let end = in_every_order(&[old_says(&[entry(1)], 10), old_says(&[], 30), old_says(&[entry(2)], 20)]);
        assert_eq!(items(&end), of(&[]), "the last word, an empty one");
        // A dated mark stands beside any of them, a dated removal over all.
        let mut m = Marks::default();
        m.redeem(entry(1), D);
        assert_eq!(items(&in_every_order(&[says(&m), old_says(&[], D + DAY), old_says(&[entry(2)], D + 2 * DAY)])), of(&[1, 2]));
        m.remove(&hash(1), D + DAY);
        assert_eq!(items(&in_every_order(&[says(&m), old_says(&[entry(1)], D + 2 * DAY)])), of(&[]));
    }

    #[test]
    fn sup_marks_an_older_app_of_ours_brings_marks_and_takes_none_that_has_a_time() {
        let mut m = Marks::default();
        m.hear_undated(Vec::new(), D);
        assert!(!m.heard(), "an empty word to a device that never heard of a mark");
        m.hear_undated(vec![entry(1), entry(2)], D);
        m.redeem(entry(3), D);
        m.hear_undated(vec![entry(2)], D + 2);
        assert_eq!(items(&says(&m)), of(&[2, 3]), "the undated one it left out goes, the dated one stays");
        m.hear_undated(vec![entry(1), entry(2)], D + 1);
        assert_eq!(items(&says(&m)), of(&[2, 3]), "an earlier word changes nothing");
        assert_eq!(m.held().len(), 3, "and the credential is not forgotten");
        m.hide(false, D + DAY);
        assert_eq!(items(&says(&m)), of(&[1, 2, 3]), "its holder gets it back with the switch");
        m.remove(&hash(2), D + DAY);
        m.hear_undated(vec![entry(2), entry(4)], D + 2 * DAY);
        assert_eq!(items(&says(&m)), of(&[1, 3, 4]), "the removed one stays away, a new one is taken");
        m.hide(true, D + 3 * DAY);
        m.hear_undated(vec![entry(1)], D + 4 * DAY);
        assert_eq!(items(&says(&m)), of(&[]), "nor does it end a hiding");
    }

    /// The day, never the moment: the shop logs when a code was burned.
    #[test]
    fn sup_marks_a_redemption_is_dated_by_its_day() {
        let mut m = Marks::default();
        m.redeem(entry(1), D + 12_345_678);
        assert_eq!((m.listed()[0].at, m.cut), (dated(D), NEVER));
        m.hide(true, D + 20_000_000);
        m.redeem(entry(2), D + 30_000_000);
        assert_eq!(m.marks[&hash(2)].at, dated(D + 20_000_001), "only later than what was decided that day: {m:?}");
        assert!(m.listed().is_empty() && m.cut >= m.marks[&hash(2)].at, "and hidden with the rest");
    }

    #[test]
    fn sup_marks_hiding_and_removing_an_account_are_apart() {
        let mut m = Marks::default();
        assert!(m.may_renew_twitch("7"), "never verified: a connection from before the credential");
        m.redeem(entry(1), D);
        m.redeem(account(9, "7"), D);
        m.hide(true, D + DAY);
        assert_eq!(items(&says(&m)), of(&[9]), "a verified account is not a mark anyone bought");
        assert!(m.may_renew_twitch("7") && !m.may_renew_twitch("8"), "only the account shown");
        let mut other = m.clone();
        other.remove_other_twitch(Some(&hash(8)), D + 2 * DAY);
        other.redeem(account(8, "8"), D + 2 * DAY);
        let met = m.join(&other);
        assert!(met.may_renew_twitch("8") && !met.may_renew_twitch("7"), "the one connected last");
        other.remove_other_twitch(None, D + 3 * DAY);
        let met = m.join(&other);
        assert!(!met.may_renew_twitch("7") && !met.may_renew_twitch("8"), "disconnected on one device, renewed by none");
    }

    fn keys(seed: u8) -> (NativeKeypair, String, String) {
        let kp = NativeKeypair::from_secret_bytes(&[seed; 32]);
        let id = kp.peer_id();
        let pk = base64::engine::general_purpose::STANDARD.encode(kp.public_key_protobuf());
        (kp, id, pk)
    }

    fn field(sent: &Sent) -> Received<'_> {
        Received { value: sent.0.as_deref(), sig: sent.1.as_deref(), cut: sent.2.as_deref() }
    }

    #[test]
    fn sup_marks_gate_takes_only_the_owners_cut_for_this_list() {
        let (kp, id, pk) = keys(0x61);
        let mark = testing::mint_for(&id, &[hash(1)]);
        let list = encode_entries(&[CredentialEntry { at: 700, ..mark.clone() }]);
        let say = |cut: i64, list: &str| own_field(&kp, &id, 1_000, Some(PS), (list, Some(cut)));
        let gate = |r: Received<'_>| gated(&id, 1_000, PS, &pk, r).map(|s| (s.cut, s.entries.iter().map(|e| e.at).collect::<Vec<_>>()));
        let sent = say(900, &list);
        let cut = sent.2.as_deref().unwrap();
        assert_eq!(gate(field(&sent)), Some((900, vec![700])), "the owner's own");
        assert_eq!(gate(Received { cut: None, ..field(&sent) }), Some((undated(1_000), vec![undated(1_000)])), "CONTROL: an older app, its entries' times with it");
        assert_eq!(sent.1, crate::node::crypto_handler::sign_support_creds(&kp, &id, 1_000, Some(&list)), "the released pair is unchanged");
        assert_eq!(gate(Received::default()), None, "absent");

        let signed = |domain: &str, kp: &NativeKeypair, stamp: i64, ps: &str, at: i64, list: &str| ChosenAt {
            at, sig: crate::node::signed_field::sign(domain, kp, &id, stamp, ps, &cut_words(at, list)),
        };
        let late = last_tick(1_000) + 1;
        for (what, bad) in [
            ("another time", ChosenAt { at: 901, sig: cut.sig.clone() }),
            ("unsigned", ChosenAt { at: 900, sig: String::new() }),
            ("an endless signature", ChosenAt { at: 900, sig: "A".repeat(100_000) }),
            ("the empty list's", *say(900, "").2.unwrap()),
            ("another profile of the stamp", signed(AT_DOMAIN, &kp, 1_000, PS2, 900, &list)),
            ("another stamp", signed(AT_DOMAIN, &kp, 1_001, PS, 900, &list)),
            ("another key", signed(AT_DOMAIN, &keys(0x62).0, 1_000, PS, 900, &list)),
            ("another field", signed("hollow-name-color-at1", &kp, 1_000, PS, 900, &list)),
            ("later than the profile", signed(AT_DOMAIN, &kp, 1_000, PS, late, &list)),
            ("before every time", signed(AT_DOMAIN, &kp, 1_000, PS, NEVER - 1, &list)),
        ] {
            assert_eq!(gate(Received { cut: Some(&bad), ..field(&sent) }), None, "{what}");
        }
        assert_eq!(gate(Received { sig: None, ..field(&sent) }), None, "the list itself unsigned");
        assert_eq!(gate(Received { value: Some(""), ..field(&sent) }), None, "stripped to an empty one");
        assert_eq!(gate(field(&say(900, "not a list"))), None);
        let long = format!("[{}1]", "1,".repeat(support_creds::MAX_CREDS_JSON_BYTES / 2));
        assert_eq!(gate(field(&say(900, &long))), None, "too long, however well signed");

        // A mark cannot claim a time past its profile either, nor be somebody else's.
        let theirs = testing::mint_for("somebody-else", &[hash(2)]);
        let list = encode_entries(&[CredentialEntry { at: i64::MAX, ..mark.clone() }, theirs]);
        assert_eq!(gate(field(&say(900, &list))), Some((900, vec![last_tick(1_000)])));
        let list = encode_entries(&[CredentialEntry { at: i64::MIN, ..mark }]);
        assert_eq!(gate(field(&say(900, &list))), Some((900, vec![NEVER])));

        assert_eq!(own_field(&kp, &id, 1_000, Some(PS), ("", None)), (None, None, None), "never heard of: silence");
        assert_eq!(own_field(&kp, &id, 1_000, None, ("", Some(1))), (None, None, None), "an unsigned profile carries none");
        assert_eq!(say(i64::MAX, "").2.unwrap().at, last_tick(1_000), "a choice from a clock ahead is told as of the profile");
    }

    #[test]
    fn sup_marks_cut_signature_payload_is_pinned() {
        // Pinned: a change here strands every stored and in-flight signature.
        let payload = crate::node::signed_field::payload(
            AT_DOMAIN, "12D3KooWTest", 1_700_000_000_000, "cHJvZmlsZQ==", &cut_words(1_690_000_000_000_000, "[]"),
        );
        assert_eq!(String::from_utf8(payload).unwrap(), "hollow-support-creds-at1:d6e8cd1b1eb3874dd748c0e34516a6aa14f1e0001d7edcbb9d9f5cc1db8f1e09");
    }

    /// What 0.16.0 reads of an entry.
    #[derive(Serialize, Deserialize)]
    struct Entry0160 {
        #[serde(default)]
        t: u8,
        #[serde(default)]
        item: String,
        #[serde(default)]
        period: u32,
        #[serde(default)]
        parts: Vec<String>,
        #[serde(default)]
        key: String,
        #[serde(default)]
        key_sig: String,
        #[serde(default)]
        issuer: String,
        #[serde(default)]
        issuer_sig: String,
        #[serde(default)]
        sig: String,
        #[serde(default)]
        badge: bool,
    }

    #[test]
    fn sup_marks_an_entry_with_a_time_is_an_entry_to_0160() {
        let mark = testing::mint_for("m", &[hash(1)]);
        let ours = encode_entries(&[CredentialEntry { at: 5, badge: true, ..mark.clone() }]);
        let old: Vec<Entry0160> = serde_json::from_str(&ours).expect("0.16.0 reads it");
        let back = parse_stored(&serde_json::to_string(&old).unwrap());
        assert_eq!(back, vec![CredentialEntry { badge: true, ..mark.clone() }], "whole, without the time");
        assert!(!encode_entries(&[mark]).contains("\"at\""), "and one without a time is byte for byte what it was");
    }

    fn store() -> (crate::test_tmp::TestDir, String, MessageStore) {
        let tmp = crate::test_tmp::tempdir().unwrap();
        let path = tmp.path().join("marks.db").to_string_lossy().into_owned();
        let store = MessageStore::open(&path, &"ab".repeat(32)).unwrap();
        (tmp, path, store)
    }

    /// Our row as 0.16.0 wrote it, stamped `D`.
    fn row_of_0160(ms: &MessageStore, me: &str, list: &[CredentialEntry]) {
        ms.save_profile(me, "Anon", "", "", D, None, None, "", None, None, None, None, None, None, Some(&encode_entries(list))).unwrap();
    }

    fn redeemed_here(ms: &MessageStore, mark: &CredentialEntry) {
        ms.save_own_support_cred(&mark.item, &serde_json::to_string(mark).unwrap(), "s", "T", "A").unwrap();
    }

    fn announced(ms: &MessageStore, me: &str) -> Option<Vec<String>> {
        settle_own_row(ms, me);
        let (list, cut) = ms.support_creds_row(me).unwrap()?;
        cut.map(|_| {
            let mut items: Vec<String> = parse_stored(&list).into_iter().map(|e| e.item).collect();
            items.sort();
            items
        })
    }

    #[test]
    fn sup_marks_a_0160_database_becomes_what_its_owner_decided() {
        let me = "me";
        let [x, y] = [1, 2].map(|b| testing::mint_for(me, &[hash(b)]));
        let both = { let mut v = vec![x.item.clone(), y.item.clone()]; v.sort(); v };
        let case = |list: &[CredentialEntry], stage: &dyn Fn(&MessageStore)| {
            let (_tmp, _, ms) = store();
            row_of_0160(&ms, me, list);
            stage(&ms);
            let first = announced(&ms, me);
            assert_eq!(announced(&ms, me), first, "settled once is settled");
            (first, load(&ms, me))
        };
        assert_eq!(case(&[], &|_| ()).0, None, "never heard of a mark: silence");
        let (said, state) = case(&[], &|ms| redeemed_here(ms, &x));
        assert_eq!(said, Some(vec![x.item.clone()]), "wiped by another device, and back: redeemed here");
        assert!(state.marks[&x.item].at > 0, "with a time");
        let (said, state) = case(&[x.clone()], &|ms| redeemed_here(ms, &x));
        assert!(said == Some(vec![x.item.clone()]) && state.marks[&x.item].at > 0, "on the row as well: the redeeming device's time counts");
        let (said, state) = case(&[x.clone(), y.clone()], &|_| ());
        assert!(said == Some(both.clone()) && !state.has_dates(), "only heard of: no time made up");

        let hide = |ms: &MessageStore| {
            redeemed_here(ms, &x);
            ms.save_setting("support_hidden", "1").unwrap();
            ms.save_setting("support_creds_shelf", &encode_entries(&[x.clone(), y.clone()])).unwrap();
        };
        let (said, mut state) = case(&[], &hide);
        assert!(said == Some(vec![]) && state.hidden(), "hidden stays hidden, and is said");
        state.hide(false, D + DAY);
        assert_eq!(items(&says(&state)), both, "the shelf comes back");

        let removed = |ms: &MessageStore| ms.save_setting("support_creds_removed", &serde_json::to_string(&[x.item.as_str(), "junk"]).unwrap()).unwrap();
        let (said, state) = case(&[y.clone()], &removed);
        assert_eq!(said, Some(vec![y.item.clone()]));
        let mut minted = Marks::default();
        minted.redeem(x.clone(), D - 5 * DAY);
        assert!(!state.join(&minted).holds(&x.item), "removed here, redeemed there before: gone");
        assert!(case(&[x.clone(), y.clone()], &removed).1.holds(&x.item), "what the profile shows today stays");

        let bare = |ms: &MessageStore| ms.save_setting("support_badge", "0").unwrap();
        assert!(!case(&[x.clone()], &bare).1.badge());
        assert!(case(&[CredentialEntry { badge: true, ..x.clone() }], &bare).1.badge(), "switched on since, on another device");
        assert_eq!(case(&[], &bare).0, None, "a switch without a mark says nothing");

        let foreign = testing::mint_for("somebody-else", &[hash(3)]);
        assert_eq!(case(&[foreign], &|_| ()).0, None, "a transplant is no mark of ours");
    }

    /// The step that adds the column ranks the rows 0.16.0 wrote, once.
    #[test]
    fn sup_marks_rows_of_0160_are_ranked_once() {
        let (tmp, path, ms) = store();
        row_of_0160(&ms, "friend", &[entry(1)]);
        ms.conn_for_test()
            .execute_batch("ALTER TABLE user_profiles DROP COLUMN support_creds_at; PRAGMA wal_checkpoint(TRUNCATE);")
            .unwrap();
        drop(ms);
        // A copy at a new path is a database this process has never migrated.
        let opened_anew = |from: &str, name: &str| {
            let to = tmp.path().join(name).to_string_lossy().into_owned();
            std::fs::copy(from, &to).unwrap();
            (MessageStore::open(&to, &"ab".repeat(32)).unwrap(), to)
        };
        let (ms, path) = opened_anew(&path, "second.db");
        assert_eq!(ms.support_creds_row("friend").unwrap().unwrap().1, Some(undated(D)));
        ms.set_support_creds("friend", "", None).unwrap();
        ms.conn_for_test().execute_batch("PRAGMA wal_checkpoint(TRUNCATE);").unwrap();
        drop(ms);
        let (ms, _) = opened_anew(&path, "third.db");
        assert_eq!(ms.support_creds_row("friend").unwrap().unwrap().1, None, "a later start ranks nothing again");
    }

    #[test]
    fn sup_marks_a_state_from_a_sibling_is_measured_and_checked() {
        let me = "me";
        let known = Marks::default();
        let mut theirs = Marks::default();
        theirs.redeem(testing::mint_for(me, &[hash(1)]), D);
        theirs.redeem(testing::mint_for("somebody-else", &[hash(2)]), D);
        theirs.redeem(entry(3), D);
        // A Twitch window long closed is remembered, and shown by nobody.
        let old = testing::mint_owner_for(me, "7", "somestreamer", support_creds::now_period() - 3);
        theirs.redeem(old.clone(), D);
        theirs.hide(true, i64::MAX);
        let read = read_state(&serde_json::to_string(&theirs).unwrap(), me, &known).expect("a state");
        assert!(read.marks.len() == 2 && read.holds(&old.item), "only what the shop signed for us: {read:?}");
        assert!(read.cut <= last_tick(MAX_MS) && read.hidden());
        assert_eq!(read.published(me), "", "hidden, the closed window too");
        assert!(read_state("no state", me, &known).is_none());
        let long = format!("{{\"marks\":{{}},\"x\":\"{}\"}}", "a".repeat(MAX_STATE_BYTES));
        assert!(read_state(&long, me, &known).is_none(), "too long to parse");
        assert!(read_state("{}", me, &known).is_some_and(|s| !s.heard()));

        let mut many = Marks::default();
        many.redeem(entry(1), D);
        for i in 0..MAX_MARKS as i64 + 5 {
            many.marks.insert(format!("{i:064x}"), Mark { at: dated(D) + 1 + i, gone: true, ..Default::default() });
        }
        many.settle();
        assert!(many.marks.len() == MAX_MARKS && many.holds(&hash(1)), "the oldest removals go first");
    }

    /// The whole road of a field: signed by one device, kept by a friend's row, and a row our
    /// own state does not depend on.
    #[test]
    fn sup_marks_a_friends_row_follows_the_cut_not_the_profile() {
        let (kp, id, pk) = keys(0x63);
        let (_tmp, _, ms) = store();
        ms.save_profile(&id, "Anon", "", "", 1, None, None, "", None, None, None, None, None, None, None).unwrap();
        let [x, y] = [1, 2].map(|b| testing::mint_for(&id, &[hash(b)]));
        let mut state = Marks::default();
        let mut words = Vec::new();
        let mut decide = |change: &dyn Fn(&mut Marks), stamp: i64| {
            change(&mut state);
            let list = state.published(&id);
            words.push((stamp, own_field(&kp, &id, stamp, Some(PS), (list.as_str(), Some(state.cut)))));
        };
        decide(&|m| m.redeem(x.clone(), D), D + DAY);
        decide(&|m| m.redeem(y.clone(), D + DAY), D + 2 * DAY);
        decide(&|m| m.remove(&x.item, D + 2 * DAY), D + 2 * DAY);
        for i in [2, 0, 1, 0, 2] {
            let (stamp, sent) = &words[i];
            hear(&ms, &id, *stamp, PS, &pk, field(sent));
            let shown: Vec<String> = parse_stored(&ms.support_creds_row(&id).unwrap().unwrap().0).into_iter().map(|e| e.item).collect();
            assert_eq!(shown, vec![y.item.clone()], "after word {i}");
        }
        hear(&ms, "nobody-we-know", D, PS, &pk, field(&words[0].1));
        assert!(ms.support_creds_row("nobody-we-know").unwrap().is_none(), "makes no row");
    }
}
