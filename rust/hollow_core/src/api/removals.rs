//! Staff removal as the app's screens call it (`staff-removal/DESIGN.md`, section 6). The
//! signatures are frozen so the screens are built beside the node; until the tracks that
//! fill them land, every call answers [`NOT_BUILT`] and no screen reaches one.

use flutter_rust_bridge::frb;

/// Never shown: nothing in the app calls these yet.
const NOT_BUILT: &str = "Staff removal is not built yet";

/// Why something was removed. `code`: 1 spam, 2 harassment, 3 harmful picture,
/// 4 personal information, 5 other; anything else is shown as other.
pub struct RemovalReason {
    pub code: u8,
    /// At most 200 characters.
    pub words: String,
}

pub struct RemovalPostRef {
    pub message_id: String,
    pub channel_id: String,
}

/// What the app can say once the staff member's own device judged its own entry.
pub struct RemovalOutcome {
    pub entry_ids: Vec<String>,
    /// Counts here now. False = it waits (the day's limit), which the app says instead of
    /// "Removed".
    pub counts: bool,
}

/// How sure the record is about whose post it was.
pub enum RemovalProof {
    /// The author's own signature is in the record.
    Signed,
    /// Only the staff member says so.
    StaffOnly,
}

/// Why a removed post shows no words here.
pub enum RemovedWords {
    Here { text: String },
    ErasedByOwner { at_ms: i64 },
    JoinedLater,
    NotHereYet,
}

pub struct RemovedFile {
    /// Both gone once the owner erased the text, and never known for a file from before its
    /// id named its content.
    pub name: Option<String>,
    pub ext: Option<String>,
    pub size: u64,
    pub sha256: Option<String>,
}

pub struct RemovedPost {
    pub message_id: String,
    pub channel_id: String,
    pub author: String,
    pub sent_ms: i64,
    /// The version removed; `None` = as first sent.
    pub edited_ms: Option<i64>,
    pub earlier_versions: Vec<i64>,
    pub proof: RemovalProof,
    pub words: RemovedWords,
    pub file: Option<RemovedFile>,
    /// Put back alone, while the entry still removes others.
    pub put_back: bool,
}

/// What an entry did, as the "Removed posts" page lists it.
pub enum RemovalAct {
    Remove { channel_id: String, author: String, posts: u32 },
    /// `seen` = how many posts the staff member's app knew.
    RemovePerson { person: String, from_ms: i64, through_ms: i64, seen: u32 },
    EraseText { author: String, posts: u32 },
    ResetProfile { person: String, parts: u8, keep_off: bool },
    AllowProfile { person: String, parts: u8 },
    /// `posts` 0 = the whole entry.
    PutBack { entry_id: String, posts: u32 },
    Confirm,
    End { person: String },
    /// Its channel is hidden from us, or a newer version of Hollow wrote it.
    Unreadable,
}

pub enum RemovalState {
    Counts,
    /// Over the day's limit, or its writer is not confirmed yet.
    Waits,
    PutBack,
    /// Behind the end of its chain, or a second entry under a used number.
    NeverCounts,
}

pub struct RemovalEntryInfo {
    pub entry_id: String,
    pub by: String,
    pub at_ms: i64,
    pub act: RemovalAct,
    pub reason: Option<RemovalReason>,
    pub state: RemovalState,
}

pub struct RemovalListPage {
    pub entries: Vec<RemovalEntryInfo>,
    /// Pass it back for the next page; `None` = the end.
    pub next: Option<u64>,
}

pub struct RemovalDetail {
    pub entry: RemovalEntryInfo,
    /// The posts it names; for a whole person, those this device knows.
    pub posts: Vec<RemovedPost>,
}

/// How many posts of a person this device knows, for the question before removing them.
pub struct PersonPostCount {
    pub posts: u32,
    pub from_ms: i64,
}

/// What a person removed in the last 24 hours, for the question at a demotion.
pub struct RecentRemovals {
    pub entries: u32,
    pub posts: u32,
}

/// What to do with a staff member's removals of the last 24 hours when their rank or
/// device ends.
pub enum EndChoice {
    Keep,
    PutBack,
}

/// Remove posts of ONE author. Ten a call go into one entry, more into several.
#[frb]
pub fn removal_remove_posts(server_id: String, posts: Vec<RemovalPostRef>, reason: RemovalReason) -> Result<RemovalOutcome, String> {
    let _ = (server_id, posts, reason);
    Err(NOT_BUILT.into())
}

/// `from_ms` `None` = as far back as the caller's rank reaches.
#[frb]
pub fn removal_remove_person(server_id: String, person: String, from_ms: Option<i64>, reason: RemovalReason) -> Result<RemovalOutcome, String> {
    let _ = (server_id, person, from_ms, reason);
    Err(NOT_BUILT.into())
}

/// Texts only: an erased picture never comes back. `message_ids` empty = the whole entry,
/// else these of its posts alone, at most 400.
#[frb]
pub fn removal_put_back(server_id: String, entry_id: String, message_ids: Vec<String>) -> Result<RemovalOutcome, String> {
    let _ = (server_id, entry_id, message_ids);
    Err(NOT_BUILT.into())
}

/// The owner alone, on posts already removed.
#[frb]
pub fn removal_erase_text(server_id: String, author: String, message_ids: Vec<String>) -> Result<RemovalOutcome, String> {
    let _ = (server_id, author, message_ids);
    Err(NOT_BUILT.into())
}

/// `parts`: 1 picture and banner, 2 name, 4 status and about me, added together.
#[frb]
pub fn removal_reset_profile(server_id: String, person: String, parts: u8, keep_off: bool, reason: RemovalReason) -> Result<RemovalOutcome, String> {
    let _ = (server_id, person, parts, keep_off, reason);
    Err(NOT_BUILT.into())
}

#[frb]
pub fn removal_allow_profile(server_id: String, person: String, parts: u8, reason: RemovalReason) -> Result<RemovalOutcome, String> {
    let _ = (server_id, person, parts, reason);
    Err(NOT_BUILT.into())
}

/// Closes a person's chains; with `device_id` only that device's (a lost phone).
#[frb]
pub fn removal_end(server_id: String, person: String, device_id: Option<String>, choice: EndChoice) -> Result<RemovalOutcome, String> {
    let _ = (server_id, person, device_id, choice);
    Err(NOT_BUILT.into())
}

/// Newest first; `by` and `person` narrow it, `before` is the last page's `next`.
#[frb]
pub fn removal_list(server_id: String, by: Option<String>, person: Option<String>, before: Option<u64>, limit: u32) -> Result<RemovalListPage, String> {
    let _ = (server_id, by, person, before, limit);
    Err(NOT_BUILT.into())
}

#[frb]
pub fn removal_detail(server_id: String, entry_id: String) -> Result<RemovalDetail, String> {
    let _ = (server_id, entry_id);
    Err(NOT_BUILT.into())
}

#[frb]
pub fn removal_count_person_posts(server_id: String, person: String) -> Result<PersonPostCount, String> {
    let _ = (server_id, person);
    Err(NOT_BUILT.into())
}

#[frb]
pub fn removal_recent_by(server_id: String, person: String) -> Result<RecentRemovals, String> {
    let _ = (server_id, person);
    Err(NOT_BUILT.into())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nothing_answers_before_it_is_built() {
        let reason = || RemovalReason { code: 1, words: String::new() };
        let s = String::new;
        assert!(removal_remove_posts(s(), vec![], reason()).is_err());
        assert!(removal_remove_person(s(), s(), None, reason()).is_err());
        assert!(removal_put_back(s(), s(), vec![]).is_err());
        assert!(removal_erase_text(s(), s(), vec![]).is_err());
        assert!(removal_reset_profile(s(), s(), 1, true, reason()).is_err());
        assert!(removal_allow_profile(s(), s(), 1, reason()).is_err());
        assert!(removal_end(s(), s(), None, EndChoice::Keep).is_err());
        assert!(removal_list(s(), None, None, None, 50).is_err());
        assert!(removal_detail(s(), s()).is_err());
        assert!(removal_count_person_posts(s(), s()).is_err());
        assert!(removal_recent_by(s(), s()).is_err());
    }

    /// Nothing on screen reaches a call that only answers "not built".
    #[test]
    fn no_screen_calls_them() {
        fn walk(dir: &std::path::Path, hits: &mut Vec<String>) {
            for entry in std::fs::read_dir(dir).unwrap().flatten() {
                let path = entry.path();
                if path.is_dir() {
                    if path.file_name().is_some_and(|n| n != "rust") {
                        walk(&path, hits);
                    }
                } else if path.extension().is_some_and(|e| e == "dart") && std::fs::read_to_string(&path).unwrap().contains("api/removals.dart") {
                    hits.push(path.display().to_string());
                }
            }
        }
        let lib = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../lib/src");
        let mut hits = Vec::new();
        walk(&lib, &mut hits);
        assert!(hits.is_empty(), "calls a removal function that is not built: {hits:?}");
    }
}
