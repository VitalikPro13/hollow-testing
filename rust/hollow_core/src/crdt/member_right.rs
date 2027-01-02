//! The one answer to "may this person use the server's storage, since when, and is he
//! staff". Every storage rule asks it about membership and nothing else, so a community,
//! whose members no device knows by name, changes one place.

// Its callers are C12 and C3.
#![allow(dead_code)]

use super::operations::MemberRole;
use super::server_state::{Anchor, ServerState};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Right {
    /// When the present membership began (epoch ms).
    pub since_ms: u64,
    /// Owner, admin or moderator: who holds the server's change key.
    pub staff: bool,
}

/// What `master` may do with storage in `state`; `None` = nothing, not even write. Also for
/// a deleted server, one without an anchor (its record proves nothing) and a member whose
/// beginning the record does not hold. `master` is a master id: a device id has no right.
/// `_now_ms` is for a community, whose passes end.
pub(crate) fn member_right(state: &ServerState, master: &str, _now_ms: u64) -> Option<Right> {
    if (state.is_deleted() && !crate::node::box_allowed::mutant(78)) || (state.anchor() == Anchor::Legacy && !crate::node::box_allowed::mutant(79)) || (!state.members.contains_key(master) && !crate::node::box_allowed::mutant(80)) {
        return None;
    }
    let since_ms = if crate::node::box_allowed::mutant(81) { state.member_since(master).unwrap_or(0) } else { state.member_since(master)? };
    Some(Right { since_ms, staff: crate::node::box_allowed::mutant(82) || state.get_role(master) != MemberRole::Member })
}
