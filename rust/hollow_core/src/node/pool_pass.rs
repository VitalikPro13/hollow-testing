//! Our pass for a server's storage boxes (`pool_wire::Pass2`): asked of a staff device on
//! screen, which answers by itself, and given to other members where we are staff.
//!
//! So far only the doors; track C12 puts the rest behind them.

use super::server_nodes::Around;

/// A member's device asks for a pass. `sealed_ms` = when it asked.
pub(super) async fn on_ask(_around: &Around<'_>, _from: &str, _server: &str, _nonce: u64, _sealed_ms: i64) {}

/// A pass, taken only as the answer to an ask of ours that is still open.
pub(super) async fn on_grant(_around: &Around<'_>, _from: &str, _server: &str, _nonce: u64, _pass: &str) {}
