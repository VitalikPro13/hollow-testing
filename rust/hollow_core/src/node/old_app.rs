//! Test only: this build standing in for an app without staff removal. 0.15.3 and 0.16
//! read the same shapes (`staff-removal/CHECK_016.md`, section 6), so one stand-in serves
//! both: the fields it does not know are gone before the parse, and the messages it does
//! not know fail to parse, as there.

use std::collections::HashSet;
use std::sync::{LazyLock, Mutex};

static OLD: LazyLock<Mutex<HashSet<String>>> = LazyLock::new(Default::default);
static WITH_LOG: LazyLock<Mutex<HashSet<String>>> = LazyLock::new(Default::default);

fn set(list: &Mutex<HashSet<String>>, device: &str, on: bool) {
    let mut list = list.lock().unwrap_or_else(|p| p.into_inner());
    if on { list.insert(device.to_owned()) } else { list.remove(device) };
}

fn is_in(list: &Mutex<HashSet<String>>, device: &str) -> bool {
    list.lock().unwrap_or_else(|p| p.into_inner()).contains(device)
}

/// `device` runs 0.15.3 or 0.16 from now on. Install no removal log for it, and where the
/// node puts its own `rl` on a sync request or answer, leave it out while [`is_old`].
pub(crate) fn act_as_0160(device: &str, on: bool) {
    set(&OLD, device, on);
}

pub(crate) fn is_old(device: &str) -> bool {
    is_in(&OLD, device)
}

/// Every holder takes `device` for one with a removal log, without waiting for its `rl`.
pub(crate) fn act_with_log(device: &str, on: bool) {
    set(&WITH_LOG, device, on);
}

pub(crate) fn shows_log(device: &str) -> bool {
    is_in(&WITH_LOG, device)
}

const UNKNOWN_MESSAGES: [&str; 4] = ["removal_ask", "removal_page", "removed_text_ask", "removed_text_page"];

/// An envelope's plaintext as `device` reads it.
pub(crate) fn as_read_by(device: &str, json: String) -> String {
    if is_old(device) { as_0160_reads(&json).unwrap_or(json) } else { json }
}

fn as_0160_reads(json: &str) -> Option<String> {
    let mut frame: serde_json::Value = serde_json::from_str(json).ok()?;
    let drop = |at: &mut serde_json::Value, names: &[&str]| {
        if let Some(fields) = at.as_object_mut() {
            names.iter().for_each(|name| {
                fields.remove(*name);
            });
        }
    };
    match frame.get("t").and_then(|t| t.as_str())? {
        "removals" => frame["t"] = "a tag 0.16 does not know".into(),
        "ch" | "edit" => drop(&mut frame, &["im"]),
        "ch_hint" => drop(&mut frame, &["mentioned_ids"]),
        "ch_sync" => frame.get_mut("messages")?.as_array_mut()?.iter_mut().for_each(|item| drop(item, &["im", "rm"])),
        "carried" => {
            let msg = frame.get_mut("msg")?;
            if msg.get("type").and_then(|t| t.as_str()).is_some_and(|t| UNKNOWN_MESSAGES.contains(&t)) {
                msg["type"] = "a message 0.16 does not know".into();
            }
            drop(msg, &["rl", "mentioned_ids"]);
        }
        _ => return None,
    }
    Some(frame.to_string())
}

/// The fields of a page item every build reads, as 0.15.3 and 0.16 declare them.
#[derive(serde::Deserialize)]
pub(crate) struct OldItem {
    pub s: String,
    pub t: String,
    pub ts: i64,
    #[serde(default)]
    pub sig: Option<String>,
    #[serde(default)]
    pub mid: Option<String>,
}

mod tests {
    use super::*;
    use crate::node::types::{HavenMessage, MessageEnvelope};

    #[test]
    fn the_stand_in_reads_what_016_reads() {
        let dev = "sr-t3-old-app-unit";
        let read = |json: &str| as_read_by(dev, json.to_owned());
        let post = r#"{"t":"ch","sid":"s","cid":"c","text":"hi","ts":5,"mid":"m","im":{"tsalt":"x"}}"#;
        assert!(read(post).contains("\"im\""), "precondition: a new app reads it");
        act_as_0160(dev, true);
        let MessageEnvelope::ChannelMessage { inner } = serde_json::from_str(&read(post)).unwrap() else { panic!("a post") };
        assert!(inner.im.is_none() && inner.text == "hi");
        let page = read(r#"{"t":"ch_sync","sid":"s","cid":"c","messages":[{"s":"a","t":"","ts":5,"mid":"m","rm":{"id":"00"}}],"total":1}"#);
        assert!(!page.contains("\"rm\"") && page.contains("\"mid\""));
        for carried in UNKNOWN_MESSAGES {
            let frame = format!(r#"{{"t":"carried","at_ms":1,"msg":{{"type":"{carried}","server_id":"s","channel_id":"c","nonce":1,"mids":[]}}}}"#);
            assert!(serde_json::from_str::<MessageEnvelope>(&frame).is_ok(), "precondition: {carried} parses here");
            assert!(serde_json::from_str::<MessageEnvelope>(&read(&frame)).is_err(), "{carried}");
        }
        assert!(serde_json::from_str::<MessageEnvelope>(&read(r#"{"t":"removals","sid":"s","entries":[]}"#)).is_err());
        let ask = read(r#"{"t":"carried","at_ms":1,"msg":{"type":"sync_request","server_id":"s","state_vector_json":"{}","rl":"ab"}}"#);
        let MessageEnvelope::Carried { msg, .. } = serde_json::from_str(&ask).unwrap() else { panic!("carried") };
        assert!(matches!(*msg, HavenMessage::SyncRequest { rl: None, .. }));
        act_as_0160(dev, false);
        assert!(read(post).contains("\"im\""));
    }
}
