//! The author's imprint on a channel post (`removal_types::Imprint`): made once for every
//! version this device sends, judged at every way in, kept beside the version the row
//! holds. It proves later who posted something to somebody who never gets the words.
//!
//! A post never waits for it and is never lost over it: where none can be made the post
//! leaves without one, and readers find whom it names by name, as in Hollow 0.16.

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;

use super::mentions::Named;
use super::post_proof::Version;
use super::removal_types::{Imprint, Mention, MAX_MENTIONS};
use super::removal_wire::{NoImprint, PostVersion, WireFile, WireImprint};
use super::types::{SyncMessageItem, VideoThumbRef};
use crate::crdt::operations::DevProof;
use crate::crdt::verdict::PostGate;
use crate::identity::native_identity::NativeKeypair;

/// An imprint the post's author and its own device signed for exactly this version: the
/// only kind a row keeps.
#[derive(Debug, Clone)]
pub(crate) struct Judged(Box<WireImprint>);

impl Judged {
    pub(crate) fn wire(&self) -> &WireImprint {
        &self.0
    }

    pub(crate) fn to_wire(&self) -> Option<Box<WireImprint>> {
        Some(self.0.clone())
    }
}

/// What a live post or edit carries beside its signature, as it came.
#[derive(Default)]
pub(crate) struct Proofs {
    pub dev: Option<Box<DevProof>>,
    pub im: Option<Box<WireImprint>>,
}

impl From<Option<Box<DevProof>>> for Proofs {
    fn from(dev: Option<Box<DevProof>>) -> Self {
        Self { dev, im: None }
    }
}

/// The version `v` as an imprint is judged against it. `None` for a post without an id.
pub(crate) fn of_version<'a>(v: &Version<'a>) -> Option<PostVersion<'a>> {
    Some(PostVersion {
        author: v.sender,
        mid: v.x.mid?,
        ts: v.ts,
        edited_at: v.edited_at,
        order_us: v.x.order_us,
        reply_to: v.x.reply_to,
        album: v.x.album,
        file_id: v.x.file_id,
        text: v.text,
    })
}

fn salt() -> Option<String> {
    let mut salt = [0u8; 32];
    getrandom::fill(&mut salt).ok()?;
    Some(B64.encode(salt))
}

/// What the file id of a post we send hashes from. The salt is fresh, so call it once per
/// version.
pub(crate) fn file_words(sha256: &str, size: u64, name: &str, ext: &str, vthumb: Option<&VideoThumbRef>) -> Option<Box<WireFile>> {
    Some(Box::new(WireFile {
        nsalt: salt()?,
        sha256: sha256.to_owned(),
        size,
        name: name.to_owned(),
        ext: ext.to_owned(),
        vthumb: vthumb.cloned(),
        vsha: vthumb.and_then(|v| videos::sha256_of(&v.cid)),
    }))
}

/// [`file_words`] for an edit of post `mid`: what its held imprint says, else its file card.
/// A card another device of ours received can lack what the id hashes, and the edit then
/// goes without an imprint.
pub(crate) fn file_words_again(store: &crate::storage::MessageStore, mid: &str, file_id: &str) -> Option<Box<WireFile>> {
    if let Some(file) = store.channel_imprint(mid).and_then(|im| im.file) {
        return Some(Box::new(WireFile { nsalt: salt()?, ..*file }));
    }
    let card = store.get_file_metadata(file_id).ok().flatten()?;
    file_words(card.sha256.as_deref()?, card.size_bytes, &card.file_name, &card.file_ext, card.video_thumb.as_ref())
}

/// Our imprint of `v`, a version our master signs. `None`, with a log line, where it cannot
/// be made: the post then leaves without one.
pub(crate) fn make(master: &NativeKeypair, device: &NativeKeypair, v: &Version, named: &Named, file: Option<Box<WireFile>>) -> Option<Judged> {
    let made = make_for(master, device, v, named, file);
    if made.is_none() {
        hollow_log!("[HOLLOW-IMPRINT] No imprint could be made for {:?} in {}/{}: it leaves without one", v.x.mid, v.sid, v.cid);
    }
    made
}

fn make_for(master: &NativeKeypair, device: &NativeKeypair, v: &Version, named: &Named, file: Option<Box<WireFile>>) -> Option<Judged> {
    let post = of_version(v)?;
    let unsigned = B64.encode([0u8; 64]);
    let mut im = WireImprint {
        v: None,
        tsalt: salt()?,
        sig: unsigned.clone(),
        dev: device.peer_id(),
        dsig: unsigned,
        all: named.everyone,
        at: named.people.clone(),
        file,
        x: String::new(),
    };
    let (facts, imprint) = im.of(&post).ok()?;
    let hash = imprint.hash(v.sid, v.cid, v.sender, &facts)?;
    im.sig = B64.encode(master.sign(Imprint::master_statement(&hash).as_bytes()));
    im.dsig = B64.encode(device.sign(Imprint::device_statement(&hash).as_bytes()));
    Some(Judged(Box::new(im)))
}

/// Whether author and device signed `im` for exactly this version: WHO, never whether the
/// device still counted ([`uncounted`]).
pub(crate) fn judge(im: Box<WireImprint>, sid: &str, cid: &str, post: &PostVersion) -> Result<Judged, NoImprint> {
    let (facts, imprint) = im.of(post)?;
    if imprint.holds(sid, cid, post.author, &facts) { Ok(Judged(im)) } else { Err(NoImprint::Wrong) }
}

/// Whether `im` names a device that may not speak for this version: another than the post's
/// own proof `dev`, or one the post gate does not count at its date.
pub(crate) fn uncounted(gate: &PostGate, author: &str, im: &WireImprint, dev: Option<&DevProof>, date: i64) -> bool {
    dev.is_some_and(|d| d.device != im.dev) || !gate.allows(&super::resolver::resolve(author), Some(&im.dev), date)
}

/// A LIVE version's imprint. `Err` = refuse the version: it came from its author's own
/// device, so nobody on the way spoiled it. `dev` = the version's verified proof.
pub(crate) fn live(gate: &PostGate, v: &Version, dev: Option<&DevProof>, im: Option<Box<WireImprint>>) -> Result<Option<Judged>, ()> {
    let (Some(im), Some(post)) = (im, of_version(v)) else { return Ok(None) };
    let refuse = |why: &str| {
        hollow_log!("[HOLLOW-SECURITY] REJECTED {:?} in {}/{} by {}: {why}", v.x.mid, v.sid, v.cid, v.sender);
        Err(())
    };
    match judge(im, v.sid, v.cid, &post) {
        Ok(im) if uncounted(gate, v.sender, im.wire(), dev, v.date()) => refuse("its imprint is by a device that may not speak for it"),
        Ok(im) => Ok(Some(im)),
        Err(NoImprint::Absent) => Ok(None),
        Err(NoImprint::Wrong) => refuse("its imprint does not fit it"),
    }
}

/// The imprint a page item carries when its signatures hold. The device rule ran before
/// (`post_proof::filter_page`); this is asked only for a version about to be stored.
pub(crate) fn of_item(sid: &str, cid: &str, item: &SyncMessageItem) -> Option<Judged> {
    let im = item.im.clone()?;
    let post = PostVersion {
        author: &item.s,
        mid: item.mid.as_deref()?,
        ts: item.ts,
        edited_at: item.edited_at,
        order_us: item.order_us,
        reply_to: item.reply_to.as_deref(),
        album: item.album.as_deref(),
        file_id: item.file_id.as_deref(),
        text: &item.t,
    };
    judge(im, sid, cid, &post)
        .inspect_err(|why| {
            if *why == NoImprint::Wrong {
                hollow_log!("[HOLLOW-SECURITY] Dropped a synced imprint that does not fit {:?} in {sid}/{cid}", item.mid);
            }
        })
        .ok()
}

/// The list of mentions as an imprint holds it: at most [`MAX_MENTIONS`], each by a whole
/// peer id, and nothing else an imprint could not carry.
pub(crate) fn list_fits(people: &[Mention]) -> bool {
    people.len() <= MAX_MENTIONS && people.iter().all(|m| super::removal_types::is_peer(&m.person))
}

/// SHA-256 of the videos this device uploaded, by vault content id, until their posts are
/// signed: the post names a video only by its ciphertext.
pub(crate) mod videos {
    use std::collections::VecDeque;
    use std::sync::Mutex;

    /// More than any album sends at once.
    const KEPT: usize = 64;
    static HASHED: Mutex<VecDeque<(String, String)>> = Mutex::new(VecDeque::new());

    pub(crate) fn note(content_id: &str, sha256: String) {
        let mut kept = HASHED.lock().unwrap_or_else(|e| e.into_inner());
        kept.retain(|(cid, _)| cid != content_id);
        kept.push_back((content_id.to_owned(), sha256));
        if kept.len() > KEPT {
            kept.pop_front();
        }
    }

    pub(super) fn sha256_of(content_id: &str) -> Option<String> {
        let kept = HASHED.lock().unwrap_or_else(|e| e.into_inner());
        kept.iter().find(|(cid, _)| cid == content_id).map(|(_, sha)| sha.clone())
    }
}

#[cfg(test)]
#[path = "imprint_tests.rs"]
mod tests;
