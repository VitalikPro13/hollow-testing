//! How imprints and removal entries travel and are stored, FROZEN with
//! [`super::removal_types`]: signed bytes ride in base64 exactly as they were signed, and
//! what may be erased later rides beside them. Every field is optional to an older build.

// Built on by the staff removal tracks (T1 to T3); until they land only tests call it.
#![allow(dead_code)]

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use serde::{Deserialize, Deserializer, Serialize};

use super::file_commit::{file_id_for, is_committed_id, FileCommit};
use super::removal_types::*;
use super::types::{SyncMessageItem, VideoThumbRef};

fn hash_from(hex: &str) -> Option<Hash> {
    let lower = hex.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b));
    hex::decode(hex).ok().filter(|_| lower)?.try_into().ok()
}

fn fixed<const N: usize>(b64: &str) -> Option<[u8; N]> {
    B64.decode(b64).ok()?.try_into().ok()
}

fn present(slot: Option<&str>) -> Option<String> {
    slot.filter(|s| !s.is_empty()).map(str::to_owned)
}

/// The author's imprint on a post or an edit, with everything its signature covers that
/// the post itself does not say. The salts, the file's name, extension and video stay with the
/// text and the file: none of them enters an entry, evidence or a removed post's item.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct WireImprint {
    /// Absent today; a later layout says so here, and this build takes it for no imprint.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub v: Option<serde_json::Value>,
    pub tsalt: String,
    pub sig: String,
    /// The signing device.
    pub dev: String,
    pub dsig: String,
    /// The post is for everybody.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub all: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub at: Vec<Mention>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub file: Option<Box<WireFile>>,
    /// [`Imprint::ext`] in base64: signed and passed on, never read here.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub x: String,
}

/// What a file post's id hashes from, so the imprint is judged before the card arrives.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct WireFile {
    pub nsalt: String,
    pub sha256: String,
    pub size: u64,
    pub name: String,
    pub ext: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vthumb: Option<VideoThumbRef>,
    /// The whole video's SHA-256, beside `vthumb` only.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vsha: Option<String>,
}

/// The fields of a post version its imprint is judged against.
#[derive(Debug, Clone, Copy)]
pub(crate) struct PostVersion<'a> {
    /// The author's MASTER.
    pub author: &'a str,
    pub mid: &'a str,
    pub ts: i64,
    pub edited_at: Option<i64>,
    pub order_us: Option<i64>,
    pub reply_to: Option<&'a str>,
    pub album: Option<&'a str>,
    pub file_id: Option<&'a str>,
    pub text: &'a str,
}

/// Why an imprint says nothing about a post.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum NoImprint {
    /// As if it were not there: nothing is held against the post.
    Absent,
    /// It contradicts the post: refused live, dropped in sync.
    Wrong,
}

struct Values {
    text_salt: Salt,
    sig: Sig,
    device_sig: Sig,
    file: Option<(Salt, Hash, Option<Hash>)>,
    ext: Vec<u8>,
}

/// Whether every name of a file, all of them the author's to choose, is within its limit.
fn names_fit(name: &str, ext: &str, video: Option<&VideoThumbRef>) -> bool {
    let video = video.map_or(["", "", ""], |v| [&v.cid, &v.ext, &v.name]);
    [name, ext].into_iter().chain(video).all(|n| n.len() <= MAX_NAME_BYTES)
}

impl WireImprint {
    /// `None` = not a layout of this build, which counts as absent wherever it arrives.
    fn values(&self) -> Option<Values> {
        let file = match self.file.as_deref() {
            None => None,
            Some(f) => {
                if !names_fit(&f.name, &f.ext, f.vthumb.as_ref()) || (f.vsha.is_some() && f.vthumb.is_none()) {
                    return None;
                }
                let video = f.vsha.as_deref().map(hash_from);
                if video == Some(None) {
                    return None;
                }
                Some((fixed(&f.nsalt)?, hash_from(&f.sha256)?, video.flatten()))
            }
        };
        let known = self.v.is_none()
            && self.at.len() <= MAX_MENTIONS
            && self.at.iter().all(|m| is_peer(&m.person))
            && is_peer(&self.dev)
            && self.x.len() <= MAX_VERSION_EXT_BYTES.div_ceil(3) * 4;
        known.then_some(())?;
        let ext = B64.decode(&self.x).ok().filter(|x| x.len() <= MAX_VERSION_EXT_BYTES)?;
        Some(Values { text_salt: fixed(&self.tsalt)?, sig: fixed(&self.sig)?, device_sig: fixed(&self.dsig)?, file, ext })
    }

    pub(crate) fn readable(&self) -> bool {
        self.values().is_some()
    }

    /// The statement this imprint makes about `post`, unverified: [`Imprint::holds`] says
    /// whether the author signed it.
    pub(crate) fn of(&self, post: &PostVersion) -> Result<(PostFacts, Imprint), NoImprint> {
        let values = self.values().ok_or(NoImprint::Absent)?;
        let file_id = post.file_id.filter(|id| !id.is_empty());
        let (file, name, video_sha256) = match (file_id, self.file.as_deref(), values.file) {
            (None, None, _) => (None, None, None),
            // An older id commits to nothing, so nothing here could be checked against it.
            (Some(id), _, _) if !is_committed_id(id) => return Err(NoImprint::Absent),
            (Some(id), Some(f), Some((name_salt, sha256, video_sha256))) => {
                let commit = FileCommit {
                    author: post.author, mid: post.mid, size: f.size, sha256: &f.sha256,
                    name: &f.name, ext: &f.ext, vthumb: f.vthumb.as_ref(),
                };
                if file_id_for(&commit) != id {
                    return Err(NoImprint::Wrong);
                }
                (Some(FileFacts { sha256: Some(sha256), size: f.size }), Some(name_value(&name_salt, id, &f.name)), video_sha256)
            }
            _ => return Err(NoImprint::Wrong),
        };
        let facts = PostFacts {
            mid: post.mid.to_owned(),
            ts: post.ts,
            order_us: post.order_us,
            reply_to: present(post.reply_to),
            album: present(post.album),
            file,
        };
        let imprint = Imprint {
            edited_at: post.edited_at,
            text: text_value(&values.text_salt, post.text),
            mentions: mention_value(&values.text_salt, self.all, &self.at),
            name,
            video_sha256,
            ext: values.ext,
            device: self.dev.clone(),
            sig: values.sig,
            device_sig: values.device_sig,
        };
        Ok((facts, imprint))
    }
}

/// `deserialize_with` for an `im` slot: whatever stands there, its carrier still parses,
/// and what this build cannot read is dropped as if absent, so one odd item never costs a
/// page and a later layout can be introduced.
pub(crate) fn readable_im<'de, D: Deserializer<'de>>(d: D) -> Result<Option<Box<WireImprint>>, D::Error> {
    Ok(lenient::<_, WireImprint>(d)?.filter(WireImprint::readable).map(Box::new))
}

/// The same for the `rm` slot of a page item.
pub(crate) fn readable_rm<'de, D: Deserializer<'de>>(d: D) -> Result<Option<Box<RemovedItem>>, D::Error> {
    Ok(lenient::<_, RemovedItem>(d)?.filter(|rm| hash_from(&rm.id).is_some()).map(Box::new))
}

fn lenient<'de, D: Deserializer<'de>, T: serde::de::DeserializeOwned>(d: D) -> Result<Option<T>, D::Error> {
    Ok(serde_json::from_value(serde_json::Value::deserialize(d)?).ok())
}

/// A list that passes on what OTHER people wrote: each element is read for itself, and one
/// that has another shape or stands past `MAX` is dropped and counted, never costing its
/// neighbours. `MAX` binds while reading, since an empty element weighs far more in memory
/// than on the wire.
#[derive(Debug, Clone, PartialEq)]
pub(crate) struct Each<T, const MAX: usize> {
    pub kept: Vec<T>,
    pub odd: usize,
}

impl<T, const MAX: usize> Default for Each<T, MAX> {
    fn default() -> Self {
        Vec::new().into()
    }
}

impl<T, const MAX: usize> From<Vec<T>> for Each<T, MAX> {
    fn from(kept: Vec<T>) -> Self {
        Self { kept, odd: 0 }
    }
}

impl<T, const MAX: usize> Each<T, MAX> {
    pub(crate) fn is_empty(&self) -> bool {
        self.kept.is_empty()
    }
}

impl<T: Serialize, const MAX: usize> Serialize for Each<T, MAX> {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        self.kept.serialize(s)
    }
}

impl<'de, T: serde::de::DeserializeOwned, const MAX: usize> Deserialize<'de> for Each<T, MAX> {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let mut each = Self::default();
        one_by_one(d, |item| match item {
            Some(item) if each.kept.len() < MAX => each.kept.push(item),
            _ => each.odd += 1,
        })?;
        Ok(each)
    }
}

/// Hands over the elements of a list as they are read, `None` for one that is no `T`.
fn one_by_one<'de, D: Deserializer<'de>, T: serde::de::DeserializeOwned>(d: D, take: impl FnMut(Option<T>)) -> Result<(), D::Error> {
    struct Items<T, F>(F, std::marker::PhantomData<T>);
    impl<'de, T: serde::de::DeserializeOwned, F: FnMut(Option<T>)> serde::de::Visitor<'de> for Items<T, F> {
        type Value = ();
        fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
            f.write_str("a list")
        }
        fn visit_seq<A: serde::de::SeqAccess<'de>>(mut self, mut seq: A) -> Result<(), A::Error> {
            while let Some(item) = seq.next_element::<serde_json::Value>()? {
                (self.0)(serde_json::from_value(item).ok());
            }
            Ok(())
        }
    }
    d.deserialize_seq(Items(take, std::marker::PhantomData))
}

/// The `posts` of an entry: the PLACE names the block, so an odd element stays as an empty
/// one, which means that its evidence did not come. One past [`MAX_BLOCKS`] is kept as a
/// sign, for which [`WireEntry::read`] refuses the entry.
fn in_place<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<WirePost>, D::Error> {
    let mut posts = Vec::new();
    one_by_one(d, |post: Option<WirePost>| {
        if posts.len() <= MAX_BLOCKS {
            posts.push(post.unwrap_or_default());
        }
    })?;
    Ok(posts)
}

/// Why an entry came without its body, as the device that answered says. It steers whom to
/// ask next and never what we may see.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum NoBody {
    /// It holds the body and judged that we cannot see the channel.
    Hidden,
    /// It does not hold the body itself: ask another.
    Missing,
}

/// What a page item carries in a removed post's place, instead of its words.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct RemovedItem {
    /// The entry that removed it, 64 hex.
    pub id: String,
    /// Evidence block (base64); its own imprint proves it where the entry names no posts.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ev: Option<String>,
}

/// One entry on its way or at rest.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub(crate) struct WireEntry {
    pub head: String,
    pub sig: String,
    pub dsig: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub body: Option<String>,
    /// Beside an absent `body` only. Absent or unknown = no reason given, as [`NoBody::Missing`].
    #[serde(default, skip_serializing_if = "Option::is_none", deserialize_with = "lenient")]
    pub no_body: Option<NoBody>,
    /// One per evidence hash of the body, in its order, or none at all.
    #[serde(default, skip_serializing_if = "Vec::is_empty", deserialize_with = "in_place")]
    pub posts: Vec<WirePost>,
}

/// What travels with one evidence hash.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub(crate) struct WirePost {
    /// The signed block.
    #[serde(default, skip_serializing_if = "Option::is_none", deserialize_with = "lenient")]
    pub ev: Option<String>,
    /// Goes when the owner erases the text.
    #[serde(default, skip_serializing_if = "Option::is_none", deserialize_with = "lenient")]
    pub beside: Option<Beside>,
    /// A block in which another device supplies the imprint `ev` lacks
    /// ([`Evidence::completes`]); the first valid one stays.
    #[serde(default, skip_serializing_if = "Option::is_none", deserialize_with = "lenient")]
    pub im: Option<String>,
}

/// The clear name, extension and video of a removed file, unsigned: the name value of the
/// block proves the file id, which hashes all of them. Whose word that is, the author's or
/// the staff member's, the block says.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct Beside {
    pub file_id: String,
    pub name: String,
    pub ext: String,
    /// The salt of the block it fits: an imprint added later has the author's own.
    pub nsalt: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vthumb: Option<VideoThumbRef>,
}

impl PartialEq for Beside {
    fn eq(&self, other: &Self) -> bool {
        serde_json::to_value(self).ok() == serde_json::to_value(other).ok()
    }
}

impl Beside {
    /// Whether this is the file `evidence` speaks of. `author` = the post's master. Never for
    /// a file older than committed ids, whose name nothing could prove. With an added imprint
    /// ask its block first: what fits only the staff member's is still his word alone.
    pub(crate) fn fits(&self, author: &str, evidence: &Evidence) -> bool {
        let Some(FileFacts { sha256: Some(sha256), size }) = &evidence.post.file else { return false };
        if !names_fit(&self.name, &self.ext, self.vthumb.as_ref()) {
            return false;
        }
        let commit = FileCommit {
            author, mid: &evidence.post.mid, size: *size, sha256: &hex::encode(sha256),
            name: &self.name, ext: &self.ext, vthumb: self.vthumb.as_ref(),
        };
        file_id_for(&commit) == self.file_id
            && fixed(&self.nsalt).is_some_and(|salt| Some(name_value(&salt, &self.file_id, &self.name)) == evidence.name_value())
    }
}

impl WireEntry {
    /// Judges the entry as it came, bounded before anything is decoded.
    pub(crate) fn read(&self, server: &str) -> Result<Entry, Malformed> {
        const PAST: Malformed = Malformed("an entry past its limit");
        const TORN: Malformed = Malformed("an entry that is not base64");
        let blocks = || self.posts.iter().filter_map(|p| p.ev.as_deref());
        let encoded = self.head.len() + self.body.as_ref().map_or(0, String::len) + blocks().map(str::len).sum::<usize>();
        // Base64 of the limit, with up to four bytes of padding per part.
        if self.posts.len() > MAX_BLOCKS || encoded > MAX_ENTRY_BYTES / 3 * 4 + 4 * (3 + self.posts.len()) {
            return Err(PAST);
        }
        let raw = |s: &str| B64.decode(s).map_err(|_| TORN);
        let (head, sig, device_sig) = (raw(&self.head)?, fixed(&self.sig).ok_or(TORN)?, fixed(&self.dsig).ok_or(TORN)?);
        let body = self.body.as_deref().map(raw).transpose()?;
        let evidence = self.posts.iter().map(|p| p.ev.as_deref().map(raw).transpose()).collect::<Result<Vec<_>, _>>()?;
        Entry::read(server, &EntryBytes {
            head: &head, sig: &sig, device_sig: &device_sig, body: body.as_deref(),
            evidence: evidence.iter().map(Option::as_deref).collect(),
        })
    }

    /// What goes to EVERY member where the channel is restricted. It gives no reason: some of
    /// them may see the channel, and nobody judged which.
    pub(crate) fn head_alone(&self) -> Self {
        Self { body: None, no_body: None, posts: Vec::new(), ..self.clone() }
    }

    /// The answer to one member who may not see the channel, or whose body we lack ourselves.
    pub(crate) fn withheld(&self) -> Self {
        let why = if self.body.is_some() { NoBody::Hidden } else { NoBody::Missing };
        Self { no_body: Some(why), ..self.head_alone() }
    }
}

/// [`Head`] as JSON.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct WireHead {
    pub chain: String,
    pub n: u64,
    pub hash: String,
}

impl WireHead {
    pub(crate) fn of(head: &Head) -> Self {
        Self { chain: hex::encode(head.chain), n: head.n, hash: hex::encode(head.hash) }
    }

    pub(crate) fn head(&self) -> Option<Head> {
        Some(Head { chain: hash_from(&self.chain)?, n: self.n, hash: hash_from(&self.hash)? })
    }
}

/// Asks for the hashes of one chain from number `from` on: how a fork is found.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct LineAsk {
    pub chain: String,
    pub from: u64,
}

/// The answer: `hashes[0]` stands at number `from`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct Line {
    pub chain: String,
    pub from: u64,
    pub hashes: Vec<String>,
}

/// One removed post's words, for the Archive alone.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct RemovedText {
    pub mid: String,
    /// The author's MASTER.
    pub author: String,
    /// Each is proven for itself, so an odd one costs no other.
    pub versions: Each<TextVersion, { MAX_EARLIER_VERSIONS + 1 }>,
}

/// One version of it: words and salt where an imprint proves them, else `item`, the post
/// with its original signature.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub(crate) struct TextVersion {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub edited_at: Option<i64>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub text: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tsalt: Option<String>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub all: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub at: Vec<Mention>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub item: Option<Box<SyncMessageItem>>,
}

impl TextVersion {
    /// Whether these are the words and mentions `imprint` was made over.
    pub(crate) fn proven_by(&self, imprint: &Imprint) -> bool {
        self.edited_at == imprint.edited_at
            && self.tsalt.as_deref().and_then(fixed).is_some_and(|salt| {
                text_value(&salt, &self.text) == imprint.text && mention_value(&salt, self.all, &self.at) == imprint.mentions
            })
    }
}

#[cfg(test)]
#[path = "removal_wire_tests.rs"]
mod tests;
