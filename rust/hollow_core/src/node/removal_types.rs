//! Formats of staff removal, FROZEN: the author's imprint, the removal log's entries and
//! what travels with them. Layouts and the reason for each: `staff-removal/DESIGN.md`,
//! "Formats". `test/imprint_vectors.json` and `test/removal_vectors.json` pin every byte
//! and are written by `scripts/removal_vectors.py`, never by this code.
//!
//! Encoding: integers big endian, a string or byte string behind its u32 length, an
//! optional value behind one byte 0 or 1, a list behind its u32 count, hashes and keys
//! bare. Every hash starts with its own domain and length-prefixes each part.

// Built on by the staff removal tracks (T1 to T3); until they land only tests call it.
#![allow(dead_code)]

use sha2::{Digest, Sha256};

use super::crypto_handler::{is_album_id_shape, is_signed_id_shape, MAX_FUTURE_SKEW_MS};

// -- Limits --

/// Head, body and evidence blocks of one entry together, as encoded here, for every later
/// kind too: a build refuses what is past ITS limit, and the chain stops there.
pub(crate) const MAX_ENTRY_BYTES: usize = 40 * 1024;
pub(crate) const MAX_ENTRY_POSTS: usize = 10;
/// Evidence blocks a body of ANY kind names, so a later kind has room.
pub(crate) const MAX_BLOCKS: usize = 1024;
pub(crate) const MAX_REASON_CHARS: usize = 200;
/// Imprints of versions before the removed one, per post.
pub(crate) const MAX_EARLIER_VERSIONS: usize = 8;
pub(crate) const MAX_MENTIONS: usize = 50;
/// A file name, an extension or a video's content id, in bytes: past any file system's own
/// limit, so no name a person can send falls outside.
pub(crate) const MAX_NAME_BYTES: usize = 1024;
/// Posts one `EraseText` or `PutBack` names; the byte limit binds as well.
pub(crate) const MAX_NAMED_POSTS: usize = 400;
/// Chains one `Confirm` or `End` names.
pub(crate) const MAX_BODY_HEADS: usize = 400;
pub(crate) const MAX_HEAD_EXT_BYTES: usize = 1024;
pub(crate) const MAX_VERSION_EXT_BYTES: usize = 256;

/// Posts a staff member removes a day, over all devices, by arrival.
pub(crate) const PACE_POSTS_PER_DAY: u32 = 300;
/// What one `RemovePerson` counts toward [`PACE_POSTS_PER_DAY`].
pub(crate) const PACE_REMOVE_PERSON: u32 = 30;
/// `End`s a day per writer: closing a chain is urgent, so it never waits for the posts' day.
pub(crate) const PACE_ENDS_PER_DAY: u32 = 30;
/// Chains one person's devices may begin a day, those an `End` begins left out: every chain is
/// a head all members compare and name for good.
pub(crate) const PACE_CHAINS_PER_DAY: u32 = 10;
/// Posts a day by one person after which the owner hears of it.
pub(crate) const PACE_NOTICE_POSTS: u32 = 50;
/// Entries of one staff member stored while they wait to count.
pub(crate) const MAX_WAITING_ENTRIES: usize = 300;
/// Entries stored for everybody together who holds no staff right now and for whom nobody
/// vouched: any member can sign entries of his own.
pub(crate) const MAX_RIGHTLESS_ENTRIES: usize = 1000;
/// How far back a moderator's `RemovePerson` reaches.
pub(crate) const MODERATOR_REACH_MS: i64 = 7 * DAY_MS;
/// How long an entry is held before a `Confirm` may vouch for it, and what a demotion may
/// put back.
pub(crate) const SETTLE_MS: i64 = DAY_MS;
const DAY_MS: i64 = 24 * 60 * 60 * 1000;
/// How far a date in an entry may lie ahead: what a live post is allowed.
pub(crate) const CLOCK_ALLOWANCE_MS: i64 = MAX_FUTURE_SKEW_MS;

/// Entries of one page or live envelope; a reader drops what stands past it.
pub(crate) const PAGE_ENTRIES: usize = 200;
/// Encoded bytes after which a page ends; it always carries at least one entry.
pub(crate) const PAGE_BYTES: usize = 512 * 1024;
/// JSON of one live `RemovalEntries`, so its sealed frame still enters a relay ring
/// (256 KiB). Past it `Beside` is left out first: members ask for it by entry id.
pub(crate) const LIVE_ENVELOPE_BYTES: usize = 180 * 1024;
/// Heads in one ask or page, and hashes of one chain's line in a page.
pub(crate) const MAX_WIRE_HEADS: usize = 1024;
pub(crate) const MAX_LINE_HASHES: usize = 4096;
/// Entries asked for by id at once.
pub(crate) const MAX_WANTED: usize = 200;

pub(crate) const TEXT_ASK_IDS: usize = 50;
pub(crate) const TEXT_ASKS_PER_MINUTE: u32 = 6;
/// Text bytes in one answer, before JSON; past it `RemovedTextPage.more` is set.
pub(crate) const TEXT_PAGE_BYTES: usize = 256 * 1024;
pub(crate) const TEXT_HOLDERS_PER_CONNECTION: usize = 3;
/// How long after a removal its text is asked for.
pub(crate) const TEXT_ASK_DAYS: i64 = 30;

/// Never raised: a build refuses any other, so the chain would stop there. Changes go into
/// kinds and extensions.
pub(crate) const HEAD_VERSION: u16 = 1;

pub(crate) type Hash = [u8; 32];
pub(crate) type Salt = [u8; 32];
pub(crate) type Sig = [u8; 64];
pub(crate) const NO_HASH: Hash = [0; 32];

/// Why bytes are no valid format.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Malformed(pub &'static str);

type Read<T> = Result<T, Malformed>;

fn need(ok: bool, why: &'static str) -> Read<()> {
    if ok { Ok(()) } else { Err(Malformed(why)) }
}

// -- Encoding --

/// `SHA-256` over `domain` and `parts`, each length-prefixed.
fn digest(domain: &str, parts: &[&[u8]]) -> Hash {
    let mut h = Sha256::new();
    for part in std::iter::once(domain.as_bytes()).chain(parts.iter().copied()) {
        h.update((part.len() as u32).to_be_bytes());
        h.update(part);
    }
    h.finalize().into()
}

#[derive(Default)]
struct Put(Vec<u8>);

impl Put {
    fn u8(&mut self, v: u8) -> &mut Self {
        self.0.push(v);
        self
    }
    fn u16(&mut self, v: u16) -> &mut Self {
        self.0.extend(v.to_be_bytes());
        self
    }
    fn u32(&mut self, v: u32) -> &mut Self {
        self.0.extend(v.to_be_bytes());
        self
    }
    fn u64(&mut self, v: u64) -> &mut Self {
        self.0.extend(v.to_be_bytes());
        self
    }
    fn i64(&mut self, v: i64) -> &mut Self {
        self.0.extend(v.to_be_bytes());
        self
    }
    fn raw(&mut self, v: &[u8]) -> &mut Self {
        self.0.extend(v);
        self
    }
    fn bytes(&mut self, v: &[u8]) -> &mut Self {
        self.u32(v.len() as u32).raw(v)
    }
    fn str(&mut self, v: &str) -> &mut Self {
        self.bytes(v.as_bytes())
    }
    fn opt<T>(&mut self, v: Option<T>, put: impl FnOnce(&mut Self, T)) -> &mut Self {
        match v {
            None => self.u8(0),
            Some(v) => {
                self.u8(1);
                put(self, v);
                self
            }
        }
    }
    fn list<T>(&mut self, v: &[T], mut put: impl FnMut(&mut Self, &T)) -> &mut Self {
        self.u32(v.len() as u32);
        for item in v {
            put(self, item);
        }
        self
    }
}

/// A reader that takes exactly one encoding of each value.
struct Take<'a>(&'a [u8]);

impl<'a> Take<'a> {
    fn raw(&mut self, n: usize) -> Read<&'a [u8]> {
        let (head, rest) = self.0.split_at_checked(n).ok_or(Malformed("cut short"))?;
        self.0 = rest;
        Ok(head)
    }
    fn array<const N: usize>(&mut self) -> Read<[u8; N]> {
        self.raw(N)?.try_into().map_err(|_| Malformed("cut short"))
    }
    fn u8(&mut self) -> Read<u8> {
        Ok(self.array::<1>()?[0])
    }
    fn flag(&mut self) -> Read<bool> {
        match self.u8()? {
            0 => Ok(false),
            1 => Ok(true),
            _ => Err(Malformed("a flag that is neither 0 nor 1")),
        }
    }
    fn u16(&mut self) -> Read<u16> {
        self.array().map(u16::from_be_bytes)
    }
    fn u32(&mut self) -> Read<u32> {
        self.array().map(u32::from_be_bytes)
    }
    fn u64(&mut self) -> Read<u64> {
        self.array().map(u64::from_be_bytes)
    }
    fn i64(&mut self) -> Read<i64> {
        self.array().map(i64::from_be_bytes)
    }
    fn bytes(&mut self) -> Read<&'a [u8]> {
        let n = self.u32()? as usize;
        self.raw(n)
    }
    fn str(&mut self) -> Read<String> {
        std::str::from_utf8(self.bytes()?).map(str::to_owned).map_err(|_| Malformed("not UTF-8"))
    }
    fn opt<T>(&mut self, take: impl FnOnce(&mut Self) -> Read<T>) -> Read<Option<T>> {
        if self.flag()? { take(self).map(Some) } else { Ok(None) }
    }
    fn list<T>(&mut self, max: usize, mut take: impl FnMut(&mut Self) -> Read<T>) -> Read<Vec<T>> {
        let n = self.u32()? as usize;
        need(n <= max, "a list past its limit")?;
        (0..n).map(|_| take(self)).collect()
    }
    fn done(self) -> Read<()> {
        need(self.0.is_empty(), "bytes after the end")
    }
}

/// Whether `id` is a peer id an Ed25519 key derives, the only spelling of it. The length
/// first: base58 decodes in quadratic time, and a stranger chose these characters.
pub(super) fn is_peer(id: &str) -> bool {
    crate::crdt::peer_id_shape(id) && crate::crypto::safety_number::pubkey_from_peer_id(id).is_some()
}

fn signed_by(id: &str, sig: &Sig, statement: &str) -> bool {
    use base64::Engine as _;
    is_peer(id) && super::post_proof::signed_by(id, &base64::engine::general_purpose::STANDARD.encode(sig), statement)
}

// -- The imprint --

/// One mention: where it stands in the text, counted in Unicode scalar values from the
/// `@`, how many it covers, and the MASTER it names.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub(crate) struct Mention {
    #[serde(rename = "p")]
    pub place: u32,
    #[serde(rename = "n")]
    pub length: u32,
    #[serde(rename = "id")]
    pub person: String,
}

/// What a kept text is proven by; the salt goes only where the text goes.
pub(crate) fn text_value(text_salt: &Salt, text: &str) -> Hash {
    digest("hollow-text1", &[text_salt, text.as_bytes()])
}

/// File id and clear name under one salt: the id hashes the name, so either alone would
/// let anybody test names.
pub(crate) fn name_value(name_salt: &Salt, file_id: &str, name: &str) -> Hash {
    digest("hollow-name1", &[name_salt, file_id.as_bytes(), name.as_bytes()])
}

/// Salted with the TEXT salt: members and places are few enough to try, so a bare hash
/// would tell a later joiner whom a removed post named.
pub(crate) fn mention_value(text_salt: &Salt, everyone: bool, mentions: &[Mention]) -> Hash {
    let mut list = Put::default();
    list.u8(everyone.into()).list(mentions, |p, m| {
        p.u32(m.place).u32(m.length).str(&m.person);
    });
    digest("hollow-at1", &[text_salt, &list.0])
}

/// The fields of a post no edit changes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct PostFacts {
    pub mid: String,
    /// The post's own date, never an edit's.
    pub ts: i64,
    pub order_us: Option<i64>,
    /// `None` for absent AND empty, as every reader of the slot treats them.
    pub reply_to: Option<String>,
    pub album: Option<String>,
    pub file: Option<FileFacts>,
}

/// The extension is not here: it can hold any words of the file's name, and nobody could
/// erase it. [`super::removal_wire::Beside`] carries it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct FileFacts {
    /// `None` only for a file older than committed ids; never beside an imprint.
    pub sha256: Option<Hash>,
    pub size: u64,
}

/// The author's statement over one version of a post, as evidence keeps it: values only,
/// no salt, no file id, no name, no extension of the file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Imprint {
    /// `None` = the post as sent.
    pub edited_at: Option<i64>,
    pub text: Hash,
    pub mentions: Hash,
    /// Present exactly when the post has a file.
    pub name: Option<Hash>,
    /// The whole video the file is the poster of. The file id does not bind it, so two
    /// versions may differ, and until the video itself is hashed it is the author's word.
    pub video_sha256: Option<Hash>,
    /// Facts a later build signs, at most [`MAX_VERSION_EXT_BYTES`]. Only values that answer
    /// no guess may stand here: later joiners read it, and it outlives `EraseText`.
    pub ext: Vec<u8>,
    pub device: String,
    pub sig: Sig,
    pub device_sig: Sig,
}

impl PostFacts {
    fn check(&self) -> Read<()> {
        need(is_signed_id_shape(&self.mid), "a post id of the wrong shape")?;
        need(self.reply_to.as_deref().is_none_or(is_signed_id_shape), "a reply target of the wrong shape")?;
        need(self.album.as_deref().is_none_or(is_album_id_shape), "an album of the wrong shape")
    }

    fn put(&self, p: &mut Put) {
        p.str(&self.mid).i64(self.ts);
        p.opt(self.order_us, |p, v| {
            p.i64(v);
        });
        for id in [&self.reply_to, &self.album] {
            p.opt(id.as_deref(), |p, v| {
                p.str(v);
            });
        }
        p.opt(self.file.as_ref(), |p, f| {
            p.opt(f.sha256, |p, v| {
                p.raw(&v);
            });
            p.u64(f.size);
        });
    }

    fn take(t: &mut Take) -> Read<Self> {
        let facts = Self {
            mid: t.str()?,
            ts: t.i64()?,
            order_us: t.opt(Take::i64)?,
            reply_to: t.opt(Take::str)?,
            album: t.opt(Take::str)?,
            file: t.opt(|t| Ok(FileFacts { sha256: t.opt(Take::array)?, size: t.u64()? }))?,
        };
        facts.check()?;
        Ok(facts)
    }
}

impl Imprint {
    /// What master and device sign, `None` when a field has no valid shape.
    pub(crate) fn hash(&self, server: &str, channel: &str, author: &str, post: &PostFacts) -> Option<Hash> {
        let shaped = is_signed_id_shape(server)
            && is_signed_id_shape(channel)
            && is_peer(author)
            && post.check().is_ok()
            && self.name.is_some() == post.file.is_some()
            && (self.video_sha256.is_none() || post.file.is_some())
            && self.ext.len() <= MAX_VERSION_EXT_BYTES
            && post.file.as_ref().is_none_or(|f| f.sha256.is_some());
        if !shaped {
            return None;
        }
        let mut p = Put::default();
        p.str(server).str(channel).str(author);
        post.put(&mut p);
        self.put_values(&mut p);
        Some(digest("hollow-imprint1", &[&p.0]))
    }

    pub(crate) fn master_statement(hash: &Hash) -> String {
        format!("hollow-imprint1:{}", hex::encode(hash))
    }

    pub(crate) fn device_statement(hash: &Hash) -> String {
        format!("hollow-imprint-dev1:{}", hex::encode(hash))
    }

    /// Whether author and device signed exactly this version. WHO, never whether the
    /// device still counted.
    pub(crate) fn holds(&self, server: &str, channel: &str, author: &str, post: &PostFacts) -> bool {
        self.hash(server, channel, author, post).is_some_and(|hash| {
            signed_by(author, &self.sig, &Self::master_statement(&hash))
                && signed_by(&self.device, &self.device_sig, &Self::device_statement(&hash))
        })
    }

    fn put_values(&self, p: &mut Put) {
        p.opt(self.edited_at, |p, v| {
            p.i64(v);
        });
        p.raw(&self.text).raw(&self.mentions);
        for hash in [self.name, self.video_sha256] {
            p.opt(hash, |p, v| {
                p.raw(&v);
            });
        }
        p.bytes(&self.ext);
    }

    fn put(&self, p: &mut Put) {
        self.put_values(p);
        p.str(&self.device).raw(&self.sig).raw(&self.device_sig);
    }

    fn take(t: &mut Take) -> Read<Self> {
        let imprint = Self {
            edited_at: t.opt(Take::i64)?,
            text: t.array()?,
            mentions: t.array()?,
            name: t.opt(Take::array)?,
            video_sha256: t.opt(Take::array)?,
            ext: t.bytes()?.to_vec(),
            device: t.str()?,
            sig: t.array()?,
            device_sig: t.array()?,
        };
        need(is_peer(&imprint.device), "an imprint by no device")?;
        Ok(imprint)
    }
}

// -- Evidence --

/// What an entry keeps of one removed post. No salt, file id, name or extension stands here.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Evidence {
    pub post: PostFacts,
    /// The version removed.
    pub edited_at: Option<i64>,
    /// Its imprint; `None` = only the staff member says so.
    pub imprint: Option<Imprint>,
    /// [`name_value`] of the file as the staff member's app saw it: his word, never the
    /// author's. Without it whoever passes the entry on could rename the file. Present
    /// exactly when there is no imprint and the file has its hash.
    pub staff_name: Option<Hash>,
    /// Versions before it, newest first. The post as first sent always stands among them
    /// when the writer holds it, else nine quick edits push the original out.
    pub earlier: Vec<Imprint>,
}

impl Evidence {
    /// Makes room in an entry past [`MAX_ENTRY_BYTES`]: leaves out the oldest version between
    /// the first and the removed one. `false` = none is left between, split the entry.
    pub(crate) fn drop_a_middle_version(&mut self) -> bool {
        let Some(at) = self.earlier.len().checked_sub(2) else { return false };
        self.earlier.remove(at);
        true
    }

    pub(crate) fn encode(&self) -> Vec<u8> {
        let mut p = Put::default();
        self.post.put(&mut p);
        p.opt(self.edited_at, |p, v| {
            p.i64(v);
        });
        p.opt(self.imprint.as_ref(), |p, i| i.put(p));
        p.opt(self.staff_name, |p, v| {
            p.raw(&v);
        });
        p.list(&self.earlier, |p, i| i.put(p));
        p.0
    }

    pub(crate) fn decode(bytes: &[u8]) -> Read<Self> {
        need(bytes.len() <= MAX_ENTRY_BYTES, "evidence past its limit")?;
        let mut t = Take(bytes);
        let evidence = Self {
            post: PostFacts::take(&mut t)?,
            edited_at: t.opt(Take::i64)?,
            imprint: t.opt(Imprint::take)?,
            staff_name: t.opt(Take::array)?,
            earlier: t.list(MAX_EARLIER_VERSIONS, Imprint::take)?,
        };
        t.done()?;
        let attested = evidence.imprint.is_none() && evidence.post.file.as_ref().is_some_and(|f| f.sha256.is_some());
        need(evidence.staff_name.is_some() == attested, "a staff name value out of its place")?;
        need(evidence.imprint.as_ref().is_none_or(|i| i.edited_at == evidence.edited_at), "an imprint of another version")?;
        let dates: Vec<_> = std::iter::once(evidence.edited_at).chain(evidence.earlier.iter().map(|i| i.edited_at)).collect();
        need(dates.windows(2).all(|w| w[0] > w[1]), "versions out of order")?;
        Ok(evidence)
    }

    /// What proves the file's name here: the author's own value, else the staff member's.
    pub(crate) fn name_value(&self) -> Option<Hash> {
        self.imprint.as_ref().map_or(self.staff_name, |i| i.name)
    }

    /// What an entry's body names a block by. Bound to its channel; the author stands beside
    /// it in the signed body, since a build that cannot read the kind must still check it.
    pub(crate) fn block_hash(server: &str, channel: &str, block: &[u8]) -> Hash {
        digest("hollow-evidence1", &[server.as_bytes(), channel.as_bytes(), block])
    }

    /// Whether every imprint in it is genuine; true for evidence without one.
    pub(crate) fn imprints_hold(&self, server: &str, channel: &str, author: &str) -> bool {
        self.imprint.iter().chain(&self.earlier).all(|i| i.holds(server, channel, author, &self.post))
    }

    /// Whether `self`, added by any device, supplies the imprint `staff`'s evidence lacks:
    /// the same post and version, and nothing more. Its other facts may differ: that is the
    /// author's word beside the staff member's, and it takes nothing away from it
    /// ([`super::removal_seam::FileSaid`]).
    pub(crate) fn completes(&self, staff: &Evidence, server: &str, channel: &str, author: &str) -> bool {
        staff.imprint.is_none()
            && self.imprint.is_some()
            && self.earlier.is_empty()
            && self.post.mid == staff.post.mid
            && self.edited_at == staff.edited_at
            && self.imprints_hold(server, channel, author)
    }
}

// -- The entry --

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u16)]
pub(crate) enum Kind {
    Remove = 1,
    RemovePerson = 2,
    EraseText = 3,
    ResetProfile = 4,
    AllowProfile = 5,
    PutBack = 6,
    Confirm = 7,
    End = 8,
}

impl Kind {
    pub(crate) fn of(n: u16) -> Option<Self> {
        use Kind::*;
        [Remove, RemovePerson, EraseText, ResetProfile, AllowProfile, PutBack, Confirm, End].into_iter().find(|k| *k as u16 == n)
    }
}

/// The rank a writer names in [`Signed::rank`], with room between for one a later build
/// adds: a value this build does not know compares as the number it is.
pub(crate) fn rank_of(role: &crate::crdt::operations::MemberRole) -> u8 {
    use crate::crdt::operations::MemberRole::*;
    match role {
        Member => 0,
        Moderator => 64,
        Admin => 128,
        Owner => u8::MAX,
    }
}

/// `nonce || SHA-256(..)[..16]` over the server, the staff member and the device, so a
/// chain names its writer and nobody writes under another's.
pub(crate) fn chain_id(server: &str, by: &str, device: &str, nonce: &[u8; 16]) -> Hash {
    let tag = digest("hollow-removal-chain1", &[server.as_bytes(), by.as_bytes(), device.as_bytes(), nonce]);
    let mut id = NO_HASH;
    id[..16].copy_from_slice(nonce);
    id[16..].copy_from_slice(&tag[..16]);
    id
}

/// Whether `chain` was made by `device` of `by` for `server`.
pub(crate) fn chain_is_of(chain: &Hash, server: &str, by: &str, device: &str) -> bool {
    chain.first_chunk::<16>().is_some_and(|nonce| chain_id(server, by, device, nonce) == *chain)
}

/// The signed part of an entry. Its hash is the entry's id and names the entry before it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Signed {
    pub server: String,
    /// The staff member's MASTER.
    pub by: String,
    pub device: String,
    /// The rank `by` held when he wrote ([`rank_of`]). The server state forgets it when he
    /// leaves or is demoted, so rules between two writers compare this alone. SECURITY: his
    /// own word, and this reader has no server state: the log holds it against the fold,
    /// and accepts [`u8::MAX`] from the owner only.
    pub rank: u8,
    pub chain: Hash,
    /// From 1.
    pub n: u64,
    /// [`NO_HASH`] exactly at `n` 1.
    pub prev: Hash,
    pub at: i64,
    /// Raw: a kind this build does not know is kept.
    pub kind: u16,
    pub body: Hash,
    /// Facts a later build signs, see [`Self::readable`].
    pub ext: Vec<u8>,
}

impl Signed {
    pub(crate) fn encode(&self) -> Vec<u8> {
        let mut p = Put::default();
        p.u16(HEAD_VERSION).str(&self.server).str(&self.by).str(&self.device).u8(self.rank).raw(&self.chain).u64(self.n);
        p.raw(&self.prev).i64(self.at).u16(self.kind).raw(&self.body).bytes(&self.ext);
        p.0
    }

    pub(crate) fn decode(bytes: &[u8]) -> Read<Self> {
        let mut t = Take(bytes);
        need(t.u16()? == HEAD_VERSION, "a head version this build cannot read")?;
        let head = Self {
            server: t.str()?,
            by: t.str()?,
            device: t.str()?,
            rank: t.u8()?,
            chain: t.array()?,
            n: t.u64()?,
            prev: t.array()?,
            at: t.i64()?,
            kind: t.u16()?,
            body: t.array()?,
            ext: t.bytes()?.to_vec(),
        };
        t.done()?;
        need(is_signed_id_shape(&head.server), "a server id of the wrong shape")?;
        need(is_peer(&head.by) && is_peer(&head.device), "a staff member or device that is no peer id")?;
        need(chain_is_of(&head.chain, &head.server, &head.by, &head.device), "a chain of another device")?;
        need(head.n > 0 && (head.n == 1) == (head.prev == NO_HASH), "a number that does not fit its predecessor")?;
        need(head.ext.len() <= MAX_HEAD_EXT_BYTES, "a head extension past its limit")?;
        Ok(head)
    }

    /// Whether this build may judge the entry: a first byte of 0 marks an extension it can
    /// ignore, any other one it must understand.
    pub(crate) fn readable(&self) -> bool {
        self.ext.first().is_none_or(|mark| *mark == 0)
    }

    pub(crate) fn id(&self) -> Hash {
        digest("hollow-removal1", &[&self.encode()])
    }

    pub(crate) fn master_statement(id: &Hash) -> String {
        format!("hollow-removal1:{}", hex::encode(id))
    }

    pub(crate) fn device_statement(id: &Hash) -> String {
        format!("hollow-removal-dev1:{}", hex::encode(id))
    }
}

/// Why something was removed. A code this build does not know is shown as [`Reason::OTHER`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Reason {
    pub code: u8,
    pub words: String,
}

impl Reason {
    pub(crate) const SPAM: u8 = 1;
    pub(crate) const HARASSMENT: u8 = 2;
    pub(crate) const HARMFUL_PICTURE: u8 = 3;
    pub(crate) const PERSONAL_INFORMATION: u8 = 4;
    pub(crate) const OTHER: u8 = 5;

    fn put(&self, p: &mut Put) {
        p.u8(self.code).str(&self.words);
    }

    fn take(t: &mut Take) -> Read<Self> {
        let reason = Self { code: t.u8()?, words: t.str()? };
        need(reason.code != 0, "no reason")?;
        need(reason.words.chars().count() <= MAX_REASON_CHARS, "a reason past its limit")?;
        need(!reason.words.chars().any(char::is_control), "a control character in a reason")?;
        Ok(reason)
    }
}

/// How far one chain is known: the entry with this hash stands at `n`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(crate) struct Head {
    pub chain: Hash,
    pub n: u64,
    pub hash: Hash,
}

/// Where a chain ends. `n` 0 = none of it counts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct ChainEnd {
    pub head: Head,
    /// The texts of this entry and those after it, up to the head, are put back.
    pub put_back_from: Option<u64>,
}

impl ChainEnd {
    /// Whether the entry at `n` counts no more.
    pub(crate) fn takes(&self, n: u64) -> bool {
        n > self.head.n || self.put_back_from.is_some_and(|from| n >= from)
    }
}

/// Which parts of a profile a reset hides; a bit this build does not know is ignored.
pub(crate) mod parts {
    pub(crate) const PICTURE_AND_BANNER: u8 = 1;
    pub(crate) const NAME: u8 = 2;
    pub(crate) const STATUS_AND_ABOUT: u8 = 4;
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ProfileParts {
    pub person: String,
    pub parts: u8,
    /// The date of the profile version it speaks of; never a fingerprint, which a short
    /// name could be guessed from.
    pub version_at: i64,
    /// Always false in an `AllowProfile`.
    pub keep_off: bool,
    pub reason: Reason,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Act {
    /// One evidence block per post, in the same order.
    Remove { author: String, posts: Vec<(String, i64)>, reason: Reason },
    /// Dates inclusive; `seen` = how many posts the staff member's app knew.
    RemovePerson { person: String, from: i64, through: i64, seen: u32, reason: Reason },
    EraseText { author: String, mids: Vec<String> },
    ResetProfile(ProfileParts),
    AllowProfile(ProfileParts),
    /// `posts` empty = everything the entry removed; else these of its posts alone.
    PutBack { entry: Hash, posts: Vec<String> },
    Confirm { heads: Vec<Head> },
    /// A head names no writer: it ends a chain only where that chain's entries are by
    /// `person`, which a receiver reads off the first of them it meets.
    End { person: String, chains: Vec<ChainEnd> },
    /// A kind or an extension of a later build. The entry keeps its place in the chain,
    /// never counts, holds up no entry after it and is judged anew after an update.
    Unread,
}

/// What an entry does. Channel and evidence stand first for EVERY kind, so a build that
/// does not know the kind still knows who may see it and checks what it passes on.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Body {
    /// Only who can read this channel gets the body; empty = every member.
    pub channel: String,
    pub evidence: Vec<Hash>,
    pub act: Act,
}

fn put_head(p: &mut Put, h: &Head) {
    p.raw(&h.chain).u64(h.n).raw(&h.hash);
}

fn take_head(t: &mut Take) -> Read<Head> {
    Ok(Head { chain: t.array()?, n: t.u64()?, hash: t.array()? })
}

impl ProfileParts {
    fn put(&self, p: &mut Put) {
        p.str(&self.person).u8(self.parts).i64(self.version_at).u8(self.keep_off.into());
        self.reason.put(p);
    }

    fn take(t: &mut Take) -> Read<Self> {
        let reset = Self { person: t.str()?, parts: t.u8()?, version_at: t.i64()?, keep_off: t.flag()?, reason: Reason::take(t)? };
        need(is_peer(&reset.person), "a person who is no peer id")?;
        need(reset.parts != 0, "no part of a profile")?;
        Ok(reset)
    }
}

impl Act {
    /// `None` for an unread act, whose bytes this build never writes.
    pub(crate) fn kind(&self) -> Option<Kind> {
        Some(match self {
            Self::Remove { .. } => Kind::Remove,
            Self::RemovePerson { .. } => Kind::RemovePerson,
            Self::EraseText { .. } => Kind::EraseText,
            Self::ResetProfile(_) => Kind::ResetProfile,
            Self::AllowProfile(_) => Kind::AllowProfile,
            Self::PutBack { .. } => Kind::PutBack,
            Self::Confirm { .. } => Kind::Confirm,
            Self::End { .. } => Kind::End,
            Self::Unread => return None,
        })
    }

    fn put(&self, p: &mut Put) {
        match self {
            Self::Remove { author, posts, reason } => {
                p.str(author).list(posts, |p, (mid, ts)| {
                    p.str(mid).i64(*ts);
                });
                reason.put(p);
            }
            Self::RemovePerson { person, from, through, seen, reason } => {
                p.str(person).i64(*from).i64(*through).u32(*seen);
                reason.put(p);
            }
            Self::EraseText { author, mids } => {
                p.str(author);
                put_mids(p, mids);
            }
            Self::ResetProfile(reset) | Self::AllowProfile(reset) => reset.put(p),
            Self::PutBack { entry, posts } => {
                put_mids(p.raw(entry), posts);
            }
            Self::Confirm { heads } => {
                p.list(heads, put_head);
            }
            Self::End { person, chains } => {
                p.str(person).list(chains, |p, end| {
                    put_head(p, &end.head);
                    p.opt(end.put_back_from, |p, n| {
                        p.u64(n);
                    });
                });
            }
            Self::Unread => {}
        }
    }

    fn take(t: &mut Take, kind: Kind) -> Read<Self> {
        Ok(match kind {
            Kind::Remove => {
                let act = Self::Remove { author: t.str()?, posts: t.list(MAX_ENTRY_POSTS, |t| Ok((t.str()?, t.i64()?)))?, reason: Reason::take(t)? };
                if let Self::Remove { author, posts, .. } = &act {
                    need(is_peer(author), "an author who is no peer id")?;
                    distinct_posts(posts)?;
                }
                act
            }
            Kind::RemovePerson => {
                let (person, from, through, seen) = (t.str()?, t.i64()?, t.i64()?, t.u32()?);
                need(is_peer(&person), "a person who is no peer id")?;
                need(from <= through, "a range that ends before it starts")?;
                Self::RemovePerson { person, from, through, seen, reason: Reason::take(t)? }
            }
            Kind::EraseText => {
                let (author, mids) = (t.str()?, take_mids(t)?);
                need(is_peer(&author), "an author who is no peer id")?;
                need(!mids.is_empty(), "no post")?;
                Self::EraseText { author, mids }
            }
            Kind::ResetProfile => Self::ResetProfile(ProfileParts::take(t)?),
            Kind::AllowProfile => {
                let allowed = ProfileParts::take(t)?;
                need(!allowed.keep_off, "allowed and kept off at once")?;
                Self::AllowProfile(allowed)
            }
            Kind::PutBack => Self::PutBack { entry: t.array()?, posts: take_mids(t)? },
            Kind::Confirm => {
                let heads = t.list(MAX_BODY_HEADS, take_head)?;
                need(heads.iter().all(|h| h.n > 0), "a confirmed head at nothing")?;
                one_head_a_chain(&heads)?;
                Self::Confirm { heads }
            }
            Kind::End => {
                let person = t.str()?;
                let chains = t.list(MAX_BODY_HEADS, |t| Ok(ChainEnd { head: take_head(t)?, put_back_from: t.opt(Take::u64)? }))?;
                need(is_peer(&person), "a person who is no peer id")?;
                one_head_a_chain(&chains.iter().map(|c| c.head).collect::<Vec<_>>())?;
                need(chains.iter().all(|c| (c.head.n == 0) == (c.head.hash == NO_HASH)), "an end that names no entry")?;
                need(chains.iter().all(|c| c.put_back_from.is_none_or(|n| (1..=c.head.n).contains(&n))), "put back from past the end")?;
                Self::End { person, chains }
            }
        })
    }
}

/// In the staff member's own order, which the evidence follows.
fn distinct_posts(posts: &[(String, i64)]) -> Read<()> {
    need(!posts.is_empty(), "no post")?;
    need(posts.iter().all(|(mid, _)| is_signed_id_shape(mid)), "a post id of the wrong shape")?;
    need(posts.iter().map(|(mid, _)| mid).collect::<std::collections::HashSet<_>>().len() == posts.len(), "a post named twice")
}

fn put_mids(p: &mut Put, mids: &[String]) {
    p.list(mids, |p, mid| {
        p.str(mid);
    });
}

/// Post ids as a set: strictly rising, so it has one encoding.
fn take_mids(t: &mut Take) -> Read<Vec<String>> {
    let mids = t.list(MAX_NAMED_POSTS, Take::str)?;
    need(mids.iter().all(|m| is_signed_id_shape(m)), "a post id of the wrong shape")?;
    need(mids.windows(2).all(|w| w[0] < w[1]), "posts out of order")?;
    Ok(mids)
}

/// Strictly ascending chains: one encoding, and no chain with two ends.
fn one_head_a_chain(heads: &[Head]) -> Read<()> {
    need(!heads.is_empty(), "no chain")?;
    need(heads.windows(2).all(|w| w[0].chain < w[1].chain), "chains out of order")
}

impl Body {
    pub(crate) fn encode(&self) -> Vec<u8> {
        let mut p = Put::default();
        p.str(&self.channel).list(&self.evidence, |p, hash| {
            p.raw(hash);
        });
        self.act.put(&mut p);
        p.0
    }

    /// `readable` = [`Signed::readable`].
    pub(crate) fn decode(bytes: &[u8], server: &str, kind: u16, readable: bool) -> Read<Self> {
        let mut t = Take(bytes);
        let channel = t.str()?;
        let evidence = t.list(MAX_BLOCKS, Take::array)?;
        need(channel.is_empty() || is_signed_id_shape(&channel), "a channel id of the wrong shape")?;
        let Some(kind) = Kind::of(kind).filter(|_| readable) else {
            return Ok(Self { channel, evidence, act: Act::Unread });
        };
        let act = Act::take(&mut t, kind)?;
        t.done()?;
        // Any other act is for every member: behind one channel, the rest would keep a
        // post removed that the others put back.
        need(channel.is_empty() == (kind != Kind::Remove), "a channel that does not fit the kind")?;
        let posts = match &act {
            Act::Remove { author, posts, .. } => {
                let place = format!("{server}:{channel}");
                need(posts.iter().all(|(mid, _)| !super::mid_commit::refused(mid, author, &place)), "a post id of another author or channel")?;
                posts.len()
            }
            _ => 0,
        };
        need(evidence.len() == posts, "evidence that does not match the posts")?;
        Ok(Self { channel, evidence, act })
    }

    pub(crate) fn hash(bytes: &[u8]) -> Hash {
        digest("hollow-removal-body1", &[bytes])
    }
}

/// An entry read from the wire: shape, both signatures, body and evidence are in order.
/// Whether it COUNTS is the removal log's to say.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Entry {
    pub id: Hash,
    pub head: Signed,
    /// `None` = withheld: we may not see its channel.
    pub body: Option<Body>,
    /// In the order of the body's hashes, empty when none came; `None` = that one did not
    /// come, or is an unread act's.
    pub evidence: Vec<Option<Evidence>>,
}

/// An entry's bytes, kept and passed on exactly as they came.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct EntryBytes<'a> {
    pub head: &'a [u8],
    pub sig: &'a Sig,
    pub device_sig: &'a Sig,
    pub body: Option<&'a [u8]>,
    pub evidence: Vec<Option<&'a [u8]>>,
}

impl Entry {
    pub(crate) fn read(server: &str, bytes: &EntryBytes) -> Read<Self> {
        let size = bytes.head.len() + bytes.body.map_or(0, <[u8]>::len) + bytes.evidence.iter().flatten().map(|b| b.len()).sum::<usize>();
        need(size <= MAX_ENTRY_BYTES, "an entry past its limit")?;
        let head = Signed::decode(bytes.head)?;
        need(head.server == server, "an entry of another server")?;
        let id = head.id();
        need(
            signed_by(&head.by, bytes.sig, &Signed::master_statement(&id)) && signed_by(&head.device, bytes.device_sig, &Signed::device_statement(&id)),
            "a signature that does not verify",
        )?;
        let Some(raw) = bytes.body else {
            need(bytes.evidence.is_empty(), "evidence without a body")?;
            return Ok(Self { id, head, body: None, evidence: Vec::new() });
        };
        need(Body::hash(raw) == head.body, "a body that is not the signed one")?;
        let body = Body::decode(raw, server, head.kind, head.readable())?;
        need(bytes.evidence.is_empty() || bytes.evidence.len() == body.evidence.len(), "evidence that does not match the body")?;
        let evidence = bytes.evidence.iter().enumerate().map(|(i, block)| block.map(|b| body.read_block(server, i, b)).transpose().map(Option::flatten)).collect::<Read<_>>()?;
        Ok(Self { id, head, body: Some(body), evidence })
    }

    /// Whether its dates fit `now`: itself no further ahead than a live post may be, and
    /// its posts no further ahead of it.
    pub(crate) fn dates_fit(&self, now_ms: i64) -> bool {
        let latest = self.head.at.saturating_add(CLOCK_ALLOWANCE_MS);
        self.head.at <= now_ms.saturating_add(CLOCK_ALLOWANCE_MS)
            && match self.body.as_ref().map(|b| &b.act) {
                Some(Act::Remove { posts, .. }) => posts.iter().all(|(_, ts)| *ts <= latest),
                Some(Act::RemovePerson { through, .. }) => *through <= latest,
                _ => true,
            }
    }
}

impl Body {
    /// Block `i`, `None` for an unread act: checked, and only a later build can read it.
    fn read_block(&self, server: &str, i: usize, block: &[u8]) -> Read<Option<Evidence>> {
        need(self.evidence.get(i) == Some(&Evidence::block_hash(server, &self.channel, block)), "evidence that is not the signed one")?;
        let Act::Remove { author, posts, .. } = &self.act else { return Ok(None) };
        let evidence = Evidence::decode(block)?;
        need(posts.get(i).is_some_and(|(mid, ts)| *mid == evidence.post.mid && *ts == evidence.post.ts), "evidence of another post")?;
        need(evidence.imprints_hold(server, &self.channel, author), "an imprint that does not verify")?;
        Ok(Some(evidence))
    }
}

/// What two devices compare to learn whether their logs differ: 16 hex over every line's
/// end they hold, a forked chain with each of its ends. An empty log has a value too, so
/// absence always means a build without a log.
pub(crate) fn log_digest(server: &str, heads: &[Head]) -> String {
    let sorted: std::collections::BTreeSet<Head> = heads.iter().copied().collect();
    let mut p = Put::default();
    p.list(&sorted.into_iter().collect::<Vec<_>>(), put_head);
    hex::encode(&digest("hollow-removal-log1", &[server.as_bytes(), &p.0])[..8])
}

#[cfg(test)]
#[path = "removal_types_tests.rs"]
mod tests;
