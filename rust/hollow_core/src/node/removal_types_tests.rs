//! Layout against the independent vectors, and every refusal of the frozen formats.

use super::*;
use crate::identity::native_identity::NativeKeypair;
use serde_json::Value;

fn doc() -> Value {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../test/removal_vectors.json");
    serde_json::from_str(&std::fs::read_to_string(path).expect("read removal_vectors.json")).expect("parse removal_vectors.json")
}

fn s(v: &Value) -> String {
    v.as_str().expect("a string").to_owned()
}

fn b64(v: &Value) -> Vec<u8> {
    use base64::Engine as _;
    base64::engine::general_purpose::STANDARD.decode(v.as_str().expect("base64")).expect("base64")
}

fn h32(v: &Value) -> Hash {
    hex::decode(v.as_str().unwrap()).unwrap().try_into().unwrap()
}

fn key(seed: &[u8]) -> NativeKeypair {
    NativeKeypair::from_secret_bytes(seed.try_into().unwrap())
}

struct Who {
    alex: NativeKeypair,
    phone: NativeKeypair,
    mia: NativeKeypair,
    pc: NativeKeypair,
}

fn who() -> Who {
    Who { alex: key(&[1; 32]), phone: key(&[2; 32]), mia: key(&[3; 32]), pc: key(&[4; 32]) }
}

const SERVER: &str = "0123456789abcdef0123456789abcdef01234567";
const CHANNEL: &str = "5f0e2a7c-1b3d-4e8f-9a6b-c4d2e1f0a9b8";
const ALBUM: &str = "7d3c1b2a-0f9e-4d8c-b7a6-5f4e3d2c1b0a";

fn entry_named<'a>(doc: &'a Value, name: &str) -> &'a Value {
    doc["entries"].as_array().unwrap().iter().find(|e| e["name"].as_str().unwrap().contains(name)).unwrap_or_else(|| panic!("{name}"))
}

fn why<T: std::fmt::Debug>(r: Result<T, Malformed>) -> &'static str {
    r.expect_err("refused").0
}

// -- Against the vectors --

/// The acts as DESIGN.md gives them, typed by hand and not read back from the bytes.
fn acts(doc: &Value) -> Vec<(&'static str, Act)> {
    let person = |name: &str| s(&doc["people"][name]);
    let mids: Vec<String> = doc["mids"].as_array().unwrap().iter().map(s).collect();
    let dates: Vec<i64> = doc["dates"].as_array().unwrap().iter().map(|d| d.as_i64().unwrap()).collect();
    let why = |code, words: &str| Reason { code, words: words.into() };
    let reset = |parts, keep_off, reason| ProfileParts { person: person("alex"), parts, version_at: 1767000500000, keep_off, reason };
    let first = h32(&entry_named(doc, "remove")["id"]);
    let last = entry_named(doc, "a head extension to understand");
    let chain = h32(&last["chain"]);
    let mut ends = vec![
        ChainEnd { head: Head { chain, n: last["n"].as_u64().unwrap(), hash: h32(&last["id"]) }, put_back_from: Some(4) },
        ChainEnd { head: Head { chain: h32(&doc["other_chain"]), n: 0, hash: NO_HASH }, put_back_from: None },
    ];
    ends.sort_by_key(|e| e.head.chain);
    vec![
        ("remove", Act::Remove { author: person("alex"), posts: mids.iter().cloned().zip(dates).collect(), reason: why(2, "threats, źle") }),
        ("remove a person's posts", Act::RemovePerson { person: person("alex"), from: 1766400000000, through: 1767100600000, seen: 412, reason: why(1, "") }),
        ("reset a profile", Act::ResetProfile(reset(parts::PICTURE_AND_BANNER | parts::STATUS_AND_ABOUT, true, why(3, "")))),
        ("allow a profile", Act::AllowProfile(reset(1, false, why(5, "a new picture")))),
        ("a rank a later build adds", Act::PutBack { entry: NO_HASH, posts: vec![] }),
        ("no rank any more, an own lost device", Act::End { person: person("mia"), chains: vec![*ends.iter().find(|e| e.head.n == 0).unwrap()] }),
        ("erase words", Act::EraseText { author: person("alex"), mids: mids[..2].to_vec() }),
        ("put back", Act::PutBack { entry: first, posts: vec![] }),
        ("put two posts back", Act::PutBack { entry: first, posts: vec![mids[0].clone(), mids[2].clone()] }),
        ("a head extension to ignore", Act::PutBack { entry: NO_HASH, posts: vec![] }),
        ("confirm", Act::Confirm { heads: vec![Head { chain, n: 1, hash: first }] }),
        ("end two chains", Act::End { person: person("mia"), chains: ends }),
    ]
}

#[test]
fn the_vectors_pin_every_kind() {
    let doc = doc();
    assert_eq!(doc["entries"].as_array().unwrap().len(), 14);
    for (name, act) in acts(&doc) {
        let v = doc["entries"].as_array().unwrap().iter().find(|e| e["name"] == name).expect(name);
        let kind = act.kind().unwrap();
        assert_eq!(kind as u64, v["kind"].as_u64().unwrap(), "{name}");
        assert_eq!(Kind::of(kind as u16), Some(kind));
        let raw = b64(&v["wire"]["body"]);
        let body = Body::decode(&raw, SERVER, kind as u16, true).unwrap_or_else(|e| panic!("{name}: {}", e.0));
        assert_eq!(body.act, act, "{name}");
        assert_eq!(body.encode(), raw, "{name}");
        assert_eq!(body.channel.is_empty(), kind != Kind::Remove, "{name}");
    }
}

#[test]
fn the_vectors_pin_heads_ids_and_signatures() {
    let doc = doc();
    let keys = |id: &Value| key(&hex::decode(doc["seeds"][id.as_str().unwrap()].as_str().unwrap()).unwrap());
    for v in doc["entries"].as_array().unwrap() {
        let name = s(&v["name"]);
        let raw = b64(&v["wire"]["head"]);
        let head = Signed {
            server: SERVER.into(),
            by: s(&v["by"]),
            device: s(&v["device"]),
            rank: v["rank"].as_u64().unwrap() as u8,
            chain: h32(&v["chain"]),
            n: v["n"].as_u64().unwrap(),
            prev: h32(&v["prev"]),
            at: v["at"].as_i64().unwrap(),
            kind: v["kind"].as_u64().unwrap() as u16,
            body: Body::hash(&b64(&v["wire"]["body"])),
            ext: hex::decode(v["ext"].as_str().unwrap()).unwrap(),
        };
        assert_eq!(head.encode(), raw, "{name}");
        assert_eq!(Signed::decode(&raw).as_ref(), Ok(&head), "{name}");
        assert_eq!(head.id(), h32(&v["id"]), "{name}");
        let id = head.id();
        assert_eq!(keys(&v["by"]).sign(Signed::master_statement(&id).as_bytes()).to_vec(), b64(&v["wire"]["sig"]), "{name}");
        assert_eq!(keys(&v["device"]).sign(Signed::device_statement(&id).as_bytes()).to_vec(), b64(&v["wire"]["dsig"]), "{name}");
    }
}

#[test]
fn the_vectors_pin_the_log_digest() {
    let doc = doc();
    let mut heads: Vec<Head> = doc["log"]["heads"].as_array().unwrap().iter()
        .map(|h| Head { chain: h32(&h["chain"]), n: h["n"].as_u64().unwrap(), hash: h32(&h["hash"]) })
        .collect();
    assert_eq!(heads.len(), 3, "a fork gives one chain two ends");
    assert_eq!(log_digest(SERVER, &heads), doc["log"]["digest"].as_str().unwrap());
    heads.reverse();
    heads.push(heads[0]);
    assert_eq!(log_digest(SERVER, &heads), doc["log"]["digest"].as_str().unwrap(), "in any order, twice named");
    assert_eq!(log_digest(SERVER, &[]), doc["log"]["empty"].as_str().unwrap());
    assert_ne!(log_digest("another", &[]), log_digest(SERVER, &[]));
    assert_ne!(log_digest(SERVER, &heads[..1]), log_digest(SERVER, &heads));
}

// -- Heads --

fn head(w: &Who) -> Signed {
    let (by, device) = (w.mia.peer_id(), w.pc.peer_id());
    let chain = chain_id(SERVER, &by, &device, &[9; 16]);
    Signed { server: SERVER.into(), by, device, rank: 64, chain, n: 2, prev: [7; 32], at: 1_000_000, kind: 6, body: NO_HASH, ext: Vec::new() }
}

#[test]
fn a_head_of_the_wrong_shape_is_refused() {
    let w = who();
    let good = head(&w);
    assert_eq!(Signed::decode(&good.encode()), Ok(good.clone()));
    let refused = |change: &dyn Fn(&mut Signed)| {
        let mut bad = good.clone();
        change(&mut bad);
        why(Signed::decode(&bad.encode()))
    };
    let other_chain = "a chain of another device";
    assert_eq!(refused(&|h| h.server = "conf:1".into()), "a server id of the wrong shape");
    assert_eq!(refused(&|h| h.server = "fedcba9876543210fedcba9876543210fedcba98".into()), other_chain);
    assert_eq!(refused(&|h| h.by = "mia".into()), "a staff member or device that is no peer id");
    assert_eq!(refused(&|h| h.device = "pc".into()), "a staff member or device that is no peer id");
    assert_eq!(refused(&|h| h.by = w.alex.peer_id()), other_chain, "another staff member's entries on Mia's chain");
    assert_eq!(refused(&|h| h.device = w.phone.peer_id()), other_chain);
    assert_eq!(refused(&|h| h.chain[0] ^= 1), other_chain);
    assert_eq!(refused(&|h| h.chain[31] ^= 1), other_chain);
    let number = "a number that does not fit its predecessor";
    assert_eq!(refused(&|h| h.n = 0), number);
    assert_eq!(refused(&|h| { h.n = 0; h.prev = NO_HASH }), number);
    assert_eq!(refused(&|h| h.n = 1), number, "a first entry that names one before it");
    assert_eq!(refused(&|h| h.prev = NO_HASH), number, "a later entry that names none");
    assert_eq!(refused(&|h| h.ext = vec![0; MAX_HEAD_EXT_BYTES + 1]), "a head extension past its limit");
    let mut first = good.clone();
    (first.n, first.prev, first.ext) = (1, NO_HASH, vec![0; MAX_HEAD_EXT_BYTES]);
    assert_eq!(Signed::decode(&first.encode()), Ok(first));

    let mut later = good.encode();
    later[1] = 2;
    assert_eq!(why(Signed::decode(&later)), "a head version this build cannot read");
    let mut long = good.encode();
    long.push(0);
    assert_eq!(why(Signed::decode(&long)), "bytes after the end");
    let bytes = good.encode();
    for cut in 0..bytes.len() {
        assert!(Signed::decode(&bytes[..cut]).is_err(), "cut at {cut}");
    }
}

/// The state forgets a former member's rank, so the entry keeps what the writer held.
/// Rules between two writers read it, so it is signed, and any number is legal.
#[test]
fn a_head_names_the_rank_of_its_writer() {
    use crate::crdt::operations::MemberRole::*;
    let w = who();
    let named = |rank: u8| Signed { rank, ..head(&w) };
    for rank in [0, 1, 64, 100, 128, 255] {
        assert_eq!(Signed::decode(&named(rank).encode()).unwrap().rank, rank);
        assert!(rank == 64 || named(rank).id() != named(64).id(), "{rank} is signed");
    }
    assert_eq!([Member, Moderator, Admin, Owner].map(|r| rank_of(&r)), [0, 64, 128, 255]);
    let made = seal(&w, 6, alone(Act::PutBack { entry: [1; 32], posts: vec![] }).encode(), vec![], |h| h.rank = 100);
    let entry = made.read_as(SERVER, None, vec![]).unwrap();
    assert_eq!((entry.head.rank, entry.body), (100, None), "it is there when the body is withheld");
}

/// Two statements never share their bytes, and no field borrows from its neighbour.
#[test]
fn every_domain_and_boundary_is_its_own() {
    let w = who();
    let domains = [
        text_value(&[0; 32], ""),
        name_value(&[0; 32], "", ""),
        mention_value(&[0; 32], false, &[]),
        Body::hash(&[0; 32]),
        Evidence::block_hash("", "", &[0; 32]),
        head(&w).id(),
    ];
    assert_eq!(domains.iter().collect::<std::collections::HashSet<_>>().len(), domains.len());
    assert_ne!(name_value(&[0; 32], "ab", "c"), name_value(&[0; 32], "a", "bc"));
    assert_ne!(Evidence::block_hash("ab", "c", b"x"), Evidence::block_hash("a", "bc", b"x"));
    assert_ne!(chain_id("ab", "c", "d", &[0; 16]), chain_id("a", "bc", "d", &[0; 16]));
    let id = head(&w).id();
    let all = [Signed::master_statement(&id), Signed::device_statement(&id), Imprint::master_statement(&id), Imprint::device_statement(&id)];
    assert_eq!(all.iter().collect::<std::collections::HashSet<_>>().len(), 4);
    for (statement, domain) in all.iter().zip(["hollow-removal1:", "hollow-removal-dev1:", "hollow-imprint1:", "hollow-imprint-dev1:"]) {
        assert_eq!(*statement, format!("{domain}{}", hex::encode(id)));
    }
}

// -- Bodies --

fn decode(body: &Body) -> Result<Body, Malformed> {
    Body::decode(&body.encode(), SERVER, body.act.kind().unwrap() as u16, true)
}

fn alone(act: Act) -> Body {
    Body { channel: String::new(), evidence: Vec::new(), act }
}

fn remove(author: &str, posts: usize) -> Body {
    Body {
        channel: CHANNEL.into(),
        evidence: (0..posts).map(|i| [i as u8; 32]).collect(),
        act: Act::Remove {
            author: author.into(),
            posts: (0..posts).map(|i| (format!("{i:032x}"), i as i64)).collect(),
            reason: Reason { code: Reason::SPAM, words: String::new() },
        },
    }
}

#[test]
fn a_removal_of_the_wrong_shape_is_refused() {
    let alex = key(&[1; 32]).peer_id();
    for n in [1, MAX_ENTRY_POSTS] {
        let body = remove(&alex, n);
        assert_eq!(decode(&body), Ok(body));
    }
    assert_eq!(why(decode(&remove(&alex, 0))), "no post");
    assert_eq!(why(decode(&remove(&alex, MAX_ENTRY_POSTS + 1))), "a list past its limit");
    assert_eq!(why(decode(&remove("alex", 1))), "an author who is no peer id");

    let mut body = remove(&alex, 2);
    body.channel.clear();
    assert_eq!(why(decode(&body)), "a channel that does not fit the kind", "a removal must say who may read it");
    body.channel = "a:b".into();
    assert_eq!(why(decode(&body)), "a channel id of the wrong shape");
    let mut body = remove(&alex, 2);
    body.evidence.pop();
    assert_eq!(why(decode(&body)), "evidence that does not match the posts");

    let with = |posts: Vec<(String, i64)>| {
        let mut body = remove(&alex, posts.len());
        if let Act::Remove { posts: p, .. } = &mut body.act {
            *p = posts;
        }
        decode(&body)
    };
    assert_eq!(why(with(vec![("m".into(), 1), ("m".into(), 2)])), "a post named twice");
    assert_eq!(why(with(vec![("a b".into(), 1)])), "a post id of the wrong shape");
    let place = format!("{SERVER}:{CHANNEL}");
    assert!(with(vec![(crate::node::mid_commit::mint(&alex, &place), 1)]).is_ok());
    let blamed = "a post id of another author or channel";
    assert_eq!(why(with(vec![(crate::node::mid_commit::mint(&key(&[3; 32]).peer_id(), &place), 1)])), blamed, "Mia's own post in Alex's name");
    assert_eq!(why(with(vec![(crate::node::mid_commit::mint(&alex, &format!("{SERVER}:other")), 1)])), blamed);
}

#[test]
fn a_reason_is_there_short_and_plain() {
    let alex = key(&[1; 32]).peer_id();
    let with = |code: u8, words: &str| {
        let mut body = remove(&alex, 1);
        if let Act::Remove { reason, .. } = &mut body.act {
            *reason = Reason { code, words: words.into() };
        }
        decode(&body)
    };
    assert!(with(Reason::OTHER, &"ż".repeat(MAX_REASON_CHARS)).is_ok(), "characters, not bytes");
    assert!(with(200, "").is_ok(), "a later build's code");
    assert_eq!(why(with(Reason::OTHER, &"x".repeat(MAX_REASON_CHARS + 1))), "a reason past its limit");
    assert_eq!(why(with(0, "")), "no reason");
    assert_eq!(why(with(1, "a\nb")), "a control character in a reason");
}

/// A body behind a channel leaves out whoever cannot see it: they would keep a post
/// removed that everybody else put back.
#[test]
fn every_other_act_is_for_every_member_and_has_no_evidence() {
    for (name, act) in acts(&doc()) {
        if matches!(act, Act::Remove { .. }) {
            continue;
        }
        let mut body = alone(act);
        assert_eq!(decode(&body), Ok(body.clone()), "{name}");
        body.channel = CHANNEL.into();
        assert_eq!(why(decode(&body)), "a channel that does not fit the kind", "{name}");
        body.channel.clear();
        body.evidence.push(NO_HASH);
        assert_eq!(why(decode(&body)), "evidence that does not match the posts", "{name}");
        body.evidence.clear();
        let mut long = body.encode();
        long.push(0);
        assert_eq!(why(Body::decode(&long, SERVER, body.act.kind().unwrap() as u16, true)), "bytes after the end", "{name}");
    }
}

#[test]
fn acts_of_the_wrong_shape_are_refused() {
    let alex = key(&[1; 32]).peer_id();
    let reason = Reason { code: 1, words: String::new() };
    let person = |person: &str, from, through| decode(&alone(Act::RemovePerson { person: person.into(), from, through, seen: 0, reason: reason.clone() }));
    assert!(person(&alex, 5, 5).is_ok());
    assert_eq!(why(person(&alex, 6, 5)), "a range that ends before it starts");
    assert_eq!(why(person("alex", 1, 2)), "a person who is no peer id");

    let erase = |author: &str, n: usize| decode(&alone(Act::EraseText { author: author.into(), mids: (0..n).map(|i| format!("{i:064x}")).collect() }));
    assert!(erase(&alex, MAX_NAMED_POSTS).is_ok());
    assert_eq!(why(erase(&alex, MAX_NAMED_POSTS + 1)), "a list past its limit");
    assert_eq!(why(erase(&alex, 0)), "no post");
    assert_eq!(why(erase("alex", 1)), "an author who is no peer id");
    let back = |posts: Vec<String>| decode(&alone(Act::PutBack { entry: [1; 32], posts }));
    assert!(back(vec![]).is_ok(), "the whole entry");
    assert!(back((0..MAX_NAMED_POSTS).map(|i| format!("{i:064x}")).collect()).is_ok());
    assert_eq!(why(back((0..=MAX_NAMED_POSTS).map(|i| format!("{i:064x}")).collect())), "a list past its limit");
    let mids = |mids: [&str; 2]| mids.map(str::to_owned).to_vec();
    for posts in [["m", "m"], ["n", "m"]] {
        assert_eq!(why(decode(&alone(Act::EraseText { author: alex.clone(), mids: mids(posts) }))), "posts out of order");
        assert_eq!(why(back(mids(posts))), "posts out of order", "one set, one encoding");
    }
    assert!(back(mids(["m", "n"])).is_ok());
    assert_eq!(why(back(vec!["a:b".into()])), "a post id of the wrong shape");

    let parts = |parts, keep_off, person: &str| ProfileParts { person: person.into(), parts, version_at: 1, keep_off, reason: reason.clone() };
    assert!(decode(&alone(Act::ResetProfile(parts(0x80, true, &alex)))).is_ok(), "a part of a later build");
    assert_eq!(why(decode(&alone(Act::ResetProfile(parts(0, true, &alex))))), "no part of a profile");
    assert_eq!(why(decode(&alone(Act::ResetProfile(parts(1, true, "alex"))))), "a person who is no peer id");
    assert_eq!(why(decode(&alone(Act::AllowProfile(parts(1, true, &alex))))), "allowed and kept off at once");

    let at = |chain: u8, n: u64| Head { chain: [chain; 32], n, hash: [n.min(1) as u8; 32] };
    let confirm = |heads: Vec<Head>| decode(&alone(Act::Confirm { heads }));
    assert!(confirm(vec![at(1, 1), at(2, 9)]).is_ok());
    assert_eq!(why(confirm(vec![])), "no chain");
    assert_eq!(why(confirm(vec![at(1, 0)])), "a confirmed head at nothing");
    assert_eq!(why(confirm(vec![at(2, 1), at(1, 1)])), "chains out of order");
    assert_eq!(why(confirm(vec![at(1, 1), at(1, 2)])), "chains out of order", "one chain at two heads");
    assert_eq!(why(confirm((0..=MAX_BODY_HEADS).map(|_| at(1, 1)).collect())), "a list past its limit");

    let end = |head: Head, put_back_from| decode(&alone(Act::End { person: alex.clone(), chains: vec![ChainEnd { head, put_back_from }] }));
    assert!(end(at(1, 0), None).is_ok(), "none of it counts");
    assert!(end(at(1, 3), Some(3)).is_ok() && end(at(1, 3), Some(1)).is_ok());
    assert_eq!(why(end(Head { hash: NO_HASH, ..at(1, 3) }, None)), "an end that names no entry");
    assert_eq!(why(end(Head { hash: [1; 32], ..at(1, 0) }, None)), "an end that names no entry");
    for from in [0, 4] {
        assert_eq!(why(end(at(1, 3), Some(from))), "put back from past the end");
    }
    let two = |chains| decode(&alone(Act::End { person: alex.clone(), chains }));
    assert_eq!(why(two(vec![])), "no chain");
    assert_eq!(why(two(vec![ChainEnd { head: at(1, 1), put_back_from: None }; 2])), "chains out of order");
    assert_eq!(why(decode(&alone(Act::End { person: "alex".into(), chains: vec![ChainEnd { head: at(1, 1), put_back_from: None }] }))), "a person who is no peer id");
}

// -- Evidence --

fn facts(file: bool) -> PostFacts {
    PostFacts {
        mid: "m-1".into(), ts: 5_000, order_us: Some(5_000_001), reply_to: Some("m-0".into()), album: Some(ALBUM.into()),
        file: file.then_some(FileFacts { sha256: Some([1; 32]), size: 9 }),
    }
}

fn stamp(w: &Who, post: &PostFacts, edited_at: Option<i64>) -> Imprint {
    let mut imprint = Imprint {
        edited_at, text: [2; 32], mentions: [3; 32], name: post.file.as_ref().map(|_| [4; 32]),
        video_sha256: None, ext: Vec::new(), device: w.phone.peer_id(), sig: [0; 64], device_sig: [0; 64],
    };
    sign(w, post, &mut imprint);
    imprint
}

fn sign(w: &Who, post: &PostFacts, imprint: &mut Imprint) {
    let hash = imprint.hash(SERVER, CHANNEL, &w.alex.peer_id(), post).expect("well shaped");
    imprint.sig = w.alex.sign(Imprint::master_statement(&hash).as_bytes());
    imprint.device_sig = w.phone.sign(Imprint::device_statement(&hash).as_bytes());
}

#[test]
fn an_imprint_holds_for_exactly_its_post_and_version() {
    let w = who();
    let alex = w.alex.peer_id();
    let post = facts(true);
    let imprint = stamp(&w, &post, Some(6_000));
    assert!(imprint.holds(SERVER, CHANNEL, &alex, &post));
    assert!(!imprint.holds("another", CHANNEL, &alex, &post));
    assert!(!imprint.holds(SERVER, "another", &alex, &post));
    assert!(!imprint.holds(SERVER, CHANNEL, &w.mia.peer_id(), &post));

    let posts: [&dyn Fn(&mut PostFacts); 8] = [
        &|p| p.mid = "m-2".into(),
        &|p| p.ts += 1,
        &|p| p.order_us = None,
        &|p| p.reply_to = None,
        &|p| p.album = None,
        &|p| p.file = None,
        &|p| p.file.as_mut().unwrap().sha256 = Some([9; 32]),
        &|p| p.file.as_mut().unwrap().size += 1,
    ];
    for (i, change) in posts.iter().enumerate() {
        let mut other = post.clone();
        change(&mut other);
        assert!(!imprint.holds(SERVER, CHANNEL, &alex, &other), "post field {i}");
    }
    let values: [&dyn Fn(&mut Imprint); 10] = [
        &|i| i.edited_at = None,
        &|i| i.text[0] ^= 1,
        &|i| i.mentions[0] ^= 1,
        &|i| i.name = Some([9; 32]),
        &|i| i.name = None,
        &|i| i.video_sha256 = Some([9; 32]),
        &|i| i.ext = vec![0],
        &|i| i.device = w.pc.peer_id(),
        &|i| i.sig[0] ^= 1,
        &|i| i.device_sig[0] ^= 1,
    ];
    for (i, change) in values.iter().enumerate() {
        let mut other = imprint.clone();
        change(&mut other);
        assert!(!other.holds(SERVER, CHANNEL, &alex, &post), "imprint field {i}");
    }
}

#[test]
fn nobody_signs_a_statement_of_the_wrong_shape() {
    let w = who();
    let alex = w.alex.peer_id();
    let post = facts(true);
    let imprint = stamp(&w, &post, None);
    let hash = |server: &str, channel: &str, author: &str, change: &dyn Fn(&mut PostFacts)| {
        let mut other = post.clone();
        change(&mut other);
        imprint.hash(server, channel, author, &other)
    };
    assert!(hash(SERVER, CHANNEL, &alex, &|_| {}).is_some());
    assert!(hash("a:b", CHANNEL, &alex, &|_| {}).is_none());
    assert!(hash(SERVER, "", &alex, &|_| {}).is_none());
    assert!(hash(SERVER, CHANNEL, "alex", &|_| {}).is_none());
    assert!(hash(SERVER, CHANNEL, &alex, &|p| p.mid.clear()).is_none());
    assert!(hash(SERVER, CHANNEL, &alex, &|p| p.reply_to = Some("a:b".into())).is_none());
    assert!(hash(SERVER, CHANNEL, &alex, &|p| p.album = Some("album".into())).is_none());
    assert!(hash(SERVER, CHANNEL, &alex, &|p| p.file = None).is_none(), "a name value without a file");
    assert!(hash(SERVER, CHANNEL, &alex, &|p| p.file.as_mut().unwrap().sha256 = None).is_none(), "a file nobody can check");
    let of = |post: &PostFacts, change: &dyn Fn(&mut Imprint)| {
        let mut other = stamp(&w, post, None);
        change(&mut other);
        other.hash(SERVER, CHANNEL, &alex, post).is_some()
    };
    assert!(!of(&post, &|i| i.name = None), "a file without its name value");
    assert!(of(&post, &|i| i.video_sha256 = Some([1; 32])));
    assert!(!of(&facts(false), &|i| i.video_sha256 = Some([1; 32])), "a video without a file");
    assert!(of(&post, &|i| i.ext = vec![7; MAX_VERSION_EXT_BYTES]));
    assert!(!of(&post, &|i| i.ext = vec![7; MAX_VERSION_EXT_BYTES + 1]));
}

fn full(w: &Who, earlier: usize) -> Evidence {
    let post = facts(true);
    Evidence {
        edited_at: Some(earlier as i64),
        staff_name: None,
        imprint: Some(stamp(w, &post, Some(earlier as i64))),
        earlier: (0..earlier).rev().map(|i| stamp(w, &post, (i > 0).then_some(i as i64))).collect(),
        post,
    }
}

#[test]
fn evidence_reads_back_and_refuses_another_order() {
    let w = who();
    let good = full(&w, MAX_EARLIER_VERSIONS);
    assert_eq!(Evidence::decode(&good.encode()), Ok(good.clone()));
    assert!(good.imprints_hold(SERVER, CHANNEL, &w.alex.peer_id()));
    let mut bad = good.clone();
    bad.earlier[3].text[0] ^= 1;
    assert!(!bad.imprints_hold(SERVER, CHANNEL, &w.alex.peer_id()), "one false earlier version");

    assert_eq!(why(Evidence::decode(&full(&w, MAX_EARLIER_VERSIONS + 1).encode())), "a list past its limit");
    let mut bad = good.clone();
    bad.earlier.swap(0, 1);
    assert_eq!(why(Evidence::decode(&bad.encode())), "versions out of order");
    let mut bad = good.clone();
    bad.earlier[0].edited_at = bad.edited_at;
    assert_eq!(why(Evidence::decode(&bad.encode())), "versions out of order", "one version twice");
    let mut bad = good.clone();
    bad.edited_at = Some(77);
    assert_eq!(why(Evidence::decode(&bad.encode())), "an imprint of another version");
    let mut bad = good.clone();
    bad.earlier[0].device = "phone".into();
    assert_eq!(why(Evidence::decode(&bad.encode())), "an imprint by no device");
    let mut long = good.encode();
    long.push(0);
    assert_eq!(why(Evidence::decode(&long)), "bytes after the end");
    assert_eq!(why(Evidence::decode(&vec![0; MAX_ENTRY_BYTES + 1])), "evidence past its limit");

    let bare = Evidence { imprint: None, staff_name: None, earlier: Vec::new(), post: PostFacts { reply_to: None, album: None, order_us: None, file: None, ..facts(false) }, edited_at: None };
    let bytes = bare.encode();
    assert_eq!(Evidence::decode(&bytes), Ok(bare));
    // The byte before the order number is its flag.
    let flag = 4 + 3 + 8;
    let mut odd = bytes.clone();
    odd[flag] = 2;
    assert_eq!(why(Evidence::decode(&odd)), "a flag that is neither 0 nor 1");
    let mut odd = bytes;
    odd[4] = 0xff;
    assert_eq!(why(Evidence::decode(&odd)), "not UTF-8");
}

/// The staff member's value stands exactly where nothing else could speak for the name, so
/// a block has one encoding.
#[test]
fn a_staff_name_value_stands_only_where_the_author_signed_none() {
    let w = who();
    let read = |file: Option<FileFacts>, signed: bool, staff_name| {
        let post = PostFacts { file, ..facts(false) };
        let imprint = signed.then(|| stamp(&w, &post, None));
        Evidence::decode(&Evidence { edited_at: None, imprint, staff_name, earlier: vec![], post }.encode())
    };
    let file = |sha256| Some(FileFacts { sha256, size: 9 });
    let value = Some([6; 32]);
    let attested = read(file(Some([1; 32])), false, value).unwrap();
    assert_eq!(attested.name_value(), value);
    let signed = read(file(Some([1; 32])), true, None).unwrap();
    assert_eq!(signed.name_value(), Some([4; 32]), "the author's own");
    assert_eq!(read(file(None), false, None).unwrap().name_value(), None);
    assert_eq!(read(None, false, None).unwrap().name_value(), None);
    let out_of_place = "a staff name value out of its place";
    assert_eq!(why(read(file(Some([1; 32])), false, None)), out_of_place, "a name nobody vouches for");
    assert_eq!(why(read(file(Some([1; 32])), true, value)), out_of_place, "beside the author's own");
    assert_eq!(why(read(file(None), false, value)), out_of_place, "a file older than committed ids");
    assert_eq!(why(read(None, false, value)), out_of_place, "no file");
}

#[test]
fn an_added_imprint_completes_its_own_post_and_version_only() {
    let w = who();
    let alex = w.alex.peer_id();
    let post = facts(false);
    let staff = Evidence { post: PostFacts { album: None, ..post.clone() }, edited_at: Some(9), imprint: None, staff_name: None, earlier: vec![] };
    let added = Evidence { imprint: Some(stamp(&w, &post, Some(9))), staff_name: None, edited_at: Some(9), post: post.clone(), earlier: vec![] };
    let fits = |added: &Evidence, staff: &Evidence| added.completes(staff, SERVER, CHANNEL, &alex);
    assert!(fits(&added, &staff));
    assert!(!fits(&added, &added), "nothing is missing");
    assert!(!fits(&Evidence { imprint: None, ..added.clone() }, &staff));
    assert!(!fits(&added, &Evidence { edited_at: Some(8), ..staff.clone() }), "another version");
    assert!(!fits(&added, &Evidence { post: PostFacts { mid: "m-2".into(), ..post.clone() }, ..staff.clone() }));
    assert!(!fits(&Evidence { earlier: vec![stamp(&w, &post, None)], ..added.clone() }, &staff), "more than was missing");
    let mut false_one = added.clone();
    false_one.imprint.as_mut().unwrap().sig[5] ^= 1;
    assert!(!fits(&false_one, &staff));
    assert!(!added.completes(&staff, SERVER, CHANNEL, &w.mia.peer_id()));
}

// -- Whole entries --

struct Made {
    head: Vec<u8>,
    sig: Sig,
    device_sig: Sig,
    body: Vec<u8>,
    blocks: Vec<Vec<u8>>,
}

impl Made {
    fn read(&self) -> Result<Entry, Malformed> {
        self.read_as(SERVER, Some(&self.body), self.blocks.iter().map(|b| Some(b.as_slice())).collect())
    }
    fn read_as(&self, server: &str, body: Option<&[u8]>, evidence: Vec<Option<&[u8]>>) -> Result<Entry, Malformed> {
        Entry::read(server, &EntryBytes { head: &self.head, sig: &self.sig, device_sig: &self.device_sig, body, evidence })
    }
}

fn seal(w: &Who, kind: u16, body: Vec<u8>, blocks: Vec<Vec<u8>>, change: impl FnOnce(&mut Signed)) -> Made {
    let mut head = Signed { kind, body: Body::hash(&body), ..head(w) };
    change(&mut head);
    let id = head.id();
    Made {
        sig: w.mia.sign(Signed::master_statement(&id).as_bytes()),
        device_sig: w.pc.sign(Signed::device_statement(&id).as_bytes()),
        head: head.encode(),
        body,
        blocks,
    }
}

fn removal_of(w: &Who, evidence: &[Evidence]) -> Made {
    let blocks: Vec<Vec<u8>> = evidence.iter().map(Evidence::encode).collect();
    let body = Body {
        channel: CHANNEL.into(),
        evidence: blocks.iter().map(|b| Evidence::block_hash(SERVER, CHANNEL, b)).collect(),
        act: Act::Remove {
            author: w.alex.peer_id(),
            posts: evidence.iter().map(|e| (e.post.mid.clone(), e.post.ts)).collect(),
            reason: Reason { code: 1, words: "x".repeat(MAX_REASON_CHARS) },
        },
    };
    seal(w, Kind::Remove as u16, body.encode(), blocks, |_| {})
}

#[test]
fn an_entry_is_read_only_whole_and_signed_by_both() {
    let w = who();
    let made = removal_of(&w, &[full(&w, 1)]);
    let entry = made.read().unwrap();
    assert_eq!(entry.evidence, vec![Some(full(&w, 1))]);
    assert_eq!(made.read_as(SERVER, Some(&made.body), vec![]).unwrap().evidence, vec![], "evidence follows on demand");
    assert_eq!(made.read_as(SERVER, Some(&made.body), vec![None]).unwrap().evidence, vec![None]);
    let withheld = made.read_as(SERVER, None, vec![]).unwrap();
    assert_eq!((withheld.id, withheld.body), (entry.id, None));

    assert_eq!(why(made.read_as("another", Some(&made.body), vec![])), "an entry of another server");
    assert_eq!(why(made.read_as(SERVER, None, vec![Some(&made.blocks[0])])), "evidence without a body");
    assert_eq!(why(made.read_as(SERVER, Some(&made.body), vec![None, None])), "evidence that does not match the body");
    let mut other = made.body.clone();
    *other.last_mut().unwrap() ^= 1;
    assert_eq!(why(made.read_as(SERVER, Some(&other), vec![])), "a body that is not the signed one");
    let mut block = made.blocks[0].clone();
    *block.last_mut().unwrap() ^= 1;
    assert_eq!(why(made.read_as(SERVER, Some(&made.body), vec![Some(&block)])), "evidence that is not the signed one");
    for (master, device) in [(1, 0), (0, 1)] {
        let mut bad = removal_of(&w, &[full(&w, 1)]);
        bad.sig[0] ^= master;
        bad.device_sig[0] ^= device;
        assert_eq!(why(bad.read()), "a signature that does not verify");
    }
    let mut swapped = removal_of(&w, &[full(&w, 1)]);
    std::mem::swap(&mut swapped.sig, &mut swapped.device_sig);
    assert!(swapped.read().is_err());
}

/// A staff member may sign anything; what it says of the author must still be true.
#[test]
fn an_entry_whose_evidence_is_false_is_refused() {
    let w = who();
    let mut forged = full(&w, 1);
    forged.imprint.as_mut().unwrap().text[0] ^= 1;
    assert_eq!(why(removal_of(&w, &[forged]).read()), "an imprint that does not verify");
    for (mid, ts) in [("m-2", 5_000), ("m-1", 5_001)] {
        let block = full(&w, 1).encode();
        let body = Body {
            channel: CHANNEL.into(),
            evidence: vec![Evidence::block_hash(SERVER, CHANNEL, &block)],
            act: Act::Remove { author: w.alex.peer_id(), posts: vec![(mid.into(), ts)], reason: Reason { code: 1, words: String::new() } },
        };
        assert_eq!(why(seal(&w, 1, body.encode(), vec![block], |_| {}).read()), "evidence of another post");
    }
}

/// A later build's entry keeps its place: signed, checked, its channel known, no effect.
#[test]
fn an_unknown_kind_or_extension_is_kept_unread() {
    let w = who();
    let block = b"a block of a later layout".to_vec();
    let mut body = Put::default();
    body.str(CHANNEL).list(&[Evidence::block_hash(SERVER, CHANNEL, &block)], |p, h| {
        p.raw(h);
    });
    body.raw(b"and an act nobody here knows");
    let made = seal(&w, 900, body.0, vec![block.clone()], |_| {});
    let read = made.read().unwrap();
    let kept = read.body.unwrap();
    assert_eq!((kept.act, kept.channel.as_str(), read.evidence), (Act::Unread, CHANNEL, vec![None]));
    assert_eq!(why(made.read_as(SERVER, Some(&made.body), vec![Some(b"another block")])), "evidence that is not the signed one");
    assert_eq!(why(seal(&w, 900, b"\0\0".to_vec(), vec![], |_| {}).read()), "cut short", "who may see it must be readable");
    assert_eq!(Kind::of(0), None);
    assert_eq!(Kind::of(9), None);

    let act = Act::PutBack { entry: [1; 32], posts: vec!["m".into()] };
    let known = alone(act.clone()).encode();
    let extended = |ext: &[u8]| {
        let read = seal(&w, 6, known.clone(), vec![], |h| h.ext = ext.to_vec()).read().unwrap();
        assert_eq!(read.head.ext, ext);
        read.body.unwrap().act
    };
    assert_eq!(extended(&[]), act);
    // The first byte says what a build that does not know the rest does with the entry.
    for ignored in [&[0u8][..], &[0, 1], b"\0a later remark"] {
        assert_eq!(extended(ignored), act, "it counts as usual: {ignored:?}");
    }
    for unread in [&[1u8][..], &[1, 0], &[0xff]] {
        assert_eq!(extended(unread), Act::Unread, "a known act under facts this build cannot weigh: {unread:?}");
    }
}

#[test]
fn dates_reach_ten_minutes_ahead_and_no_further() {
    let w = who();
    let now = 10_000_000_000;
    let at = |at: i64, act: Act, channel: &str| Entry {
        id: NO_HASH, head: Signed { at, ..head(&w) }, evidence: vec![],
        body: Some(Body { channel: channel.into(), evidence: vec![], act }),
    };
    let post = |entry_at: i64, ts: i64| {
        at(entry_at, Act::Remove { author: String::new(), posts: vec![("m".into(), 0), ("n".into(), ts)], reason: Reason { code: 1, words: String::new() } }, CHANNEL).dates_fit(now)
    };
    let person = |through: i64| {
        at(now, Act::RemovePerson { person: String::new(), from: 0, through, seen: 0, reason: Reason { code: 1, words: String::new() } }, "").dates_fit(now)
    };
    let a = CLOCK_ALLOWANCE_MS;
    assert_eq!(a, 600_000);
    assert!(post(now, now + a) && post(now + a, now + 2 * a) && person(now + a));
    assert!(!post(now, now + a + 1) && !post(now + a + 1, now) && !person(now + a + 1));
    assert!(!Entry { head: Signed { at: now + a + 1, ..head(&w) }, body: None, id: NO_HASH, evidence: vec![] }.dates_fit(now));
}

fn size(made: &Made) -> usize {
    made.head.len() + made.body.len() + made.blocks.iter().map(Vec::len).sum::<usize>()
}

/// A removal as large as it can legally get: every id at its longest, ten video posts, each
/// with eight versions before the removed one, `ext` bytes of a later build in each.
fn largest(w: &Who, ext: usize) -> Vec<Evidence> {
    let version = |post: &PostFacts, edited_at| {
        let mut i = Imprint { video_sha256: Some([5; 32]), ext: vec![7; ext], ..stamp(w, post, edited_at) };
        sign(w, post, &mut i);
        i
    };
    (0..MAX_ENTRY_POSTS)
        .map(|i| {
            let post = PostFacts { mid: format!("{i:064}"), reply_to: Some("r".repeat(64)), ..facts(true) };
            Evidence {
                edited_at: Some(8), imprint: Some(version(&post, Some(8))), staff_name: None,
                earlier: (0..8).rev().map(|v| version(&post, (v > 0).then_some(v))).collect(), post,
            }
        })
        .collect()
}

/// The words of a reason at their widest: four bytes a character.
fn widest(made: impl FnOnce(&Who, &[Evidence]) -> Made, w: &Who, evidence: &[Evidence]) -> usize {
    size(&made(w, evidence)) + 3 * MAX_REASON_CHARS
}

#[test]
fn ten_posts_of_nine_versions_fit_one_entry() {
    let w = who();
    let evidence = largest(&w, 0);
    let made = removal_of(&w, &evidence);
    let whole = widest(removal_of, &w, &evidence);
    println!("ten posts of nine versions: {whole} bytes, one block {}", made.blocks[0].len());
    assert!(whole <= MAX_ENTRY_BYTES, "{whole}");
    made.read().unwrap();

    let block = vec![0; MAX_ENTRY_BYTES];
    assert_eq!(why(made.read_as(SERVER, Some(&made.body), vec![Some(&block)])), "an entry past its limit");
}

/// A later build may fill every version's extension. The oldest versions between the first
/// and the removed one go, those two stay, and no legal removal has to be split for size.
#[test]
fn a_legal_removal_always_goes_out() {
    let w = who();
    let full = largest(&w, MAX_VERSION_EXT_BYTES);
    let before = widest(removal_of, &w, &full);
    assert!(before > MAX_ENTRY_BYTES, "{before}");
    let mut evidence = full.clone();
    let mut left_out = 0;
    'fit: while widest(removal_of, &w, &evidence) > MAX_ENTRY_BYTES {
        for e in evidence.iter_mut() {
            if !e.drop_a_middle_version() {
                break 'fit;
            }
            left_out += 1;
        }
    }
    let after = widest(removal_of, &w, &evidence);
    println!("full extensions: {before} bytes, {after} with {left_out} of 80 earlier versions left out");
    assert!(after <= MAX_ENTRY_BYTES, "{after}");
    removal_of(&w, &evidence).read().unwrap();
    for (e, whole) in evidence.iter().zip(&full) {
        assert_eq!((e.imprint.as_ref(), e.earlier.last(), e.earlier[0].edited_at), (whole.imprint.as_ref(), whole.earlier.last(), Some(7)), "first and removed version stay, the newest between them");
    }

    let mut smallest = full.clone();
    for e in smallest.iter_mut() {
        while e.drop_a_middle_version() {}
        assert_eq!(e.earlier.len(), 1);
    }
    let least = widest(removal_of, &w, &smallest);
    println!("first and removed version of ten posts alone: {least} bytes");
    assert!(least <= MAX_ENTRY_BYTES, "{least}");
    assert!(!Evidence { earlier: vec![], ..full[0].clone() }.drop_a_middle_version());
}

/// An author's app can name another video with each edit, since nobody checks it on arrival.
/// Both versions must still stand in one block, or staff could prove only one of them.
#[test]
fn versions_that_name_different_videos_stand_in_one_block() {
    let w = who();
    let alex = w.alex.peer_id();
    let post = facts(true);
    let version = |edited_at, video| {
        let mut i = Imprint { video_sha256: video, ..stamp(&w, &post, edited_at) };
        sign(&w, &post, &mut i);
        i
    };
    let earlier = vec![version(Some(6), None), version(None, Some([1; 32]))];
    let block = Evidence { edited_at: Some(7), imprint: Some(version(Some(7), Some([2; 32]))), staff_name: None, earlier, post: post.clone() };
    assert!(block.imprints_hold(SERVER, CHANNEL, &alex));
    assert_eq!(Evidence::decode(&block.encode()), Ok(block.clone()));
    assert!(removal_of(&w, &[block]).read().is_ok());
}

/// A later build's signed fact inside a kind this build knows: refused, the entry would
/// leave a gap no later entry of its chain gets over.
#[test]
fn a_later_fact_in_an_imprint_leaves_the_entry_in_its_chain() {
    let w = who();
    let post = facts(true);
    let mut later = stamp(&w, &post, None);
    later.ext = b"a fact of a later build".to_vec();
    sign(&w, &post, &mut later);
    let block = |i: &Imprint| Evidence { edited_at: None, imprint: Some(i.clone()), staff_name: None, earlier: vec![], post: post.clone() };
    let entry = removal_of(&w, &[block(&later)]).read().unwrap();
    assert!(matches!(entry.body.unwrap().act, Act::Remove { .. }), "it counts as usual");
    assert_eq!(entry.evidence, vec![Some(block(&later))], "and the fact is kept");
    later.ext.push(0);
    assert_eq!(why(removal_of(&w, &[block(&later)]).read()), "an imprint that does not verify", "it is signed");
}

/// Hollow takes everything behind the last dot of a name for its extension.
#[test]
fn no_part_of_a_file_name_stands_in_an_entry() {
    let w = who();
    let alex = w.alex.peer_id();
    let name = "Umowa nr 3.Jan Kowalski, Lipowa 17";
    let ext = std::path::Path::new(name).extension().unwrap().to_string_lossy().to_lowercase();
    assert_eq!(ext, "jan kowalski, lipowa 17", "as the send path reads it");
    let sha256 = hex::encode([1; 32]);
    let commit = crate::node::file_commit::FileCommit { author: &alex, mid: "m-1", size: 9, sha256: &sha256, name, ext: &ext, vthumb: None };
    let id = crate::node::file_commit::file_id_for(&commit);
    let post = facts(true);
    let mut signed = Imprint { name: Some(name_value(&[4; 32], &id, name)), ..stamp(&w, &post, None) };
    sign(&w, &post, &mut signed);
    let block = Evidence { edited_at: None, imprint: Some(signed), staff_name: None, earlier: vec![], post };
    let made = removal_of(&w, std::slice::from_ref(&block));
    let entry = made.read().unwrap();
    let kept = [made.head.clone(), made.body.clone(), made.blocks[0].clone()].concat();
    for part in ["Umowa", "Kowalski", "kowalski", "17", &id] {
        assert!(!kept.windows(part.len()).any(|w| w == part.as_bytes()), "{part}");
    }
    let mut beside = crate::node::removal_wire::Beside {
        file_id: id, name: name.into(), ext, nsalt: {
            use base64::Engine as _;
            base64::engine::general_purpose::STANDARD.encode([4; 32])
        }, vthumb: None,
    };
    let evidence = entry.evidence[0].as_ref().unwrap();
    assert!(beside.fits(&alex, evidence), "until the erase it travels beside");
    beside.ext = "jan".into();
    assert!(!beside.fits(&alex, evidence));
}

#[test]
fn the_limits_are_the_frozen_ones() {
    assert_eq!((MAX_ENTRY_BYTES, MAX_ENTRY_POSTS, MAX_REASON_CHARS, MAX_EARLIER_VERSIONS, MAX_MENTIONS), (40_960, 10, 200, 8, 50));
    assert_eq!((PACE_POSTS_PER_DAY, PACE_REMOVE_PERSON, PACE_NOTICE_POSTS, MAX_WAITING_ENTRIES), (300, 30, 50, 300));
    assert_eq!((MODERATOR_REACH_MS, SETTLE_MS, CLOCK_ALLOWANCE_MS), (604_800_000, 86_400_000, 600_000));
    assert_eq!((PAGE_ENTRIES, PAGE_BYTES, LIVE_ENVELOPE_BYTES), (200, 524_288, 184_320));
    assert_eq!((MAX_WANTED, MAX_WIRE_HEADS, MAX_LINE_HASHES), (200, 1024, 4096));
    assert_eq!((TEXT_ASK_IDS, TEXT_ASKS_PER_MINUTE, TEXT_PAGE_BYTES, TEXT_HOLDERS_PER_CONNECTION, TEXT_ASK_DAYS), (50, 6, 262_144, 3, 30));
    assert_eq!((MAX_NAME_BYTES, MAX_NAMED_POSTS, MAX_BODY_HEADS, MAX_HEAD_EXT_BYTES, MAX_BLOCKS), (1024, 400, 400, 1024, 1024));
    assert_eq!((MAX_VERSION_EXT_BYTES, HEAD_VERSION), (256, 1));
}
