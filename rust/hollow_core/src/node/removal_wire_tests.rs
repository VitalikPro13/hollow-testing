//! The JSON forms, against the independent vectors and against a 0.15.3 app.

use super::*;
use crate::node::types::{HavenMessage, Lane, MessageEnvelope};
use serde_json::{json, Value};

fn vectors(name: &str) -> Value {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../test").join(name);
    serde_json::from_str(&std::fs::read_to_string(path).expect("read the vectors")).expect("parse the vectors")
}

fn post<'a>(doc: &'a Value, v: &'a Value) -> PostVersion<'a> {
    let p = &v["post"];
    PostVersion {
        author: doc["author"]["id"].as_str().unwrap(),
        mid: p["mid"].as_str().unwrap(),
        ts: p["ts"].as_i64().unwrap(),
        edited_at: p["edited_at"].as_i64(),
        order_us: p["order_us"].as_i64(),
        reply_to: p["reply_to"].as_str(),
        album: p["album"].as_str(),
        file_id: p["file_id"].as_str(),
        text: p["text"].as_str().unwrap(),
    }
}

fn case<'a>(doc: &'a Value, name: &str) -> &'a Value {
    doc["vectors"].as_array().unwrap().iter().find(|v| v["name"].as_str().unwrap().contains(name)).unwrap_or_else(|| panic!("{name}"))
}

fn im(v: &Value) -> WireImprint {
    serde_json::from_value(v["im"].clone()).unwrap()
}

/// A `ch` envelope around `im`, as 0.15.3 writes the rest of it.
fn envelope(im: Value) -> String {
    json!({"t": "ch", "sid": "s", "cid": "c", "text": "hello", "ts": 5, "sig": "x", "pk": "y", "mid": "m", "order_us": 5000, "im": im}).to_string()
}

fn im_of(json: &str) -> Option<Box<WireImprint>> {
    match serde_json::from_str::<MessageEnvelope>(json).expect("the post still parses") {
        MessageEnvelope::ChannelMessage { inner } => inner.im,
        _ => panic!("a post"),
    }
}

#[test]
fn the_vectors_pin_the_imprint() {
    let doc = vectors("imprint_vectors.json");
    let (server, channel) = (doc["server"].as_str().unwrap(), doc["channel"].as_str().unwrap());
    let seed = |who: &str| crate::identity::native_identity::NativeKeypair::from_secret_bytes(
        &hex::decode(doc[who]["seed"].as_str().unwrap()).unwrap().try_into().unwrap(),
    );
    let (author, device) = (seed("author"), seed("device"));
    assert_eq!((author.peer_id(), device.peer_id()), (doc["author"]["id"].as_str().unwrap().into(), doc["device"]["id"].as_str().unwrap().into()));
    assert_eq!(doc["vectors"].as_array().unwrap().len(), 8);
    for v in doc["vectors"].as_array().unwrap() {
        let name = v["name"].as_str().unwrap();
        let wire = im(v);
        assert_eq!(serde_json::to_value(&wire).unwrap(), v["im"], "{name}: written as it was read");
        let version = post(&doc, v);
        let (facts, imprint) = wire.of(&version).unwrap_or_else(|e| panic!("{name}: {e:?}"));
        assert_eq!(hex::encode(imprint.text), v["text_value"].as_str().unwrap(), "{name}");
        assert_eq!(hex::encode(imprint.mentions), v["mention_value"].as_str().unwrap(), "{name}");
        assert_eq!(imprint.name.map(hex::encode).as_deref(), v["name_value"].as_str(), "{name}");
        let hash = imprint.hash(server, channel, version.author, &facts).unwrap();
        assert_eq!(hex::encode(hash), v["hash"].as_str().unwrap(), "{name}");
        assert!(imprint.holds(server, channel, version.author, &facts), "{name}");
        assert_eq!(author.sign(Imprint::master_statement(&hash).as_bytes()), imprint.sig, "{name}");
        assert_eq!(device.sign(Imprint::device_statement(&hash).as_bytes()), imprint.device_sig, "{name}");
        for (at, span) in wire.at.iter().zip(v["utf16"].as_array().unwrap()) {
            let word: String = version.text.chars().skip(at.place as usize).take(at.length as usize).collect();
            assert_eq!(word, span["word"].as_str().unwrap());
            assert!(word.starts_with('@') && span["start"].as_u64().unwrap() > at.place.into(), "the emoji moves only the UTF-16 place");
        }
    }
}

#[test]
fn a_file_posts_imprint_is_judged_without_its_card() {
    let doc = vectors("imprint_vectors.json");
    let v = case(&doc, "video poster");
    let version = post(&doc, v);
    let changes: [&dyn Fn(&mut WireFile); 7] = [
        &|f| f.name = "another.webp".into(),
        &|f| f.ext = "png".into(),
        &|f| f.size += 1,
        &|f| f.sha256 = "0".repeat(64),
        &|f| f.vthumb.as_mut().unwrap().name = "x".into(),
        &|f| f.vthumb.as_mut().unwrap().dur_ms += 1,
        &|f| (f.vthumb, f.vsha) = (None, None),
    ];
    for (i, change) in changes.iter().enumerate() {
        let mut wire = im(v);
        change(wire.file.as_mut().unwrap());
        assert_eq!(wire.of(&version).unwrap_err(), NoImprint::Wrong, "change {i} against the signed file id");
    }
    let plain = case(&doc, "for everybody");
    assert_eq!(im(plain).of(&version).unwrap_err(), NoImprint::Wrong, "a file post whose imprint names no file");
    assert_eq!(im(v).of(&PostVersion { file_id: None, ..version }).unwrap_err(), NoImprint::Wrong, "a file the post does not have");
    assert_eq!(im(v).of(&PostVersion { file_id: Some("0123456789abcdef0123456789abcdef"), ..version }).unwrap_err(), NoImprint::Absent, "an id that commits to nothing");
    assert_eq!(im(v).of(&PostVersion { mid: "another", ..version }).unwrap_err(), NoImprint::Wrong);

    // The id does not bind the video's own hash or a later fact: only the signature does.
    let mut wire = im(v);
    wire.file.as_mut().unwrap().vsha = Some("0".repeat(64));
    let mut later = im(v);
    later.x = "AAAA".into();
    for wire in [wire, later] {
        let (facts, imprint) = wire.of(&version).unwrap();
        assert!(!imprint.holds(doc["server"].as_str().unwrap(), doc["channel"].as_str().unwrap(), version.author, &facts));
    }
}

/// The card's own gate asks the same id, so a card that contradicts the imprint never lands.
#[test]
fn a_later_card_cannot_contradict_the_imprint() {
    let doc = vectors("imprint_vectors.json");
    let v = case(&doc, "album item");
    let version = post(&doc, v);
    let wire = im(v);
    let f = wire.file.as_deref().unwrap();
    wire.of(&version).expect("the imprint fits the post");
    let card = |sha256: &str, size, name: &str| {
        crate::node::file_commit::claim_refused(version.file_id.unwrap(), Some(&FileCommit { author: version.author, mid: version.mid, size, sha256, name, ext: &f.ext, vthumb: None }))
    };
    assert!(card(&f.sha256, f.size, &f.name).is_none());
    assert!(card(&"0".repeat(64), f.size, &f.name).is_some());
    assert!(card(&f.sha256, f.size + 1, &f.name).is_some());
    assert!(card(&f.sha256, f.size, "another.webp").is_some());
}

#[test]
fn empty_slots_are_absent_ones() {
    let doc = vectors("imprint_vectors.json");
    let v = case(&doc, "for everybody");
    let version = post(&doc, v);
    let same = PostVersion { reply_to: Some(""), album: Some(""), file_id: Some(""), ..version };
    assert_eq!(im(v).of(&same).unwrap(), im(v).of(&version).unwrap());
}

/// An odd or later `im` counts as absent and never costs its post, nor the page it is on.
#[test]
fn an_unreadable_imprint_is_no_imprint() {
    let doc = vectors("imprint_vectors.json");
    let good = case(&doc, "video poster")["im"].clone();
    assert!(im_of(&envelope(good.clone())).is_some());
    let with = |path: &str, value: Value| {
        let mut bad = good.clone();
        if let Some(slot) = bad.pointer_mut(path) {
            *slot = value;
        } else {
            bad[&path[1..]] = value;
        }
        bad
    };
    let mention = json!({"p": 0, "n": 1, "id": doc["author"]["id"]});
    let person = |id: &str| json!([{"p": 0, "n": 1, "id": id}]);
    assert!(im_of(&envelope(with("/at", json!(vec![mention.clone(); MAX_MENTIONS])))).is_some());
    assert!(im_of(&envelope(with("/file/name", json!("x".repeat(MAX_NAME_BYTES))))).is_some());
    assert!(im_of(&envelope(with("/x", json!(B64.encode([9; MAX_VERSION_EXT_BYTES]))))).is_some());
    let unreadable = [
        json!(null), json!(7), json!("im"), json!([]), json!({}),
        with("/v", json!(2)),
        with("/v", json!("later")),
        with("/tsalt", json!("AAAA")),
        with("/tsalt", json!(5)),
        with("/sig", json!("not base64!")),
        with("/dsig", json!("AAAA")),
        with("/dev", json!("phone")),
        with("/x", json!(B64.encode([9; MAX_VERSION_EXT_BYTES + 1]))),
        with("/x", json!("A".repeat(MAX_VERSION_EXT_BYTES * 2))),
        with("/x", json!("not base64!")),
        with("/x", json!([1])),
        with("/at", json!(vec![mention; MAX_MENTIONS + 1])),
        with("/at", person("alex")),
        with("/file/nsalt", json!("AAAA")),
        with("/file/sha256", json!("AB".repeat(32))),
        with("/file/vsha", json!("00")),
        with("/file/vthumb", json!(null)),
        with("/file/name", json!("x".repeat(MAX_NAME_BYTES + 1))),
        with("/file/ext", json!("x".repeat(MAX_NAME_BYTES + 1))),
        with("/file/vthumb/name", json!("x".repeat(MAX_NAME_BYTES + 1))),
    ];
    for bad in unreadable {
        assert!(im_of(&envelope(bad.clone())).is_none(), "{bad}");
        let edit = json!({"t": "edit", "mid": "m", "text": "x", "ts": 6, "sid": "s", "cid": "c", "im": bad.clone()});
        assert!(matches!(serde_json::from_value(edit), Ok(MessageEnvelope::EditMessage { im: None, .. })), "{bad}");
        let page = json!({"t": "ch_sync", "sid": "s", "cid": "c", "messages": [
            {"s": "a", "t": "one", "ts": 1, "im": bad.clone(), "rm": bad.clone()},
            {"s": "a", "t": "two", "ts": 2, "im": good.clone()},
        ]});
        let Ok(MessageEnvelope::ChannelSyncBatch { messages, .. }) = serde_json::from_value(page) else { panic!("the page is lost to {bad}") };
        assert!(messages[0].im.is_none() && messages[0].rm.is_none() && messages[1].im.is_some(), "{bad}");
    }
    for id in ["ab", "AB".repeat(32).as_str(), ""] {
        let odd: SyncMessageItem = serde_json::from_value(json!({"s": "a", "t": "", "ts": 1, "rm": {"id": id}})).unwrap();
        assert!(odd.rm.is_none(), "a removal that names no entry: {id:?}");
    }
    let removed = json!({"s": "a", "t": "", "ts": 1, "rm": {"id": "ab".repeat(32), "ev": "AAAA"}});
    let item: SyncMessageItem = serde_json::from_value(removed).unwrap();
    assert_eq!(*item.rm.unwrap(), RemovedItem { id: "ab".repeat(32), ev: Some("AAAA".into()) });
}

// -- What gives nothing away --

/// Evidence and entry carry values, never what they are made from. Without a salt no
/// guess at a name, a mentioned member or the words can be told from another.
#[test]
fn the_record_answers_no_guess_without_its_salt() {
    let doc = vectors("imprint_vectors.json");
    let removal = vectors("removal_vectors.json");
    let entry = &removal["entries"][0];
    let raw = |v: &Value| B64.decode(v.as_str().unwrap()).unwrap();
    let mut record = [raw(&entry["wire"]["head"]), raw(&entry["wire"]["body"])].concat();
    for post in entry["wire"]["posts"].as_array().unwrap() {
        record.extend(raw(&post["ev"]));
    }
    let holds = |needle: &[u8]| record.windows(needle.len()).any(|w| w == needle);
    for v in doc["vectors"].as_array().unwrap() {
        let wire = im(v);
        assert!(!holds(&raw(&v["im"]["tsalt"])), "a text salt");
        if let Some(f) = &wire.file {
            let id = v["post"]["file_id"].as_str().unwrap();
            assert!(!holds(&B64.decode(&f.nsalt).unwrap()), "a name salt");
            assert!(!holds(id.as_bytes()) && !holds(&hex::decode(id).unwrap()), "a file id, which hashes the name");
            assert!(!holds(f.name.as_bytes()) && !holds(f.ext.as_bytes()), "a clear name or extension");
            if let Some(video) = &f.vthumb {
                assert!(!holds(video.name.as_bytes()) && !holds(video.ext.as_bytes()) && !holds(video.cid.as_bytes()), "the video");
            }
        }
    }

    let v = case(&doc, "an emoji");
    let wire = im(v);
    let (_, imprint) = wire.of(&post(&doc, v)).unwrap();
    let salt = fixed(&wire.tsalt).unwrap();
    assert!(holds(&imprint.mentions), "the value itself is on record");
    assert_eq!(mention_value(&salt, false, &wire.at), imprint.mentions, "with the salt the right guess fits");
    assert_ne!(mention_value(&[0; 32], false, &wire.at), imprint.mentions, "without it even the right one does not");
    assert_ne!(mention_value(&salt, true, &wire.at), imprint.mentions);
    assert_ne!(mention_value(&salt, false, &wire.at[..1]), imprint.mentions);
    assert_ne!(text_value(&[0; 32], v["post"]["text"].as_str().unwrap()), imprint.text);
    let v = case(&doc, "album item");
    let (_, imprint) = im(v).of(&post(&doc, v)).unwrap();
    let name = v["im"]["file"]["name"].as_str().unwrap();
    assert_ne!(Some(name_value(&[0; 32], v["post"]["file_id"].as_str().unwrap(), name)), imprint.name);
}

// -- Entries on the wire --

fn entries(doc: &Value) -> Vec<(String, WireEntry)> {
    doc["entries"].as_array().unwrap().iter().map(|e| (e["name"].as_str().unwrap().into(), serde_json::from_value(e["wire"].clone()).unwrap())).collect()
}

#[test]
fn every_vector_entry_reads_from_its_wire_form() {
    let doc = vectors("removal_vectors.json");
    let server = doc["server"].as_str().unwrap();
    let mut unread = 0;
    for ((name, wire), v) in entries(&doc).into_iter().zip(doc["entries"].as_array().unwrap()) {
        assert_eq!(serde_json::to_value(&wire).unwrap(), v["wire"], "{name}: written as it was read");
        let entry = wire.read(server).unwrap_or_else(|e| panic!("{name}: {}", e.0));
        assert_eq!(hex::encode(entry.id), v["id"].as_str().unwrap(), "{name}");
        unread += usize::from(entry.body.as_ref().unwrap().act == Act::Unread);
        let head = wire.head_alone().read(server).unwrap();
        assert_eq!((head.id, head.body), (entry.id, None), "{name}: the head alone still names it");
        assert!(wire.read("another").is_err());
        assert!(WireEntry { sig: wire.dsig.clone(), ..wire.clone() }.read(server).is_err());
        assert!(WireEntry { head: "!".into(), ..wire }.read(server).is_err());
    }
    assert_eq!(unread, 2, "the later kind and the extension to understand");
}

#[test]
fn what_lies_beside_an_entry_is_checked_against_it() {
    let doc = vectors("removal_vectors.json");
    let (_, wire) = entries(&doc).remove(0);
    let server = doc["server"].as_str().unwrap();
    let channel = doc["channel"].as_str().unwrap();
    let alex = doc["people"]["alex"].as_str().unwrap();
    let entry = wire.read(server).unwrap();
    let evidence = |i: usize| entry.evidence[i].clone().unwrap();
    let beside = |i: usize| wire.posts[i].beside.clone().unwrap();

    assert!(beside(1).fits(alex, &evidence(1)), "the poster, by its imprint");
    assert!(beside(2).fits(alex, &evidence(2)), "the photo, by the staff member's value");
    assert!(!beside(1).fits(alex, &evidence(2)) && !beside(2).fits(alex, &evidence(1)) && !beside(2).fits(alex, &evidence(0)));
    for i in [1, 2] {
        assert!(!Beside { name: "harmless.webp".into(), ..beside(i) }.fits(alex, &evidence(i)), "a false name {i}");
        assert!(!Beside { file_id: "0".repeat(64), ..beside(i) }.fits(alex, &evidence(i)), "a false id {i}");
        assert!(!Beside { ext: "exe".into(), ..beside(i) }.fits(alex, &evidence(i)), "a false extension {i}");
    }
    // Whoever passes the entry on could otherwise rename the video under the author's proof.
    let video: [&dyn Fn(&mut VideoThumbRef); 4] = [
        &|v| v.name = "something vile.mp4".into(), &|v| v.cid = "0".repeat(64), &|v| v.ext = "exe".into(), &|v| v.size += 1,
    ];
    for change in video {
        let mut other = beside(1);
        change(other.vthumb.as_mut().unwrap());
        assert!(!other.fits(alex, &evidence(1)), "{:?}", other.vthumb);
    }
    assert!(!Beside { vthumb: None, ..beside(1) }.fits(alex, &evidence(1)));
    // A name whose id was made to fit it, against the name the author signed.
    let renamed = |evidence: &Evidence| {
        let file = evidence.post.file.as_ref().unwrap();
        let sha256 = hex::encode(file.sha256.unwrap());
        let b = Beside { name: "harmless.webp".into(), ..beside(1) };
        let commit = FileCommit { author: alex, mid: &evidence.post.mid, size: file.size, sha256: &sha256, name: &b.name, ext: &b.ext, vthumb: b.vthumb.as_ref() };
        Beside { file_id: file_id_for(&commit), ..b }.fits(alex, evidence)
    };
    assert!(!renamed(&evidence(1)));
    assert!(!renamed(&evidence(2)), "nor against the one the staff member vouched for");
    assert!(!beside(2).fits(alex, &evidence(3)), "a file older than committed ids");
    for i in [1, 2] {
        for nsalt in [String::new(), B64.encode([0; 32])] {
            assert!(!Beside { nsalt, ..beside(i) }.fits(alex, &evidence(i)));
        }
    }
    assert!(!beside(2).fits(doc["people"]["mia"].as_str().unwrap(), &evidence(2)));

    let photo = evidence(2);
    let file = photo.post.file.as_ref().unwrap();
    let named = |name: usize, ext: usize| {
        let (name, ext, sha256) = ("x".repeat(name), "x".repeat(ext), hex::encode(file.sha256.unwrap()));
        let commit = FileCommit { author: alex, mid: &photo.post.mid, size: file.size, sha256: &sha256, name: &name, ext: &ext, vthumb: None };
        let file_id = file_id_for(&commit);
        let vouched = Evidence { staff_name: Some(name_value(&[8; 32], &file_id, &name)), ..photo.clone() };
        Beside { file_id, nsalt: B64.encode([8; 32]), vthumb: None, name: name.clone(), ext: ext.clone() }.fits(alex, &vouched)
    };
    let most = MAX_NAME_BYTES;
    assert!(named(most, most) && !named(most + 1, 1) && !named(1, most + 1), "a true name past the limit");

    let added = Evidence::decode(&B64.decode(wire.posts[2].im.as_ref().unwrap()).unwrap()).unwrap();
    assert!(added.completes(&evidence(2), server, channel, alex), "another device had the imprint");
    let own: Beside = serde_json::from_value(doc["added_beside"].clone()).unwrap();
    assert!(own.fits(alex, &added) && !own.fits(alex, &evidence(2)), "it brings the author's salt");
    assert!(!beside(2).fits(alex, &added), "the staff member's word is not the author's");
    assert!(!added.completes(&evidence(3), server, channel, alex) && !added.completes(&evidence(1), server, channel, alex));
}

#[test]
fn an_entry_too_large_is_refused_before_it_is_decoded() {
    let doc = vectors("removal_vectors.json");
    let (_, good) = entries(&doc).remove(0);
    let server = doc["server"].as_str().unwrap();
    let bulky = |posts: Vec<WirePost>| WireEntry { posts, ..good.clone() }.read(server).unwrap_err().0;
    assert_eq!(bulky(vec![WirePost { ev: Some("!".repeat(MAX_ENTRY_BYTES * 2)), ..Default::default() }]), "an entry past its limit", "never looked at as base64");
    assert_eq!(bulky(vec![WirePost::default(); MAX_BLOCKS + 1]), "an entry past its limit");
}

#[test]
fn heads_read_back_and_refuse_another_spelling() {
    let head = Head { chain: [0xab; 32], n: 7, hash: [1; 32] };
    let wire = WireHead::of(&head);
    assert_eq!(wire.head(), Some(head));
    assert_eq!(WireHead { chain: wire.chain.to_uppercase(), ..wire.clone() }.head(), None);
    assert_eq!(WireHead { hash: "ab".into(), ..wire }.head(), None);
}

#[test]
fn a_removed_text_is_proven_by_words_salt_and_mentions() {
    let doc = vectors("imprint_vectors.json");
    let v = case(&doc, "an edit");
    let wire = im(v);
    let (_, imprint) = wire.of(&post(&doc, v)).unwrap();
    let good = TextVersion { edited_at: imprint.edited_at, text: "hello".into(), tsalt: Some(wire.tsalt.clone()), ..Default::default() };
    assert!(good.proven_by(&imprint));
    for bad in [
        TextVersion { text: "hallo".into(), ..good.clone() },
        TextVersion { edited_at: None, ..good.clone() },
        TextVersion { tsalt: None, ..good.clone() },
        TextVersion { tsalt: Some(B64.encode([0; 32])), ..good.clone() },
        TextVersion { all: true, ..good.clone() },
        TextVersion { at: vec![Mention { place: 0, length: 1, person: "x".into() }], ..good.clone() },
    ] {
        assert!(!bad.proven_by(&imprint), "{bad:?}");
    }
}

/// Base58 decodes in quadratic time: one id of a megabyte would stop the app for minutes,
/// inside the parse and before any gate.
#[test]
fn a_long_id_is_refused_before_it_is_decoded() {
    let doc = vectors("imprint_vectors.json");
    let good = case(&doc, "for everybody")["im"].clone();
    let long = "2".repeat(200_000);
    let mut device = good.clone();
    device["dev"] = json!(long);
    let mut mention = good.clone();
    mention["at"] = json!([{"p": 0, "n": 1, "id": long}]);
    for bad in [device, mention] {
        let text = envelope(bad);
        let start = std::time::Instant::now();
        assert!(im_of(&text).is_none());
        assert!(start.elapsed() < std::time::Duration::from_secs(1), "{:?}", start.elapsed());
    }
    let v = case(&doc, "for everybody");
    let (facts, imprint) = im(v).of(&post(&doc, v)).unwrap();
    let other = Imprint { device: long, ..imprint };
    let start = std::time::Instant::now();
    assert!(!other.holds(doc["server"].as_str().unwrap(), doc["channel"].as_str().unwrap(), doc["author"]["id"].as_str().unwrap(), &facts));
    assert!(start.elapsed() < std::time::Duration::from_secs(1), "a signature by it: {:?}", start.elapsed());
}

// -- Lists and the reason for a missing body --

/// A holder passes on what other people wrote, so one odd element costs itself alone.
#[test]
fn one_odd_element_does_not_cost_its_neighbours() {
    let doc = vectors("removal_vectors.json");
    let good = doc["entries"][0]["wire"].clone();
    let list = json!([good, 7, {"head": 5}, null, good]);
    let page = json!({"type": "removal_page", "server_id": "s", "nonce": 1, "entries": list, "more": true});
    let Ok(HavenMessage::RemovalPage { entries, more: true, .. }) = serde_json::from_value(page) else { panic!("the page is lost") };
    assert_eq!((entries.kept.len(), entries.odd), (2, 3));
    let live = json!({"t": "removals", "sid": "s", "entries": list});
    let Ok(MessageEnvelope::RemovalEntries { entries, .. }) = serde_json::from_str(&live.to_string()) else { panic!("the envelope is lost") };
    assert_eq!((entries.kept.len(), entries.odd), (2, 3));
    assert_eq!(serde_json::to_value(&entries).unwrap(), json!([good, good]), "written as a plain list");

    let version = json!({"text": "hello"});
    let text = json!({"mid": "m", "author": "a", "versions": [version, {"text": 5}, version]});
    let page = json!({"type": "removed_text_page", "server_id": "s", "channel_id": "c", "nonce": 1, "texts": [{"mid": 1}, text]});
    let Ok(HavenMessage::RemovedTextPage { texts, .. }) = serde_json::from_value(page) else { panic!("the page is lost") };
    assert_eq!((texts.kept.len(), texts.odd), (1, 1));
    assert_eq!((texts.kept[0].versions.kept.len(), texts.kept[0].versions.odd), (2, 1));
    assert!(serde_json::from_value::<Each<WireEntry, 9>>(json!({"0": 1})).is_err(), "still a list");
}

/// An empty element is two bytes on the wire and a hundred times that in memory.
#[test]
fn a_list_stops_growing_at_its_limit() {
    let doc = vectors("removal_vectors.json");
    let good = doc["entries"][1]["wire"].clone();
    let page = json!({"t": "removals", "sid": "s", "entries": vec![good.clone(); PAGE_ENTRIES + 2]});
    let Ok(MessageEnvelope::RemovalEntries { entries, .. }) = serde_json::from_value(page) else { panic!("the envelope is lost") };
    assert_eq!((entries.kept.len(), entries.odd), (PAGE_ENTRIES, 2), "a later element past it is odd, the page stands");
    let text = json!({"mid": "m", "author": "a", "versions": vec![json!({}); MAX_EARLIER_VERSIONS + 5]});
    let text: RemovedText = serde_json::from_value(text).unwrap();
    assert_eq!((text.versions.kept.len(), text.versions.odd), (MAX_EARLIER_VERSIONS + 1, 4));
    let page = json!({"type": "removed_text_page", "server_id": "s", "channel_id": "c", "nonce": 1, "texts": vec![text; TEXT_ASK_IDS + 1]});
    let Ok(HavenMessage::RemovedTextPage { texts, .. }) = serde_json::from_value(page) else { panic!("the page is lost") };
    assert_eq!((texts.kept.len(), texts.odd), (TEXT_ASK_IDS, 1));

    let mut crowded = good;
    crowded["posts"] = json!(vec![0; 10 * MAX_BLOCKS]);
    let read: WireEntry = serde_json::from_value(crowded).unwrap();
    assert_eq!(read.posts.len(), MAX_BLOCKS + 1);
    assert_eq!(read.read(doc["server"].as_str().unwrap()).unwrap_err().0, "an entry past its limit");
}

/// The place names the block, so nothing may move up; what is odd did not come.
#[test]
fn an_odd_part_of_an_entry_keeps_the_places_of_the_others() {
    let doc = vectors("removal_vectors.json");
    let server = doc["server"].as_str().unwrap();
    let mut wire = doc["entries"][0]["wire"].clone();
    wire["posts"][0] = json!("later");
    wire["posts"][1]["beside"] = json!({"later": true});
    wire["posts"][2]["ev"] = json!({"v": 2});
    wire["posts"][2]["im"] = json!(5);
    let read: WireEntry = serde_json::from_value(wire).unwrap();
    let entry = read.read(server).unwrap();
    assert_eq!(entry.evidence.iter().map(Option::is_some).collect::<Vec<_>>(), [false, true, false, true]);
    assert!(read.posts[1].beside.is_none() && read.posts[2].im.is_none() && read.posts[2].beside.is_some());
}

/// These the sender alone makes, and in two of them leaving one out would change the rest.
#[test]
fn an_odd_element_of_the_senders_own_lists_refuses_the_message() {
    let head = WireHead::of(&Head { chain: [1; 32], n: 1, hash: [1; 32] });
    let reads = |msg: Value| serde_json::from_value::<HavenMessage>(msg).is_ok();
    let ask = |heads: Value, want: Value| reads(json!({"type": "removal_ask", "server_id": "s", "nonce": 1, "heads": heads, "want": want}));
    assert!(ask(json!([head]), json!(["ab"])));
    assert!(!ask(json!([head, 5]), json!([])) && !ask(json!([]), json!([5])));
    let line = |hashes: Value| reads(json!({"type": "removal_page", "server_id": "s", "nonce": 1, "line": {"chain": "ab", "from": 1, "hashes": hashes}}));
    assert!(line(json!(["ab"])) && !line(json!([null, "ab"])), "the place is the number");
    let text = |mids: Value, heads: Value| reads(json!({"type": "removed_text_ask", "server_id": "s", "channel_id": "c", "nonce": 1, "mids": mids, "owner_heads": heads}));
    assert!(text(json!(["m"]), json!([head])));
    assert!(!text(json!(["m", 1]), json!([])));
    assert!(!text(json!(["m"]), json!([head, {"later": 1}])), "left out, two logs could look equal and an erased text go out");
}

/// "Hidden from you" ends the search; "I do not have it" sends us to another member.
#[test]
fn a_missing_body_says_why() {
    let doc = vectors("removal_vectors.json");
    let (_, whole) = entries(&doc).remove(0);
    let server = doc["server"].as_str().unwrap();
    let everybody = whole.head_alone();
    assert_eq!((everybody.no_body, everybody.body.is_none(), everybody.posts.len()), (None, true, 0), "nobody judged who may see it");
    assert_eq!(whole.withheld(), WireEntry { no_body: Some(NoBody::Hidden), ..everybody.clone() });
    for passed_on in [everybody.withheld(), whole.withheld().withheld()] {
        assert_eq!(passed_on.no_body, Some(NoBody::Missing), "whoever lacks it cannot say it is hidden");
        assert!(passed_on.read(server).unwrap().body.is_none());
    }
    assert_eq!(whole.withheld().head_alone().no_body, None);
    let json = serde_json::to_value(whole.withheld()).unwrap();
    assert_eq!(json["no_body"], "hidden");
    assert_eq!(serde_json::to_value(everybody.withheld()).unwrap()["no_body"], "missing");
    let mut later = json;
    later["no_body"] = json!({"later": 1});
    assert_eq!(serde_json::from_value::<WireEntry>(later).unwrap(), everybody, "an unknown reason is none");
}

// -- An app of 0.15.3 --

/// The 0.15.3 shapes of everything that gained a field. None of them denies unknown ones.
mod v0153 {
    use serde::Deserialize;

    #[derive(Debug, Deserialize)]
    pub struct Post {
        pub sid: String,
        pub text: String,
        pub ts: i64,
        #[serde(default)]
        pub sig: Option<String>,
        #[serde(default)]
        pub mid: Option<String>,
    }

    #[derive(Debug, Deserialize)]
    pub struct Item {
        pub s: String,
        pub t: String,
        pub ts: i64,
        #[serde(default)]
        pub sig: Option<String>,
    }

    #[derive(Debug, Deserialize)]
    #[serde(tag = "t")]
    pub enum Envelope {
        #[serde(rename = "ch")]
        Post {
            #[serde(flatten)]
            inner: Box<Post>,
        },
        #[serde(rename = "edit")]
        Edit { mid: String, text: String, ts: i64 },
        #[serde(rename = "ch_sync")]
        Page { sid: String, messages: Vec<Item> },
        #[serde(rename = "ch_hint")]
        Hint { mid: String, mentioned_names: Vec<String> },
        #[serde(rename = "carried")]
        Carried {
            #[allow(dead_code)]
            msg: Box<Haven>,
        },
    }

    #[derive(Debug, Deserialize)]
    #[serde(tag = "type")]
    pub enum Haven {
        #[serde(rename = "sync_request")]
        SyncRequest { server_id: String, state_vector_json: String },
        #[serde(rename = "sync_response")]
        SyncResponse { server_id: String, ops_json: String },
        #[serde(rename = "notif_hint")]
        Hint { server_id: String, mentioned_names: Vec<String> },
    }
}

fn item(im: Value) -> SyncMessageItem {
    serde_json::from_value(json!({"s": "a", "t": "hello", "ts": 5, "sig": "x", "im": im})).unwrap()
}

#[test]
fn an_older_app_reads_everything_that_gained_a_field() {
    let doc = vectors("imprint_vectors.json");
    let im = case(&doc, "video poster")["im"].clone();
    let removed: SyncMessageItem = serde_json::from_value(json!({"s": "a", "t": "", "ts": 6, "rm": {"id": "ab".repeat(32)}})).unwrap();
    let post: MessageEnvelope = serde_json::from_str(&envelope(im.clone())).unwrap();
    let edit: MessageEnvelope = serde_json::from_value(json!({"t": "edit", "mid": "m", "text": "x", "ts": 6, "sid": "s", "cid": "c", "im": im.clone()})).unwrap();
    let page: MessageEnvelope = serde_json::from_value(json!({"t": "ch_sync", "sid": "s", "cid": "c", "messages": [item(im), removed]})).unwrap();
    let hint: MessageEnvelope = serde_json::from_value(json!({"t": "ch_hint", "sid": "s", "cid": "c", "mid": "m", "mentioned_names": ["Alex"], "mentioned_ids": ["id"]})).unwrap();
    let old = |e: &MessageEnvelope| {
        let sent = serde_json::to_string(e).unwrap();
        assert!(sent.contains("\"im\"") || sent.contains("\"mentioned_ids\""), "the new field is on the wire: {sent}");
        serde_json::from_str::<v0153::Envelope>(&sent).unwrap_or_else(|e| panic!("{e}: {sent}"))
    };
    assert!(matches!(old(&post), v0153::Envelope::Post { inner } if (inner.sid.as_str(), inner.text.as_str(), inner.ts) == ("s", "hello", 5) && inner.sig.is_some() && inner.mid.is_some()));
    assert!(matches!(old(&edit), v0153::Envelope::Edit { mid, text, ts: 6 } if mid == "m" && text == "x"));
    let v0153::Envelope::Page { sid, messages } = old(&page) else { panic!("a page") };
    assert_eq!((sid.as_str(), messages.len(), messages[0].s.as_str(), messages[0].t.as_str(), messages[0].ts), ("s", 2, "a", "hello", 5));
    assert!(messages[0].sig.is_some() && messages[1].sig.is_none(), "an empty row has no signature, so an older app drops that item alone");
    assert!(matches!(old(&hint), v0153::Envelope::Hint { mid, mentioned_names } if mid == "m" && mentioned_names == ["Alex"]));

    let ask = HavenMessage::SyncRequest { server_id: "s".into(), state_vector_json: "{}".into(), mls_epoch: None, nonce: None, full: None, digest: None, x: None, rl: Some("0".repeat(16)), nd: None };
    let answer = HavenMessage::SyncResponse { server_id: "s".into(), ops_json: "[]".into(), nonce: None, page: None, digest: None, x: None, rl: Some("0".repeat(16)), nd: None };
    let hint: HavenMessage = serde_json::from_value(json!({"type": "notif_hint", "server_id": "s", "channel_id": "c", "mentioned_names": [], "mentioned_ids": ["id"]})).unwrap();
    let old = |m: &HavenMessage| serde_json::from_str::<v0153::Haven>(&serde_json::to_string(m).unwrap()).unwrap();
    assert!(matches!(old(&ask), v0153::Haven::SyncRequest { server_id, state_vector_json } if server_id == "s" && state_vector_json == "{}"));
    assert!(matches!(old(&answer), v0153::Haven::SyncResponse { server_id, ops_json } if server_id == "s" && ops_json == "[]"));
    assert!(matches!(old(&hint), v0153::Haven::Hint { server_id, mentioned_names } if server_id == "s" && mentioned_names.is_empty()));
}

/// What an older app sends still reads here, and nothing new is written unasked.
#[test]
fn a_frame_without_the_new_fields_reads_and_writes_as_before() {
    let post = json!({"t": "ch", "sid": "s", "cid": "c", "text": "hello", "ts": 5});
    let read: MessageEnvelope = serde_json::from_value(post.clone()).unwrap();
    assert_eq!(serde_json::to_value(&read).unwrap(), post);
    let ask = json!({"type": "sync_request", "server_id": "s", "state_vector_json": "{}"});
    let read: HavenMessage = serde_json::from_value(ask.clone()).unwrap();
    assert_eq!(serde_json::to_value(&read).unwrap(), ask);
    let item: SyncMessageItem = serde_json::from_value(json!({"s": "a", "t": "x", "ts": 1})).unwrap();
    let written = serde_json::to_value(&item).unwrap();
    assert!(written.get("im").is_none() && written.get("rm").is_none());
}

fn asks_and_pages() -> [HavenMessage; 4] {
    let (server_id, channel_id) = ("s".to_string(), "c".to_string());
    [
        HavenMessage::RemovalAsk { server_id: server_id.clone(), nonce: 1, heads: vec![], line: None, want: vec![] },
        HavenMessage::RemovalPage { server_id: server_id.clone(), nonce: 1, entries: Each::default(), heads: vec![], line: None, more: false },
        HavenMessage::RemovedTextAsk { server_id: server_id.clone(), channel_id: channel_id.clone(), nonce: 1, mids: vec![], owner_heads: vec![] },
        HavenMessage::RemovedTextPage { server_id, channel_id, nonce: 1, texts: Each::default(), none: vec![], heads_differ: false, more: false },
    ]
}

/// An older app fails to parse them and drops them, carried or bare. Its push fetch shows
/// the loud banner for an envelope it cannot read, so none may wait for a phone that is
/// away: live-only, and an answer is never kept.
#[test]
fn an_older_app_drops_the_new_messages_and_no_phone_is_woken() {
    for msg in asks_and_pages() {
        let kind = msg.wire_kind();
        let bare = serde_json::to_string(&msg).unwrap();
        assert!(serde_json::from_str::<v0153::Haven>(&bare).is_err(), "{kind}");
        assert_eq!(msg.lane(), Lane::Carried, "{kind}");
        assert!(msg.live_only(), "{kind}");
        assert_eq!(msg.server_scope().as_deref(), Some("s"), "{kind}: a denied server's never leaves");
        assert!(!crate::node::fetch_keep::durable(&msg), "{kind}");
        let page = matches!(msg, HavenMessage::RemovalPage { .. } | HavenMessage::RemovedTextPage { .. });
        let carried = MessageEnvelope::Carried { at_ms: 1, msg: Box::new(msg) };
        let sent = serde_json::to_string(&carried).unwrap();
        assert!(serde_json::from_str::<v0153::Envelope>(&sent).is_err(), "{kind}");
        assert!(carried.live_only(), "{kind}");
        assert_eq!(carried.answers_an_ask(), page, "{kind}");
        assert!(serde_json::from_str::<MessageEnvelope>(&sent).is_ok(), "{kind} reads back here");
    }
    let entries = MessageEnvelope::RemovalEntries { sid: "s".into(), cid: None, entries: Each::default() };
    assert!(serde_json::from_str::<v0153::Envelope>(&serde_json::to_string(&entries).unwrap()).is_err());
    assert!(!entries.live_only(), "the relay's ring hands it over late");
}

/// A restricted channel's entries travel in its own group alone, never the server's.
#[test]
fn entries_of_a_restricted_channel_fit_only_its_own_group() {
    let fits = |cid: Option<&str>, group: Option<&str>| {
        let envelope = MessageEnvelope::RemovalEntries { sid: "s".into(), cid: cid.map(str::to_owned), entries: Each::default() };
        crate::node::crypto_handler::mls_envelope_fits_group(&envelope, "s", group, |c| c == "staff")
    };
    assert!(fits(None, None) && fits(Some("open"), None) && fits(Some("staff"), Some("staff")));
    assert!(!fits(Some("staff"), None), "bodies of a restricted channel in the server's group");
    assert!(!fits(None, Some("staff")) && !fits(Some("open"), Some("staff")));
}

// -- Sizes --

#[test]
fn the_largest_forms_fit_their_carriers() {
    /// `ring_evict.h`: a larger topic frame never enters a relay ring.
    const RING_FRAME: usize = 256 * 1024;
    /// Olm or MLS ciphertext in base64, and the frame around it.
    fn framed(json: usize) -> usize {
        json / 3 * 4 + 2048
    }
    let doc = vectors("imprint_vectors.json");
    let size = |im: &WireImprint| {
        assert!(im.readable());
        serde_json::to_string(im).unwrap().len()
    };
    let plain = size(&im(case(&doc, "no order number")));
    let photo = size(&im(case(&doc, "album item")));
    let later = size(&im(case(&doc, "the longest later fact"))) - plain;
    let mention = Mention { place: 65_535, length: 64, person: doc["author"]["id"].as_str().unwrap().into() };
    let mut worst = im(case(&doc, "video poster"));
    worst.all = true;
    worst.at = vec![mention; MAX_MENTIONS];
    let fifty = size(&worst);
    // 255 of the widest characters a file system takes, for every name there is.
    let long = "\u{ffff}".repeat(255);
    let f = worst.file.as_mut().unwrap();
    (f.name, f.ext) = (long.clone(), long.clone());
    let video = f.vthumb.as_mut().unwrap();
    (video.name, video.ext) = (long.clone(), long);
    worst.x = B64.encode([0; MAX_VERSION_EXT_BYTES]);
    let worst = size(&worst);
    println!("im: plain {plain}, photo {photo}, video poster and fifty mentions {fifty}, a full extension {later}, longest names and extension {worst} bytes");
    assert!(plain < 420 && photo < 650 && fifty < 5_000 && worst < 9_000, "{plain} {photo} {fifty} {worst}");
    let post = framed(worst + 2 * crate::node::crypto_handler::MAX_MESSAGE_BYTES);
    assert!(post < RING_FRAME, "the largest text, every byte escaped, beside the largest imprint: {post}");

    let entry = MAX_ENTRY_BYTES / 3 * 4 + 4 * (3 + MAX_ENTRY_POSTS) + 2 * 88;
    let named = MAX_ENTRY_POSTS * (5 * 2 * MAX_NAME_BYTES + 512);
    assert!(framed(entry) < RING_FRAME, "one entry: {}", framed(entry));
    // Ten names an author filled to the limit do not fit beside it, hence the constant.
    assert!(entry < LIVE_ENVELOPE_BYTES && framed(LIVE_ENVELOPE_BYTES) < RING_FRAME, "a live envelope");
    let page = framed(PAGE_BYTES + 2 * entry + named + MAX_WIRE_HEADS * 200 + MAX_LINE_HASHES * 70);
    assert!(page < crate::node::sync_handler::SYNC_PAGE_WIRE_BYTES / 8, "a page: {page}");
}
