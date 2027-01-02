//! Hiding, erasing and putting back, place by place. Erasing is the one thing nobody can
//! undo, so most of these ask what it must NOT touch.

use super::*;
use crate::node::removal_eraser::{self, StoreEraser};
use crate::node::removal_seam::{doubles::FixedLog, Eraser};
use crate::storage::messages::{ChannelInsert, RowV4, StampLimit};
use crate::vault::content_store::ContentStore;
use crate::vault::pipeline::VaultManifest;

const KEY: &str = "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff";
const ENTRY: [u8; 32] = [0xe1; 32];
const OTHER: [u8; 32] = [0xe2; 32];
const ALEX: &str = "alex";
const WORD: &str = "zebrawort";

struct Home {
    tmp: crate::test_tmp::TestDir,
    db: String,
    log: Arc<FixedLog>,
}

impl Home {
    /// An install of its own: database, files, vault and a log that says what it is told.
    fn new() -> Self {
        let tmp = crate::test_tmp::tempdir().unwrap();
        unsafe { std::env::set_var("HOLLOW_DATA_DIR", tmp.path()) };
        let db = tmp.path().join("messages.db").to_str().unwrap().to_owned();
        std::fs::create_dir_all(crate::node::file_transfer::files_dir()).unwrap();
        crate::node::at_rest::init(&db, KEY).unwrap();
        let home = Self { tmp, db, log: Arc::new(FixedLog::default()) };
        install_log(&home.store(), home.log.clone());
        home
    }
    fn store(&self) -> MessageStore {
        MessageStore::open(&self.db, KEY).unwrap()
    }
    fn vault(&self) -> ContentStore {
        ContentStore::open(&self.db, KEY, &self.tmp.path().join("vault")).unwrap()
    }
    fn eraser(&self) -> StoreEraser {
        StoreEraser::new(&self.db, KEY, None)
    }
    /// Every file in the folders that hold bytes of posts.
    fn bytes(&self) -> Vec<String> {
        ["files", "vault", "vault_cache", "audio_cache"].iter().flat_map(|dir| files_under(&self.tmp.path().join(dir))).collect()
    }
    /// The log counts `entry`, and the eraser hides what it names.
    fn hide(&self, entry: [u8; 32], targets: &[Target]) {
        self.log.counting.lock().unwrap().push((entry, targets.to_vec()));
        self.eraser().hide("s", &entry, targets).unwrap();
    }
    fn erase(&self, entry: [u8; 32], targets: &[Target]) {
        self.store().queue_erase_bytes("s", &hex::encode(entry), targets).unwrap();
        self.drain();
    }
    fn put_back(&self, entry: [u8; 32], targets: &[Target], mids: &[&str]) {
        self.log.put_back.lock().unwrap().push((entry, mids.iter().map(|m| (*m).to_owned()).collect()));
        self.eraser().put_back("s", &entry, targets).unwrap();
    }
    /// The queue is worked by a thread of its own; here by whoever gets there.
    fn drain(&self) {
        for _ in 0..200 {
            removal_eraser::run(&self.db, KEY, None).unwrap();
            if count(&self.store(), "SELECT COUNT(*) FROM removal_erase_queue") == 0 {
                return;
            }
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        panic!("the erase queue never emptied");
    }
}

impl Drop for Home {
    /// The eraser's thread may still hold the database this directory goes with.
    fn drop(&mut self) {
        removal_eraser::idle_for_test(&self.db);
    }
}

fn post(mid: &str) -> Target {
    Target::Post { channel: Some("c".into()), mid: mid.into(), author: ALEX.into() }
}

fn count(store: &MessageStore, query: &str) -> i64 {
    store.conn_for_test().query_row(query, [], |r| r.get(0)).unwrap()
}

fn say(store: &MessageStore, (server, channel, author): (&str, &str, &str), mid: &str, ts: i64, text: &str) -> ChannelInsert {
    store
        .insert_channel_message_judged(server, channel, author, text, false, ts, Some("sig"), Some("pk"), Some(mid), None, None, Some(ts * 1000), None, RowV4::NONE)
        .unwrap()
}

const HERE: (&str, &str, &str) = ("s", "c", ALEX);

fn row(store: &MessageStore, mid: &str) -> Row {
    rows_of(store.conn_for_test(), "SELECT * FROM channel_messages WHERE message_id = ?1", &[&mid]).unwrap().pop().unwrap_or_default()
}

fn hash(n: u8) -> String {
    hex::encode([n; 32])
}

/// A file on disk with its card, sealed as the app keeps it.
fn file(store: &MessageStore, mid: &str, fid: &str, context: &str, author: &str, content: Option<&str>, name: &str) -> std::path::PathBuf {
    let path = crate::node::file_transfer::final_file_path(fid, "png");
    crate::node::at_rest::write_all(&path, format!("picture bytes {WORD}").as_bytes()).unwrap();
    let kind = if context.contains(':') { "channel" } else { "dm" };
    store
        .insert_file_metadata(fid, name, "png", "image/png", 9, 0, true, None, None, Some(mid), kind, context, author, false, 5, None, Some("blurred zebrawort"), Some(&hash(5)))
        .unwrap();
    let conn = store.conn_for_test();
    conn.execute("UPDATE files SET disk_path = ?2, completed_at = 6, content_id = ?3 WHERE file_id = ?1", params![fid, path.to_str(), content]).unwrap();
    path
}

fn manifest(cid: &str, mid: &str, author: &str) -> VaultManifest {
    serde_json::from_value(serde_json::json!({
        "content_id": cid, "encryption_key": "01".repeat(32), "nonce": "01".repeat(12), "original_size": 9, "k": 1, "m": 0, "shard_count": 1,
        "file_name": format!("{WORD}.png"), "mime_type": "image/png", "storage_tier": "Standard", "created_at": 5,
        "creator_peer_id": author, "channel_id": "c", "message_id": mid, "shard_hashes": [],
    }))
    .unwrap()
}

/// Every cell of every table that holds `word` in any spelling, as `table.column`.
fn cells_with(store: &MessageStore, word: &str) -> Vec<String> {
    let conn = store.conn_for_test();
    let mut names = conn.prepare("SELECT name FROM sqlite_master WHERE type = 'table'").unwrap();
    let names: Vec<String> = names.query_map([], |r| r.get(0)).unwrap().map(Result::unwrap).collect();
    let mut hits = Vec::new();
    for table in names {
        for column in columns(conn, &table).unwrap() {
            let Ok(mut stmt) = conn.prepare(&format!("SELECT CAST(\"{column}\" AS BLOB) FROM \"{table}\"")) else { continue };
            let Ok(cells) = stmt.query_map([], |r| r.get::<_, Option<Vec<u8>>>(0)) else { continue };
            let found = cells.flatten().flatten().any(|cell| cell.to_ascii_lowercase().windows(word.len()).any(|w| w == word.as_bytes()));
            if found {
                hits.push(format!("{table}.{column}"));
            }
        }
    }
    hits.sort();
    hits.dedup();
    hits
}

fn files_under(dir: &std::path::Path) -> Vec<String> {
    let mut out = Vec::new();
    for entry in std::fs::read_dir(dir).into_iter().flatten().flatten() {
        if entry.path().is_dir() {
            out.extend(files_under(&entry.path()));
        } else {
            out.push(entry.path().strip_prefix(dir).unwrap().display().to_string());
        }
    }
    out.sort();
    out
}

/// A post with everything a post can have here.
fn fill(home: &Home) -> (String, String) {
    let (store, vault) = (home.store(), home.vault());
    let (fid, cid, sticker) = (hash(0xf1), hash(0xc1), hash(0xa1));
    let text = format!("{WORD} first [a:s:{sticker}:10:10]");
    assert_eq!(say(&store, HERE, "m", 5, &text), ChannelInsert::Stored);
    let conn = store.conn_for_test();
    conn.execute("UPDATE channel_messages SET file_id = ?1, album_id = 'zebrawort-album', dev_device = 'd', dev_sig = 'zebrawortsig' WHERE message_id = 'm'", [&fid]).unwrap();
    file(&store, "m", &fid, "s:c", ALEX, Some(&cid), &format!("{WORD}.png"));
    for (n, at) in [(1, 10), (2, 20)] {
        assert!(store.edit_channel_message("m", &format!("{WORD} edit {n}"), at, Some("sig"), Some("pk"), None, StampLimit::stored(100)).unwrap());
    }
    store.update_channel_link_preview("m", r#"{"url":"https://zebrawort.example","title":"zebrawort","description":"","domain":"","site_name":"","thumb_webp_b64":"emVicmF3b3J0"}"#).unwrap();
    store.add_reaction("m", "\u{1f44d}", "bo", 30, Some("sig"), Some("pk"), StampLimit::stored(100)).unwrap();
    store.save_asset_blob(&sticker, b"sticker zebrawort", false, "sticker").unwrap();
    conn.execute(
        "INSERT INTO fetch_kept (pool, scope, sender, device, room, frame, frame_sha, opened, weight, kept_ms) VALUES (0, 's', 'a', 'd', 'r', x'00', x'01', ?1, 1, 1)",
        [format!(r#"{{"t":"ch","sid":"s","cid":"c","mid":"m","text":"{WORD}"}}"#).into_bytes()],
    )
    .unwrap();
    vault.store_shard("s", &cid, 0, 1, 0, 9, crate::vault::content_store::StorageTier::Standard, WORD.as_bytes()).unwrap();
    vault.save_manifest("s", "c", &manifest(&cid, "m", ALEX)).unwrap();
    assert!(vault.hear_manifest(&fid, "bo", ALEX, "s", "c", &manifest(&cid, "m", ALEX), 1).unwrap());
    for temp in [format!(".stream_send_{fid}_x.tmp"), format!(".ws_recv_{fid}.1.tmp")] {
        std::fs::write(crate::node::file_transfer::files_dir().join(temp), WORD).unwrap();
    }
    let cache = crate::vault::pipeline::vault_cache_dir();
    std::fs::create_dir_all(&cache).unwrap();
    std::fs::write(cache.join(format!("{cid}.png")), WORD).unwrap();
    (fid, cid)
}

#[test]
fn nothing_of_a_removed_post_is_left_but_its_words_in_the_archive() {
    let home = Home::new();
    let (fid, cid) = fill(&home);
    let before = cells_with(&home.store(), WORD);
    for place in ["channel_messages.text", "message_edits.old_text", "files.file_name", "files.thumb_b64", "vault_manifests.manifest_json", "vault_heard_manifests.manifest_json", "fetch_kept.opened", "emote_blobs.bytes"] {
        assert!(before.iter().any(|c| c == place), "precondition: the search finds {place} in {before:?}");
    }
    assert!(home.bytes().len() >= 5, "precondition: {:?}", home.bytes());

    home.hide(ENTRY, &[post("m")]);
    home.erase(ENTRY, &[post("m")]);
    let store = home.store();
    store.conn_for_test().execute_batch("INSERT INTO channel_messages_fts(channel_messages_fts) VALUES('optimize')").unwrap();
    let left = cells_with(&store, WORD);
    assert!(left.iter().all(|c| c.starts_with("removed_posts.")), "left outside the Archive: {left:?}");
    assert!(!left.is_empty(), "the Archive keeps the words");
    for name in [&fid, &cid] {
        let left = cells_with(&store, name);
        assert!(left.iter().all(|c| c.starts_with("removed_posts.")), "{name} is left in {left:?}");
    }
    assert_eq!(home.bytes(), Vec::<String>::new(), "bytes are left on disk");
    assert!(store.file_senders_for_message("m").unwrap().is_empty(), "a shards bundle takes a manifest only beside its post's card");
    assert_eq!(count(&store, "SELECT COUNT(*) FROM file_keys"), 0, "a file key outlives its file");
    let empty = row(&store, "m");
    assert_eq!((text_of(&empty, "text"), number_of(&empty, "timestamp"), number_of(&empty, "hidden_at")), (Some(""), Some(5), Some(0)));
    let more: Vec<&String> = empty.iter().filter(|(k, v)| !v.is_null() && !EMPTY_ROW_KEEPS.contains(&k.as_str())).map(|(k, _)| k).collect();
    assert_eq!(more, ["hidden_at", "removed_by", "text"], "the empty row holds more than its place");
    assert_eq!(store.kept_words("s", "c", "m").unwrap().2.len(), 3, "the removed version and both before it");

    // The owner erases the words: not even what could confirm a guess stays.
    home.log.erased.lock().unwrap().push((ALEX.into(), "m".into(), 77));
    home.eraser().erase_text("s", &OTHER, 77, ALEX, &["m".into()]).unwrap();
    home.drain();
    for trace in [WORD, "sig", &fid, "png"] {
        let left = cells_with(&home.store(), trace);
        let left: Vec<_> = left.iter().filter(|c| !c.starts_with("sqlite_")).collect();
        assert!(left.is_empty(), "{trace} is left in {left:?}");
    }
    assert_eq!(count(&home.store(), "SELECT text_erased FROM removed_posts"), 77);
}

/// Every table of the database, and what staff removal does about it. A new table or a new
/// column of a table that holds posts fails here until someone decides.
#[test]
fn every_table_and_column_has_been_judged() {
    let home = Home::new();
    let (store, _vault) = (home.store(), home.vault());
    let conn = store.conn_for_test();
    for (table, named) in HOLDS_POSTS {
        assert_eq!(columns(conn, table).unwrap().join(" "), *named, "{table}: a column nobody judged");
    }
    let mut stmt = conn.prepare("SELECT name FROM sqlite_master WHERE type = 'table' ORDER BY name").unwrap();
    let all: Vec<String> = stmt.query_map([], |r| r.get(0)).unwrap().map(Result::unwrap).collect();
    let judged = |t: &str| {
        HOLDS_POSTS.iter().any(|(name, _)| *name == t) || HOLDS_NO_POST.contains(&t) || t.starts_with("sqlite_") || t.starts_with("messages_fts") || t.starts_with("channel_messages_fts")
    };
    let missing: Vec<_> = all.iter().filter(|t| !judged(t)).collect();
    assert!(missing.is_empty(), "no one judged whether these can hold a post: {missing:?}");
}

#[test]
fn a_later_column_of_the_row_is_emptied_too() {
    let home = Home::new();
    let store = home.store();
    store.conn_for_test().execute_batch("ALTER TABLE channel_messages ADD COLUMN tomorrow TEXT").unwrap();
    say(&store, HERE, "m", 5, WORD);
    store.conn_for_test().execute_batch("UPDATE channel_messages SET tomorrow = 'zebrawort'").unwrap();
    home.hide(ENTRY, &[post("m")]);
    assert!(row(&store, "m")["tomorrow"].is_null());
}

// -- What it must not touch --

/// An id from before 0.15 names no server, channel or author: whoever may remove in one of
/// them must not reach the real post.
#[test]
fn an_older_id_named_elsewhere_reaches_no_other_post() {
    for (server, channel, author) in [("another", "c", ALEX), ("s", "another", ALEX), ("s", "c", "mallory")] {
        let home = Home::new();
        let store = home.store();
        say(&store, HERE, "0f0f", 5, WORD);
        store.conn_for_test().execute("UPDATE channel_messages SET file_id = ?1", [hash(1)]).unwrap();
        let path = file(&store, "0f0f", &hash(1), "s:c", ALEX, None, "a.png");
        let wrong = Target::Post { channel: Some(channel.into()), mid: "0f0f".into(), author: author.into() };
        let before = row(&store, "0f0f");
        home.eraser().hide(server, &OTHER, std::slice::from_ref(&wrong)).unwrap();
        home.eraser().erase_bytes(server, &OTHER, std::slice::from_ref(&wrong)).unwrap();
        home.eraser().erase_text(server, &OTHER, 9, author, &["0f0f".into()]).unwrap();
        home.drain();
        assert_eq!(row(&store, "0f0f"), before, "{server}/{channel}/{author} reached the real post");
        assert!(path.exists() && store.get_file_metadata(&hash(1)).unwrap().is_some());

        // Its own removal still works after the wrong one.
        home.hide(ENTRY, &[post("0f0f")]);
        home.erase(ENTRY, &[post("0f0f")]);
        assert_eq!(store.row_removed_by("0f0f"), Some(hex::encode(ENTRY)));
        assert!(!path.exists());
    }
}

/// And in the other order: the real removal first, then somebody names the id elsewhere.
#[test]
fn a_mark_elsewhere_changes_nothing_about_a_removed_post() {
    let home = Home::new();
    let store = home.store();
    say(&store, HERE, "0f0f", 5, WORD);
    home.hide(ENTRY, &[post("0f0f")]);
    let marks = || rows_of(store.conn_for_test(), "SELECT text, entry_id, channel_id FROM removed_posts WHERE server_id = 's'", &[]).unwrap();
    let kept = marks();
    home.eraser().hide("another", &OTHER, &[post("0f0f")]).unwrap();
    home.eraser().put_back("another", &OTHER, &[post("0f0f")]).unwrap();
    assert_eq!(marks(), kept);
    assert_eq!(store.row_removed_by("0f0f"), Some(hex::encode(ENTRY)));
}

#[test]
fn the_same_picture_and_sticker_of_somebody_else_stay() {
    let home = Home::new();
    let (store, vault) = (home.store(), home.vault());
    let (cid, sticker) = (hash(0xc1), hash(0xa1));
    let text = format!("look [a:s:{sticker}:1:1]");
    say(&store, HERE, "m", 5, &text);
    say(&store, ("s", "c", "owner"), "n", 6, &text);
    for (mid, fid, author) in [("m", hash(1), ALEX), ("n", hash(2), "owner")] {
        store.conn_for_test().execute("UPDATE channel_messages SET file_id = ?1 WHERE message_id = ?2", [&fid, mid]).unwrap();
        file(&store, mid, &fid, "s:c", author, Some(&cid), "same.png");
    }
    store.save_asset_blob(&sticker, b"sticker", false, "sticker").unwrap();
    vault.store_shard("s", &cid, 0, 1, 0, 9, crate::vault::content_store::StorageTier::Standard, b"piece").unwrap();
    vault.save_manifest("s", "c", &manifest(&cid, "n", "owner")).unwrap();
    home.hide(ENTRY, &[post("m")]);
    home.erase(ENTRY, &[post("m")]);
    assert!(!crate::node::file_transfer::final_file_path(&hash(1), "png").exists());
    assert!(crate::node::file_transfer::final_file_path(&hash(2), "png").exists(), "the owner's copy went too");
    assert!(store.get_file_metadata(&hash(2)).unwrap().is_some());
    assert!(vault.load_manifest(&cid).unwrap().is_some() && count(&store, "SELECT COUNT(*) FROM vault_shards") == 1, "the owner's pieces went too");
    assert!(store.has_emote_blob(&sticker).unwrap(), "a sticker another post shows went");
    home.hide(OTHER, &[Target::Post { channel: Some("c".into()), mid: "n".into(), author: "owner".into() }]);
    home.erase(OTHER, &[Target::Post { channel: Some("c".into()), mid: "n".into(), author: "owner".into() }]);
    assert!(!store.has_emote_blob(&sticker).unwrap() && vault.load_manifest(&cid).unwrap().is_none(), "the last post's went with it");
}

/// A troll claims the owner's vaulted content for his own post. Only the manifest here says
/// whose the pieces are, since this device holds no card of the owner's.
#[test]
fn pieces_another_posts_manifest_names_stay() {
    let home = Home::new();
    let (store, vault) = (home.store(), home.vault());
    let cid = hash(0xc1);
    say(&store, HERE, "m", 5, "mine");
    store.conn_for_test().execute("UPDATE channel_messages SET file_id = ?1", [hash(1)]).unwrap();
    file(&store, "m", &hash(1), "s:c", ALEX, Some(&cid), "claimed.png");
    let piece = |si: u16| vault.store_shard("s", &cid, si, 1, 1, 9, crate::vault::content_store::StorageTier::Standard, b"piece");
    piece(0).unwrap();
    vault.save_manifest("s", "c", &manifest(&cid, "n", "owner")).unwrap();
    assert!(vault.hear_manifest(&hash(1), "bo", ALEX, "s", "c", &manifest(&cid, "m", ALEX), 1).unwrap());
    home.hide(ENTRY, &[post("m")]);
    assert!(!vault.piece_removed("s", &cid), "the owner's pieces are not served any more");
    home.erase(ENTRY, &[post("m")]);
    assert_eq!(count(&store, "SELECT COUNT(*) FROM vault_shards"), 1, "the owner's piece went");
    assert!(vault.load_manifest(&cid).unwrap().is_some_and(|m| m.message_id == "n"));
    assert_eq!(count(&store, "SELECT COUNT(*) FROM vault_heard_manifests"), 0, "the troll's own claim is left");
    assert!(piece(1).is_ok(), "the owner's next piece is turned away");
}

/// And the other way round: the manifest names the troll's post, and the owner's card stands.
#[test]
fn pieces_a_standing_card_names_stay() {
    let home = Home::new();
    let (store, vault) = (home.store(), home.vault());
    let cid = hash(0xc1);
    for (mid, fid, author) in [("m", hash(1), ALEX), ("n", hash(2), "owner")] {
        say(&store, ("s", "c", author), mid, 5, "a picture");
        store.conn_for_test().execute("UPDATE channel_messages SET file_id = ?1 WHERE message_id = ?2", [fid.as_str(), mid]).unwrap();
        file(&store, mid, &fid, "s:c", author, Some(&cid), "a.png");
    }
    vault.store_shard("s", &cid, 0, 1, 1, 9, crate::vault::content_store::StorageTier::Standard, b"piece").unwrap();
    vault.save_manifest("s", "c", &manifest(&cid, "m", ALEX)).unwrap();
    home.hide(ENTRY, &[post("m")]);
    home.erase(ENTRY, &[post("m")]);
    assert_eq!(count(&store, "SELECT COUNT(*) FROM vault_shards"), 1);
}

/// A piece here whose manifest never came: known from the post's own card alone. It is not
/// served from the moment the post is hidden.
#[test]
fn a_piece_without_a_manifest_is_held_back_at_once() {
    let home = Home::new();
    let (store, vault) = (home.store(), home.vault());
    let (cid, other) = (hash(0xc1), hash(0xc2));
    say(&store, HERE, "m", 5, "mine");
    store.conn_for_test().execute("UPDATE channel_messages SET file_id = ?1", [hash(1)]).unwrap();
    file(&store, "m", &hash(1), "s:c", ALEX, Some(&cid), "a.png");
    for cid in [&cid, &other] {
        vault.store_shard("s", cid, 0, 1, 0, 9, crate::vault::content_store::StorageTier::Standard, b"piece").unwrap();
    }
    assert!(!vault.piece_removed("s", &cid), "precondition: the post stands");
    home.hide(ENTRY, &[post("m")]);
    assert!(vault.piece_removed("s", &cid) && !vault.piece_removed("s", &other) && !vault.piece_removed("t", &cid));
}

/// An older file id is its sender's choice, so a post can name somebody else's card.
#[test]
fn a_card_of_somebody_else_under_the_posts_file_id_stays() {
    let home = Home::new();
    let store = home.store();
    say(&store, HERE, "m", 5, "mine");
    store.conn_for_test().execute("UPDATE channel_messages SET file_id = ?1", [hash(2)]).unwrap();
    let path = file(&store, "m", &hash(2), "s:c", "owner", None, "owners.png");
    home.hide(ENTRY, &[post("m")]);
    home.erase(ENTRY, &[post("m")]);
    assert!(path.exists() && store.get_file_metadata(&hash(2)).unwrap().is_some());
}

/// What a push fetch kept is dropped by the post it IS, never by one it names.
#[test]
fn a_kept_reply_and_a_kept_dm_that_name_the_post_stay() {
    let home = Home::new();
    let store = home.store();
    say(&store, HERE, "0f0f", 5, WORD);
    let kept = [
        r#"{"t":"ch","sid":"s","cid":"c","mid":"0f0f","text":"the post"}"#,
        r#"{"t":"edit","sid":"s","cid":"c","mid":"0f0f","text":"its edit"}"#,
        r#"{"t":"ch","sid":"s","cid":"c","mid":"reply","reply_to":"0f0f","text":"an answer"}"#,
        r#"{"t":"dm","mid":"0f0f","text":"a private word"}"#,
        r#"{"t":"ch","sid":"another","cid":"c","mid":"0f0f","text":"another server"}"#,
    ];
    for (n, opened) in kept.iter().enumerate() {
        store
            .conn_for_test()
            .execute(
                "INSERT INTO fetch_kept (pool, scope, sender, device, room, frame, frame_sha, opened, weight, kept_ms) VALUES (0, 's', 'a', 'd', 'r', x'00', ?1, ?2, 1, 1)",
                params![vec![n as u8], opened.as_bytes()],
            )
            .unwrap();
    }
    home.hide(ENTRY, &[post("0f0f")]);
    let left = rows_of(store.conn_for_test(), "SELECT CAST(opened AS TEXT) AS opened FROM fetch_kept ORDER BY seq", &[]).unwrap();
    assert_eq!(left.iter().filter_map(|r| text_of(r, "opened")).collect::<Vec<_>>(), &kept[2..]);
}

#[test]
fn a_dm_of_the_same_author_stays_whole() {
    let home = Home::new();
    let store = home.store();
    let dm = |mid: &str| store.insert(ALEX, "a private word", false, 5, Some("sig"), Some("pk"), Some(mid), None, Some(&hash(3)), Some(5_000), None, RowV4::NONE).unwrap();
    assert_eq!(dm("0f0f"), 1);
    let path = file(&store, "0f0f", &hash(3), ALEX, ALEX, None, "private.png");
    assert!(store.edit_dm_message("0f0f", "a private edit", 10, Some("sig"), Some("pk"), StampLimit::stored(100)).unwrap(), "precondition: the DM's edit");
    // The channel post came later, under the id the DM has.
    assert_eq!(say(&store, HERE, "0f0f", 5, WORD), ChannelInsert::Stored);
    store.conn_for_test().execute("UPDATE channel_messages SET file_id = ?1", [hash(3)]).unwrap();
    let dms = || rows_of(store.conn_for_test(), "SELECT * FROM messages", &[]).unwrap();
    let before = (dms(), count(&store, "SELECT COUNT(*) FROM message_edits"), count(&store, "SELECT COUNT(*) FROM files"));
    assert_eq!((before.0.len(), before.1, before.2), (1, 1, 1), "precondition");
    let person = Target::Person { person: ALEX.into(), from: 0, through: 99 };
    for (entry, target) in [(ENTRY, post("0f0f")), (OTHER, person)] {
        home.hide(entry, std::slice::from_ref(&target));
        home.erase(entry, std::slice::from_ref(&target));
    }
    home.eraser().erase_text("s", &OTHER, 9, ALEX, &["0f0f".into()]).unwrap();
    home.drain();
    assert_eq!((dms(), count(&store, "SELECT COUNT(*) FROM message_edits"), count(&store, "SELECT COUNT(*) FROM files")), before);
    assert!(path.exists(), "a DM's picture was erased");
}

#[test]
fn a_person_loses_only_his_posts_in_range_in_that_server() {
    let home = Home::new();
    let store = home.store();
    for (place, mid, ts) in [(HERE, "before", 9), (HERE, "first", 10), (("s", "d", ALEX), "elsewhere", 15), (HERE, "last", 20), (HERE, "after", 21), (("s", "c", "bo"), "bo", 15), (("t", "c", ALEX), "other", 15)] {
        say(&store, place, mid, ts, WORD);
    }
    home.hide(ENTRY, &[Target::Person { person: ALEX.into(), from: 10, through: 20 }]);
    home.drain();
    let removed: Vec<_> = ["before", "first", "elsewhere", "last", "after", "bo", "other"].into_iter().filter(|m| store.row_removed_by(m).is_some()).collect();
    assert_eq!(removed, ["first", "elsewhere", "last"]);
}

/// A removal that only waits calls nothing; here, an entry the log does not count.
#[test]
fn an_entry_that_waits_opens_no_door_and_erases_nothing() {
    let home = Home::new();
    let store = home.store();
    home.log.waiting.lock().unwrap().push((ENTRY, vec![post("m")]));
    assert_eq!(say(&store, HERE, "m", 5, WORD), ChannelInsert::Stored);
    assert!(store.edit_channel_message("m", "changed", 10, Some("s"), Some("p"), None, StampLimit::stored(100)).unwrap());
    home.drain();
    assert_eq!(text_of(&row(&store, "m"), "text"), Some("changed"));
}

// -- Crash --

#[test]
fn a_person_with_5000_posts_is_finished_by_the_next_start() {
    let home = Home::new();
    let store = home.store();
    store.begin_transaction().unwrap();
    for n in 0..5_000 {
        say(&store, HERE, &format!("m{n:05}"), 1_000 + n / 3, &format!("{WORD} {n}"));
    }
    store.commit_transaction().unwrap();
    let person = [Target::Person { person: ALEX.into(), from: 0, through: 99_999 }];
    home.log.counting.lock().unwrap().push((ENTRY, person.to_vec()));
    store.hide_removed("s", &hex::encode(ENTRY), &person).unwrap();
    assert_eq!(count(&store, "SELECT COUNT(*) FROM channel_messages WHERE hidden_at IS NULL OR removed_by IS NULL"), 0, "gone from every pane at once");
    store.move_person_batch(1, "s", &hex::encode(ENTRY), ALEX, (i64::MIN, "")).unwrap();
    let moved = count(&store, "SELECT COUNT(*) FROM removed_posts");
    assert!(moved > 0 && moved < 5_000, "precondition: cut short after one batch");
    drop(store);
    home.erase(ENTRY, &person);
    let store = home.store();
    assert_eq!(count(&store, "SELECT COUNT(*) FROM removed_posts WHERE text LIKE 'zebrawort%'"), 5_000);
    assert_eq!(count(&store, "SELECT COUNT(*) FROM channel_messages WHERE text <> '' OR signature IS NOT NULL"), 0);
}

/// A wipe takes the database: the queue must not put a new one in its place.
#[test]
fn a_wipe_stops_the_queue() {
    let home = Home::new();
    fill(&home);
    home.hide(ENTRY, &[post("m")]);
    home.store().queue_erase_bytes("s", &hex::encode(ENTRY), &[post("m")]).unwrap();
    removal_eraser::idle_for_test(&home.db);
    removal_eraser::stop_for_wipe();
    std::fs::remove_file(&home.db).unwrap();
    removal_eraser::run(&home.db, KEY, None).unwrap();
    removal_eraser::start(&home.db, KEY, None);
    removal_eraser::idle_for_test(&home.db);
    assert!(!std::path::Path::new(&home.db).exists(), "the eraser opened a wiped database");
    removal_eraser::reset_for_test();
    let wipe = include_str!("../../api/wipe.rs");
    let stop = wipe.find("removal_eraser::stop_for_wipe()").expect("the wipe stops the eraser");
    assert!(stop < wipe.find("store_pool::close_all()").expect("the pool closes"));
}

/// Each call may come again after a crash, and changes nothing the second time.
#[test]
fn every_step_may_come_twice() {
    let home = Home::new();
    let (fid, _) = fill(&home);
    let dump = || {
        let store = home.store();
        ["channel_messages", "removed_posts", "files", "message_edits", "message_reactions"].map(|t| rows_of(store.conn_for_test(), &format!("SELECT * FROM {t}"), &[]).unwrap())
    };
    let twice = |step: &dyn Fn()| {
        step();
        home.drain();
        let once = dump();
        step();
        home.drain();
        assert_eq!(dump(), once);
    };
    let original = dump();
    home.log.counting.lock().unwrap().push((ENTRY, vec![post("m")]));
    twice(&|| home.eraser().hide("s", &ENTRY, &[post("m")]).unwrap());
    // A crash between the mark and the unlink: the queue still has the job.
    home.store().queue_erase_bytes("s", &hex::encode(ENTRY), &[post("m")]).unwrap();
    assert!(crate::node::file_transfer::final_file_path(&fid, "png").exists(), "precondition");
    twice(&|| home.eraser().erase_bytes("s", &ENTRY, &[post("m")]).unwrap());
    assert!(!crate::node::file_transfer::final_file_path(&fid, "png").exists());
    home.log.put_back.lock().unwrap().push((ENTRY, vec![]));
    twice(&|| home.eraser().put_back("s", &ENTRY, &[post("m")]).unwrap());
    assert_eq!(dump()[0][0]["text"], original[0][0]["text"]);
}

// -- Putting back --

#[test]
fn a_put_back_before_the_bytes_go_restores_every_row() {
    for author_deleted in [false, true] {
        let home = Home::new();
        fill(&home);
        let store = home.store();
        if author_deleted {
            assert!(store.hide_channel_message("m", 40, Some("s"), Some("p"), StampLimit::stored(100)).unwrap());
        }
        let all = || {
            let t = |t: &str| rows_of(store.conn_for_test(), &format!("SELECT * FROM {t}"), &[]).unwrap();
            let mut files = t("files");
            files.iter_mut().for_each(|f| drop(f.remove("thumb_b64")));
            let mut beside = ["message_edits", "message_deletions", "message_reactions"].map(t);
            beside.iter_mut().flatten().for_each(|r| drop(r.remove("id")));
            (t("channel_messages"), files, beside)
        };
        let before = all();
        home.hide(ENTRY, &[post("m")]);
        home.drain();
        assert!(all() != before);
        home.put_back(ENTRY, &[post("m")], &[]);
        assert_eq!(all(), before, "author deleted it: {author_deleted}");
        assert_eq!(count(&store, "SELECT COUNT(*) FROM removed_posts"), 0);
        assert_eq!(count(&store, "SELECT COUNT(*) FROM channel_messages_fts WHERE channel_messages_fts MATCH 'zebrawort'"), 1, "found again");
    }
}

/// A put back the log knows of stops the bytes step, though its own step has not run yet.
#[test]
fn bytes_stay_once_a_put_back_is_known() {
    let home = Home::new();
    let (fid, _) = fill(&home);
    let store = home.store();
    home.log.counting.lock().unwrap().push((ENTRY, vec![post("m")]));
    store.hide_removed("s", &hex::encode(ENTRY), &[post("m")]).unwrap();
    store.queue_erase_bytes("s", &hex::encode(ENTRY), &[post("m")]).unwrap();
    home.log.put_back.lock().unwrap().push((ENTRY, vec![]));
    home.drain();
    assert!(crate::node::file_transfer::final_file_path(&fid, "png").exists(), "the picture went after the put back");
    home.eraser().put_back("s", &ENTRY, &[post("m")]).unwrap();
    let card = store.get_file_metadata(&fid).unwrap().expect("its card");
    assert!(card.completed_at.is_some() && card.expired_at.is_none());
    assert_eq!(count(&store, "SELECT COUNT(*) FROM vault_manifests"), 1);
}

#[test]
fn a_put_back_after_the_bytes_went_shows_the_file_as_gone() {
    let home = Home::new();
    let (fid, _) = fill(&home);
    home.hide(ENTRY, &[post("m")]);
    home.erase(ENTRY, &[post("m")]);
    home.put_back(ENTRY, &[post("m")], &[]);
    let store = home.store();
    assert_eq!(store.get_channel_message_text("m").as_deref(), Some("zebrawort edit 2"));
    let card = rows_of(store.conn_for_test(), "SELECT * FROM files WHERE file_id = ?1", &[&fid]).unwrap().pop().unwrap();
    assert!(card["expired_at"].is_i64() && card["completed_at"].is_null() && card["disk_path"].is_null(), "{card:?}");
}

/// Two staff members removed one post: it returns when both are put back, in either order.
#[test]
fn a_post_two_entries_remove_returns_with_the_second_put_back() {
    for order in [[ENTRY, OTHER], [OTHER, ENTRY]] {
        let home = Home::new();
        let store = home.store();
        say(&store, HERE, "m", 5, WORD);
        home.hide(ENTRY, &[post("m")]);
        home.hide(OTHER, &[Target::Person { person: ALEX.into(), from: 0, through: 9 }]);
        home.drain();
        let target = |e: [u8; 32]| if e == ENTRY { post("m") } else { Target::Person { person: ALEX.into(), from: 0, through: 9 } };
        home.put_back(order[0], &[target(order[0])], &[]);
        assert_eq!(store.row_removed_by("m"), Some(hex::encode(order[1])), "the other entry still removes it");
        assert_eq!(say(&store, HERE, "m", 5, WORD), ChannelInsert::Removed);
        home.put_back(order[1], &[target(order[1])], &[]);
        assert_eq!(text_of(&row(&store, "m"), "text"), Some(WORD));
    }
}

/// Of a person's posts one was removed before, for itself: the bytes step for the person
/// takes its file too, and a put back of the first entry finds it gone.
#[test]
fn a_persons_bytes_step_reaches_a_post_another_entry_names() {
    let home = Home::new();
    let (fid, _) = fill(&home);
    let person = [Target::Person { person: ALEX.into(), from: 0, through: 9 }];
    home.hide(OTHER, &[post("m")]);
    home.hide(ENTRY, &person);
    home.drain();
    assert!(crate::node::file_transfer::final_file_path(&fid, "png").exists(), "precondition: no bytes step yet");
    home.erase(ENTRY, &person);
    assert!(!crate::node::file_transfer::final_file_path(&fid, "png").exists());
    home.put_back(OTHER, &[post("m")], &[]);
    assert_eq!(home.store().row_removed_by("m"), Some(hex::encode(ENTRY)));
}

/// One wrong post out of a whole person's comes back alone, moved already or not, and the
/// queue that was still working leaves it alone.
#[test]
fn single_posts_out_of_a_person_come_back() {
    let home = Home::new();
    let store = home.store();
    for (mid, ts) in [("a", 1), ("b", 2), ("z", 3)] {
        say(&store, HERE, mid, ts, WORD);
    }
    let person = [Target::Person { person: ALEX.into(), from: 0, through: 9 }];
    home.log.counting.lock().unwrap().push((ENTRY, person.to_vec()));
    store.hide_removed("s", &hex::encode(ENTRY), &person).unwrap();
    let single = |mid: &str| Target::Post { channel: None, mid: mid.into(), author: ALEX.into() };
    home.put_back(ENTRY, &[single("a")], &["a"]);
    home.erase(ENTRY, &person);
    home.put_back(ENTRY, &[single("b")], &["b"]);
    for (mid, back) in [("a", true), ("b", true), ("z", false)] {
        assert_eq!(text_of(&row(&store, mid), "text"), Some(if back { WORD } else { "" }), "{mid}");
        assert_eq!(row(&store, mid)["hidden_at"].is_null(), back, "{mid}");
    }
}

/// Put back before its words moved: a post from before signatures has none to show that it
/// is whole, and one of a picture alone has no words either.
#[test]
fn an_unmoved_post_comes_back_whatever_it_lacks() {
    let home = Home::new();
    let store = home.store();
    say(&store, HERE, "unsigned", 1, WORD);
    say(&store, HERE, "picture", 2, "");
    store.conn_for_test().execute_batch("UPDATE channel_messages SET signature = NULL; UPDATE channel_messages SET file_id = 'f' WHERE message_id = 'picture'").unwrap();
    let before = [row(&store, "unsigned"), row(&store, "picture")];
    let person = [Target::Person { person: ALEX.into(), from: 0, through: 9 }];
    home.log.counting.lock().unwrap().push((ENTRY, person.to_vec()));
    store.hide_removed("s", &hex::encode(ENTRY), &person).unwrap();
    home.put_back(ENTRY, &person, &[]);
    assert_eq!([row(&store, "unsigned"), row(&store, "picture")], before);
}

/// Staff keeps the words of a removed post through its own clear, but what the clear took
/// from the chat does not return by a put back.
#[test]
fn a_put_back_never_brings_back_what_this_device_cleared() {
    let home = Home::new();
    let store = home.store();
    let now = crate::node::frame_auth::now_ms();
    store.save_app_setting(STAFF_SERVERS_KEY, r#"["s"]"#).unwrap();
    say(&store, HERE, "m", now - 9_000, WORD);
    home.hide(ENTRY, &[post("m")]);
    drop(store.clear_history_in(Some("s"), &[], now).unwrap());
    assert_eq!(count(&store, "SELECT COUNT(*) FROM removed_posts WHERE text IS NOT NULL"), 1, "precondition: kept");
    say(&store, HERE, "next", now + 9_000, "a post after the clear");
    home.put_back(ENTRY, &[post("m")], &[]);
    assert!(!store.channel_message_exists("m"));
    assert_eq!(text_of(&row(&store, "next"), "text"), Some("a post after the clear"));
}

/// The log speaks before the eraser comes by: a full copy in between must not take the
/// place of the row kept here, which has its file, edits and reactions.
#[test]
fn a_full_copy_never_displaces_the_row_that_is_kept() {
    let home = Home::new();
    fill(&home);
    let store = home.store();
    home.hide(ENTRY, &[post("m")]);
    home.log.put_back.lock().unwrap().push((ENTRY, vec![]));
    store.drop_empty_row("s", "m", ALEX).unwrap();
    assert!(store.row_removed_by("m").is_some(), "the kept row lost its place");
    home.eraser().put_back("s", &ENTRY, &[post("m")]).unwrap();
    assert_eq!(text_of(&row(&store, "m"), "text"), Some("zebrawort edit 2"));
    assert_eq!(count(&store, "SELECT COUNT(*) FROM message_edits"), 2);
}

// -- The doors --

/// A download that ends after its card went: the bytes are not kept.
#[test]
fn bytes_that_land_after_the_removal_are_not_kept() {
    let home = Home::new();
    let store = home.store();
    for (mid, fid) in [("m", hash(1)), ("n", hash(2))] {
        say(&store, HERE, mid, 5, "a picture");
        store.conn_for_test().execute("UPDATE channel_messages SET file_id = ?1 WHERE message_id = ?2", [fid.as_str(), mid]).unwrap();
        file(&store, mid, &fid, "s:c", ALEX, None, "a.png");
    }
    home.hide(ENTRY, &[post("m")]);
    home.erase(ENTRY, &[post("m")]);
    for (fid, kept) in [(hash(1), false), (hash(2), true)] {
        let path = crate::node::file_transfer::final_file_path(&fid, "png");
        crate::node::at_rest::write_all(&path, b"late bytes").unwrap();
        store.mark_file_complete(&fid, path.to_str().unwrap()).unwrap();
        assert_eq!(path.exists(), kept, "{fid}");
    }
    assert_eq!(store.removed_file_home(&hash(1)), Some(("s".into(), "c".into())));
    assert_eq!(store.removed_file_home(&hash(2)), None);
}

/// `removal_seam::erase_box_copies` erases nothing, which is right only while no channel file
/// can have a copy in a storage box. When this fails, fill it: the copies of files whose card
/// is in the entry's server AND channel, never by message id alone.
#[test]
fn no_box_copy_of_a_channel_file_can_be_recorded_yet() {
    let home = Home::new();
    let store = home.store();
    for (fid, context, recorded) in [(hash(1), "s:c", false), (hash(2), ALEX, true)] {
        file(&store, "m", &fid, context, ALEX, None, "a.png");
        assert_eq!(store.set_own_file_blob(&fid, "{}", "node", b"idx").unwrap(), recorded, "{context}");
    }
    assert_eq!(count(&store, "SELECT COUNT(*) FROM blob_placements"), 1);
}

#[test]
fn no_late_copy_or_change_of_a_removed_post_comes_in() {
    let home = Home::new();
    let (store, vault) = (home.store(), home.vault());
    home.hide(ENTRY, &[post("m")]);
    // Changes may overtake the post they belong to.
    store.add_reaction("m", "\u{1f44d}", "bo", 3, None, None, StampLimit::stored(100)).unwrap();
    assert_eq!(say(&store, HERE, "m", 5, WORD), ChannelInsert::Removed);
    assert_eq!(say(&store, HERE, "m", 5, WORD), ChannelInsert::Removed, "and the next copy");
    let empty = row(&store, "m");
    assert_eq!(text_of(&empty, "text"), Some(""));
    let limit = StampLimit::stored(100);
    assert!(!store.edit_channel_message("m", WORD, 3, Some("s"), Some("p"), None, limit).unwrap());
    store.set_channel_message_edited_at("m", 3).unwrap();
    assert!(!store.hide_channel_message("m", 3, None, None, limit).unwrap());
    assert!(!store.set_channel_message_hidden_verified("m", 3, "s", "p", limit).unwrap());
    store.set_channel_message_hidden("m", 3).unwrap();
    assert!(!store.add_reaction("m", "\u{1f44d}", "bo", 3, None, None, limit).unwrap().landed());
    assert!(!store.remove_reaction("m", "\u{1f44d}", "bo", 3, None, None, None, limit).unwrap());
    store.update_channel_link_preview("m", WORD).unwrap();
    assert!(!store.update_channel_link_preview_and_sig("m", Some(WORD), Some("s"), Some("p"), None, limit).unwrap());
    assert!(!store.repair_channel_message_sender("m", ALEX, false, Some("s"), Some("p")).unwrap());
    store.insert_file_metadata(&hash(1), WORD, "png", "image/png", 9, 0, true, None, None, Some("m"), "channel", "s:c", ALEX, false, 5, None, None, None).unwrap();
    assert_eq!(row(&store, "m"), empty, "something changed the empty row");
    for table in ["message_edits", "message_deletions", "message_reactions", "reaction_removals", "files"] {
        assert_eq!(count(&store, &format!("SELECT COUNT(*) FROM {table}")), 0, "{table}");
    }
    let late = manifest(&hash(0xc1), "m", ALEX);
    vault.save_manifest("s", "c", &late).unwrap();
    assert!(!vault.fill_manifest("s", "c", &late).unwrap() && !vault.hear_manifest(&hash(1), "bo", ALEX, "s", "c", &late, 1).unwrap());
    assert_eq!(count(&store, "SELECT (SELECT COUNT(*) FROM vault_manifests) + (SELECT COUNT(*) FROM vault_heard_manifests)"), 0);
    assert_eq!(cells_with(&store, WORD), Vec::<String>::new());

    // The same calls for a post that stands work as ever.
    assert_eq!(say(&store, HERE, "n", 6, "stands"), ChannelInsert::Stored);
    assert!(store.edit_channel_message("n", "edited", 7, Some("s"), Some("p"), None, limit).unwrap());
    assert!(store.add_reaction("n", "\u{1f44d}", "bo", 8, None, None, limit).unwrap().landed());
    vault.save_manifest("s", "c", &manifest(&hash(0xc2), "n", ALEX)).unwrap();
    assert!(vault.load_manifest(&hash(0xc2)).unwrap().is_some());
}

/// A card that names no post is known by its file id, until the owner's erase takes that too.
#[test]
fn a_card_that_names_no_post_is_known_by_its_file() {
    let home = Home::new();
    let (fid, _) = fill(&home);
    home.hide(ENTRY, &[post("m")]);
    let store = home.store();
    let card = |fid: &str, author: &str| {
        store.insert_file_metadata(fid, "a.png", "png", "image/png", 9, 0, true, None, None, None, "channel", "s:c", author, false, 5, None, None, None).unwrap();
        store.get_file_metadata(fid).unwrap().is_some()
    };
    assert!(!card(&fid, ALEX));
    assert!(card(&hash(9), ALEX), "another file of his");
}

/// A sticker in the post that is also in our own collection stays there.
#[test]
fn a_sticker_of_our_own_collection_stays() {
    let home = Home::new();
    let store = home.store();
    let (own, other) = (hash(0xa1), hash(0xa2));
    say(&store, HERE, "m", 5, &format!("[a:s:{own}:1:1] [a:s:{other}:1:1]"));
    for blob in [&own, &other] {
        store.save_asset_blob(blob, b"sticker", false, "sticker").unwrap();
    }
    let row = crate::storage::messages::PersonalStickerRow { pack: "mine".into(), hash: own.clone(), name: "a".into(), animated: false, w: 1, h: 1, source: "upload".into(), added_at: 1 };
    store.add_personal_sticker(&row).unwrap();
    home.hide(ENTRY, &[post("m")]);
    home.erase(ENTRY, &[post("m")]);
    assert!(store.has_emote_blob(&own).unwrap() && !store.has_emote_blob(&other).unwrap());
}

#[test]
fn a_piece_of_an_erased_file_is_not_stored_again() {
    let home = Home::new();
    let (_, cid) = fill(&home);
    home.hide(ENTRY, &[post("m")]);
    home.erase(ENTRY, &[post("m")]);
    let store = |cid: &str| home.vault().store_shard("s", cid, 0, 1, 0, 9, crate::vault::content_store::StorageTier::Standard, b"piece");
    assert!(store(&cid).is_err());
    assert!(store(&hash(0xc7)).is_ok(), "a piece nothing is known of stays");
}

/// A process that installed no log still has the marks.
#[test]
fn without_a_log_the_marks_hold_the_door() {
    let home = Home::new();
    say(&home.store(), HERE, "m", 5, WORD);
    home.hide(ENTRY, &[post("m"), post("never-here")]);
    LOGS.write().unwrap().clear();
    let store = home.store();
    assert!(store.ask_log(|_| ()).is_none(), "precondition");
    for mid in ["m", "never-here"] {
        assert_eq!(say(&store, HERE, mid, 5, WORD), ChannelInsert::Removed, "{mid}");
    }
    assert_eq!(say(&store, ("s", "d", ALEX), "never-here-2", 5, WORD), ChannelInsert::Stored);
}

// -- The owner's erase --

#[test]
fn the_owners_erase_holds_whatever_came_first() {
    for erase_first in [true, false] {
        let home = Home::new();
        let store = home.store();
        say(&store, HERE, "m", 5, WORD);
        let erase = || {
            home.log.erased.lock().unwrap().push((ALEX.into(), "m".into(), 9));
            home.eraser().erase_text("s", &OTHER, 9, ALEX, &["m".into()]).unwrap();
        };
        if erase_first {
            erase();
        }
        home.hide(ENTRY, &[post("m")]);
        if !erase_first {
            erase();
        }
        home.drain();
        assert_eq!(cells_with(&home.store(), WORD), Vec::<String>::new(), "erase first: {erase_first}");
        let copy = TextVersion { text: WORD.into(), ..TextVersion::default() };
        assert!(!store.keep_removed_words("s", ALEX, "m", &[copy]).unwrap(), "a late copy came back into the Archive");
        home.put_back(ENTRY, &[post("m")], &[]);
        assert_eq!(say(&store, HERE, "m", 5, WORD), ChannelInsert::Refused, "put back, its erased words still stay away");
        assert!(!store.channel_message_exists("m"));
    }
}

/// Flagged with its person and not moved yet: the erase does not wait for the batch. And the
/// log's word holds before the eraser has written its own.
#[test]
fn an_erase_waits_for_nobody() {
    let home = Home::new();
    let store = home.store();
    say(&store, HERE, "m", 5, WORD);
    let person = [Target::Person { person: ALEX.into(), from: 0, through: 9 }];
    home.log.counting.lock().unwrap().push((ENTRY, person.to_vec()));
    store.hide_removed("s", &hex::encode(ENTRY), &person).unwrap();
    store.erase_removed_text("s", 9, ALEX, &["m".into()]).unwrap();
    assert_eq!(count(&store, "SELECT (SELECT COUNT(*) FROM channel_messages WHERE text <> '') + (SELECT COUNT(*) FROM removed_posts WHERE text IS NOT NULL OR row_json IS NOT NULL)"), 0);

    home.hide(OTHER, &[post("n")]);
    home.log.erased.lock().unwrap().push((ALEX.into(), "n".into(), 9));
    assert!(!store.keep_removed_words("s", ALEX, "n", &[TextVersion { text: WORD.into(), ..TextVersion::default() }]).unwrap());
}

/// On a device that never held the post and does not know the log's answer either.
#[test]
fn a_device_that_never_had_the_words_refuses_them() {
    let home = Home::new();
    home.eraser().erase_text("s", &OTHER, 9, ALEX, &["m".into()]).unwrap();
    let store = home.store();
    assert!(store.words_erased("s", ALEX, "m") && !store.words_erased("s", "bo", "m") && !store.words_erased("t", ALEX, "m"));
    assert_eq!(say(&store, HERE, "m", 5, WORD), ChannelInsert::Refused);
}

// -- Clear, window, retention --

/// On members' devices the kept words go with each of the three, on staff devices only with
/// the owner's retention. The mark stays, and a late copy still stops.
#[test]
fn the_kept_words_go_as_the_history_does() {
    let now = crate::node::frame_auth::now_ms();
    let day = 24 * 3_600_000;
    let ts = now - 40 * day;
    for staff in [false, true] {
        for step in ["clear", "window", "retention"] {
            let home = Home::new();
            let store = home.store();
            store.note_retention_seen("s", ts - day).unwrap();
            if staff {
                store.save_app_setting(STAFF_SERVERS_KEY, r#"["s"]"#).unwrap();
            }
            say(&store, HERE, "m", ts, WORD);
            store.conn_for_test().execute("UPDATE channel_messages SET file_id = ?1 WHERE message_id = 'm'", [hash(1)]).unwrap();
            let path = file(&store, "m", &hash(1), "s:c", ALEX, None, "zebrawort.png");
            store.edit_channel_message("m", "zebrawort two", ts + 1, Some("s"), Some("p"), None, StampLimit::stored(now)).unwrap();
            say(&store, ("s", "c", "bo"), "new", now, "stays near");
            home.hide(ENTRY, &[post("m")]);
            home.drain();
            assert!(!cells_with(&store, WORD).is_empty(), "precondition");
            match step {
                "clear" => drop(store.clear_history_in(Some("s"), &[], now).unwrap()),
                "window" => {
                    store.set_history_window(Some(30), now).unwrap();
                    store.prune_below_window_at(now, now).map_err(|e| e.error).unwrap();
                }
                _ => {
                    store.set_server_retention("s", Some((ts - day, 30))).unwrap();
                    store.prune_retention_at("s", now, now).map_err(|e| e.error).unwrap();
                }
            }
            home.drain();
            let kept = cells_with(&home.store(), WORD).iter().any(|c| c == "removed_posts.text");
            assert_eq!(kept, staff && step != "retention", "{step}, staff {staff}");
            if !kept {
                assert_eq!(cells_with(&home.store(), WORD), Vec::<String>::new(), "{step}: words, versions or a name are left");
                assert!(!path.exists(), "{step}: the file is left without a name");
            }
            assert_eq!(count(&store, "SELECT COUNT(*) FROM removed_posts WHERE entry_id IS NOT NULL"), 1, "{step}: the mark went");
            assert!(matches!(say(&store, HERE, "m", ts, WORD), ChannelInsert::Removed | ChannelInsert::Cleared), "{step}");
        }
    }
}

// -- Compare keys --

/// Two devices that held different things of a post agree once it is removed.
#[test]
fn a_removed_post_has_one_change_key_everywhere() {
    let key = |with_changes: bool| {
        let home = Home::new();
        let store = home.store();
        if with_changes {
            fill(&home);
        }
        home.hide(ENTRY, &[post("m")]);
        say(&store, HERE, "m", 5, WORD);
        store.change_snapshot(&["m"], i64::MAX).unwrap()["m"].0
    };
    let bare = key(false);
    assert!(bare.is_some());
    assert_eq!(key(true), bare);
    // Flagged with its person, its words still in the row: to everybody else it is gone.
    let home = Home::new();
    fill(&home);
    home.store().hide_removed("s", &hex::encode(ENTRY), &[Target::Person { person: ALEX.into(), from: 0, through: 9 }]).unwrap();
    assert_eq!(home.store().change_snapshot(&["m"], i64::MAX).unwrap()["m"].0, bare);
}
