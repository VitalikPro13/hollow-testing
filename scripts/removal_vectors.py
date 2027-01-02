#!/usr/bin/env python3
"""Writes test/imprint_vectors.json and test/removal_vectors.json (staff removal).

The formats are FROZEN (staff-removal/DESIGN.md, "Formats"). This is a second
implementation written from that text, with nothing but the standard library, so a mistake
in node/removal_types.rs cannot confirm itself. `--check` compares instead of writing.
"""
import base64
import hashlib
import json
import pathlib
import struct
import sys

# -- Ed25519 (RFC 8032), signing only --

P = 2**255 - 19
L = 2**252 + 27742317777372353535851937790883648493
D = -121665 * pow(121666, P - 2, P) % P


def _recover_x(y, sign):
    x2 = (y * y - 1) * pow(D * y * y + 1, P - 2, P) % P
    x = pow(x2, (P + 3) // 8, P)
    if (x * x - x2) % P:
        x = x * pow(2, (P - 1) // 4, P) % P
    return P - x if x % 2 != sign else x


_BY = 4 * pow(5, P - 2, P) % P
_BX = _recover_x(_BY, 0)
BASE = (_BX, _BY, 1, _BX * _BY % P)


def _add(a, b):
    k = (a[1] - a[0]) * (b[1] - b[0]) % P
    m = (a[1] + a[0]) * (b[1] + b[0]) % P
    c, d = 2 * a[3] * b[3] * D % P, 2 * a[2] * b[2] % P
    e, f, g, h = m - k, d - c, d + c, m + k
    return e * f % P, g * h % P, f * g % P, e * h % P


def _mul(s, p):
    q = (0, 1, 1, 0)
    while s:
        if s & 1:
            q = _add(q, p)
        p = _add(p, p)
        s >>= 1
    return q


def _pack(p):
    z = pow(p[2], P - 2, P)
    return (p[1] * z % P | (p[0] * z % P & 1) << 255).to_bytes(32, "little")


class Key:
    def __init__(self, seed):
        self.seed = seed
        h = hashlib.sha512(seed).digest()
        self.a = int.from_bytes(h[:32], "little") & (1 << 254) - 8 | 1 << 254
        self.prefix = h[32:]
        self.public = _pack(_mul(self.a, BASE))
        self.id = base58(bytes.fromhex("002408011220") + self.public)

    def sign(self, statement):
        msg = statement.encode()
        r = int.from_bytes(hashlib.sha512(self.prefix + msg).digest(), "little") % L
        big_r = _pack(_mul(r, BASE))
        k = int.from_bytes(hashlib.sha512(big_r + self.public + msg).digest(), "little") % L
        return big_r + ((r + k * self.a) % L).to_bytes(32, "little")


def base58(raw):
    alphabet = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
    n, out = int.from_bytes(raw, "big"), ""
    while n:
        n, r = divmod(n, 58)
        out = alphabet[r] + out
    return "1" * (len(raw) - len(raw.lstrip(b"\0"))) + out


assert Key(bytes.fromhex("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60")).public.hex() == \
    "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a", "RFC 8032 test 1"

# -- The encoding --


def u8(v):
    return struct.pack(">B", v)


def u16(v):
    return struct.pack(">H", v)


def u32(v):
    return struct.pack(">I", v)


def u64(v):
    return struct.pack(">Q", v)


def i64(v):
    return struct.pack(">q", v)


def lp(v):
    raw = v.encode() if isinstance(v, str) else v
    return u32(len(raw)) + raw


def opt(v, enc):
    return u8(0) if v is None else u8(1) + enc(v)


def many(items, enc):
    return u32(len(items)) + b"".join(enc(i) for i in items)


def raw(v):
    return v


def digest(domain, *parts):
    return hashlib.sha256(b"".join(lp(p) for p in (domain, *parts))).digest()


def b64(v):
    return base64.b64encode(v).decode()


def salt(name):
    return hashlib.sha256(b"vector salt " + name.encode()).digest()


# -- Who and where --

ALEX, ALEX_PHONE = Key(b"\x01" * 32), Key(b"\x02" * 32)
MIA, MIA_PC = Key(b"\x03" * 32), Key(b"\x04" * 32)
OWNER, OWNER_PHONE = Key(b"\x05" * 32), Key(b"\x06" * 32)
SERVER = "0123456789abcdef0123456789abcdef01234567"
CHANNEL = "5f0e2a7c-1b3d-4e8f-9a6b-c4d2e1f0a9b8"
ALBUM = "7d3c1b2a-0f9e-4d8c-b7a6-5f4e3d2c1b0a"


def mid1(author, nonce):
    parts = (author.encode(), f"{SERVER}:{CHANNEL}".encode(), nonce)
    tag = hashlib.sha256(b"hollow-mid1" + b"".join(struct.pack("<Q", len(p)) + p for p in parts)).digest()[:16]
    return "m1" + nonce.hex() + tag.hex()


def file_id(author, mid, f):
    out = b"hollow-file1\0" + lp(author) + lp(mid) + u64(f["size"]) + lp(f["sha256"]) + lp(f["name"]) + lp(f["ext"])
    v = f.get("vthumb")
    if v is None:
        out += u8(0)
    else:
        out += u8(1) + lp(v["cid"]) + lp(v["ext"]) + lp(v["name"]) + u64(v["size"]) + struct.pack(">I", v["dur_ms"])
    return hashlib.sha256(out).hexdigest()


# -- Imprints --


def facts_bytes(post, f):
    def file_part(f):
        return opt(f["sha256"] and bytes.fromhex(f["sha256"]), raw) + u64(f["size"])

    return lp(post["mid"]) + i64(post["ts"]) + opt(post["order_us"], i64) + opt(post["reply_to"], lp) + \
        opt(post["album"], lp) + opt(f, file_part)


def imprint(name, post, at=(), everyone=False, f=None, ext=b""):
    """One version of a post by Alex: (wire form, values as evidence holds them, hash)."""
    tsalt, nsalt = salt(name + " text"), salt(name + " name")
    values = opt(post["edited_at"], i64)
    values += digest("hollow-text1", tsalt, post["text"])
    values += digest("hollow-at1", tsalt, u8(int(everyone)) + many(at, lambda m: u32(m["p"]) + u32(m["n"]) + lp(m["id"])))
    values += opt(f and digest("hollow-name1", nsalt, post["file_id"], f["name"]), raw)
    values += opt(f and f.get("vsha") and bytes.fromhex(f["vsha"]), raw) + lp(ext)
    hashed = digest("hollow-imprint1", lp(SERVER) + lp(CHANNEL) + lp(ALEX.id) + facts_bytes(post, f) + values)
    sig = ALEX.sign("hollow-imprint1:" + hashed.hex())
    dsig = ALEX_PHONE.sign("hollow-imprint-dev1:" + hashed.hex())
    wire = {"tsalt": b64(tsalt), "sig": b64(sig), "dev": ALEX_PHONE.id, "dsig": b64(dsig)}
    if everyone:
        wire["all"] = True
    if at:
        wire["at"] = list(at)
    if f:
        wire["file"] = {"nsalt": b64(nsalt), **f}
    if ext:
        wire["x"] = b64(ext)
    return wire, values + lp(ALEX_PHONE.id) + sig + dsig, hashed


def mention(text, word, person):
    """Counted in code points; a UTF-16 index would point past the emoji."""
    return {"p": text.index(word), "n": len(word), "id": person}


def version(n, text, **more):
    post = {"mid": mid1(ALEX.id, bytes([n] * 12)), "ts": 1767000000000 + n * 1000, "edited_at": None,
            "order_us": (1767000000000 + n * 1000) * 1000, "reply_to": None, "album": None, "file_id": None, "text": text}
    post.update(more)
    return post


PHOTO = {"sha256": hashlib.sha256(b"a photo").hexdigest(), "size": 48213, "name": "Lipowa 17 m 4.webp", "ext": "webp"}
POSTER = {"sha256": hashlib.sha256(b"a poster").hexdigest(), "size": 9120, "name": "poster.webp", "ext": "webp",
          "vthumb": {"cid": hashlib.sha256(b"a sealed video").hexdigest(), "ext": "mp4", "name": "holiday \u017c\u00f3\u0142w.mp4",
                     "size": 73400320, "dur_ms": 61500},
          "vsha": hashlib.sha256(b"a video").hexdigest()}

TEXT = "\U0001f388\U0001f468\u200d\U0001f469 hey @Alex Smith and @Mia, look"
PLAIN = version(1, TEXT, reply_to="m1" + "ab" * 28)
PLAIN_AT = [mention(TEXT, "@Alex Smith", ALEX.id), mention(TEXT, "@Mia", MIA.id)]
EDITED = {**PLAIN, "edited_at": PLAIN["ts"] + 60000, "text": "hello"}
SHOUT = version(2, "@everyone the server moves tonight")
ITEM = version(3, "", album=ALBUM)
ITEM["file_id"] = file_id(ALEX.id, ITEM["mid"], PHOTO)
CLIP = version(4, "from the sea")
CLIP["file_id"] = file_id(ALEX.id, CLIP["mid"], POSTER)
# The author names another video in the edit, and signs a fact of a later build with it.
CLIP_EDITED = {**CLIP, "edited_at": CLIP["ts"] + 90000, "text": "hello"}
OTHER_VIDEO = {**POSTER, "vsha": hashlib.sha256(b"another video").hexdigest()}
LATER_FACT = b"\x01" + hashlib.sha256(b"a salt and a later fact").digest()
BARE = version(5, "nobody named, no order number", order_us=None)

CASES = [
    ("an emoji before two mentions, a reply", PLAIN, PLAIN_AT, False, None, b""),
    ("an edit of it", EDITED, [], False, None, b""),
    ("for everybody", SHOUT, [], True, None, b""),
    ("an album item with a photo", ITEM, [], False, PHOTO, b""),
    ("a video poster", CLIP, [], False, POSTER, b""),
    ("its edit, another video and a later fact", CLIP_EDITED, [], False, OTHER_VIDEO, LATER_FACT),
    ("no order number", BARE, [], False, None, b""),
    ("the longest later fact", {**SHOUT, "text": "x"}, [], False, None, bytes(range(256))),
]
MADE = {name: imprint(name, post, at, everyone, f, ext) for name, post, at, everyone, f, ext in CASES}


def imprint_file():
    vectors = []
    for name, post, at, everyone, f, _ in CASES:
        wire, _, hashed = MADE[name]
        text = post["text"]
        vectors.append({
            "name": name, "post": post, "im": wire, "hash": hashed.hex(),
            "text_value": digest("hollow-text1", salt(name + " text"), text).hex(),
            "mention_value": digest("hollow-at1", salt(name + " text"), u8(int(everyone)) + many(
                at, lambda m: u32(m["p"]) + u32(m["n"]) + lp(m["id"]))).hex(),
            "name_value": f and digest("hollow-name1", salt(name + " name"), post["file_id"], f["name"]).hex(),
            "utf16": [{"start": len(text[:m["p"]].encode("utf-16-le")) // 2,
                       "end": len(text[:m["p"] + m["n"]].encode("utf-16-le")) // 2,
                       "word": text[m["p"]:m["p"] + m["n"]]} for m in at],
        })
    return {
        "note": "The author's imprint (staff removal). Written by scripts/removal_vectors.py from DESIGN.md, read by "
                "node/removal_wire_tests.rs and test/removal_vectors_test.dart. Seeds are 32 equal bytes. Mention places "
                "count Unicode scalar values; `utf16` is the same span as Dart indexes a string.",
        "server": SERVER, "channel": CHANNEL,
        "author": {"seed": ALEX.seed.hex(), "id": ALEX.id}, "device": {"seed": ALEX_PHONE.seed.hex(), "id": ALEX_PHONE.id},
        "vectors": vectors,
    }


# -- Entries --


def chain_id(by, device, nonce):
    return nonce + digest("hollow-removal-chain1", SERVER, by.id, device.id, nonce)[:16]


def reason(code, words):
    return u8(code) + lp(words)


def evidence(post, f, removed, earlier=(), staff_name=None):
    return facts_bytes(post, f) + opt(post["edited_at"], i64) + opt(removed, raw) + opt(staff_name, raw) + many(earlier, raw)


def evidence_hash(channel, block):
    return digest("hollow-evidence1", SERVER, channel, block)


CHAIN = chain_id(MIA, MIA_PC, bytes(range(16)))
OTHER_CHAIN = chain_id(MIA, ALEX_PHONE, bytes(range(16, 32)))
OWNER_CHAIN = chain_id(OWNER, OWNER_PHONE, bytes(range(32, 48)))
line = {CHAIN: (0, bytes(32)), OWNER_CHAIN: (0, bytes(32))}


MODERATOR, OWNS = 64, 255


def entry(name, kind, act, channel="", blocks=(), chain=CHAIN, ext=b"", posts=None, rank=None):
    by, device = (OWNER, OWNER_PHONE) if chain == OWNER_CHAIN else (MIA, MIA_PC)
    if rank is None:
        rank = OWNS if chain == OWNER_CHAIN else MODERATOR
    n, prev = line[chain]
    n += 1
    at = 1767100000000 + n * 1000
    body = lp(channel) + many([evidence_hash(channel, b) for b in blocks], raw) + act
    head = u16(1) + lp(SERVER) + lp(by.id) + lp(device.id) + u8(rank) + chain + u64(n) + prev + i64(at) + u16(kind) + \
        digest("hollow-removal-body1", body) + lp(ext)
    ident = digest("hollow-removal1", head)
    line[chain] = (n, ident)
    sig, dsig = by.sign("hollow-removal1:" + ident.hex()), device.sign("hollow-removal-dev1:" + ident.hex())
    wire = {"head": b64(head), "sig": b64(sig), "dsig": b64(dsig), "body": b64(body)}
    if posts:
        wire["posts"] = posts
    return {"name": name, "id": ident.hex(), "n": n, "prev": prev.hex(), "at": at, "kind": kind, "by": by.id,
            "device": device.id, "rank": rank, "chain": chain.hex(), "ext": ext.hex(), "wire": wire}


def profile(parts, version_at, keep_off, why):
    return lp(ALEX.id) + u8(parts) + i64(version_at) + u8(int(keep_off)) + why


def head_bytes(chain, n, hashed):
    return chain + u64(n) + hashed


def removal_file():
    values = {name: made[1] for name, made in MADE.items()}
    old = {"mid": "0f" * 16, "ts": 1700000000000, "edited_at": None, "order_us": None, "reply_to": None, "album": None}
    staff_salt = salt("a staff member's own name")
    blocks = [
        evidence(EDITED, None, values["an edit of it"], [values["an emoji before two mentions, a reply"]]),
        evidence(CLIP_EDITED, OTHER_VIDEO, values["its edit, another video and a later fact"], [values["a video poster"]]),
        evidence(ITEM, PHOTO, None, staff_name=digest("hollow-name1", staff_salt, ITEM["file_id"], PHOTO["name"])),
        evidence(old, {"sha256": None, "size": 12}, None),
    ]
    named = [EDITED, CLIP_EDITED, ITEM, old]
    clip_wire, item_wire = MADE["its edit, another video and a later fact"][0], MADE["an album item with a photo"][0]
    posts = [
        {"ev": b64(blocks[0])},
        {"ev": b64(blocks[1]), "beside": {"file_id": CLIP["file_id"], "name": POSTER["name"], "ext": POSTER["ext"], "nsalt": clip_wire["file"]["nsalt"],
                                          "vthumb": POSTER["vthumb"]}},
        {"ev": b64(blocks[2]), "beside": {"file_id": ITEM["file_id"], "name": PHOTO["name"], "ext": PHOTO["ext"], "nsalt": b64(staff_salt)},
         "im": b64(evidence(ITEM, PHOTO, values["an album item with a photo"]))},
        {"ev": b64(blocks[3])},
    ]
    remove = lp(ALEX.id) + many(named, lambda p: lp(p["mid"]) + i64(p["ts"])) + reason(2, "threats, \u017ale")
    entries = [
        entry("remove", 1, remove, CHANNEL, blocks, posts=posts),
        entry("remove a person's posts", 2, lp(ALEX.id) + i64(1766400000000) + i64(1767100600000) + u32(412) + reason(1, "")),
        entry("reset a profile", 4, profile(5, 1767000500000, True, reason(3, ""))),
        entry("allow a profile", 5, profile(1, 1767000500000, False, reason(5, "a new picture"))),
        entry("a kind of a later build, in one channel", 900, b"whatever comes later", CHANNEL, [blocks[1]],
              posts=[{"ev": b64(blocks[1])}]),
        entry("a head extension to ignore", 6, bytes(32) + many([], lp), ext=b"\x00a later remark"),
        entry("a rank a later build adds", 6, bytes(32) + many([], lp), rank=100),
        entry("no rank any more, an own lost device", 8,
              lp(MIA.id) + many([head_bytes(OTHER_CHAIN, 0, bytes(32)) + opt(None, u64)], raw), rank=0),
        entry("a head extension to understand", 6, bytes(32) + many([], lp), ext=b"\x01"),
    ]
    first = bytes.fromhex(entries[0]["id"])
    entries += [
        entry("erase words", 3, lp(ALEX.id) + many(sorted([EDITED["mid"], CLIP["mid"]]), lp), chain=OWNER_CHAIN),
        entry("put back", 6, first + many([], lp), chain=OWNER_CHAIN),
        entry("put two posts back", 6, first + many(sorted([ITEM["mid"], EDITED["mid"]]), lp), chain=OWNER_CHAIN),
        entry("confirm", 7, many([head_bytes(CHAIN, 1, first)], raw), chain=OWNER_CHAIN),
        entry("end two chains", 8, lp(MIA.id) + many(sorted([
            head_bytes(CHAIN, *line[CHAIN]) + opt(4, u64), head_bytes(OTHER_CHAIN, 0, bytes(32)) + opt(None, u64),
        ]), raw), chain=OWNER_CHAIN),
    ]
    heads = sorted([head_bytes(c, *line[c]) for c in line] + [head_bytes(CHAIN, 1, first)])
    return {
        "note": "Entries of the removal log, every kind and three of a later build. Written by scripts/removal_vectors.py "
                "from DESIGN.md, read by node/removal_types_tests.rs and test/removal_vectors_test.dart.",
        "server": SERVER, "channel": CHANNEL,
        "people": {"alex": ALEX.id, "mia": MIA.id, "owner": OWNER.id},
        "devices": {"alex": ALEX_PHONE.id, "mia": MIA_PC.id, "owner": OWNER_PHONE.id},
        "seeds": {k.id: k.seed.hex() for k in (ALEX, ALEX_PHONE, MIA, MIA_PC, OWNER, OWNER_PHONE)},
        "mids": [p["mid"] for p in named], "dates": [p["ts"] for p in named], "photo_file_id": ITEM["file_id"],
        "other_chain": OTHER_CHAIN.hex(),
        "added_beside": {**posts[2]["beside"], "nsalt": item_wire["file"]["nsalt"]},
        "entries": entries,
        "log": {"heads": [{"chain": h[:32].hex(), "n": int.from_bytes(h[32:40], "big"), "hash": h[40:].hex()} for h in heads],
                "digest": digest("hollow-removal-log1", SERVER, many(heads, raw)).hex()[:16],
                "empty": digest("hollow-removal-log1", SERVER, many([], raw)).hex()[:16]},
    }


def main():
    root = pathlib.Path(__file__).resolve().parent.parent / "test"
    stale = []
    for name, make in (("imprint_vectors.json", imprint_file), ("removal_vectors.json", removal_file)):
        text = json.dumps(make(), indent=1, ensure_ascii=False) + "\n"
        path = root / name
        if "--check" not in sys.argv:
            path.write_bytes(text.encode())
        elif not path.exists() or path.read_bytes().replace(b"\r\n", b"\n") != text.encode():
            stale.append(name)
    if stale:
        sys.exit(f"differs from the frozen format: {', '.join(stale)}")


main()
