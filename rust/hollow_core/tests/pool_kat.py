#!/usr/bin/env python3
"""Independent implementation of the server box formats (sn-design DESIGN.md 2.2, 2.4, 3, 5.1,
5.2, 7), written from the design text, never from node/pool_wire.rs. Standard library only.

  python3 -I rust/hollow_core/tests/pool_kat.py > rust/hollow_core/tests/pool_vectors.json
  python3 -I rust/hollow_core/tests/pool_kat.py check <file>   # what the Rust test wrote

`check` rebuilds everything a Rust run made from its inputs alone and compares every byte.
"""
import base64
import hashlib
import json
import sys

MAX_INT = (1 << 53) - 1
DAY = 86_400
NOW = 1_800_000_000


def sha(b):
    return hashlib.sha256(b).digest()


# ---------------------------------------------------------------- Ed25519 (RFC 8032, 5.1)

P = 2**255 - 19
L = 2**252 + 27742317777372353535851937790883648493
D = -121665 * pow(121666, P - 2, P) % P


def _add(p, q):
    a = (p[1] - p[0]) * (q[1] - q[0]) % P
    b = (p[1] + p[0]) * (q[1] + q[0]) % P
    c = 2 * p[3] * q[3] * D % P
    d = 2 * p[2] * q[2] % P
    e, f, g, h = b - a, d - c, d + c, b + a
    return e * f % P, g * h % P, f * g % P, e * h % P


def _mul(s, p):
    q = (0, 1, 1, 0)
    while s:
        if s & 1:
            q = _add(q, p)
        p = _add(p, p)
        s >>= 1
    return q


def _base():
    y = 4 * pow(5, P - 2, P) % P
    x2 = (y * y - 1) * pow(D * y * y + 1, P - 2, P) % P
    x = pow(x2, (P + 3) // 8, P)
    if (x * x - x2) % P:
        x = x * pow(2, (P - 1) // 4, P) % P
    if x & 1:
        x = P - x
    return x, y, 1, x * y % P


B = _base()


def _pack(p):
    zi = pow(p[2], P - 2, P)
    x, y = p[0] * zi % P, p[1] * zi % P
    return (y | ((x & 1) << 255)).to_bytes(32, "little")


class Key:
    def __init__(self, seed):
        self.seed = seed
        h = hashlib.sha512(seed).digest()
        a = int.from_bytes(h[:32], "little")
        self.a = (a & ((1 << 254) - 8)) | (1 << 254)
        self.prefix = h[32:]
        self.pub = _pack(_mul(self.a, B))

    def sign(self, msg):
        r = int.from_bytes(hashlib.sha512(self.prefix + msg).digest(), "little") % L
        rb = _pack(_mul(r, B))
        k = int.from_bytes(hashlib.sha512(rb + self.pub + msg).digest(), "little") % L
        return rb + ((r + k * self.a) % L).to_bytes(32, "little")

    @property
    def peer(self):
        return b58(b"\x00\x24\x08\x01\x12\x20" + self.pub)

    @property
    def text(self):
        """The key as a lock link carries it."""
        return base64.b64encode(b"\x08\x01\x12\x20" + self.pub).decode()


def b58(raw):
    abc = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
    n, out = int.from_bytes(raw, "big"), ""
    while n:
        n, r = divmod(n, 58)
        out = abc[r] + out
    return "1" * (len(raw) - len(raw.lstrip(b"\x00"))) + out


def key(n):
    return Key(bytes([n]) * 32)


# ---------------------------------------------------------------- fields

def lp(x):
    x = x.encode() if isinstance(x, str) else x
    return len(x).to_bytes(4, "big") + x


def u64(n):
    return n.to_bytes(8, "big")


def canon(v):
    """Keys in byte order, no spaces, whole numbers from 0 to 2^53 - 1, UTF-8 as it is."""
    return json.dumps(v, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False)


def scope_of(server):
    return "server:" + sha(b"hollow-hbp-server1" + lp(server)).hex()


def who_of(server, master):
    return sha(b"hollow-who1" + lp(server) + lp(master)).hex()[:32]


def slot_of(scope, post):
    return sha(b"hollow-hist-slot1" + lp(scope) + b"post" + lp(post))[:16]


def node_id(pub):
    return sha(b"hollow-node-id1" + pub).hex()[:32]


# ---------------------------------------------------------------- the pass

def pass_bytes(p):
    return (b"hollow-pass2" + lp(p["scope"]) + lp(p["who"]) + lp(p["sub"]) + lp(p["class"])
            + u64(p["since"]) + u64(p["iat"]) + u64(p["exp"]) + u64(p["ln"]))


def b64u(text):
    return base64.urlsafe_b64encode(text.encode()).decode().rstrip("=")


def make_pass(change, scope, who, sub, since, iat, exp, ln, cls="member"):
    p = {"scope": scope, "who": who, "sub": sub, "class": cls, "since": since, "iat": iat, "exp": exp, "ln": ln}
    raw = pass_bytes(p)
    wire = dict(p, v=2, sig=change.sign(raw).hex())
    return p, raw, wire


def req_bytes(node, method, path, query, length, body, time, nonce, pass_hash):
    """hbp_auth's request layout, unchanged by the server scopes."""
    return (b"hollow-hbp-req1" + lp(node) + lp(method) + lp(path) + lp(query) + u64(length)
            + lp(body or b"") + u64(time) + lp(nonce) + lp(pass_hash))


# ---------------------------------------------------------------- orders

def order_bytes(scope, ln, kind, at, dev, own, body):
    """`own` = the letter carries the owner's signature."""
    return b"hollow-node-order1" + lp(scope) + u64(ln) + lp(kind) + u64(at) + lp(dev) + bytes([own]) + lp(body)


def order_id(scope, kind, at, own, body):
    return sha(b"hollow-node-order-id1" + lp(scope) + lp(kind) + u64(at) + bytes([own]) + lp(body))


def make_order(scope, change, device, owner, ln, kind, at, body):
    text = canon(body)
    raw = order_bytes(scope, ln, kind, at, device.peer, owner is not None, text)
    wire = {"ln": ln, "kind": kind, "at": at, "body": body,
            "c": change.sign(raw).hex(), "dev": device.peer, "d": device.sign(raw).hex()}
    if owner:
        wire["o"] = owner.sign(raw).hex()
    return text, raw, wire


# ---------------------------------------------------------------- statements

def statement_bytes(server, kind, node, at, by, dev, body):
    return b"hollow-snode1" + lp(server) + lp(kind) + lp(node) + u64(at) + lp(by) + lp(dev) + lp(body)


def statement_id(raw):
    return sha(b"hollow-snode-id1" + lp(raw))


def proof_bytes(server, by, created):
    return b"hollow-snode-own1" + lp(server) + lp(by) + u64(created)


def make_statement(server, node, master, device, kind, at, body):
    text = canon(body)
    raw = statement_bytes(server, kind, node, at, master.peer, device.peer, text)
    wire = {"kind": kind, "key": node.hex(), "at": at, "body": body, "by": master.peer, "dev": device.peer,
            "sig": master.sign(raw).hex(), "dsig": device.sign(raw).hex()}
    return text, raw, wire


# ---------------------------------------------------------------- marks, tickets, places

def mark(domain, ids):
    return sha(domain + b"".join(sorted(set(ids)))).hex()[:16]


def orders_mark(rows, now):
    """rows = (id, at). Those without a date, and those not more than 90 UTC days before today."""
    day = 86_400_000
    return mark(b"hollow-node-orders1", [i for i, at in rows if at == 0 or at // day >= now // day - 90])


def link_hash(link):
    """A successor is its lock. An owner's link is also who made it: owner, founding nonce, device."""
    head = b"hollow-link-hash1" + u64(link["n"]) + lp(link["door"]) + lp(link["change"])
    if "owner" not in link:
        return sha(head + b"\x00")
    return sha(head + b"\x01" + lp(link["owner"]) + lp(link.get("nonce", "")) + lp(link.get("dev", {}).get("device", "")))


TICKET = 25 * 2**30


def tickets(quota, young):
    t = min(max(-(-quota // TICKET), 1), 64)
    return max(t // 2, 1) if young else t


def score(blob, node, t):
    return max(sha(b"hollow-place1" + blob + node + bytes([i])) for i in range(t))


def place_order(blob, boxes):
    return [n for _, n in sorted(((score(blob, bytes.fromhex(n), t), n) for n, t in boxes), reverse=True)]


# ---------------------------------------------------------------- the vectors

SERVER = "5e1f" * 10
LEGACY = "ab12" * 8
MASTER, DEVICE, CHANGE, STAFF, STAFF_DEV, NODE = (key(n) for n in (1, 3, 7, 11, 13, 17))
ANNA, ANNA_DEV = key(19), key(23)
SCOPE = scope_of(SERVER)
WHO = who_of(SERVER, ANNA.peer)
AT = NOW * 1000
# Every character JSON spells in more than one way, or that looks as if it did.
ODD = "\"\\/\b\f\n\r\t\x01\x1f\x7fé\u2028\U0001f600"


def hexes(tag, n, size):
    return sorted(sha(f"{tag}{i}".encode())[:size].hex() for i in range(n))


def order_cases():
    slots, entries = hexes("slot", 3, 16), hexes("entry", 2, 32)
    gone_dev = {"dev": ANNA_DEV.peer, "who": WHO, "cut": 0}
    rows = [
        ("void_who", "void", 0, {"who": WHO, "ln": 8}, False, "ok"),
        ("void_dev", "void", AT, gone_dev, False, "ok"),
        ("void_dev_after_a_recovery", "void", AT, dict(gone_dev, cut=AT - 5_000), False, "ok"),
        ("min", "min", 0, {"ln": 8}, False, "ok"),
        ("erase", "erase", AT, {"slots": slots, "entries": entries}, False, "ok"),
        ("erase_without_an_entry", "erase", AT, {"slots": slots, "entries": []}, False, "ok"),
        ("erase_the_most_it_may_name", "erase", AT,
         {"slots": hexes("s", 256, 16), "entries": hexes("e", 16, 32)}, True, "ok"),
        ("restore_slots", "restore", AT + 1, {"slots": slots}, False, "ok"),
        ("restore_slots_by_the_owner", "restore", AT + 1, {"slots": slots}, True, "ok"),
        ("restore_dev_by_the_owner", "restore", AT + 1, {"dev": ANNA_DEV.peer}, True, "ok"),
        # History (HISTORY.md 1) brings these; a build without them still reads the letter and its id.
        ("card_of_a_later_version", "card", AT, {"part": "00" * 16, "m": 3, "base": 1, "back": ["aa", "bb"],
                                                 "more": False, "note": ODD}, True, "unknown_kind"),
        ("card_with_a_long_body", "card", AT, {"ops": hexes("op", 250, 32)}, False, "unknown_kind"),
        ("a_letter_eight_deep", "card", AT, {"a": [[[[[[1]]]]]]}, False, "unknown_kind"),
        ("a_letter_of_4096_values", "card", AT, {"a": [0] * 4087}, False, "unknown_kind"),
        # A known kind that says more than this version reads: newer, not broken.
        ("erase_now", "erase", AT, {"slots": slots, "entries": [], "now": True}, True, "newer"),
        ("min_with_an_exception", "min", 0, {"ln": 8, "keep": [WHO]}, False, "newer"),
        ("void_dev_and_a_lock", "void", AT, dict(gone_dev, ln=8), False, "newer"),
        ("restore_slots_and_a_dev", "restore", AT, {"slots": slots, "dev": ANNA_DEV.peer}, False, "newer"),
    ]
    out = []
    for server in (SERVER, LEGACY):
        for name, kind, at, body, owner, read in rows if server == SERVER else rows[:2]:
            scope = scope_of(server)
            text, raw, wire = make_order(scope, CHANGE, STAFF_DEV, STAFF if owner else None, 8, kind, at, body)
            out.append({"name": name if server == SERVER else name + "_in_an_old_server", "scope": scope, "ln": 8, "kind": kind,
                        "at": at, "body": text, "bytes": raw.hex(), "id": order_id(scope, kind, at, owner, text).hex(),
                        "wire": canon(wire), "read": read, "o": owner})
    return out


def node_body(**over):
    created = NOW - 40 * DAY
    body = {"endpoint": "https://box.example.org/", "state": "active", "quota": 100 * 2**30, "max_file": 0,
            "keep_days": 0, "created": created,
            "proof": NODE.sign(proof_bytes(SERVER, ANNA.peer, created)).hex()}
    body.update(over)
    return {k: v for k, v in body.items() if v is not None}


def statement_cases():
    rows = [
        ("node_active", ANNA, ANNA_DEV, "node", node_body(), "ok"),
        ("node_retired", ANNA, ANNA_DEV, "node",
         node_body(state="retired", endpoint="https://[2001:db8::7]:8443/box/", max_file=2**31, keep_days=90), "ok"),
        ("node_of_a_later_version", ANNA, ANNA_DEV, "node",
         node_body(history=True, handoff={"to": "x"}, z=[1, 2]), "ok"),
        ("node_in_a_later_state", ANNA, ANNA_DEV, "node", node_body(state="paused"), "ok"),
        ("gone", STAFF, STAFF_DEV, "gone", {}, "ok"),
        ("gone_that_says_more", STAFF, STAFF_DEV, "gone", {"why": "full of holes"}, "ok"),
        ("ok", STAFF, STAFF_DEV, "ok", {}, "ok"),
        ("a_later_kind", STAFF, STAFF_DEV, "rules", {"block": ["exe"]}, "unknown_kind"),
    ]
    out = []
    for i, (name, by, dev, kind, body, read) in enumerate(rows):
        text, raw, wire = make_statement(SERVER, NODE.pub, by, dev, kind, AT + i, body)
        out.append({"name": name, "by": "anna" if by is ANNA else "staff", "kind": kind, "at": AT + i, "body": text, "bytes": raw.hex(),
                    "id": statement_id(raw).hex(), "wire": canon(wire), "read": read})
    return out


def pass_cases():
    out = []
    for name, since, iat, exp, ln in [
        ("ninety_days", NOW - 400 * DAY, NOW - 10, NOW - 10 + 90 * DAY, 8),
        ("a_member_of_this_second", NOW, NOW, NOW + 1, 0),
        ("the_highest_number", 0, NOW, NOW + DAY, MAX_INT),
    ]:
        p, raw, wire = make_pass(CHANGE, SCOPE, WHO, ANNA_DEV.peer, since, iat, exp, ln)
        out.append(dict(p, name=name, bytes=raw.hex(), hash=sha(raw).hex(), sig=wire["sig"], json=canon(wire),
                        wire=b64u(canon(wire))))
    return out


def request_case(p):
    nonce, body = bytes([4]) * 16, sha(b"{}")
    path, query = "/s/" + SCOPE[7:] + "/have", ""
    raw = req_bytes(NODE.pub, "POST", path, query, 2, body, NOW, nonce, bytes.fromhex(p["hash"]))
    return {"pass": p["wire"], "method": "POST", "path": path, "query": query, "length": 2, "body_hash": body.hex(),
            "time": NOW, "nonce": nonce.hex(), "bytes": raw.hex(), "sig": ANNA_DEV.sign(raw).hex()}


def bad_passes():
    """Every one is signed over what it says, so only its shape can refuse it."""
    out = []

    def bad(name, why, **over):
        p, _, wire = make_pass(CHANGE, over.pop("scope", SCOPE), over.pop("who", WHO), over.pop("sub", ANNA_DEV.peer),
                               over.pop("since", NOW), over.pop("iat", NOW), over.pop("exp", NOW + DAY),
                               over.pop("ln", 8), over.pop("cls", "member"))
        for k, v in over.items():
            if v is None:
                del wire[k]
            else:
                wire[k] = v
        out.append({"name": name, "why": why, "wire": b64u(canon(wire))})

    bad("a_personal_scope", "malformed", scope="personal:" + SCOPE[7:])
    bad("a_scope_in_capitals", "malformed", scope="server:" + SCOPE[7:].upper())
    bad("a_short_scope", "malformed", scope=SCOPE[:-1])
    bad("a_scope_with_more", "malformed", scope=SCOPE + "00")
    bad("a_scope_without_its_name", "malformed", scope=SCOPE[7:])
    bad("a_short_who", "malformed", who=WHO[:-1])
    bad("a_long_who", "malformed", who=WHO + "0")
    bad("a_who_in_capitals", "malformed", who="AB" * 16)
    bad("a_sub_that_is_no_device", "malformed", sub="12D3KooWnobody")
    bad("a_sub_with_a_space", "malformed", sub=ANNA_DEV.peer + " ")
    bad("an_empty_sub", "malformed", sub="")
    for cls in ("speak", "handoff", "owner", "admin", "Member", "member ", "", "memberx"):
        bad(f"class_{cls!r}", "class", cls=cls)
    bad("ninety_days_and_a_second", "malformed", exp=NOW + 90 * DAY + 1)
    bad("it_ends_as_it_starts", "malformed", exp=NOW)
    bad("it_ends_before_it_starts", "malformed", exp=NOW - 1)
    bad("a_member_after_it_was_made", "malformed", since=NOW + 1)
    bad("a_lock_number_past_2_53", "malformed", ln=MAX_INT + 1)
    bad("version_1", "malformed", v=1)
    bad("version_3", "malformed", v=3)
    bad("no_version", "malformed", v=None)
    bad("an_unknown_field", "malformed", node="00" * 32)
    bad("a_short_signature", "malformed", sig="ab" * 63)
    bad("a_signature_in_capitals", "malformed", sig="AB" * 64)
    bad("a_number_as_text", "malformed", v="2")
    p, _, wire = make_pass(CHANGE, SCOPE, WHO, ANNA_DEV.peer, NOW, NOW, NOW + DAY, 8)
    text = canon(wire)
    for field in ("scope", "who", "sub", "since", "iat", "exp", "ln", "class", "sig"):
        less = {k: v for k, v in wire.items() if k != field}
        out.append({"name": f"no_{field}", "why": "malformed", "wire": b64u(canon(less))})
    for name, raw in [
        ("two_lock_numbers", text.replace('"ln":8', '"ln":8,"ln":8')),
        ("a_fraction", text.replace('"ln":8', '"ln":8.0')),
        ("a_power", text.replace('"ln":8', '"ln":8e0')),
        ("a_negative_number", text.replace('"ln":8', '"ln":-8')),
        ("a_null", text.replace('"ln":8', '"ln":null')),
        ("json_after_the_end", text + "{}"),
        ("a_list", "[" + text + "]"),
        ("cut_off", text[:-1]),
        ("nothing", ""),
    ]:
        out.append({"name": name, "why": "malformed", "wire": b64u(raw)})
    good = b64u(text)
    out.append({"name": "padded_base64", "why": "malformed", "wire": good + "="})
    out.append({"name": "plain_base64", "why": "malformed", "wire": good[:-2] + "+/"})
    out.append({"name": "over_1_kib", "why": "too_large", "wire": b64u(text[:-1] + " " * 700 + "}")})
    return out


def bad_orders():
    out = []

    def bad(name, why, kind="erase", at=AT, body=None, ln=8, owner=None, **over):
        body = {"slots": hexes("slot", 2, 16), "entries": []} if body is None else body
        _, _, wire = make_order(SCOPE, CHANGE, STAFF_DEV, owner, ln, kind, at, body)
        for k, v in over.items():
            if v is None:
                del wire[k]
            else:
                wire[k] = v
        out.append({"name": name, "why": why, "wire": canon(wire)})

    slots, entry = hexes("slot", 2, 16), hexes("entry", 1, 32)[0]
    # The letter itself.
    bad("a_lock_number_past_2_53", "malformed", ln=MAX_INT + 1)
    bad("a_date_past_2_53", "malformed", at=MAX_INT + 1)
    bad("an_empty_kind", "malformed", kind="")
    bad("a_kind_in_capitals", "malformed", kind="Erase")
    bad("a_kind_of_17_letters", "malformed", kind="a" * 17)
    bad("a_body_that_is_a_list", "malformed", body=[1])
    bad("a_later_kind_with_a_list_for_a_body", "malformed", kind="card", body=[1])
    bad("a_letter_nine_deep", "malformed", kind="card", body={"a": [[[[[[[1]]]]]]]})
    bad("a_letter_of_4097_values", "too_large", kind="card", body={"a": [0] * 4088})
    bad("a_letter_of_many_objects", "too_large", kind="card", body={"a": [{"a": 0}] * 2044})
    for name, k in [("empty", ""), ("in_capitals", "Now"), ("with_a_dash", "no-w"), ("with_other_letters", "ö"),
                    ("of_33_letters", "n" * 33)]:
        bad(f"a_key_{name}", "malformed", kind="card", body={k: 1})
    bad("a_short_c", "malformed", c="ab" * 63)
    bad("a_d_in_capitals", "malformed", d="AB" * 64)
    bad("a_short_o", "malformed", o="ab" * 63)
    bad("a_dev_that_is_no_device", "malformed", dev="nobody")
    bad("an_unknown_field", "malformed", scope=SCOPE)
    for field in ("ln", "kind", "at", "body", "c", "dev", "d"):
        _, _, wire = make_order(SCOPE, CHANGE, STAFF_DEV, None, 8, "min", 0, {"ln": 8})
        del wire[field]
        out.append({"name": f"no_{field}", "why": "malformed", "wire": canon(wire)})
    _, _, wire = make_order(SCOPE, CHANGE, STAFF_DEV, None, 8, "min", 0, {"ln": 8})
    text = canon(wire)
    out += [
        {"name": "two_bodies", "why": "malformed", "wire": text.replace('"body":', '"body":{"ln":9},"body":')},
        {"name": "two_numbers_in_a_body", "why": "malformed", "wire": text.replace('"body":{', '"body":{"ln":9,')},
        {"name": "a_fraction_in_a_body", "why": "malformed", "wire": text.replace('"body":{"ln":8}', '"body":{"ln":8.0}')},
        {"name": "a_null_o", "why": "malformed", "wire": text[:-1] + ',"o":null}'},
        {"name": "more_after_the_end", "why": "malformed", "wire": text + "0"},
        {"name": "over_120_kib", "why": "too_large", "wire": text, "spaces": 120 * 1024 + 1 - len(text)},
    ]
    # The body of a kind this version knows.
    bad("a_later_kind", "unknown_kind", kind="drop", body={})
    bad("a_known_kind_with_a_body_over_16_kib", "too_large", body={"slots": hexes("s", 600, 16), "entries": []})
    bad("erase_nothing", "malformed", body={"slots": [], "entries": [entry]})
    bad("erase_257_slots", "malformed", body={"slots": hexes("s", 257, 16), "entries": []})
    bad("erase_17_entries", "malformed", body={"slots": slots, "entries": hexes("e", 17, 32)})
    bad("erase_slots_out_of_order", "malformed", body={"slots": slots[::-1], "entries": []})
    bad("erase_a_slot_twice", "malformed", body={"slots": [slots[0], slots[0]], "entries": []})
    bad("erase_entries_out_of_order", "malformed", body={"slots": slots, "entries": hexes("e", 2, 32)[::-1]})
    bad("erase_a_short_slot", "malformed", body={"slots": [slots[0][:-2]], "entries": []})
    bad("erase_a_slot_in_capitals", "malformed", body={"slots": ["AB" * 16], "entries": []})
    bad("erase_a_short_entry", "malformed", body={"slots": slots, "entries": [entry[:-2]]})
    bad("erase_without_entries_field", "malformed", body={"slots": slots})
    bad("erase_now_without_entries_field", "malformed", body={"slots": slots, "now": True})
    bad("erase_without_a_date", "malformed", at=0)
    bad("restore_without_a_date", "malformed", kind="restore", at=0, body={"slots": slots})
    bad("restore_an_order", "malformed", kind="restore", body={"order": entry})
    bad("restore_dev_without_a_date", "malformed", kind="restore", at=0, body={"dev": ANNA_DEV.peer})
    bad("restore_a_dev_that_is_no_device", "malformed", kind="restore", body={"dev": "nobody"})
    bad("restore_nothing", "malformed", kind="restore", body={})
    bad("restore_no_slots", "malformed", kind="restore", body={"slots": []})
    bad("restore_257_slots", "malformed", kind="restore", body={"slots": hexes("s", 257, 16)})
    # There the owner's word means nothing, and would give one fact two ids.
    bad("void_who_by_the_owner", "malformed", kind="void", at=0, body={"who": WHO, "ln": 8}, owner=STAFF)
    bad("min_by_the_owner", "malformed", kind="min", at=0, body={"ln": 8}, owner=STAFF)
    bad("void_who_with_a_date", "malformed", kind="void", body={"who": WHO, "ln": 8})
    bad("void_who_without_a_number", "malformed", kind="void", at=0, body={"who": WHO})
    bad("void_a_short_who", "malformed", kind="void", at=0, body={"who": WHO[:-1], "ln": 8})
    bad("void_who_past_2_53", "malformed", kind="void", at=0, body={"who": WHO, "ln": MAX_INT + 1})
    bad("void_dev_without_a_date", "malformed", kind="void", at=0, body={"dev": ANNA_DEV.peer, "who": WHO, "cut": 0})
    bad("void_dev_without_a_cut", "malformed", kind="void", body={"dev": ANNA_DEV.peer, "who": WHO})
    bad("void_dev_of_nobody", "malformed", kind="void", body={"dev": ANNA_DEV.peer, "cut": 0})
    bad("void_dev_of_a_short_who", "malformed", kind="void", body={"dev": ANNA_DEV.peer, "who": WHO[:-1], "cut": 0})
    bad("void_a_dev_that_is_no_device", "malformed", kind="void", body={"dev": "nobody", "who": WHO, "cut": 0})
    bad("void_nobody", "malformed", kind="void", body={})
    bad("min_with_a_date", "malformed", kind="min", body={"ln": 8})
    bad("min_as_text", "malformed", kind="min", at=0, body={"ln": "8"})
    return out


def bad_statements():
    out = []

    def bad(name, why, kind="node", at=AT, body=None, **over):
        _, _, wire = make_statement(SERVER, NODE.pub, ANNA, ANNA_DEV, kind, at, node_body() if body is None else body)
        for k, v in over.items():
            if v is None:
                del wire[k]
            else:
                wire[k] = v
        out.append({"name": name, "why": why, "wire": canon(wire)})

    bad("without_a_date", "malformed", at=0)
    bad("a_date_past_2_53", "malformed", at=MAX_INT + 1)
    bad("a_short_key", "malformed", key=NODE.pub.hex()[:-2])
    bad("a_key_in_capitals", "malformed", key="AB" * 32)
    bad("a_by_that_is_nobody", "malformed", by="nobody")
    bad("a_dev_that_is_no_device", "malformed", dev="nobody")
    bad("a_short_sig", "malformed", sig="ab" * 63)
    bad("a_short_dsig", "malformed", dsig="ab" * 63)
    bad("an_unknown_field", "malformed", server=SERVER)
    bad("a_kind_with_a_dash", "malformed", kind="no-de")
    for field in ("kind", "key", "at", "body", "by", "dev", "sig", "dsig"):
        _, _, wire = make_statement(SERVER, NODE.pub, ANNA, ANNA_DEV, "node", AT, node_body())
        del wire[field]
        out.append({"name": f"no_{field}", "why": "malformed", "wire": canon(wire)})
    bad("over_2_kib", "too_large", body=node_body(z="z" * 1400))
    bad("a_later_kind", "unknown_kind", kind="rules", body={})
    bad("a_later_kind_with_a_list_for_a_body", "malformed", kind="rules", body=[1])
    bad("gone_as_a_list", "malformed", kind="gone", body=[])
    bad("ok_with_a_field", "malformed", kind="ok", body={"why": "x"})
    for field in ("endpoint", "state", "quota", "max_file", "keep_days", "created", "proof"):
        bad(f"node_without_{field}", "malformed", body=node_body(**{field: None}))
    bad("node_with_a_state_as_a_number", "malformed", body=node_body(state=1))
    bad("node_without_space", "malformed", body=node_body(quota=0))
    bad("node_with_space_past_2_53", "malformed", body=node_body(quota=MAX_INT + 1))
    bad("node_of_1970", "malformed", body=node_body(created=0))
    bad("node_with_a_short_proof", "malformed", body=node_body(proof="ab" * 63))
    bad("node_over_http", "malformed", body=node_body(endpoint="http://box.example.org/"))
    bad("node_with_a_space", "malformed", body=node_body(endpoint="https://box.example.org/ x"))
    bad("node_with_other_letters", "malformed", body=node_body(endpoint="https://böx.example.org/"))
    bad("node_with_no_host", "malformed", body=node_body(endpoint="https://"))
    bad("node_with_a_long_endpoint", "malformed", body=node_body(endpoint="https://" + "a" * 190 + ".x/"))
    return out


def link_cases():
    base = {"n": 8, "door": "A" * 43, "change": CHANGE.text, "sig": base64.b64encode(bytes(64)).decode()}
    dev = {"device": STAFF_DEV.text, "master": STAFF.peer, "sig": base64.b64encode(bytes([1]) * 64).decode()}
    links = [
        ("bare", base),
        ("with_a_device", dict(base, dev=dev)),
        ("of_the_owner", dict(base, dev=dev, owner=STAFF.text, nonce="ab" * 16)),
        ("of_an_owner_without_a_nonce", dict(base, dev=dev, owner=STAFF.text)),
        ("of_an_owner_with_an_empty_nonce", dict(base, dev=dev, owner=STAFF.text, nonce="")),
        ("of_an_owner_without_a_device", dict(base, owner=STAFF.text)),
        ("with_another_device", dict(base, sig=dev["sig"], dev=dict(dev, device=ANNA_DEV.text, master=ANNA.peer))),
    ]
    return [{"name": n, "link": x, "hash": link_hash(x).hex()} for n, x in links]


def placement():
    gib = 2**30
    sizes = [100 * gib, 100 * gib, 100 * gib, 1000 * gib]
    ids = [node_id(key(40 + i).pub) for i in range(4)]
    young = [False, False, False, True]
    blobs = [sha(f"blob{i}".encode()) for i in range(5)]
    out = {"boxes": [], "orders": []}
    for i, s, y in zip(ids, sizes, young):
        out["boxes"].append({"id": i, "quota": s, "tickets": tickets(s, False), "tickets_young": tickets(s, y)})
    for b in blobs:
        settled = [(x["id"], x["tickets"]) for x in out["boxes"]]
        out["orders"].append({
            "blob": b.hex(),
            "scores": [score(b, bytes.fromhex(i), t).hex() for i, t in settled],
            "order": place_order(b, settled),
            "order_first_day": place_order(b, [(x["id"], x["tickets_young"]) for x in out["boxes"]]),
            "order_without_the_large_one": place_order(b, settled[:3]),
        })
    out["tickets"] = [
        {"quota": q, "young": y, "tickets": tickets(q, y)}
        for q in (0, 1, TICKET - 1, TICKET, TICKET + 1, 2 * TICKET, 2 * TICKET + 1, 63 * TICKET, 63 * TICKET + 1,
                  64 * TICKET, 65 * TICKET, MAX_INT, 2**64 - 1)
        for y in (False, True)
    ]
    return out


def headers():
    h, s = SCOPE[7:], slot_of(SCOPE, "m1-post").hex()
    ids = [bytes.fromhex(x) for x in hexes("order", 3, 32)]
    lk, om = link_hash(link_cases()[0]["link"]).hex()[:16], orders_mark([(i, 0) for i in ids], AT)
    day = 86_400_000
    edge = (AT // day - 90) * day
    return {
        "place": [{"header": f"{h}.{s}", "scope": SCOPE, "slot": s}],
        "bad_places": ["", h, f"{h}.", f".{s}", f"{h}{s}", f"{h}.{s}0", f"{h}.{s[:-1]}", f"{h}0.{s}", f"{h[:-1]}.{s}",
                       f"{h.upper()}.{s}", f"{h}.{'AB' * 16}", f"{h}.{s}.", f" {h}.{s}", f"{h}.{s} ", f"{h}:{s}",
                       f"{SCOPE}.{s}", f"{h}.{s}.{s}"],
        "marks": [{"now": now, "orders": [[i.hex(), at] for i, at in rows], "mark": orders_mark(rows, now)} for now, rows in [
            (AT, [(i, 0) for i in ids]),
            (AT, [(i, 0) for i in ids[::-1] + ids]),
            (AT, []),
            (AT, [(ids[0], edge), (ids[1], edge - 1), (ids[2], AT + day)]),
            (edge + 91 * day - 1, [(ids[0], edge), (ids[1], 0)]),
            (edge + 91 * day, [(ids[0], edge), (ids[1], 0)])]],
        "scope": [{"header": f"{n}.{lk}.{om}", "ln": n, "link": lk, "orders": om} for n in (0, 8, MAX_INT)],
        "bad_scopes": ["", f"8.{lk}", f"8.{lk}.{om}.", f"8.{lk}.{om}0", f"8.{lk[:-1]}.{om}", f"08.{lk}.{om}",
                       f"+8.{lk}.{om}", f"-8.{lk}.{om}", f".{lk}.{om}", f"{MAX_INT + 1}.{lk}.{om}",
                       f"99999999999999999999.{lk}.{om}", f"8.{'AB' * 8}.{om}", f"8.{lk}.{'AB' * 8}", f"8 .{lk}.{om}"],
    }


def answers():
    return [
        {"status": 404, "body": '{"error":"not_found"}', "is": "not_found"},
        {"status": 404, "body": '{"error":"uploading","have":1048592,"size":5242960}', "is": "uploading",
         "have": 1048592, "size": 5242960},
        {"status": 410, "body": '{"error":"gone","why":"evicted"}', "is": "evicted"},
        {"status": 410, "body": '{"error":"gone","why":"deleted"}', "is": "deleted"},
        {"status": 410, "body": '{"error":"gone","why":"removed"}', "is": "removed"},
        # Gone for whatever reason is gone.
        {"status": 410, "body": '{"error":"gone","why":"sold"}', "is": "other", "later": True},
        {"status": 410, "body": '{"error":"gone","why":5}', "is": "other", "later": True},
        {"status": 410, "body": '{"error":"gone"}', "is": "other", "later": True},
    ]


def bad_answers():
    return [
        {"status": 410, "body": '{"error":"not_found"}'},
        {"status": 404, "body": '{"error":"gone","why":"evicted"}'},
        {"status": 404, "body": '{"error":"uploading"}'},
        {"status": 404, "body": '{"error":"uploading","have":2,"size":1}'},
        {"status": 404, "body": '{"error":"uploading","have":0,"size":0}'},
        {"status": 410, "body": '{"error":"sold"}'},
        {"status": 404, "body": "<html>not found</html>"},
        {"status": 200, "body": '{"error":"not_found"}'},
        {"status": 404, "body": ""},
    ]


# ---------------------------------------------------------------- what a careless reader gets wrong

def respelled(v, short=200):
    """Keys turned round, blanks, every character of a text under `short` as an escape, `/` too where it is not."""
    def text(x, esc):
        if not esc:
            return json.dumps(x).replace("/", "\\/")
        units = x.encode("utf-16-be")
        return '"' + "".join("\\u%02X%02x" % (units[i], units[i + 1]) for i in range(0, len(units), 2)) + '"'

    if isinstance(v, dict):
        return "{ " + " ,\t".join(text(k, i % 2 == 0) + " :\n" + respelled(v[k], short) for i, k in enumerate(sorted(v, reverse=True))) + "\r\n}"
    if isinstance(v, list):
        return "[ " + " , ".join(respelled(x, short) for x in v) + " ]"
    if isinstance(v, str):
        return text(v, len(v) < short)
    return json.dumps(v)


def respelled_within(v, most, wire=lambda text: text):
    """As many escapes as the reader's size limit leaves room for."""
    return next(w for w in (wire(respelled(v, short)) for short in (200, 100, 60, 40, 20)) if len(w) <= most)


def other_spellings():
    """The same letters, written otherwise: same bytes, same id, same text when written again."""
    orders = [o for o in order_cases() if len(o["wire"]) < 2_000]
    return {"orders": [{"name": o["name"], "wire": respelled(json.loads(o["wire"]))} for o in orders],
            "statements": [{"name": x["name"], "wire": respelled_within(json.loads(x["wire"]), 2 * 1024)} for x in statement_cases()],
            "passes": [{"name": p["name"], "wire": respelled_within(json.loads(p["json"]), 1024, b64u)} for p in pass_cases()]}


def wrong_signatures():
    """Every letter here is well formed. c, d, o = what each signature is worth under the change key and the owner of the
    vectors; a letter counts only when all it carries do."""
    body = {"slots": hexes("slot", 2, 16)}
    _, raw, plain = make_order(SCOPE, CHANGE, STAFF_DEV, None, 8, "restore", AT, body)
    _, raw_own, own = make_order(SCOPE, CHANGE, STAFF_DEV, STAFF, 8, "restore", AT, body)
    _, _, by_master = make_order(SCOPE, CHANGE, STAFF, None, 8, "restore", AT, body)
    _, _, elsewhere = make_order(scope_of(LEGACY), CHANGE, STAFF_DEV, STAFF, 8, "restore", AT, body)
    flipped = "%02x" % (int(own["c"][:2], 16) ^ 1) + own["c"][2:]
    renamed = dict(plain, dev=ANNA_DEV.peer)
    renamed["d"] = ANNA_DEV.sign(order_bytes(SCOPE, 8, "restore", AT, ANNA_DEV.peer, False, canon(body))).hex()
    orders = [
        ("good", plain, True, True, None),
        ("good_by_the_owner", own, True, True, True),
        ("a_bit_of_c", dict(own, c=flipped), False, True, True),
        ("c_by_another_lock", dict(plain, c=ANNA.sign(raw).hex()), False, True, None),
        ("d_by_another_device", dict(plain, d=ANNA_DEV.sign(raw).hex()), True, False, None),
        ("o_by_another_person", dict(own, o=ANNA.sign(raw_own).hex()), True, True, False),
        ("c_and_d_swapped", dict(plain, c=plain["d"], d=plain["c"]), False, False, None),
        ("the_owner_s_word_taken_off", {k: v for k, v in own.items() if k != "o"}, False, False, None),
        ("the_owner_s_word_put_on", dict(plain, o=own["o"]), False, False, True),
        ("a_master_s_d_as_his_o", dict(by_master, o=by_master["d"]), False, False, False),
        ("another_name_and_its_signature", renamed, False, True, None),
        ("another_lock_number", dict(own, ln=9), False, False, False),
        ("another_server_s", elsewhere, False, False, False),
    ]
    _, raw, gone = make_statement(SERVER, NODE.pub, STAFF, STAFF_DEV, "gone", AT, {})
    _, _, node = make_statement(SERVER, NODE.pub, ANNA, ANNA_DEV, "node", AT, node_body())
    other = node_body(proof=STAFF.sign(proof_bytes(SERVER, ANNA.peer, NOW - 40 * DAY)).hex())
    _, _, stolen = make_statement(SERVER, NODE.pub, ANNA, ANNA_DEV, "node", AT, other)
    renamed = dict(gone, dev=ANNA_DEV.peer)
    renamed["dsig"] = ANNA_DEV.sign(statement_bytes(SERVER, "gone", NODE.pub, AT, STAFF.peer, ANNA_DEV.peer, "{}")).hex()
    statements = [
        ("good", gone, True, True, None),
        ("good_node", node, True, True, True),
        ("sig_by_another", dict(gone, sig=ANNA.sign(raw).hex()), False, True, None),
        ("dsig_by_another", dict(gone, dsig=ANNA_DEV.sign(raw).hex()), True, False, None),
        ("sig_and_dsig_swapped", dict(gone, sig=gone["dsig"], dsig=gone["sig"]), False, False, None),
        ("another_device_and_its_signature", renamed, False, True, None),
        ("another_box", dict(gone, key=key(40).pub.hex()), False, False, None),
        ("a_proof_by_another_box", stolen, True, True, False),
    ]
    return {"orders": [{"name": n, "wire": canon(w), "c": c, "d": d, "o": o} for n, w, c, d, o in orders],
            "statements": [{"name": n, "wire": canon(w), "sig": a, "dsig": b, "proof": p} for n, w, a, b, p in statements]}


def judged_passes():
    """One request, many passes: what the box says at `now`, holding the key `held` for lock 8."""
    nonce, body = bytes([4]) * 16, sha(b"{}")
    path = "/s/" + SCOPE[7:] + "/have"
    rows = [  # name, iat, exp, ln, pass signed by, request signed by, scope, now, held, why, status, error
        ("good", NOW, NOW + 60, 8, CHANGE, ANNA_DEV, SCOPE, NOW, CHANGE, None, 0, ""),
        ("in_its_last_second", NOW, NOW + 60, 8, CHANGE, ANNA_DEV, SCOPE, NOW + 59, CHANGE, None, 0, ""),
        ("over", NOW, NOW + 60, 8, CHANGE, ANNA_DEV, SCOPE, NOW + 60, CHANGE, "expired", 401, "pass_expired"),
        ("by_a_clock_a_day_ahead", NOW + DAY, NOW + 91 * DAY, 8, CHANGE, ANNA_DEV, SCOPE, NOW, CHANGE, None, 0, ""),
        ("by_a_clock_further_ahead", NOW + DAY + 1, NOW + 2 * DAY, 8, CHANGE, ANNA_DEV, SCOPE, NOW, CHANGE, "not_yet", 403, "pass_time"),
        ("no_such_lock_here", NOW, NOW + 60, 8, CHANGE, ANNA_DEV, SCOPE, NOW, None, "unknown_lock", 409, "unknown_lock"),
        ("another_number", NOW, NOW + 60, 9, CHANGE, ANNA_DEV, SCOPE, NOW, CHANGE, "unknown_lock", 409, "unknown_lock"),
        ("another_lock_of_this_number", NOW, NOW + 60, 8, CHANGE, ANNA_DEV, SCOPE, NOW, STAFF, "pass_signature", 409, "unknown_lock"),
        ("a_copied_pass", NOW, NOW + 60, 8, CHANGE, STAFF_DEV, SCOPE, NOW, CHANGE, "request_signature", 401, "bad_signature"),
        ("a_copied_pass_of_an_unknown_lock", NOW, NOW + 60, 8, CHANGE, STAFF_DEV, SCOPE, NOW, None, "request_signature", 401, "bad_signature"),
        ("another_server_s", NOW, NOW + 60, 8, CHANGE, ANNA_DEV, scope_of(LEGACY), NOW, CHANGE, "scope", 403, "wrong_scope"),
    ]
    out = []
    for name, iat, exp, ln, by, dev, scope, now, held, why, status, error in rows:
        _, raw, wire = make_pass(by, scope, WHO, ANNA_DEV.peer, 0, iat, exp, ln)
        req = req_bytes(NODE.pub, "POST", path, "", 2, body, NOW, nonce, sha(raw))
        out.append({"name": name, "pass": b64u(canon(wire)), "sig": dev.sign(req).hex(), "now": now,
                    "held": held.pub.hex() if held else None, "why": why, "status": status, "error": error})
    return {"method": "POST", "path": path, "query": "", "length": 2, "body_hash": body.hex(), "time": NOW,
            "nonce": nonce.hex(), "cases": out}


def json_texts():
    """Texts as hex, since some are no text. `is` = the one spelling."""
    good = [
        (respelled({"b": [1, True, {}], "a": ODD}), {"b": [1, True, {}], "a": ODD}),
        ('{"a":9007199254740991}', {"a": MAX_INT}),
        ('{"a":[],"b":{},"c":""}', {"a": [], "b": {}, "c": ""}),
        ('{"a":"\\ud83d\\uDE00"}', {"a": "\U0001f600"}),
        ('{"' + "k" * 32 + '":0,"_":1,"0":2}', {"k" * 32: 0, "_": 1, "0": 2}),
        ("[" * 8 + "]" * 8, [[[[[[[[]]]]]]]]),
    ]
    bad = ['{"a":-0}', '{"a":-1}', '{"a":1e3}', '{"a":1.0}', '{"a":01}', '{"a":+1}', '{"a":9007199254740992}', '{"a":18446744073709551616}',
           '{"a":1,"a":1}', '{"a":1,"\\u0061":2}', '{"b":{"a":1,"a":1}}', '{"a":"\\ud800"}', '{"a":"\\ude00\\ud83d"}', '{"a":"\n"}',
           '{"a":"\x1f"}', '{"a":"\\x41"}', "{'a':1}", '{"a":1,}', '{"a":NaN}', '{"a":null}', '{a:1}', '{"a":1}/**/', "\ufeff{}", "",
           '{"a b":1}', "[" * 9 + "]" * 9]
    return {"good": [{"hex": t.encode().hex(), "is": canon(v)} for t, v in good],
            "bad": [t.encode().hex() for t in bad] + [b'{"a":"\xff"}'.hex(), b'{"a":"\xed\xa0\x80"}'.hex()]}


# ---------------------------------------------------------------- the server routes (7)

CHALLENGE = bytes(range(16))
OWNER_WHO = who_of(SERVER, ANNA.peer)


def state_bytes(node, challenge, body):
    return b"hollow-hbp-state1" + lp(node) + lp(challenge) + lp(body)


def state_body(**over):
    lk, om = link_hash(link_cases()[2]["link"]).hex()[:16], orders_mark([(bytes.fromhex(o["id"]), o["at"]) for o in order_cases() if o["scope"] == SCOPE], AT)
    body = {"scope": SCOPE, "now": NOW, "ln": 8, "link": lk, "orders": om, "owner": OWNER_WHO, "quota": 100 * 2**30,
            "used": 42 * 2**30, "deleted": 4 * 2**30, "accepting": True, "created": NOW - 40 * DAY, "max_file": 2**31, "keep_days": 365}
    body.update(over)
    return {k: v for k, v in body.items() if v is not None}


INSIDE = {"writers": 12, "taken": 3 * 2**30, "sent": 41 * 2**30}


def signed_state(name, text, **more):
    return dict({"name": name, "body": text, "sig": NODE.sign(state_bytes(NODE.pub, CHALLENGE, text)).hex()}, **more)


def state_cases():
    return [
        signed_state("plain", canon(state_body()), inside=None),
        signed_state("with_a_pass", canon(state_body(inside=INSIDE)), inside=INSIDE),
        signed_state("empty_and_full", canon(state_body(ln=0, quota=0, used=0, deleted=0, accepting=False, created=1, max_file=0, keep_days=0)), inside=None),
        signed_state("all_of_it_deleted_and_over_the_space", canon(state_body(quota=1, used=MAX_INT, deleted=MAX_INT)), inside=None),
        # Signed is the text as it came, so a box of a later version may say more and write it otherwise.
        signed_state("of_a_later_version", json.dumps(state_body(inside=dict(INSIDE, people=["x"]), items=7)),
                     inside=INSIDE, later=True),
    ]


def bad_states():
    """All but the last three are signed by the box over what they say."""
    rows = [(f"no_{k}", "malformed", canon(state_body(**{k: None}))) for k in state_body()]
    rows += [
        ("more_deleted_than_used", "malformed", canon(state_body(used=1, deleted=2))),
        ("without_a_time", "malformed", canon(state_body(now=0))),
        ("made_at_no_time", "malformed", canon(state_body(created=0))),
        ("made_in_half_a_second", "malformed", canon(state_body(created=NOW + 0.5))),
        ("negative_days", "malformed", canon(state_body(keep_days=-1))),
        ("a_file_past_2_53", "malformed", canon(state_body(max_file=MAX_INT + 1))),
        ("a_personal_scope", "malformed", canon(state_body(scope="personal:" + SCOPE[7:]))),
        ("another_scope", "scope", canon(state_body(scope=scope_of(LEGACY)))),
        ("a_short_link", "malformed", canon(state_body(link="ab" * 7))),
        ("a_long_orders", "malformed", canon(state_body(orders="ab" * 9))),
        ("an_owner_in_capitals", "malformed", canon(state_body(owner="AB" * 16))),
        ("accepting_as_a_number", "malformed", canon(state_body(accepting=1))),
        ("space_past_2_53", "malformed", canon(state_body(quota=MAX_INT + 1))),
        ("a_negative_used", "malformed", canon(state_body(used=-1))),
        ("half_an_inside", "malformed", canon(state_body(inside={"writers": 1, "taken": 2}))),
        ("an_inside_that_is_a_list", "malformed", canon(state_body(inside=[1, 2, 3]))),
        ("two_times", "malformed", canon(state_body()).replace('"now":', '"now":5,"now":')),
        ("no_json", "malformed", "<html></html>"),
        ("over_4_kib", "too_large", canon(state_body(z="z" * 4096))),
    ]
    good = canon(state_body(inside=INSIDE))
    other = bytes([CHALLENGE[0] ^ 1]) + CHALLENGE[1:]
    return [signed_state(name, text, why=why) for name, why, text in rows] + [
        {"name": "under_another_challenge", "why": "not_signed", "body": good, "sig": NODE.sign(state_bytes(NODE.pub, other, good)).hex()},
        {"name": "by_another_box", "why": "not_signed", "body": good, "sig": STAFF.sign(state_bytes(STAFF.pub, CHALLENGE, good)).hex()},
        {"name": "with_inside_cut_out", "why": "not_signed", "body": canon(state_body()),
         "sig": NODE.sign(state_bytes(NODE.pub, CHALLENGE, good)).hex()},
    ]


def sample_roster():
    """The fields of identity/roster.rs; its signatures are judged there, so these are only as long as real ones."""
    sig = base64.b64encode(bytes([9]) * 64).decode()
    r_pub = base64.b64encode(key(29).pub).decode()
    return {"master": STAFF.peer, "r_pub": r_pub,
            "recoveries": [{"at_ms": AT, "keep": [STAFF_DEV.peer], "sig_r": sig, "sig_m": sig}],
            "phrase_admits": [], "consents": [{"device": STAFF_DEV.peer, "sig": sig}], "vouches": [], "pendings": [],
            "legacy": [], "removals": []}


def put_body(**over):
    links = [x["link"] for x in link_cases()]
    body = {"server": SERVER, "owner": STAFF.peer, "links": [links[2], links[1]], "roster": sample_roster(),
            "bytes": 100 * 2**30, "max_file": 0, "keep_days": 0}
    body.update(over)
    return {k: v for k, v in body.items() if v is not None}


def order_wires():
    return [json.loads(o["wire"]) for o in order_cases() if o["scope"] == SCOPE and len(o["wire"]) < 2_000]


def cursor(number, order):
    """Where a page ended: the box's number of its last letter and the start of that order's id."""
    return f"{number}.{order[:16]}"


ASKED_AFTER = cursor(7, "ab" * 32)


def route_bodies():
    """route = whose reader it is; `wire` is the one text a writer makes of it."""
    ids, slots = hexes("blob", 5, 32), hexes("slot", 5, 16)
    blobs = [{"id": i, "slot": s} for i, s in zip(ids[::-1], slots)]
    letters = order_wires()
    links = [x["link"] for x in link_cases()]
    later = dict(links[1], ck="ab" * 32)
    created = NOW - 40 * DAY
    rows = [
        ("have", "one_blob", {"blobs": blobs[:1]}),
        ("have", "blobs_in_no_order_one_of_them_twice", {"blobs": blobs + blobs[:1]}),
        ("have", "two_orders", {"orders": hexes("order", 2, 32)[::-1]}),
        ("have", "256_orders", {"orders": hexes("order", 256, 32)}),
        ("put", "a_scope", put_body()),
        ("put", "a_scope_with_limits", put_body(max_file=2**31, keep_days=365, links=[links[2]])),
        ("lock", "one_link", {"links": [links[1]]}),
        ("lock", "links_and_a_roster", {"links": links, "roster": sample_roster()}),
        ("lock", "a_roster_alone", {"links": [], "roster": sample_roster()}),
        ("lock", "a_link_of_a_later_version", {"links": [later]}),
        ("lock", "256_links", {"links": [{"n": i} for i in range(256)]}),
        ("orders", "one_letter", {"orders": letters[:1]}),
        ("orders", "every_kind", {"orders": letters}),
    ]
    out = [{"route": r, "name": n, "wire": canon(b)} for r, n, b in rows]
    # Letters that do not read stand between two that do.
    mixed = [letters[0], 5, dict(letters[3], ln="8"), dict(letters[3], kind="Min"), letters[3]]
    out.append({"route": "orders", "name": "bad_letters_among_good_ones", "wire": canon({"orders": mixed}),
                "reads": [True, False, False, False, True]})
    answers = [
        ("made", "a_proof", {"created": created, "proof": NODE.sign(proof_bytes(SERVER, ANNA.peer, created)).hex()}, None),
        ("mark", "the_lock_s_answer", {"ln": 8, "link": "ab" * 8, "orders": "cd" * 8}, None),
        ("have_blobs", "every_word", {"blobs": [{"is": "here"}, {"is": "uploading", "have": 5, "size": 9},
                                                {"is": "evicted"}, {"is": "deleted"}, {"is": "removed"}, {"is": "unknown"}]},
         ["here", "uploading", "evicted", "deleted", "removed", "unknown"]),
        ("have_orders", "every_word", {"orders": [{"is": "here"}, {"is": "older"}, {"is": "unknown"}]}, ["here", "older", "unknown"]),
        ("said", "every_word", {"orders": [{"is": "taken"}, {"is": "known"}, {"is": "refused", "error": "old_lock"},
                                           {"is": "refused", "error": "unknown_kind"}]},
         ["taken", "known", "old_lock", "unknown_kind"]),
        ("page", "two_letters_and_more", {"orders": letters[:2], "next": cursor(9, order_cases()[1]["id"]), "more": True}, None),
        ("page", "the_last", {"orders": letters[:1], "next": cursor(MAX_INT, order_cases()[0]["id"]), "more": False}, None),
        ("page", "nothing_new", {"orders": [], "next": ASKED_AFTER, "more": False}, None),
        ("freed", "a_scope_taken_away", {"bytes": 42 * 2**30, "files": 1200}, None),
        ("freed", "nothing_to_clear", {"bytes": 0, "files": 0}, None),
        ("freed", "the_largest", {"bytes": MAX_INT, "files": MAX_INT}, None),
        ("marked", "done", {"is": "deleted"}, None),
    ]
    out += [{"route": r, "name": n, "wire": canon(b), "says": says} for r, n, b, says in answers]
    # Answers of a later version: read, but no writer here makes them.
    later_answers = [
        ("made", {"created": created, "proof": answers[0][2]["proof"], "until": 5}, None),
        ("mark", {"ln": 8, "link": "ab" * 8, "orders": "cd" * 8, "roster": "x"}, None),
        ("have_blobs", {"blobs": [{"is": "here", "by": "x"}, {"is": "moved", "to": "y"}], "z": 1}, ["here", "unclear"]),
        ("have_orders", {"orders": [{"is": "here", "by": "x"}, {"is": "parked"}], "z": 1}, ["here", "unknown"]),
        ("said", {"orders": [{"is": "parked"}, {"is": "refused", "error": "too_hot"}, {"is": "refused"},
                             {"is": "gone"}, {"is": "refused", "error": "busy"}], "z": 1}, ["refused"] * 5),
        ("page", {"orders": letters[:1], "next": cursor(8, order_cases()[0]["id"]), "more": False, "z": 1}, None),
        ("freed", {"bytes": 5, "files": 1, "left": 7}, None),
        ("marked", {"is": "deleted", "at": 5}, None),
    ]
    out += [{"route": r, "name": "of_a_later_version", "wire": canon(b), "says": says, "later": True}
            for r, b, says in later_answers]
    return out


def bad_route_bodies():
    """A page is asked for with ASKED_AFTER, everything with the sizes of its good case where `asked` is not given."""
    out = []

    def bad(route, name, body, why="malformed", **more):
        out.append(dict({"route": route, "name": name, "why": why, "wire": body if isinstance(body, str) else canon(body)}, **more))

    ids, slots = hexes("blob", 257, 32), hexes("slot", 2, 16)
    one = {"id": ids[0], "slot": slots[0]}
    bad("have", "neither", {})
    bad("have", "both", {"blobs": [one], "orders": [ids[0]]})
    bad("have", "no_blobs", {"blobs": []})
    bad("have", "no_orders", {"orders": []})
    bad("have", "257_orders", {"orders": ids})
    bad("have", "257_blobs", {"blobs": [one] * 257})
    bad("have", "a_blob_without_a_slot", {"blobs": [{"id": ids[0]}]})
    bad("have", "a_blob_without_an_id", {"blobs": [{"slot": slots[0]}]})
    bad("have", "a_blob_with_more", {"blobs": [dict(one, who=WHO)]})
    bad("have", "a_short_id", {"blobs": [dict(one, id=ids[0][:-2])]})
    bad("have", "an_id_in_capitals", {"blobs": [dict(one, id="AB" * 32)]})
    bad("have", "a_long_slot", {"blobs": [dict(one, slot=slots[0] + "00")]})
    bad("have", "a_short_order", {"orders": [ids[0][:-2]]})
    bad("have", "an_order_as_a_number", {"orders": [5]})
    bad("have", "a_blob_as_text", {"blobs": [ids[0]]})
    bad("have", "orders_as_text", {"orders": ids[0]})
    bad("have", "an_unknown_field", {"orders": [ids[0]], "since": 1})
    bad("have", "two_lists", '{"orders":["%s"],"orders":["%s"]}' % (ids[0], ids[1]))
    bad("have", "over_64_kib", {"orders": [ids[0]]}, "too_large", spaces=64 * 1024)

    for field in put_body():
        bad("put", f"no_{field}", put_body(**{field: None}))
    bad("put", "another_server", put_body(server=LEGACY))
    bad("put", "a_meeting", put_body(server="conf:" + SERVER))
    bad("put", "an_owner_that_is_nobody", put_body(owner="nobody"))
    bad("put", "an_owner_of_5000_letters", put_body(owner="2" * 5_000))
    bad("put", "an_owner_with_a_zero", put_body(owner="0" + STAFF.peer[1:]))
    bad("put", "no_links_in_it", put_body(links=[]))
    bad("put", "257_links", put_body(links=[{}] * 257))
    bad("put", "a_link_as_text", put_body(links=["x"]))
    bad("put", "a_link_over_1_kib", put_body(links=[{"z": "z" * 1017}]), "too_large")
    bad("put", "a_link_nine_deep", put_body(links=[{"a": [[[[[[[[1]]]]]]]]}]))
    bad("put", "a_roster_as_a_list", put_body(roster=[]))
    bad("put", "no_space", put_body(bytes=0))
    bad("put", "space_past_2_53", put_body(bytes=MAX_INT + 1))
    bad("put", "a_fraction_of_days", put_body(keep_days=1.5))
    bad("put", "an_unknown_field", put_body(name="Anna's box"))
    bad("put", "over_513_kib", put_body(), "too_large", spaces=513 * 1024)

    link = link_cases()[1]["link"]
    bad("lock", "nothing", {"links": []})
    bad("lock", "a_roster_without_links_field", {"roster": sample_roster()})
    bad("lock", "257_links", {"links": [{}] * 257})
    bad("lock", "a_link_as_a_list", {"links": [[1]]})
    bad("lock", "a_link_over_1_kib", {"links": [{"z": "z" * 1017}]}, "too_large")
    bad("lock", "two_numbers_in_a_link", canon({"links": [link]}).replace('"n":8', '"n":8,"n":9'))
    bad("lock", "a_null_roster", {"links": [link], "roster": None})
    bad("lock", "a_roster_nine_deep", {"links": [link], "roster": {"a": [[[[[[[[1]]]]]]]]}})
    bad("lock", "a_roster_as_text", {"links": [link], "roster": "x"})
    bad("lock", "an_unknown_field", {"links": [link], "server": SERVER})
    bad("lock", "over_320_kib", {"links": [link]}, "too_large", spaces=320 * 1024)

    letter = order_wires()[3]
    bad("orders", "no_letters", {"orders": []})
    bad("orders", "no_field", {})
    bad("orders", "65_letters", {"orders": [{}] * 65})
    bad("orders", "a_letter_alone", {"orders": letter})
    bad("orders", "an_unknown_field", {"orders": [letter], "links": []})
    bad("orders", "a_fraction_in_a_letter", canon({"orders": [letter]}).replace('"at":0', '"at":0.0'))
    bad("orders", "a_letter_nine_deep", {"orders": [letter, dict(letter, body={"a": [[[[[[[1]]]]]]]})]})
    bad("orders", "16385_values", {"orders": [{"a": [0] * 16_381}]}, "too_large")
    bad("orders", "over_128_kib", {"orders": [letter]}, "too_large", spaces=128 * 1024)

    created, good = NOW - 40 * DAY, NODE.sign(proof_bytes(SERVER, ANNA.peer, NOW - 40 * DAY)).hex()
    bad("made", "no_proof", {"created": created})
    bad("made", "no_date", {"proof": good})
    bad("made", "of_1970", {"created": 0, "proof": NODE.sign(proof_bytes(SERVER, ANNA.peer, 0)).hex()})
    bad("made", "a_short_proof", {"created": created, "proof": good[:-2]})
    bad("made", "another_date", {"created": created + 1, "proof": good}, "not_signed")
    bad("made", "another_box", {"created": created, "proof": STAFF.sign(proof_bytes(SERVER, ANNA.peer, created)).hex()}, "not_signed")
    bad("made", "another_server", {"created": created, "proof": NODE.sign(proof_bytes(LEGACY, ANNA.peer, created)).hex()}, "not_signed")
    bad("made", "another_person", {"created": created, "proof": NODE.sign(proof_bytes(SERVER, STAFF.peer, created)).hex()}, "not_signed")
    bad("made", "over_4_kib", {"created": created, "proof": good}, "too_large", spaces=4096)

    m = {"ln": 8, "link": "ab" * 8, "orders": "cd" * 8}
    for field in m:
        bad("mark", f"no_{field}", {k: v for k, v in m.items() if k != field})
    bad("mark", "a_number_as_text", dict(m, ln="8"))
    bad("mark", "over_4_kib", m, "too_large", spaces=4096)

    here = {"is": "here"}
    bad("have_blobs", "one_short", {"blobs": [here]}, asked=2)
    bad("have_blobs", "one_over", {"blobs": [here] * 3}, asked=2)
    bad("have_blobs", "about_orders", {"orders": [here]}, asked=1)
    bad("have_blobs", "without_a_word", {"blobs": [{}]}, asked=1)
    bad("have_blobs", "a_word_alone", {"blobs": ["here"]}, asked=1)
    bad("have_blobs", "uploading_without_progress", {"blobs": [{"is": "uploading"}]}, asked=1)
    bad("have_blobs", "uploading_nothing", {"blobs": [{"is": "uploading", "have": 0, "size": 0}]}, asked=1)
    bad("have_blobs", "uploading_more_than_all", {"blobs": [{"is": "uploading", "have": 2, "size": 1}]}, asked=1)
    bad("have_blobs", "over_64_kib", {"blobs": [here]}, "too_large", asked=1, spaces=64 * 1024)
    bad("have_orders", "one_short", {"orders": [here]}, asked=2)
    bad("have_orders", "about_blobs", {"blobs": [here]}, asked=1)
    bad("have_orders", "a_word_alone", {"orders": ["here"]}, asked=1)
    bad("said", "one_short", {"orders": [{"is": "taken"}]}, asked=2)
    bad("said", "one_over", {"orders": [{"is": "taken"}] * 2}, asked=1)
    bad("said", "without_a_word", {"orders": [{"error": "old_lock"}]}, asked=1)
    bad("said", "over_64_kib", {"orders": [{"is": "taken"}]}, "too_large", asked=1, spaces=64 * 1024)

    page = {"orders": [letter], "next": cursor(8, order_cases()[3]["id"]), "more": False}
    for field in page:
        bad("page", f"no_{field}", {k: v for k, v in page.items() if k != field})
    bad("page", "it_leads_back", dict(page, next=cursor(6, "cd" * 32)))
    bad("page", "it_starts_again", dict(page, next="0"))
    bad("page", "it_leads_nowhere", dict(page, next=ASKED_AFTER, more=True))
    bad("page", "it_stays_at_the_number", dict(page, next=cursor(7, "cd" * 32)))
    bad("page", "empty_and_more", {"orders": [], "next": ASKED_AFTER, "more": True})
    bad("page", "empty_and_further", {"orders": [], "next": cursor(8, "ab" * 32), "more": False})
    bad("page", "1025_letters", dict(page, orders=[0] * 1025))
    bad("page", "empty_and_another_letter", {"orders": [], "next": cursor(7, "cd" * 32), "more": False})
    bad("page", "a_next_past_2_53", dict(page, next=cursor(MAX_INT + 1, "ab" * 32)))
    bad("page", "a_next_as_a_number", dict(page, next=8))
    bad("page", "a_next_without_its_letter", dict(page, next="8"))
    bad("page", "over_1_mib", page, "too_large", spaces=1024 * 1024)

    for field in ("bytes", "files"):
        bad("freed", f"no_{field}", {k: v for k, v in {"bytes": 5, "files": 1}.items() if k != field})
    bad("freed", "bytes_as_text", {"bytes": "5", "files": 1})
    bad("freed", "a_negative", {"bytes": -5, "files": 1})
    bad("freed", "over_4_kib", {"bytes": 5, "files": 1}, "too_large", spaces=4096)
    # Only the one word is a success; the file may be served still.
    bad("marked", "without_a_word", {})
    for word in ("here", "marked", "Deleted", ""):
        bad("marked", f"the_word_{word or 'nothing'}", {"is": word})
    bad("marked", "a_flag", {"is": True})
    bad("marked", "over_4_kib", {"is": "deleted"}, "too_large", spaces=4096)
    return out


def refusals():
    """Status and word. The first rows are the design's (2.2, 2.4, 5.2, 6, 9), the rest phase 1's or named here."""
    return [
        (409, "unknown_lock"), (409, "old_lock"), (401, "pass_expired"), (403, "pass_ended"), (403, "device_ended"),
        (400, "unknown_kind"), (507, "marks_full"), (507, "backup_full"),
        (400, "body"), (413, "too_large"), (400, "body_hash"), (400, "bad_pass"), (403, "wrong_class"), (403, "wrong_scope"),
        (401, "bad_signature"), (401, "time"), (403, "pass_time"), (409, "lock_ahead"), (400, "date_ahead"), (429, "daily_orders"),
        (409, "unknown_cursor"), (400, "bad_links"), (400, "bad_roster"), (403, "no_phrase"), (403, "recovery_key"),
        (507, "no_room"), (413, "over_quota"), (413, "file_limit"), (429, "daily_bytes"), (429, "daily_writes"),
        (429, "too_many_uploads"), (429, "uploads_pending"), (429, "slow_down"), (429, "too_many_refused"),
    ]


def refusal_doc():
    def e(code):
        return canon({"error": code})

    return {
        "plain": [{"status": s, "code": c, "body": e(c)} for s, c in refusals()],
        "busy": [{"header": h, "retry_s": r} for h, r in [
            ("5", 5), ("300", 300), ("301", 300), ("4000000000", 300), ("0", 1), (None, 10), ("", 10), ("-5", 10), ("+5", 10),
            ("5.5", 10), (" 5", 10), ("99999999999999999999", 10), ("Fri, 01 Jan 2027 00:00:00 GMT", 10)]],
        # Refused, and neither a success nor "not here" nor "gone".
        "other": [{"status": s, "body": b} for s, b in [
            (410, e("sold")), (410, canon({"error": ["gone"]})), (410, ""), (410, e("not_found")),
            (404, "<html>no such page</html>"), (404, ""), (404, e("no_such_scope")), (404, e("uploading")),
            (404, canon({"error": "gone", "why": "evicted"})), (403, e("pass_expired")), (500, e("unknown_lock")),
            (503, "<html>bad gateway</html>"), (503, ""), (429, e("busy")), (403, e("a_later_word")), (403, canon({"error": 5})),
            (403, canon(["pass_ended"])), (301, e("pass_ended")), (100, e("not_found")), (0, ""), (451, "{}"),
            (404, '{"error":"not_found"' + " " * 4096 + "}"), (403, '{"error":"pass_ended"' + " " * 4096 + "}")]],
        "more_said": [{"status": 409, "body": canon({"error": "unknown_lock", "ln": 9}), "code": "unknown_lock"}],
        "no_refusal": [{"status": s, "body": e("not_found")} for s in (200, 201, 204, 299)],
    }


def upload_queries():
    """Whose an upload is, in the one spelling there is: `s`, `slot`, `size`, `k`, in this order. `sized` = a multipart start,
    the only request that says a size."""
    h, slot = SCOPE[7:], slot_of(SCOPE, "m1" + "0a" * 28).hex()
    place, big = f"s={h}&slot={slot}", MAX_INT
    good = [
        {"query": "", "to": "own"}, {"query": "k=1", "to": "backup"}, {"query": place, "to": "server"},
        {"query": "size=16", "to": "own", "size": 16}, {"query": f"size={big}", "to": "own", "size": big},
        {"query": "size=16&k=1", "to": "backup", "size": 16}, {"query": f"{place}&size=1048592", "to": "server", "size": 1048592},
    ]
    either = ["k=1&size=16", "k=0", "k=", "k", "k=1&k=1", "k=01", "&k=1", "k=1&", "?k=1", "K=1", f"s={h}", f"slot={slot}", f"slot={slot}&s={h}",
              f"{place}&k=1", f"{place}&size=16&k=1", f"{place}&slot={slot}", f"s={h}&{place}", f"s={SCOPE}&slot={slot}", f"s={h.upper()}&slot={slot}",
              f"s={h[:-1]}&slot={slot}", f"s={h}0&slot={slot}", f"s={h}&slot={slot[:-2]}", f"s={h}&slot={slot}00", f"s={h}&slot={slot.upper()}",
              f"{place}&", f"{place}&x=1", f"x=1&{place}", f"s={h}&&slot={slot}", f"s={h};slot={slot}", f"s=%{h}&slot={slot}", "x=1", "&", "=", "s=&slot="]
    return {
        "uploads": [dict({"scope": SCOPE, "slot": slot} if g["to"] == "server" else {}, sized="size" in g, **g) for g in good],
        # Read with and without a size, and never taken.
        "bad_uploads": either + ["size=", "size", "size=016", "size=+16", "size=-16", "size= 16", "size=16 ", "size=0x10", "size=1.6", "size=1e3",
                                 f"size={big + 1}", "size=99999999999999999999", "size=16&size=16", "size=16&", f"size=16&{place}", "size=16&k=0",
                                 "size=16&k=1&x=1", f"s={h}&size=16&slot={slot}"],
        "mark": {"query": place, "scope": SCOPE, "slot": slot},
        "bad_marks": ["", "k=1", "size=16", f"{place}&size=16"] + [q for q in either if q != "k=1&size=16"],
    }


def queries():
    c, i = CHALLENGE.hex(), "9f" * 8
    return {
        **upload_queries(),
        "challenge": [{"query": "c=" + c, "c": c}],
        "bad_challenges": ["", c, "c=", "c=" + c[:-1], "c=" + c + "0", "c=" + "AB" * 16, "c=" + c + "&x=1", "C=" + c, "?c=" + c],
        "after": [{"query": "after=0", "number": 0, "id": "00" * 8}]
        + [{"query": f"after={n}.{i}", "number": n, "id": i} for n in (1, 7, MAX_INT)],
        "bad_afters": ["", "after", "after=", "after=7", "after=7.", f"after=.{i}", f"after=0.{i}", f"after=0.{'00' * 8}", "after=00",
                       f"after=07.{i}", f"after=+7.{i}", f"after=-7.{i}", f"after= 7.{i}", f"after=7.{i} ", f"after={MAX_INT + 1}.{i}",
                       f"after=99999999999999999999.{i}", f"after=7.{i}&x=1", f"7.{i}", f"after=0x7.{i}", f"after=7.{i[:-1]}",
                       f"after=7.{i}0", f"after=7.{'AB' * 8}", f"after=7.{i}.{i}"],
        "drop": [{"query": f"created={n}", "created": n} for n in (1, NOW, MAX_INT)],
        "bad_drops": ["", "created", "created=", "created=0", "created=01", "created=+1", "created=-1", "created= 1", "created=1 ", "created=1.0",
                      "created=0x1", f"created={MAX_INT + 1}", "created=99999999999999999999", "created=1&x=1", "x=1&created=1", "created=1&created=1",
                      "created=1&", "&created=1", "?created=1", "Created=1", "1"],
    }


def main():
    passes = pass_cases()
    statements = statement_cases()
    doc = {
        "format": "server storage boxes, sn-design DESIGN.md rev. 3",
        "generator": "tests/pool_kat.py, independent of node/pool_wire.rs",
        "now": NOW,
        "seeds": {n: k.seed.hex() for n, k in [("master", MASTER), ("device", DEVICE), ("change", CHANGE), ("staff", STAFF),
                                               ("staff_dev", STAFF_DEV), ("node", NODE), ("anna", ANNA), ("anna_dev", ANNA_DEV)]},
        "server": SERVER,
        "scope": SCOPE,
        "scopes": [{"server": s, "scope": scope_of(s)} for s in (SERVER, LEGACY)],
        "bad_servers": ["", "conf:" + SERVER, SERVER.upper(), SERVER[:-1], SERVER + "0", SERVER + "#general", "a" * 36,
                        "g" * 40],
        "whos": [{"server": s, "master": m, "who": who_of(s, m)} for s in (SERVER, LEGACY) for m in (ANNA.peer, MASTER.peer)],
        "slots": [{"post": p, "slot": slot_of(SCOPE, p).hex()} for p in ("m1" + "0a" * 28, "0b7e6a52-51ab-4c3f-9d0e-8b9e2b1f7a10", "ä" * 64)],
        "bad_posts": ["", "a" * 129],
        "change_key": {"text": CHANGE.text, "key": CHANGE.pub.hex(),
                       "bad": ["", CHANGE.text[:-1], CHANGE.text + "=", base64.b64encode(CHANGE.pub).decode(),
                               base64.b64encode(b"\x08\x02\x12\x20" + CHANGE.pub).decode()]},
        "passes": passes,
        "request": request_case(passes[0]),
        "bad_passes": bad_passes(),
        "orders": order_cases(),
        "bad_orders": bad_orders(),
        "statements": statements,
        "bad_statements": bad_statements(),
        "statements_mark": mark(b"hollow-snodes1", [bytes.fromhex(s["id"]) for s in statements]),
        "proof": {"by": ANNA.peer, "created": NOW - 40 * DAY,
                  "bytes": proof_bytes(SERVER, ANNA.peer, NOW - 40 * DAY).hex(),
                  "sig": NODE.sign(proof_bytes(SERVER, ANNA.peer, NOW - 40 * DAY)).hex()},
        "links": link_cases(),
        "headers": headers(),
        "placement": placement(),
        "answers": answers(),
        "bad_answers": bad_answers(),
        "state_question": {"challenge": CHALLENGE.hex(), "bytes": state_bytes(NODE.pub, CHALLENGE, canon(state_body())).hex()},
        "states": state_cases(),
        "bad_states": bad_states(),
        "bodies": route_bodies(),
        "bad_bodies": bad_route_bodies(),
        "other_spellings": other_spellings(),
        "wrong_signatures": wrong_signatures(),
        "judged_passes": judged_passes(),
        "json": json_texts(),
        "refusals": refusal_doc(),
        "queries": queries(),
    }
    json.dump(doc, sys.stdout, indent=1, ensure_ascii=False)
    sys.stdout.write("\n")


# ---------------------------------------------------------------- what Rust wrote

def check(path):
    doc = json.load(open(path, encoding="utf-8"))
    n = 0

    def same(what, ours, theirs):
        nonlocal n
        n += 1
        if ours != theirs:
            sys.exit(f"{what} differs:\n ours  {ours}\n Rust  {theirs}")

    for r in doc["runs"]:
        k = {name: Key(bytes.fromhex(s)) for name, s in r["seeds"].items()}
        server, scope = r["server"], scope_of(r["server"])
        same("scope", scope, r["scope"])
        same("who", who_of(server, k["person"].peer), r["who"])
        same("slot", slot_of(scope, r["post"]).hex(), r["slot"])
        i = r["pass"]
        _, _, wire = make_pass(k["change"], scope, r["who"], k["device"].peer, i["since"], i["iat"], i["exp"], i["ln"])
        same("pass", b64u(canon(wire)), i["wire"])
        for o in r["orders"]:
            _, _, wire = make_order(scope, k["change"], k["device"], k["person"] if o["o"] else None, o["ln"], o["kind"],
                                    o["at"], json.loads(o["body"]))
            same("order", canon(wire), o["wire"])
            same("order id", order_id(scope, o["kind"], o["at"], o["o"], o["body"]).hex(), o["id"])
        for s in r["statements"]:
            text, raw, wire = make_statement(server, k["node"].pub, k["person"], k["device"], s["kind"], s["at"],
                                             json.loads(s["body"]))
            same("statement", canon(wire), s["wire"])
            same("statement id", statement_id(raw).hex(), s["id"])
            if s["kind"] == "node":
                b = json.loads(s["body"])
                same("proof", k["node"].sign(proof_bytes(server, k["person"].peer, b["created"])).hex(), b["proof"])
        same("orders mark", orders_mark([(bytes.fromhex(o["id"]), o["at"]) for o in r["orders"]], r["now"]), r["orders_mark"])
        same("statements mark", mark(b"hollow-snodes1", [bytes.fromhex(s["id"]) for s in r["statements"]]), r["statements_mark"])
        same("link", link_hash(r["link"]).hex(), r["link_hash"])
        boxes = [(b["id"], tickets(b["quota"], b["young"])) for b in r["boxes"]]
        same("tickets", [t for _, t in boxes], [b["tickets"] for b in r["boxes"]])
        same("place order", place_order(bytes.fromhex(r["blob"]), boxes), r["order"])
        t = r["routes"]
        st = t["state"]
        body = {f: st[f] for f in ("now", "ln", "link", "orders", "quota", "used", "deleted", "accepting")}
        body.update(scope=scope, owner=r["who"], created=t["created"], max_file=t["max_file"], keep_days=t["keep_days"], **({"inside": st["inside"]} if st["inside"] else {}))
        same("state", canon(body), st["body"])
        same("state signature", k["node"].sign(state_bytes(k["node"].pub, bytes.fromhex(st["c"]), st["body"])).hex(), st["sig"])
        same("have blobs", canon({"blobs": [{"id": i, "slot": s} for i, s in t["blobs"]]}), t["have_blobs"])
        same("have orders", canon({"orders": [o["id"] for o in r["orders"]]}), t["have_orders"])
        proof = k["node"].sign(proof_bytes(server, k["person"].peer, t["created"])).hex()
        same("made", canon({"created": t["created"], "proof": proof}), t["made"])
        same("put", canon({"server": server, "owner": k["person"].peer, "links": [r["link"]], "roster": t["roster"],
                           "bytes": t["bytes"], "max_file": t["max_file"], "keep_days": t["keep_days"]}), t["put"])
        same("lock", canon({"links": [r["link"]], "roster": t["roster"]}), t["lock"])
        letters = [json.loads(o["wire"]) for o in r["orders"]]
        same("post orders", canon({"orders": letters}), t["post"])
        same("page", canon({"orders": letters, "next": cursor(t["next"], r["orders"][-1]["id"]), "more": False}), t["page"])
        place = f"s={scope[7:]}&slot={r['slot']}"
        same("queries", [f"size={t['bytes']}", f"size={t['bytes']}&k=1", f"{place}&size={t['bytes']}", place, f"created={t['created']}"], t["queries"])
        same("freed", canon({"bytes": st["used"], "files": t["keep_days"]}), t["freed"])
    if n < 100:
        sys.exit(f"only {n} comparisons, the file is too thin")
    print(f"{n} comparisons, all equal")


if __name__ == "__main__":
    if len(sys.argv) == 3 and sys.argv[1] == "check":
        check(sys.argv[2])
    else:
        main()
