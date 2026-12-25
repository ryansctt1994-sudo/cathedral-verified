"""Tests for the CANDIDATE chronicle_hardened.py. Explicit checks, non-zero exit on failure.

No ``assert`` is used, so ``python -O`` runs the same checks (COUNTEREXAMPLES §7, C7).
Usage: python3 test_chronicle_hardened.py [module_dir]  (default: this directory)
"""

import copy
import importlib
import json
import os
import sys
import tempfile
from typing import Any

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, sys.argv[1] if len(sys.argv) > 1 else HERE)
ch = importlib.import_module("chronicle_hardened")
ed = importlib.import_module("cryptography.hazmat.primitives.asymmetric.ed25519")

RESULTS = {"pass": 0, "fail": 0}


def check(cond: bool, name: str) -> None:
    if cond:
        RESULTS["pass"] += 1
        print(f"  PASS: {name}")
    else:
        RESULTS["fail"] += 1
        print(f"  FAIL: {name}")


KEY = ed.Ed25519PrivateKey.from_private_bytes(b"\x21" * 32)
ATTACKER = ed.Ed25519PrivateKey.from_private_bytes(b"\x66" * 32)
PINNED = {"witness:1": ch.public_key_bytes(KEY)}


def build(n: int, ts0: float = 1000.0, start: int = 0) -> Any:
    c = ch.Chronicle()
    for i in range(start, start + n):
        c.append({"op": i}, timestamp=ts0 + i)
    return c


def grow(c: Any, upto: int, ts0: float = 1000.0) -> None:
    for i in range(len(c.entries), upto):
        c.append({"op": i}, timestamp=ts0 + i)


def anchor(c: Any, seq: int, key=KEY, key_id: str = "witness:1") -> dict:
    return ch.make_anchor(c, seq=seq, key=key, key_id=key_id)


print("[H1] honest chain verifies; verify() reports consistency, not completeness")
c = build(10)
ok, msg = c.verify()
check(ok and "internally consistent" in msg, f"honest 10-entry chain ({msg})")

print("[H2] truncation: verify() alone still accepts it; expected_count rejects it (C1)")
t = copy.deepcopy(c)
t.entries = t.entries[:6]
check(t.verify()[0], "verify() alone accepts truncation (documented limit, not a claim)")
check(not t.verify(expected_count=10)[0], "verify(expected_count=10) rejects 6 entries")
check(not t.verify(expected_head=c.head())[0], "verify(expected_head) rejects truncation")

print("[H3] anchor below truncation point rejects (C2)")
a10 = anchor(c, 1)
ok, msg = ch.verify_against_anchor(t, a10, PINNED)
check(not ok and "truncation" in msg, f"truncated 10->6 vs anchor@10 ({msg})")

print("[H4] honest growth after an anchor is accepted (C4 liveness)")
g = build(6)
a6 = anchor(g, 1)
grow(g, 10)
ok, msg = ch.verify_against_anchor(g, a6, PINNED)
check(ok, f"6->10 growth vs anchor@6 ({msg})")

print("[H5] rewrite of the anchored prefix is rejected even when the chain re-links")
r = build(10)
r.entries = r.entries[:3]
r.append({"op": "EVIL"}, timestamp=1003.0)
grow(r, 10)
ok, msg = ch.verify_against_anchor(r, a6, PINNED)
check(r.verify()[0] and not ok, f"recomputed fork vs anchor@6 ({msg})")

print("[H6] witness rejects rollback to an older anchor (C3)")
w = ch.Witness(PINNED)
c6 = build(6)
check(w.advance(c6, anchor(c6, 1))[0], "witness accepts anchor seq=1 @6")
grow(c6, 10)
check(w.advance(c6, anchor(c6, 2))[0], "witness accepts anchor seq=2 @10")
rolled = copy.deepcopy(c6)
rolled.entries = rolled.entries[:6]
ok_old, _ = ch.verify_against_anchor(rolled, a6, PINNED)
ok, msg = w.check_current(rolled)
check(ok_old and not ok, f"rolled-back chain matches old anchor but not the witness ({msg})")
check(not w.advance(rolled, anchor(rolled, 1))[0], "replayed seq=1 anchor refused")
check(not w.advance(rolled, anchor(rolled, 3))[0],
      "fresh signed anchor for the shorter chain refused (count backwards)")

print("[H7] fork / equivocation at equal length is refused by the witness (C5)")
w2 = ch.Witness(PINNED)
f1 = build(5)
f2 = build(4)
f2.append({"op": "EVIL"}, timestamp=1004.0)
check(f1.verify()[0] and f2.verify()[0], "both forks are internally consistent")
check(w2.advance(f1, anchor(f1, 1))[0], "witness accepts fork 1")
ok, msg = w2.advance(f2, anchor(f2, 2))
check(not ok, f"witness refuses fork 2 signed later ({msg})")

print("[H8] signatures: forged, unpinned key, tampered field")
bad = dict(a6)
bad["sig"] = "00" * 64
check(not ch.verify_against_anchor(g, bad, PINNED)[0], "all-zero signature rejected")
atk = anchor(build(6), 1, key=ATTACKER, key_id="attacker:1")
check(not ch.verify_against_anchor(build(6), atk, PINNED)[0], "unpinned key rejected")
atk2 = anchor(build(6), 1, key=ATTACKER)
check(not ch.verify_against_anchor(build(6), atk2, PINNED)[0],
      "attacker key under the pinned key_id rejected")
tam = dict(a6)
tam["count"] = 5
check(not ch.verify_against_anchor(g, tam, PINNED)[0], "edited count breaks the signature")
nosig = {k: v for k, v in a6.items() if k != "sig"}
check(not ch.verify_against_anchor(g, nosig, PINNED)[0], "missing signature rejected")

print("[H9] malformed anchors fail closed")
MUTATIONS: list[tuple[str, dict[str, Any]]] = [
    ("float count", {"count": 6.0}), ("bool seq", {"seq": True}),
    ("uppercase head", {"head": a6["head"].upper()}),
    ("version 1", {"v": 1}), ("extra field", {"note": "x"})]
for label, mut in MUTATIONS:
    m = dict(a6)
    m.update(mut)
    ok, msg = ch.verify_against_anchor(g, m, PINNED)
    check(not ok, f"{label} rejected ({msg})")
check(not ch.verify_against_anchor(g, ["not", "a", "dict"], PINNED)[0],  # type: ignore[arg-type]
      "non-object anchor rejected")
check(not ch.Witness(PINNED).check_current(g)[0], "empty witness fails closed")

print("[H10] Merkle v2 has no duplicate-last ambiguity (C6)")
c3 = build(3)
d = copy.deepcopy(c3)
d.entries.append(copy.deepcopy(d.entries[-1]))
check(c3.merkle_root() == d.merkle_root(), "v1 root is ambiguous (kept for comparison)")
check(ch.merkle_root_v2([e.hash for e in c3.entries])
      != ch.merkle_root_v2([e.hash for e in d.entries]), "v2 root distinguishes them")
lone = ch.merkle_root_v2([c3.entries[0].hash])
check(lone != c3.entries[0].hash, "single-leaf v2 root is domain-separated from the leaf")

print("[H11] anchor canonical bytes: fixed vector (RFC 8785 for this domain)")
vec = {"v": 2, "count": 3, "head": "a" * 64, "merkle_root": "b" * 64, "seq": 7,
       "key_id": "witness:1"}
want = (b"cathedral.chronicle.anchor.v2\x00"
        b'{"count":3,"head":"' + b"a" * 64 + b'","key_id":"witness:1","merkle_root":"'
        + b"b" * 64 + b'","seq":7,"v":2}')
check(ch.anchor_signing_bytes(vec) == want, "signing bytes equal the hand-written vector")
try:
    rfc8785 = importlib.import_module("rfc8785")
    check(ch.anchor_signing_bytes(vec)[len(ch.ANCHOR_DOMAIN):] == rfc8785.dumps(vec),
          "signing bytes equal rfc8785.dumps")
except ModuleNotFoundError:
    print("  SKIP: rfc8785 package not installed (hand vector above still checked)")

print("[H12] compatibility: entry hashes equal the canonical module's")
canon_dir = os.path.join(HERE, "..", "chronicle")
spec = importlib.util.spec_from_file_location("chronicle_canonical",  # type: ignore[attr-defined]
                                              os.path.join(canon_dir, "chronicle.py"))
canon = importlib.util.module_from_spec(spec)  # type: ignore[attr-defined]
sys.modules["chronicle_canonical"] = canon
spec.loader.exec_module(canon)
cc = canon.Chronicle()
for i in range(5):
    cc.append({"op": i}, timestamp=1000.0 + i)
check([e.hash for e in cc.entries] == [e.hash for e in build(5).entries],
      "same entries -> same hashes as canonical chronicle.py")

print("[H13] persistence: round trip, file tamper, corrupt line")
with tempfile.TemporaryDirectory() as tmp:
    path = os.path.join(tmp, "c.jsonl")
    p = ch.Chronicle(path)
    for i in range(5):
        p.append({"op": i}, timestamp=1000.0 + i)
    check(ch.Chronicle(path).head() == p.head(), "reloaded head matches")
    with open(path) as fh:
        lines = fh.read().splitlines()
    rec = json.loads(lines[2])
    rec["payload"]["op"] = 777
    lines[2] = json.dumps(rec)
    with open(path, "w") as fh:
        fh.write("\n".join(lines) + "\n")
    check(not ch.Chronicle(path).verify()[0], "file-level tamper detected")
    with open(path, "a") as fh:
        fh.write('{"index": 5, "trunc')
    try:
        ch.Chronicle(path)
        check(False, "corrupt trailing line raises ChronicleError")
    except ch.ChronicleError:
        check(True, "corrupt trailing line raises ChronicleError")

print("[H14] refuses to anchor an inconsistent chain")
bad_chain = build(4)
bad_chain.entries[1].payload["op"] = 99
try:
    anchor(bad_chain, 1)
    check(False, "make_anchor on tampered chain raises")
except ch.ChronicleError:
    check(True, "make_anchor on tampered chain raises")

print(f"\nPASSED: {RESULTS['pass']}  FAILED: {RESULTS['fail']}  optimize={sys.flags.optimize}")
if RESULTS["fail"] or RESULTS["pass"] == 0:
    print("VERDICT: FAILURES")
    sys.exit(1)
print("VERDICT: all candidate checks passed (E2-scoped; not a proof)")
sys.exit(0)
