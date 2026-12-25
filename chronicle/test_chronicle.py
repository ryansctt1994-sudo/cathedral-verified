"""Adversarial test suite for chronicle.py — tries to BREAK tamper-evidence."""
import copy, json, os, tempfile
from chronicle import Chronicle, compute_hash, GENESIS_PREV

P, F = 0, 0
def check(cond, name):
    global P, F
    if cond: P += 1; print(f"  PASS: {name}")
    else:    F += 1; print(f"  FAIL: {name}")

def fresh(n=5):
    c = Chronicle()
    for i in range(n):
        c.append({"event": f"action_{i}", "actor": "L0:Steward", "value": i})
    return c

print("[T1] Honest chain verifies")
c = fresh()
ok, msg = c.verify(); check(ok, f"clean 5-entry chain valid ({msg})")

print("[T2] Tamper a payload field -> detected")
c = fresh(); c.entries[2].payload["value"] = 999
ok, msg = c.verify(); check(not ok and "index 2" in msg, f"middle-entry edit caught ({msg})")

print("[T3] Tamper + recompute that ONE entry's hash -> still detected (chain break)")
c = fresh()
c.entries[2].payload["value"] = 999
c.entries[2].hash = compute_hash(2, c.entries[2].timestamp, c.entries[2].payload, c.entries[2].prev_hash)
ok, msg = c.verify()
check(not ok, f"local re-hash still breaks downstream link ({msg})")

print("[T4] Reorder two entries -> detected")
c = fresh(); c.entries[1], c.entries[3] = c.entries[3], c.entries[1]
ok, msg = c.verify(); check(not ok, f"reordering caught ({msg})")

print("[T5] Delete an entry -> detected")
c = fresh(); del c.entries[2]
ok, msg = c.verify(); check(not ok, f"deletion caught ({msg})")

print("[T6] Truncate the tail -> chain still self-consistent (expected) but head changes")
c = fresh(); full_head = c.head(); c.entries = c.entries[:3]
ok, _ = c.verify(); check(ok, "truncated chain is internally valid (why external anchoring is needed)")
check(c.head() != full_head, "truncation changes head hash (detectable IF head is anchored)")

print("[T7] Insert a forged entry in the middle -> detected")
c = fresh()
forged = copy.deepcopy(c.entries[2]); forged.payload = {"event": "FORGED", "actor": "attacker", "value": -1}
c.entries.insert(2, forged)
ok, msg = c.verify(); check(not ok, f"inserted forged entry caught ({msg})")

print("[T8] Persistence round-trip: write to disk, reload, verify")
with tempfile.TemporaryDirectory() as d:
    path = os.path.join(d, "chronicle.jsonl")
    c = Chronicle(path)
    for i in range(10): c.append({"event": f"persisted_{i}", "value": i})
    head_before = c.head()
    c2 = Chronicle(path)                      # reload from disk
    ok, msg = c2.verify()
    check(ok and c2.head() == head_before, f"reloaded chain verifies & head matches ({msg})")

print("[T9] On-disk tamper: edit the JSONL file, reload -> detected")
with tempfile.TemporaryDirectory() as d:
    path = os.path.join(d, "chronicle.jsonl")
    c = Chronicle(path)
    for i in range(5): c.append({"event": f"e{i}", "value": i})
    lines = open(path).read().splitlines()
    rec = json.loads(lines[2]); rec["payload"]["value"] = 7777   # tamper file directly
    lines[2] = json.dumps(rec); open(path, "w").write("\n".join(lines) + "\n")
    c3 = Chronicle(path); ok, msg = c3.verify()
    check(not ok, f"file-level tamper caught on reload ({msg})")

print("[T10] Merkle root is deterministic and content-sensitive")
def build(values, ts0=1_000_000_000_000_000_000):
    c = Chronicle()
    for i, v in enumerate(values):
        c.append({"event": f"action_{i}", "actor": "L0:Steward", "value": v}, timestamp=ts0+i)
    return c
r1 = build([0,1,2,3,4]).merkle_root()
r2 = build([0,1,2,3,4]).merkle_root()          # same content + same timestamps
check(r1 == r2, "identical content -> identical merkle root (deterministic)")
r3 = build([0,1,2,3,99]).merkle_root()         # one field changed
check(r3 != r1, "any change -> different merkle root")


print("[T11] Head-anchoring closes the truncation gap (T6)")
from chronicle import make_anchor, verify_against_anchor
def build2(values, ts0=2_000_000_000_000_000_000):
    c = Chronicle()
    for i, v in enumerate(values):
        c.append({"event": f"e{i}", "value": v}, timestamp=ts0+i)
    return c
c = build2([0,1,2,3,4,5,6])
anchor = make_anchor(c)                      # <-- publish externally
ok, msg = verify_against_anchor(c, anchor); check(ok, f"untouched chain matches anchor ({msg})")
c.entries = c.entries[:4]                     # truncate (was UNDETECTED in T6)
ok, msg = verify_against_anchor(c, anchor)
check(not ok and "truncation" in msg, f"truncation now DETECTED via anchor ({msg})")

print("[T12] Full forward-recompute rewrite is caught by anchor")
c2 = build2([9,9,9])                          # attacker rebuilds a clean-looking chain
ok, _ = c2.verify()                            # internally valid...
anchor_real = make_anchor(build2([0,1,2]))     # ...but doesn't match the real anchor
ok2, msg = verify_against_anchor(c2, anchor_real)
check(ok and not ok2, f"rewritten chain verifies internally but fails anchor ({msg})")

print("[T13] RFC 6962 tree: no duplicate-leaf collision, leaves and nodes separated")
from chronicle import (merkle_root_of, inclusion_proof_of, verify_inclusion,
                       leaf_hash, MERKLE_SCHEME)
import hashlib
a, b, cc = (hashlib.sha256(bytes([i])).digest() for i in range(3))
check(merkle_root_of([a, b, cc]) != merkle_root_of([a, b, cc, cc]),
      "[a,b,c] and [a,b,c,c] have different roots (old scheme gave them the same)")
node_ab = hashlib.sha256(b"\x01" + leaf_hash(a) + leaf_hash(b)).digest()
check(merkle_root_of([a, b]) != merkle_root_of([node_ab]),
      "an interior node cannot pose as a leaf (0x00/0x01 domain separation)")
check(merkle_root_of([]) == hashlib.sha256(b"").hexdigest(),
      "empty tree root is SHA-256 of the empty string (RFC 6962)")

print("[T14] Inclusion proofs verify for every entry and fail when altered")
all_ok, all_bad = True, True
for n in range(1, 18):
    ch = build(list(range(n)))
    root = ch.merkle_root()
    for i in range(n):
        proof = ch.inclusion_proof(i)
        all_ok &= verify_inclusion(ch.entries[i].hash, i, n, proof, root)
        all_bad &= not verify_inclusion(ch.entries[(i + 1) % n].hash, i, n, proof, root) or n == 1
        if proof:
            bent = proof[:-1] + ["00" * 32]
            all_bad &= not verify_inclusion(ch.entries[i].hash, i, n, bent, root)
        bigger = build(list(range(n + 1)))
        all_bad &= not verify_inclusion(ch.entries[i].hash, i, n + 1, proof, bigger.merkle_root())
        all_bad &= not verify_inclusion(ch.entries[i].hash, n, n, proof, root)
check(all_ok, "every entry of trees of size 1..17 has a verifying proof")
check(all_bad, "wrong entry, bent proof, a larger tree's root and out-of-range index all fail")

print("[T15] Timestamps are integer nanoseconds")
c = Chronicle()
try:
    c.append({"event": "x"}, timestamp=1.5); raised = False
except TypeError:
    raised = True
check(raised, "float timestamp refused on append")
c = fresh(3); c.entries[1].timestamp = float(c.entries[1].timestamp)
ok, msg = c.verify(); check(not ok and "non-integer timestamp" in msg, f"float timestamp in stored entry caught ({msg})")
c = fresh(2); check(isinstance(c.entries[0].timestamp, int), "default timestamp is time.time_ns()")

print("[T16] Anchor names its Merkle scheme")
c = build2([0, 1, 2]); anc = make_anchor(c)
check(anc["merkle_scheme"] == MERKLE_SCHEME, "anchor records rfc6962-sha256")
old = dict(anc); old.pop("merkle_scheme")
ok, msg = verify_against_anchor(c, old); check(not ok and "older format" in msg, f"anchor without scheme refused ({msg})")

print("[T17] Known-answer test against the RFC 6962 reference vector")
_kat = [b"", b"\x00", b"\x10", b"\x20\x21", b"\x30\x31", b"\x40\x41\x42\x43",
        bytes(range(0x50, 0x58)), bytes(range(0x60, 0x70))]
check(merkle_root_of(_kat) ==
      "5dc9da79a70659a9ad559cb701ded9a2ab9d823aad2f4960cfe370eff4604328",
      "8-leaf root matches the certificate-transparency reference value")

print("[T18] A crash mid-append (unterminated last line) does not stop a reload")
_d = tempfile.mkdtemp(); _p = os.path.join(_d, "torn.jsonl")
c = Chronicle(_p)
for i in range(3):
    c.append({"event": f"a{i}"}, timestamp=i + 1)
_good = open(_p, "rb").read()
with open(_p, "ab") as f:
    f.write(b'{"index": 3, "timestamp": 4, "payload": {"ev')   # write cut short by a crash
try:
    c2 = Chronicle(_p); loaded = True
except Exception as e:
    c2 = None; loaded = False; print(f"    (reload raised {type(e).__name__}: {e})")
check(loaded, "store with an unterminated last line reloads")
check(loaded and len(c2.entries) == 3 and c2.verify()[0], "the 3 complete entries load and verify")
check(open(_p, "rb").read() == _good, "store truncated back to its last complete line")
check(os.path.exists(_p + ".torn-0") and open(_p + ".torn-0", "rb").read().startswith(b'{"index": 3'),
      "torn bytes kept aside, unparsed, in <store>.torn-0")
if loaded:
    c2.append({"event": "a3"}, timestamp=4)
    check(Chronicle(_p).verify()[0] and len(Chronicle(_p).entries) == 4, "appending after the reload keeps a valid chain")
else:
    check(False, "appending after the reload keeps a valid chain")
# A complete line (newline-terminated) is never moved aside: a bad one is still refused.
_p2 = os.path.join(_d, "bad.jsonl")
c = Chronicle(_p2); c.append({"event": "x"}, timestamp=1)
with open(_p2, "a") as f:
    f.write("not json\n")
try:
    Chronicle(_p2); refused = False
except ValueError:
    refused = True
check(refused and not os.path.exists(_p2 + ".torn-0"), "a complete but malformed line is still refused, not moved aside")
_e = json.loads(open(_p2, "rb").read().splitlines()[0]); _e["payload"]["event"] = "y"
with open(_p2, "w") as f:
    f.write(json.dumps(_e) + "\n")
ok, msg = Chronicle(_p2).verify()
check(not ok and "tampered" in msg, f"a complete but edited line still fails verify ({msg})")

print(f"\n================ RESULT ================")
print(f"  PASSED: {P}   FAILED: {F}")
print(f"=======================================")
print("  VERDICT: TAMPER-EVIDENCE VERIFIED" if F == 0 else "  VERDICT: FAILURES — SEE ABOVE")
import sys
sys.exit(1 if F else 0)   # let CI see a failing check
