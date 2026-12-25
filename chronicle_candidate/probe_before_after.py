"""Before/after table: the DREAMS Chronicle counterexamples C1-C7 against the canonical
module (chronicle/chronicle.py) and the candidate (chronicle_hardened.py).

Usage: python3 probe_before_after.py   (prints TSV: id, scenario, canonical, candidate, safe)
"""

import copy
import importlib.util
import os
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import chronicle_hardened as ch

spec = importlib.util.spec_from_file_location(
    "chronicle_canonical", os.path.join(HERE, "..", "chronicle", "chronicle.py"))
cv = importlib.util.module_from_spec(spec)  # type: ignore[arg-type]
sys.modules["chronicle_canonical"] = cv
spec.loader.exec_module(cv)  # type: ignore[union-attr]

ed = importlib.import_module("cryptography.hazmat.primitives.asymmetric.ed25519")
KEY = ed.Ed25519PrivateKey.from_private_bytes(b"\x21" * 32)
PINNED = {"witness:1": ch.public_key_bytes(KEY)}


def build(mod, n):
    c = mod.Chronicle()
    for i in range(n):
        c.append({"op": i}, timestamp=1000.0 + i)
    return c


def grow(c, upto):
    for i in range(len(c.entries), upto):
        c.append({"op": i}, timestamp=1000.0 + i)


def anc(c, seq):
    return ch.make_anchor(c, seq=seq, key=KEY, key_id="witness:1")


def row(cid, desc, before, after, safe):
    print(f"{cid}\t{desc}\tcanonical={before}\tcandidate={after}\tsafe={safe}")


print("id\tscenario\tcanonical\tcandidate\tsafe")

# C1 truncation 10->6, nothing external known vs expected count known.
t_cv = build(cv, 10)
t_cv.entries = t_cv.entries[:6]
t_ch = build(ch, 10)
t_ch.entries = t_ch.entries[:6]
row("C1", "truncated 10->6: verify() / verify(expected_count=10)",
    f"{t_cv.verify()[0]}/n.a.", f"{t_ch.verify()[0]}/{t_ch.verify(expected_count=10)[0]}",
    "verify() alone cannot know; documented. Expectation rejects")

# C2 truncation below anchor@10.
row("C2", "truncated 10->6 vs anchor@10",
    cv.verify_against_anchor(t_cv, cv.make_anchor(build(cv, 10)))[0],
    ch.verify_against_anchor(t_ch, anc(build(ch, 10), 1), PINNED)[0], False)

# C3 rollback to last anchor; candidate: witness holds a later anchor.
c = build(cv, 6)
a6 = cv.make_anchor(c)
grow(c, 10)
r = copy.deepcopy(c)
r.entries = r.entries[:6]
before = cv.verify_against_anchor(r, a6)[0]
w = ch.Witness(PINNED)
h = build(ch, 6)
w.advance(h, anc(h, 1))
grow(h, 10)
w.advance(h, anc(h, 2))
hr = copy.deepcopy(h)
hr.entries = hr.entries[:6]
row("C3", "rollback 10->6 (canonical: vs anchor@6; candidate: vs witness, anchor per append)",
    before, w.check_current(hr)[0], "False (assumes an honest external witness)")

# C4 honest growth vs older anchor.
row("C4", "honest growth 6->10 vs anchor@6", cv.verify_against_anchor(c, a6)[0],
    ch.verify_against_anchor(h, anc(build(ch, 6), 9), PINNED)[0], True)

# C5 equal-length fork after witness accepted fork 1.
f1, f2 = build(ch, 5), build(ch, 4)
f2.append({"op": "EVIL"}, timestamp=1004.0)
w2 = ch.Witness(PINNED)
w2.advance(f1, anc(f1, 1))
g1, g2 = build(cv, 5), build(cv, 4)
g2.append({"op": "EVIL"}, timestamp=1004.0)
row("C5", "equal-length fork signed after the first",
    f"both verify()={g1.verify()[0] and g2.verify()[0]}; no witness",
    f"witness accepts fork2={w2.advance(f2, anc(f2, 2))[0]}", "False")

# C6 Merkle duplicate-last ambiguity.
c3 = build(cv, 3)
d3 = copy.deepcopy(c3)
d3.entries.append(copy.deepcopy(d3.entries[-1]))
row("C6", "merkle root: 3 entries == 3 + duplicated last",
    c3.merkle_root() == d3.merkle_root(),
    ch.merkle_root_v2([e.hash for e in c3.entries])
    == ch.merkle_root_v2([e.hash for e in d3.entries]), False)

# C7 test harness exit status with a must-fail mutant (content hash check disabled).
ROOT = os.path.join(HERE, "..")


def mutant_exit(subdir, test_name, module_name, needle, optimize=False):
    """Copy chronicle/ and chronicle_candidate/, disable one check, run the suite."""
    with tempfile.TemporaryDirectory() as tmp:
        for d in ("chronicle", "chronicle_candidate"):
            os.makedirs(os.path.join(tmp, d))
            for f in os.listdir(os.path.join(ROOT, d)):
                if f.endswith(".py"):
                    with open(os.path.join(ROOT, d, f)) as fh:
                        text = fh.read()
                    if d == subdir and f == module_name:
                        if needle not in text:
                            return "MUTATION-NOT-APPLIED"
                        text = text.replace(needle, needle + " and False", 1)
                    with open(os.path.join(tmp, d, f), "w") as fh:
                        fh.write(text)
        cmd = [sys.executable] + (["-O"] if optimize else []) + [test_name]
        res = subprocess.run(cmd, cwd=os.path.join(tmp, subdir), capture_output=True, text=True,
                             check=False)
        failed = [ln.strip() for ln in res.stdout.splitlines() if "FAILED:" in ln]
        return f"exit {res.returncode} [{failed[-1] if failed else 'no summary'}]"


CANON_NEEDLE = "recomputed != e.hash"
CAND_NEEDLE = "compute_hash(e.index, e.timestamp, e.payload, e.prev_hash) != e.hash"
row("C7", "test-suite exit code with the content-hash check disabled (must-fail control)",
    mutant_exit("chronicle", "test_chronicle.py", "chronicle.py", CANON_NEEDLE),
    mutant_exit("chronicle_candidate", "test_chronicle_hardened.py", "chronicle_hardened.py",
                CAND_NEEDLE), "non-zero")
row("C7b", "same must-fail control under python -O",
    mutant_exit("chronicle", "test_chronicle.py", "chronicle.py", CANON_NEEDLE, True),
    mutant_exit("chronicle_candidate", "test_chronicle_hardened.py", "chronicle_hardened.py",
                CAND_NEEDLE, True), "non-zero")
