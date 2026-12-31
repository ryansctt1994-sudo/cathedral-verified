# Chronicle — Verification Report

**Module:** `chronicle.py`  
**Date:** 2026-06-22  
**Tool:** Python 3 + stdlib `hashlib`  
**Status:** ✅ 74/74 checks pass (chronicle-v2 format)

Reproduce:

```bash
python3 test_chronicle.py
```

---

## Why this exists

The project requires an actual tamper-evident memory primitive, not a visual or symbolic hash chain.

This module implements a SHA-256 hash-chained append-only ledger using deterministic canonical serialization and a verifier. The adversarial test suite attacks the chain directly.

If tampering is detected, the verifier fails.

---

## What was verified

| # | Attack / Property | Outcome |
|---|---|---|
| T1 | Honest 5-entry chain | verifies ✓ |
| T2 | Edit a payload field mid-chain | detected ✓ |
| T3 | Edit + locally re-hash one entry | detected by downstream chain break ✓ |
| T4 | Reorder two entries | detected ✓ |
| T5 | Delete an entry | detected ✓ |
| T6 | Truncate the tail | internally valid, but head changes ✓ |
| T7 | Insert a forged entry | detected ✓ |
| T8 | Write to disk, reload, verify | round-trip succeeds ✓ |
| T9 | Tamper JSONL file directly, reload | detected ✓ |
| T10 | Merkle root determinism + sensitivity | verified ✓ |
| T11 | Head-anchoring closes truncation gap | detected when anchored ✓ |
| T12 | Full forward-recompute rewrite | internally valid, but caught by anchor ✓ |
| T13 | RFC 6962 tree: `[a,b,c]` vs `[a,b,c,c]`, leaf/node separation, empty tree | distinct roots ✓ |
| T14 | Inclusion proofs for every entry of trees of size 1..17; wrong entry, bent proof, larger tree's root, out-of-range index | valid proofs verify, altered ones fail ✓ |
| T15 | Float timestamp on append, float timestamp in a stored entry, default timestamp | refused, caught, integer ns ✓ |
| T16 | Anchor records its Merkle scheme; anchor without it | recorded, refused ✓ |
| T17 | Known-answer test: certificate-transparency 8-leaf reference root | matches ✓ |

| T18 | Unterminated last line after a crash; malformed complete line | set aside and reloaded; refused ✓ |
| T19 | Write fails part-way, or `fsync` fails | entry taken back, next append works ✓ |
| T20 | Two open writers | one chain, nothing lost ✓ |
| T21 | Ledger opened while an append is in progress | file untouched ✓ |
| T22 | Integer payload keys; caller changes its dict later | refused; no effect ✓ |
| T23 | Duplicate JSON key; wrong-shaped line | refused with `ValueError` ✓ |
| T24 | New ledger file | directory entry synced ✓ |
| T25 | Older anchor, grown ledger (`verify_extends_anchor`) | prefix accepted; rewrite and truncation refused ✓ |
| T26 | `True` or `1.0` as a stored index or anchored count | refused ✓ |
| T27 | NaN or Infinity, on append or in a file (also `1e999`) | refused ✓ |
| T28 | Payload that is not an object | refused ✓ |
| T29 | Ledger that fails `verify()` | opens for reading; `append` and `make_anchor` refuse ✓ |
| T30 | Malformed anchor | refused, no exception ✓ |

Total checks: **74 passed, 0 failed**

## chronicle-v2 format changes

- **Merkle tree:** RFC 6962 / RFC 9162 section 2.1. The earlier version duplicated the last leaf on odd layers, so `[a,b,c]` and `[a,b,c,c]` had the same root, and leaves were not domain-separated from interior nodes. Anchors also check the entry count, so anchored chains were not affected, but inclusion proofs built on that root would not have been safe. Proofs are now provided: `Chronicle.inclusion_proof(i)` and `verify_inclusion(entry_hash, i, size, proof, root)`. The root does not commit to the size on its own, so take size and root from the same anchor.
- **Timestamps:** integer nanoseconds (`time.time_ns()`). A float inside the hashed JSON makes the hash depend on how a language prints floats, which gets in the way of an independent verifier in another language. Payloads should avoid floats for the same reason.
- **Compatibility:** Merkle roots and anchors from the earlier format do not verify under v2, and entries with float timestamps fail `verify()`. Anchors now carry `merkle_scheme: rfc6962-sha256`.

---

## Writing and locking

Writers, and the repair of a torn last line, hold an exclusive `flock` on the ledger file. Every process that writes must run this version: an older `chronicle.py` takes no lock, and its repair can delete another process's acknowledged entry. Use a local POSIX file system.

After a power cut, a file system that writes sectors out of order can leave a last line that ends in a newline but is damaged earlier. That line is refused, not set aside, because it cannot be told apart from tampering. Recover by hand.

---

## The important boundary

A hash chain is **tamper-evident**, not automatically tamper-proof.

Without an external anchor, a full-file rewrite can recompute every hash forward and produce a self-consistent rewritten chain.

This repo closes that detection gap at the primitive level by supporting head anchoring:

- An untouched chain matches its anchor.
- A truncated chain fails against the anchor.
- A full forward-recompute rewrite fails against the anchor.

The remaining real-world requirement is to store the anchor somewhere the attacker cannot also rewrite, such as:

- an external append-only store,
- a witness quorum,
- signed publication,
- or another independent anchoring surface.

This repo implements the local detection primitive and anchor check. It does not implement the external anchor store.

---

## Files

- `chronicle.py` — SHA-256 chain, canonical serialization, `verify()`, `head()`, `merkle_root()`, `inclusion_proof()`, `verify_inclusion()`, anchor verification
- `test_chronicle.py` — 74-check suite (T18: reload after a crash mid-append)
- `test_results.log` — captured run output showing 74/74 pass

---

## What production hardening would add

- External head-anchor publication
- Per-entry signatures
- WORM / append-only storage policy
- Monotonic sequence or clock guarantees
- Independent witness storage
