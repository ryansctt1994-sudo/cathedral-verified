# Chronicle hardening candidate (DREAMS S5): candidate, not for merge

This is a **derived candidate**, so nothing here is canonical. `chronicle/chronicle.py` and
`chronicle/test_chronicle.py` are byte-for-byte unchanged; `run_checks.sh` step 4 checks this
against `origin/main`. Adopting any of this requires an explicit owner decision.

- **Posture:** R4 / E2-scoped / W0 / O0 / HOLD.
- **Source of the derivation:** `chronicle/chronicle.py` @ `1c41817`.
- **Counterexamples addressed:** `Weaver_Os/research/DREAMS_MASTER/COUNTEREXAMPLES.md`
  §1 (C1–C6), §6–§7 (false-green exits). C7 below is new in this pass.

Run `./run_checks.sh`. It needs python3 and `cryptography`; it exits 1 on any failure, and a
corrupted expectation table was confirmed to make it exit 1.

## Before / after (`probe_before_after.tsv`)

| ID | Scenario | Canonical | Candidate | Safe |
|---|---|---|---|---|
| C1 | Truncated 10→6: `verify()` / with `expected_count=10` | accepted / no such option | accepted / **rejected** | `verify()` alone cannot know. The docstring now says so instead of "detects ANY tampering" |
| C2 | Truncated below anchor@10 | rejected | rejected | rejected |
| C3 | Rollback 10→6 after later appends | **accepted** (vs anchor@6) | **rejected** (by a witness holding a later anchor) | rejected |
| C4 | Honest growth 6→10 vs anchor@6 | **rejected** | **accepted** (prefix check) | accepted |
| C5 | Equal-length fork, signed after the first | both pass `verify()`; no witness | **refused** by the witness | refused |
| C6 | Merkle: 3 entries vs 3 + duplicated last | **same root** | different roots (RFC 6962-style v2) | different |
| C7 | Test suite with the content-hash check disabled | **exit 0** (`FAILED: 2`) | exit 1 | non-zero |
| C7b | Same, under `python -O` | **exit 0** | exit 1 | non-zero |

**C7 (new finding).** `chronicle/test_chronicle.py` prints `VERDICT: FAILURES` but never sets
an exit status. So the repository's CI job `verify` (`cd chronicle && python3
test_chronicle.py`) would stay green with failing checks. This is recorded, **not fixed in the
canonical file**. The candidate suite exits 1 on any failure, or when nothing ran.

## Changes, mapped to the plan (`PLANS_AWAITING_APPROVAL.md` §2)

| Plan item | Status in this candidate |
|---|---|
| Docstring claim (C1) | Done. It states what is and is not detected. |
| Tail truncation (C1, C2) | Done. `verify(expected_count=, expected_head=)`; signed anchors. |
| Suffix rollback (C3) | Done as a **model**: a `Witness` class with monotonic `seq` and an anchor per append. Real protection needs a witness outside the operator's control, which code cannot provide. Entries written after the latest anchor stay unprotected until the next anchor. |
| Honest growth (C4) | Done. Prefix-consistent check on the head and the v2 Merkle root of the prefix. |
| False-green exits / `-O` | Done for the candidate. It uses no `assert`, explicit exits, must-fail mutants (C7) and an `-O` run. |
| Witness signatures | Done. Ed25519 over domain-separated bytes; key pinned by `key_id`; malformed anchors fail closed. |
| Canonical encoding (PO-05) | **Partly done.** Anchor bytes are restricted to ints and fixed-alphabet strings. For that domain they equal RFC 8785, which is checked against a hand vector and `rfc8785.dumps`. Entry hashes keep the v1 encoding (not RFC 8785 for float timestamps) so existing ledgers still verify. Choosing one profile is still the **owner's decision**. |
| Atomic authorization consumption | **Not done.** Chronicle has no authorization concept to consume. Reusing the `protected_commit` pattern belongs at the integration layer. |
| Distributed commitment / recovery | **Not done** (design note only, per plan). |

## Residual risks (known, not addressed)

- The witness lives in the same process and keeps no durable state. Restarting it loses
  `latest`, and restart is a rollback vector.
- `append` writes one JSONL line with `fsync`, but there is no directory fsync. A torn last
  line raises `ChronicleError` on load (fail closed); there is no recovery path.
- No concurrency control on `append`.
- Payloads must be JSON-serializable. Floats in payloads inherit Python's `json` float
  formatting.
- AI-authored on the owner's behalf. Not independently reviewed (E4 not met).

## Files

`chronicle_hardened.py`, `test_chronicle_hardened.py` (37 checks), `probe_before_after.py`,
`probe_before_after.tsv`, `run_checks.sh`, `SHA256SUMS`.
