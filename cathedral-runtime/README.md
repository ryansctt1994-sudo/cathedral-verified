# cathedral-runtime — MVP-001 (0.1.0-candidate)

This is a minimal constitutional execution boundary for **one protected operation, `SET(key, value)`**. An untrusted client may *propose*. Only a grant signed by a separate issuer, checked by the core owner against the trusted prior state, can *commit*. State, authorization consumption, the journal and the outbox commit atomically, and an independently keyed, monotonic anchor detects rollback.

**Status: CANDIDATE_UNRATIFIED · E2 claim-scoped · W0 · O0 · not production software.** Everything here was written and tested by one AI reviewer session on one Linux host. It is not independently reviewed. See `THREAT_MODEL.md` for what is and isn't defended.

## Layout

| Path | Role |
|---|---|
| `crates/cathedral-types` | canonical encoding, BLAKE3 commitments, Ed25519 (`docs/CANONICAL_ENCODING.md`) |
| `crates/cathedral-issuer` | grant and revocation signing (the only authorization key) |
| `crates/cathedral-anchor` | monotonic, fork-refusing signed checkpoints |
| `crates/cathedral-core` | the trusted core: `Core::submit` is the only state-mutation path; `verifier` replays journals |
| `services/cathedral` | `cathedral serve` (Unix socket, SO_PEERCRED allowlist), `submit`, `apply-one`, `export`, `try-read` |
| `tools/verify_repro.py` | independent Python verifier (shares no code) |
| `tools/mutants.py` | enforcement mutation campaign |
| `constitution/invariants.toml` | CAT-I01…I16 status, each mapped to tests and mutants |

## Run

```bash
python3 -m venv .venv && .venv/bin/pip install blake3 cryptography
CATHEDRAL_PY=.venv/bin/python cargo test --workspace      # run as root: A09 exercises a real uid boundary
CATHEDRAL_PY=.venv/bin/python python3 tools/mutants.py    # baseline control, then 30 mutants
```

## Acceptance (the MVP checklist; all as executed tests)

| # | Target | Test(s) | Result |
|---|---|---|---|
| 1 | Valid signed SET commits | a01 | pass |
| 2 | Unsigned proposal rejected | a02 | pass |
| 3 | Forged signature rejected (flipped sig, foreign key claiming the issuer, foreign issuer, altered body, scope) | a03 | pass |
| 4 | Expired authorization rejected (incl. boundary, and through the service's own clock) | a04, a04b | pass |
| 5 | Revoked authorization rejected (forged revocations don't revoke) | a05 | pass |
| 6 | Consumed grant rejected | a06 | pass |
| 7 | Wrong prior-state root rejected | a07 | pass |
| 8 | Incorrect claimed post-state root rejected | a08 | pass |
| 9 | Direct protected-resource access denied (kernel: EACCES for uid 65534; uid 65533 refused by SO_PEERCRED) | a09, a09b | pass (as root) |
| 10 | Legacy bypass unavailable (compile_fail,E0624; single writer; service has no DB access) | a10, doctest | pass |
| 11 | Rejected actions leave protected state unchanged (root, row counts, DB file bytes) | a11 + all refusal tests | pass |
| 12 | Crash before commit leaves no partial transition (real `abort()`) | a12 | pass |
| 13 | Crash after commit preserves consistent evidence and re-anchors | a13 | pass |
| 14 | Concurrent requests serialize (8 threads, same grant; 8 grants, same root; 4 processes) | a14 | pass |
| 15 | Receipt and journal tampering detected (10 tamper kinds, plus direct DB row) | a15, a15b | pass |
| 16 | Restart preserves consumption and revocation | a16 | pass |
| 17 | Rollback detected or blocked (DB rollback, fork, unreachable and wrong-key anchor) | a17, a17b, a17c | pass |
| 18 | Independent reproduction package (Python verifier agrees with Rust on root and head; rejects tampering) | a18 | pass |

Suite totals: 23 acceptance, 2 anchor unit, 3 types unit and 1 doctest. **25/25 repeated workspace runs identical.** Mutation: **29/30 killed, 1 equivalent (C13)**. See `evidence/MVP001_REPORT.md`.
