# CATHEDRAL-RUNTIME-MVP-001 — Build and Qualification Report

Date 2026-11-28 · local build; no repository created or pushed · rustc 1.97.0, committed `Cargo.lock` · Linux x86-64, run as root · standing **E2 claim-scoped · W0 · O0 · V008 HOLD**

## Result

All 18 acceptance targets pass, as executed tests. The final suite totals 29 tests:

| Suite | Tests |
|---|---|
| Acceptance | 23 |
| Anchor unit | 2 |
| Types unit | 3 |
| `compile_fail,E0624` doctest | 1 |

25 consecutive full-workspace runs produced identical results.

The mutation campaign removed or weakened 30 enforcement checks:
- **29 killed**, each by a named test;
- **1 equivalent (C13):** the anchor-ahead check is redundant with the head-match check, because when the anchor is ahead `exec_at(cp_seq)` is empty, so the head check refuses too. Only the error text differs. Verified: A17 still yields `RollbackDetected` under C13;
- **0 compile errors**;
- the baseline control passed.

## Defects found in my own work (all preserved)

| # | Found by | Defect | Fix |
|---|---|---|---|
| 1 | A13, run 1 (17/18) | `check_anchor` returned early when the anchor was empty, so a crash after the very first commit was never re-anchored | Empty anchor treated as checkpoint (seq 0, genesis); the normal verify-then-re-anchor path applies |
| 2 | Repeated runs: A14 failed 4/10 | Re-anchoring at open raced a committer's anchor update ("anchor is monotonic: seq 1 <= 1"), so `open` failed spuriously | `advance` made idempotent for an identical `(seq, head)`; different head = fork, still refused. 40/40 after the fix (`logs/acceptance_repeat40_after_fix.txt`) |
| 3 | Mutation run 1 | **The harness itself was invalid.** `copytree` kept mtimes, so with a shared target directory Cargo reused the previous mutant's build of an untouched file. Kills such as C29 by a08/a14/a18 were really C28 | Refresh every mtime per mutant; add a baseline control. Run 1 kept in `mutation_run1_INVALID_stale_build_cache/` |
| 4 | Mutation run 2: 7 survivors | Test gaps: no same-seq fork test, unreachable anchor at genesis, lower-seq gap, grant replay after an idempotent SET (prior root unchanged), DB file mode, expiry through the service clock | Six tests added (a04b, a09b, a15b, a17b, a17c, anchor unit). Run 3: all six killed |
| 5 | Compile-fail doctest review | A bare `compile_fail` can pass for any compile error (vacuous) | Pinned to `E0624` (private method) |

## What the tests actually exercise

- **Kernel isolation (A09):** a child process running as uid 65534 gets `EACCES` on the DB, the runtime key and the anchor store. Its socket request commits only because it's on the `SO_PEERCRED` allowlist. uid 65533 is refused before its request is read.
- **Real crashes (A12, A13):** a child aborts *inside* the SQLite transaction, or *after* commit but before anchoring. Reopening shows no partial S/A/J/Q in the first case, and a consistent, re-anchored journal in the second.
- **Concurrency (A14):** 8 threads race one grant and exactly 1 wins. 8 grants race one prior root and exactly 1 wins; the rest get `PriorRootMismatch`, so there's no lost update. 4 OS processes race and exactly 1 commits.
- **Dual commitment:** `exec_n` contains no clock or host data, so the Python and Rust verifiers recompute identical heads. Time and runtime identity are in a separately signed observation.
- **Compromised-runtime replay (A15b):** a journal forged with the runtime key replays a grant after an idempotent SET, where prior-root binding alone can't catch it. Both verifiers reject it as "grant reused".

## Invariant status (from `constitution/invariants.toml`)

| Status | Invariants |
|---|---|
| ENFORCED_TESTED | I01, I02, I03, I04, I05, I06, I07, I09 |
| PARTIAL | I08 (root and core owner can bypass), I12 (anchor same host and process), I13 (not separately tested), I16 (verifiers share an author) |
| NOT_IN_SCOPE | I10 (no algorithm negotiation exists), I11 (no external effects), I14 (safety veto), I15 (governance) |

## Limits (not claimed)

- **Not independent:** one author for code, tests, mutants and both verifiers.
- **Narrow scope:** single host, single issuer, no key rotation, one operation.
- **Anchor custody:** the anchor key lives in the core-owner process, so a host compromise defeats rollback detection.
- **Untested properties:** throughput and timing were not measured.
- **Not yet done:** no Kani, TLA+, fuzzing or proptest. `cargo-mutants` (full operator set) was not run; the 30 mutants are hand-written against named checks.
- **Not done by design:** nothing was pushed, published or promoted.

## Evidence files

| File | Contents |
|---|---|
| `logs/acceptance_run2.txt` | first full pass |
| `logs/acceptance_repeat10.txt` | the flaky run that exposed defect 2 |
| `logs/flaky_diagnosis.txt` | its diagnosis |
| `logs/acceptance_repeat40_after_fix.txt` | stability after the fix |
| `logs/workspace_repeat25.txt` | final stability run |
| `mutation_run1_INVALID_stale_build_cache/` | invalid run 1 |
| `mutation_run2_7_survivors/` | run 2 |
| `mutation/` | run 3: final, per-mutant logs plus results JSON |
| `mutation_summary.txt` | run 3 summary |
