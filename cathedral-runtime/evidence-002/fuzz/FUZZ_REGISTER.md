# P03 — fuzzing and concurrency register

Tools:
- cargo-fuzz 0.13.2 / libFuzzer, nightly rustc 1.102.0 (2026-11-27), AddressSanitizer + LeakSanitizer (cargo-fuzz default).
- Single host, 4 vCPU, run alongside other campaigns.

Every run has a fixed seed and a time budget. Corpora are under `corpus/` (round 2 reused round 1's), and artifacts are kept per round.

**Fuzzing without a found failure is not proof of correctness.** It shows only that these oracles held for these executions.

## Targets and oracles
| Target | Input | Oracle (asserted) | Priority targets covered |
|---|---|---|---|
| `stateful_ops` | op sequences: commit, consumed-grant replay, revoke-then-use, veto with valid / replayed / skipped seq, policy install, reopen, snapshot, core-only and combined rollback, one-byte journal-body tamper | I1 an open store's export verifies (Rust verifier) · I2 a consumed grant never re-commits · I3 no commit while vetoed · I4 core-only rollback below the current seq never reopens · I5 combined rollback below the witnessed seq never reopens · I6 a tampered journal never opens unless the export is unchanged | F01, F02, F04, F06 (journal), F08, F09 (reopen only) |
| `untrusted_inputs` | arbitrary bytes into the Proposal / request / SignedControl / ReproPackage / Policy decoders, then submit / control / verify | no panic; protected tables and state root unchanged; no fuzzer-built grant or control is ever accepted | F06 (decoders) |
| `package_tamper` | ≤8 byte edits to a valid package (with revocation, veto engage / release and transitions) | identical package → must verify; changed package → must be rejected (Rust verifier) | F06 (evidence) |

Covered by the seeded stress harness (`crates/cathedral-core/tests/stress.rs`), because libFuzzer is single-threaded: F03 (snapshot consistency: concurrent reopen and startup replay racing commits) and F07 (concurrent consumption of a shared grant pool). Its oracles are both verifiers, including the independent Python one, plus a count oracle (reported commits = ledger transitions = distinct consumed grants).

**Not covered by fuzzing:**
- F05 (partial transaction commitment): covered instead by real `abort()` crash injection in A12, A13 and G05.
- F09 (interrupted writes): covered by A12, A13 and G05, not by the fuzzer.

**Oracle independence:** the fuzz targets use the Rust verifier, which is the implementation's own logic. The stress harness and the acceptance and custody suites add the separately written Python verifier.

**Threat model of the tamper step:** a privileged DB owner. Ordinary clients only reach the `untrusted_inputs` surface.

## Results
| Round | Tree | Target | Seed | Budget | Executions | Result |
|---|---|---|---|---|---|---|
| 1 | P01 + fuzz/ (before F-Q-01, D7, F-Q-02) | stateful_ops | 1201 | 900 s | 29,633 | no failure |
| 1 | same | untrusted_inputs | 1202 | 600 s | 2,850,548 | no failure |
| 1 | same | package_tamper | 1203 | 600 s | 1,460, stopped at 43 s | **FAIL → F-Q-02**: Rust verifier fail-open on a stripped anchor checkpoint. Artifact `crash-9d6074c2…` (bytes `26 03 00`). |
| 2 | after F-Q-02 | package_tamper | 2203 | 600 s | 850,153 | no assertion failure. Exit flagged by LeakSanitizer: an **intentional `mem::forget` in my harness**, recorded as `crash-da39a3ee…`, i.e. the empty input. Harness false positive, fixed (fixture kept in a static). |
| 2 | after F-Q-02 | stateful_ops | 2201 | 600 s | 10,556 | no failure |
| 2 | fixed build | replay of round-1 `crash-9d6074c2` | n/a | n/a | 1 | no longer fails (rc=0) |

## Seeded concurrency stress
| Run | Seeds | Result |
|---|---|---|
| 1 | 1–100 | **FAIL at seed 5 → F-Q-01.** The proposer's separate reads straddled a commit, and the core correctly refused with PostRootMismatch. Added `Core::snapshot()`. |
| 2 | 1–100 | **FAIL at seed 10 → D7.** Startup re-anchor raced concurrent committers ("anchor is monotonic"). Latent since MVP-001. |
| 3 | 1–100 | PASS: 6,875 commits, 2,831 replays refused, 764 revoked refused, 3,167 vetoed, 717 lost prior-root races, 7,125 concurrent reopens. Both verifiers accept every final ledger. |

Related negative control: on the `defect-gate001` build, G06 (stress-only, no forced interleaving) detects the race in 4 of 10 runs (5 of 12 counting earlier runs). G03 and G04 detect it deterministically.
