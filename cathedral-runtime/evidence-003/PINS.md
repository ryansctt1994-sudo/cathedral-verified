# P0 operational integrity: pins and run record (Jan 1, 2027)

Single operator (one Claude session), one Linux host. Same-side runs: not an independent witness (W0).

| Pin | Value |
|---|---|
| Baseline | 2598006 (PR #17 head, branch ccr-acb6e938-sj1coh) |
| P0 commits | 2528ec0 (P0.1), 55d697b (P0.2), a1e7352 (P0.3), eac4894 (P0.4), 428e470 (mutants, docs) |
| Final regression run at | 428e4701043deed1b58c0803dbb984594735bd84 plus this file and the logs |
| Toolchain | rustc 1.97.0 (2d8144b78 2026-07-07) / cargo 1.97.0 (c980f4866 2026-06-30) (rust-toolchain.toml 1.97.0) |
| Cargo.lock sha256 | 2dd54a6e7f696dd9fb72c88eb2c4f44bbfcc6464967c9f9f1be0152931df830a (unchanged from baseline: no dependency added) |
| Python verifier env | Python 3.13.18; blake3==1.0.12 cffi==2.1.1 cryptography==51.0.1 pycparser==3.13  |
| Host | 4 CPUs, Linux 6.18.44-fc-v5796, ext4 disk; tests run as root (A09 needs a real uid boundary) |

## Runs (cargo test --workspace --locked --offline --no-fail-fast, CATHEDRAL_PY set)
| Run | Tree | Result | Log |
|---|---|---|---|
| Baseline | 2598006 | 98 passed, 0 failed, 1 ignored | logs/baseline_2598006_run.log |
| Head 1 | eac4894 | 111 passed, 0 failed, 1 ignored | logs/head_run1.log |
| Head 2 | eac4894 | 111 passed, 0 failed, 1 ignored | logs/head_run2.log |
| Head 3 (final) | 428e470 | 111 passed, 0 failed, 1 ignored | logs/head_run3_final.log |
| Negative control (defect-gate001) | head and 2598006 | same 4 of 12 law_gate tests fail on both, as designed | logs/negative_control_gate001.log |
| P0 targeted mutants | head | 11/11 killed (P1a killed after p01 was strengthened) | mutants/p0_mutants.json, p0_mutants_rerun.json |

The 13 new tests: p01, p02, p04, p05 (service); t01–t06 (two-phase recovery); w11 (witness batching); x01 (expiry clock);
intent_needs_a_complete_anchor_and_is_cleared_by_advance (anchor unit). Failing-first record: logs/failing-first.md.
Not rerun: tools/mutants.py (MVP-001 campaign; several of its target strings no longer exist in the source), fuzzing, Kani,
the hardware simulation.
