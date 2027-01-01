# P02 — Kani bounded verification register

Kani 0.68.0 (CBMC 6.11.0, CaDiCaL 3.0.0) · nightly-2026-08-21 (installed by `cargo kani setup`) · 4 vCPU, ~13.5 GB effective memory ceiling.

**Taxonomy:**
- **PASS:** the bounded obligation verified within the stated bounds. This is not a proof for unbounded inputs.
- **EXPECTED_NEGATIVE:** a deliberately defective variant was refuted.
- **INCOMPLETE:** resources ran out (CBMC out of memory) or the run was interrupted.
- **FAIL:** an unexpected counterexample. **None occurred.**

**Important:** Kani prints `VERIFICATION:- FAILED` for CBMC out-of-memory too. Every FAILED line below was read from its log and classified by its actual cause.

## Policy (cathedral-policy, `--no-default-features`)
| Harness | Bound | Run | Result | Time | Peak RSS |
|---|---|---|---|---|---|
| `defective_rules_first_respects_the_constitution` | ≤2 rules, ≤3-byte strings, 6-symbol alphabet incl. invalid bytes | 0 (interrupted run) | EXPECTED_NEGATIVE: 1 of 726 checks failed, the target assertion | 140.9 s | n/a |
| same | same | 1 | EXPECTED_NEGATIVE: 1 of 726 | 185 s | n/a |
| `defective_unprefixed_encoding_is_injective` | same | 1 | EXPECTED_NEGATIVE: 1 of 794 | 466 s | n/a |
| `empty_policy_denies_everything` | ≤3-byte key, any length | 1 | **PASS**: 0 of 727 | 28 s | n/a |
| `no_policy_overrides_the_constitution` | ≤2 rules, ≤3-byte strings | 1 | **PASS**: 0 of 805 | 249 s | n/a |
| `allow_implies_constitution_and_a_matching_rule` | ≤2 rules, ≤3-byte strings | 1 | **PASS**: 0 of 851 | 405 s | n/a |
| `canonical_encoding_is_injective` | ≤2 rules, ≤3-byte prefixes | 1 | INCOMPLETE: CBMC OOM | 283 s | n/a |
| same (retry, alone) | same | 2 | INCOMPLETE: CBMC OOM | 283 s | 13.47 GB |
| `v2_canonical_encoding_is_injective_one_rule` | ≤1 rule, ≤2-byte prefix | 2 | INCOMPLETE: CBMC OOM | 253 s | 13.47 GB |
| `v3_canonical_encoding_is_injective_ascii` | ≤2 rules, ≤2-byte ASCII, no UTF-8 validation | 3 | INCOMPLETE: CBMC OOM | 151 s | 13.52 GB |

Encoding injectivity remains **not established by Kani**. What does cover it:
- the unit test `canonical_encoding_distinguishes_rule_boundaries`;
- the EXPECTED_NEGATIVE result showing that the *unprefixed* encoding is not injective, so the harness can see the defect class.

The campaign stopped after three bounded attempts, rather than shrinking the bound until something passed.

## Witness append decision (cathedral-witness)
| Harness | Bound | Run | Result | Time | Peak RSS |
|---|---|---|---|---|---|
| `defective_witness_without_fork_check_refuses_rewrites` | unwind 5 | 1 | EXPECTED_NEGATIVE, **contaminated**: target assertion failed AND an unwinding assertion failed (27 undetermined). The bound was too small for the 32-byte memcmp. | 38 s | n/a |
| `recorded_positions_cannot_be_rewritten` | unwind 5 | 1 | PASS: 0 of 466. Superseded by v2 because of the bound issue. | 3 s | n/a |
| `accepted_submissions_are_append_only_extensions` | stored ≤3, links ≤3, unwind 5 | 1 | INCOMPLETE: CBMC OOM | 70 s | n/a |
| `v2_defective_witness_without_fork_check_refuses_rewrites` | unwind 34 | 2 | **EXPECTED_NEGATIVE, clean**: 1 of 28, only the target assertion | 3 s | 0.19 GB |
| `v2_recorded_positions_cannot_be_rewritten` | one recorded position, any link, unwind 34 | 2 | **PASS**: 0 of 465 | 4 s | 0.24 GB |
| `v2_accepted_submissions_are_append_only_extensions` | stored ≤2, links ≤2, unwind 34 | 2 | INCOMPLETE: CBMC OOM | 459 s | 13.91 GB |
| `v3_defective_generic_kernel_refuses_rewrites` | generic kernel, u8 heads | 3 | **EXPECTED_NEGATIVE, clean**: 1 of 475, the defective-kernel assertion. The real-kernel assertion in the same harness held. | 5 s | 0.25 GB |
| `v3_generic_accepted_submissions_are_append_only_extensions` | generic kernel, u8 heads, stored ≤3, links ≤3 | 3 | INCOMPLETE: CBMC OOM | 84 s | 13.47 GB |

## Harness defects found and corrected (all preserved)
1. **Run 1 unwind bound:** 5 was insufficient for the 32-byte head comparisons. Corrected to 34 in v2.
2. **First draft of `v3_defective_generic_kernel…`:** it asserted a property independent of the defective kernel's output, so it would have failed for any kernel, i.e. a **vacuous negative control**. Rewritten before it was run.
3. **Run 2, first attempt:** the memory wrapper `/usr/bin/time` is not installed (rc=127, no harness ran). Logs kept as `INFRA_FAIL_*`. Replaced with `maxrss.py` (getrusage).

## Correspondence
- Policy harnesses call the production `evaluate`, `constitutional_check`, `well_formed` and `canonical` directly.
- The witness v3 harnesses call `decide_generic`, which production calls with `H = [u8; 32]` via `decide_from`. The v3 harnesses instantiate it with `H = u8`: same source, different monomorphization. The kernel is generic only in `Copy + Eq` on heads.
- No harness covers the SQLite-backed core (`Core::submit` and the rest). Those properties rest on TLA+ (model level), tests, fuzzing, stress and mutation testing, **not** on Kani.

## Summary
| Classification | Obligations |
|---|---|
| PASS | 4 distinct obligations: empty-policy deny; no override; Allow ⇒ constitution and a matching rule; no rewrite of a recorded position |
| EXPECTED_NEGATIVE | 4 defect classes refuted: rules-first, unprefixed encoding, witness without fork check, defective generic kernel |
| INCOMPLETE | 2 obligations (encoding injectivity; append-only extension), 6 attempts, all CBMC OOM |
| FAIL | 0 |
