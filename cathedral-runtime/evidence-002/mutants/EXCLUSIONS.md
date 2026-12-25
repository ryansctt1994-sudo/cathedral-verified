# cargo-mutants exclusions (documented, not silent)
Listed: 562 mutants (`cargo mutants --list --features cathedral-core/interleave`).
Excluded before the run, because the code is not compiled in any build the test suite runs:
- `crates/cathedral-policy/src/proofs.rs` (23) and `crates/cathedral-witness/src/proofs.rs` (44): `#[cfg(kani)]` Kani harnesses. They are exercised by Kani, not tests.
- `crates/cathedral-core/src/lib.rs` lines 405–412: the `#[cfg(feature = "defect-gate001")]` NEGATIVE-CONTROL block. It is a deliberate defect, compiled only for the negative-control build.
Every other mutant is in scope, including the interleave test seam (compiled under `--features interleave`, used by the gate tests).
