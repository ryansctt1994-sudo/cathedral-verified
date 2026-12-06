# Residual mutation disposition — candidate, pending CI

Standing: E2-SCOPED · W0 · O0 · HOLD. No runtime source changes are committed.

Source: d327a700af44288e9ed889bbe471a6e3cbf31946; core lib.rs Git blob 11cf2393aa51fcc493bf72db37236ccd93d3c643.
Run 4 missed register blob fd08fe0b6496694398c405c4431164fd049957a0; historical C13 definition tools/mutants.py blob 3bcf51ad9580d5b9e8c3187eca2d84170c147cd8.

- C13: the mutation removes the explicit anchor-ahead branch. On a valid older store, the later lookup of the anchor sequence returns None, which differs from Some(signed_head). The subsequent branch must also refuse. This is redundant for the tested rollback scenario, not a claim of equivalence for all observable error text or combined faults. Q13 requires actual file restoration and the original and alternate reasons.
- M01: COUNT(*) is nonnegative; the mutant always attempts INSERT OR IGNORE. Under the stock singleton schema, existing row values should be unchanged, but the SQL operation is not equivalent in all environments. A BEFORE INSERT abort trigger demonstrates an observable startup availability difference in an explicitly instrumented schema. This does not establish an authority bypass or stock-schema exploit.
- M03: body of private dead-code helper write_state_unchecked changes from unreachable! to (). Actual protected writes call the distinct write_state_unchecked_tx. The private method remains inaccessible to external callers regardless of its body; the compile-fail doctest should remain successful in both builds. Source inspection and doctest support a scoped equivalence candidate for the current reachable production path, not a proof for future code or arbitrary internal calls.
- Prior M02/M04/M05: hosted mutation controls on qualification/survivors-002, run 47624638409.
- Independent custody, external operator reproduction, broader restore resistance, PostgreSQL and hardware are not established.

Do not interpret a green campaign as all mutants killed. C13 and M03 intentionally retain a passing test on the mutation; the exact alternative refusal or compile-fail behavior is the evidence.
