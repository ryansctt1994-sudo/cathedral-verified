# Mutation run 1: INVALID (package-scoped tests)
Stopped after 70 of 124 shard-0 mutants. By default cargo-mutants runs only the tests of the mutated package
(`cargo test --package=<mutated crate>`). Mutants in cathedral-core / -witness / -policy / -types / -anchor were
therefore never exposed to the acceptance (23) and custody (10) suites, which live in the `cathedral` service package.
Example: `Refusal::fmt -> Ok(Default::default())` was MISSED, although acceptance test a04b (service package) asserts
the refusal text contains "Expired". Run 2 uses `--test-workspace=true`. These results are preserved, not counted.
Shard-0 partial tallies at the stop: caught 44, missed 10, timeout 1, unviable 15.
