# Mutation run 2: ABORTED (not counted)
Shard 0's unmutated baseline FAILED: acceptance test a09 → "Text file busy (os error 26)". The F-A-01 fix copies the
binary and then execs it as uid 65534. A concurrent fork by another test thread can briefly inherit the copy's
write descriptor, so exec fails with ETXTBSY. This is defect D8, a test-harness flake. Shard 1's baseline passed, but
a flaky a09 could "catch" mutants spuriously and inflate the kill rate, so shard 1 was stopped as well and all
shards restart (run 3) from one fixed tree.
Also recorded: cargo-mutants checks its baseline only on the packages that have mutants in the shard, while each
per-mutant run uses `--workspace` (confirmed in the per-mutant logs). The separate 5-run workspace baseline under the
mutants profile (logs/P04_mutants_profile_baseline_5runs.txt) covers the whole workspace.
