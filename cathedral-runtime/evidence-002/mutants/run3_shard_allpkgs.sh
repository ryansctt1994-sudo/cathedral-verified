#!/bin/bash
# Mutation run 3, shard $1 of 4: workspace-wide tests (run 1 was package-scoped: INVALID), optimized dependencies,
# stress harness limited to seeds 1-2 per mutant (documented budget), 240 s per-mutant test timeout.
cd "$(dirname "$0")/../.."
k=$1; E=evidence-002/mutants/run3
mkdir -p $E
STRESS_SEEDS=1-2 CATHEDRAL_PY=/tmp/crpy/bin/python timeout 7000 cargo mutants --test-package=cathedral,cathedral-core,cathedral-anchor,cathedral-issuer,cathedral-policy,cathedral-types,cathedral-witness --profile=mutants \
  --features cathedral-core/interleave --exclude 'crates/cathedral-policy/src/proofs.rs' --exclude 'crates/cathedral-witness/src/proofs.rs' \
  --shard $k/4 --timeout 240 --no-shuffle -j 1 -o $E/shard$k > $E/shard$k.console.txt 2>&1
echo "shard $k exit $? at $(date -u +%H:%M:%S)" >> $E/SHARDS.txt
