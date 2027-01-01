#!/bin/bash
# Mutation run 4: exactly the 62 run-3 survivors, re-tested on the tree with the survivor-adjudication tests.
cd "$(dirname "$0")/../.."
M=evidence-002/mutants
eval "STRESS_SEEDS=1-2 CATHEDRAL_PY=/tmp/crpy/bin/python timeout 7000 cargo mutants --test-workspace=true --profile=mutants \
  --exclude 'crates/cathedral-policy/src/proofs.rs' --exclude 'crates/cathedral-witness/src/proofs.rs' $(cat $M/run4_re_args.txt) \
  --timeout 240 --no-shuffle -j 2 -o $M/run4" > $M/run4.console.txt 2>&1
echo "run4 exit $? at $(date -u +%H:%M:%S)" >> $M/run4.console.txt
