#!/bin/bash
# Fuzz round 2: post-fix tree (F-Q-01, D7, F-Q-02 fixed). Round-1 corpora reused as seeds; round-1 artifact kept.
cd "$(dirname "$0")/../.."
E=evidence-002/fuzz
cargo +nightly fuzz build > $E/round2_build.log 2>&1 || { echo "BUILD FAILED" > $E/SUMMARY_round2.txt; exit 1; }
: > $E/SUMMARY_round2.txt
for spec in "package_tamper 2203 600" "stateful_ops 2201 600"; do
  set -- $spec; t=$1; seed=$2; secs=$3
  mkdir -p $E/artifacts_round2/$t
  start=$(date +%s)
  cargo +nightly fuzz run $t $E/corpus/$t -- -seed=$seed -max_total_time=$secs -artifact_prefix=$E/artifacts_round2/$t/ -print_final_stats=1 > $E/round2_$t.log 2>&1
  rc=$?
  echo "$t seed=$seed budget=${secs}s rc=$rc elapsed=$(( $(date +%s)-start ))s $(grep -E '^stat::number_of_executed_units|^stat::peak_rss_mb' $E/round2_$t.log | tr '\n' ' ') corpus=$(ls $E/corpus/$t | wc -l) artifacts=$(ls $E/artifacts_round2/$t | wc -l) $(grep -m1 -E 'panicked at' -A1 $E/round2_$t.log | tr '\n' ' ')" | tee -a $E/SUMMARY_round2.txt
done
# replay the round-1 crash on the fixed build: must no longer crash
cargo +nightly fuzz run package_tamper $E/artifacts/package_tamper/crash-9d6074c21703af436ca0ff7bc07b5d00eeff3abf > $E/round2_replay_round1_crash.log 2>&1
echo "replay round-1 crash-9d6074c2 on fixed build: rc=$?" | tee -a $E/SUMMARY_round2.txt
echo DONE >> $E/SUMMARY_round2.txt
