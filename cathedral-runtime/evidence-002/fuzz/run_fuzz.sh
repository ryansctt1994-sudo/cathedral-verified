#!/bin/bash
# CATHEDRAL-MVP-002-QUALIFICATION-001 P03: fixed seeds, per-target corpus + artifact dirs, time budgets.
cd "$(dirname "$0")/../.."
E=evidence-002/fuzz
: > $E/SUMMARY.txt
for spec in "stateful_ops 1201 900" "untrusted_inputs 1202 600" "package_tamper 1203 600"; do
  set -- $spec; t=$1; seed=$2; secs=$3
  mkdir -p $E/corpus/$t $E/artifacts/$t
  start=$(date +%s)
  cargo +nightly fuzz run $t $E/corpus/$t -- -seed=$seed -max_total_time=$secs -artifact_prefix=$E/artifacts/$t/ -print_final_stats=1 > $E/$t.log 2>&1
  rc=$?
  echo "$t seed=$seed budget=${secs}s rc=$rc elapsed=$(( $(date +%s)-start ))s $(grep -E '^stat::number_of_executed_units|^stat::peak_rss_mb' $E/$t.log | tr '\n' ' ') corpus=$(ls $E/corpus/$t | wc -l) artifacts=$(ls $E/artifacts/$t | wc -l) $(grep -m1 -E 'panicked at|ERROR: libFuzzer' $E/$t.log)" | tee -a $E/SUMMARY.txt
done
echo DONE >> $E/SUMMARY.txt
