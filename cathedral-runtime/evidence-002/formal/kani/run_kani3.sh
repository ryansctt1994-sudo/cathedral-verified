#!/bin/bash
cd "$(dirname "$0")/../../.."
E=evidence-002/formal/kani
: > $E/SUMMARY_run3.txt
for h in proofs::v3_defective_generic_kernel_refuses_rewrites proofs::v3_generic_accepted_submissions_are_append_only_extensions; do
  start=$(date +%s); (cd crates/cathedral-witness && python3 -I $PWD/../../$E/maxrss.py timeout 3000 cargo kani --harness "$h" 2>&1) > $E/run3.cathedral-witness.$h.txt; rc=$?
  res=$(grep -E "^VERIFICATION:" $E/run3.cathedral-witness.$h.txt | tail -1); grep -q "run out of memory" $E/run3.cathedral-witness.$h.txt && res="INCOMPLETE(CBMC OOM)"
  echo "cathedral-witness $h rc=$rc $res $(( $(date +%s)-start ))s maxrss_kb=$(grep MAXRSS_KB $E/run3.cathedral-witness.$h.txt | awk '{print $2}') $(grep -E '\*\* [0-9]+ of [0-9]+ failed' $E/run3.cathedral-witness.$h.txt | tail -1) $(grep -m3 'Failed Checks' $E/run3.cathedral-witness.$h.txt | tr '\n' ' ')" | tee -a $E/SUMMARY_run3.txt
done
h=proofs::v3_canonical_encoding_is_injective_ascii
start=$(date +%s); (cd crates/cathedral-policy && python3 -I $PWD/../../$E/maxrss.py timeout 3000 cargo kani --no-default-features --harness "$h" 2>&1) > $E/run3.cathedral-policy.$h.txt; rc=$?
res=$(grep -E "^VERIFICATION:" $E/run3.cathedral-policy.$h.txt | tail -1); grep -q "run out of memory" $E/run3.cathedral-policy.$h.txt && res="INCOMPLETE(CBMC OOM)"
echo "cathedral-policy $h rc=$rc $res $(( $(date +%s)-start ))s maxrss_kb=$(grep MAXRSS_KB $E/run3.cathedral-policy.$h.txt | awk '{print $2}') $(grep -E '\*\* [0-9]+ of [0-9]+ failed' $E/run3.cathedral-policy.$h.txt | tail -1)" | tee -a $E/SUMMARY_run3.txt
echo DONE >> $E/SUMMARY_run3.txt
