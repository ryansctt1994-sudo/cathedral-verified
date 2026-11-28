#!/bin/bash
# Kani run 2: corrected / reduced-bound harnesses, one at a time, with peak memory recorded.
cd "$(dirname "$0")/../../.."
E=evidence-002/formal/kani
run() { crate=$1; h=$2; shift 2
  start=$(date +%s); (cd crates/$crate && python3 -I /home/user/t81audit/cathedral-runtime/evidence-002/formal/kani/maxrss.py timeout 3000 cargo kani "$@" --harness "$h" 2>&1) > $E/run2.$crate.$h.txt; rc=$?
  res=$(grep -E "^VERIFICATION:" $E/run2.$crate.$h.txt | tail -1); grep -q "run out of memory" $E/run2.$crate.$h.txt && res="INCOMPLETE(CBMC OOM)"
  [ $rc -eq 124 ] && res="INCOMPLETE(TIMEOUT 3000s)"
  rss=$(grep MAXRSS_KB $E/run2.$crate.$h.txt | awk "{print \$2}")
  chk=$(grep -E "\*\* [0-9]+ of [0-9]+ failed" $E/run2.$crate.$h.txt | tail -1)
  echo "$crate $h rc=$rc ${res:-NO_RESULT} $(( $(date +%s)-start ))s maxrss_kb=$rss $chk $(grep -m3 'Failed Checks' $E/run2.$crate.$h.txt | tr '\n' ' ')" | tee -a $E/SUMMARY_run2.txt; }
: > $E/SUMMARY_run2.txt
run cathedral-witness proofs::v2_defective_witness_without_fork_check_refuses_rewrites
run cathedral-witness proofs::v2_recorded_positions_cannot_be_rewritten
run cathedral-witness proofs::v2_accepted_submissions_are_append_only_extensions
run cathedral-policy proofs::v2_canonical_encoding_is_injective_one_rule --no-default-features
run cathedral-policy proofs::canonical_encoding_is_injective --no-default-features
echo DONE >> $E/SUMMARY_run2.txt
