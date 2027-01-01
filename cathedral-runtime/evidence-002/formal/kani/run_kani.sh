#!/bin/bash
# CATHEDRAL-MVP-002-QUALIFICATION-001 P02: every Kani harness separately, 40-minute limit each.
cd "$(dirname "$0")/../../.."
E=evidence-002/formal/kani
run() { crate=$1; h=$2; shift 2
  start=$(date +%s); (cd crates/$crate && timeout 2400 cargo kani "$@" --harness "$h" 2>&1) > $E/$crate.$h.txt; rc=$?
  res=$(grep -E "^VERIFICATION:" $E/$crate.$h.txt | tail -1); [ $rc -eq 124 ] && res="TIMEOUT(2400s)"
  echo "$crate $h rc=$rc ${res:-NO_RESULT} $(( $(date +%s)-start ))s" | tee -a $E/SUMMARY.txt; }
: > $E/SUMMARY.txt
for h in proofs::defective_rules_first_respects_the_constitution proofs::defective_unprefixed_encoding_is_injective proofs::empty_policy_denies_everything \
         proofs::no_policy_overrides_the_constitution proofs::allow_implies_constitution_and_a_matching_rule proofs::canonical_encoding_is_injective; do
  run cathedral-policy $h --no-default-features; done
for h in proofs::defective_witness_without_fork_check_refuses_rewrites proofs::recorded_positions_cannot_be_rewritten proofs::accepted_submissions_are_append_only_extensions; do
  run cathedral-witness $h; done
echo DONE >> $E/SUMMARY.txt
