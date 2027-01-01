# Failing-first record (tests run against PR #17 head 2598006 code before each fix)

## P0.1 veto delay (p01)
P01_VETO_LATENCY_MS 20065
panicked: a veto must not wait for slow or idle clients: took 20.065207315s
test p01_a_veto_is_not_held_up_by_slow_or_idle_clients ... FAILED

## P0.2 commit-before-anchor gap (p04, p05)
p04: assertion `left != right` failed: the same grant must not commit a second time:
  {"committed":{"anchored":true, ... "seq":2 ...}}   <- grant spent twice after restore; anchor then checkpointed the second spend
test p04_an_entry_lost_between_commit_and_anchor_is_not_spendable_twice ... FAILED
p05: (crash point after_prepare does not exist before the fix; the child commits and exits normally) assertion `left == right` failed
test p05_a_crash_between_prepare_and_commit_is_rolled_forward_whole ... FAILED

## P0.3 witness batching (w11, CATHEDRAL_WITNESS_BATCH=64, 300-entry backlog)
no request carries more than one batch: [300]
test w11_a_long_backlog_is_witnessed_in_bounded_batches ... FAILED
(the old core ignores the batch seam and sends the whole backlog in one request; the full-size effect is in perf/witness_backlog.md)

## P0.4 expiry at the commit boundary (p02)
a grant that expired before its commit's linearization point must not commit:
  {"committed":{... "not_after":1798832802 ... "observed_at":1798832801 ...}}   <- committed ~4 s after arrival, after expiry,
  recorded with the arrival time, so the verifiers accept it
test p02_a_grant_that_expires_while_its_commit_waits_for_the_lock_is_refused ... FAILED
