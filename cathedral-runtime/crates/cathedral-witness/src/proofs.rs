//! Kani bounded proofs for the witness append decision (cargo kani -p cathedral-witness).
//! Bounds: stored history <= 3, submissions <= 3 links, heads from a 3-value domain.
use super::*;

fn h(x: u8) -> H32 { [x; 32] }
fn any_head() -> H32 { let x: u8 = kani::any(); kani::assume(x < 3); h(x) }
fn any_link() -> LinkRecord { let seq: u64 = kani::any(); kani::assume(seq <= 5); LinkRecord { seq, prev: any_head(), head: any_head() } }

/// For any recorded history and any submission: Ok implies (1) every link at a recorded position matches it exactly,
/// (2) the appended links are contiguous from last+1 and chain by prev, so the result is an append-only extension.
#[kani::proof]
#[kani::unwind(5)]
fn accepted_submissions_are_append_only_extensions() {
    let g = h(9);
    let last: u64 = kani::any(); kani::assume(last <= 3);
    let stored_heads = [any_head(), any_head(), any_head()];
    let stored = |s: u64| -> Option<(H32, H32)> {
        if s == 0 || s > last { return None; }
        let i = (s - 1) as usize;
        Some((if i == 0 { g } else { stored_heads[i - 1] }, stored_heads[i]))
    };
    let n: usize = kani::any(); kani::assume(n <= 3);
    let links = [any_link(), any_link(), any_link()];
    let links = &links[..n];
    if let Ok(add) = decide_from(g, stored, last, links) {
        for l in links { if l.seq <= last { assert!(stored(l.seq) == Some((l.prev, l.head))); } }
        let mut expect = last + 1;
        let mut head = if last == 0 { g } else { stored_heads[(last - 1) as usize] };
        for l in add { assert!(l.seq == expect); assert!(l.prev == head); head = l.head; expect += 1; }
    }
}

/// No submission can make the witness accept a different head at a recorded position (no equivocation).
#[kani::proof]
#[kani::unwind(5)]
fn recorded_positions_cannot_be_rewritten() {
    let g = h(9);
    let recorded = (g, any_head());
    let stored = |s: u64| if s == 1 { Some(recorded) } else { None };
    let l = any_link();
    if l.seq == 1 && (l.prev, l.head) != recorded { assert!(decide_from(g, stored, 1, &[l]).is_err()); }
}

/// NEGATIVE CONTROL (expected FAIL): a witness that only checks contiguity (not recorded heads) accepts a rewrite.
#[kani::proof]
#[kani::unwind(5)]
fn defective_witness_without_fork_check_refuses_rewrites() {
    fn decide_defective(last: u64, l: &LinkRecord) -> bool { l.seq <= last || l.seq == last + 1 }
    let recorded_head = any_head();
    let l = any_link();
    if l.seq == 1 && l.head != recorded_head { assert!(!decide_defective(1, &l)); }
}

// ---------------------------------------------------------------- run 2 (v2): corrected unwind bound
// Run 1 used unwind(5); comparing 32-byte heads is a 32-iteration memcmp loop, so the bound was insufficient
// (the run-1 negative control reported an unwinding-assertion failure alongside its counterexample) and the
// main harness ran CBMC out of memory. v2: unwind(34), stored history <= 2, submissions <= 2 links.

#[kani::proof]
#[kani::unwind(34)]
fn v2_accepted_submissions_are_append_only_extensions() {
    let g = h(9);
    let last: u64 = kani::any(); kani::assume(last <= 2);
    let stored_heads = [any_head(), any_head()];
    let stored = |s: u64| -> Option<(H32, H32)> {
        if s == 0 || s > last { return None; }
        let i = (s - 1) as usize;
        Some((if i == 0 { g } else { stored_heads[i - 1] }, stored_heads[i]))
    };
    let n: usize = kani::any(); kani::assume(n <= 2);
    let links = [any_link(), any_link()];
    let links = &links[..n];
    if let Ok(add) = decide_from(g, stored, last, links) {
        for l in links { if l.seq <= last { assert!(stored(l.seq) == Some((l.prev, l.head))); } }
        let mut expect = last + 1;
        let mut head = if last == 0 { g } else { stored_heads[(last - 1) as usize] };
        for l in add { assert!(l.seq == expect); assert!(l.prev == head); head = l.head; expect += 1; }
    }
}

#[kani::proof]
#[kani::unwind(34)]
fn v2_recorded_positions_cannot_be_rewritten() {
    let g = h(9);
    let recorded = (g, any_head());
    let stored = |s: u64| if s == 1 { Some(recorded) } else { None };
    let l = any_link();
    if l.seq == 1 && (l.prev, l.head) != recorded { assert!(decide_from(g, stored, 1, &[l]).is_err()); }
}

/// NEGATIVE CONTROL (expected FAIL with ONLY the target assertion failing, no unwinding failure).
#[kani::proof]
#[kani::unwind(34)]
fn v2_defective_witness_without_fork_check_refuses_rewrites() {
    fn decide_defective(last: u64, l: &LinkRecord) -> bool { l.seq <= last || l.seq == last + 1 }
    let recorded_head = any_head();
    let l = any_link();
    if l.seq == 1 && l.head != recorded_head { assert!(!decide_defective(1, &l)); }
}

// ---------------------------------------------------------------- run 3 (v3): the generic kernel with u8 heads
// v2 with 32-byte heads still exhausted CBMC memory (peak 13.9 GB). `decide_generic` is the function production calls
// (via `decide_from`, H = [u8; 32]); here it is instantiated with H = u8. Correspondence: same source, different
// monomorphization; the code is generic only in `Copy + Eq` on heads, so byte width cannot change its control flow.
fn hv() -> u8 { let x: u8 = kani::any(); kani::assume(x < 4); x }

#[kani::proof]
#[kani::unwind(6)]
fn v3_generic_accepted_submissions_are_append_only_extensions() {
    let g: u8 = 9;
    let last: u64 = kani::any(); kani::assume(last <= 3);
    let sh = [hv(), hv(), hv()];
    let stored = |s: u64| -> Option<(u8, u8)> { if s == 0 || s > last { None } else { let i = (s - 1) as usize; Some((if i == 0 { g } else { sh[i - 1] }, sh[i])) } };
    let n: usize = kani::any(); kani::assume(n <= 3);
    let mk = || { let s: u64 = kani::any(); kani::assume(s <= 5); (s, hv(), hv()) };
    let links = [mk(), mk(), mk()]; let links = &links[..n];
    if let Ok(add) = decide_generic(g, stored, last, links) {
        for &(s, p, h) in links { if s <= last { assert!(stored(s) == Some((p, h))); } }
        let mut expect = last + 1; let mut head = if last == 0 { g } else { sh[(last - 1) as usize] };
        for i in add { let (s, p, h) = links[i]; assert!(s == expect); assert!(p == head); head = h; expect += 1; }
    }
}

/// NEGATIVE CONTROL (expected FAIL): the no-rewrite property applied to a kernel that skips the recorded-head
/// comparison. (A first draft asserted something independent of the kernel's output, which would fail for ANY kernel:
/// a vacuous control. Corrected before running.)
#[kani::proof]
#[kani::unwind(6)]
fn v3_defective_generic_kernel_refuses_rewrites() {
    fn defective(last: u64, links: &[(u64, u8, u8)]) -> Result<Vec<usize>, WitnessRefusal> {
        let mut c = last; let mut out = Vec::new();
        for (i, &(s, _, _)) in links.iter().enumerate() {
            if s <= c { continue; } // BUG under test: no comparison with the recorded (prev, head)
            if s != c + 1 { return Err(WitnessRefusal::Gap { expected: c + 1, got: s }); }
            out.push(i); c = s;
        }
        Ok(out)
    }
    let g: u8 = 9; let recorded = (g, hv());
    let l = (1u64, hv(), hv());
    if (l.1, l.2) != recorded {
        assert!(decide_generic(g, |s| if s == 1 { Some(recorded) } else { None }, 1, &[l]).is_err()); // the real kernel holds
        assert!(defective(1, &[l]).is_err()); // expected to FAIL: the defective kernel accepts the rewrite
    }
}
