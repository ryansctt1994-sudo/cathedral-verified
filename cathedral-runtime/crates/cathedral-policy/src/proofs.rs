//! Kani bounded proofs for Cathedral Law (cargo kani -p cathedral-policy).
//! Bounds: <= 2 rules, prefixes and keys <= 3 bytes over an alphabet that includes invalid bytes, any u64 limits.
//! `defective_*` harnesses are NEGATIVE CONTROLS: they are expected to FAIL (Kani must find the counterexample).
use super::*;
use alloc::string::String;

const ALPHA: [u8; 6] = [b'a', b'b', b'/', b'A', b' ', 0xff];
fn any_str(max: usize) -> String {
    let n: usize = kani::any(); kani::assume(n <= max);
    let mut v = Vec::new();
    for _ in 0..max { let i: usize = kani::any(); kani::assume(i < ALPHA.len()); v.push(ALPHA[i]); }
    v.truncate(n);
    match String::from_utf8(v) { Ok(s) => s, Err(_) => { kani::assume(false); unreachable!() } }
}
fn any_policy() -> Policy {
    let n: usize = kani::any(); kani::assume(n <= 2);
    let mut rules = Vec::new();
    for _ in 0..2 { rules.push(Rule { key_prefix: any_str(3), max_value_len: kani::any() }); }
    rules.truncate(n);
    Policy { version: kani::any(), rules }
}

/// Allow implies: the constitution holds, some rule matches, and the first matching rule admits the length.
#[kani::proof]
#[kani::unwind(8)]
fn allow_implies_constitution_and_a_matching_rule() {
    let p = any_policy(); let key = any_str(3); let len: usize = kani::any();
    let d = evaluate(&p, &key, len);
    if d.allowed() {
        assert!(constitutional_check(&key, len).is_none());
        assert!(well_formed(&p));
        let first = p.rules.iter().find(|r| key.starts_with(r.key_prefix.as_str()));
        assert!(first.is_some_and(|r| (len as u64) <= r.max_value_len));
        assert!(d.reason == ReasonCode::Allowed);
    } else {
        assert!(d.reason != ReasonCode::Allowed);
    }
}

/// Default denial: with no rules nothing is admitted, whatever the key and length.
#[kani::proof]
#[kani::unwind(8)]
fn empty_policy_denies_everything() {
    let p = Policy { version: kani::any(), rules: Vec::new() };
    let key = any_str(3); let len: usize = kani::any();
    assert!(!evaluate(&p, &key, len).allowed());
}

/// No policy can admit a key that violates the constitution (here: the reserved namespace and charset).
#[kani::proof]
#[kani::unwind(8)]
fn no_policy_overrides_the_constitution() {
    let p = any_policy(); let key = any_str(3); let len: usize = kani::any();
    if constitutional_check(&key, len).is_some() { assert!(!evaluate(&p, &key, len).allowed()); }
}

/// Canonical policy encoding is injective (two different policies never share a digest preimage).
#[kani::proof]
#[kani::unwind(8)]
fn canonical_encoding_is_injective() {
    let a = any_policy(); let b = any_policy();
    if canonical(&a) == canonical(&b) { assert!(a == b); }
}

/// NEGATIVE CONTROL (expected FAIL): concatenation without length prefixes is NOT injective.
#[kani::proof]
#[kani::unwind(8)]
fn defective_unprefixed_encoding_is_injective() {
    fn enc(p: &Policy) -> Vec<u8> { let mut o = Vec::new(); for r in &p.rules { o.extend_from_slice(r.key_prefix.as_bytes()); } o }
    let a = any_policy(); let b = any_policy();
    if enc(&a) == enc(&b) { assert!(a.rules.iter().map(|r| &r.key_prefix).eq(b.rules.iter().map(|r| &r.key_prefix))); }
}

/// NEGATIVE CONTROL (expected FAIL): an evaluator that checks rules before the constitution lets a policy override it.
#[kani::proof]
#[kani::unwind(8)]
fn defective_rules_first_respects_the_constitution() {
    fn eval_rules_first(p: &Policy, key: &str, len: usize) -> bool {
        for r in &p.rules { if key.starts_with(r.key_prefix.as_str()) { return (len as u64) <= r.max_value_len; } }
        constitutional_check(key, len).is_none() && false
    }
    let p = any_policy(); let key = any_str(3); let len: usize = kani::any();
    if constitutional_check(&key, len).is_some() { assert!(!eval_rules_first(&p, &key, len)); }
}

/// Run 2: reduced-bound injectivity (run 1's 2-rule / 3-byte bound exhausted CBMC memory; that obligation stays
/// INCOMPLETE unless its own retry completes). Bound here: <= 1 rule, prefix <= 2 bytes, any version / limit.
#[kani::proof]
#[kani::unwind(8)]
fn v2_canonical_encoding_is_injective_one_rule() {
    fn one(max: usize) -> Policy {
        let n: usize = kani::any(); kani::assume(n <= 1);
        let mut rules = Vec::new();
        if n == 1 { rules.push(Rule { key_prefix: any_str(max), max_value_len: kani::any() }); }
        Policy { version: kani::any(), rules }
    }
    let a = one(2); let b = one(2);
    if canonical(&a) == canonical(&b) { assert!(a == b); }
}

// ---------------------------------------------------------------- run 3 (v3)
// v1 (2 rules, 3-byte prefixes) and v2 (1 rule, 2-byte prefix) exhausted CBMC memory (~13.5 GB) during symbolic
// execution; the generator ran UTF-8 validation over symbolic bytes (its alphabet includes 0xff). v3 uses an ASCII-only
// alphabet and builds the String without validation (sound: every byte is ASCII). Bound: <= 2 rules, prefix <= 2 bytes.
fn any_ascii(max: usize) -> String {
    const A: [u8; 4] = [b'a', b'b', b'/', b'A'];
    let n: usize = kani::any(); kani::assume(n <= max);
    let mut v = Vec::with_capacity(max);
    for _ in 0..max { let i: usize = kani::any(); kani::assume(i < A.len()); v.push(A[i]); }
    v.truncate(n);
    unsafe { String::from_utf8_unchecked(v) }
}
#[kani::proof]
#[kani::unwind(6)]
fn v3_canonical_encoding_is_injective_ascii() {
    fn pol() -> Policy {
        let n: usize = kani::any(); kani::assume(n <= 2);
        let mut rules = Vec::with_capacity(2);
        for _ in 0..2 { rules.push(Rule { key_prefix: any_ascii(2), max_value_len: kani::any() }); }
        rules.truncate(n);
        Policy { version: kani::any(), rules }
    }
    let a = pol(); let b = pol();
    if canonical(&a) == canonical(&b) { assert!(a == b); }
}
