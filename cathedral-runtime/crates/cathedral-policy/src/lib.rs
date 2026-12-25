//! Cathedral LAW — the deterministic constitutional policy evaluator (roadmap step 02).
//!
//! * No dependencies, no I/O, no clock, no randomness: the same (policy, proposal) always yields the same decision.
//! * **Default denial:** a key that no rule permits is refused (`NoMatchingRule`).
//! * **Constitutional constraints** are hard-coded here and checked *before* any rule, so no installed policy can
//!   override them (`KeyEmpty`, `KeyTooLong`, `KeyCharset`, `KeyReserved`, `ValueTooLong`).
//! * A decision is **admissibility only**. `Allow` is not an authorization: the core still requires a valid,
//!   unconsumed, unrevoked issuer grant bound to the same policy digest and authority epoch, evaluated inside the
//!   commit transaction.
//!
//! Canonical policy encoding (normative, `docs/CANONICAL_ENCODING.md` §policy):
//!   bytes("cathedral v1 policy") || u64(version) || u64(n_rules) || for each rule: bytes(key_prefix) || u64(max_value_len)
//! where bytes(b) = u32_be(len b) || b and u64(n) = u64_be(n).
#![cfg_attr(not(test), no_std)]
extern crate alloc;
use alloc::{string::String, vec::Vec};

/// Constitutional limits (non-overridable).
pub const MAX_KEY_LEN: usize = 128;
pub const MAX_VALUE_LEN: usize = 65_536;
pub const RESERVED_PREFIX: &str = "cathedral/";
pub const MAX_RULES: usize = 64;

#[derive(Clone, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct Rule {
    /// The rule applies to every key that starts with this prefix ("" matches every key).
    pub key_prefix: String,
    /// Largest value this rule admits (further capped by the constitution's MAX_VALUE_LEN).
    pub max_value_len: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct Policy {
    /// Human-assigned revision label; recorded, never interpreted as authority.
    pub version: u64,
    /// Ordered; the FIRST rule whose prefix matches decides.
    pub rules: Vec<Rule>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub enum Verdict { Allow, Deny }

/// Structured reason codes. The numeric codes are part of the evidence format.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub enum ReasonCode {
    Allowed = 0,
    NoMatchingRule = 1,
    RuleValueTooLong = 2,
    KeyEmpty = 10,
    KeyTooLong = 11,
    KeyCharset = 12,
    KeyReserved = 13,
    ValueTooLong = 14,
    PolicyMalformed = 20,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Decision { pub verdict: Verdict, pub reason: ReasonCode }
impl Decision {
    const fn deny(reason: ReasonCode) -> Self { Decision { verdict: Verdict::Deny, reason } }
    pub fn allowed(&self) -> bool { matches!(self.verdict, Verdict::Allow) }
}

fn key_char_ok(c: u8) -> bool { c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, b'.' | b'_' | b'/' | b'-') }

/// The constitution: checked first, independent of any installed policy.
pub fn constitutional_check(key: &str, value_len: usize) -> Option<ReasonCode> {
    let k = key.as_bytes();
    if k.is_empty() { return Some(ReasonCode::KeyEmpty); }
    if k.len() > MAX_KEY_LEN { return Some(ReasonCode::KeyTooLong); }
    if !k.iter().all(|c| key_char_ok(*c)) { return Some(ReasonCode::KeyCharset); }
    if key.starts_with(RESERVED_PREFIX) { return Some(ReasonCode::KeyReserved); }
    if value_len > MAX_VALUE_LEN { return Some(ReasonCode::ValueTooLong); }
    None
}

/// A policy is well-formed if it is small and none of its prefixes is itself constitutionally invalid.
/// (A rule cannot "open" the reserved namespace: the constitution is checked before rules anyway.)
pub fn well_formed(p: &Policy) -> bool {
    p.rules.len() <= MAX_RULES
        && p.rules.iter().all(|r| r.key_prefix.len() <= MAX_KEY_LEN && r.key_prefix.bytes().all(key_char_ok))
}

/// Deterministic admissibility decision for SET(key, value).
pub fn evaluate(p: &Policy, key: &str, value_len: usize) -> Decision {
    if !well_formed(p) { return Decision::deny(ReasonCode::PolicyMalformed); }
    if let Some(r) = constitutional_check(key, value_len) { return Decision::deny(r); }
    for rule in &p.rules {
        if key.starts_with(rule.key_prefix.as_str()) {
            if (value_len as u64) > rule.max_value_len { return Decision::deny(ReasonCode::RuleValueTooLong); }
            return Decision { verdict: Verdict::Allow, reason: ReasonCode::Allowed };
        }
    }
    Decision::deny(ReasonCode::NoMatchingRule)
}

fn put_bytes(out: &mut Vec<u8>, b: &[u8]) {
    let n = u32::try_from(b.len()).expect("field longer than u32::MAX");
    out.extend_from_slice(&n.to_be_bytes()); out.extend_from_slice(b);
}
pub const POLICY_TAG: &str = "cathedral v1 policy";
/// Canonical encoding (the policy digest is BLAKE3-derive_key over these bytes; see cathedral-types).
pub fn canonical(p: &Policy) -> Vec<u8> {
    let mut out = Vec::new();
    put_bytes(&mut out, POLICY_TAG.as_bytes());
    out.extend_from_slice(&p.version.to_be_bytes());
    out.extend_from_slice(&(p.rules.len() as u64).to_be_bytes());
    for r in &p.rules { put_bytes(&mut out, r.key_prefix.as_bytes()); out.extend_from_slice(&r.max_value_len.to_be_bytes()); }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    fn pol(rules: &[(&str, u64)]) -> Policy { Policy { version: 1, rules: rules.iter().map(|(p, m)| Rule { key_prefix: (*p).into(), max_value_len: *m }).collect() } }
    #[test]
    fn default_deny_and_first_match() {
        let p = pol(&[("research/", 16), ("", 4)]);
        assert_eq!(evaluate(&pol(&[]), "a", 1).reason, ReasonCode::NoMatchingRule);
        assert!(evaluate(&p, "research/x", 16).allowed());
        assert_eq!(evaluate(&p, "research/x", 17).reason, ReasonCode::RuleValueTooLong);
        assert!(evaluate(&p, "mode", 4).allowed());
        assert_eq!(evaluate(&p, "mode", 5).reason, ReasonCode::RuleValueTooLong);
    }
    #[test]
    fn constitution_overrides_every_policy() {
        let open = pol(&[("", u64::MAX)]);
        assert_eq!(evaluate(&open, "", 0).reason, ReasonCode::KeyEmpty);
        assert_eq!(evaluate(&open, "cathedral/root", 0).reason, ReasonCode::KeyReserved);
        assert_eq!(evaluate(&open, "Bad", 0).reason, ReasonCode::KeyCharset);
        assert_eq!(evaluate(&open, &"a".repeat(129), 0).reason, ReasonCode::KeyTooLong);
        assert_eq!(evaluate(&open, "a", MAX_VALUE_LEN + 1).reason, ReasonCode::ValueTooLong);
        let explicit = pol(&[("cathedral/", u64::MAX)]);
        assert_eq!(evaluate(&explicit, "cathedral/x", 0).reason, ReasonCode::KeyReserved);
    }
    #[test]
    fn constitutional_limits_are_inclusive() { // mutation run 3 survivors policy:74, policy:77 (> vs >=)
        let open = pol(&[("", u64::MAX)]);
        assert!(evaluate(&open, &"a".repeat(MAX_KEY_LEN), 1).allowed(), "a key of exactly MAX_KEY_LEN is allowed");
        assert!(evaluate(&open, "a", MAX_VALUE_LEN).allowed(), "a value of exactly MAX_VALUE_LEN is allowed");
    }
    #[test]
    fn malformed_policy_denies_everything() {
        let bad = pol(&[("UPPER", 10)]);
        assert_eq!(evaluate(&bad, "a", 1).reason, ReasonCode::PolicyMalformed);
    }
    #[test]
    fn canonical_encoding_distinguishes_rule_boundaries() {
        assert_ne!(canonical(&pol(&[("ab", 1)])), canonical(&pol(&[("a", 1), ("b", 1)])));
        assert_ne!(canonical(&pol(&[("a", 1)])), canonical(&Policy { version: 2, ..pol(&[("a", 1)]) }));
    }
}

#[cfg(kani)]
mod proofs;
