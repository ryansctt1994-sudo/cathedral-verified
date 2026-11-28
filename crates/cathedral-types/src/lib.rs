//! Cathedral Runtime v0 — canonical types, encoding, commitments and signatures.
//!
//! Canonical encoding (normative; see docs/CANONICAL_ENCODING.md):
//!   bytes(b) = u32_be(len(b)) || b
//!   u64(n)   = u64_be(n)
//!   Every structure starts with bytes(<structure tag>) and lists its fields in a fixed order.
//! Commitments are BLAKE3 in derive_key mode with a per-purpose context string (domain separation).
//! Signatures are Ed25519 (verify_strict) over the canonical encoding of a signing structure.

use serde::{Deserialize, Serialize};

pub type H32 = [u8; 32];

pub mod ctx {
    pub const STATE_ROOT: &str = "cathedral-runtime v0 state-root";
    pub const VALUE: &str = "cathedral-runtime v0 value";
    pub const PROPOSAL: &str = "cathedral-runtime v0 proposal";
    pub const GRANT: &str = "cathedral-runtime v0 grant";
    pub const EXEC: &str = "cathedral-runtime v0 execution-commitment";
    pub const GENESIS: &str = "cathedral-runtime v0 genesis";
}

pub mod tag {
    pub const STATE: &str = "cathedral v0 state";
    pub const PROPOSAL: &str = "cathedral v0 proposal";
    pub const GRANT: &str = "cathedral v0 grant";
    pub const SIGNED_GRANT: &str = "cathedral v0 signed-grant";
    pub const EXEC: &str = "cathedral v0 exec";
    pub const OBS: &str = "cathedral v0 observation";
    pub const REVOCATION: &str = "cathedral v0 revocation";
    pub const CHECKPOINT: &str = "cathedral v0 checkpoint";
    pub const SIG_GRANT: &str = "cathedral v0 sig grant";
    pub const SIG_OBS: &str = "cathedral v0 sig observation";
    pub const SIG_REVOCATION: &str = "cathedral v0 sig revocation";
    pub const SIG_CHECKPOINT: &str = "cathedral v0 sig checkpoint";
}

/// Canonical encoder.
pub struct Enc(Vec<u8>);
impl Enc {
    pub fn new(tag: &str) -> Self { let mut e = Enc(Vec::new()); e.put_bytes(tag.as_bytes()); e }
    pub fn put_bytes(&mut self, b: &[u8]) -> &mut Self {
        let n = u32::try_from(b.len()).expect("field longer than u32::MAX");
        self.0.extend_from_slice(&n.to_be_bytes()); self.0.extend_from_slice(b); self
    }
    pub fn put_u64(&mut self, n: u64) -> &mut Self { self.0.extend_from_slice(&n.to_be_bytes()); self }
    pub fn finish(&mut self) -> Vec<u8> { std::mem::take(&mut self.0) }
}

pub fn hash(context: &str, data: &[u8]) -> H32 { blake3::derive_key(context, data) }
pub fn genesis() -> H32 { hash(ctx::GENESIS, b"") }
pub fn value_hash(v: &[u8]) -> H32 { hash(ctx::VALUE, v) }

/// State root over entries sorted by key (byte order). Caller must pass sorted, unique keys.
pub fn state_root(sorted: &[(String, Vec<u8>)]) -> H32 {
    let mut e = Enc::new(tag::STATE);
    e.put_u64(sorted.len() as u64);
    for (k, v) in sorted { e.put_bytes(k.as_bytes()); e.put_bytes(v); }
    hash(ctx::STATE_ROOT, &e.finish())
}

/// State root of `state` after setting `key = value` (pure; used by proposers and the verifier).
pub fn root_after_set(state: &[(String, Vec<u8>)], key: &str, value: &[u8]) -> H32 {
    let mut v: Vec<(String, Vec<u8>)> = state.iter().filter(|(k, _)| k != key).cloned().collect();
    v.push((key.to_string(), value.to_vec()));
    v.sort_by(|a, b| a.0.as_bytes().cmp(b.0.as_bytes()));
    state_root(&v)
}

// ---------------------------------------------------------------- hex serde helpers
pub mod hexser {
    use serde::{de::Error, Deserialize, Deserializer, Serializer};
    pub fn ser<S: Serializer, T: AsRef<[u8]>>(v: &T, s: S) -> Result<S::Ok, S::Error> { s.serialize_str(&hex::encode(v)) }
    pub fn de_vec<'d, D: Deserializer<'d>>(d: D) -> Result<Vec<u8>, D::Error> {
        hex::decode(String::deserialize(d)?).map_err(D::Error::custom)
    }
    pub fn de_arr<'d, D: Deserializer<'d>, const N: usize>(d: D) -> Result<[u8; N], D::Error> {
        let v = de_vec(d)?; v.try_into().map_err(|_| D::Error::custom("wrong length"))
    }
}

// ---------------------------------------------------------------- proposal
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Proposal {
    pub key: String,
    #[serde(serialize_with = "hexser::ser", deserialize_with = "hexser::de_vec")]
    pub value: Vec<u8>,
    /// Root the proposer claims the state will have after the SET (checked, never trusted).
    #[serde(serialize_with = "hexser::ser", deserialize_with = "hexser::de_arr")]
    pub claimed_post_root: H32,
}
impl Proposal {
    pub fn canonical(&self) -> Vec<u8> {
        Enc::new(tag::PROPOSAL).put_bytes(b"SET").put_bytes(self.key.as_bytes()).put_bytes(&self.value).put_bytes(&self.claimed_post_root).finish()
    }
    pub fn hash(&self) -> H32 { hash(ctx::PROPOSAL, &self.canonical()) }
}

// ---------------------------------------------------------------- grant
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Grant {
    pub version: u64,
    #[serde(serialize_with = "hexser::ser", deserialize_with = "hexser::de_arr")]
    pub grant_id: [u8; 16],
    #[serde(serialize_with = "hexser::ser", deserialize_with = "hexser::de_arr")]
    pub issuer: H32,
    pub key: String,
    #[serde(serialize_with = "hexser::ser", deserialize_with = "hexser::de_arr")]
    pub value_hash: H32,
    /// Trusted prior-state root this authorization is valid for (CAT-I04).
    #[serde(serialize_with = "hexser::ser", deserialize_with = "hexser::de_arr")]
    pub prior_root: H32,
    /// Unix seconds; the grant is invalid strictly after this time.
    pub not_after: u64,
}
impl Grant {
    pub fn canonical(&self) -> Vec<u8> {
        Enc::new(tag::GRANT).put_u64(self.version).put_bytes(&self.grant_id).put_bytes(&self.issuer).put_bytes(self.key.as_bytes())
            .put_bytes(&self.value_hash).put_bytes(&self.prior_root).put_u64(self.not_after).finish()
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedGrant {
    pub grant: Grant,
    #[serde(serialize_with = "hexser::ser", deserialize_with = "hexser::de_arr")]
    pub sig: [u8; 64],
}
impl SignedGrant {
    pub fn signing_message(g: &Grant) -> Vec<u8> { Enc::new(tag::SIG_GRANT).put_bytes(&g.canonical()).finish() }
    pub fn signature_valid(&self) -> bool { verify(&self.grant.issuer, &Self::signing_message(&self.grant), &self.sig) }
    pub fn hash(&self) -> H32 {
        hash(ctx::GRANT, &Enc::new(tag::SIGNED_GRANT).put_bytes(&self.grant.canonical()).put_bytes(&self.sig).finish())
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Revocation {
    #[serde(serialize_with = "hexser::ser", deserialize_with = "hexser::de_arr")]
    pub grant_id: [u8; 16],
    #[serde(serialize_with = "hexser::ser", deserialize_with = "hexser::de_arr")]
    pub issuer: H32,
    #[serde(serialize_with = "hexser::ser", deserialize_with = "hexser::de_arr")]
    pub sig: [u8; 64],
}
impl Revocation {
    pub fn signing_message(grant_id: &[u8; 16], issuer: &H32) -> Vec<u8> {
        let body = Enc::new(tag::REVOCATION).put_bytes(grant_id).put_bytes(issuer).finish();
        Enc::new(tag::SIG_REVOCATION).put_bytes(&body).finish()
    }
    pub fn signature_valid(&self) -> bool { verify(&self.issuer, &Self::signing_message(&self.grant_id, &self.issuer), &self.sig) }
}

// ---------------------------------------------------------------- dual commitment
/// Deterministic execution commitment: reproducible from inputs, no clock or host data.
pub fn execution_commitment(seq: u64, prev: &H32, prior: &H32, proposal_hash: &H32, grant_hash: &H32, post: &H32) -> H32 {
    let e = Enc::new(tag::EXEC).put_u64(seq).put_bytes(prev).put_bytes(prior).put_bytes(proposal_hash).put_bytes(grant_hash).put_bytes(post).finish();
    hash(ctx::EXEC, &e)
}
/// Observation commitment message: binds the execution commitment to time and runtime identity; signed.
pub fn observation_message(exec: &H32, observed_at: u64, runtime_pub: &H32) -> Vec<u8> {
    let body = Enc::new(tag::OBS).put_bytes(exec).put_u64(observed_at).put_bytes(runtime_pub).finish();
    Enc::new(tag::SIG_OBS).put_bytes(&body).finish()
}
pub fn checkpoint_message(seq: u64, head: &H32, anchor_pub: &H32) -> Vec<u8> {
    let body = Enc::new(tag::CHECKPOINT).put_u64(seq).put_bytes(head).put_bytes(anchor_pub).finish();
    Enc::new(tag::SIG_CHECKPOINT).put_bytes(&body).finish()
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Receipt {
    pub seq: u64,
    #[serde(serialize_with = "hexser::ser", deserialize_with = "hexser::de_arr")]
    pub prev: H32,
    #[serde(serialize_with = "hexser::ser", deserialize_with = "hexser::de_arr")]
    pub exec_commitment: H32,
    #[serde(serialize_with = "hexser::ser", deserialize_with = "hexser::de_arr")]
    pub prior_root: H32,
    #[serde(serialize_with = "hexser::ser", deserialize_with = "hexser::de_arr")]
    pub post_root: H32,
    pub proposal: Proposal,
    pub grant: SignedGrant,
    pub observed_at: u64,
    #[serde(serialize_with = "hexser::ser", deserialize_with = "hexser::de_arr")]
    pub runtime_pub: H32,
    #[serde(serialize_with = "hexser::ser", deserialize_with = "hexser::de_arr")]
    pub obs_sig: [u8; 64],
    /// Whether the independent anchor accepted this head at commit time.
    pub anchored: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedCheckpoint {
    pub seq: u64,
    #[serde(serialize_with = "hexser::ser", deserialize_with = "hexser::de_arr")]
    pub head: H32,
    #[serde(serialize_with = "hexser::ser", deserialize_with = "hexser::de_arr")]
    pub anchor_pub: H32,
    #[serde(serialize_with = "hexser::ser", deserialize_with = "hexser::de_arr")]
    pub sig: [u8; 64],
}
impl SignedCheckpoint {
    pub fn valid_for(&self, expected_anchor: &H32) -> bool {
        &self.anchor_pub == expected_anchor && verify(&self.anchor_pub, &checkpoint_message(self.seq, &self.head, &self.anchor_pub), &self.sig)
    }
}

// ---------------------------------------------------------------- Ed25519
pub fn new_secret() -> [u8; 32] { let mut k = [0u8; 32]; getrandom::getrandom(&mut k).expect("OS randomness"); k }
pub fn new_id16() -> [u8; 16] { let mut k = [0u8; 16]; getrandom::getrandom(&mut k).expect("OS randomness"); k }
pub fn public_key(secret: &[u8; 32]) -> H32 { ed25519_dalek::SigningKey::from_bytes(secret).verifying_key().to_bytes() }
pub fn sign(secret: &[u8; 32], msg: &[u8]) -> [u8; 64] {
    use ed25519_dalek::Signer;
    ed25519_dalek::SigningKey::from_bytes(secret).sign(msg).to_bytes()
}
pub fn verify(public: &H32, msg: &[u8], sig: &[u8; 64]) -> bool {
    match ed25519_dalek::VerifyingKey::from_bytes(public) {
        Ok(vk) => vk.verify_strict(msg, &ed25519_dalek::Signature::from_bytes(sig)).is_ok(),
        Err(_) => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn domain_separation_distinguishes_contexts() {
        assert_ne!(hash(ctx::STATE_ROOT, b"x"), hash(ctx::PROPOSAL, b"x"));
    }
    #[test]
    fn state_root_binds_keys_values_and_length_prefixes() {
        let a = state_root(&[("ab".into(), b"c".to_vec())]);
        let b = state_root(&[("a".into(), b"bc".to_vec())]);
        assert_ne!(a, b, "length prefixes must prevent key/value boundary ambiguity");
        assert_ne!(state_root(&[]), a);
    }
    #[test]
    fn sign_verify_roundtrip_and_reject() {
        let sk = new_secret(); let pk = public_key(&sk);
        let s = sign(&sk, b"m");
        assert!(verify(&pk, b"m", &s));
        assert!(!verify(&pk, b"n", &s));
        assert!(!verify(&public_key(&new_secret()), b"m", &s));
    }
}
