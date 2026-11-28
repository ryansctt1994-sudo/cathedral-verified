//! Journal verifier: replays an exported journal from genesis using ONLY the package contents and the
//! expected public keys. It trusts no stored root or commitment; every one is recomputed (CAT-I16).
use cathedral_types::*;
use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReproPackage {
    pub format: String,
    #[serde(serialize_with = "hexser::ser", deserialize_with = "hexser::de_arr")]
    pub issuer_pub: H32,
    #[serde(serialize_with = "hexser::ser", deserialize_with = "hexser::de_arr")]
    pub runtime_pub: H32,
    pub anchor_checkpoint: Option<SignedCheckpoint>,
    pub entries: Vec<Receipt>,
}

#[derive(Debug, PartialEq, Eq)]
pub struct Verified { pub entries: u64, pub final_root: H32, pub head: H32 }

pub fn verify(pkg: &ReproPackage, issuer_pub: &H32, runtime_pub: &H32, anchor_pub: Option<&H32>) -> Result<Verified, String> {
    if &pkg.issuer_pub != issuer_pub { return Err("issuer key differs from expected".into()); }
    if &pkg.runtime_pub != runtime_pub { return Err("runtime key differs from expected".into()); }
    let mut state: Vec<(String, Vec<u8>)> = Vec::new();
    let mut prev = genesis();
    let mut seen = std::collections::HashSet::new();
    for (i, e) in pkg.entries.iter().enumerate() {
        let n = i as u64 + 1;
        if e.seq != n { return Err(format!("entry {i}: seq {} != expected {n}", e.seq)); }
        if e.prev != prev { return Err(format!("seq {n}: predecessor link broken")); }
        let prior = state_root(&state);
        if e.prior_root != prior { return Err(format!("seq {n}: prior root does not match replayed state")); }
        let g = &e.grant;
        if &g.grant.issuer != issuer_pub || !g.signature_valid() { return Err(format!("seq {n}: grant not validly signed by issuer")); }
        if g.grant.prior_root != prior { return Err(format!("seq {n}: grant not bound to replayed prior root")); }
        if g.grant.key != e.proposal.key || g.grant.value_hash != value_hash(&e.proposal.value) { return Err(format!("seq {n}: grant scope does not match proposal")); }
        if e.observed_at > g.grant.not_after { return Err(format!("seq {n}: grant used after expiry")); }
        if !seen.insert(g.grant.grant_id) { return Err(format!("seq {n}: grant reused")); }
        let post = root_after_set(&state, &e.proposal.key, &e.proposal.value);
        if e.post_root != post || e.proposal.claimed_post_root != post { return Err(format!("seq {n}: post root does not match replay")); }
        let exec = execution_commitment(n, &prev, &prior, &e.proposal.hash(), &g.hash(), &post);
        if e.exec_commitment != exec { return Err(format!("seq {n}: execution commitment does not recompute")); }
        if &e.runtime_pub != runtime_pub || !cathedral_types::verify(runtime_pub, &observation_message(&exec, e.observed_at, runtime_pub), &e.obs_sig) {
            return Err(format!("seq {n}: observation signature invalid"));
        }
        state.retain(|(k, _)| k != &e.proposal.key);
        state.push((e.proposal.key.clone(), e.proposal.value.clone()));
        state.sort_by(|a, b| a.0.as_bytes().cmp(b.0.as_bytes()));
        prev = exec;
    }
    if let (Some(ap), Some(cp)) = (anchor_pub, &pkg.anchor_checkpoint) {
        if !cp.valid_for(ap) { return Err("anchor checkpoint signature invalid".into()); }
        let at = if cp.seq == 0 { Some(genesis()) } else { pkg.entries.get(cp.seq as usize - 1).map(|e| e.exec_commitment) };
        if at != Some(cp.head) { return Err(format!("journal disagrees with anchor checkpoint at seq {}", cp.seq)); }
    }
    Ok(Verified { entries: pkg.entries.len() as u64, final_root: state_root(&state), head: prev })
}
