//! Ledger verifier: replays an exported ledger from genesis using ONLY the package contents and the expected
//! public keys. It trusts no stored root, commitment or authority field; every one is recomputed (CAT-I16).
//!
//! Beyond MVP-001 it replays authority: policy installations, veto engage/release and revocations, in ledger order,
//! and requires every transition to have been admissible under the authority state at ITS position:
//! veto released, grant not yet revoked, epoch and policy digest current, Cathedral Law `Allow`.
//! A commit that slipped past a veto ordered before it (the C-GATE-001 race) therefore fails replay.
use cathedral_types::*;
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

pub const FORMAT: &str = "cathedral-runtime-repro-v1";

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)] // F-Q-02 defence in depth: a renamed / misspelt field is an error, not a silent omission
pub struct ReproPackage {
    pub format: String,
    #[serde(serialize_with = "hexser::ser", deserialize_with = "hexser::de_arr")]
    pub issuer_pub: H32,
    #[serde(serialize_with = "hexser::ser", deserialize_with = "hexser::de_arr")]
    pub runtime_pub: H32,
    #[serde(serialize_with = "hexser::ser", deserialize_with = "hexser::de_arr")]
    pub governor_pub: H32,
    #[serde(serialize_with = "hexser::ser", deserialize_with = "hexser::de_arr")]
    pub veto_pub: H32,
    pub genesis_policy: SignedControl,
    pub anchor_checkpoint: Option<SignedCheckpoint>,
    /// The external witness's latest checkpoint, if any (C-CUSTODY-001). Checked only against a pinned witness key.
    #[serde(default)]
    pub witness_checkpoint: Option<WitnessCheckpoint>,
    pub entries: Vec<LedgerEntry>,
}

/// EXTERNALLY WITNESSED prefix: the package must contain the witnessed head at the witness's position.
/// Returns how many entries are witnessed; the rest are LOCALLY_COMMITTED only. `cp` must come from the witness
/// itself (or be checked against its pinned key), never trusted merely because it is inside the package.
pub fn check_witnessed(pkg: &ReproPackage, cp: &WitnessCheckpoint, witness_pub: &H32) -> Result<u64, String> {
    if !cp.valid_for(witness_pub) { return Err("witness checkpoint signature invalid".into()); }
    if cp.seq == 0 { return Ok(0); }
    let at = usize::try_from(cp.seq - 1).ok().and_then(|i| pkg.entries.get(i)).map(|e| e.exec());
    if at != Some(cp.head) { return Err(format!("package disagrees with the witness at seq {}", cp.seq)); }
    Ok(cp.seq)
}

/// Expected keys, supplied out of band (never read from the package).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Keys { pub issuer: H32, pub runtime: H32, pub governor: H32, pub veto: H32, pub genesis_policy: SignedControl }

#[derive(Debug, PartialEq, Eq)]
pub struct Verified {
    pub entries: u64,
    pub transitions: u64,
    pub final_root: H32,
    pub head: H32,
    pub state: Vec<(String, Vec<u8>)>,
    pub consumed: BTreeSet<[u8; 16]>,
    pub revoked: BTreeSet<[u8; 16]>,
    pub epoch: u64,
    pub policy: Policy,
    pub policy_digest: H32,
    pub veto_seq: u64,
    pub veto_active: bool,
}

pub fn verify(pkg: &ReproPackage, keys: &Keys, anchor_pub: Option<&H32>) -> Result<Verified, String> {
    if pkg.format != FORMAT { return Err(format!("unknown package format {}", pkg.format)); }
    if pkg.issuer_pub != keys.issuer { return Err("issuer key differs from expected".into()); }
    if pkg.runtime_pub != keys.runtime { return Err("runtime key differs from expected".into()); }
    if pkg.governor_pub != keys.governor || pkg.veto_pub != keys.veto { return Err("governance keys differ from expected".into()); }
    if pkg.genesis_policy != keys.genesis_policy { return Err("genesis policy differs from expected".into()); }
    let g0 = &keys.genesis_policy;
    let mut policy = match &g0.body {
        ControlBody::InstallPolicy { epoch: 1, prev_policy_digest, policy } if *prev_policy_digest == [0u8; 32]
            && g0.signer == keys.governor && g0.signature_valid() && cathedral_policy::well_formed(policy) => policy.clone(),
        _ => return Err("genesis policy is not a governor-signed InstallPolicy at epoch 1".into()),
    };
    let mut pdig = policy_digest(&policy);
    let (mut epoch, mut veto_seq, mut veto_active) = (1u64, 0u64, false);
    let mut state: Vec<(String, Vec<u8>)> = Vec::new();
    let mut prev = genesis();
    let mut consumed = BTreeSet::new();
    let mut revoked = BTreeSet::new();
    let mut transitions = 0u64;
    for (i, entry) in pkg.entries.iter().enumerate() {
        let n = i as u64 + 1;
        if entry.seq() != n { return Err(format!("entry {i}: seq {} != expected {n}", entry.seq())); }
        if entry.prev() != prev { return Err(format!("seq {n}: predecessor link broken")); }
        match entry {
            LedgerEntry::Control(c) => {
                let exec = control_commitment(n, &prev, &c.control.hash());
                if c.exec_commitment != exec { return Err(format!("seq {n}: control commitment does not recompute")); }
                if c.runtime_pub != keys.runtime || !cathedral_types::verify(&keys.runtime, &observation_message(&exec, c.observed_at, &keys.runtime), &c.obs_sig) {
                    return Err(format!("seq {n}: observation signature invalid"));
                }
                if !c.control.signature_valid() { return Err(format!("seq {n}: control signature invalid")); }
                match &c.control.body {
                    ControlBody::InstallPolicy { epoch: e, prev_policy_digest, policy: p } => {
                        if c.control.signer != keys.governor { return Err(format!("seq {n}: policy not installed by the governor")); }
                        if *e != epoch + 1 || *prev_policy_digest != pdig || !cathedral_policy::well_formed(p) {
                            return Err(format!("seq {n}: policy installation out of order or malformed"));
                        }
                        epoch = *e; policy = p.clone(); pdig = policy_digest(&policy);
                    }
                    ControlBody::Veto { veto_seq: s, engaged } => {
                        if c.control.signer != keys.veto { return Err(format!("seq {n}: veto not signed by the veto authority")); }
                        if *s != veto_seq + 1 { return Err(format!("seq {n}: veto out of order")); }
                        veto_seq = *s; veto_active = *engaged;
                    }
                    ControlBody::Revoke { grant_id } => {
                        if c.control.signer != keys.issuer { return Err(format!("seq {n}: revocation not signed by the issuer")); }
                        if !revoked.insert(*grant_id) { return Err(format!("seq {n}: duplicate revocation")); }
                    }
                }
                prev = exec;
            }
            LedgerEntry::Transition(e) => {
                let prior = state_root(&state);
                if e.prior_root != prior { return Err(format!("seq {n}: prior root does not match replayed state")); }
                let g = &e.grant;
                if g.grant.version != GRANT_VERSION { return Err(format!("seq {n}: grant version {} unsupported", g.grant.version)); }
                if g.grant.issuer != keys.issuer || !g.signature_valid() { return Err(format!("seq {n}: grant not validly signed by issuer")); }
                if g.grant.prior_root != prior { return Err(format!("seq {n}: grant not bound to replayed prior root")); }
                if g.grant.key != e.proposal.key || g.grant.value_hash != value_hash(&e.proposal.value) { return Err(format!("seq {n}: grant scope does not match proposal")); }
                if e.observed_at > g.grant.not_after { return Err(format!("seq {n}: grant used after expiry")); }
                if veto_active { return Err(format!("seq {n}: committed while the veto was engaged (veto_seq {veto_seq})")); }
                if revoked.contains(&g.grant.grant_id) { return Err(format!("seq {n}: grant was revoked before this commit")); }
                if g.grant.authority_epoch != epoch || g.grant.policy_digest != pdig { return Err(format!("seq {n}: grant not issued under the authority in force")); }
                if e.authority_epoch != epoch || e.policy_digest != pdig || e.veto_seq != veto_seq { return Err(format!("seq {n}: recorded authority state does not match replay")); }
                let d = cathedral_policy::evaluate(&policy, &e.proposal.key, e.proposal.value.len());
                if !d.allowed() { return Err(format!("seq {n}: Cathedral Law denies this transition ({:?})", d.reason)); }
                if !consumed.insert(g.grant.grant_id) { return Err(format!("seq {n}: grant reused")); }
                let post = root_after_set(&state, &e.proposal.key, &e.proposal.value);
                if e.post_root != post || e.proposal.claimed_post_root != post { return Err(format!("seq {n}: post root does not match replay")); }
                let exec = transition_commitment(n, &prev, &prior, &e.proposal.hash(), &g.hash(), &post, &pdig, epoch, veto_seq);
                if e.exec_commitment != exec { return Err(format!("seq {n}: execution commitment does not recompute")); }
                if e.runtime_pub != keys.runtime || !cathedral_types::verify(&keys.runtime, &observation_message(&exec, e.observed_at, &keys.runtime), &e.obs_sig) {
                    return Err(format!("seq {n}: observation signature invalid"));
                }
                state.retain(|(k, _)| k != &e.proposal.key);
                state.push((e.proposal.key.clone(), e.proposal.value.clone()));
                state.sort_by(|a, b| a.0.as_bytes().cmp(b.0.as_bytes()));
                prev = exec;
                transitions += 1;
            }
        }
    }
    // F-Q-02 (found by the package_tamper fuzzer; latent since MVP-001): an expected anchor key with NO checkpoint in
    // the package used to skip the anchor check (fail-open), so stripping the checkpoint allowed tail truncation.
    // Fail closed, as the independent Python verifier always did.
    if anchor_pub.is_some() && pkg.anchor_checkpoint.is_none() { return Err("anchor key given but package has no checkpoint".into()); }
    if let (Some(ap), Some(cp)) = (anchor_pub, &pkg.anchor_checkpoint) {
        if !cp.valid_for(ap) { return Err("anchor checkpoint signature invalid".into()); }
        let at = if cp.seq == 0 { Some(genesis()) } else { usize::try_from(cp.seq - 1).ok().and_then(|i| pkg.entries.get(i)).map(|e| e.exec()) };
        if at != Some(cp.head) { return Err(format!("journal disagrees with anchor checkpoint at seq {}", cp.seq)); }
    }
    Ok(Verified { entries: pkg.entries.len() as u64, transitions, final_root: state_root(&state), head: prev, state, consumed, revoked,
                  epoch, policy, policy_digest: pdig, veto_seq, veto_active })
}
