//! Shared fixture for the fuzz targets: a fresh, fully keyed store on tmpfs.
use cathedral_anchor::LocalAnchor;
use cathedral_core::{verifier, Config, Core, Refusal};
use cathedral_issuer::{AuthorityContext, Issuer};
use cathedral_types::*;
use cathedral_witness::LocalWitness;
use std::path::PathBuf;

pub struct Fx { pub dir: PathBuf, pub issuer: Issuer, pub runtime: [u8; 32], pub anchor: [u8; 32], pub governor: [u8; 32], pub veto: [u8; 32],
                pub witness: [u8; 32], pub genesis: SignedControl }
pub fn open_policy() -> Policy { Policy { version: 1, rules: vec![Rule { key_prefix: String::new(), max_value_len: 64 }] } }
impl Fx {
    pub fn new() -> Fx {
        let base = if std::path::Path::new("/dev/shm").exists() { PathBuf::from("/dev/shm") } else { std::env::temp_dir() };
        let dir = base.join(format!("cathedral-fuzz-{}", hex::encode(new_id16())));
        std::fs::create_dir_all(&dir).unwrap();
        let governor = new_secret();
        let genesis = SignedControl::new(&governor, ControlBody::InstallPolicy { epoch: 1, prev_policy_digest: [0; 32], policy: open_policy() });
        Fx { dir, issuer: Issuer::generate(), runtime: new_secret(), anchor: new_secret(), governor, veto: new_secret(), witness: new_secret(), genesis }
    }
    pub fn cfg(&self, witnessed: bool) -> Config {
        Config { db: self.dir.join("core.db"), issuer_pub: self.issuer.public(), runtime_secret: self.runtime, anchor_pub: public_key(&self.anchor),
                 governor_pub: public_key(&self.governor), veto_pub: public_key(&self.veto), genesis_policy: self.genesis.clone(),
                 witness_pub: witnessed.then(|| public_key(&self.witness)) }
    }
    pub fn open(&self, witnessed: bool) -> Result<Core, Refusal> {
        let a = Box::new(LocalAnchor::open(&self.dir.join("anchor.db"), self.anchor).unwrap());
        if witnessed { Core::open_witnessed(self.cfg(true), a, Box::new(LocalWitness::open(&self.dir.join("witness.db"), self.witness).unwrap())) }
        else { Core::open(self.cfg(false), a) }
    }
    pub fn keys(&self) -> verifier::Keys {
        verifier::Keys { issuer: self.issuer.public(), runtime: public_key(&self.runtime), governor: public_key(&self.governor),
                         veto: public_key(&self.veto), genesis_policy: self.genesis.clone() }
    }
    pub fn request(&self, core: &Core, key: &str, value: &[u8]) -> (Proposal, SignedGrant) {
        let a = core.authority().unwrap();
        let p = Proposal { key: key.into(), value: value.to_vec(), claimed_post_root: root_after_set(&core.entries().unwrap(), key, value) };
        let g = self.issuer.issue_set(core.state_root().unwrap(), key, value, now() + 300, &AuthorityContext { policy_digest: a.policy_digest, authority_epoch: a.epoch });
        (p, g)
    }
}
impl Drop for Fx { fn drop(&mut self) { let _ = std::fs::remove_dir_all(&self.dir); } }
pub fn now() -> u64 { std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs() }
