//! P0.3: a witness that fell far behind catches up in bounded requests. The full-size measurement (a 120,000-entry backlog against
//! the real socket witness and its 16 MiB request limit) is examples/witness_backlog.rs; this test pins the mechanism quickly.
use cathedral_anchor::LocalAnchor;
use cathedral_core::{Config, Core};
use cathedral_issuer::{AuthorityContext, Issuer};
use cathedral_types::*;
use cathedral_witness::{LocalWitness, Witness, WitnessRefusal};
use std::sync::{Arc, Mutex};

/// Delegates to a real witness and records the size of every request.
struct Counting(LocalWitness, Arc<Mutex<Vec<usize>>>);
impl Witness for Counting {
    fn public(&self) -> H32 { self.0.public() }
    fn latest(&self) -> Result<Option<WitnessCheckpoint>, String> { self.0.latest() }
    fn witness(&self, l: &[LinkRecord]) -> Result<WitnessCheckpoint, WitnessRefusal> { self.1.lock().unwrap().push(l.len()); self.0.witness(l) }
}
fn now() -> u64 { std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs() }

#[test]
fn w11_a_long_backlog_is_witnessed_in_bounded_batches() {
    let dir = std::env::temp_dir().join(format!("cathedral-p0w-{}", hex::encode(new_id16()))); std::fs::create_dir_all(&dir).unwrap();
    let (issuer, runtime, anchor, governor, veto, witness) = (Issuer::generate(), new_secret(), new_secret(), new_secret(), new_secret(), new_secret());
    let genesis = SignedControl::new(&governor, ControlBody::InstallPolicy { epoch: 1, prev_policy_digest: [0; 32],
        policy: Policy { version: 1, rules: vec![Rule { key_prefix: String::new(), max_value_len: 64 }] } });
    let cfg = |w: bool| Config { db: dir.join("core.db"), issuer_pub: issuer.public(), runtime_secret: runtime, anchor_pub: public_key(&anchor),
        governor_pub: public_key(&governor), veto_pub: public_key(&veto), genesis_policy: genesis.clone(), witness_pub: w.then(|| public_key(&witness)) };
    let anchor_box = || Box::new(LocalAnchor::open(&dir.join("anchor.db"), anchor).unwrap());
    const N: u64 = 300; // several batches of 64 (CATHEDRAL_WITNESS_BATCH below; the production batch is 4096)
    std::env::set_var("CATHEDRAL_WITNESS_BATCH", "64"); // the only test in this binary
    {
        let mut c = Core::open(cfg(false), anchor_box()).unwrap();
        for i in 0..N {
            let (e, root, a) = c.snapshot().unwrap(); let v = i.to_be_bytes();
            let p = Proposal { key: "k".into(), value: v.to_vec(), claimed_post_root: root_after_set(&e, "k", &v) };
            let g = issuer.issue_set(root, "k", &v, now() + 3600, &AuthorityContext { policy_digest: a.policy_digest, authority_epoch: a.epoch });
            c.submit(&p, Some(&g), now()).unwrap();
        }
    }
    let sizes = Arc::new(Mutex::new(Vec::new()));
    let c = Core::open_witnessed(cfg(true), anchor_box(), Box::new(Counting(LocalWitness::open(&dir.join("w.db"), witness).unwrap(), sizes.clone()))).unwrap();
    assert_eq!(c.custody().unwrap().witnessed_seq, Some(N), "the witness caught up at open");
    let sizes = sizes.lock().unwrap().clone();
    eprintln!("W11_REQUEST_SIZES {sizes:?}");
    assert!(sizes.len() >= 5 && sizes.iter().all(|&n| n <= 64), "no request carries more than one batch: {sizes:?}");
}
