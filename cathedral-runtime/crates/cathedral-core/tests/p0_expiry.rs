//! P0.4: grant expiry is decided at the commit's linearization point, with the clock read there. (The service-level test with a
//! real lock wait is p02 in services/cathedral/tests/p0_operational.rs.)
use cathedral_anchor::LocalAnchor;
use cathedral_core::{Config, Core, Refusal};
use cathedral_issuer::{AuthorityContext, Issuer};
use cathedral_types::*;
use std::cell::Cell;

#[test]
fn x01_expiry_uses_the_time_read_inside_the_transaction() {
    let dir = std::env::temp_dir().join(format!("cathedral-p0x-{}", hex::encode(new_id16()))); std::fs::create_dir_all(&dir).unwrap();
    let (issuer, runtime, anchor, governor, veto) = (Issuer::generate(), new_secret(), new_secret(), new_secret(), new_secret());
    let genesis = SignedControl::new(&governor, ControlBody::InstallPolicy { epoch: 1, prev_policy_digest: [0; 32],
        policy: Policy { version: 1, rules: vec![Rule { key_prefix: String::new(), max_value_len: 64 }] } });
    let cfg = Config { db: dir.join("core.db"), issuer_pub: issuer.public(), runtime_secret: runtime, anchor_pub: public_key(&anchor),
        governor_pub: public_key(&governor), veto_pub: public_key(&veto), genesis_policy: genesis, witness_pub: None };
    let mut c = Core::open(cfg, Box::new(LocalAnchor::open(&dir.join("anchor.db"), anchor).unwrap())).unwrap();
    let t0 = 1_900_000_000u64;
    let grant = |c: &Core, v: &[u8]| { let (e, root, a) = c.snapshot().unwrap();
        (Proposal { key: "k".into(), value: v.to_vec(), claimed_post_root: root_after_set(&e, "k", v) },
         issuer.issue_set(root, "k", v, t0, &AuthorityContext { policy_digest: a.policy_digest, authority_epoch: a.epoch })) };
    // the clock reads t0 (valid, at not_after) when the request arrives, and t0 + 1 once the lock is held
    let reads = Cell::new(0u32);
    let clock = || { reads.set(reads.get() + 1); if reads.get() == 1 { t0 } else { t0 + 1 } };
    let (p, g) = grant(&c, b"1");
    assert_eq!(c.submit_with_clock(&p, Some(&g), &clock).unwrap_err(), Refusal::Expired);
    assert_eq!(c.journal_len().unwrap(), 0, "nothing committed");
    // negative control: a clock that stays at not_after commits, and the observation time is the in-transaction reading
    let steady = || t0;
    let r = c.submit_with_clock(&p, Some(&g), &steady).unwrap();
    assert_eq!(r.observed_at, t0);
    // a clock that goes backwards between the two readings cannot move the observation time earlier than the arrival reading
    let (p, g) = grant(&c, b"2");
    let reads = Cell::new(0u32);
    let back = || { reads.set(reads.get() + 1); if reads.get() == 1 { t0 } else { t0 - 100 } };
    assert_eq!(c.submit_with_clock(&p, Some(&g), &back).unwrap().observed_at, t0);
}
