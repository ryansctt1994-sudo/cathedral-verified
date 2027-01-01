//! P0.2 two-phase commit: recovery semantics and negative controls (library level; the crash tests are in the service's
//! p0_operational.rs, which kills a real process between the phases).
use cathedral_anchor::{Anchor, Intent, LocalAnchor};
use cathedral_core::{verifier, Config, Core, Refusal};
use cathedral_issuer::{AuthorityContext, Issuer};
use cathedral_types::*;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

struct Env { dir: PathBuf, issuer: Issuer, runtime: [u8; 32], anchor: [u8; 32], governor: [u8; 32], veto: [u8; 32], genesis: SignedControl }
impl Env {
    fn new() -> Env {
        let dir = std::env::temp_dir().join(format!("cathedral-2pc-{}", hex::encode(new_id16()))); std::fs::create_dir_all(&dir).unwrap();
        let governor = new_secret();
        let genesis = SignedControl::new(&governor, ControlBody::InstallPolicy { epoch: 1, prev_policy_digest: [0; 32],
            policy: Policy { version: 1, rules: vec![Rule { key_prefix: String::new(), max_value_len: 65_536 }] } });
        Env { dir, issuer: Issuer::generate(), runtime: new_secret(), anchor: new_secret(), governor, veto: new_secret(), genesis }
    }
    fn cfg(&self) -> Config {
        Config { db: self.dir.join("core.db"), issuer_pub: self.issuer.public(), runtime_secret: self.runtime, anchor_pub: public_key(&self.anchor),
                 governor_pub: public_key(&self.governor), veto_pub: public_key(&self.veto), genesis_policy: self.genesis.clone(), witness_pub: None }
    }
    fn local(&self) -> LocalAnchor { LocalAnchor::open(&self.dir.join("anchor.db"), self.anchor).unwrap() }
    fn open(&self) -> Result<Core, Refusal> { Core::open(self.cfg(), Box::new(self.local())) }
    /// A core whose anchor records intents but loses every checkpoint while `lose` is set: the commit-before-anchor gap on demand.
    fn open_losing(&self, lose: Arc<AtomicBool>) -> Core { Core::open(self.cfg(), Box::new(Losing(self.local(), lose))).unwrap() }
    fn db(&self) -> PathBuf { self.dir.join("core.db") }
    fn keys(&self) -> verifier::Keys {
        verifier::Keys { issuer: self.issuer.public(), runtime: public_key(&self.runtime), governor: public_key(&self.governor), veto: public_key(&self.veto), genesis_policy: self.genesis.clone() }
    }
    fn anchor_sql(&self, q: &str) { rusqlite::Connection::open(self.dir.join("anchor.db")).unwrap().execute_batch(q).unwrap(); }
}
struct Losing(LocalAnchor, Arc<AtomicBool>);
impl Anchor for Losing {
    fn latest(&self) -> Result<Option<SignedCheckpoint>, String> { self.0.latest() }
    fn advance(&self, seq: u64, head: &H32) -> Result<SignedCheckpoint, String> { if self.1.load(Ordering::SeqCst) { Err("checkpoint lost".into()) } else { self.0.advance(seq, head) } }
    fn ready(&self) -> Result<(), String> { self.0.ready() }
    fn public(&self) -> H32 { self.0.public() }
    fn prepare(&self, i: &Intent) -> Result<(), String> { self.0.prepare(i) }
    fn intent(&self) -> Result<Option<Intent>, String> { self.0.intent() }
}
fn now() -> u64 { std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs() }
fn request(env: &Env, core: &Core, key: &str, value: &[u8]) -> (Proposal, SignedGrant) {
    let (entries, root, a) = core.snapshot().unwrap();
    let p = Proposal { key: key.into(), value: value.to_vec(), claimed_post_root: root_after_set(&entries, key, value) };
    (p, env.issuer.issue_set(root, key, value, now() + 300, &AuthorityContext { policy_digest: a.policy_digest, authority_epoch: a.epoch }))
}

/// Commit `b = 1` with its checkpoint lost, after a good `a = 1`; return the database copy from before `b`, and b's request.
fn lose_one(env: &Env) -> (Vec<u8>, (Proposal, SignedGrant)) {
    let lose = Arc::new(AtomicBool::new(false));
    let mut c = env.open_losing(lose.clone());
    let (p, g) = request(env, &c, "a", b"1"); c.submit(&p, Some(&g), now()).unwrap();
    let before = std::fs::read(env.db()).unwrap();
    let b = request(env, &c, "b", b"1");
    lose.store(true, Ordering::SeqCst);
    assert!(!c.submit(&b.0, Some(&b.1), now()).unwrap().anchored, "b's checkpoint was lost");
    (before, b)
}

#[test]
fn t01_open_rolls_a_lost_entry_forward_and_its_grant_stays_spent() {
    let env = Env::new(); let (before, (p, g)) = lose_one(&env);
    std::fs::write(env.db(), &before).unwrap();
    let mut c = env.open().expect("opens, recovering b");
    assert_eq!(c.entries().unwrap(), vec![("a".into(), b"1".to_vec()), ("b".into(), b"1".to_vec())]);
    assert_eq!(c.custody().unwrap().anchored_seq, 2, "and checkpoints it");
    assert_eq!(c.submit(&p, Some(&g), now()).unwrap_err(), Refusal::Consumed);
    verifier::verify(&c.export().unwrap(), &env.keys(), Some(&public_key(&env.anchor))).unwrap();
    assert_eq!(env.local().intent().unwrap(), None, "the intent is cleared once checkpointed");
}

#[test]
fn t02_a_tampered_intent_is_refused_and_changes_nothing() {
    let env = Env::new(); let (before, _) = lose_one(&env);
    std::fs::write(env.db(), &before).unwrap();
    // the prepared value is changed from "1" (hex 31) to "2" (hex 32); every signature is left as it was
    env.anchor_sql("UPDATE intent SET entry = replace(entry, '\"value\":\"31\"', '\"value\":\"32\"')");
    match env.open() { Err(Refusal::StoreInconsistent(m)) => assert!(m.contains("does not verify"), "{m}"), o => panic!("expected refusal, got {:?}", o.map(|_| ())) }
    assert_eq!(std::fs::read(env.db()).unwrap(), before, "a refused recovery writes nothing");
}

#[test]
fn t03_an_intent_that_does_not_extend_the_ledger_is_refused() {
    let env = Env::new(); let (before, _) = lose_one(&env);
    std::fs::write(env.db(), &before).unwrap();
    env.anchor_sql("UPDATE intent SET prev = randomblob(32)");
    assert!(matches!(env.open(), Err(Refusal::RollbackDetected(_))));
    // and an intent at a position the ledger already holds with a different entry is a fork
    let env = Env::new(); lose_one(&env);
    env.anchor_sql("UPDATE intent SET head = randomblob(32)");
    assert!(matches!(env.open(), Err(Refusal::RollbackDetected(_))));
}

#[test]
fn t04_a_live_core_recovers_an_entry_put_back_under_it_before_its_next_work() {
    let env = Env::new(); let lose = Arc::new(AtomicBool::new(false));
    let mut c = env.open_losing(lose.clone());
    let (p, g) = request(&env, &c, "a", b"1"); c.submit(&p, Some(&g), now()).unwrap();
    let before = std::fs::read(env.db()).unwrap();
    let (p, g) = request(&env, &c, "b", b"1"); lose.store(true, Ordering::SeqCst); c.submit(&p, Some(&g), now()).unwrap();
    std::fs::write(env.db(), &before).unwrap(); lose.store(false, Ordering::SeqCst);
    let (p2, g2) = request(&env, &c, "c", b"1"); // built on the put-back state, which no longer holds b
    assert_eq!(c.submit(&p2, Some(&g2), now()).unwrap_err(), Refusal::PriorRootMismatch, "b is recovered first, so c's prior state is stale");
    assert_eq!(c.submit(&p, Some(&g), now()).unwrap_err(), Refusal::Consumed, "b's grant stays spent");
    assert_eq!(c.custody().unwrap().anchored_seq, 2);
    let veto = SignedControl::new(&env.veto, ControlBody::Veto { veto_seq: 1, engaged: true });
    assert!(c.control(&veto, now()).unwrap().anchored);
    drop(c); env.open().expect("the recovered store opens");
}

#[test]
fn t05_a_prepared_control_is_rolled_forward_too() {
    let env = Env::new(); let lose = Arc::new(AtomicBool::new(false));
    let mut c = env.open_losing(lose.clone());
    let before = std::fs::read(env.db()).unwrap();
    lose.store(true, Ordering::SeqCst);
    let veto = SignedControl::new(&env.veto, ControlBody::Veto { veto_seq: 1, engaged: true });
    assert!(!c.control(&veto, now()).unwrap().anchored);
    drop(c); std::fs::write(env.db(), &before).unwrap();
    let mut c = env.open().unwrap();
    assert!(c.authority().unwrap().veto_active, "a veto cannot be lost by putting the database back");
    let (p, g) = request(&env, &c, "a", b"1");
    assert_eq!(c.submit(&p, Some(&g), now()).unwrap_err(), Refusal::Vetoed);
}

#[test]
fn t06_no_recovery_without_an_intent() { // negative control: a rollback with no prepared entry still fails the anchor check
    let env = Env::new();
    { let mut c = env.open().unwrap(); let (p, g) = request(&env, &c, "a", b"1"); c.submit(&p, Some(&g), now()).unwrap(); }
    let before = std::fs::read(env.db()).unwrap();
    { let mut c = env.open().unwrap(); let (p, g) = request(&env, &c, "b", b"1"); c.submit(&p, Some(&g), now()).unwrap(); }
    std::fs::write(env.db(), &before).unwrap();
    assert!(matches!(env.open(), Err(Refusal::RollbackDetected(_))), "a checkpointed entry that is put back is detected, as before");
}
