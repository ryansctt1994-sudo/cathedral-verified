//! MVP-002 qualification — tests written to adjudicate mutation run 3 survivors (each test names the survivor it targets).
//!
//! F-Q-03: many verifier checks are backed up downstream against an OUTSIDE tamperer (change the grant and the
//! recomputed execution commitment no longer matches). Against a COMPROMISED RUNTIME, which holds the runtime key and
//! can re-seal every commitment and observation signature after its change, each targeted check is the only defence.
//! `reseal` plays that forger. Every forgery must be rejected by BOTH verifiers (Rust and the independent Python one).
use cathedral_anchor::{Anchor, Intent, LocalAnchor};
use cathedral_core::verifier::{self, ReproPackage};
use cathedral_core::{Config, Core, Refusal};
use cathedral_issuer::{AuthorityContext, Issuer};
use cathedral_types::*;
use cathedral_witness::{LocalWitness, Witness, WitnessRefusal};
use std::process::Command;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::Arc;

struct Env { dir: std::path::PathBuf, issuer: Issuer, runtime: [u8; 32], anchor: [u8; 32], governor: [u8; 32], veto: [u8; 32], witness: [u8; 32], genesis: SignedControl }
fn open_policy() -> Policy { Policy { version: 1, rules: vec![Rule { key_prefix: String::new(), max_value_len: 65_536 }] } }
impl Env {
    fn with_genesis(f: impl FnOnce(&[u8; 32]) -> SignedControl) -> Env {
        let dir = std::env::temp_dir().join(format!("cathedral-forgery-{}", hex::encode(new_id16()))); std::fs::create_dir_all(&dir).unwrap();
        let governor = new_secret(); let genesis = f(&governor);
        Env { dir, issuer: Issuer::generate(), runtime: new_secret(), anchor: new_secret(), governor, veto: new_secret(), witness: new_secret(), genesis }
    }
    fn new() -> Env { Env::with_genesis(|g| SignedControl::new(g, ControlBody::InstallPolicy { epoch: 1, prev_policy_digest: [0; 32], policy: open_policy() })) }
    fn cfg(&self) -> Config {
        Config { db: self.dir.join("core.db"), issuer_pub: self.issuer.public(), runtime_secret: self.runtime, anchor_pub: public_key(&self.anchor),
                 governor_pub: public_key(&self.governor), veto_pub: public_key(&self.veto), genesis_policy: self.genesis.clone(), witness_pub: None }
    }
    fn local_anchor(&self) -> LocalAnchor { LocalAnchor::open(&self.dir.join("anchor.db"), self.anchor).unwrap() }
    fn open(&self) -> Result<Core, Refusal> { Core::open(self.cfg(), Box::new(self.local_anchor())) }
    fn core(&self) -> Core { self.open().expect("open") }
    fn keys(&self) -> verifier::Keys {
        verifier::Keys { issuer: self.issuer.public(), runtime: public_key(&self.runtime), governor: public_key(&self.governor), veto: public_key(&self.veto),
                         genesis_policy: self.genesis.clone() }
    }
    fn python(&self, pkg: &ReproPackage) -> (i32, String) {
        let f = self.dir.join(format!("p-{}.json", hex::encode(new_id16()))); std::fs::write(&f, serde_json::to_vec(pkg).unwrap()).unwrap();
        let py = std::env::var("CATHEDRAL_PY").unwrap_or_else(|_| "python3".into());
        let o = Command::new(&py).args([concat!(env!("CARGO_MANIFEST_DIR"), "/../../tools/verify_repro.py"), f.to_str().unwrap(),
            &format!("--issuer={}", hex::encode(self.issuer.public())), &format!("--runtime={}", hex::encode(public_key(&self.runtime))),
            &format!("--governor={}", hex::encode(public_key(&self.governor))), &format!("--veto={}", hex::encode(public_key(&self.veto)))]).output().unwrap();
        let code = o.status.code().unwrap_or(-1);
        assert_ne!(code, 2, "Python verifier dependency missing: {}", String::from_utf8_lossy(&o.stdout));
        (code, String::from_utf8_lossy(&o.stdout).into_owned())
    }
}
fn now() -> u64 { std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs() }
fn request(env: &Env, core: &Core, key: &str, value: &[u8]) -> (Proposal, SignedGrant) {
    let (entries, root, a) = core.snapshot().unwrap();
    let p = Proposal { key: key.into(), value: value.to_vec(), claimed_post_root: root_after_set(&entries, key, value) };
    (p, env.issuer.issue_set(root, key, value, now() + 300, &AuthorityContext { policy_digest: a.policy_digest, authority_epoch: a.epoch }))
}
fn commit(env: &Env, core: &mut Core, key: &str, value: &[u8]) -> Receipt { let (p, g) = request(env, core, key, value); core.submit(&p, Some(&g), now()).unwrap() }

/// The compromised-runtime forger: re-derive every commitment, root, recorded authority field and observation signature
/// from position 0, exactly as a verifier would recompute them, so that only the deliberately broken property differs.
/// `keep_recorded_authority`: leave transitions' recorded (epoch, policy digest, veto seq) fields as they are.
fn reseal(env: &Env, pkg: &mut ReproPackage, keep_recorded_authority: bool) {
    let rt = env.runtime; let rp = public_key(&rt);
    let ControlBody::InstallPolicy { policy, .. } = &env.genesis.body else { unreachable!() };
    let (mut pdig, mut epoch, mut veto_seq) = (policy_digest(policy), 1u64, 0u64);
    let mut state: Vec<(String, Vec<u8>)> = Vec::new(); let mut prev = genesis();
    for (i, e) in pkg.entries.iter_mut().enumerate() {
        let n = i as u64 + 1;
        match e {
            LedgerEntry::Control(c) => {
                c.seq = n; c.prev = prev; c.exec_commitment = control_commitment(n, &prev, &c.control.hash());
                c.obs_sig = sign(&rt, &observation_message(&c.exec_commitment, c.observed_at, &rp));
                match &c.control.body {
                    ControlBody::InstallPolicy { epoch: ep, policy, .. } => { epoch = *ep; pdig = policy_digest(policy); }
                    ControlBody::Veto { veto_seq: s, .. } => veto_seq = *s,
                    ControlBody::Revoke { .. } => {}
                }
                prev = c.exec_commitment;
            }
            LedgerEntry::Transition(r) => {
                let prior = state_root(&state); let post = root_after_set(&state, &r.proposal.key, &r.proposal.value);
                r.seq = n; r.prev = prev; r.prior_root = prior; r.post_root = post; r.proposal.claimed_post_root = post;
                if !keep_recorded_authority { r.policy_digest = pdig; r.authority_epoch = epoch; r.veto_seq = veto_seq; }
                r.exec_commitment = transition_commitment(n, &prev, &prior, &r.proposal.hash(), &r.grant.hash(), &post, &pdig, epoch, veto_seq);
                r.obs_sig = sign(&rt, &observation_message(&r.exec_commitment, r.observed_at, &rp));
                state.retain(|(k, _)| k != &r.proposal.key); state.push((r.proposal.key.clone(), r.proposal.value.clone()));
                state.sort_by(|a, b| a.0.as_bytes().cmp(b.0.as_bytes()));
                prev = r.exec_commitment;
            }
        }
    }
    pkg.anchor_checkpoint = None; // the forger cannot sign anchor checkpoints; forgeries are verified without an anchor
}
fn assert_both_reject(env: &Env, pkg: &ReproPackage, needle: &str, case: &str) {
    let r = verifier::verify(pkg, &env.keys(), None);
    let e = r.err().unwrap_or_else(|| panic!("{case}: Rust verifier ACCEPTED the forgery"));
    assert!(e.contains(needle), "{case}: Rust verifier rejected for a different reason: {e}");
    let (code, out) = env.python(pkg);
    assert_eq!(code, 1, "{case}: Python verifier must reject: {out}");
}
fn assert_both_accept(env: &Env, pkg: &ReproPackage, case: &str) {
    verifier::verify(pkg, &env.keys(), None).unwrap_or_else(|e| panic!("{case}: Rust verifier rejected a valid package: {e}"));
    let (code, out) = env.python(pkg); assert_eq!(code, 0, "{case}: Python verifier: {out}");
}

// ---------------------------------------------------------------- F-Q-03 forgeries (verifier.rs survivors)
#[test]
fn fq03_forger_control_reseal_is_accepted_when_nothing_is_changed() {
    // positive control for the forger itself: resealing an honest ledger changes nothing that matters
    let env = Env::new(); let mut core = env.core();
    commit(&env, &mut core, "a", b"1"); core.control(&SignedControl::new(&env.veto, ControlBody::Veto { veto_seq: 1, engaged: false }), now()).unwrap();
    commit(&env, &mut core, "b", b"2");
    let mut pkg = core.export().unwrap(); reseal(&env, &mut pkg, false);
    assert_both_accept(&env, &pkg, "honest reseal");
}

#[test]
fn fq03_forged_grant_signature() { // verifier.rs:121 (issuer correct, signature invalid)
    let env = Env::new(); let mut core = env.core(); commit(&env, &mut core, "a", b"1");
    let mut pkg = core.export().unwrap();
    pkg.entries[0].transition_mut().unwrap().grant.sig[7] ^= 1; reseal(&env, &mut pkg, false);
    assert_both_reject(&env, &pkg, "not validly signed", "grant signature");
}

#[test]
fn fq03_value_outside_grant_scope() { // verifier.rs:123 (key matches, value hash does not); and key mismatch
    let env = Env::new(); let mut core = env.core(); commit(&env, &mut core, "a", b"1");
    let mut pkg = core.export().unwrap(); pkg.entries[0].transition_mut().unwrap().proposal.value = b"evil".to_vec(); reseal(&env, &mut pkg, false);
    assert_both_reject(&env, &pkg, "scope", "value scope");
    let mut pkg = core.export().unwrap(); pkg.entries[0].transition_mut().unwrap().proposal.key = "b".into(); reseal(&env, &mut pkg, false);
    assert_both_reject(&env, &pkg, "scope", "key scope");
}

#[test]
fn fq03_expiry_boundary() { // verifier.rs:124 (> vs == / >=)
    let env = Env::new(); let mut core = env.core(); commit(&env, &mut core, "a", b"1");
    let na = core.export().unwrap().entries[0].transition().unwrap().grant.grant.not_after;
    let mut pkg = core.export().unwrap(); pkg.entries[0].transition_mut().unwrap().observed_at = na; reseal(&env, &mut pkg, false);
    assert_both_accept(&env, &pkg, "used at exactly not_after");
    let mut pkg = core.export().unwrap(); pkg.entries[0].transition_mut().unwrap().observed_at = na + 1; reseal(&env, &mut pkg, false);
    assert_both_reject(&env, &pkg, "after expiry", "used after expiry");
}

#[test]
fn fq03_grant_from_a_previous_epoch_with_an_identical_policy() { // verifier.rs:127 (epoch differs, digest equal)
    let env = Env::new(); let mut core = env.core();
    let (p, g) = request(&env, &core, "a", b"1"); // issued under epoch 1
    let a = core.authority().unwrap();
    core.control(&SignedControl::new(&env.governor, ControlBody::InstallPolicy { epoch: 2, prev_policy_digest: a.policy_digest, policy: open_policy() }), now()).unwrap();
    assert_eq!(core.submit(&p, Some(&g), now()).unwrap_err(), Refusal::EpochMismatch, "the core refuses it");
    commit(&env, &mut core, "b", b"2");
    // the forger replaces the honest transition with the stale-epoch grant
    let mut pkg = core.export().unwrap();
    { let r = pkg.entries[1].transition_mut().unwrap(); r.proposal = p.clone(); r.grant = g.clone(); }
    reseal(&env, &mut pkg, false);
    assert_both_reject(&env, &pkg, "not issued under the authority in force", "stale epoch");
}

#[test]
fn fq03_misrecorded_authority_fields() { // verifier.rs:128 (each recorded field alone)
    let env = Env::new(); let mut core = env.core(); commit(&env, &mut core, "a", b"1");
    for (case, f) in [("veto_seq", Box::new(|r: &mut Receipt| r.veto_seq += 1) as Box<dyn Fn(&mut Receipt)>),
                      ("epoch", Box::new(|r: &mut Receipt| r.authority_epoch += 1)), ("digest", Box::new(|r: &mut Receipt| r.policy_digest[0] ^= 1))] {
        let mut pkg = core.export().unwrap(); reseal(&env, &mut pkg, true);
        f(pkg.entries[0].transition_mut().unwrap());
        assert_both_reject(&env, &pkg, "recorded authority state", case);
    }
}

#[test]
fn fq03_control_observation_signature() { // verifier.rs:92
    let env = Env::new(); let mut core = env.core();
    core.control(&SignedControl::new(&env.veto, ControlBody::Veto { veto_seq: 1, engaged: false }), now()).unwrap();
    let mut pkg = core.export().unwrap(); reseal(&env, &mut pkg, false);
    let LedgerEntry::Control(c) = &mut pkg.entries[0] else { unreachable!() }; c.obs_sig[3] ^= 1;
    assert_both_reject(&env, &pkg, "observation signature", "control obs sig");
}

#[test]
fn fq03_policy_installation_out_of_order() { // verifier.rs:99 (each disjunct alone)
    let env = Env::new(); let mut core = env.core();
    let d1 = core.authority().unwrap().policy_digest;
    let inst2 = SignedControl::new(&env.governor, ControlBody::InstallPolicy { epoch: 2, prev_policy_digest: d1, policy: open_policy() });
    core.control(&inst2, now()).unwrap();
    commit(&env, &mut core, "a", b"1");
    let honest = core.export().unwrap();
    let cases: Vec<(&str, SignedControl)> = vec![
        // replay of the (identical-policy) epoch-2 installation: only the epoch is wrong
        ("epoch only", inst2.clone()),
        // right epoch, wrong predecessor digest
        ("prev digest only", SignedControl::new(&env.governor, ControlBody::InstallPolicy { epoch: 3, prev_policy_digest: [9; 32], policy: open_policy() })),
        // right epoch and predecessor, malformed policy
        ("malformed only", SignedControl::new(&env.governor, ControlBody::InstallPolicy { epoch: 3, prev_policy_digest: d1,
            policy: Policy { version: 1, rules: vec![Rule { key_prefix: "UPPER".into(), max_value_len: 1 }] } })),
    ];
    for (case, ctl) in cases {
        let mut pkg = honest.clone();
        let template = match &pkg.entries[0] { LedgerEntry::Control(c) => c.clone(), _ => unreachable!() };
        pkg.entries.push(LedgerEntry::Control(ControlEntry { control: ctl, ..template }));
        reseal(&env, &mut pkg, false);
        assert_both_reject(&env, &pkg, "policy installation out of order", case);
    }
}

#[test]
fn fq03_single_substituted_governance_key() { // verifier.rs:69
    let env = Env::new(); let mut core = env.core(); commit(&env, &mut core, "a", b"1");
    let pkg = core.export().unwrap();
    let mut k = env.keys(); k.veto = public_key(&new_secret());
    assert!(verifier::verify(&pkg, &k, None).unwrap_err().contains("governance keys"), "veto key substituted");
    let mut k = env.keys(); k.governor = public_key(&new_secret());
    assert!(verifier::verify(&pkg, &k, None).unwrap_err().contains("governance keys"), "governor key substituted");
}

// ---------------------------------------------------------------- genesis validation (core lib.rs:125-126, verifier.rs:73-74)
fn bad_geneses() -> Vec<(&'static str, Box<dyn Fn(&[u8; 32]) -> SignedControl>)> {
    vec![
        ("nonzero prev digest", Box::new(|g: &[u8; 32]| SignedControl::new(g, ControlBody::InstallPolicy { epoch: 1, prev_policy_digest: [1; 32], policy: open_policy() }))),
        ("signed by a non-governor key", Box::new(|_: &[u8; 32]| SignedControl::new(&new_secret(), ControlBody::InstallPolicy { epoch: 1, prev_policy_digest: [0; 32], policy: open_policy() }))),
        ("governor signer, invalid signature", Box::new(|g: &[u8; 32]| { let mut c = SignedControl::new(g, ControlBody::InstallPolicy { epoch: 1, prev_policy_digest: [0; 32], policy: open_policy() }); c.sig[0] ^= 1; c })),
        ("malformed policy", Box::new(|g: &[u8; 32]| SignedControl::new(g, ControlBody::InstallPolicy { epoch: 1, prev_policy_digest: [0; 32],
            policy: Policy { version: 1, rules: vec![Rule { key_prefix: "UPPER".into(), max_value_len: 1 }] } }))),
    ]
}

#[test]
fn genesis_must_be_a_governor_signed_well_formed_epoch_one_installation() {
    for (case, mk) in bad_geneses() {
        let env = Env::with_genesis(|g| mk(g));
        assert!(matches!(env.open(), Err(Refusal::GenesisInvalid(_))), "core accepted genesis: {case}");
        // the verifier refuses it too, even when the caller supplies it as the expected genesis
        let honest = Env::new(); let mut core = honest.core(); commit(&honest, &mut core, "a", b"1");
        let mut pkg = core.export().unwrap(); pkg.genesis_policy = mk(&honest.governor);
        let mut k = honest.keys(); k.genesis_policy = pkg.genesis_policy.clone();
        assert!(verifier::verify(&pkg, &k, None).unwrap_err().contains("genesis"), "verifier accepted genesis: {case}");
    }
}

// ---------------------------------------------------------------- store tampering (core lib.rs:290, 487, 488)
fn sql(env: &Env, stmt: &str) {
    let py = std::env::var("CATHEDRAL_PY").unwrap_or_else(|_| "python3".into());
    let db = env.dir.join("core.db");
    let st = Command::new(py).args(["-I", "-c", "import sqlite3,sys;c=sqlite3.connect(sys.argv[1]);c.execute(sys.argv[2]);c.commit()", db.to_str().unwrap(), stmt]).status().unwrap();
    assert!(st.success(), "tamper statement failed: {stmt}");
}
#[test]
fn tampered_authority_row_alone_is_refused_at_open() {
    let env = Env::new(); { let mut c = env.core(); commit(&env, &mut c, "a", b"1"); }
    sql(&env, "UPDATE authority SET veto_active = 1 WHERE id = 1");
    match env.open() { Err(Refusal::StoreInconsistent(m)) => assert!(m.contains("authority"), "{m}"), o => panic!("opened: {:?}", o.map(|_| ())) }
}
#[test]
fn journal_kind_column_disagreeing_with_body_is_refused() {
    let env = Env::new();
    { let mut c = env.core(); commit(&env, &mut c, "a", b"1"); c.control(&SignedControl::new(&env.veto, ControlBody::Veto { veto_seq: 1, engaged: false }), now()).unwrap(); }
    let good = std::fs::read(env.dir.join("core.db")).unwrap();
    for (case, stmt) in [("transition marked control", "UPDATE journal SET kind = 'control' WHERE seq = 1"),
                         ("control marked transition", "UPDATE journal SET kind = 'transition' WHERE seq = 2")] {
        std::fs::write(env.dir.join("core.db"), &good).unwrap();
        sql(&env, stmt);
        match env.open() { Err(Refusal::StoreInconsistent(m)) => assert!(m.contains("kind"), "{case}: {m}"), o => panic!("{case}: opened: {:?}", o.map(|_| ())) }
    }
}
#[test]
fn a_bad_last_entry_is_never_given_to_the_anchor() {
    let env = Env::new(); { let mut c = env.core(); commit(&env, &mut c, "a", b"1"); }
    let good = std::fs::read(env.dir.join("core.db")).unwrap();
    sql(&env, "INSERT INTO journal SELECT seq + 1, exec, randomblob(32), kind, body FROM journal");
    assert!(matches!(env.open(), Err(Refusal::StoreInconsistent(_))));
    assert_eq!(env.local_anchor().latest().unwrap().unwrap().seq, 1, "the anchor still ends at the last good entry");
    std::fs::write(env.dir.join("core.db"), &good).unwrap();
    env.open().expect("the good copy still opens");
}

// ---------------------------------------------------------------- anchor behaviour (core lib.rs:205 D7 retry, 457 anchored)
/// Wraps a real anchor. `fail_next` makes the next N advance calls fail with the monotonicity error; if `overtake` is set
/// the inner anchor is advanced first (as a concurrent committer would have done).
struct FlakyAnchor { inner: LocalAnchor, fail_next: Arc<AtomicU32>, overtake: Arc<AtomicBool>, advances: Arc<AtomicU32> }
impl Anchor for FlakyAnchor {
    fn latest(&self) -> Result<Option<SignedCheckpoint>, String> { self.inner.latest() }
    fn advance(&self, seq: u64, head: &H32) -> Result<SignedCheckpoint, String> {
        self.advances.fetch_add(1, Ordering::SeqCst);
        if self.fail_next.load(Ordering::SeqCst) > 0 {
            self.fail_next.fetch_sub(1, Ordering::SeqCst);
            if self.overtake.load(Ordering::SeqCst) { let _ = self.inner.advance(seq, head); }
            return Err(format!("anchor is monotonic: seq {seq} <= {seq}"));
        }
        self.inner.advance(seq, head)
    }
    fn ready(&self) -> Result<(), String> { self.inner.ready() }
    fn public(&self) -> H32 { self.inner.public() }
    fn prepare(&self, i: &Intent) -> Result<(), String> { self.inner.prepare(i) }
    fn intent(&self) -> Result<Option<Intent>, String> { self.inner.intent() }
}
fn flaky(env: &Env) -> (FlakyAnchor, Arc<AtomicU32>, Arc<AtomicBool>, Arc<AtomicU32>) {
    let (f, o, a) = (Arc::new(AtomicU32::new(0)), Arc::new(AtomicBool::new(false)), Arc::new(AtomicU32::new(0)));
    (FlakyAnchor { inner: env.local_anchor(), fail_next: f.clone(), overtake: o.clone(), advances: a.clone() }, f, o, a)
}

#[test]
fn d7_open_recovers_from_a_transient_monotonicity_refusal() {
    let env = Env::new();
    { let (fa, fail, _, _) = flaky(&env); let mut c = Core::open(env.cfg(), Box::new(fa)).unwrap();
      fail.store(1, Ordering::SeqCst); let r = commit(&env, &mut c, "a", b"1"); assert!(!r.anchored, "the anchor update was lost"); }
    // the journal is now ahead of the anchor; reopening re-anchors. The first re-anchor attempt is refused as
    // non-monotonic (as when a concurrent committer overtook it); open must re-check and succeed.
    let (fa, fail, _, adv) = flaky(&env); fail.store(1, Ordering::SeqCst);
    let c = Core::open(env.cfg(), Box::new(fa)).expect("D7: a transient monotonicity refusal must not fail open");
    assert_eq!(c.custody().unwrap().anchored_seq, 1);
    assert!(adv.load(Ordering::SeqCst) >= 2, "the re-anchor was retried");
}

#[test]
fn d7_persistent_monotonicity_refusal_terminates_with_an_error() {
    let env = Env::new();
    { let (fa, fail, _, _) = flaky(&env); let mut c = Core::open(env.cfg(), Box::new(fa)).unwrap(); fail.store(1, Ordering::SeqCst); commit(&env, &mut c, "a", b"1"); }
    let (fa, fail, _, _) = flaky(&env); fail.store(1_000_000, Ordering::SeqCst);
    let (tx, rx) = std::sync::mpsc::channel();
    let cfg = env.cfg();
    std::thread::spawn(move || { let _ = tx.send(Core::open(cfg, Box::new(fa)).map(|_| ())); });
    match rx.recv_timeout(std::time::Duration::from_secs(30)).expect("open must terminate (bounded retries)") {
        Err(Refusal::AnchorMissing(m)) => assert!(m.contains("monotonic"), "{m}"),
        o => panic!("expected AnchorMissing, got {o:?}"),
    }
}

#[test]
fn no_work_builds_on_an_entry_the_anchor_does_not_hold() {
    let env = Env::new(); let (fa, fail, _, _) = flaky(&env);
    let mut c = Core::open(env.cfg(), Box::new(fa)).unwrap();
    // the anchor says it is ready, then fails while the entry is being checkpointed, and on both later attempts before the next
    // commit (P0.2 recovery's, then check_custody's)
    fail.store(3, Ordering::SeqCst);
    assert!(!commit(&env, &mut c, "a", b"1").anchored, "one entry can be left unanchored");
    let (p, g) = request(&env, &c, "a", b"2");
    assert!(matches!(c.submit(&p, Some(&g), now()), Err(Refusal::AnchorMissing(_))), "a second one cannot");
    assert_eq!(c.journal_len().unwrap(), 1);
    assert!(c.submit(&p, Some(&g), now()).unwrap().anchored);
    assert_eq!(c.custody().unwrap().anchored_seq, 2);
}

/// A real anchor that misbehaves on request. 1: says it is ready but cannot be read. 2: does not answer at all.
/// 3: another ledger's entry is recorded first.
struct OddAnchor { inner: LocalAnchor, mode: Arc<AtomicU32> }
impl OddAnchor { fn fails(&self, modes: &[u32]) -> Result<(), String> { if modes.contains(&self.mode.load(Ordering::SeqCst)) { Err("anchor outage".into()) } else { Ok(()) } } }
impl Anchor for OddAnchor {
    fn latest(&self) -> Result<Option<SignedCheckpoint>, String> { self.fails(&[1, 2])?; self.inner.latest() }
    fn advance(&self, seq: u64, head: &H32) -> Result<SignedCheckpoint, String> {
        self.fails(&[2])?;
        if self.mode.load(Ordering::SeqCst) == 3 { self.inner.advance(seq, &[9; 32])?; }
        self.inner.advance(seq, head)
    }
    fn ready(&self) -> Result<(), String> { self.fails(&[2])?; self.inner.ready() }
    fn public(&self) -> H32 { self.inner.public() }
    fn prepare(&self, i: &Intent) -> Result<(), String> { self.fails(&[2])?; self.inner.prepare(i) }
    fn intent(&self) -> Result<Option<Intent>, String> { self.fails(&[1, 2])?; self.inner.intent() }
}

#[test]
fn an_anchor_that_does_not_answer_stops_work_but_not_a_stop_order() {
    let env = Env::new(); let mode = Arc::new(AtomicU32::new(0));
    let mut c = Core::open(env.cfg(), Box::new(OddAnchor { inner: env.local_anchor(), mode: mode.clone() })).unwrap();
    for m in [1, 2] {
        mode.store(m, Ordering::SeqCst); let (p, g) = request(&env, &c, "a", b"1");
        assert!(matches!(c.submit(&p, Some(&g), now()), Err(Refusal::AnchorMissing(_))), "mode {m}");
    }
    let veto = SignedControl::new(&env.veto, ControlBody::Veto { veto_seq: 1, engaged: true });
    assert!(!c.control(&veto, now()).unwrap().anchored);
    assert_eq!((c.journal_len().unwrap(), c.authority().unwrap().veto_active), (1, true));
}

#[test]
fn an_entry_is_not_anchored_when_the_anchor_holds_a_different_one() {
    let env = Env::new(); let mode = Arc::new(AtomicU32::new(3));
    let mut c = Core::open(env.cfg(), Box::new(OddAnchor { inner: env.local_anchor(), mode })).unwrap();
    assert!(!commit(&env, &mut c, "a", b"1").anchored);
}

/// A real anchor. `swap` runs once, in the instant between a commit and its anchoring.
struct SwapAnchor { inner: LocalAnchor, swap: std::sync::Mutex<Option<Box<dyn FnOnce() + Send>>> }
impl Anchor for SwapAnchor {
    fn latest(&self) -> Result<Option<SignedCheckpoint>, String> { self.inner.latest() }
    fn advance(&self, seq: u64, head: &H32) -> Result<SignedCheckpoint, String> {
        if let Some(f) = self.swap.lock().unwrap().take() { f() }
        self.inner.advance(seq, head)
    }
    fn ready(&self) -> Result<(), String> { self.inner.ready() }
    fn public(&self) -> H32 { self.inner.public() }
    fn prepare(&self, i: &Intent) -> Result<(), String> { self.inner.prepare(i) }
    fn intent(&self) -> Result<Option<Intent>, String> { self.inner.intent() }
}

/// Before P0.2 the entry committed here was lost when the database was put back, and the test checked only that it was not
/// called anchored. With the two-phase commit the anchor holds it as prepared, so the other process's open rolls it forward first:
/// nothing is lost, and the entry is honestly anchored (the ledger holds it at the checkpointed position).
#[test]
fn an_entry_put_back_before_it_was_anchored_is_recovered_by_the_next_opener() {
    let env = Arc::new(Env::new()); drop(env.core());
    let (e, empty) = (env.clone(), std::fs::read(env.dir.join("core.db")).unwrap());
    let swap = move || { // the database is put back, and another process commits twice
        std::fs::write(e.dir.join("core.db"), &empty).unwrap();
        let mut other = e.core(); commit(&e, &mut other, "b", b"1"); commit(&e, &mut other, "b", b"2");
    };
    let anchor = SwapAnchor { inner: env.local_anchor(), swap: std::sync::Mutex::new(Some(Box::new(swap))) };
    let mut c = Core::open(env.cfg(), Box::new(anchor)).unwrap();
    let r = commit(&env, &mut c, "a", b"1");
    assert_eq!(c.entries().unwrap(), vec![("a".to_string(), b"1".to_vec()), ("b".to_string(), b"2".to_vec())], "the put-back entry was rolled forward");
    assert!(r.anchored, "the ledger holds it at seq {} and the anchor checkpoints that position", r.seq);
    assert_eq!(c.journal_len().unwrap(), 3);
}

#[test]
fn anchored_flag_reports_coverage_by_a_later_checkpoint_and_only_then() {
    let env = Env::new();
    let (fa, fail, overtake, _) = flaky(&env);
    let mut c = Core::open(env.cfg(), Box::new(fa)).unwrap();
    // (a) our advance is refused, but a concurrent committer already anchored this head: covered
    fail.store(1, Ordering::SeqCst); overtake.store(true, Ordering::SeqCst);
    assert!(commit(&env, &mut c, "a", b"1").anchored, "covered by a checkpoint at >= seq");
    // (b) our advance is refused and nothing covers this head: NOT anchored
    fail.store(1, Ordering::SeqCst); overtake.store(false, Ordering::SeqCst);
    assert!(!commit(&env, &mut c, "b", b"2").anchored, "an uncovered head must not be reported as anchored");
}

// ---------------------------------------------------------------- witness acknowledgement authenticity (core lib.rs:265)
struct LyingWitness(LocalWitness);
impl Witness for LyingWitness {
    fn public(&self) -> H32 { self.0.public() }
    fn latest(&self) -> Result<Option<WitnessCheckpoint>, String> { self.0.latest() }
    fn witness(&self, l: &[LinkRecord]) -> Result<WitnessCheckpoint, WitnessRefusal> { let mut cp = self.0.witness(l)?; cp.sig[0] ^= 1; Ok(cp) }
}
#[test]
fn a_witness_acknowledgement_with_a_bad_signature_does_not_count() {
    let env = Env::new();
    let mut cfg = env.cfg(); cfg.witness_pub = Some(public_key(&env.witness));
    let w = LyingWitness(LocalWitness::open(&env.dir.join("witness.db"), env.witness).unwrap());
    let mut c = Core::open_witnessed(cfg, Box::new(env.local_anchor()), Box::new(w)).unwrap();
    let r = commit(&env, &mut c, "a", b"1");
    assert!(!r.witnessed, "a forged acknowledgement must leave the entry LOCALLY_COMMITTED");
    assert_eq!(c.custody().unwrap().witnessed_seq, Some(0));
}
