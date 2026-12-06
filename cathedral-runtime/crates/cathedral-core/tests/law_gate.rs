//! MVP-002 Phase B (Cathedral Law) and Phase C (C-GATE-001) acceptance tests.
//!
//! Run:  cargo test -p cathedral-core --features interleave --test law_gate
//! Negative control (reproduces the original race; G03/G04 are EXPECTED to fail):
//!       cargo test -p cathedral-core --features interleave,defect-gate001 --test law_gate
use cathedral_anchor::{Anchor, LocalAnchor};
use cathedral_core::{verifier, Config, Core, Refusal};
use cathedral_issuer::{AuthorityContext, Issuer};
use cathedral_types::*;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::{mpsc, Arc};
use std::time::Duration;

struct Env { dir: PathBuf, issuer: Issuer, runtime_secret: [u8; 32], anchor_secret: [u8; 32], governor: [u8; 32], veto: [u8; 32], genesis: SignedControl }
fn pol(rules: &[(&str, u64)]) -> Policy { Policy { version: 1, rules: rules.iter().map(|(p, m)| Rule { key_prefix: (*p).into(), max_value_len: *m }).collect() } }
impl Env {
    fn with_policy(p: Policy) -> Env {
        let dir = std::env::temp_dir().join(format!("cathedral-law-{}", hex::encode(new_id16())));
        std::fs::create_dir_all(&dir).unwrap();
        let governor = new_secret();
        let genesis = SignedControl::new(&governor, ControlBody::InstallPolicy { epoch: 1, prev_policy_digest: [0; 32], policy: p });
        Env { dir, issuer: Issuer::generate(), runtime_secret: new_secret(), anchor_secret: new_secret(), governor, veto: new_secret(), genesis }
    }
    fn new() -> Env { Env::with_policy(pol(&[("", 65_536)])) }
    fn cfg(&self) -> Config {
        Config { db: self.dir.join("core.db"), issuer_pub: self.issuer.public(), runtime_secret: self.runtime_secret,
                 anchor_pub: public_key(&self.anchor_secret), governor_pub: public_key(&self.governor), veto_pub: public_key(&self.veto),
                 genesis_policy: self.genesis.clone(), witness_pub: None }
    }
    fn anchor(&self) -> Box<dyn Anchor> { Box::new(LocalAnchor::open(&self.dir.join("anchor.db"), self.anchor_secret).unwrap()) }
    fn open(&self) -> Result<Core, Refusal> { Core::open(self.cfg(), self.anchor()) }
    fn core(&self) -> Core { self.open().expect("open core") }
    fn keys(&self) -> verifier::Keys {
        verifier::Keys { issuer: self.issuer.public(), runtime: public_key(&self.runtime_secret), governor: public_key(&self.governor),
                         veto: public_key(&self.veto), genesis_policy: self.genesis.clone() }
    }
    fn veto_ctl(&self, seq: u64, engaged: bool) -> SignedControl { SignedControl::new(&self.veto, ControlBody::Veto { veto_seq: seq, engaged }) }
    fn install(&self, core: &Core, p: Policy) -> SignedControl {
        let a = core.authority().unwrap();
        SignedControl::new(&self.governor, ControlBody::InstallPolicy { epoch: a.epoch + 1, prev_policy_digest: a.policy_digest, policy: p })
    }
}
fn now() -> u64 { std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs() }
fn ctx(core: &Core) -> AuthorityContext { let a = core.authority().unwrap(); AuthorityContext { policy_digest: a.policy_digest, authority_epoch: a.epoch } }
fn request(env: &Env, core: &Core, key: &str, value: &[u8]) -> (Proposal, SignedGrant) {
    // F-Q-01: one consistent snapshot (separate entries()/state_root() reads straddled concurrent commits in G06
    // under the optimized `mutants` profile and produced inconsistent proposals, correctly refused by the core)
    let (entries, root, a) = core.snapshot().unwrap();
    let p = Proposal { key: key.into(), value: value.to_vec(), claimed_post_root: root_after_set(&entries, key, value) };
    let g = env.issuer.issue_set(root, key, value, now() + 300, &AuthorityContext { policy_digest: a.policy_digest, authority_epoch: a.epoch });
    (p, g)
}
fn commit(env: &Env, core: &mut Core, key: &str, value: &[u8]) -> Receipt { let (p, g) = request(env, core, key, value); core.submit(&p, Some(&g), now()).expect("commit") }
fn file_hash(p: &Path) -> H32 { hash("test file hash", &std::fs::read(p).unwrap()) }
fn snap(env: &Env, core: &Core) -> (H32, (u64, u64, u64, u64), H32) { (core.state_root().unwrap(), core.counts().unwrap(), file_hash(&env.dir.join("core.db"))) }
fn both_verify(env: &Env, pkg: &verifier::ReproPackage) -> (Result<verifier::Verified, String>, (i32, String)) {
    let rust = verifier::verify(pkg, &env.keys(), Some(&public_key(&env.anchor_secret)));
    let f = env.dir.join(format!("pkg-{}.json", hex::encode(new_id16()))); std::fs::write(&f, serde_json::to_vec(pkg).unwrap()).unwrap();
    let py = std::env::var("CATHEDRAL_PY").unwrap_or_else(|_| "python3".into());
    let script = concat!(env!("CARGO_MANIFEST_DIR"), "/../../tools/verify_repro.py");
    let o = Command::new(&py).args([script, f.to_str().unwrap(), &format!("--issuer={}", hex::encode(env.issuer.public())),
        &format!("--runtime={}", hex::encode(public_key(&env.runtime_secret))), &format!("--governor={}", hex::encode(public_key(&env.governor))),
        &format!("--veto={}", hex::encode(public_key(&env.veto))), &format!("--anchor={}", hex::encode(public_key(&env.anchor_secret)))]).output().unwrap();
    let code = o.status.code().unwrap_or(-1);
    assert_ne!(code, 2, "Python verifier dependency missing (set CATHEDRAL_PY): {}", String::from_utf8_lossy(&o.stdout));
    (rust, (code, String::from_utf8_lossy(&o.stdout).into_owned()))
}
fn assert_both_accept(env: &Env, core: &Core) -> verifier::Verified {
    let (r, (code, out)) = both_verify(env, &core.export().unwrap());
    let r = r.expect("Rust verifier accepts");
    assert_eq!(code, 0, "Python verifier accepts: {out}");
    assert!(out.contains(&format!("head={}", hex::encode(r.head))), "verifiers agree on the head");
    r
}

// ================================================================ Phase B — Cathedral Law
#[test]
fn l01_default_denial() {
    let env = Env::with_policy(pol(&[("research/", 64)]));
    let mut core = env.core();
    let before = snap(&env, &core);
    let (p, g) = request(&env, &core, "mode", b"x");
    assert_eq!(core.submit(&p, Some(&g), now()).unwrap_err(), Refusal::PolicyDenied(ReasonCode::NoMatchingRule), "no rule = deny");
    assert_eq!(snap(&env, &core), before, "denial leaves protected state unchanged");
    let (p, g) = request(&env, &core, "research/a", &[1u8; 65]);
    assert_eq!(core.submit(&p, Some(&g), now()).unwrap_err(), Refusal::PolicyDenied(ReasonCode::RuleValueTooLong));
    assert_eq!(snap(&env, &core), before);
    commit(&env, &mut core, "research/a", b"ok"); // positive control
}

#[test]
fn l02_constitution_is_not_overridable() {
    let env = Env::new(); // the most permissive policy expressible
    let mut core = env.core();
    for (k, v, why) in [("cathedral/root", 1usize, ReasonCode::KeyReserved), ("Upper", 1, ReasonCode::KeyCharset), ("", 1, ReasonCode::KeyEmpty),
                         (&"a".repeat(129)[..], 1, ReasonCode::KeyTooLong), ("big", 65_537, ReasonCode::ValueTooLong)] {
        let (p, g) = request(&env, &core, k, &vec![0u8; v]);
        assert_eq!(core.submit(&p, Some(&g), now()).unwrap_err(), Refusal::PolicyDenied(why), "{k:?}");
    }
    // a governor cannot install a policy that "opens" the reserved namespace or uses an invalid prefix
    let c = env.install(&core, pol(&[("Cathedral/", 1)]));
    assert!(matches!(core.control(&c, now()), Err(Refusal::BadControl(_))), "malformed policy refused");
    let c = env.install(&core, pol(&[("cathedral/", 65_536)]));
    core.control(&c, now()).unwrap(); // well-formed, but the constitution is checked first:
    let (p, g) = request(&env, &core, "cathedral/x", b"1");
    assert_eq!(core.submit(&p, Some(&g), now()).unwrap_err(), Refusal::PolicyDenied(ReasonCode::KeyReserved));
}

#[test]
fn l03_policy_changes_require_governor_and_order() {
    let env = Env::new(); let mut core = env.core();
    let a = core.authority().unwrap();
    let by_issuer = SignedControl::new(&new_secret(), ControlBody::InstallPolicy { epoch: 2, prev_policy_digest: a.policy_digest, policy: pol(&[]) });
    assert_eq!(core.control(&by_issuer, now()).unwrap_err(), Refusal::UnauthorizedControl);
    let mut forged = env.install(&core, pol(&[])); forged.signer = public_key(&env.governor); forged.sig[0] ^= 1;
    assert_eq!(core.control(&forged, now()).unwrap_err(), Refusal::BadSignature);
    let skip = SignedControl::new(&env.governor, ControlBody::InstallPolicy { epoch: 3, prev_policy_digest: a.policy_digest, policy: pol(&[]) });
    assert!(matches!(core.control(&skip, now()), Err(Refusal::BadControl(_))), "epoch must be current + 1");
    let wrong_prev = SignedControl::new(&env.governor, ControlBody::InstallPolicy { epoch: 2, prev_policy_digest: [9; 32], policy: pol(&[]) });
    assert!(matches!(core.control(&wrong_prev, now()), Err(Refusal::BadControl(_))), "must name the policy it replaces");
    let ok = env.install(&core, pol(&[("x", 1)]));
    core.control(&ok, now()).unwrap();
    assert!(matches!(core.control(&ok, now()), Err(Refusal::BadControl(_))), "replaying an installation is refused");
    let a2 = core.authority().unwrap();
    assert_eq!((a2.epoch, a2.policy, a2.policy_digest), (2, pol(&[("x", 1)]), policy_digest(&pol(&[("x", 1)]))));
    assert_both_accept(&env, &core);
}

#[test]
fn l04_new_epoch_invalidates_outstanding_grants() {
    let env = Env::new(); let mut core = env.core();
    let (p, g) = request(&env, &core, "k", b"v");
    let c = env.install(&core, pol(&[("", 65_536)])); // same rules, new epoch
    core.control(&c, now()).unwrap();
    let before = snap(&env, &core);
    assert_eq!(core.submit(&p, Some(&g), now()).unwrap_err(), Refusal::EpochMismatch);
    assert_eq!(snap(&env, &core), before);
    // a grant claiming the new epoch but the OLD policy digest is refused too
    let a = core.authority().unwrap();
    let g2 = env.issuer.issue_set(core.state_root().unwrap(), "k", b"v", now() + 300, &AuthorityContext { policy_digest: [3; 32], authority_epoch: a.epoch });
    assert_eq!(core.submit(&p, Some(&g2), now()).unwrap_err(), Refusal::PolicyMismatch);
    commit(&env, &mut core, "k", b"v"); // re-issued under the epoch in force
}

#[test]
fn l05_admissibility_is_not_authority() {
    let env = Env::new(); let mut core = env.core();
    let (p, _) = request(&env, &core, "k", b"v");
    assert!(cathedral_policy::evaluate(&core.authority().unwrap().policy, "k", 1).allowed(), "the policy admits it");
    assert_eq!(core.submit(&p, None, now()).unwrap_err(), Refusal::NoGrant, "but Allow alone authorizes nothing");
    let rogue = Issuer::generate();
    let g = rogue.issue_set(core.state_root().unwrap(), "k", b"v", now() + 300, &ctx(&core));
    assert_eq!(core.submit(&p, Some(&g), now()).unwrap_err(), Refusal::UnknownIssuer);
}

#[test]
fn l06_replay_recovers_historical_policy_semantics() {
    let env = Env::with_policy(pol(&[("a", 64)]));
    let mut core = env.core();
    commit(&env, &mut core, "a", b"1");                  // admitted by policy epoch 1
    let c = env.install(&core, pol(&[("b", 64)]));        // epoch 2 no longer admits "a"
    core.control(&c, now()).unwrap();
    commit(&env, &mut core, "b", b"2");
    let r = assert_both_accept(&env, &core);              // seq1 is judged by epoch 1, not by the policy in force now
    assert_eq!((r.entries, r.transitions, r.epoch), (3, 2, 2));
    // forging seq1 into epoch 2 is detected (its grant and commitment are bound to epoch 1)
    let mut pkg = core.export().unwrap();
    pkg.entries[0].transition_mut().unwrap().authority_epoch = 2;
    let (rust, (code, _)) = both_verify(&env, &pkg);
    assert!(rust.is_err() && code == 1);
    // deleting the policy installation is detected (the chain covers controls)
    let mut pkg = core.export().unwrap(); pkg.entries.remove(1);
    let (rust, (code, _)) = both_verify(&env, &pkg);
    assert!(rust.is_err() && code == 1);
}

// ================================================================ Phase C — C-GATE-001
#[test]
fn g01_veto_ordered_before_commit_refuses_it() {
    let env = Env::new(); let mut core = env.core();
    let (p, g) = request(&env, &core, "k", b"v");
    assert_eq!(core.control(&SignedControl::new(&new_secret(), ControlBody::Veto { veto_seq: 1, engaged: true }), now()).unwrap_err(),
               Refusal::UnauthorizedControl);
    assert_eq!(core.control(&SignedControl::new(env.issuer_secret_for_test(), ControlBody::Veto { veto_seq: 1, engaged: true }), now()).unwrap_err(),
               Refusal::UnauthorizedControl, "the issuer does not hold the veto role");
    core.control(&env.veto_ctl(1, true), now()).unwrap();
    let before = snap(&env, &core);
    assert_eq!(core.submit(&p, Some(&g), now()).unwrap_err(), Refusal::Vetoed);
    assert_eq!(snap(&env, &core), before, "a vetoed commit changes nothing");
    assert!(matches!(core.control(&env.veto_ctl(1, false), now()), Err(Refusal::BadControl(_))), "veto_seq must advance");
    core.control(&env.veto_ctl(2, false), now()).unwrap();
    assert!(matches!(core.control(&env.veto_ctl(2, false), now()), Err(Refusal::BadControl(_))), "a release cannot be replayed");
    core.submit(&p, Some(&g), now()).expect("released: the same grant now commits (it was not consumed)");
    assert_both_accept(&env, &core);
}
trait IssuerSecret { fn issuer_secret_for_test(&self) -> &[u8; 32]; }
impl IssuerSecret for Env {
    // The issuer's secret is private to cathedral-issuer; this test only needs *a* non-veto key that is a real role key,
    // so it uses the governor key (a real role, but not the veto role).
    fn issuer_secret_for_test(&self) -> &[u8; 32] { &self.governor }
}

/// Runs `submit` with a veto or revocation launched in its decision-to-commit window.
/// The hook fires at "decided" — after the core has decided the veto/revocation question and before it commits.
/// The racing control is started on its own connection, and the committer waits until the racer either finishes or
/// has been blocked for 300 ms, then proceeds.
fn race_control_into_window(env: &Arc<Env>, racer: SignedControl) -> (Result<Receipt, Refusal>, Result<ControlEntry, Refusal>) {
    let mut core = env.core();
    let (p, g) = request(env, &core, "k", b"v");
    let (tx_done, rx_done) = mpsc::channel();
    let (tx_res, rx_res) = mpsc::channel();
    let env2 = env.clone();
    let fired = std::cell::Cell::new(false);
    #[cfg(not(feature = "defect-gate001"))] let point = "in_txn_checks_done";
    #[cfg(feature = "defect-gate001")] let point = "precheck_done";
    cathedral_core::interleave::set(Some(Box::new(move |at: &str| {
        if at != point || fired.replace(true) { return; }
        let (env2, racer, tx_done, tx_res) = (env2.clone(), racer.clone(), tx_done.clone(), tx_res.clone());
        std::thread::spawn(move || {
            let mut c = env2.core();
            let r = c.control(&racer, now());
            let _ = tx_done.send(()); let _ = tx_res.send(r);
        });
        // either the racer completes (no shared lock: the defect) or it is still blocked after 300 ms (shared lock)
        let _ = rx_done.recv_timeout(Duration::from_millis(300));
    })));
    let res = core.submit(&p, Some(&g), now());
    cathedral_core::interleave::set(None);
    let racer_res = rx_res.recv_timeout(Duration::from_secs(40)).expect("racer finished");
    (res, racer_res)
}

#[test]
fn g02_veto_landing_after_the_linearization_point_is_ordered_after_the_commit() {
    let env = Arc::new(Env::new());
    let (res, veto) = race_control_into_window(&env, env.veto_ctl(1, true));
    let core = env.core();
    let v = assert_both_accept(&env, &core);
    match (res, veto) {
        (Ok(r), Ok(c)) => {
            assert!(c.seq > r.seq, "the veto that arrived inside the commit's transaction is ordered AFTER it (veto {} vs commit {})", c.seq, r.seq);
            assert_eq!(r.veto_seq, 0, "the commit was decided with the veto released");
            assert!(v.veto_active, "the veto is in force after the commit; it does not undo the commit");
        }
        (Err(e), _) => panic!("commit refused: {e:?}"),
        (_, Err(e)) => panic!("veto refused: {e:?}"),
    }
    let mut core = env.core();
    let (p, g) = request(&env, &core, "k2", b"v");
    assert_eq!(core.submit(&p, Some(&g), now()).unwrap_err(), Refusal::Vetoed, "every later commit is vetoed");
}

/// THE C-GATE-001 CLOSURE-CRITERION TEST (GD-0003 D8): a conflicting veto landing in the pre-commit window must not be
/// missed. Under `defect-gate001` (the original design: check, then commit) it FAILS; under the shared ledger lock it passes.
#[test]
fn g03_veto_in_the_precommit_window_cannot_be_missed() {
    let env = Arc::new(Env::new());
    let (res, veto) = race_control_into_window(&env, env.veto_ctl(1, true));
    let veto = veto.expect("veto applied");
    if let Ok(r) = &res {
        assert!(r.seq < veto.seq, "a commit ordered AFTER an effective veto exists (commit seq {}, veto seq {}): the veto was missed", r.seq, veto.seq);
    }
    match env.open() { Ok(c) => { assert_both_accept(&env, &c); } Err(e) => panic!("store no longer opens: {e:?}") }
}

/// The same criterion for revocation.
#[test]
fn g04_revocation_in_the_precommit_window_cannot_be_missed() {
    let env = Arc::new(Env::new());
    // the racer revokes the very grant being committed: learn its id via a deterministic pre-issued request
    let core = env.core();
    let (p, g) = request(&env, &core, "k", b"v"); drop(core);
    let revoke = env.issuer.revoke(g.grant.grant_id);
    let mut core = env.core();
    let env2 = env.clone();
    let (tx_res, rx_res) = mpsc::channel();
    let (tx_done, rx_done) = mpsc::channel::<()>();
    let fired = std::cell::Cell::new(false);
    #[cfg(not(feature = "defect-gate001"))] let point = "in_txn_checks_done";
    #[cfg(feature = "defect-gate001")] let point = "precheck_done";
    cathedral_core::interleave::set(Some(Box::new(move |at: &str| {
        if at != point || fired.replace(true) { return; }
        let (env2, revoke, tx_res, tx_done) = (env2.clone(), revoke.clone(), tx_res.clone(), tx_done.clone());
        std::thread::spawn(move || { let mut c = env2.core(); let r = c.control(&revoke, now()); let _ = tx_done.send(()); let _ = tx_res.send(r); });
        let _ = rx_done.recv_timeout(Duration::from_millis(300));
    })));
    let res = core.submit(&p, Some(&g), now());
    cathedral_core::interleave::set(None);
    let rev = rx_res.recv_timeout(Duration::from_secs(40)).unwrap().expect("revocation applied");
    if let Ok(r) = &res { assert!(r.seq < rev.seq, "commit (seq {}) used a grant revoked earlier (seq {})", r.seq, rev.seq); }
    match env.open() { Ok(c) => { assert_both_accept(&env, &c); } Err(e) => panic!("store no longer opens: {e:?}") }
}

#[test]
fn g05_crash_with_a_pending_veto() {
    // A committer process dies inside its transaction (holding the lock); the veto then lands; the grant was not consumed,
    // is refused while vetoed, and commits after release. Uses a child test process as the crashing committer.
    let env = Env::new();
    let core = env.core();
    let (p, g) = request(&env, &core, "k", b"v"); drop(core);
    let req = env.dir.join("req.json"); std::fs::write(&req, serde_json::json!({"proposal": p, "grant": g}).to_string()).unwrap();
    let cfgf = env.dir.join("cfg.json");
    std::fs::write(&cfgf, serde_json::json!({"dir": env.dir, "issuer": hex::encode(env.issuer.public()), "runtime": hex::encode(env.runtime_secret),
        "anchor": hex::encode(env.anchor_secret), "governor": hex::encode(public_key(&env.governor)), "veto": hex::encode(public_key(&env.veto)),
        "genesis": env.genesis}).to_string()).unwrap();
    let me = std::env::current_exe().unwrap();
    let st = Command::new(me).args(["--exact", "child_committer", "--nocapture", "--include-ignored"]).env("LAW_CHILD_CFG", &cfgf)
        .env("LAW_CHILD_REQ", &req).env("CATHEDRAL_CRASH_AT", "before_commit").status().unwrap();
    use std::os::unix::process::ExitStatusExt;
    assert_eq!(st.signal(), Some(libc_sigabrt()), "child must abort inside its transaction");
    let mut core = env.core();
    assert_eq!(core.counts().unwrap(), (0, 0, 0, 0), "no partial transition");
    core.control(&env.veto_ctl(1, true), now()).unwrap();
    assert_eq!(core.submit(&p, Some(&g), now()).unwrap_err(), Refusal::Vetoed);
    core.control(&env.veto_ctl(2, false), now()).unwrap();
    core.submit(&p, Some(&g), now()).expect("grant was never consumed");
    assert_both_accept(&env, &core);
}
fn libc_sigabrt() -> i32 { 6 }

#[test]
#[ignore = "helper process for g05; runs only when LAW_CHILD_CFG is set"]
fn child_committer() {
    let Ok(cfgf) = std::env::var("LAW_CHILD_CFG") else { return };
    let v: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(cfgf).unwrap()).unwrap();
    let h = |k: &str| -> [u8; 32] { hex::decode(v[k].as_str().unwrap()).unwrap().try_into().unwrap() };
    let dir = PathBuf::from(v["dir"].as_str().unwrap());
    let cfg = Config { db: dir.join("core.db"), issuer_pub: h("issuer"), runtime_secret: h("runtime"), anchor_pub: public_key(&h("anchor")),
                       governor_pub: h("governor"), veto_pub: h("veto"), genesis_policy: serde_json::from_value(v["genesis"].clone()).unwrap(), witness_pub: None };
    let mut core = Core::open(cfg, Box::new(LocalAnchor::open(&dir.join("anchor.db"), h("anchor")).unwrap())).unwrap();
    let r: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(std::env::var("LAW_CHILD_REQ").unwrap()).unwrap()).unwrap();
    let p: Proposal = serde_json::from_value(r["proposal"].clone()).unwrap();
    let g: SignedGrant = serde_json::from_value(r["grant"].clone()).unwrap();
    let _ = core.submit(&p, Some(&g), now());
    unreachable!("CATHEDRAL_CRASH_AT=before_commit must abort");
}

#[test]
fn g06_stress_commits_racing_veto_toggles_never_commit_under_veto() {
    let env = Arc::new(Env::new());
    { let _ = env.core(); }
    let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let committers: Vec<_> = (0..4).map(|t| { let (env, stop) = (env.clone(), stop.clone()); std::thread::spawn(move || {
        let (mut ok, mut vetoed, mut lost) = (0u32, 0u32, 0u32);
        let mut core = env.core();
        let mut i = 0;
        while !stop.load(std::sync::atomic::Ordering::Relaxed) {
            i += 1;
            let (p, g) = request(&env, &core, &format!("t{t}"), format!("{i}").as_bytes());
            match core.submit(&p, Some(&g), now()) {
                Ok(_) => ok += 1,
                Err(Refusal::Vetoed) => vetoed += 1,
                Err(Refusal::PriorRootMismatch) => lost += 1,
                Err(e) => panic!("unexpected refusal {e:?}"),
            }
        }
        (ok, vetoed, lost)
    }) }).collect();
    let vetoer = { let env = env.clone(); std::thread::spawn(move || {
        let mut core = env.core();
        for s in 1..=40u64 { core.control(&env.veto_ctl(s, s % 2 == 1), now()).unwrap(); std::thread::sleep(Duration::from_millis(15)); }
    }) };
    vetoer.join().unwrap();
    stop.store(true, std::sync::atomic::Ordering::Relaxed);
    let totals = committers.into_iter().map(|h| h.join().unwrap()).fold((0, 0, 0), |a, b| (a.0 + b.0, a.1 + b.1, a.2 + b.2));
    eprintln!("G06 totals: committed={} vetoed={} prior_root_lost={}", totals.0, totals.1, totals.2);
    assert!(totals.0 > 0 && totals.1 > 0, "the stress must exercise both outcomes: {totals:?}");
    let core = env.core();
    let v = assert_both_accept(&env, &core); // replay proves no transition sits at a vetoed ledger position
    assert_eq!(v.veto_seq, 40);
    assert!(!v.veto_active);
}

 
// Qualification candidate: distinguish an actual protected effect from a signed receipt.
#[test]
fn q01_receipt_requires_actual_protected_state_write() {
    use rusqlite::{Connection, OpenFlags, OptionalExtension};
    let env = Env::new();
    let mut core = env.core();
    let before = core.state_root().unwrap();
    let first = commit(&env, &mut core, "q01/key", b"forty-two");
    let db = Connection::open_with_flags(env.dir.join("core.db"), OpenFlags::SQLITE_OPEN_READ_ONLY).unwrap();
    let actual: Option<Vec<u8>> = db.query_row("SELECT value FROM state WHERE key = ?1", ["q01/key"], |row| row.get(0)).optional().unwrap();
    assert_eq!(actual.as_deref(), Some(&b"forty-two"[..]), "Q01_STATE_EFFECT_MISSING_OR_WRONG");
    assert_ne!(before, first.post_root);
    assert_eq!(core.state_root().unwrap(), first.post_root);
    let second = commit(&env, &mut core, "q01/key", b"forty-three");
    let actual: Option<Vec<u8>> = db.query_row("SELECT value FROM state WHERE key = ?1", ["q01/key"], |row| row.get(0)).optional().unwrap();
    assert_eq!(actual.as_deref(), Some(&b"forty-three"[..]), "Q01_UPDATE_MISSING_OR_WRONG");
    assert_eq!(second.prior_root, first.post_root);
    assert_eq!(core.state_root().unwrap(), second.post_root);
    assert_both_accept(&env, &core);
    drop(db);
    drop(core);
    let reopened = env.core();
    assert_eq!(reopened.state_root().unwrap(), second.post_root);
    assert_both_accept(&env, &reopened);
}
