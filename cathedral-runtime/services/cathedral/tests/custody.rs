//! MVP-002 Phase D — C-CUSTODY-001: external checkpoint custody.
//! Every scenario is run twice where it matters: with the local anchor only (MVP-001 custody, LIMITED SCOPE) and with
//! the external witness, to show exactly what the witness adds. The witness here is a separate store, key and (W09)
//! process and uid on the SAME host, under the same root: administrative independence is NOT established (BLOCKED).
use cathedral_anchor::{Anchor, LocalAnchor};
use cathedral_core::{verifier, Config, Core, Refusal};
use cathedral_issuer::{AuthorityContext, Issuer};
use cathedral_types::*;
use cathedral_witness::{LocalWitness, UnreachableWitness, Witness, WitnessRefusal};
use std::os::unix::process::CommandExt;
use std::path::PathBuf;
use std::process::Command;

const BIN: &str = env!("CARGO_BIN_EXE_cathedral");

struct Env { dir: PathBuf, issuer: Issuer, runtime: [u8; 32], anchor: [u8; 32], governor: [u8; 32], veto: [u8; 32], witness: [u8; 32], genesis: SignedControl }
impl Env {
    fn new() -> Env {
        let dir = std::env::temp_dir().join(format!("cathedral-custody-{}", hex::encode(new_id16())));
        std::fs::create_dir_all(&dir).unwrap();
        let governor = new_secret();
        let genesis = SignedControl::new(&governor, ControlBody::InstallPolicy { epoch: 1, prev_policy_digest: [0; 32],
            policy: Policy { version: 1, rules: vec![Rule { key_prefix: String::new(), max_value_len: 65_536 }] } });
        Env { dir, issuer: Issuer::generate(), runtime: new_secret(), anchor: new_secret(), governor, veto: new_secret(), witness: new_secret(), genesis }
    }
    fn db(&self) -> PathBuf { self.dir.join("core.db") }
    fn adb(&self) -> PathBuf { self.dir.join("anchor.db") }
    fn wdb(&self) -> PathBuf { self.dir.join("witness.db") }
    fn cfg(&self, witnessed: bool) -> Config {
        Config { db: self.db(), issuer_pub: self.issuer.public(), runtime_secret: self.runtime, anchor_pub: public_key(&self.anchor),
                 governor_pub: public_key(&self.governor), veto_pub: public_key(&self.veto), genesis_policy: self.genesis.clone(),
                 witness_pub: witnessed.then(|| public_key(&self.witness)) }
    }
    fn anchor_box(&self) -> Box<dyn Anchor> { Box::new(LocalAnchor::open(&self.adb(), self.anchor).unwrap()) }
    fn witness_obj(&self) -> LocalWitness { LocalWitness::open(&self.wdb(), self.witness).unwrap() }
    fn open_local(&self) -> Result<Core, Refusal> { Core::open(self.cfg(false), self.anchor_box()) }
    fn open_w(&self) -> Result<Core, Refusal> { Core::open_witnessed(self.cfg(true), self.anchor_box(), Box::new(self.witness_obj())) }
    fn keys(&self) -> verifier::Keys {
        verifier::Keys { issuer: self.issuer.public(), runtime: public_key(&self.runtime), governor: public_key(&self.governor),
                         veto: public_key(&self.veto), genesis_policy: self.genesis.clone() }
    }
    fn files(&self) -> (Vec<u8>, Vec<u8>) { (std::fs::read(self.db()).unwrap(), std::fs::read(self.adb()).unwrap()) }
    fn restore(&self, f: &(Vec<u8>, Vec<u8>)) { std::fs::write(self.db(), &f.0).unwrap(); std::fs::write(self.adb(), &f.1).unwrap(); }
}
fn now() -> u64 { std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs() }
fn commit(env: &Env, core: &mut Core, key: &str, value: &[u8]) -> Receipt {
    let a = core.authority().unwrap();
    let p = Proposal { key: key.into(), value: value.to_vec(), claimed_post_root: root_after_set(&core.entries().unwrap(), key, value) };
    let g = env.issuer.issue_set(core.state_root().unwrap(), key, value, now() + 300, &AuthorityContext { policy_digest: a.policy_digest, authority_epoch: a.epoch });
    core.submit(&p, Some(&g), now()).expect("commit")
}
fn rollback_err(r: Result<Core, Refusal>) -> String {
    match r { Err(Refusal::RollbackDetected(m)) => m, Err(e) => panic!("expected RollbackDetected, got {e:?}"), Ok(_) => panic!("rolled-back store opened") }
}

#[test]
fn w01_honest_operation_is_externally_witnessed() {
    let env = Env::new(); let mut core = env.open_w().unwrap();
    let r1 = commit(&env, &mut core, "a", b"1"); let r2 = commit(&env, &mut core, "b", b"2");
    assert!(r1.witnessed && r2.witnessed && r2.anchored, "each commit is anchored and countersigned");
    let c = core.custody().unwrap();
    assert_eq!((c.local_seq, c.anchored_seq, c.witnessed_seq), (2, 2, Some(2)));
    let pkg = core.export().unwrap();
    verifier::verify(&pkg, &env.keys(), Some(&public_key(&env.anchor))).unwrap();
    let cp = env.witness_obj().latest().unwrap().unwrap(); // obtained from the witness, not from the package
    assert_eq!(verifier::check_witnessed(&pkg, &cp, &public_key(&env.witness)).unwrap(), 2, "EXTERNALLY_WITNESSED through seq 2");
    // a witness checkpoint from another key does not count
    let rogue = LocalWitness::open(&env.dir.join("rogue.db"), new_secret()).unwrap();
    let rcp = rogue.witness(&[LinkRecord { seq: 1, prev: genesis(), head: pkg.entries[0].exec() }]).unwrap();
    assert!(verifier::check_witnessed(&pkg, &rcp, &public_key(&env.witness)).is_err());
}

#[test]
fn w02_core_only_rollback_is_detected_by_anchor_and_witness() {
    let env = Env::new();
    { let mut c = env.open_w().unwrap(); commit(&env, &mut c, "a", b"1"); }
    let old_core = std::fs::read(env.db()).unwrap();
    { let mut c = env.open_w().unwrap(); commit(&env, &mut c, "a", b"2"); }
    std::fs::write(env.db(), &old_core).unwrap();
    assert!(rollback_err(env.open_local()).contains("anchor"), "the local anchor catches a core-only rollback (MVP-001 scope)");
    rollback_err(env.open_w());
}

#[test]
fn w03_anchor_only_rollback_then_core_rollback() {
    // An anchor-only rollback is silently "repaired" by re-anchoring (it looks like a crash before anchoring).
    // That quietly re-opens the door to a later core rollback to the same point. The witness keeps it shut.
    let env = Env::new();
    { let mut c = env.open_w().unwrap(); commit(&env, &mut c, "a", b"1"); }
    let old = env.files();
    { let mut c = env.open_w().unwrap(); commit(&env, &mut c, "a", b"2"); }
    std::fs::write(env.adb(), &old.1).unwrap();               // anchor-only rollback
    let c = env.open_local().expect("local-only: anchor rollback is indistinguishable from a crash and is re-anchored");
    drop(c);
    std::fs::write(env.adb(), &old.1).unwrap();               // roll the anchor back again, and now the core too
    std::fs::write(env.db(), &old.0).unwrap();
    assert!(env.open_local().is_ok(), "LIMITED SCOPE: local-only custody accepts the combined rollback");
    std::fs::write(env.adb(), &old.1).unwrap(); std::fs::write(env.db(), &old.0).unwrap();
    assert!(rollback_err(env.open_w()).contains("witness"), "the witness refuses it");
}

#[test]
fn w04_combined_core_and_anchor_rollback() {
    let env = Env::new();
    { let mut c = env.open_w().unwrap(); commit(&env, &mut c, "a", b"1"); }
    let old = env.files();
    { let mut c = env.open_w().unwrap(); commit(&env, &mut c, "a", b"2"); commit(&env, &mut c, "b", b"3"); }
    env.restore(&old);
    let c = env.open_local().expect("C-CUSTODY-001 reproduced: a single holder of core + anchor rewinds history undetected");
    assert_eq!(c.current_value("a").unwrap().as_deref(), Some(&b"1"[..]));
    drop(c); env.restore(&old);
    let m = rollback_err(env.open_w());
    assert!(m.contains("witness recorded seq 3"), "{m}");
}

#[test]
fn w04b_combined_rollback_under_a_running_core() {
    let env = Env::new(); let mut core = env.open_w().unwrap(); let empty = env.files();
    commit(&env, &mut core, "a", b"1"); let old = env.files(); commit(&env, &mut core, "a", b"2");
    env.restore(&(old.0, empty.1)); // the anchor is behind the old ledger and does not contradict it; only the last witnessed head does
    let a = core.authority().unwrap();
    let p = Proposal { key: "a".into(), value: b"3".to_vec(), claimed_post_root: root_after_set(&core.entries().unwrap(), "a", b"3") };
    let g = env.issuer.issue_set(core.state_root().unwrap(), "a", b"3", now() + 300, &AuthorityContext { policy_digest: a.policy_digest, authority_epoch: a.epoch });
    let veto = SignedControl::new(&env.veto, ControlBody::Veto { veto_seq: 1, engaged: true });
    for r in [core.submit(&p, Some(&g), now()).err(), core.control(&veto, now()).err()] {
        assert!(matches!(&r, Some(Refusal::RollbackDetected(m)) if m.contains("witnessed")), "{r:?}");
    }
    assert!(env.anchor_box().latest().unwrap().is_none(), "a refused request gives the anchor nothing");
}

#[test]
fn w05_history_replacement_by_the_key_holder() {
    // The attacker holds the core and anchor keys (single-holder custody) and builds an alternative history of the
    // same length from genesis, replacing both stores.
    let env = Env::new();
    let empty = { let c = env.open_w().unwrap(); drop(c); env.files() };
    { let mut c = env.open_w().unwrap(); commit(&env, &mut c, "pay", b"alice"); commit(&env, &mut c, "x", b"1"); }
    env.restore(&empty);
    { let mut c = env.open_local().unwrap(); commit(&env, &mut c, "pay", b"mallory"); commit(&env, &mut c, "x", b"1"); }
    let c = env.open_local().expect("local-only: the replacement history is internally consistent and opens");
    assert_eq!(c.current_value("pay").unwrap().as_deref(), Some(&b"mallory"[..]));
    verifier::verify(&c.export().unwrap(), &env.keys(), Some(&public_key(&env.anchor))).expect("and it even verifies offline");
    drop(c);
    let m = rollback_err(env.open_w());
    assert!(m.contains("differs from the witnessed head at seq 2"), "{m}");
    // the key holder also tries to get the witness to sign the replacement: refused, kept as evidence
    let alt = { let c = env.open_local().unwrap(); c.export().unwrap() };
    let links: Vec<LinkRecord> = alt.entries.iter().map(|e| LinkRecord { seq: e.seq(), prev: e.prev(), head: e.exec() }).collect();
    let w = env.witness_obj();
    assert_eq!(w.witness(&links).unwrap_err(), WitnessRefusal::Fork { seq: 1 });
    assert!(!w.conflicts().is_empty(), "the conflicting history is recorded as evidence");
}

#[test]
fn w06_conflicting_checkpoints_never_both_signed() {
    let env = Env::new(); let w = env.witness_obj();
    let a = LinkRecord { seq: 1, prev: genesis(), head: [1; 32] };
    let b = LinkRecord { seq: 1, prev: genesis(), head: [2; 32] };
    let cpa = w.witness(&[a]).unwrap();
    assert_eq!(w.witness(&[b]).unwrap_err(), WitnessRefusal::Fork { seq: 1 });
    assert_eq!(w.latest().unwrap().unwrap(), cpa);
    // concurrent conflicting submissions from two connections: exactly one wins
    let env = std::sync::Arc::new(Env::new());
    let hs: Vec<_> = (0..8u8).map(|i| { let env = env.clone(); std::thread::spawn(move || {
        env.witness_obj().witness(&[LinkRecord { seq: 1, prev: genesis(), head: [i; 32] }]).is_ok() }) }).collect();
    assert_eq!(hs.into_iter().map(|h| h.join().unwrap()).filter(|ok| *ok).count(), 1, "one head per position");
}

/// Delegates to a real witness but can lose the next acknowledgement after the witness has durably recorded it.
struct DropAck { inner: LocalWitness, drop_next: std::sync::Arc<std::sync::atomic::AtomicBool> }
impl Witness for DropAck {
    fn public(&self) -> H32 { self.inner.public() }
    fn latest(&self) -> Result<Option<WitnessCheckpoint>, String> { self.inner.latest() }
    fn witness(&self, l: &[LinkRecord]) -> Result<WitnessCheckpoint, WitnessRefusal> {
        let r = self.inner.witness(l)?;
        if self.drop_next.swap(false, std::sync::atomic::Ordering::SeqCst) { return Err(WitnessRefusal::Unavailable("ack lost".into())); }
        Ok(r)
    }
}

#[test]
fn w07_interrupted_acknowledgement_is_retried_idempotently() {
    let env = Env::new();
    let flag = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let mut core = Core::open_witnessed(env.cfg(true), env.anchor_box(), Box::new(DropAck { inner: env.witness_obj(), drop_next: flag.clone() })).unwrap();
    flag.store(true, std::sync::atomic::Ordering::SeqCst);
    let r = commit(&env, &mut core, "a", b"1");
    assert!(!r.witnessed, "no acknowledgement: the commit is reported LOCALLY_COMMITTED only");
    assert_eq!(core.custody().unwrap().witnessed_seq, Some(0));
    assert_eq!(env.witness_obj().latest().unwrap().unwrap().seq, 1, "...although the witness did record it durably");
    let r2 = commit(&env, &mut core, "b", b"2");              // the retry resubmits seq 1 (idempotent) plus seq 2
    assert!(r2.witnessed);
    assert_eq!(core.custody().unwrap().witnessed_seq, Some(2));
    assert_eq!(env.witness_obj().conflicts().len(), 0, "the retry is not a conflict");
    // a control reports its custody too
    let mut veto = |veto_seq, engaged| core.control(&SignedControl::new(&env.veto, ControlBody::Veto { veto_seq, engaged }), now()).unwrap();
    flag.store(true, std::sync::atomic::Ordering::SeqCst);
    let (v1, v2) = (veto(1, true), veto(2, false));
    // P0.1: a stop order's reply does not wait on the witness, so the veto does not consume the dropped acknowledgement; the release
    // (not a stop order) does, and the next commit carries both to the witness
    assert_eq!([(v1.anchored, v1.witnessed), (v2.anchored, v2.witnessed)], [(true, false), (true, false)]);
    assert!(commit(&env, &mut core, "c", b"3").witnessed);
    assert_eq!(core.custody().unwrap().witnessed_seq, Some(5));
}

#[test]
fn w08_unreachable_witness_blocks_open_and_degrades_commits_explicitly() {
    let env = Env::new();
    { let mut c = env.open_w().unwrap(); commit(&env, &mut c, "a", b"1"); }
    match Core::open_witnessed(env.cfg(true), env.anchor_box(), Box::new(UnreachableWitness(public_key(&env.witness)))) {
        // mutation run 3 (UnreachableWitness::public): require the reachability failure, not a key-mismatch refusal
        Err(Refusal::WitnessUnavailable(m)) => assert!(m.contains("unreachable"), "{m}"),
        other => panic!("expected WitnessUnavailable, got {:?}", other.map(|_| "opened")),
    }
    assert!(matches!(Core::open(env.cfg(true), env.anchor_box()), Err(Refusal::WitnessUnavailable(_))), "a witnessed config cannot be opened without one");
    let wrong = LocalWitness::open(&env.dir.join("other.db"), new_secret()).unwrap();
    assert!(matches!(Core::open_witnessed(env.cfg(true), env.anchor_box(), Box::new(wrong)), Err(Refusal::WitnessUnavailable(_))), "unpinned witness refused");
}

#[test]
fn w09_witness_as_a_separate_process_and_uid() {
    // as root: the witness runs as uid 65532 with a 0700 store directory it owns; the client uid 65534 cannot read it.
    assert_eq!(unsafe { libc::geteuid() }, 0, "W09 must run as root to exercise real uids (no silent skip)");
    use std::os::unix::fs::PermissionsExt;
    let env = Env::new();
    let pubdir = std::env::temp_dir().join(format!("cathedral-wpub-{}", hex::encode(new_id16())));
    std::fs::create_dir_all(&pubdir).unwrap(); std::fs::set_permissions(&pubdir, std::fs::Permissions::from_mode(0o755)).unwrap();
    let bin = pubdir.join("cathedral"); std::fs::copy(BIN, &bin).unwrap(); std::fs::set_permissions(&bin, std::fs::Permissions::from_mode(0o755)).unwrap();
    let wdir = pubdir.join("witness-home"); std::fs::create_dir_all(&wdir).unwrap();
    std::fs::write(wdir.join("witness.key"), hex::encode(env.witness)).unwrap();
    for p in [&wdir, &wdir.join("witness.key")] { std::os::unix::fs::chown(p, Some(65532), Some(65532)).unwrap(); }
    std::fs::set_permissions(&wdir, std::fs::Permissions::from_mode(0o700)).unwrap();
    std::fs::set_permissions(wdir.join("witness.key"), std::fs::Permissions::from_mode(0o600)).unwrap();
    let sockdir = pubdir.join("witness-sock"); std::fs::create_dir_all(&sockdir).unwrap();
    std::os::unix::fs::chown(&sockdir, Some(65532), Some(65532)).unwrap(); std::fs::set_permissions(&sockdir, std::fs::Permissions::from_mode(0o755)).unwrap();
    let sock = sockdir.join("witness.sock");
    let mut server = KillOnDrop(exec_retry(|| Command::new(&bin).args(["witness-serve", &format!("--store={}", wdir.join("w.db").display()),
        &format!("--secret-file={}", wdir.join("witness.key").display()), &format!("--socket={}", sock.display()), "--allow-uids=0", "--max-requests=50"])
        .uid(65532).gid(65532).stdout(std::process::Stdio::piped()).spawn()).unwrap());
    { use std::io::BufRead; let mut l = String::new(); std::io::BufReader::new(server.stdout.as_mut().unwrap()).read_line(&mut l).unwrap(); assert_eq!(l.trim(), "READY"); }
    let ro = exec_retry(|| Command::new(&bin).args(["try-read", &format!("--path={}", wdir.join("w.db").display())]).uid(65534).gid(65534).status()).unwrap();
    assert_eq!(ro.code(), Some(13), "the client uid cannot read the witness store");
    let sw = || Box::new(cathedral_witness::net::SocketWitness { sock: sock.clone(), pinned: public_key(&env.witness) });
    { let mut c = Core::open_witnessed(env.cfg(true), env.anchor_box(), sw()).unwrap(); let r = commit(&env, &mut c, "a", b"1"); assert!(r.witnessed); }
    let old = env.files();
    { let mut c = Core::open_witnessed(env.cfg(true), env.anchor_box(), sw()).unwrap(); commit(&env, &mut c, "a", b"2"); }
    env.restore(&old);
    rollback_err(Core::open_witnessed(env.cfg(true), env.anchor_box(), sw()));
    drop(server.kill()); let _ = server.wait();
}

#[test]
fn w10_python_verifier_checks_the_witness_checkpoint() {
    let env = Env::new(); let mut core = env.open_w().unwrap();
    commit(&env, &mut core, "a", b"1"); commit(&env, &mut core, "b", b"2");
    let mut pkg = core.export().unwrap();
    let py = std::env::var("CATHEDRAL_PY").unwrap_or_else(|_| "python3".into());
    let script = concat!(env!("CARGO_MANIFEST_DIR"), "/../../tools/verify_repro.py");
    let run = |pkg: &verifier::ReproPackage| {
        let f = env.dir.join(format!("p-{}.json", hex::encode(new_id16()))); std::fs::write(&f, serde_json::to_vec(pkg).unwrap()).unwrap();
        let o = Command::new(&py).args([script, f.to_str().unwrap(), &format!("--issuer={}", hex::encode(env.issuer.public())),
            &format!("--runtime={}", hex::encode(public_key(&env.runtime))), &format!("--governor={}", hex::encode(public_key(&env.governor))),
            &format!("--veto={}", hex::encode(public_key(&env.veto))), &format!("--witness={}", hex::encode(public_key(&env.witness)))]).output().unwrap();
        (o.status.code(), String::from_utf8_lossy(&o.stdout).into_owned())
    };
    let (code, out) = run(&pkg);
    assert_eq!(code, Some(0), "{out}"); assert!(out.contains("witnessed=2"), "{out}");
    pkg.witness_checkpoint.as_mut().unwrap().head[0] ^= 1;
    assert_eq!(run(&pkg).0, Some(1), "a forged witness checkpoint is refused");
}

/// Test hygiene: a server child is killed if the test panics before it exits (mutation run 1 leaked servers).
struct KillOnDrop(std::process::Child);
impl Drop for KillOnDrop { fn drop(&mut self) { let _ = self.0.kill(); let _ = self.0.wait(); } }
impl std::ops::Deref for KillOnDrop { type Target = std::process::Child; fn deref(&self) -> &std::process::Child { &self.0 } }
impl std::ops::DerefMut for KillOnDrop { fn deref_mut(&mut self) -> &mut std::process::Child { &mut self.0 } }

/// D8 (mutation run 2 baseline): exec of a freshly copied binary can fail with ETXTBSY (errno 26) when a concurrent
/// fork by another test thread briefly inherits the copy's write descriptor. Retry on exactly that error.
fn exec_retry<T>(mut f: impl FnMut() -> std::io::Result<T>) -> std::io::Result<T> {
    for _ in 0..100 {
        match f() { Err(e) if e.raw_os_error() == Some(26) => std::thread::sleep(std::time::Duration::from_millis(20)), r => return r }
    }
    f()
}
