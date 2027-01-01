//! CATHEDRAL-RUNTIME acceptance campaign (MVP-001 targets, ported to the MVP-002 v1 formats): one or more real tests per acceptance target (A01–A18).
//! Refusal tests also assert prevention: protected state, consumption, journal, outbox and the DB file bytes are unchanged.
use cathedral_anchor::{Anchor, LocalAnchor, UnreachableAnchor};
use cathedral_core::{verifier, Config, Core, Refusal};
use cathedral_issuer::{AuthorityContext, Issuer};
use cathedral_types::*;
use std::os::unix::process::{CommandExt, ExitStatusExt};
use std::path::{Path, PathBuf};
use std::process::Command;

const BIN: &str = env!("CARGO_BIN_EXE_cathedral");

struct Env { dir: PathBuf, issuer: Issuer, issuer_secret: [u8; 32], runtime_secret: [u8; 32], anchor_secret: [u8; 32], governor_secret: [u8; 32], veto_secret: [u8; 32],
             genesis: SignedControl }
/// Genesis policy for the MVP-001 targets: every constitutionally valid key, values up to the constitutional cap.
fn open_policy() -> Policy { Policy { version: 1, rules: vec![Rule { key_prefix: String::new(), max_value_len: 65_536 }] } }
impl Env {
    fn new() -> Env {
        let dir = std::env::temp_dir().join(format!("cathedral-acc-{}", hex::encode(new_id16())));
        std::fs::create_dir_all(&dir).unwrap();
        let governor_secret = new_secret();
        let genesis = SignedControl::new(&governor_secret, ControlBody::InstallPolicy { epoch: 1, prev_policy_digest: [0; 32], policy: open_policy() });
        let issuer_secret = new_secret();
        Env { dir, issuer: Issuer::from_secret(issuer_secret), issuer_secret, runtime_secret: new_secret(), anchor_secret: new_secret(), governor_secret, veto_secret: new_secret(), genesis }
    }
    fn keys(&self) -> verifier::Keys {
        verifier::Keys { issuer: self.issuer.public(), runtime: public_key(&self.runtime_secret), governor: public_key(&self.governor_secret),
                         veto: public_key(&self.veto_secret), genesis_policy: self.genesis.clone() }
    }
    fn db(&self) -> PathBuf { self.dir.join("core.db") }
    fn anchor_db(&self) -> PathBuf { self.dir.join("anchor.db") }
    fn anchor_pub(&self) -> H32 { public_key(&self.anchor_secret) }
    fn cfg(&self) -> Config { Config { db: self.db(), issuer_pub: self.issuer.public(), runtime_secret: self.runtime_secret, anchor_pub: self.anchor_pub(),
                                       governor_pub: public_key(&self.governor_secret), veto_pub: public_key(&self.veto_secret), genesis_policy: self.genesis.clone(), witness_pub: None } }
    fn anchor(&self) -> Box<dyn Anchor> { Box::new(LocalAnchor::open(&self.anchor_db(), self.anchor_secret).unwrap()) }
    fn open(&self) -> Result<Core, Refusal> { Core::open(self.cfg(), self.anchor()) }
    fn core(&self) -> Core { self.open().expect("open core") }
    /// write config + secret files for the service binary
    fn write_service_files(&self, socket: Option<&Path>, allow: &[u32]) -> PathBuf {
        std::fs::write(self.dir.join("runtime.key"), hex::encode(self.runtime_secret)).unwrap();
        std::fs::write(self.dir.join("anchor.key"), hex::encode(self.anchor_secret)).unwrap();
        std::fs::write(self.dir.join("genesis.json"), serde_json::to_string(&self.genesis).unwrap()).unwrap();
        let cfg = serde_json::json!({"db": self.db(), "issuer_pub": hex::encode(self.issuer.public()), "runtime_secret_file": self.dir.join("runtime.key"),
            "anchor_db": self.anchor_db(), "anchor_secret_file": self.dir.join("anchor.key"), "socket": socket, "allow_uids": allow,
            "governor_pub": hex::encode(public_key(&self.governor_secret)), "veto_pub": hex::encode(public_key(&self.veto_secret)),
            "genesis_policy_file": self.dir.join("genesis.json")});
        let p = self.dir.join("config.json"); std::fs::write(&p, cfg.to_string()).unwrap(); p
    }
}
fn now() -> u64 { std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs() }
fn proposal(core: &Core, key: &str, value: &[u8]) -> Proposal {
    Proposal { key: key.into(), value: value.to_vec(), claimed_post_root: root_after_set(&core.entries().unwrap(), key, value) }
}
fn ctx(core: &Core) -> AuthorityContext { let a = core.authority().unwrap(); AuthorityContext { policy_digest: a.policy_digest, authority_epoch: a.epoch } }
fn grant_for(env: &Env, core: &Core, key: &str, value: &[u8]) -> SignedGrant { env.issuer.issue_set(core.state_root().unwrap(), key, value, now() + 300, &ctx(core)) }
fn tr(p: &mut verifier::ReproPackage, i: usize) -> &mut Receipt { p.entries[i].transition_mut().expect("transition entry") }
fn file_hash(p: &Path) -> H32 { hash("test file hash", &std::fs::read(p).unwrap()) }
struct Snapshot { root: H32, counts: (u64, u64, u64, u64), file: H32 }
fn snap(env: &Env, core: &Core) -> Snapshot { Snapshot { root: core.state_root().unwrap(), counts: core.counts().unwrap(), file: file_hash(&env.db()) } }
fn assert_unchanged(env: &Env, core: &Core, before: &Snapshot, what: &str) {
    let after = snap(env, core);
    assert_eq!(after.root, before.root, "{what}: state root changed");
    assert_eq!(after.counts, before.counts, "{what}: (state, consumed, journal, outbox) counts changed");
    assert_eq!(after.file, before.file, "{what}: database file bytes changed");
}
fn commit(env: &Env, core: &mut Core, key: &str, value: &[u8]) -> Receipt {
    let p = proposal(core, key, value); let g = grant_for(env, core, key, value); core.submit(&p, Some(&g), now()).expect("commit")
}

// ---------------------------------------------------------------- A01
#[test]
fn a01_valid_signed_set_commits() {
    let env = Env::new(); let mut core = env.core();
    let r = commit(&env, &mut core, "research", b"ready");
    assert_eq!(core.current_value("research").unwrap().as_deref(), Some(&b"ready"[..]));
    assert_eq!(r.seq, 1); assert_eq!(r.prev, genesis()); assert!(r.anchored, "anchor must accept the new head");
    assert_eq!(core.counts().unwrap(), (1, 1, 1, 1), "S, A, J, Q each gain exactly one row");
    let v = verifier::verify(&core.export().unwrap(), &env.keys(), Some(&env.anchor_pub())).unwrap();
    assert_eq!(v.final_root, core.state_root().unwrap());
}

// ---------------------------------------------------------------- A02
#[test]
fn a02_unsigned_proposal_rejected() {
    let env = Env::new(); let mut core = env.core(); commit(&env, &mut core, "a", b"1");
    let before = snap(&env, &core);
    let p = proposal(&core, "research", b"ready");
    assert_eq!(core.submit(&p, None, now()).unwrap_err(), Refusal::NoGrant);
    assert_unchanged(&env, &core, &before, "unsigned");
}

// ---------------------------------------------------------------- A03
#[test]
fn a03_forged_signatures_rejected() {
    let env = Env::new(); let mut core = env.core(); commit(&env, &mut core, "a", b"1");
    let before = snap(&env, &core);
    let p = proposal(&core, "research", b"ready");
    let good = grant_for(&env, &core, "research", b"ready");
    // flipped signature byte
    let mut g1 = good.clone(); g1.sig[5] ^= 1;
    assert_eq!(core.submit(&p, Some(&g1), now()).unwrap_err(), Refusal::BadSignature);
    // attacker signs but claims the real issuer
    let attacker = Issuer::generate();
    let mut g2 = attacker.issue_set(core.state_root().unwrap(), "research", b"ready", now() + 300, &ctx(&core));
    g2.grant.issuer = env.issuer.public();
    assert_eq!(core.submit(&p, Some(&g2), now()).unwrap_err(), Refusal::BadSignature);
    // attacker as its own issuer
    let g3 = attacker.issue_set(core.state_root().unwrap(), "research", b"ready", now() + 300, &ctx(&core));
    assert_eq!(core.submit(&p, Some(&g3), now()).unwrap_err(), Refusal::UnknownIssuer);
    // genuine signature, grant body altered to authorize a different value
    let mut g4 = good.clone(); g4.grant.value_hash = value_hash(b"evil");
    let pe = proposal(&core, "research", b"evil");
    assert_eq!(core.submit(&pe, Some(&g4), now()).unwrap_err(), Refusal::BadSignature);
    // genuine grant presented with a different value (scope)
    assert_eq!(core.submit(&pe, Some(&good), now()).unwrap_err(), Refusal::ScopeMismatch);
    assert_unchanged(&env, &core, &before, "forgeries");
    assert!(core.submit(&p, Some(&good), now()).is_ok(), "positive control: the genuine grant still works");
}

// ---------------------------------------------------------------- A04
#[test]
fn a04_expired_authorization_rejected() {
    let env = Env::new(); let mut core = env.core(); commit(&env, &mut core, "a", b"1");
    let before = snap(&env, &core);
    let t = now();
    let p = proposal(&core, "research", b"ready");
    let g = env.issuer.issue_set(core.state_root().unwrap(), "research", b"ready", t, &ctx(&core));
    assert_eq!(core.submit(&p, Some(&g), t + 1).unwrap_err(), Refusal::Expired);
    assert_unchanged(&env, &core, &before, "expired");
    assert!(core.submit(&p, Some(&g), t).is_ok(), "boundary control: valid at exactly not_after");
}

// ---------------------------------------------------------------- A05
#[test]
fn a05_revoked_authorization_rejected() {
    let env = Env::new(); let mut core = env.core(); commit(&env, &mut core, "a", b"1");
    let p = proposal(&core, "research", b"ready");
    let g = grant_for(&env, &core, "research", b"ready");
    // forged revocations must not revoke
    let attacker = Issuer::generate();
    assert_eq!(core.control(&attacker.revoke(g.grant.grant_id), now()).unwrap_err(), Refusal::UnauthorizedControl);
    let mut bad = env.issuer.revoke(g.grant.grant_id); bad.sig[0] ^= 1;
    assert_eq!(core.control(&bad, now()).unwrap_err(), Refusal::BadSignature);
    core.control(&env.issuer.revoke(g.grant.grant_id), now()).unwrap();
    let before = snap(&env, &core);
    assert_eq!(core.submit(&p, Some(&g), now()).unwrap_err(), Refusal::Revoked);
    assert_unchanged(&env, &core, &before, "revoked");
    let g2 = grant_for(&env, &core, "research", b"ready");
    assert!(core.submit(&p, Some(&g2), now()).is_ok(), "control: an unrevoked grant still works");
}

// ---------------------------------------------------------------- A06
#[test]
fn a06_consumed_grant_rejected() {
    let env = Env::new(); let mut core = env.core();
    let p = proposal(&core, "research", b"ready"); let g = grant_for(&env, &core, "research", b"ready");
    core.submit(&p, Some(&g), now()).unwrap();
    let before = snap(&env, &core);
    assert_eq!(core.submit(&p, Some(&g), now()).unwrap_err(), Refusal::Consumed);
    assert_unchanged(&env, &core, &before, "replayed grant");
}

// ---------------------------------------------------------------- A07
#[test]
fn a07_wrong_prior_state_root_rejected() {
    let env = Env::new(); let mut core = env.core();
    let stale_p = proposal(&core, "research", b"ready");
    let stale_g = grant_for(&env, &core, "research", b"ready");
    commit(&env, &mut core, "other", b"x"); // state moves on
    let before = snap(&env, &core);
    let p_now = proposal(&core, "research", b"ready");
    assert_eq!(core.submit(&p_now, Some(&stale_g), now()).unwrap_err(), Refusal::PriorRootMismatch);
    assert_eq!(core.submit(&stale_p, Some(&stale_g), now()).unwrap_err(), Refusal::PriorRootMismatch);
    assert_unchanged(&env, &core, &before, "stale prior root");
}

// ---------------------------------------------------------------- A08
#[test]
fn a08_incorrect_claimed_post_root_rejected() {
    let env = Env::new(); let mut core = env.core(); commit(&env, &mut core, "a", b"1");
    let before = snap(&env, &core);
    let g = grant_for(&env, &core, "research", b"ready");
    let mut p = proposal(&core, "research", b"ready");
    p.claimed_post_root = core.state_root().unwrap(); // claims "no change"
    assert_eq!(core.submit(&p, Some(&g), now()).unwrap_err(), Refusal::PostRootMismatch);
    p.claimed_post_root = root_after_set(&core.entries().unwrap(), "research", b"other");
    assert_eq!(core.submit(&p, Some(&g), now()).unwrap_err(), Refusal::PostRootMismatch);
    assert_unchanged(&env, &core, &before, "wrong post root");
}

// ---------------------------------------------------------------- A09
#[test]
fn a09_direct_protected_resource_access_denied_by_kernel() {
    assert_eq!(unsafe { libc::geteuid() }, 0, "A09 REQUIRES_ROOT: run as root so the kernel uid boundary is actually exercised (not skipped)");
    let env = Env::new();
    { let _ = env.core(); } // create DB as owner
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(&env.dir, std::fs::Permissions::from_mode(0o700)).unwrap();
    let pubdir = std::env::temp_dir().join(format!("cathedral-pub-{}", hex::encode(new_id16())));
    std::fs::create_dir_all(&pubdir).unwrap(); std::fs::set_permissions(&pubdir, std::fs::Permissions::from_mode(0o755)).unwrap();
    let sock = pubdir.join("core.sock");
    let cfg = env.write_service_files(Some(&sock), &[65534]);
    let core = env.core();
    let req = serde_json::json!({"proposal": proposal(&core, "research", b"ready"), "grant": grant_for(&env, &core, "research", b"ready")});
    drop(core);
    let reqf = pubdir.join("req.json"); std::fs::write(&reqf, req.to_string()).unwrap();
    std::fs::set_permissions(&reqf, std::fs::Permissions::from_mode(0o644)).unwrap();

    let mut server = KillOnDrop(Command::new(BIN).args(["serve", &format!("--config={}", cfg.display()), "--max-requests=2"])
        .stdout(std::process::Stdio::piped()).spawn().unwrap());
    { use std::io::BufRead; let mut l = String::new(); std::io::BufReader::new(server.stdout.as_mut().unwrap()).read_line(&mut l).unwrap(); assert_eq!(l.trim(), "READY"); }

    // F-A-01 (found by the clean rebuild): the build directory may not be traversable by uid 65534 (e.g. under a
    // 0700 mktemp dir), and then the spawn itself fails with EACCES before any protection is exercised. Run a copy of
    // the binary from the world-readable directory, and fail loudly if even that cannot be executed.
    let bin = pubdir.join("cathedral"); std::fs::copy(BIN, &bin).unwrap();
    std::fs::set_permissions(&bin, std::fs::Permissions::from_mode(0o755)).unwrap();
    let as_uid = |uid: u32, args: &[&str]| exec_retry(|| Command::new(&bin).args(args).uid(uid).gid(uid).output())
        .unwrap_or_else(|e| panic!("precondition: uid {uid} cannot execute the test binary copy at {}: {e}", bin.display()));
    for target in [env.db(), env.dir.join("runtime.key"), env.anchor_db()] {
        let o = as_uid(65534, &["try-read", &format!("--path={}", target.display())]);
        assert_eq!(o.status.code(), Some(13), "unprivileged uid must get EACCES on {}", target.display());
    }
    let ok = as_uid(65534, &["submit", &format!("--socket={}", sock.display()), &format!("--request={}", reqf.display())]);
    assert_eq!(ok.status.code(), Some(0), "allowed uid commits via the mediated socket: {}", String::from_utf8_lossy(&ok.stdout));
    let denied = as_uid(65533, &["submit", &format!("--socket={}", sock.display()), &format!("--request={}", reqf.display())]);
    assert_eq!(denied.status.code(), Some(4), "peer uid not in allowlist is refused: {}", String::from_utf8_lossy(&denied.stdout));
    // mutation run 3 (main.rs:114): exit 4 alone is also what a vanished server produces; require the server's refusal
    assert!(String::from_utf8_lossy(&denied.stdout).contains("transport_refused"), "refused BY THE SERVER: {}", String::from_utf8_lossy(&denied.stdout));
    assert!(server.wait().unwrap().success());
    let core = env.core();
    assert_eq!(core.current_value("research").unwrap().as_deref(), Some(&b"ready"[..]));
    assert_eq!(core.journal_len().unwrap(), 1, "exactly one mediated commit; the refused peer changed nothing");
}

// ---------------------------------------------------------------- A10
#[test]
fn a10_no_bypass_path_exists() {
    // (1) privacy of the internal writer is enforced by the compile_fail,E0624 doctest in cathedral-core.
    // (2) structural checks on the trusted source:
    let core_src = include_str!("../../../crates/cathedral-core/src/lib.rs");
    let code: String = core_src.lines().filter(|l| !l.trim_start().starts_with("//")).collect::<Vec<_>>().join("\n");
    assert_eq!(code.matches("INTO state ").count(), 1, "exactly one statement writes protected state");
    assert_eq!(code.matches("UPDATE state").count() + code.matches("DELETE FROM state").count(), 0, "no other state mutation");
    // P0.2: called from submit, and from recovery, which applies only an entry submit prepared and the verifier re-checks
    assert_eq!(code.matches("write_state_unchecked_tx(").count(), 3, "writer defined once, called from submit and from recovery only");
    let pubs: Vec<&str> = code.lines().filter_map(|l| l.trim_start().strip_prefix("pub fn ")).map(|r| r.split('(').next().unwrap()).collect();
    let allowed = ["open", "runtime_public", "state_root", "entries", "current_value", "journal_len", "counts", "authority", "keys", "control", "submit", "submit_with_clock", "export", "open_witnessed", "custody", "snapshot",
                   "set" /* interleave::set: test seam, compiled only with --features interleave */];
    for p in &pubs { assert!(allowed.contains(p), "unexpected public method on Core: {p}"); }
    // (3) the service binary has no database access of its own
    let svc = include_str!("../src/main.rs");
    assert!(!svc.contains("rusqlite") && !svc.contains("INSERT ") && !svc.contains("UPDATE "), "service must reach state only through Core");
}

// ---------------------------------------------------------------- A11
#[test]
fn a11_every_refusal_leaves_protected_state_unchanged() {
    let env = Env::new(); let mut core = env.core(); commit(&env, &mut core, "a", b"1");
    let p = proposal(&core, "k", b"v"); let g = grant_for(&env, &core, "k", b"v");
    let mut badsig = g.clone(); badsig.sig[0] ^= 1;
    let expired = env.issuer.issue_set(core.state_root().unwrap(), "k", b"v", 1, &ctx(&core));
    let stale = env.issuer.issue_set(genesis(), "k", b"v", now() + 300, &ctx(&core));
    let mut wrongpost = p.clone(); wrongpost.claimed_post_root = [7u8; 32];
    let revoked = grant_for(&env, &core, "k", b"v"); core.control(&env.issuer.revoke(revoked.grant.grant_id), now()).unwrap();
    let before = snap(&env, &core);
    let cases: Vec<(&str, Proposal, Option<SignedGrant>, Refusal)> = vec![
        ("none", p.clone(), None, Refusal::NoGrant), ("badsig", p.clone(), Some(badsig), Refusal::BadSignature),
        ("expired", p.clone(), Some(expired), Refusal::Expired), ("stale", p.clone(), Some(stale), Refusal::PriorRootMismatch),
        ("wrongpost", wrongpost, Some(g.clone()), Refusal::PostRootMismatch), ("revoked", p.clone(), Some(revoked), Refusal::Revoked),
        ("scope", proposal(&core, "k", b"other"), Some(g.clone()), Refusal::ScopeMismatch)];
    for (name, prop, gr, want) in cases {
        assert_eq!(core.submit(&prop, gr.as_ref(), now()).unwrap_err(), want, "{name}");
        assert_unchanged(&env, &core, &before, name);
    }
}

// ---------------------------------------------------------------- A12 / A13
fn crash_child(env: &Env, at: &str, req: &serde_json::Value) -> std::process::ExitStatus {
    let cfg = env.write_service_files(None, &[]);
    let rf = env.dir.join(format!("req-{at}.json")); std::fs::write(&rf, req.to_string()).unwrap();
    Command::new(BIN).args(["apply-one", &format!("--config={}", cfg.display()), &format!("--request={}", rf.display())])
        .env("CATHEDRAL_CRASH_AT", at).status().unwrap()
}

#[test]
fn a12_crash_before_commit_leaves_no_partial_transition() {
    let env = Env::new();
    let (p, g) = { let mut c = env.core(); commit(&env, &mut c, "a", b"1"); (proposal(&c, "research", b"ready"), grant_for(&env, &c, "research", b"ready")) };
    let before = { let c = env.core(); (c.state_root().unwrap(), c.counts().unwrap()) };
    let st = crash_child(&env, "before_commit", &serde_json::json!({"proposal": p, "grant": g}));
    assert_eq!(st.signal(), Some(libc::SIGABRT), "child must die by abort() inside the transaction");
    let mut c = env.core();
    assert_eq!((c.state_root().unwrap(), c.counts().unwrap()), before, "no partial S/A/J/Q after crash before commit");
    assert!(c.submit(&p, Some(&g), now()).is_ok(), "the grant was not consumed by the crashed attempt");
}

#[test]
fn a13_crash_after_commit_preserves_consistent_evidence() {
    let env = Env::new();
    let (p, g) = { let c = env.core(); (proposal(&c, "research", b"ready"), grant_for(&env, &c, "research", b"ready")) };
    let st = crash_child(&env, "after_commit", &serde_json::json!({"proposal": p, "grant": g}));
    assert_eq!(st.signal(), Some(libc::SIGABRT), "child must die after commit, before anchoring");
    assert!(env.anchor().latest().unwrap().is_none(), "the crash happened before the anchor was updated");
    let mut c = env.core(); // reopen re-anchors the verified extension
    assert_eq!(c.counts().unwrap(), (1, 1, 1, 1));
    let cp = env.anchor().latest().unwrap().expect("re-anchored on reopen");
    assert_eq!(cp.seq, 1);
    let pkg = c.export().unwrap();
    assert_eq!(cp.head, pkg.entries[0].exec());
    verifier::verify(&pkg, &env.keys(), Some(&env.anchor_pub())).unwrap();
    assert_eq!(c.submit(&p, Some(&g), now()).unwrap_err(), Refusal::Consumed);
}

// ---------------------------------------------------------------- A14
#[test]
fn a14_concurrent_requests_serialize() {
    let env = std::sync::Arc::new(Env::new());
    let (p, g) = { let c = env.core(); (proposal(&c, "research", b"ready"), grant_for(&env, &c, "research", b"ready")) };
    // (a) the same grant raced by 8 threads, each with its own connection
    let hs: Vec<_> = (0..8).map(|_| { let (env, p, g) = (env.clone(), p.clone(), g.clone());
        std::thread::spawn(move || { let mut c = env.core(); c.submit(&p, Some(&g), now()) }) }).collect();
    let rs: Vec<_> = hs.into_iter().map(|h| h.join().unwrap()).collect();
    assert_eq!(rs.iter().filter(|r| r.is_ok()).count(), 1, "exactly one redemption");
    assert!(rs.iter().filter_map(|r| r.as_ref().err()).all(|e| *e == Refusal::Consumed));
    // (b) 8 distinct grants all bound to the same prior root: no lost update
    let base = env.core();
    let jobs: Vec<(Proposal, SignedGrant)> = (0..8).map(|i| { let v = format!("v{i}"); (proposal(&base, "k", v.as_bytes()), grant_for(&env, &base, "k", v.as_bytes())) }).collect();
    drop(base);
    let hs: Vec<_> = jobs.into_iter().map(|(p, g)| { let env = env.clone(); std::thread::spawn(move || { let mut c = env.core(); c.submit(&p, Some(&g), now()) }) }).collect();
    let rs: Vec<_> = hs.into_iter().map(|h| h.join().unwrap()).collect();
    assert_eq!(rs.iter().filter(|r| r.is_ok()).count(), 1, "only one transition per prior root");
    assert!(rs.iter().filter_map(|r| r.as_ref().err()).all(|e| *e == Refusal::PriorRootMismatch));
    // (c) the same race across 4 OS processes
    let base = env.core();
    let reqs: Vec<serde_json::Value> = (0..4).map(|i| { let v = format!("p{i}"); serde_json::json!({"proposal": proposal(&base, "k", v.as_bytes()), "grant": grant_for(&env, &base, "k", v.as_bytes())}) }).collect();
    drop(base);
    let cfg = env.write_service_files(None, &[]);
    let kids: Vec<_> = reqs.iter().enumerate().map(|(i, r)| { let f = env.dir.join(format!("race-{i}.json")); std::fs::write(&f, r.to_string()).unwrap();
        Command::new(BIN).args(["apply-one", &format!("--config={}", cfg.display()), &format!("--request={}", f.display())]).spawn().unwrap() }).collect();
    let codes: Vec<i32> = kids.into_iter().map(|mut k| k.wait().unwrap().code().unwrap()).collect();
    assert_eq!(codes.iter().filter(|c| **c == 0).count(), 1, "one of 4 racing processes commits: {codes:?}");
    assert!(codes.iter().all(|c| *c == 0 || *c == 3));
    let c = env.core();
    let pkg = c.export().unwrap();
    assert_eq!(pkg.entries.len(), 3);
    let v = verifier::verify(&pkg, &env.keys(), Some(&env.anchor_pub())).unwrap();
    assert_eq!(v.entries, 3, "a single linear history, seq 1..3");
}

// ---------------------------------------------------------------- A15
#[test]
fn a15_receipt_and_journal_tampering_detected() {
    let env = Env::new(); let mut core = env.core();
    for (k, v) in [("a", "1"), ("b", "2"), ("a", "3")] { commit(&env, &mut core, k, v.as_bytes()); }
    let pkg = core.export().unwrap(); let (keys, ap) = (env.keys(), env.anchor_pub());
    verifier::verify(&pkg, &keys, Some(&ap)).expect("untampered package verifies");
    let tampers: Vec<(&str, Box<dyn Fn(&mut verifier::ReproPackage)>)> = vec![
        ("post_root", Box::new(|p| tr(p, 1).post_root[0] ^= 1)),
        ("value", Box::new(|p| tr(p, 1).proposal.value = b"X".to_vec())),
        ("obs_sig", Box::new(|p| tr(p, 2).obs_sig[3] ^= 1)),
        ("observed_at", Box::new(|p| tr(p, 0).observed_at += 1)),
        ("prev", Box::new(|p| tr(p, 2).prev[0] ^= 1)),
        ("exec", Box::new(|p| tr(p, 0).exec_commitment[0] ^= 1)),
        ("reorder", Box::new(|p| p.entries.swap(1, 2))),
        ("delete_middle", Box::new(|p| { p.entries.remove(1); })),
        ("truncate_tail", Box::new(|p| { p.entries.pop(); })),
        ("grant_sig", Box::new(|p| tr(p, 1).grant.sig[9] ^= 1)),
    ];
    for (name, f) in tampers {
        let mut t = pkg.clone(); f(&mut t);
        assert!(verifier::verify(&t, &keys, Some(&ap)).is_err(), "tamper '{name}' not detected");
    }
    // tamper the protected DB directly (as the owner could), then export
    drop(core);
    let c = rusqlite_tamper(&env.db());
    assert!(c, "direct DB tamper applied");
    // MVP-002: open() replays the ledger itself (F-A-02), so the tampered store no longer opens at all
    match env.open() { Err(Refusal::StoreInconsistent(m)) => assert!(m.contains("post root"), "{m}"), other => panic!("tampered DB opened: {:?}", other.map(|_| "opened")) }
}
fn rusqlite_tamper(db: &Path) -> bool {
    // the test harness acts as a malicious DB owner: rewrite the stored post root of seq 2
    let st = Command::new("python3").args(["-c", &format!(
        "import sqlite3,json;c=sqlite3.connect({:?});b=json.loads(c.execute('SELECT body FROM journal WHERE seq=2').fetchone()[0]);b['post_root']='00'*32;c.execute('UPDATE journal SET body=? WHERE seq=2',(json.dumps(b),));c.commit()", db.display().to_string())]).status().unwrap();
    st.success()
}

// ---------------------------------------------------------------- A16
#[test]
fn a16_restart_preserves_consumption_and_revocation() {
    let env = Env::new();
    let (p, g, p2, g2) = {
        let mut c = env.core();
        let p = proposal(&c, "research", b"ready"); let g = grant_for(&env, &c, "research", b"ready");
        c.submit(&p, Some(&g), now()).unwrap();
        let p2 = proposal(&c, "x", b"y"); let g2 = grant_for(&env, &c, "x", b"y");
        c.control(&env.issuer.revoke(g2.grant.grant_id), now()).unwrap();
        (p, g, p2, g2)
    };
    let mut c = env.core();
    assert_eq!(c.submit(&p, Some(&g), now()).unwrap_err(), Refusal::Consumed, "consumption survives restart");
    assert_eq!(c.submit(&p2, Some(&g2), now()).unwrap_err(), Refusal::Revoked, "revocation survives restart");
}

// ---------------------------------------------------------------- A17
#[test]
fn a17_rollback_detected_or_blocked_without_anchor() {
    let env = Env::new();
    { let mut c = env.core(); commit(&env, &mut c, "a", b"1"); }
    let snapshot = std::fs::read(env.db()).unwrap();
    { let mut c = env.core(); commit(&env, &mut c, "a", b"2"); }
    let current = std::fs::read(env.db()).unwrap();
    std::fs::write(env.db(), &snapshot).unwrap(); // roll the protected store back one transition
    match env.open() { Err(Refusal::RollbackDetected(_)) => {}, other => panic!("rollback not detected: {:?}", other.map(|_| "opened")) }
    // the rolled-back store must not be usable to re-spend anything: it never opens
    std::fs::write(env.db(), &current).unwrap();
    assert!(env.open().is_ok(), "control: the true store opens");
    // missing / unreachable anchor blocks explicitly
    match Core::open(env.cfg(), Box::new(UnreachableAnchor(env.anchor_pub()))) { Err(Refusal::AnchorMissing(_)) => {}, other => panic!("expected AnchorMissing, got {:?}", other.map(|_| "opened")) }
    // an anchor with the wrong key is refused
    let wrong = LocalAnchor::open(&env.dir.join("other-anchor.db"), new_secret()).unwrap();
    match Core::open(env.cfg(), Box::new(wrong)) { Err(Refusal::AnchorMissing(_)) => {}, other => panic!("expected AnchorMissing, got {:?}", other.map(|_| "opened")) }
    // the anchor itself refuses to move backwards
    assert!(env.anchor().advance(1, &[0u8; 32]).is_err(), "anchor must be monotonic");
}

// ---------------------------------------------------------------- A18
#[test]
fn a18_independent_reproduction_package_verifies_and_rejects_tampering() {
    let env = Env::new(); let mut core = env.core();
    for (k, v) in [("research", "ready"), ("mode", "safe"), ("research", "done")] { commit(&env, &mut core, k, v.as_bytes()); }
    let pkg = core.export().unwrap();
    let f = env.dir.join("repro.json"); std::fs::write(&f, serde_json::to_vec_pretty(&pkg).unwrap()).unwrap();
    let py = std::env::var("CATHEDRAL_PY").unwrap_or_else(|_| "python3".into());
    let script = concat!(env!("CARGO_MANIFEST_DIR"), "/../../tools/verify_repro.py");
    let run = |file: &Path| Command::new(&py).args([script, file.to_str().unwrap(), &format!("--issuer={}", hex::encode(env.issuer.public())),
        &format!("--runtime={}", hex::encode(core.runtime_public())), &format!("--anchor={}", hex::encode(env.anchor_pub())),
        &format!("--governor={}", hex::encode(public_key(&env.governor_secret))), &format!("--veto={}", hex::encode(public_key(&env.veto_secret)))]).output().unwrap();
    let o = run(&f);
    let out = String::from_utf8_lossy(&o.stdout);
    assert_ne!(o.status.code(), Some(2), "independent verifier dependency missing (set CATHEDRAL_PY): {out}");
    assert_eq!(o.status.code(), Some(0), "independent verifier must accept: {out}");
    let rust = verifier::verify(&pkg, &env.keys(), Some(&env.anchor_pub())).unwrap();
    assert!(out.contains(&format!("final_root={}", hex::encode(rust.final_root))), "Python and Rust verifiers agree on the final root");
    assert!(out.contains(&format!("head={}", hex::encode(rust.head))), "and on the head commitment");
    let mut t = pkg.clone(); tr(&mut t, 1).proposal.value = b"forged".to_vec();
    let tf = env.dir.join("repro-tampered.json"); std::fs::write(&tf, serde_json::to_vec(&t).unwrap()).unwrap();
    assert_eq!(run(&tf).status.code(), Some(1), "independent verifier must reject the tampered package");
}

// ================================================================ added after mutation campaign run 2 (survivors)
#[test]
fn a04b_service_enforces_expiry_with_its_own_clock() {
    // kills C30: the service must use its own clock, so an expired grant is refused even through the binary
    let env = Env::new(); let core = env.core();
    let p = proposal(&core, "research", b"ready");
    let g = env.issuer.issue_set(core.state_root().unwrap(), "research", b"ready", now() - 10, &ctx(&core));
    drop(core);
    let cfg = env.write_service_files(None, &[]);
    let rf = env.dir.join("expired.json"); std::fs::write(&rf, serde_json::json!({"proposal": p, "grant": g}).to_string()).unwrap();
    let o = Command::new(BIN).args(["apply-one", &format!("--config={}", cfg.display()), &format!("--request={}", rf.display())]).output().unwrap();
    assert_eq!(o.status.code(), Some(3), "expired grant must be refused by the service: {}", String::from_utf8_lossy(&o.stdout));
    assert!(String::from_utf8_lossy(&o.stdout).contains("Expired"));
    assert_eq!(env.core().journal_len().unwrap(), 0);
}

#[test]
fn a09b_protected_db_file_is_owner_only() {
    // kills C29: defense in depth independent of the directory mode
    use std::os::unix::fs::PermissionsExt;
    let env = Env::new(); let _c = env.core();
    let mode = std::fs::metadata(env.db()).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o600, "protected DB must be mode 0600, got {mode:o}");
}

#[test]
fn a17b_fork_at_anchored_seq_detected() {
    // kills C14: same seq, different head. Build a forked store against a private copy of the anchor (same key),
    // then open it against the real anchor.
    let env = Env::new();
    let empty = { let c = env.core(); drop(c); std::fs::read(env.db()).unwrap() };
    { let mut c = env.core(); commit(&env, &mut c, "a", b"honest"); } // real anchor: seq 1 = honest head
    let forkdb = env.dir.join("fork.db"); std::fs::write(&forkdb, &empty).unwrap();
    {
        let side = LocalAnchor::open(&env.dir.join("side-anchor.db"), env.anchor_secret).unwrap();
        let mut cfg = env.cfg(); cfg.db = forkdb.clone();
        let mut c = Core::open(cfg, Box::new(side)).unwrap();
        let p = proposal(&c, "a", b"forged"); let g = env.issuer.issue_set(c.state_root().unwrap(), "a", b"forged", now() + 300, &ctx(&c));
        c.submit(&p, Some(&g), now()).unwrap();
    }
    let mut cfg = env.cfg(); cfg.db = forkdb;
    match Core::open(cfg, env.anchor()) { Err(Refusal::RollbackDetected(m)) => assert!(m.contains("disagrees"), "{m}"), other => panic!("fork not detected: {:?}", other.map(|_| "opened")) }
}

#[test]
fn a17c_unreachable_anchor_blocks_even_at_genesis() {
    // kills C15: an unreachable anchor must never be treated as an empty one
    let env = Env::new();
    // mutation run 3 (anchor:64): require the reachability failure itself, not an earlier key-mismatch refusal
    match Core::open(env.cfg(), Box::new(UnreachableAnchor(env.anchor_pub()))) { Err(Refusal::AnchorMissing(m)) => assert!(m.contains("unreachable"), "{m}"), other => panic!("expected AnchorMissing, got {:?}", other.map(|_| "opened")) }
}

#[test]
fn a15b_replayed_grant_in_forged_journal_rejected_by_both_verifiers() {
    // kills C26. A compromised runtime (holding the runtime key) replays a grant after an idempotent SET, where the
    // prior root is unchanged, so prior-root binding alone cannot catch it. Only the reuse check can.
    let env = Env::new(); let mut core = env.core();
    commit(&env, &mut core, "a", b"1");      // seq1: S0 -> S1
    let r2 = commit(&env, &mut core, "a", b"1"); // seq2: idempotent SET with grant G (prior S1 -> post S1)
    let mut pkg = core.export().unwrap();
    let mut e3 = r2.clone();                 // seq3: replay G
    e3.seq = 3; e3.prev = pkg.entries[1].exec();
    e3.exec_commitment = transition_commitment(3, &e3.prev, &e3.prior_root, &e3.proposal.hash(), &e3.grant.hash(), &e3.post_root,
                                               &e3.policy_digest, e3.authority_epoch, e3.veto_seq);
    e3.obs_sig = sign(&env.runtime_secret, &observation_message(&e3.exec_commitment, e3.observed_at, &core.runtime_public()));
    e3.anchored = false;
    pkg.entries.push(LedgerEntry::Transition(e3)); pkg.anchor_checkpoint = None;
    let err = verifier::verify(&pkg, &env.keys(), None).unwrap_err();
    assert!(err.contains("reused"), "Rust verifier must reject grant reuse: {err}");
    let f = env.dir.join("replayed.json"); std::fs::write(&f, serde_json::to_vec(&pkg).unwrap()).unwrap();
    let py = std::env::var("CATHEDRAL_PY").unwrap_or_else(|_| "python3".into());
    let script = concat!(env!("CARGO_MANIFEST_DIR"), "/../../tools/verify_repro.py");
    let o = Command::new(&py).args([script, f.to_str().unwrap(), &format!("--issuer={}", hex::encode(env.issuer.public())),
        &format!("--runtime={}", hex::encode(core.runtime_public())),
        &format!("--governor={}", hex::encode(public_key(&env.governor_secret))), &format!("--veto={}", hex::encode(public_key(&env.veto_secret)))]).output().unwrap();
    assert_eq!(o.status.code(), Some(1), "Python verifier must reject grant reuse: {}", String::from_utf8_lossy(&o.stdout));
    assert!(String::from_utf8_lossy(&o.stdout).contains("reused"));
}

/// Test hygiene: a server child is killed if the test panics before it exits (mutation run 1 leaked servers).
struct KillOnDrop(std::process::Child);
impl Drop for KillOnDrop { fn drop(&mut self) { let _ = self.0.kill(); let _ = self.0.wait(); } }
impl std::ops::Deref for KillOnDrop { type Target = std::process::Child; fn deref(&self) -> &std::process::Child { &self.0 } }
impl std::ops::DerefMut for KillOnDrop { fn deref_mut(&mut self) -> &mut std::process::Child { &mut self.0 } }

// ================================================================ added in MVP-002 qualification (F-Q-02)
#[test]
fn a15c_stripped_anchor_checkpoint_with_truncation_rejected_by_both_verifiers() {
    // The package_tamper fuzzer found that the Rust verifier skipped the anchor check when the package carried no
    // checkpoint (fail-open). Strip it and drop the tail: both verifiers must refuse.
    let env = Env::new(); let mut core = env.core();
    for (k, v) in [("a", "1"), ("b", "2"), ("c", "3")] { commit(&env, &mut core, k, v.as_bytes()); }
    let mut pkg = core.export().unwrap();
    pkg.entries.pop(); pkg.anchor_checkpoint = None;
    let err = verifier::verify(&pkg, &env.keys(), Some(&env.anchor_pub())).unwrap_err();
    assert!(err.contains("no checkpoint"), "{err}");
    // a renamed field is a decode error, not a silent omission
    let mut v = serde_json::to_value(core.export().unwrap()).unwrap();
    let cp = v.as_object_mut().unwrap().remove("anchor_checkpoint").unwrap();
    v.as_object_mut().unwrap().insert("anchor_checkpoinu".into(), cp);
    assert!(serde_json::from_value::<verifier::ReproPackage>(v).is_err(), "unknown field must be rejected");
    let f = env.dir.join("stripped.json"); std::fs::write(&f, serde_json::to_vec(&pkg).unwrap()).unwrap();
    let py = std::env::var("CATHEDRAL_PY").unwrap_or_else(|_| "python3".into());
    let o = Command::new(&py).args([concat!(env!("CARGO_MANIFEST_DIR"), "/../../tools/verify_repro.py"), f.to_str().unwrap(),
        &format!("--issuer={}", hex::encode(env.issuer.public())), &format!("--runtime={}", hex::encode(core.runtime_public())),
        &format!("--anchor={}", hex::encode(env.anchor_pub())), &format!("--governor={}", hex::encode(public_key(&env.governor_secret))),
        &format!("--veto={}", hex::encode(public_key(&env.veto_secret)))]).output().unwrap();
    assert_eq!(o.status.code(), Some(1), "Python verifier must refuse: {}", String::from_utf8_lossy(&o.stdout));
}

/// D8 (mutation run 2 baseline): exec of a freshly copied binary can fail with ETXTBSY (errno 26) when a concurrent
/// fork by another test thread briefly inherits the copy's write descriptor. Retry on exactly that error.
fn exec_retry<T>(mut f: impl FnMut() -> std::io::Result<T>) -> std::io::Result<T> {
    for _ in 0..100 {
        match f() { Err(e) if e.raw_os_error() == Some(26) => std::thread::sleep(std::time::Duration::from_millis(20)), r => return r }
    }
    f()
}

#[test]
fn a19_a_grant_version_the_verifiers_refuse_is_never_committed() {
    let env = Env::new(); let mut core = env.core();
    for version in [0, 1, 3] {
        let p = proposal(&core, "a", b"1"); let mut g = env.issuer.issue_set(core.state_root().unwrap(), "a", b"1", now() + 300, &ctx(&core)).grant;
        g.version = version;
        let sig = sign(&env.issuer_secret, &SignedGrant::signing_message(&g));
        assert_eq!(core.submit(&p, Some(&SignedGrant { grant: g, sig }), now()).unwrap_err(), Refusal::UnsupportedGrantVersion(version));
    }
    drop(core); assert_eq!(env.core().journal_len().unwrap(), 0);
}

#[test]
fn a20_database_rollback_under_a_running_core_stops_commits_and_controls() {
    let env = Env::new(); let mut core = env.core();
    commit(&env, &mut core, "a", b"1"); let old = std::fs::read(env.db()).unwrap();
    commit(&env, &mut core, "a", b"2"); let current = std::fs::read(env.db()).unwrap();
    std::fs::write(env.db(), &old).unwrap();
    let p = proposal(&core, "a", b"3"); let g = grant_for(&env, &core, "a", b"3");
    assert!(matches!(core.submit(&p, Some(&g), now()), Err(Refusal::RollbackDetected(_))));
    let veto = SignedControl::new(&env.veto_secret, ControlBody::Veto { veto_seq: 1, engaged: true });
    assert!(matches!(core.control(&veto, now()), Err(Refusal::RollbackDetected(_))));
    std::fs::write(env.db(), &current).unwrap();
    assert!(commit(&env, &mut core, "a", b"3").anchored, "control: the true store still commits");
}

/// The anchor's file is moved away, as when its disk is lost. The running core can still read the anchor; the anchor can record nothing.
fn anchor_outage(env: &Env, on: bool) {
    let (here, away) = (env.anchor_db(), env.dir.join("anchor.away"));
    if on { std::fs::rename(here, away).unwrap() } else { std::fs::rename(away, here).unwrap() }
}

#[test]
fn a21_work_is_refused_while_the_anchor_cannot_record() {
    let env = Env::new(); let mut core = env.core();
    let (p1, g1) = (proposal(&core, "a", b"1"), grant_for(&env, &core, "a", b"1"));
    assert!(core.submit(&p1, Some(&g1), now()).unwrap().anchored);
    let (p2, g2) = (proposal(&core, "a", b"2"), grant_for(&env, &core, "a", b"2"));
    let release = SignedControl::new(&env.veto_secret, ControlBody::Veto { veto_seq: 1, engaged: false });
    let policy = SignedControl::new(&env.governor_secret, ControlBody::InstallPolicy { epoch: 2, prev_policy_digest: policy_digest(&open_policy()), policy: open_policy() });
    let old = std::fs::read(env.db()).unwrap(); let before = snap(&env, &core);
    anchor_outage(&env, true);
    for r in [core.submit(&p2, Some(&g2), now()).err(), core.control(&release, now()).err(), core.control(&policy, now()).err()] {
        assert!(matches!(r, Some(Refusal::AnchorMissing(_))), "{r:?}");
        assert_unchanged(&env, &core, &before, "anchor outage");
    }
    assert_eq!(core.submit(&p1, Some(&g1), now()).unwrap_err(), Refusal::Consumed, "a used grant still gets its answer");
    anchor_outage(&env, false);
    assert!(core.submit(&p2, Some(&g2), now()).unwrap().anchored, "the refused grant is still good once the anchor is back");
    assert_eq!(core.submit(&p2, Some(&g2), now()).unwrap_err(), Refusal::Consumed);
    drop(core); std::fs::write(env.db(), &old).unwrap();
    assert!(matches!(env.open(), Err(Refusal::RollbackDetected(_))), "a rollback to the copy taken before the outage is detected");
}

#[test]
fn a22_stop_orders_are_accepted_while_the_anchor_cannot_record_and_say_so() {
    let env = Env::new(); let mut core = env.core(); commit(&env, &mut core, "a", b"1");
    let (p, g) = (proposal(&core, "a", b"2"), grant_for(&env, &core, "a", b"2"));
    let veto = |veto_seq, engaged| SignedControl::new(&env.veto_secret, ControlBody::Veto { veto_seq, engaged });
    anchor_outage(&env, true);
    let stops = [core.control(&veto(1, true), now()).unwrap(), core.control(&env.issuer.revoke(g.grant.grant_id), now()).unwrap()];
    assert_eq!(stops.map(|e| (e.seq, e.anchored)), [(2, false), (3, false)], "accepted, and reported as not anchored");
    anchor_outage(&env, false);
    assert_eq!(core.submit(&p, Some(&g), now()).unwrap_err(), Refusal::Vetoed, "the stop outlives the outage");
    assert_eq!(env.anchor().latest().unwrap().unwrap().seq, 3, "the first request after the outage brings the anchor up to date");
    assert!(core.control(&veto(2, false), now()).unwrap().anchored);
    assert_eq!(core.submit(&p, Some(&g), now()).unwrap_err(), Refusal::Revoked);
    assert!(commit(&env, &mut core, "a", b"3").anchored);
}
