//! P0 operational-integrity tests (Jan 2027). Each test was written, and seen to fail, against PR #17's head 2598006 before its fix.
//!   p01  a stop order is not held up by slow or idle clients (the reported 23.7 s veto delay)
//!   p02  grant expiry is enforced at the commit's linearization point, with the time read there
//!   p03  a witness that fell far behind catches up (the reported ~104k-entry limit)
use cathedral_issuer::{AuthorityContext, Issuer};
use cathedral_types::*;
use std::io::{Read, Write};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, Instant};

const BIN: &str = env!("CARGO_BIN_EXE_cathedral");

struct Env { dir: PathBuf, issuer: Issuer, runtime: [u8; 32], anchor: [u8; 32], governor: [u8; 32], veto: [u8; 32], witness: [u8; 32], genesis: SignedControl }
impl Env {
    fn new() -> Env {
        let dir = std::env::temp_dir().join(format!("cathedral-p0-{}", hex::encode(new_id16()))); std::fs::create_dir_all(&dir).unwrap();
        let governor = new_secret();
        let genesis = SignedControl::new(&governor, ControlBody::InstallPolicy { epoch: 1, prev_policy_digest: [0; 32],
            policy: Policy { version: 1, rules: vec![Rule { key_prefix: String::new(), max_value_len: 65_536 }] } });
        Env { dir, issuer: Issuer::generate(), runtime: new_secret(), anchor: new_secret(), governor, veto: new_secret(), witness: new_secret(), genesis }
    }
    fn config(&self, socket: Option<&Path>, witness_socket: Option<&Path>) -> PathBuf {
        std::fs::write(self.dir.join("runtime.key"), hex::encode(self.runtime)).unwrap();
        std::fs::write(self.dir.join("anchor.key"), hex::encode(self.anchor)).unwrap();
        std::fs::write(self.dir.join("genesis.json"), serde_json::to_string(&self.genesis).unwrap()).unwrap();
        let mut cfg = serde_json::json!({"db": self.dir.join("core.db"), "issuer_pub": hex::encode(self.issuer.public()),
            "runtime_secret_file": self.dir.join("runtime.key"), "anchor_db": self.dir.join("anchor.db"), "anchor_secret_file": self.dir.join("anchor.key"),
            "governor_pub": hex::encode(public_key(&self.governor)), "veto_pub": hex::encode(public_key(&self.veto)),
            "genesis_policy_file": self.dir.join("genesis.json"), "socket": socket, "allow_uids": [0]});
        if let Some(ws) = witness_socket { cfg["witness_pub"] = hex::encode(public_key(&self.witness)).into(); cfg["witness_socket"] = ws.display().to_string().into(); }
        let p = self.dir.join(format!("config-{}.json", hex::encode(new_id16()))); std::fs::write(&p, cfg.to_string()).unwrap(); p
    }
    /// A request for `key = value` against the given state, with a grant valid for `ttl` seconds.
    fn request_on(&self, state: &[(String, Vec<u8>)], key: &str, value: &[u8], ttl: u64) -> serde_json::Value {
        let root = state_root(state);
        let ControlBody::InstallPolicy { policy, .. } = &self.genesis.body else { unreachable!() };
        let ctx = AuthorityContext { policy_digest: policy_digest(policy), authority_epoch: 1 };
        let p = Proposal { key: key.into(), value: value.to_vec(), claimed_post_root: root_after_set(state, key, value) };
        serde_json::json!({"proposal": p, "grant": self.issuer.issue_set(root, key, value, now() + ttl, &ctx)})
    }
    fn veto(&self, veto_seq: u64, engaged: bool) -> serde_json::Value {
        serde_json::json!({"control": SignedControl::new(&self.veto, ControlBody::Veto { veto_seq, engaged })})
    }
    fn apply(&self, cfg: &Path, req: &serde_json::Value) -> (i32, String) {
        let f = self.dir.join(format!("req-{}.json", hex::encode(new_id16()))); std::fs::write(&f, req.to_string()).unwrap();
        let o = Command::new(BIN).args(["apply-one", &format!("--config={}", cfg.display()), &format!("--request={}", f.display())]).output().unwrap();
        (o.status.code().unwrap_or(-1), String::from_utf8_lossy(&o.stdout).into_owned())
    }
}
fn now() -> u64 { std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs() }
struct KillOnDrop(std::process::Child);
impl Drop for KillOnDrop { fn drop(&mut self) { let _ = self.0.kill(); let _ = self.0.wait(); } }
fn wait_ready(c: &mut std::process::Child) { use std::io::BufRead; let mut l = String::new(); std::io::BufReader::new(c.stdout.as_mut().unwrap()).read_line(&mut l).unwrap(); assert_eq!(l.trim(), "READY"); }
fn frame(s: &mut UnixStream, body: &[u8]) -> serde_json::Value {
    s.write_all(&(body.len() as u32).to_be_bytes()).unwrap(); let _ = s.write_all(body);
    let mut l = [0u8; 4]; s.read_exact(&mut l).unwrap(); let mut b = vec![0u8; u32::from_be_bytes(l) as usize]; s.read_exact(&mut b).unwrap();
    serde_json::from_slice(&b).unwrap()
}
fn serve(cfg: &Path) -> KillOnDrop {
    let mut s = KillOnDrop(Command::new(BIN).args(["serve", &format!("--config={}", cfg.display())]).stdout(std::process::Stdio::piped()).spawn().unwrap());
    wait_ready(&mut s.0); s
}

/// p01. One authorized client trickles its request (a byte every 2 s, under the 5 s per-read timeout) and two more connect and send
/// nothing. A veto sent just after them must be in force within a bounded time, not after the slow clients are done.
/// Before the fix the service read one connection at a time: the veto waited for all three (measured below).
#[test]
fn p01_a_veto_is_not_held_up_by_slow_or_idle_clients() {
    let env = Env::new(); let sock = env.dir.join("core.sock"); let cfg = env.config(Some(&sock), None);
    let _server = serve(&cfg);
    let t_slow = Instant::now();
    let slow = {
        let sock = sock.clone();
        std::thread::spawn(move || {
            let mut s = UnixStream::connect(&sock).unwrap();
            let _ = s.write_all(&100u32.to_be_bytes());
            for _ in 0..5 { std::thread::sleep(Duration::from_secs(2)); if s.write_all(b" ").is_err() { break; } }
            let _ = s.shutdown(std::net::Shutdown::Write);
            let mut rest = Vec::new(); let _ = s.read_to_end(&mut rest); rest
        })
    };
    std::thread::sleep(Duration::from_millis(100));
    let idle: Vec<UnixStream> = (0..2).map(|_| UnixStream::connect(&sock).unwrap()).collect();
    std::thread::sleep(Duration::from_millis(100));
    let t = Instant::now();
    let v = frame(&mut UnixStream::connect(&sock).unwrap(), env.veto(1, true).to_string().as_bytes());
    let latency = t.elapsed();
    eprintln!("P01_VETO_LATENCY_MS {}", latency.as_millis());
    assert!(v.get("committed").is_some(), "the veto commits: {v}");
    assert!(latency < Duration::from_secs(1), "a veto must not wait for slow or idle clients: took {latency:?}");
    // the veto is in force for work that arrives next
    let v = frame(&mut UnixStream::connect(&sock).unwrap(), env.request_on(&[], "a", b"1", 300).to_string().as_bytes());
    assert_eq!(v["refused"], "Vetoed", "{v}");
    drop(idle);
    // negative control: the trickling client's request is cut off, never applied
    let rest = slow.join().unwrap();
    let cut = t_slow.elapsed();
    eprintln!("P01_SLOW_CLIENT_CUT_OFF_MS {}", cut.as_millis());
    assert!(!String::from_utf8_lossy(&rest).contains("committed"), "a slow request is not committed");
    // and it is cut off at the request deadline (2 s; the client notices at its next write), not left to hold a connection slot
    // for as long as it keeps trickling (10 s here)
    assert!(String::from_utf8_lossy(&rest).contains("malformed request"), "the server answered the slow client");
    assert!(cut < Duration::from_secs(7), "a slow client is cut off at the deadline: held {cut:?}");
}

fn crash_apply(env: &Env, cfg: &Path, at: &str, req: &serde_json::Value) -> std::process::ExitStatus {
    let f = env.dir.join(format!("req-{}.json", hex::encode(new_id16()))); std::fs::write(&f, req.to_string()).unwrap();
    Command::new(BIN).args(["apply-one", &format!("--config={}", cfg.display()), &format!("--request={}", f.display())])
        .env("CATHEDRAL_CRASH_AT", at).stdout(std::process::Stdio::null()).status().unwrap()
}
fn export(env: &Env, cfg: &Path) -> serde_json::Value {
    let out = env.dir.join(format!("export-{}.json", hex::encode(new_id16())));
    let o = Command::new(BIN).args(["export", &format!("--config={}", cfg.display()), &format!("--out={}", out.display())]).output().unwrap();
    assert!(o.status.success(), "export: {}", String::from_utf8_lossy(&o.stdout));
    serde_json::from_slice(&std::fs::read(&out).unwrap()).unwrap()
}

/// p04. The commit-before-anchor gap. An entry is committed and the process dies before the anchor records it; then the database is
/// put back to the copy taken just before (a restore, or a rollback by whoever holds the core's files but not the anchor's).
/// Before the fix the anchor knew nothing of the lost entry, so the store opened cleanly and the same grant could be spent again.
/// With the two-phase commit the anchor holds the prepared entry, and opening rolls it forward.
#[test]
fn p04_an_entry_lost_between_commit_and_anchor_is_not_spendable_twice() {
    use std::os::unix::process::ExitStatusExt;
    let env = Env::new(); let cfg = env.config(None, None);
    assert_eq!(env.apply(&cfg, &env.request_on(&[], "a", b"1", 300)).0, 0);
    let before = std::fs::read(env.dir.join("core.db")).unwrap();
    let state = vec![("a".to_string(), b"1".to_vec())];
    let spend = env.request_on(&state, "b", b"1", 300);
    assert_eq!(crash_apply(&env, &cfg, "after_commit", &spend).signal(), Some(libc_sigabrt()), "dies after the local commit");
    std::fs::write(env.dir.join("core.db"), &before).unwrap(); // the committed entry is gone from the core's store
    let (code, out) = env.apply(&cfg, &spend);
    assert_ne!(code, 0, "the same grant must not commit a second time: {out}");
    assert!(out.contains("Consumed"), "the lost entry is recovered, so its grant answers Consumed: {out}");
    let pkg = export(&env, &cfg);
    assert_eq!(pkg["entries"].as_array().unwrap().len(), 2, "the ledger holds the recovered entry once");
    assert_eq!(pkg["anchor_checkpoint"]["seq"], 2, "and the anchor now checkpoints it");
}

/// p05. A crash after phase 1 (the anchor holds the intent) but before the local commit. The transition is completed on reopen, all
/// or nothing: state, consumption, journal and outbox together. A crash before phase 1 still leaves no trace (acceptance a12).
#[test]
fn p05_a_crash_between_prepare_and_commit_is_rolled_forward_whole() {
    use std::os::unix::process::ExitStatusExt;
    let env = Env::new(); let cfg = env.config(None, None);
    let spend = env.request_on(&[], "a", b"1", 300);
    assert_eq!(crash_apply(&env, &cfg, "after_prepare", &spend).signal(), Some(libc_sigabrt()));
    let pkg = export(&env, &cfg); // opening rolls the prepared entry forward
    let e = pkg["entries"].as_array().unwrap();
    assert_eq!(e.len(), 1); assert_eq!((e[0]["kind"].as_str(), e[0]["proposal"]["key"].as_str()), (Some("transition"), Some("a")));
    assert_eq!(pkg["anchor_checkpoint"]["seq"], 1);
    let (code, out) = env.apply(&cfg, &spend); assert_eq!(code, 3, "{out}"); assert!(out.contains("Consumed"), "{out}");
    // the verifiers accept the recovered ledger (the Python one shares no code with the core)
    let f = env.dir.join("pkg.json"); std::fs::write(&f, pkg.to_string()).unwrap();
    let py = std::env::var("CATHEDRAL_PY").unwrap_or_else(|_| "python3".into());
    let script = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../tools/verify_repro.py");
    let o = Command::new(py).arg("-I").arg(&script).arg(&f).args([format!("--issuer={}", hex::encode(env.issuer.public())), format!("--runtime={}", hex::encode(public_key(&env.runtime))),
        format!("--governor={}", hex::encode(public_key(&env.governor))), format!("--veto={}", hex::encode(public_key(&env.veto))), format!("--anchor={}", hex::encode(public_key(&env.anchor)))]).output().unwrap();
    assert!(o.status.success(), "python verifier: {} {}", String::from_utf8_lossy(&o.stdout), String::from_utf8_lossy(&o.stderr));
}
fn libc_sigabrt() -> i32 { 6 }

/// p02. Grant expiry at the protected boundary. Another writer holds the store's write lock past the grant's expiry; the request
/// arrived while the grant was valid. Before the fix expiry was checked against the time the request arrived, before the wait for
/// the lock, so the grant committed after it expired, and the ledger recorded the arrival time as the commit's observation time.
/// Now the time is read at the linearization point, inside the commit's transaction.
#[test]
fn p02_a_grant_that_expires_while_its_commit_waits_for_the_lock_is_refused() {
    let env = Env::new(); let cfg = env.config(None, None);
    assert_eq!(env.apply(&cfg, &env.request_on(&[], "a", b"1", 300)).0, 0);
    let state = vec![("a".to_string(), b"1".to_vec())];
    let py = std::env::var("CATHEDRAL_PY").unwrap_or_else(|_| "python3".into());
    let hold = "import sqlite3,sys,time\nc=sqlite3.connect(sys.argv[1],isolation_level=None)\nc.execute('BEGIN IMMEDIATE')\nprint('LOCKED',flush=True)\ntime.sleep(float(sys.argv[2]))\nc.execute('ROLLBACK')\nprint('RELEASED',flush=True)\n";
    let mut locker = KillOnDrop(Command::new(py).arg("-I").arg("-c").arg(hold).arg(env.dir.join("core.db")).arg("4")
        .stdout(std::process::Stdio::piped()).spawn().unwrap());
    { use std::io::BufRead; let mut l = String::new(); std::io::BufReader::new(locker.0.stdout.as_mut().unwrap()).read_line(&mut l).unwrap(); assert_eq!(l.trim(), "LOCKED"); }
    let req = env.request_on(&state, "b", b"1", 1); // valid now, expired by the time the lock is free
    let not_after = req["grant"]["grant"]["not_after"].as_u64().unwrap();
    let (code, out) = env.apply(&cfg, &req);
    let _ = locker.0.wait();
    assert!(now() > not_after + 1, "the lock was held past expiry");
    assert_eq!(code, 3, "a grant that expired before its commit's linearization point must not commit: {out}");
    assert!(out.contains("Expired"), "{out}");
    // negative control: the same wait with a grant that outlives it commits, observed after the lock was released
    let mut locker = KillOnDrop(Command::new(std::env::var("CATHEDRAL_PY").unwrap_or_else(|_| "python3".into())).arg("-I").arg("-c").arg(hold)
        .arg(env.dir.join("core.db")).arg("2").stdout(std::process::Stdio::piped()).spawn().unwrap());
    { use std::io::BufRead; let mut l = String::new(); std::io::BufReader::new(locker.0.stdout.as_mut().unwrap()).read_line(&mut l).unwrap(); }
    let asked = now();
    let (code, out) = env.apply(&cfg, &env.request_on(&state, "b", b"2", 300));
    let _ = locker.0.wait();
    assert_eq!(code, 0, "{out}");
    let v: serde_json::Value = serde_json::from_str(&out).unwrap();
    assert!(v["committed"]["observed_at"].as_u64().unwrap() >= asked + 1, "the observation time is the commit's, not the request's: {out}");
}
