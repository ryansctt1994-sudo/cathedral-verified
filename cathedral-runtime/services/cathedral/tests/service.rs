//! MVP-002 qualification — service-binary tests written to adjudicate mutation run 3 survivors in services/cathedral/src/main.rs.
use cathedral_issuer::{AuthorityContext, Issuer};
use cathedral_types::*;
use std::io::{Read, Write};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::Command;

const BIN: &str = env!("CARGO_BIN_EXE_cathedral");

struct Env { dir: PathBuf, issuer: Issuer, runtime: [u8; 32], anchor: [u8; 32], governor: [u8; 32], veto: [u8; 32], witness: [u8; 32], genesis: SignedControl }
impl Env {
    fn new() -> Env {
        let dir = std::env::temp_dir().join(format!("cathedral-svc-{}", hex::encode(new_id16()))); std::fs::create_dir_all(&dir).unwrap();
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
    fn state_now(&self, cfg: &Path) -> (Vec<(String, Vec<u8>)>, H32, AuthorityContext) {
        // read the store through the service's own export (the service is the only DB user here)
        let out = self.dir.join("export.json");
        assert!(Command::new(BIN).args(["export", &format!("--config={}", cfg.display()), &format!("--out={}", out.display())]).status().unwrap().success());
        let pkg: serde_json::Value = serde_json::from_slice(&std::fs::read(&out).unwrap()).unwrap();
        let mut state: Vec<(String, Vec<u8>)> = Vec::new(); let mut epoch = 1; let ControlBody::InstallPolicy { policy, .. } = &self.genesis.body else { unreachable!() };
        let mut digest = policy_digest(policy);
        for e in pkg["entries"].as_array().unwrap() {
            let e: LedgerEntry = serde_json::from_value(e.clone()).unwrap();
            match e { LedgerEntry::Transition(r) => { state.retain(|(k, _)| k != &r.proposal.key); state.push((r.proposal.key.clone(), r.proposal.value.clone())); state.sort_by(|a, b| a.0.as_bytes().cmp(b.0.as_bytes())); }
                      LedgerEntry::Control(c) => if let ControlBody::InstallPolicy { epoch: ep, policy, .. } = &c.control.body { epoch = *ep; digest = policy_digest(policy); } }
        }
        let root = state_root(&state);
        (state, root, AuthorityContext { policy_digest: digest, authority_epoch: epoch })
    }
    fn request(&self, cfg: &Path, key: &str, value: &[u8]) -> serde_json::Value {
        let (state, root, ctx) = self.state_now(cfg);
        let p = Proposal { key: key.into(), value: value.to_vec(), claimed_post_root: root_after_set(&state, key, value) };
        serde_json::json!({"proposal": p, "grant": self.issuer.issue_set(root, key, value, now() + 300, &ctx)})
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

#[test]
fn s01_controls_go_through_the_service_and_mixed_requests_are_refused() { // main.rs:65 guard (true and false)
    let env = Env::new(); let cfg = env.config(None, None);
    let veto = SignedControl::new(&env.veto, ControlBody::Veto { veto_seq: 1, engaged: true });
    let (code, out) = env.apply(&cfg, &serde_json::json!({"control": veto}));
    assert_eq!(code, 0, "a signed control is applied through the service: {out}");
    let (code, out) = env.apply(&cfg, &env.request(&cfg, "a", b"1"));
    assert_eq!(code, 3, "vetoed through the service: {out}"); assert!(out.contains("Vetoed"), "{out}");
    // a request carrying a control AND a grant is refused (not treated as a control)
    let release = SignedControl::new(&env.veto, ControlBody::Veto { veto_seq: 2, engaged: false });
    let mut mixed = env.request(&cfg, "a", b"1"); mixed.as_object_mut().unwrap().remove("proposal"); mixed["control"] = serde_json::to_value(&release).unwrap();
    let (code, out) = env.apply(&cfg, &mixed);
    assert_eq!(code, 3, "mixed request refused: {out}"); assert!(out.contains("exactly one"), "{out}");
    let (code, out) = env.apply(&cfg, &env.request(&cfg, "a", b"1"));
    assert_eq!(code, 3, "the refused mixed request did not release the veto: {out}");
}

fn frame(s: &mut UnixStream, body: &[u8]) -> serde_json::Value {
    s.write_all(&(body.len() as u32).to_be_bytes()).unwrap(); let _ = s.write_all(body);
    let mut l = [0u8; 4]; s.read_exact(&mut l).unwrap(); let mut b = vec![0u8; u32::from_be_bytes(l) as usize]; s.read_exact(&mut b).unwrap();
    serde_json::from_slice(&b).unwrap()
}
#[test]
fn s02_request_frame_size_limit_is_exactly_one_mebibyte() { // main.rs:86 (> vs == / >=)
    let env = Env::new();
    let sock = env.dir.join("core.sock"); let cfg = env.config(Some(&sock), None);
    let pad = |mut v: Vec<u8>, n: usize| { v.resize(n, b' '); v }; // JSON permits trailing whitespace
    let at_limit = pad(env.request(&cfg, "a", b"1").to_string().into_bytes(), 1 << 20);
    let mut server = KillOnDrop(Command::new(BIN).args(["serve", &format!("--config={}", cfg.display()), "--max-requests=2"]).stdout(std::process::Stdio::piped()).spawn().unwrap());
    wait_ready(&mut server.0);
    let v = frame(&mut UnixStream::connect(&sock).unwrap(), &at_limit);
    assert!(v.get("committed").is_some(), "a request of exactly 1 MiB is accepted: {v}");
    let over = pad(b"{}".to_vec(), (1 << 20) + 1);
    let v = frame(&mut UnixStream::connect(&sock).unwrap(), &over);
    assert_eq!(v["refused"], "malformed request", "a request of 1 MiB + 1 byte is refused unread: {v}");
}

#[test]
fn s03_export_and_custody_subcommands() { // main.rs:138, 149
    let env = Env::new(); let cfg = env.config(None, None);
    assert_eq!(env.apply(&cfg, &env.request(&cfg, "a", b"1")).0, 0);
    let out = env.dir.join("pkg.json");
    assert!(Command::new(BIN).args(["export", &format!("--config={}", cfg.display()), &format!("--out={}", out.display())]).status().unwrap().success());
    let pkg: serde_json::Value = serde_json::from_slice(&std::fs::read(&out).unwrap()).unwrap();
    assert_eq!(pkg["entries"].as_array().unwrap().len(), 1, "export writes the ledger");
    let o = Command::new(BIN).args(["custody", &format!("--config={}", cfg.display())]).output().unwrap();
    let v: serde_json::Value = serde_json::from_slice(&o.stdout).unwrap_or_else(|_| panic!("custody output: {}", String::from_utf8_lossy(&o.stdout)));
    assert_eq!((v["local_seq"].as_u64(), v["anchored_seq"].as_u64()), (Some(1), Some(1)));
}

#[test]
fn s04_try_read_distinguishes_permission_denied_from_other_errors() { // main.rs:156
    let o = Command::new(BIN).args(["try-read", "--path=/nonexistent/cathedral/file"]).status().unwrap();
    assert_eq!(o.code(), Some(2), "a missing file is not reported as EACCES");
}

#[test]
fn s05_service_configured_with_a_witness_socket_uses_it() { // main.rs:49
    let env = Env::new();
    std::fs::write(env.dir.join("witness.key"), hex::encode(env.witness)).unwrap();
    let wsock = env.dir.join("witness.sock");
    let mut w = KillOnDrop(Command::new(BIN).args(["witness-serve", &format!("--store={}", env.dir.join("w.db").display()),
        &format!("--secret-file={}", env.dir.join("witness.key").display()), &format!("--socket={}", wsock.display()), "--allow-uids=0"])
        .stdout(std::process::Stdio::piped()).spawn().unwrap());
    wait_ready(&mut w.0);
    let cfg = env.config(None, Some(&wsock));
    let (code, out) = env.apply(&cfg, &env.request(&cfg, "a", b"1"));
    assert_eq!(code, 0, "{out}");
    let v: serde_json::Value = serde_json::from_str(&out).unwrap();
    assert_eq!(v["committed"]["witnessed"], true, "the commit is countersigned by the configured witness: {out}");
    let o = Command::new(BIN).args(["custody", &format!("--config={}", cfg.display())]).output().unwrap();
    let c: serde_json::Value = serde_json::from_slice(&o.stdout).unwrap();
    assert_eq!(c["witnessed_seq"].as_u64(), Some(1), "{c}");
}

#[test]
fn s06_a_used_grant_always_answers_consumed() {
    // A client whose reply was lost retries the same request. Its answer must not depend on what changed since.
    let env = Env::new(); let cfg = env.config(None, None);
    let control = |key: &[u8; 32], body| { let (code, out) = env.apply(&cfg, &serde_json::json!({"control": SignedControl::new(key, body)})); assert_eq!(code, 0, "{out}"); };
    let refused = |req: &serde_json::Value| { let (code, out) = env.apply(&cfg, req); assert_eq!(code, 3, "{out}"); serde_json::from_str::<serde_json::Value>(&out).unwrap()["refused"].as_str().unwrap().to_string() };
    let short = |key: &str, value: &[u8], ttl: u64| { let (state, root, ctx) = env.state_now(&cfg);
        serde_json::json!({"proposal": Proposal { key: key.into(), value: value.to_vec(), claimed_post_root: root_after_set(&state, key, value) }, "grant": env.issuer.issue_set(root, key, value, now() + ttl, &ctx)}) };
    let (used, unused) = (short("a", b"1", 2), short("a", b"2", 2));
    assert_eq!(env.apply(&cfg, &used).0, 0);
    std::thread::sleep(std::time::Duration::from_millis(3500));
    assert_eq!((refused(&used).as_str(), refused(&unused).as_str()), ("Consumed", "Expired"));
    let (used, unused) = (env.request(&cfg, "b", b"1"), env.request(&cfg, "b", b"2"));
    assert_eq!(env.apply(&cfg, &used).0, 0);
    control(&env.veto, ControlBody::Veto { veto_seq: 1, engaged: true });
    assert_eq!((refused(&used).as_str(), refused(&unused).as_str()), ("Consumed", "Vetoed"));
    control(&env.veto, ControlBody::Veto { veto_seq: 2, engaged: false });
    let (_, _, ctx) = env.state_now(&cfg);
    control(&env.governor, ControlBody::InstallPolicy { epoch: 2, prev_policy_digest: ctx.policy_digest, policy: Policy { version: 2, rules: vec![Rule { key_prefix: "a".into(), max_value_len: 9 }] } });
    assert_eq!((refused(&used).as_str(), refused(&unused).as_str()), ("Consumed", "EpochMismatch"));
    // the answer is only for the grant's own change: the same grant with another value learns nothing
    let mut other = used.clone(); other["proposal"] = unused["proposal"].clone();
    assert_eq!(refused(&other), "ScopeMismatch");
}

#[test]
fn s06_replies_during_an_anchor_outage() {
    let env = Env::new(); let sock = env.dir.join("core.sock"); let cfg = env.config(Some(&sock), None);
    assert_eq!(env.apply(&cfg, &env.request(&cfg, "a", b"1")).0, 0);
    let work = env.request(&cfg, "a", b"2");
    let veto = |veto_seq, engaged| serde_json::json!({"control": SignedControl::new(&env.veto, ControlBody::Veto { veto_seq, engaged })});
    let mut server = KillOnDrop(Command::new(BIN).args(["serve", &format!("--config={}", cfg.display())]).stdout(std::process::Stdio::piped()).spawn().unwrap());
    wait_ready(&mut server.0);
    let ask = |req: &serde_json::Value| frame(&mut UnixStream::connect(&sock).unwrap(), req.to_string().as_bytes());
    let (here, away) = (env.dir.join("anchor.db"), env.dir.join("anchor.away"));
    std::fs::rename(&here, &away).unwrap(); // the anchor's file is gone: it can be read through the open handle, but record nothing
    let v = ask(&work); assert!(v["refused"].as_str().unwrap().starts_with("AnchorMissing"), "{v}");
    let v = ask(&veto(1, true)); assert_eq!(v["committed"]["anchored"], false, "{v}");
    std::fs::rename(&away, &here).unwrap();
    assert_eq!(ask(&work)["refused"], "Vetoed");
    let v = ask(&veto(2, false)); assert_eq!(v["committed"]["anchored"], true, "{v}");
    let v = ask(&work); assert_eq!(v["committed"]["anchored"], true, "{v}");
}
