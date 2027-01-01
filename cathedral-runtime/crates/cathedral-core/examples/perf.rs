//! CATHEDRAL-MVP-002-QUALIFICATION-001 P05 — performance and resource baseline (single host; NOT a distributed or
//! safety-critical guarantee). Run on an otherwise idle machine:
//!   /usr/bin/time -v cargo run --release -p cathedral-core --example perf -- [DIR] [N]
//! DIR defaults to $TMPDIR (disk); pass /dev/shm for tmpfs. N = sequential commits per configuration (default 2000).
use cathedral_anchor::{Anchor, LocalAnchor};
use cathedral_core::{verifier, Config, Core, Refusal};
use cathedral_issuer::{AuthorityContext, Issuer};
use cathedral_types::*;
use cathedral_witness::LocalWitness;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

struct Env { dir: PathBuf, issuer: Issuer, runtime: [u8; 32], anchor: [u8; 32], governor: [u8; 32], veto: [u8; 32], witness: [u8; 32], genesis: SignedControl }
impl Env {
    fn new(base: &Path) -> Env {
        let dir = base.join(format!("cathedral-perf-{}", hex::encode(new_id16()))); std::fs::create_dir_all(&dir).unwrap();
        let governor = new_secret();
        let genesis = SignedControl::new(&governor, ControlBody::InstallPolicy { epoch: 1, prev_policy_digest: [0; 32],
            policy: Policy { version: 1, rules: vec![Rule { key_prefix: String::new(), max_value_len: 65_536 }] } });
        Env { dir, issuer: Issuer::generate(), runtime: new_secret(), anchor: new_secret(), governor, veto: new_secret(), witness: new_secret(), genesis }
    }
    fn cfg(&self, w: bool) -> Config {
        Config { db: self.dir.join("core.db"), issuer_pub: self.issuer.public(), runtime_secret: self.runtime, anchor_pub: public_key(&self.anchor),
                 governor_pub: public_key(&self.governor), veto_pub: public_key(&self.veto), genesis_policy: self.genesis.clone(), witness_pub: w.then(|| public_key(&self.witness)) }
    }
    fn open(&self, w: bool, timing: Option<Arc<Mutex<Vec<Duration>>>>) -> Core {
        let a = LocalAnchor::open(&self.dir.join("anchor.db"), self.anchor).unwrap();
        let a: Box<dyn Anchor> = match timing { Some(t) => Box::new(Timed(a, t)), None => Box::new(a) };
        if w { Core::open_witnessed(self.cfg(true), a, Box::new(LocalWitness::open(&self.dir.join("witness.db"), self.witness).unwrap())).unwrap() }
        else { Core::open(self.cfg(false), a).unwrap() }
    }
    fn keys(&self) -> verifier::Keys {
        verifier::Keys { issuer: self.issuer.public(), runtime: public_key(&self.runtime), governor: public_key(&self.governor), veto: public_key(&self.veto), genesis_policy: self.genesis.clone() }
    }
}
/// Anchor wrapper that records the time of each `advance` (anchor synchronization overhead).
struct Timed(LocalAnchor, Arc<Mutex<Vec<Duration>>>);
impl Anchor for Timed {
    fn latest(&self) -> Result<Option<SignedCheckpoint>, String> { self.0.latest() }
    fn advance(&self, seq: u64, head: &H32) -> Result<SignedCheckpoint, String> { let t = Instant::now(); let r = self.0.advance(seq, head); self.1.lock().unwrap().push(t.elapsed()); r }
    fn ready(&self) -> Result<(), String> { self.0.ready() }
    fn public(&self) -> H32 { self.0.public() }
    fn prepare(&self, i: &cathedral_anchor::Intent) -> Result<(), String> { self.0.prepare(i) }
    fn intent(&self) -> Result<Option<cathedral_anchor::Intent>, String> { self.0.intent() }
}
fn now() -> u64 { std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs() }
fn request(env: &Env, core: &Core, key: &str, value: &[u8]) -> (Proposal, SignedGrant) {
    let (entries, root, a) = core.snapshot().unwrap();
    let p = Proposal { key: key.into(), value: value.to_vec(), claimed_post_root: root_after_set(&entries, key, value) };
    (p, env.issuer.issue_set(root, key, value, now() + 3600, &AuthorityContext { policy_digest: a.policy_digest, authority_epoch: a.epoch }))
}
fn pct(v: &mut [Duration], p: f64) -> f64 { v.sort(); v[((v.len() as f64 - 1.0) * p).round() as usize].as_secs_f64() * 1e3 }
fn stats(name: &str, v: &mut Vec<Duration>) -> String {
    let total: f64 = v.iter().map(|d| d.as_secs_f64()).sum();
    format!("{name}: n={} mean={:.3}ms p50={:.3}ms p95={:.3}ms p99={:.3}ms max={:.3}ms", v.len(), total * 1e3 / v.len() as f64, pct(v, 0.5), pct(v, 0.95), pct(v, 0.99), pct(v, 1.0))
}
fn dir_bytes(d: &Path, f: &str) -> u64 { std::fs::metadata(d.join(f)).map(|m| m.len()).unwrap_or(0) }

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let base = PathBuf::from(args.get(1).cloned().unwrap_or_else(|| std::env::temp_dir().display().to_string()));
    let n: usize = args.get(2).map(|s| s.parse().unwrap()).unwrap_or(2000);
    println!("# perf base={} n={n}", base.display());

    // 1. sequential commit latency: anchor only, and anchor + in-process witness
    for witnessed in [false, true] {
        let env = Env::new(&base);
        let anchor_t = Arc::new(Mutex::new(Vec::new()));
        let mut core = env.open(witnessed, Some(anchor_t.clone()));
        let mut lat = Vec::with_capacity(n);
        let t0 = Instant::now();
        for i in 0..n {
            let (p, g) = request(&env, &core, &format!("k{}", i % 64), format!("{i:08}").as_bytes());
            let t = Instant::now(); core.submit(&p, Some(&g), now()).unwrap(); lat.push(t.elapsed());
        }
        let wall = t0.elapsed().as_secs_f64();
        println!("{}", stats(&format!("submit[{}]", if witnessed { "anchor+witness" } else { "anchor" }), &mut lat));
        println!("  throughput_sequential={:.1}/s (incl. proposer+issuer work) ", n as f64 / wall);
        println!("{}", stats("  anchor.advance", &mut anchor_t.lock().unwrap()));
        println!("  journal_growth: core.db={}B ({:.0} B/entry) anchor.db={}B witness.db={}B",
                 dir_bytes(&env.dir, "core.db"), dir_bytes(&env.dir, "core.db") as f64 / n as f64, dir_bytes(&env.dir, "anchor.db"), dir_bytes(&env.dir, "witness.db"));
        // 2. recovery: open (anchor check + full ledger replay + table comparison) at this ledger length
        drop(core);
        let mut opens = Vec::new();
        for _ in 0..5 { let t = Instant::now(); let c = env.open(witnessed, None); opens.push(t.elapsed()); drop(c); }
        println!("{}", stats(&format!("  open/replay@{n}"), &mut opens));
        // 3. offline verification: Rust and Python
        let core = env.open(witnessed, None);
        let pkg = core.export().unwrap();
        let t = Instant::now(); verifier::verify(&pkg, &env.keys(), Some(&public_key(&env.anchor))).unwrap();
        println!("  rust_verify@{n}={:.1}ms", t.elapsed().as_secs_f64() * 1e3);
        let f = env.dir.join("pkg.json"); std::fs::write(&f, serde_json::to_vec(&pkg).unwrap()).unwrap();
        println!("  package_bytes={}", std::fs::metadata(&f).unwrap().len());
        if let Ok(py) = std::env::var("CATHEDRAL_PY") {
            let t = Instant::now();
            let o = std::process::Command::new(py).args([concat!(env!("CARGO_MANIFEST_DIR"), "/../../tools/verify_repro.py"), f.to_str().unwrap(),
                &format!("--issuer={}", hex::encode(env.issuer.public())), &format!("--runtime={}", hex::encode(public_key(&env.runtime))),
                &format!("--governor={}", hex::encode(public_key(&env.governor))), &format!("--veto={}", hex::encode(public_key(&env.veto)))]).output().unwrap();
            println!("  python_verify@{n}={:.1}ms ok={}", t.elapsed().as_secs_f64() * 1e3, o.status.success());
        }
        let _ = std::fs::remove_dir_all(&env.dir);
    }

    // 4. replay/recovery scaling with ledger length
    let env = Env::new(&base);
    let mut core = env.open(false, None);
    let mut done = 0;
    for target in [100usize, 1000, 5000] {
        while done < target { let (p, g) = request(&env, &core, &format!("k{}", done % 64), b"v"); core.submit(&p, Some(&g), now()).unwrap(); done += 1; }
        drop(core);
        let mut o = Vec::new(); for _ in 0..3 { let t = Instant::now(); let c = env.open(false, None); o.push(t.elapsed()); drop(c); }
        println!("{}", stats(&format!("open/replay@{target}"), &mut o));
        core = env.open(false, None);
    }
    drop(core); let _ = std::fs::remove_dir_all(&env.dir);

    // 5. control latency (veto toggles)
    let env = Env::new(&base); let mut core = env.open(false, None);
    let mut v = Vec::new();
    for s in 1..=200u64 { let c = SignedControl::new(&env.veto, ControlBody::Veto { veto_seq: s, engaged: s % 2 == 1 }); let t = Instant::now(); core.control(&c, now()).unwrap(); v.push(t.elapsed()); }
    println!("{}", stats("control[veto]", &mut v));
    drop(core); let _ = std::fs::remove_dir_all(&env.dir);

    // 6. concurrency: T threads committing for a fixed time; one global prior root, so commits serialize and
    //    concurrent proposers lose prior-root races by design (measured, not hidden)
    for threads in [1usize, 2, 4, 8] {
        let env = Arc::new(Env::new(&base)); { let _ = env.open(false, None); }
        let stop = Instant::now() + Duration::from_secs(5);
        let hs: Vec<_> = (0..threads).map(|t| { let env = env.clone(); std::thread::spawn(move || {
            let mut core = env.open(false, None); let (mut ok, mut lost, mut lat) = (0u64, 0u64, Vec::new());
            while Instant::now() < stop {
                let (p, g) = request(&env, &core, &format!("t{t}"), b"v");
                let s = Instant::now();
                match core.submit(&p, Some(&g), now()) { Ok(_) => { ok += 1; lat.push(s.elapsed()); } Err(Refusal::PriorRootMismatch) => lost += 1, Err(e) => panic!("{e:?}") }
            }
            (ok, lost, lat)
        }) }).collect();
        let (mut ok, mut lost, mut lat) = (0, 0, Vec::new());
        for h in hs { let (a, b, mut l) = h.join().unwrap(); ok += a; lost += b; lat.append(&mut l); }
        println!("concurrent[{threads} threads, 5s]: committed={ok} ({:.1}/s) prior_root_lost={lost} ({:.1}% of attempts)", ok as f64 / 5.0, 100.0 * lost as f64 / (ok + lost).max(1) as f64);
        if !lat.is_empty() { println!("{}", stats("  committed-submit latency", &mut lat)); }
        let _ = std::fs::remove_dir_all(&env.dir);
    }
}
