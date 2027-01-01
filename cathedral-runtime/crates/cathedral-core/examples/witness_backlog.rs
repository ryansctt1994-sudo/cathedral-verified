//! P0.3 measurement: how the external witness copes with a backlog of unwitnessed entries (single host; release build).
//!   cargo run --release -p cathedral-core --example witness_backlog -- build DIR N      build an N-entry ledger with no witness
//!   cargo run --release -p cathedral-core --example witness_backlog -- catchup DIR      open it with a fresh socket witness
//!   cargo run --release -p cathedral-core --example witness_backlog -- outage DIR K     witness down for K submits, then back
//! `build` writes keys.json in DIR so `catchup` can reopen the same ledger (with the same keys) under another build of the code.
use cathedral_anchor::LocalAnchor;
use cathedral_core::{Config, Core};
use cathedral_issuer::{AuthorityContext, Issuer};
use cathedral_types::*;
use cathedral_witness::{net, LocalWitness, Witness, WitnessRefusal};
use serde_json::json;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Instant;

struct Keys { issuer: [u8; 32], runtime: [u8; 32], anchor: [u8; 32], governor: [u8; 32], veto: [u8; 32], witness: [u8; 32] }
fn hx(b: &[u8; 32]) -> String { hex::encode(b) }
fn unhx(v: &serde_json::Value) -> [u8; 32] { hex::decode(v.as_str().unwrap()).unwrap().try_into().unwrap() }
impl Keys {
    fn fresh() -> Keys { Keys { issuer: new_secret(), runtime: new_secret(), anchor: new_secret(), governor: new_secret(), veto: new_secret(), witness: new_secret() } }
    fn save(&self, d: &Path) { std::fs::write(d.join("keys.json"), json!({"issuer": hx(&self.issuer), "runtime": hx(&self.runtime), "anchor": hx(&self.anchor),
        "governor": hx(&self.governor), "veto": hx(&self.veto), "witness": hx(&self.witness)}).to_string()).unwrap(); }
    fn load(d: &Path) -> Keys { let v: serde_json::Value = serde_json::from_slice(&std::fs::read(d.join("keys.json")).unwrap()).unwrap();
        Keys { issuer: unhx(&v["issuer"]), runtime: unhx(&v["runtime"]), anchor: unhx(&v["anchor"]), governor: unhx(&v["governor"]), veto: unhx(&v["veto"]), witness: unhx(&v["witness"]) } }
    fn genesis(&self) -> SignedControl {
        SignedControl::new(&self.governor, ControlBody::InstallPolicy { epoch: 1, prev_policy_digest: [0; 32],
            policy: Policy { version: 1, rules: vec![Rule { key_prefix: String::new(), max_value_len: 65_536 }] } })
    }
    fn cfg(&self, d: &Path, w: bool) -> Config {
        Config { db: d.join("core.db"), issuer_pub: public_key(&self.issuer), runtime_secret: self.runtime, anchor_pub: public_key(&self.anchor),
                 governor_pub: public_key(&self.governor), veto_pub: public_key(&self.veto), genesis_policy: self.genesis(), witness_pub: w.then(|| public_key(&self.witness)) }
    }
    fn anchor(&self, d: &Path) -> Box<LocalAnchor> { Box::new(LocalAnchor::open(&d.join("anchor.db"), self.anchor).unwrap()) }
}
fn now() -> u64 { std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs() }
fn submit(k: &Keys, c: &mut Core, i: u64) -> Receipt {
    let issuer = Issuer::from_secret(k.issuer);
    let (entries, root, a) = c.snapshot().unwrap();
    let v = i.to_be_bytes();
    let p = Proposal { key: "k".into(), value: v.to_vec(), claimed_post_root: root_after_set(&entries, "k", &v) };
    let g = issuer.issue_set(root, "k", &v, now() + 3600, &AuthorityContext { policy_digest: a.policy_digest, authority_epoch: a.epoch });
    c.submit(&p, Some(&g), now()).expect("commit")
}
/// A witness that can be switched off (it then answers Unavailable at once, as a refused connection does).
struct Toggle(LocalWitness, Arc<AtomicBool>);
impl Witness for Toggle {
    fn public(&self) -> H32 { self.0.public() }
    fn latest(&self) -> Result<Option<WitnessCheckpoint>, String> { if self.1.load(Ordering::SeqCst) { Err("down".into()) } else { self.0.latest() } }
    fn witness(&self, l: &[LinkRecord]) -> Result<WitnessCheckpoint, WitnessRefusal> { if self.1.load(Ordering::SeqCst) { Err(WitnessRefusal::Unavailable("down".into())) } else { self.0.witness(l) } }
}

fn main() {
    let a: Vec<String> = std::env::args().collect();
    let dir = PathBuf::from(&a[2]);
    match a[1].as_str() {
        "build" => {
            std::fs::create_dir_all(&dir).unwrap();
            let n: u64 = a[3].parse().unwrap(); let k = Keys::fresh(); k.save(&dir);
            let mut c = Core::open(k.cfg(&dir, false), k.anchor(&dir)).unwrap();
            let t = Instant::now();
            for i in 1..=n { submit(&k, &mut c, i); if i % 20_000 == 0 { eprintln!("built {i} in {:.1}s", t.elapsed().as_secs_f64()); } }
            println!("{}", json!({"built": n, "secs": t.elapsed().as_secs_f64()}));
        }
        "catchup" => {
            let k = Keys::load(&dir);
            let (local, _) = { let c = Core::open(k.cfg(&dir, false), k.anchor(&dir)).unwrap(); let cu = c.custody().unwrap(); (cu.local_seq, cu) };
            let wdb = dir.join(format!("witness-{}.db", hex::encode(new_id16()))); let sock = dir.join(format!("w-{}.sock", hex::encode(new_id16())));
            let w = LocalWitness::open(&wdb, k.witness).unwrap();
            let (ready_tx, ready_rx) = std::sync::mpsc::channel();
            { let sock = sock.clone(); std::thread::spawn(move || net::serve(&w, &sock, &[0], None, || ready_tx.send(()).unwrap())); }
            ready_rx.recv().unwrap();
            // the size of a request that carries the whole backlog, as the pre-fix core sends it
            let one = serde_json::to_vec(&json!({"op": "witness", "links": [LinkRecord { seq: local, prev: [0; 32], head: [0; 32] }]})).unwrap().len();
            let sw = net::SocketWitness { sock: sock.clone(), pinned: public_key(&k.witness) };
            let t = Instant::now();
            let mut c = Core::open_witnessed(k.cfg(&dir, true), k.anchor(&dir), Box::new(sw)).expect("open with witness");
            let open_s = t.elapsed().as_secs_f64();
            let after_open = c.custody().unwrap().witnessed_seq;
            let t = Instant::now(); let r = submit(&k, &mut c, local + 1); let sub_ms = t.elapsed().as_secs_f64() * 1e3;
            println!("{}", json!({"local_seq": local, "approx_one_link_request_bytes": one, "approx_full_backlog_request_bytes": (one as u64 - 14) * local,
                "open_with_witness_secs": open_s, "witnessed_after_open": after_open, "next_submit_ms": sub_ms, "next_submit_witnessed": r.witnessed,
                "witnessed_after_submit": c.custody().unwrap().witnessed_seq, "witness_request_limit_bytes": 1u64 << 24}));
        }
        "outage" => {
            std::fs::create_dir_all(&dir).unwrap();
            let kk: u64 = a[3].parse().unwrap(); let k = Keys::fresh();
            let down = Arc::new(AtomicBool::new(false));
            let w = Toggle(LocalWitness::open(&dir.join("witness.db"), k.witness).unwrap(), down.clone());
            let mut c = Core::open_witnessed(k.cfg(&dir, true), k.anchor(&dir), Box::new(w)).unwrap();
            submit(&k, &mut c, 0);
            down.store(true, Ordering::SeqCst);
            let mut samples = Vec::new(); let t0 = Instant::now();
            for i in 1..=kk {
                let t = Instant::now(); submit(&k, &mut c, i); let ms = t.elapsed().as_secs_f64() * 1e3;
                if i == 1 || i % (kk / 10).max(1) == 0 { samples.push(json!({"backlog": i, "submit_ms": ms})); }
            }
            let during = t0.elapsed().as_secs_f64();
            down.store(false, Ordering::SeqCst);
            let t = Instant::now(); let r = submit(&k, &mut c, kk + 1); let back_ms = t.elapsed().as_secs_f64() * 1e3;
            println!("{}", json!({"outage_submits": kk, "outage_total_secs": during, "samples": samples, "first_submit_after_return_ms": back_ms,
                "witnessed": r.witnessed, "custody": format!("{:?}", c.custody().unwrap())}));
        }
        _ => panic!("build | catchup | outage"),
    }
}
