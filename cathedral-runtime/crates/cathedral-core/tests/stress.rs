//! CATHEDRAL-MVP-002-QUALIFICATION-001 P03 — seeded concurrency stress (libFuzzer is single-threaded).
//! Each seed drives 4 worker threads plus a vetoer over ONE store, each with its own connection:
//!   honest commits · cross-thread replays of a shared grant pool (F01/F07) · revocations of pool grants (F02) ·
//!   concurrent reopen (startup replay racing commits: F03/F04) · veto toggles.
//! Oracles: per-operation expectations, then BOTH verifiers (Rust and the independent Python one) over the final ledger,
//! plus direct table checks (every grant id consumed at most once, consumed set = transitions).
//! Run: STRESS_SEEDS=1-50 cargo test -p cathedral-core --release --test stress -- --nocapture
use cathedral_anchor::LocalAnchor;
use cathedral_core::{verifier, Config, Core, Refusal};
use cathedral_issuer::{AuthorityContext, Issuer};
use cathedral_types::*;
use std::sync::{Arc, Mutex};

struct Rng(u64);
impl Rng { fn next(&mut self) -> u64 { self.0 ^= self.0 << 13; self.0 ^= self.0 >> 7; self.0 ^= self.0 << 17; self.0 } fn below(&mut self, n: u64) -> u64 { self.next() % n } }

struct Env { dir: std::path::PathBuf, issuer: Issuer, runtime: [u8; 32], anchor: [u8; 32], governor: [u8; 32], veto: [u8; 32], genesis: SignedControl }
impl Env {
    fn new() -> Env {
        let base = if std::path::Path::new("/dev/shm").exists() { std::path::PathBuf::from("/dev/shm") } else { std::env::temp_dir() };
        let dir = base.join(format!("cathedral-stress-{}", hex::encode(new_id16()))); std::fs::create_dir_all(&dir).unwrap();
        let governor = new_secret();
        let genesis = SignedControl::new(&governor, ControlBody::InstallPolicy { epoch: 1, prev_policy_digest: [0; 32],
            policy: Policy { version: 1, rules: vec![Rule { key_prefix: String::new(), max_value_len: 64 }] } });
        Env { dir, issuer: Issuer::generate(), runtime: new_secret(), anchor: new_secret(), governor, veto: new_secret(), genesis }
    }
    fn open(&self) -> Result<Core, Refusal> {
        let cfg = Config { db: self.dir.join("core.db"), issuer_pub: self.issuer.public(), runtime_secret: self.runtime, anchor_pub: public_key(&self.anchor),
                           governor_pub: public_key(&self.governor), veto_pub: public_key(&self.veto), genesis_policy: self.genesis.clone(), witness_pub: None };
        Core::open(cfg, Box::new(LocalAnchor::open(&self.dir.join("anchor.db"), self.anchor).unwrap()))
    }
    fn keys(&self) -> verifier::Keys {
        verifier::Keys { issuer: self.issuer.public(), runtime: public_key(&self.runtime), governor: public_key(&self.governor), veto: public_key(&self.veto),
                         genesis_policy: self.genesis.clone() }
    }
}
fn now() -> u64 { std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs() }
fn request(env: &Env, core: &Core, key: &str, value: &[u8]) -> (Proposal, SignedGrant) {
    // run 1 read entries / root / authority separately and hit F-Q-01 (seed 5); now one consistent snapshot
    let (entries, root, a) = core.snapshot().unwrap();
    let p = Proposal { key: key.into(), value: value.to_vec(), claimed_post_root: root_after_set(&entries, key, value) };
    let g = env.issuer.issue_set(root, key, value, now() + 300, &AuthorityContext { policy_digest: a.policy_digest, authority_epoch: a.epoch });
    (p, g)
}

#[derive(Default, Debug, Clone, Copy)]
struct Tally { commits: u64, replays_refused: u64, revoked_refused: u64, vetoed: u64, lost_race: u64, reopens: u64 }

fn run_seed(seed: u64) -> Tally {
    let env = Arc::new(Env::new());
    { let _ = env.open().unwrap(); }
    // shared pool of (proposal, grant) pairs that every thread tries to redeem: exactly-once consumption under races
    let pool: Arc<Mutex<Vec<(Proposal, SignedGrant)>>> = Arc::new(Mutex::new(Vec::new()));
    let revoked: Arc<Mutex<std::collections::HashSet<[u8; 16]>>> = Arc::new(Mutex::new(Default::default()));
    let workers: Vec<_> = (0..4u64).map(|t| { let (env, pool, revoked) = (env.clone(), pool.clone(), revoked.clone()); std::thread::spawn(move || {
        let mut rng = Rng(seed.wrapping_mul(0x9E3779B97F4A7C15) ^ (t + 1) << 32 | 1);
        let mut core = env.open().unwrap();
        let mut tally = Tally::default();
        for _ in 0..60 {
            match rng.below(10) {
                0..=3 => { // honest commit; publish the pair to the shared pool for others to replay
                    let (p, g) = request(&env, &core, &format!("k{}", rng.below(4)), &[rng.below(255) as u8]);
                    match core.submit(&p, Some(&g), now()) {
                        Ok(_) => tally.commits += 1,
                        Err(Refusal::Vetoed) => tally.vetoed += 1,
                        Err(Refusal::PriorRootMismatch) => tally.lost_race += 1,
                        Err(e) => panic!("seed {seed} t{t}: honest commit refused {e:?}"),
                    }
                    pool.lock().unwrap().push((p, g));
                }
                4..=5 => { // replay any pool grant (possibly racing its own first redemption on another thread)
                    let pick = { let p = pool.lock().unwrap(); if p.is_empty() { None } else { Some(p[rng.below(p.len() as u64) as usize].clone()) } };
                    if let Some((p, g)) = pick {
                        match core.submit(&p, Some(&g), now()) {
                            Ok(_) => tally.commits += 1, // legal only if it never committed before: checked by the final oracle
                            Err(Refusal::Consumed) | Err(Refusal::PriorRootMismatch) => tally.replays_refused += 1,
                            Err(Refusal::Revoked) => tally.revoked_refused += 1,
                            Err(Refusal::Vetoed) => tally.vetoed += 1,
                            Err(e) => panic!("seed {seed} t{t}: replay refused unexpectedly {e:?}"),
                        }
                    }
                }
                6 => { // revoke a pool grant (it may be committing concurrently on another thread)
                    let pick = { let p = pool.lock().unwrap(); if p.is_empty() { None } else { Some(p[rng.below(p.len() as u64) as usize].1.grant.grant_id) } };
                    if let Some(id) = pick {
                        match core.control(&env.issuer.revoke(id), now()) {
                            Ok(_) => { revoked.lock().unwrap().insert(id); }
                            Err(Refusal::BadControl(m)) if m.contains("already revoked") => {}
                            Err(e) => panic!("seed {seed} t{t}: revoke failed {e:?}"),
                        }
                    }
                }
                _ => { core = env.open().unwrap_or_else(|e| panic!("seed {seed} t{t}: concurrent reopen refused: {e:?}")); tally.reopens += 1; }
            }
        }
        tally
    }) }).collect();
    let vetoer = { let env = env.clone(); std::thread::spawn(move || {
        let mut core = env.open().unwrap();
        let mut rng = Rng(seed ^ 0xABCDEF);
        for s in 1..=10u64 { core.control(&SignedControl::new(&env.veto, ControlBody::Veto { veto_seq: s, engaged: s % 2 == 1 }), now()).unwrap();
                             std::thread::sleep(std::time::Duration::from_millis(rng.below(8))); }
    }) };
    vetoer.join().unwrap();
    let t = workers.into_iter().map(|h| h.join().unwrap()).fold(Tally::default(), |a, b| Tally { commits: a.commits + b.commits,
        replays_refused: a.replays_refused + b.replays_refused, revoked_refused: a.revoked_refused + b.revoked_refused, vetoed: a.vetoed + b.vetoed,
        lost_race: a.lost_race + b.lost_race, reopens: a.reopens + b.reopens });

    // ---- final oracles
    let core = env.open().expect("final reopen");
    let pkg = core.export().unwrap();
    let v = verifier::verify(&pkg, &env.keys(), Some(&public_key(&env.anchor))).unwrap_or_else(|e| panic!("seed {seed}: Rust verifier: {e}"));
    assert_eq!(v.transitions, t.commits, "seed {seed}: every reported commit is in the ledger and nothing else is");
    assert_eq!(v.consumed.len() as u64, v.transitions, "seed {seed}: each transition consumed a distinct grant");
    let f = env.dir.join("final.json"); std::fs::write(&f, serde_json::to_vec(&pkg).unwrap()).unwrap();
    let py = std::env::var("CATHEDRAL_PY").unwrap_or_else(|_| "python3".into());
    let o = std::process::Command::new(&py).args([concat!(env!("CARGO_MANIFEST_DIR"), "/../../tools/verify_repro.py"), f.to_str().unwrap(),
        &format!("--issuer={}", hex::encode(env.issuer.public())), &format!("--runtime={}", hex::encode(public_key(&env.runtime))),
        &format!("--governor={}", hex::encode(public_key(&env.governor))), &format!("--veto={}", hex::encode(public_key(&env.veto))),
        &format!("--anchor={}", hex::encode(public_key(&env.anchor)))]).output().unwrap();
    assert_eq!(o.status.code(), Some(0), "seed {seed}: independent Python verifier: {}", String::from_utf8_lossy(&o.stdout));
    assert!(String::from_utf8_lossy(&o.stdout).contains(&format!("head={}", hex::encode(v.head))));
    let _ = std::fs::remove_dir_all(&env.dir);
    t
}

#[test]
fn seeded_concurrency_stress() {
    let spec = std::env::var("STRESS_SEEDS").unwrap_or_else(|_| "1-3".into());
    let (a, b) = spec.split_once('-').map(|(a, b)| (a.parse().unwrap(), b.parse().unwrap())).unwrap_or_else(|| { let n = spec.parse().unwrap(); (n, n) });
    let mut total = Tally::default();
    for seed in a..=b {
        let t = run_seed(seed);
        eprintln!("seed {seed}: {t:?}");
        total = Tally { commits: total.commits + t.commits, replays_refused: total.replays_refused + t.replays_refused, revoked_refused: total.revoked_refused + t.revoked_refused,
                        vetoed: total.vetoed + t.vetoed, lost_race: total.lost_race + t.lost_race, reopens: total.reopens + t.reopens };
    }
    eprintln!("STRESS seeds {a}-{b} total: {total:?}");
    assert!(total.commits > 0 && total.replays_refused > 0 && total.vetoed > 0 && total.reopens > 0, "the schedule must exercise every outcome: {total:?}");
}
