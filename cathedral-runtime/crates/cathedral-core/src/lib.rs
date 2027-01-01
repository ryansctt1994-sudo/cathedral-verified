//! Cathedral CORE — the protected trusted component (MVP-002 candidate).
//!
//! The ONLY way to change protected state is [`Core::submit`]. The ONLY way to change authority state (policy,
//! veto, revocation) is [`Core::control`]. Both run in a SQLite `BEGIN IMMEDIATE` transaction, so they hold the
//! same write lock: every write is totally ordered, and its position is its ledger `seq` (C-GATE-001).
//!
//! `submit` checks, INSIDE its transaction and therefore against the authoritative state at its linearization
//! point: veto, revocation, authority epoch, policy digest, policy admissibility (Cathedral Law), consumption,
//! prior-state root and claimed post-state root. It then commits state (S), consumption (A), journal (J) and
//! outbox (Q) atomically (CAT-I07). Every refusal returns before any write (CAT-I09).
//! Every entry is committed in two phases (P0.2): inside the transaction, after every check, the entry is *prepared* at the
//! independent anchor (a durable intent), then committed locally, then checkpointed at the anchor. If the local copy is lost after
//! phase 1, because the process died before committing or the database was put back to an earlier copy, the next `open` rolls the
//! prepared entry forward, so an entry cannot be committed, acted on and then silently forgotten.
//! After the local commit the head is offered to the independent anchor (CAT-I12). Work is refused while the anchor cannot
//! record it, and until the anchor holds every earlier entry; only stop orders are accepted then (see [`Core::control`]).
//! `open` replays the whole ledger and refuses a store whose tables disagree with it (finding F-A-02).
//!
//! Internal write path (kept private on purpose; the doctest below fails if it becomes public):
//! ```compile_fail,E0624
//! fn bypass(c: &cathedral_core::Core) { c.write_state_unchecked("k", b"v"); }
//! ```

use cathedral_anchor::{Anchor, Intent};
use cathedral_witness::{Witness, WitnessRefusal};
use std::cell::Cell;
use cathedral_types::*;
use rusqlite::{params, Connection, OptionalExtension, TransactionBehavior};
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

pub mod verifier;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Refusal {
    NoGrant,
    UnknownIssuer,
    BadSignature,
    UnsupportedGrantVersion(u64),
    Expired,
    ScopeMismatch,
    Revoked,
    Consumed,
    PriorRootMismatch,
    PostRootMismatch,
    /// The veto was engaged at this commit's linearization point.
    Vetoed,
    /// The grant was issued under a different authority epoch than the one in force.
    EpochMismatch,
    /// The grant was issued under a different policy than the one in force.
    PolicyMismatch,
    /// Cathedral Law refused the proposal (structured reason).
    PolicyDenied(ReasonCode),
    /// A control was signed by a key that does not hold that role.
    UnauthorizedControl,
    /// A control is stale, out of order, duplicated or malformed.
    BadControl(String),
    GenesisInvalid(String),
    /// The protected tables disagree with the replayed ledger.
    StoreInconsistent(String),
    RollbackDetected(String),
    AnchorMissing(String),
    /// A witness is configured but cannot be reached or answered with a bad signature: BLOCK (fail closed at open).
    WitnessUnavailable(String),
    Storage(String),
}
impl std::fmt::Display for Refusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result { write!(f, "{self:?}") }
}
fn st<E: std::fmt::Display>(e: E) -> Refusal { Refusal::Storage(e.to_string()) }

pub struct Config {
    pub db: PathBuf,
    pub issuer_pub: H32,
    pub runtime_secret: [u8; 32],
    pub anchor_pub: H32,
    /// Holds the InstallPolicy role (human governance).
    pub governor_pub: H32,
    /// Holds the Veto role.
    pub veto_pub: H32,
    /// The governor-signed InstallPolicy { epoch: 1, prev_policy_digest: 0 } that defines authority epoch 1.
    pub genesis_policy: SignedControl,
    /// Pinned public key of the external witness, if one is required (C-CUSTODY-001). Supplied out of band.
    pub witness_pub: Option<H32>,
}

/// Custody status of the ledger: committed locally, accepted by the local anchor, countersigned by the witness.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Custody { pub local_seq: u64, pub anchored_seq: u64, pub witnessed_seq: Option<u64> }

/// The authority state in force (read-only view).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Authority { pub epoch: u64, pub policy: Policy, pub policy_digest: H32, pub veto_seq: u64, pub veto_active: bool }

pub struct Core { conn: Connection, cfg: Config, runtime_pub: H32, anchor: Box<dyn Anchor>, witness: Option<Box<dyn Witness>>, witnessed: Cell<(u64, H32)>, witness_batch: u64 }

const SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS state     (key TEXT PRIMARY KEY, value BLOB NOT NULL);
CREATE TABLE IF NOT EXISTS consumed  (grant_id BLOB PRIMARY KEY, seq INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS revoked   (grant_id BLOB PRIMARY KEY, seq INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS journal   (seq INTEGER PRIMARY KEY, prev BLOB NOT NULL, exec BLOB NOT NULL, kind TEXT NOT NULL,
    body TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS outbox    (seq INTEGER PRIMARY KEY, effect TEXT NOT NULL, status TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS authority (id INTEGER PRIMARY KEY CHECK (id = 1), epoch INTEGER NOT NULL, policy TEXT NOT NULL,
    policy_digest BLOB NOT NULL, veto_seq INTEGER NOT NULL, veto_active INTEGER NOT NULL, genesis BLOB NOT NULL);
";

/// Links per witness request (P0.3): about 0.7 MB, far under the witness's 16 MiB request limit.
const WITNESS_BATCH: u64 = 4096;
/// Time a commit may spend catching the witness up after its first batch.
const WITNESS_BUDGET: std::time::Duration = std::time::Duration::from_millis(200);

fn crash_point(name: &str) {
    if std::env::var("CATHEDRAL_CRASH_AT").as_deref() == Ok(name) { std::process::abort(); }
}

/// Deterministic interleaving seam for the C-GATE-001 tests. Compiled only with `--features interleave`;
/// otherwise a no-op. The hook is thread-local, so it fires only in the thread that installed it.
#[cfg(feature = "interleave")]
pub mod interleave {
    use std::cell::RefCell;
    thread_local! { static HOOK: RefCell<Option<Box<dyn Fn(&str)>>> = const { RefCell::new(None) }; }
    pub fn set(h: Option<Box<dyn Fn(&str)>>) { HOOK.with(|c| *c.borrow_mut() = h); }
    pub(crate) fn fire(point: &str) { HOOK.with(|c| if let Some(h) = c.borrow().as_ref() { h(point) }); }
}
fn hook(_point: &str) {
    #[cfg(feature = "interleave")]
    interleave::fire(_point);
}

fn arr32(v: Vec<u8>) -> Result<H32, Refusal> { v.try_into().map_err(|_| Refusal::Storage("corrupt 32-byte field".into())) }

fn genesis_ok(cfg: &Config) -> Result<Policy, Refusal> {
    let g = &cfg.genesis_policy;
    match &g.body {
        ControlBody::InstallPolicy { epoch: 1, prev_policy_digest, policy } if *prev_policy_digest == [0u8; 32] => {
            if g.signer != cfg.governor_pub || !g.signature_valid() { return Err(Refusal::GenesisInvalid("not signed by the governor".into())); }
            if !cathedral_policy::well_formed(policy) { return Err(Refusal::GenesisInvalid("malformed policy".into())); }
            Ok(policy.clone())
        }
        _ => Err(Refusal::GenesisInvalid("genesis must be InstallPolicy { epoch: 1, prev_policy_digest: 0 }".into())),
    }
}

fn read_authority(conn: &Connection) -> Result<Authority, Refusal> {
    let (epoch, pj, pd, vs, va): (i64, String, Vec<u8>, i64, i64) = conn.query_row(
        "SELECT epoch, policy, policy_digest, veto_seq, veto_active FROM authority WHERE id = 1", [],
        |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?))).map_err(st)?;
    Ok(Authority { epoch: epoch as u64, policy: serde_json::from_str(&pj).map_err(st)?, policy_digest: arr32(pd)?, veto_seq: vs as u64, veto_active: va != 0 })
}

impl Core {
    /// Open the protected store: verify the genesis policy, run the rollback check against the independent anchor,
    /// then replay the ledger and require the protected tables to agree with it.
    pub fn open(cfg: Config, anchor: Box<dyn Anchor>) -> Result<Core, Refusal> {
        if cfg.witness_pub.is_some() { return Err(Refusal::WitnessUnavailable("configuration requires a witness: use open_witnessed".into())); }
        Self::open_inner(cfg, anchor, None)
    }

    /// Open with an external witness (C-CUSTODY-001): in addition to the anchor check, the local ledger must contain
    /// the witnessed head at the witness's position; the unwitnessed suffix is then offered to the witness.
    pub fn open_witnessed(cfg: Config, anchor: Box<dyn Anchor>, witness: Box<dyn Witness>) -> Result<Core, Refusal> {
        match cfg.witness_pub {
            Some(k) if k == witness.public() => {}
            _ => return Err(Refusal::WitnessUnavailable("witness key does not match the pinned key".into())),
        }
        Self::open_inner(cfg, anchor, Some(witness))
    }

    fn open_inner(cfg: Config, anchor: Box<dyn Anchor>, witness: Option<Box<dyn Witness>>) -> Result<Core, Refusal> {
        if anchor.public() != cfg.anchor_pub { return Err(Refusal::AnchorMissing("anchor key does not match configuration".into())); }
        let genesis_policy = genesis_ok(&cfg)?;
        let new = !cfg.db.exists();
        let conn = Connection::open(&cfg.db).map_err(st)?;
        if new { restrict(&cfg.db); }
        conn.busy_timeout(std::time::Duration::from_secs(30)).map_err(st)?;
        conn.execute_batch("PRAGMA journal_mode=DELETE; PRAGMA synchronous=FULL;").map_err(st)?;
        conn.execute_batch(SCHEMA).map_err(st)?;
        let gh = cfg.genesis_policy.hash();
        let has_authority: bool = conn.query_row("SELECT COUNT(*) FROM authority", [], |r| r.get::<_, i64>(0)).map_err(st)? > 0;
        if !has_authority { conn.execute("INSERT OR IGNORE INTO authority (id, epoch, policy, policy_digest, veto_seq, veto_active, genesis) VALUES (1, 1, ?1, ?2, 0, 0, ?3)",
            params![serde_json::to_string(&genesis_policy).map_err(st)?, &policy_digest(&genesis_policy)[..], &gh[..]]).map_err(st)?; }
        let stored: Vec<u8> = conn.query_row("SELECT genesis FROM authority WHERE id = 1", [], |r| r.get(0)).map_err(st)?;
        if stored != gh { return Err(Refusal::GenesisInvalid("store was created under a different genesis policy".into())); }
        let runtime_pub = public_key(&cfg.runtime_secret);
        // CATHEDRAL_WITNESS_BATCH: test seam only (smaller batches, so a test needs no 4096-entry ledger); never above WITNESS_BATCH
        let witness_batch = std::env::var("CATHEDRAL_WITNESS_BATCH").ok().and_then(|v| v.parse().ok()).map_or(WITNESS_BATCH, |b: u64| b.clamp(1, WITNESS_BATCH));
        let core = Core { conn, cfg, runtime_pub, anchor, witness, witnessed: Cell::new((0, genesis())), witness_batch };
        core.check_witness()?;
        core.recover()?; // before the consistency check, which then covers any entry rolled forward
        core.check_consistency()?;
        core.check_anchor()?; // last: it gives the anchor any entries it is missing, and they must have been verified first
        let _ = core.sync_witness_for(None); // at open, before any work is taken: catch up fully
        Ok(core)
    }

    pub fn runtime_public(&self) -> H32 { self.runtime_pub }

    fn head(&self) -> Result<(u64, H32), Refusal> {
        let r: Option<(i64, Vec<u8>)> = self.conn.query_row("SELECT seq, exec FROM journal ORDER BY seq DESC LIMIT 1", [],
            |r| Ok((r.get(0)?, r.get(1)?))).optional().map_err(st)?;
        match r { Some((s, e)) => Ok((s as u64, arr32(e)?)), None => Ok((0, genesis())) }
    }

    fn exec_at(&self, seq: u64) -> Result<Option<H32>, Refusal> {
        let r: Option<Vec<u8>> = self.conn.query_row("SELECT exec FROM journal WHERE seq = ?1", [seq as i64], |r| r.get(0)).optional().map_err(st)?;
        r.map(arr32).transpose()
    }

    /// Rollback detection (CAT-I12): the local journal must contain, at the anchor's sequence number,
    /// exactly the head the anchor signed. A missing or unreachable anchor BLOCKS.
    fn check_anchor(&self) -> Result<(), Refusal> {
        // D7 (found by the seeded stress harness, seed 10; latent since MVP-001): concurrent committers may advance the
        // anchor between our read of it and our re-anchor, which the anchor then refuses as non-monotonic. That is not
        // a rollback: re-run the whole check with fresh reads. A genuinely-ahead anchor still fails the comparison.
        let mut tries = 0;
        loop {
            match self.check_anchor_once() {
                Err(Refusal::AnchorMissing(m)) if m.starts_with("anchor is monotonic") && tries < 8 => { tries += 1; }
                r => return r,
            }
        }
    }

    fn check_anchor_once(&self) -> Result<(), Refusal> {
        let latest = self.anchor.latest().map_err(Refusal::AnchorMissing)?;
        let (local_seq, local_head) = self.head()?;
        // An empty anchor is treated as a checkpoint at (seq 0, genesis). MVP-001 run 1 returned early here and
        // never re-anchored a journal that crashed after its first commit (found by acceptance test A13).
        let (cp_seq, cp_head) = match latest {
            None => (0, genesis()),
            Some(cp) => {
                if !cp.valid_for(&self.cfg.anchor_pub) { return Err(Refusal::AnchorMissing("anchor checkpoint signature invalid".into())); }
                (cp.seq, cp.head)
            }
        };
        if cp_seq > local_seq {
            return Err(Refusal::RollbackDetected(format!("anchor at seq {cp_seq} but local journal ends at {local_seq}")));
        }
        let at = if cp_seq == 0 { Some(genesis()) } else { self.exec_at(cp_seq)? };
        if at != Some(cp_head) {
            return Err(Refusal::RollbackDetected(format!("local journal disagrees with anchor at seq {cp_seq}")));
        }
        if local_seq > cp_seq {
            // crash between local commit and anchor update: re-anchor the verified extension
            self.anchor.advance(local_seq, &local_head).map_err(Refusal::AnchorMissing)?;
        }
        Ok(())
    }

    /// C-CUSTODY-001: the witness's latest position must exist locally with exactly the witnessed head.
    /// Detects combined rollback / history replacement of core + local anchor by a party that does not control the witness.
    fn check_witness(&self) -> Result<(), Refusal> {
        let Some(w) = &self.witness else { return Ok(()) };
        let pinned = self.cfg.witness_pub.expect("checked at open");
        let latest = w.latest().map_err(Refusal::WitnessUnavailable)?;
        let Some(cp) = latest else { return Ok(()) };
        if !cp.valid_for(&pinned) { return Err(Refusal::WitnessUnavailable("witness checkpoint signature invalid".into())); }
        let (local_seq, _) = self.head()?;
        if cp.seq > local_seq {
            return Err(Refusal::RollbackDetected(format!("witness recorded seq {} but local journal ends at {local_seq}", cp.seq)));
        }
        if self.exec_at(cp.seq)? != Some(cp.head) {
            return Err(Refusal::RollbackDetected(format!("local history differs from the witnessed head at seq {}", cp.seq)));
        }
        self.witnessed.set((cp.seq, cp.head));
        Ok(())
    }

    /// Offer the unwitnessed suffix to the witness, in batches of at most WITNESS_BATCH links, resuming from the witnessed position
    /// (P0.3). Before the fix the whole suffix went in one request: past about 97,000 links it exceeded the witness's 16 MiB request
    /// limit, was refused every time, and the witness could never catch up; and every commit during an outage re-read the whole
    /// suffix. `budget` bounds the time spent after the first batch (None: until caught up). Returns the witnessed seq, or None if
    /// the witness did not answer.
    fn sync_witness_for(&self, budget: Option<std::time::Duration>) -> Option<u64> {
        let w = self.witness.as_ref()?;
        let started = std::time::Instant::now();
        loop {
            let (from, _) = self.witnessed.get();
            let mut q = self.conn.prepare_cached("SELECT seq, prev, exec FROM journal WHERE seq > ?1 ORDER BY seq LIMIT ?2").ok()?;
            let links: Vec<LinkRecord> = q.query_map([from as i64, self.witness_batch as i64], |r| Ok((r.get::<_, i64>(0)?, r.get::<_, Vec<u8>>(1)?, r.get::<_, Vec<u8>>(2)?))).ok()?
                .filter_map(|r| r.ok()).filter_map(|(s, p, e)| Some(LinkRecord { seq: s as u64, prev: p.try_into().ok()?, head: e.try_into().ok()? })).collect();
            drop(q);
            if links.is_empty() { return Some(from); }
            match w.witness(&links) {
                Ok(cp) if cp.valid_for(&self.cfg.witness_pub?) => {
                    self.witnessed.set((cp.seq, cp.head));
                    if cp.seq <= from { return Some(cp.seq); } // no progress: do not spin
                }
                Ok(_) | Err(WitnessRefusal::Unavailable(_)) => return None,
                Err(_) => return None, // fork / gap / broken link: the witness refused; the entry stays LOCALLY_COMMITTED
            }
            if (links.len() as u64) < self.witness_batch || budget.is_some_and(|b| started.elapsed() >= b) { return Some(self.witnessed.get().0); }
        }
    }
    /// After a commit: catch the witness up for at most WITNESS_BUDGET, so a long backlog never holds a stop order up for long.
    fn sync_witness(&self) -> Option<u64> { self.sync_witness_for(Some(WITNESS_BUDGET)) }

    pub fn custody(&self) -> Result<Custody, Refusal> {
        let (local_seq, _) = self.head()?;
        let anchored_seq = self.anchor.latest().ok().flatten().map(|c| c.seq).unwrap_or(0);
        Ok(Custody { local_seq, anchored_seq, witnessed_seq: self.witness.as_ref().map(|_| self.witnessed.get().0) })
    }

    /// P0.2 recovery: finish an entry the anchor holds as prepared. If the ledger holds it, it only needs its checkpoint. If the ledger
    /// ends just before it, it is verified against the ledger and applied (rolled forward), under the write lock. Otherwise the
    /// ledger was rolled back past it, or holds another entry in its place: refuse.
    fn recover(&self) -> Result<(), Refusal> {
        if self.anchor.intent().map_err(Refusal::AnchorMissing)?.is_none() { return Ok(()); }
        let tx = rusqlite::Transaction::new_unchecked(&self.conn, TransactionBehavior::Immediate).map_err(st)?;
        let Some(i) = self.anchor.intent().map_err(Refusal::AnchorMissing)? else { return Ok(()) }; // re-read under the lock
        if resolve_intent(&tx, &i, Some((&self.keys(), &self.cfg, self.runtime_pub)))? { crash_point("recover_before_commit"); }
        tx.commit().map_err(st)?;
        crash_point("recover_before_checkpoint");
        // If this fails (a concurrent committer got there first, or a transient refusal), the ledger now holds the entry, so the
        // anchor checks that follow (check_anchor at open, check_custody before work) checkpoint it or refuse.
        let _ = self.anchor.advance(i.seq, &i.head);
        Ok(())
    }

    /// F-A-02: replay the ledger and require state, consumption, revocation and authority tables to match it.
    fn check_consistency(&self) -> Result<(), Refusal> {
        // One read transaction = one snapshot. Without it a concurrent commit landing between the ledger read and the
        // table reads made honest opens fail (MVP-002 defect D6, found by A14 on its first run). Dropped = rolled back.
        let _snapshot = self.conn.unchecked_transaction().map_err(st)?;
        self.conn.query_row("SELECT COUNT(*) FROM journal", [], |r| r.get::<_, i64>(0)).map_err(st)?; // take the SHARED lock now
        let pkg = self.export()?;
        let r = verifier::verify(&pkg, &self.keys(), None).map_err(Refusal::StoreInconsistent)?;
        let bad = |w: &str| Err(Refusal::StoreInconsistent(format!("{w} table disagrees with the replayed ledger")));
        if Self::sorted_state(&self.conn)? != r.state { return bad("state"); }
        if self.id_set("consumed")? != r.consumed { return bad("consumed"); }
        if self.id_set("revoked")? != r.revoked { return bad("revoked"); }
        let a = read_authority(&self.conn)?;
        if (a.epoch, a.policy_digest, a.veto_seq, a.veto_active) != (r.epoch, r.policy_digest, r.veto_seq, r.veto_active) || a.policy != r.policy {
            return bad("authority");
        }
        let outbox: i64 = self.conn.query_row("SELECT COUNT(*) FROM outbox", [], |x| x.get(0)).map_err(st)?;
        if outbox as u64 != r.transitions { return bad("outbox"); }
        Ok(())
    }

    fn id_set(&self, table: &str) -> Result<BTreeSet<[u8; 16]>, Refusal> {
        let mut q = self.conn.prepare(&format!("SELECT grant_id FROM {table}")).map_err(st)?;
        let rows = q.query_map([], |r| r.get::<_, Vec<u8>>(0)).map_err(st)?;
        rows.map(|v| v.map_err(st).and_then(|v| v.try_into().map_err(|_| Refusal::Storage("bad grant id".into())))).collect()
    }

    pub fn keys(&self) -> verifier::Keys {
        verifier::Keys { issuer: self.cfg.issuer_pub, runtime: self.runtime_pub, governor: self.cfg.governor_pub, veto: self.cfg.veto_pub,
                         genesis_policy: self.cfg.genesis_policy.clone() }
    }

    fn sorted_state(conn: &Connection) -> Result<Vec<(String, Vec<u8>)>, Refusal> {
        let mut q = conn.prepare("SELECT key, value FROM state ORDER BY key").map_err(st)?;
        let rows = q.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, Vec<u8>>(1)?))).map_err(st)?;
        let mut v = rows.collect::<Result<Vec<_>, _>>().map_err(st)?;
        v.sort_by(|a, b| a.0.as_bytes().cmp(b.0.as_bytes())); // byte order, independent of SQLite collation
        Ok(v)
    }

    pub fn state_root(&self) -> Result<H32, Refusal> { Ok(state_root(&Self::sorted_state(&self.conn)?)) }
    /// Read-only snapshot of protected state, sorted by key (used by proposers to compute claimed roots).
    pub fn entries(&self) -> Result<Vec<(String, Vec<u8>)>, Refusal> { Self::sorted_state(&self.conn) }
    pub fn current_value(&self, key: &str) -> Result<Option<Vec<u8>>, Refusal> {
        self.conn.query_row("SELECT value FROM state WHERE key = ?1", [key], |r| r.get(0)).optional().map_err(st)
    }
    pub fn journal_len(&self) -> Result<u64, Refusal> {
        self.conn.query_row("SELECT COUNT(*) FROM journal", [], |r| r.get::<_, i64>(0)).map(|n| n as u64).map_err(st)
    }
    pub fn counts(&self) -> Result<(u64, u64, u64, u64), Refusal> {
        let c = |t: &str| self.conn.query_row(&format!("SELECT COUNT(*) FROM {t}"), [], |r| r.get::<_, i64>(0)).map(|n| n as u64).map_err(st);
        Ok((c("state")?, c("consumed")?, c("journal")?, c("outbox")?))
    }
    /// F-Q-01: one consistent read of (state entries, state root, authority) for proposers and issuers.
    /// Separate `entries()` / `state_root()` / `authority()` calls can straddle a concurrent commit and yield an
    /// inconsistent proposal (which the core then correctly refuses).
    pub fn snapshot(&self) -> Result<(Vec<(String, Vec<u8>)>, H32, Authority), Refusal> {
        let _read = self.conn.unchecked_transaction().map_err(st)?;
        let entries = Self::sorted_state(&self.conn)?;
        let root = state_root(&entries);
        Ok((entries, root, read_authority(&self.conn)?))
    }
    /// The authority state in force now (proposers and issuers read this; the core re-reads it inside every commit).
    pub fn authority(&self) -> Result<Authority, Refusal> { read_authority(&self.conn) }

    fn next_seq(tx: &rusqlite::Transaction<'_>) -> Result<(u64, H32), Refusal> {
        let last: Option<(i64, Vec<u8>)> = tx.query_row("SELECT seq, exec FROM journal ORDER BY seq DESC LIMIT 1", [],
            |r| Ok((r.get(0)?, r.get(1)?))).optional().map_err(st)?;
        Ok(match last { Some((s, e)) => (s as u64 + 1, arr32(e)?), None => (1, genesis()) })
    }

    /// Run inside the write transaction, before anything is written: the ledger about to be extended must still contain the head the
    /// anchor signed and the head this core last saw witnessed. Otherwise the database was rolled back while the core was open.
    /// The anchor is advanced only after a commit, so under the write lock it can never be honestly ahead.
    /// For work, the anchor must also answer and hold the whole ledger; if it is behind, it is brought up to date first. So at most
    /// one entry of work is ever unanchored. A stop order is not refused because the anchor is down.
    /// Returns whether the anchor answered.
    fn check_custody(tx: &rusqlite::Transaction<'_>, anchor: &dyn Anchor, anchor_pub: &H32, witnessed: (u64, H32), stop: bool) -> Result<bool, Refusal> {
        let holds = |seq: u64, head: &H32| -> Result<bool, Refusal> {
            if seq == 0 { return Ok(*head == genesis()); }
            let e: Option<Vec<u8>> = tx.query_row("SELECT exec FROM journal WHERE seq = ?1", [seq as i64], |r| r.get(0)).optional().map_err(st)?;
            Ok(e.as_deref() == Some(&head[..]))
        };
        if !holds(witnessed.0, &witnessed.1)? { return Err(Refusal::RollbackDetected(format!("the ledger no longer holds the witnessed head at seq {}", witnessed.0))); }
        // P0.2: an intent left by a commit whose checkpoint was not recorded. If the ledger holds it, checkpoint it now; if the ledger
        // lacks it (the database was put back while this core was open), work is refused. A stop order still goes through.
        match anchor.intent() {
            Ok(Some(i)) => match resolve_intent(tx, &i, None) {
                Ok(_) => { if let Err(m) = anchor.advance(i.seq, &i.head) { if !stop { return Err(Refusal::AnchorMissing(m)); } } }
                Err(e) if !stop => return Err(e),
                Err(_) => {}
            },
            Ok(None) => {}
            Err(m) if !stop => return Err(Refusal::AnchorMissing(m)),
            Err(_) => {}
        }
        match anchor.latest() {
            Ok(cp) => {
                if let Some(cp) = &cp {
                    if !cp.valid_for(anchor_pub) { return Err(Refusal::AnchorMissing("anchor checkpoint signature invalid".into())); }
                    if !holds(cp.seq, &cp.head)? { return Err(Refusal::RollbackDetected(format!("the ledger no longer holds the anchored head at seq {}", cp.seq))); }
                }
                let (next, head) = Self::next_seq(tx)?;
                if cp.map_or(0, |c| c.seq) + 1 < next {
                    // bring the anchor up to date (entries committed during an outage); a stop order goes ahead even if this fails
                    let r = anchor.advance(next - 1, &head);
                    if !stop { r.map_err(Refusal::AnchorMissing)?; }
                }
                Ok(true)
            }
            Err(_) if stop => Ok(false),
            Err(m) => Err(Refusal::AnchorMissing(m)),
        }
    }

    /// Offer a committed entry to the anchor; true if the anchor now covers it. D7: a later checkpoint (from a concurrent committer)
    /// also covers it, because its head chains over it. That is so only if this ledger holds both.
    fn offer_to_anchor(&self, seq: u64, exec: &H32) -> bool {
        let holds = |seq: u64, head: &H32| matches!(self.exec_at(seq), Ok(Some(e)) if e == *head);
        self.anchor.advance(seq, exec).is_ok() || self.anchor.latest().ok().flatten()
            .is_some_and(|c| c.seq >= seq && holds(c.seq, &c.head) && holds(seq, exec))
    }

    /// Apply a signed control (policy installation, veto, revocation). It takes the same write lock as `submit`,
    /// so it is ordered strictly before or strictly after every commit (C-GATE-001).
    /// A stop order (engaging the veto, or revoking a grant) is accepted even while the anchor is down. An outage can end without
    /// anyone acting, and work would then resume without the stop. Its reply says `anchored: false`. Other controls are refused.
    pub fn control(&mut self, c: &SignedControl, now: u64) -> Result<ControlEntry, Refusal> {
        let role = match &c.body {
            ControlBody::InstallPolicy { .. } => self.cfg.governor_pub,
            ControlBody::Veto { .. } => self.cfg.veto_pub,
            ControlBody::Revoke { .. } => self.cfg.issuer_pub,
        };
        if c.signer != role { return Err(Refusal::UnauthorizedControl); }
        if !c.signature_valid() { return Err(Refusal::BadSignature); }
        let stop = matches!(c.body, ControlBody::Veto { engaged: true, .. } | ControlBody::Revoke { .. });
        if stop { let _ = self.recover(); } else { self.recover()?; self.anchor.ready().map_err(Refusal::AnchorMissing)?; }
        let runtime_pub = self.runtime_pub;
        let secret = self.cfg.runtime_secret;
        let tx = self.conn.transaction_with_behavior(TransactionBehavior::Immediate).map_err(st)?;
        let answered = Self::check_custody(&tx, self.anchor.as_ref(), &self.cfg.anchor_pub, self.witnessed.get(), stop)?;
        let a = read_authority(&tx)?;
        let (seq, prev) = Self::next_seq(&tx)?;
        match &c.body {
            ControlBody::InstallPolicy { epoch, prev_policy_digest, policy } => {
                if *epoch != a.epoch + 1 { return Err(Refusal::BadControl(format!("policy epoch {epoch} is not {}", a.epoch + 1))); }
                if *prev_policy_digest != a.policy_digest { return Err(Refusal::BadControl("policy does not replace the policy in force".into())); }
                if !cathedral_policy::well_formed(policy) { return Err(Refusal::BadControl("malformed policy".into())); }
                tx.execute("UPDATE authority SET epoch = ?1, policy = ?2, policy_digest = ?3 WHERE id = 1",
                    params![*epoch as i64, serde_json::to_string(policy).map_err(st)?, &policy_digest(policy)[..]]).map_err(st)?;
            }
            ControlBody::Veto { veto_seq, engaged } => {
                if *veto_seq != a.veto_seq + 1 { return Err(Refusal::BadControl(format!("veto_seq {veto_seq} is not {}", a.veto_seq + 1))); }
                tx.execute("UPDATE authority SET veto_seq = ?1, veto_active = ?2 WHERE id = 1", params![*veto_seq as i64, *engaged as i64]).map_err(st)?;
            }
            ControlBody::Revoke { grant_id } => {
                if tx.query_row("SELECT 1 FROM revoked WHERE grant_id = ?1", [&grant_id[..]], |_| Ok(())).optional().map_err(st)?.is_some() {
                    return Err(Refusal::BadControl("grant already revoked".into()));
                }
                tx.execute("INSERT INTO revoked (grant_id, seq) VALUES (?1, ?2)", params![&grant_id[..], seq as i64]).map_err(st)?;
            }
        }
        let exec = control_commitment(seq, &prev, &c.hash());
        let obs_sig = sign(&secret, &observation_message(&exec, now, &runtime_pub));
        let mut entry = ControlEntry { seq, prev, exec_commitment: exec, control: c.clone(), observed_at: now, runtime_pub, obs_sig,
                                       anchored: false, witnessed: false };
        let body = serde_json::to_string(&LedgerEntry::Control(entry.clone())).map_err(st)?;
        tx.execute("INSERT INTO journal (seq, prev, exec, kind, body) VALUES (?1, ?2, ?3, 'control', ?4)",
            params![seq as i64, &prev[..], &exec[..], &body]).map_err(st)?;
        crash_point("control_before_commit");
        // P0.2 phase 1. A stop order that cannot be prepared (the anchor is down or behind) still commits, unprotected until the
        // anchor catches up; its reply says anchored: false. Any other control is refused.
        let prepared = answered && self.anchor.prepare(&Intent { seq, prev, head: exec, entry: body }).is_ok();
        if !prepared && !stop { return Err(Refusal::AnchorMissing("the anchor did not record the prepared entry".into())); }
        crash_point("control_after_prepare");
        tx.commit().map_err(|e| Refusal::Storage(if prepared { format!("{e}; the entry is prepared at the anchor and will be completed on recovery") } else { e.to_string() }))?;
        entry.anchored = answered && self.offer_to_anchor(seq, &exec);
        // A stop order's reply does not wait on the witness (a witness that accepts and never answers costs each call up to its read
        // timeout); the next operation, or the next open, carries the stop order to the witness. Other controls sync as commits do.
        entry.witnessed = !stop && self.sync_witness().is_some_and(|w| w >= seq);
        Ok(entry)
    }

    /// The mandatory protected-action path, at a fixed time `now` (unix seconds). Tests use this; the service uses
    /// [`Core::submit_with_clock`], so the time is read at the linearization point.
    pub fn submit(&mut self, proposal: &Proposal, grant: Option<&SignedGrant>, now: u64) -> Result<Receipt, Refusal> {
        self.submit_with_clock(proposal, grant, &|| now)
    }

    /// The mandatory protected-action path. `clock` gives unix seconds from the host clock. It is read again inside the commit's
    /// transaction, after the write lock is held, and that reading decides expiry and is the observation time recorded in the
    /// ledger (P0.4): a grant that expires while its commit waits for the lock is refused, not committed with the arrival time.
    pub fn submit_with_clock(&mut self, proposal: &Proposal, grant: Option<&SignedGrant>, clock: &dyn Fn() -> u64) -> Result<Receipt, Refusal> {
        let now = clock();
        // Stateless checks (depend only on the request and the configured keys): safe before the transaction.
        let g = grant.ok_or(Refusal::NoGrant)?;
        if g.grant.issuer != self.cfg.issuer_pub { return Err(Refusal::UnknownIssuer); }
        if !g.signature_valid() { return Err(Refusal::BadSignature); }
        // The verifiers accept version 2 only. Committing any other version would leave a store that `open` refuses for good.
        if g.grant.version != GRANT_VERSION { return Err(Refusal::UnsupportedGrantVersion(g.grant.version)); }
        // A used grant always answers Consumed for its own key and value, even if it has since expired or been revoked, or a veto
        // or new policy is in force: a client that lost its reply can retry and learn that its change is in the ledger.
        // Consumption is never undone, so a `true` read here is final; `false` falls through to every check below.
        if g.grant.key == proposal.key && g.grant.value_hash == value_hash(&proposal.value) && self.consumed(&g.grant.grant_id)? { return Err(Refusal::Consumed); }
        if now > g.grant.not_after { return Err(Refusal::Expired); }
        if g.grant.key != proposal.key || g.grant.value_hash != value_hash(&proposal.value) { return Err(Refusal::ScopeMismatch); }

        // NEGATIVE CONTROL ONLY. `defect-gate001` reproduces the original Weaver_Os race: veto and revocation are
        // checked before the commit transaction, so one that lands in between is missed.
        #[cfg(feature = "defect-gate001")]
        {
            if read_authority(&self.conn)?.veto_active { return Err(Refusal::Vetoed); }
            if self.conn.query_row("SELECT 1 FROM revoked WHERE grant_id = ?1", [&g.grant.grant_id[..]], |_| Ok(())).optional().map_err(st)?.is_some() {
                return Err(Refusal::Revoked);
            }
            hook("precheck_done");
        }

        // Asked before taking the write lock: a stop order needs that lock and must not wait behind a stuck anchor.
        self.recover()?;
        self.anchor.ready().map_err(Refusal::AnchorMissing)?;
        let runtime_pub = self.runtime_pub;
        let secret = self.cfg.runtime_secret;
        let tx = self.conn.transaction_with_behavior(TransactionBehavior::Immediate).map_err(st)?;
        // ---- linearization point: from here until commit no other writer (commit or control) can interleave.
        Self::check_custody(&tx, self.anchor.as_ref(), &self.cfg.anchor_pub, self.witnessed.get(), false)?;
        let a = read_authority(&tx)?;
        #[cfg(not(feature = "defect-gate001"))]
        {
            if a.veto_active { return Err(Refusal::Vetoed); }
            if tx.query_row("SELECT 1 FROM revoked WHERE grant_id = ?1", [&g.grant.grant_id[..]], |_| Ok(())).optional().map_err(st)?.is_some() {
                return Err(Refusal::Revoked);
            }
        }
        if g.grant.authority_epoch != a.epoch { return Err(Refusal::EpochMismatch); }
        if g.grant.policy_digest != a.policy_digest { return Err(Refusal::PolicyMismatch); }
        let d = cathedral_policy::evaluate(&a.policy, &proposal.key, proposal.value.len());
        if !d.allowed() { return Err(Refusal::PolicyDenied(d.reason)); }
        if tx.query_row("SELECT 1 FROM consumed WHERE grant_id = ?1", [&g.grant.grant_id[..]], |_| Ok(())).optional().map_err(st)?.is_some() {
            return Err(Refusal::Consumed);
        }
        // P0.4: expiry at the linearization point, with the time read now that the write lock is held (after the consumption check,
        // so a used grant still answers Consumed). The check before the transaction was only an early refusal; this one decides,
        // and its reading is the observation time recorded below.
        let now = clock().max(now);
        if now > g.grant.not_after { return Err(Refusal::Expired); }
        let state = Self::sorted_state(&tx)?;
        let prior = state_root(&state);
        if prior != g.grant.prior_root { return Err(Refusal::PriorRootMismatch); }
        let post = root_after_set(&state, &proposal.key, &proposal.value);
        if post != proposal.claimed_post_root { return Err(Refusal::PostRootMismatch); }
        hook("in_txn_checks_done");

        let (seq, prev) = Self::next_seq(&tx)?;
        let exec = transition_commitment(seq, &prev, &prior, &proposal.hash(), &g.hash(), &post, &a.policy_digest, a.epoch, a.veto_seq);
        let obs_sig = sign(&secret, &observation_message(&exec, now, &runtime_pub));
        let mut receipt = Receipt { seq, prev, exec_commitment: exec, prior_root: prior, post_root: post, proposal: proposal.clone(), grant: g.clone(),
                                    observed_at: now, runtime_pub, obs_sig, policy_digest: a.policy_digest, authority_epoch: a.epoch,
                                    veto_seq: a.veto_seq, anchored: false, witnessed: false };

        Self::write_state_unchecked_tx(&tx, &proposal.key, &proposal.value)?;
        tx.execute("INSERT INTO consumed (grant_id, seq) VALUES (?1, ?2)", params![&g.grant.grant_id[..], seq as i64]).map_err(st)?;
        let body = serde_json::to_string(&LedgerEntry::Transition(receipt.clone())).map_err(st)?;
        tx.execute("INSERT INTO journal (seq, prev, exec, kind, body) VALUES (?1, ?2, ?3, 'transition', ?4)",
            params![seq as i64, &prev[..], &exec[..], &body]).map_err(st)?;
        tx.execute("INSERT INTO outbox (seq, effect, status) VALUES (?1, 'none', 'NO_EXTERNAL_EFFECT')", [seq as i64]).map_err(st)?;
        crash_point("before_commit");
        // P0.2 phase 1: the anchor durably holds the entry before the local commit. check_custody made the anchor hold every earlier
        // entry, so it can accept this one.
        self.anchor.prepare(&Intent { seq, prev, head: exec, entry: body }).map_err(Refusal::AnchorMissing)?;
        crash_point("after_prepare");
        tx.commit().map_err(|e| Refusal::Storage(format!("{e}; the entry is prepared at the anchor and will be completed on recovery")))?;
        crash_point("after_commit");

        receipt.anchored = self.offer_to_anchor(seq, &exec);
        receipt.witnessed = self.sync_witness().is_some_and(|w| w >= seq);
        Ok(receipt)
    }

    fn consumed(&self, grant_id: &[u8; 16]) -> Result<bool, Refusal> {
        Ok(self.conn.query_row("SELECT 1 FROM consumed WHERE grant_id = ?1", [&grant_id[..]], |_| Ok(())).optional().map_err(st)?.is_some())
    }

    /// Private: the single SQL statement that mutates protected state. Only `submit` calls it, and recovery (P0.2) to roll forward
    /// an entry that `submit` prepared and the verifier has just re-checked against the whole ledger.
    fn write_state_unchecked_tx(tx: &Connection, key: &str, value: &[u8]) -> Result<(), Refusal> {
        tx.execute("INSERT INTO state (key, value) VALUES (?1, ?2) ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                   params![key, value]).map_err(st)?;
        Ok(())
    }

    #[allow(dead_code)]
    fn write_state_unchecked(&self, key: &str, value: &[u8]) {
        let _ = (key, value);
        unreachable!("intentionally private and unused; exists so the compile_fail doctest is meaningful")
    }

    /// Export the full ledger for independent verification. The seq / prev / exec columns (which the anchor
    /// check reads) override the stored body, so a body/column disagreement cannot hide from the verifier.
    pub fn export(&self) -> Result<verifier::ReproPackage, Refusal> {
        Ok(verifier::ReproPackage { format: verifier::FORMAT.into(), issuer_pub: self.cfg.issuer_pub, runtime_pub: self.runtime_pub,
                                    governor_pub: self.cfg.governor_pub, veto_pub: self.cfg.veto_pub, genesis_policy: self.cfg.genesis_policy.clone(),
                                    anchor_checkpoint: self.anchor.latest().ok().flatten(),
                                    witness_checkpoint: self.witness.as_ref().and_then(|w| w.latest().ok().flatten()), entries: journal_entries(&self.conn)? })
    }
}

/// The ledger as stored. The seq / prev / exec columns (which the anchor check reads) override the stored body.
fn journal_entries(conn: &Connection) -> Result<Vec<LedgerEntry>, Refusal> {
    {
        let mut q = conn.prepare("SELECT seq, prev, exec, kind, body FROM journal ORDER BY seq").map_err(st)?;
        let rows = q.query_map([], |r| Ok((r.get::<_, i64>(0)?, r.get::<_, Vec<u8>>(1)?, r.get::<_, Vec<u8>>(2)?, r.get::<_, String>(3)?,
                                           r.get::<_, String>(4)?))).map_err(st)?;
        let mut entries = Vec::new();
        for row in rows {
            let (seq, prev, exec, kind, body) = row.map_err(st)?;
            let mut e: LedgerEntry = serde_json::from_str(&body).map_err(st)?;
            let (prev, exec) = (arr32(prev)?, arr32(exec)?);
            match &mut e {
                LedgerEntry::Transition(r) if kind == "transition" => { r.seq = seq as u64; r.prev = prev; r.exec_commitment = exec; r.anchored = false; r.witnessed = false; }
                LedgerEntry::Control(c) if kind == "control" => { c.seq = seq as u64; c.prev = prev; c.exec_commitment = exec; c.anchored = false; c.witnessed = false; }
                _ => return Err(Refusal::StoreInconsistent(format!("journal seq {seq}: kind column disagrees with body"))),
            }
            entries.push(e);
        }
        Ok(entries)
    }
}

/// P0.2: decide what an intent held by the anchor means for this ledger. Returns Ok(false) if the ledger already holds the entry
/// (only its checkpoint is missing). With `roll_forward` (keys, config, runtime key), an entry the ledger lacks is verified against
/// the whole ledger and applied in `tx`, returning Ok(true); without it, that case is refused (inside a commit's own transaction;
/// `Core::recover` runs first, in a transaction of its own, before every submit and control). The caller checkpoints the entry at the anchor only after `tx` commits.
fn resolve_intent(tx: &Connection, i: &Intent, roll_forward: Option<(&verifier::Keys, &Config, H32)>) -> Result<bool, Refusal> {
    let last: Option<(i64, Vec<u8>)> = tx.query_row("SELECT seq, exec FROM journal ORDER BY seq DESC LIMIT 1", [],
        |r| Ok((r.get(0)?, r.get(1)?))).optional().map_err(st)?;
    let (local_seq, local_head) = match last { Some((s, e)) => (s as u64, arr32(e)?), None => (0, genesis()) };
    if i.seq <= local_seq {
        let e: Option<Vec<u8>> = tx.query_row("SELECT exec FROM journal WHERE seq = ?1", [i.seq as i64], |r| r.get(0)).optional().map_err(st)?;
        if e.as_deref() == Some(&i.head[..]) { return Ok(false); }
        return Err(Refusal::RollbackDetected(format!("the ledger holds another entry at seq {} than the one prepared at the anchor", i.seq)));
    }
    if i.seq != local_seq + 1 || i.prev != local_head {
        return Err(Refusal::RollbackDetected(format!("the anchor holds an entry prepared at seq {} but the ledger ends at seq {local_seq}", i.seq)));
    }
    let Some((keys, cfg, runtime_pub)) = roll_forward else {
        return Err(Refusal::RollbackDetected(format!("the anchor holds an entry prepared at seq {} that the ledger lacks; reopen to recover it", i.seq)));
    };
    let e: LedgerEntry = serde_json::from_str(&i.entry).map_err(|x| Refusal::StoreInconsistent(format!("prepared entry: {x}")))?;
    if e.seq() != i.seq || e.prev() != i.prev || e.exec() != i.head {
        return Err(Refusal::StoreInconsistent("the prepared entry disagrees with its intent".into()));
    }
    let mut entries = journal_entries(tx)?;
    entries.push(e.clone());
    let pkg = verifier::ReproPackage { format: verifier::FORMAT.into(), issuer_pub: cfg.issuer_pub, runtime_pub, governor_pub: cfg.governor_pub,
                                       veto_pub: cfg.veto_pub, genesis_policy: cfg.genesis_policy.clone(), anchor_checkpoint: None,
                                       witness_checkpoint: None, entries };
    verifier::verify(&pkg, keys, None).map_err(|m| Refusal::StoreInconsistent(format!("the prepared entry does not verify: {m}")))?;
    let seq = i.seq as i64;
    match &e {
        LedgerEntry::Transition(r) => {
            Core::write_state_unchecked_tx(tx, &r.proposal.key, &r.proposal.value)?; // only for an entry verified just above
            tx.execute("INSERT INTO consumed (grant_id, seq) VALUES (?1, ?2)", params![&r.grant.grant.grant_id[..], seq]).map_err(st)?;
            tx.execute("INSERT INTO outbox (seq, effect, status) VALUES (?1, 'none', 'NO_EXTERNAL_EFFECT')", [seq]).map_err(st)?;
        }
        LedgerEntry::Control(c) => match &c.control.body {
            ControlBody::InstallPolicy { epoch, policy, .. } => {
                tx.execute("UPDATE authority SET epoch = ?1, policy = ?2, policy_digest = ?3 WHERE id = 1",
                    params![*epoch as i64, serde_json::to_string(policy).map_err(st)?, &policy_digest(policy)[..]]).map_err(st)?;
            }
            ControlBody::Veto { veto_seq, engaged } => {
                tx.execute("UPDATE authority SET veto_seq = ?1, veto_active = ?2 WHERE id = 1", params![*veto_seq as i64, *engaged as i64]).map_err(st)?;
            }
            ControlBody::Revoke { grant_id } => {
                tx.execute("INSERT INTO revoked (grant_id, seq) VALUES (?1, ?2)", params![&grant_id[..], seq]).map_err(st)?;
            }
        },
    }
    let kind = match &e { LedgerEntry::Transition(_) => "transition", LedgerEntry::Control(_) => "control" };
    tx.execute("INSERT INTO journal (seq, prev, exec, kind, body) VALUES (?1, ?2, ?3, ?4, ?5)",
        params![seq, &i.prev[..], &i.head[..], kind, &i.entry]).map_err(st)?;
    Ok(true)
}

fn restrict(p: &Path) {
    use std::os::unix::fs::PermissionsExt;
    let _ = std::fs::set_permissions(p, std::fs::Permissions::from_mode(0o600));
}
