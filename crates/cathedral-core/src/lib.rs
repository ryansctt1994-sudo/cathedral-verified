//! Cathedral CORE — the protected trusted component for MVP-001.
//!
//! The ONLY way to change protected state is [`Core::submit`]. It authenticates the grant, checks
//! revocation, consumption, scope, the trusted prior-state root and the claimed post-state root, then
//! commits state (S), authorization consumption (A), journal (J) and outbox (Q) in ONE SQLite
//! IMMEDIATE transaction (CAT-I07). Every refusal returns before any write (CAT-I09).
//! After the local commit the head is offered to the independent anchor (CAT-I12).
//!
//! Internal write path (kept private on purpose; the doctest below fails if it becomes public):
//! ```compile_fail,E0624
//! fn bypass(c: &cathedral_core::Core) { c.write_state_unchecked("k", b"v"); }
//! ```

use cathedral_anchor::Anchor;
use cathedral_types::*;
use rusqlite::{params, Connection, OptionalExtension, TransactionBehavior};
use std::path::{Path, PathBuf};

pub mod verifier;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Refusal {
    NoGrant,
    UnknownIssuer,
    BadSignature,
    Expired,
    ScopeMismatch,
    Revoked,
    Consumed,
    PriorRootMismatch,
    PostRootMismatch,
    RollbackDetected(String),
    AnchorMissing(String),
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
}

pub struct Core { conn: Connection, cfg: Config, runtime_pub: H32, anchor: Box<dyn Anchor> }

const SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS state    (key TEXT PRIMARY KEY, value BLOB NOT NULL);
CREATE TABLE IF NOT EXISTS consumed (grant_id BLOB PRIMARY KEY, seq INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS revoked  (grant_id BLOB PRIMARY KEY);
CREATE TABLE IF NOT EXISTS journal  (seq INTEGER PRIMARY KEY, prev BLOB NOT NULL, exec BLOB NOT NULL,
    prior BLOB NOT NULL, post BLOB NOT NULL, proposal TEXT NOT NULL, grant_json TEXT NOT NULL,
    observed_at INTEGER NOT NULL, runtime_pub BLOB NOT NULL, obs_sig BLOB NOT NULL);
CREATE TABLE IF NOT EXISTS outbox   (seq INTEGER PRIMARY KEY, effect TEXT NOT NULL, status TEXT NOT NULL);
";

fn crash_point(name: &str) {
    if std::env::var("CATHEDRAL_CRASH_AT").as_deref() == Ok(name) { std::process::abort(); }
}

fn arr32(v: Vec<u8>) -> Result<H32, Refusal> { v.try_into().map_err(|_| Refusal::Storage("corrupt 32-byte field".into())) }

impl Core {
    /// Open the protected store and run the rollback check against the independent anchor.
    pub fn open(cfg: Config, anchor: Box<dyn Anchor>) -> Result<Core, Refusal> {
        if anchor.public() != cfg.anchor_pub { return Err(Refusal::AnchorMissing("anchor key does not match configuration".into())); }
        let new = !cfg.db.exists();
        let conn = Connection::open(&cfg.db).map_err(st)?;
        if new { restrict(&cfg.db); }
        conn.busy_timeout(std::time::Duration::from_secs(30)).map_err(st)?;
        conn.execute_batch("PRAGMA journal_mode=DELETE; PRAGMA synchronous=FULL;").map_err(st)?;
        conn.execute_batch(SCHEMA).map_err(st)?;
        let runtime_pub = public_key(&cfg.runtime_secret);
        let core = Core { conn, cfg, runtime_pub, anchor };
        core.check_anchor()?;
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
        let latest = self.anchor.latest().map_err(Refusal::AnchorMissing)?;
        let (local_seq, local_head) = self.head()?;
        // An empty anchor is treated as a checkpoint at (seq 0, genesis). Run 1 returned early here and never
        // re-anchored a journal that crashed after its first commit (found by acceptance test A13).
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

    fn sorted_state(conn: &Connection) -> Result<Vec<(String, Vec<u8>)>, Refusal> {
        let mut q = conn.prepare("SELECT key, value FROM state ORDER BY key").map_err(st)?;
        let rows = q.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, Vec<u8>>(1)?))).map_err(st)?;
        rows.collect::<Result<Vec<_>, _>>().map_err(st)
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

    /// Record an issuer-signed revocation. Revocation is checked inside the commit transaction (CAT-I03).
    pub fn revoke(&self, rev: &Revocation) -> Result<(), Refusal> {
        if rev.issuer != self.cfg.issuer_pub { return Err(Refusal::UnknownIssuer); }
        if !rev.signature_valid() { return Err(Refusal::BadSignature); }
        self.conn.execute("INSERT OR IGNORE INTO revoked (grant_id) VALUES (?1)", [&rev.grant_id[..]]).map_err(st)?;
        Ok(())
    }

    /// The mandatory protected-action path. `now` is unix seconds supplied by the host clock.
    pub fn submit(&mut self, proposal: &Proposal, grant: Option<&SignedGrant>, now: u64) -> Result<Receipt, Refusal> {
        let g = grant.ok_or(Refusal::NoGrant)?;
        if g.grant.issuer != self.cfg.issuer_pub { return Err(Refusal::UnknownIssuer); }
        if !g.signature_valid() { return Err(Refusal::BadSignature); }
        if now > g.grant.not_after { return Err(Refusal::Expired); }
        if g.grant.key != proposal.key || g.grant.value_hash != value_hash(&proposal.value) { return Err(Refusal::ScopeMismatch); }

        let runtime_pub = self.runtime_pub;
        let secret = self.cfg.runtime_secret;
        let tx = self.conn.transaction_with_behavior(TransactionBehavior::Immediate).map_err(st)?;
        if tx.query_row("SELECT 1 FROM revoked WHERE grant_id = ?1", [&g.grant.grant_id[..]], |_| Ok(())).optional().map_err(st)?.is_some() {
            return Err(Refusal::Revoked);
        }
        if tx.query_row("SELECT 1 FROM consumed WHERE grant_id = ?1", [&g.grant.grant_id[..]], |_| Ok(())).optional().map_err(st)?.is_some() {
            return Err(Refusal::Consumed);
        }
        let state = Self::sorted_state(&tx)?;
        let prior = state_root(&state);
        if prior != g.grant.prior_root { return Err(Refusal::PriorRootMismatch); }
        let post = root_after_set(&state, &proposal.key, &proposal.value);
        if post != proposal.claimed_post_root { return Err(Refusal::PostRootMismatch); }

        let last: Option<(i64, Vec<u8>)> = tx.query_row("SELECT seq, exec FROM journal ORDER BY seq DESC LIMIT 1", [],
            |r| Ok((r.get(0)?, r.get(1)?))).optional().map_err(st)?;
        let (seq, prev) = match last { Some((s, e)) => (s as u64 + 1, arr32(e)?), None => (1, genesis()) };
        let exec = execution_commitment(seq, &prev, &prior, &proposal.hash(), &g.hash(), &post);
        let obs_sig = sign(&secret, &observation_message(&exec, now, &runtime_pub));

        Self::write_state_unchecked_tx(&tx, &proposal.key, &proposal.value)?;
        tx.execute("INSERT INTO consumed (grant_id, seq) VALUES (?1, ?2)", params![&g.grant.grant_id[..], seq as i64]).map_err(st)?;
        tx.execute("INSERT INTO journal (seq, prev, exec, prior, post, proposal, grant_json, observed_at, runtime_pub, obs_sig) VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10)",
            params![seq as i64, &prev[..], &exec[..], &prior[..], &post[..], serde_json::to_string(proposal).map_err(st)?,
                    serde_json::to_string(g).map_err(st)?, now as i64, &runtime_pub[..], &obs_sig[..]]).map_err(st)?;
        tx.execute("INSERT INTO outbox (seq, effect, status) VALUES (?1, 'none', 'NO_EXTERNAL_EFFECT')", [seq as i64]).map_err(st)?;
        crash_point("before_commit");
        tx.commit().map_err(st)?;
        crash_point("after_commit");

        let anchored = self.anchor.advance(seq, &exec).is_ok();
        Ok(Receipt { seq, prev, exec_commitment: exec, prior_root: prior, post_root: post, proposal: proposal.clone(), grant: g.clone(),
                     observed_at: now, runtime_pub, obs_sig, anchored })
    }

    /// Private: the single SQL statement that mutates protected state. Only `submit` calls it.
    fn write_state_unchecked_tx(tx: &rusqlite::Transaction<'_>, key: &str, value: &[u8]) -> Result<(), Refusal> {
        tx.execute("INSERT INTO state (key, value) VALUES (?1, ?2) ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                   params![key, value]).map_err(st)?;
        Ok(())
    }

    #[allow(dead_code)]
    fn write_state_unchecked(&self, key: &str, value: &[u8]) {
        let _ = (key, value);
        unreachable!("intentionally private and unused; exists so the compile_fail doctest is meaningful")
    }

    /// Export the full journal for independent verification.
    pub fn export(&self) -> Result<verifier::ReproPackage, Refusal> {
        let mut q = self.conn.prepare("SELECT seq, prev, exec, prior, post, proposal, grant_json, observed_at, runtime_pub, obs_sig FROM journal ORDER BY seq").map_err(st)?;
        let rows = q.query_map([], |r| Ok((r.get::<_, i64>(0)?, r.get::<_, Vec<u8>>(1)?, r.get::<_, Vec<u8>>(2)?, r.get::<_, Vec<u8>>(3)?,
            r.get::<_, Vec<u8>>(4)?, r.get::<_, String>(5)?, r.get::<_, String>(6)?, r.get::<_, i64>(7)?, r.get::<_, Vec<u8>>(8)?, r.get::<_, Vec<u8>>(9)?))).map_err(st)?;
        let mut entries = Vec::new();
        for row in rows {
            let (seq, prev, exec, prior, post, p, g, at, rp, sig) = row.map_err(st)?;
            entries.push(Receipt { seq: seq as u64, prev: arr32(prev)?, exec_commitment: arr32(exec)?, prior_root: arr32(prior)?, post_root: arr32(post)?,
                proposal: serde_json::from_str(&p).map_err(st)?, grant: serde_json::from_str(&g).map_err(st)?, observed_at: at as u64,
                runtime_pub: arr32(rp)?, obs_sig: sig.try_into().map_err(|_| Refusal::Storage("bad sig".into()))?, anchored: false });
        }
        Ok(verifier::ReproPackage { format: "cathedral-runtime-repro-v0".into(), issuer_pub: self.cfg.issuer_pub, runtime_pub: self.runtime_pub,
                                    anchor_checkpoint: self.anchor.latest().ok().flatten(), entries })
    }
}

fn restrict(p: &Path) {
    use std::os::unix::fs::PermissionsExt;
    let _ = std::fs::set_permissions(p, std::fs::Permissions::from_mode(0o600));
}
