//! Cathedral Anchor: independently keyed, monotonic checkpoint custody (CAT-I12).
//! In MVP-001 it is a separate SQLite file with its own signing key. It refuses any checkpoint whose
//! sequence number does not advance, so the protected CORE cannot roll the anchor back.
//! Production custody (separate host/operator) is out of scope for MVP-001.
use cathedral_types::*;
use rusqlite::{params, Connection, OptionalExtension, TransactionBehavior};
use std::path::Path;

pub trait Anchor: Send {
    fn latest(&self) -> Result<Option<SignedCheckpoint>, String>;
    fn advance(&self, seq: u64, head: &H32) -> Result<SignedCheckpoint, String>;
    /// Ok only if the anchor can record a checkpoint now. `latest`, and `advance` to a checkpoint it already holds, can both
    /// succeed on an anchor whose disk is full or whose file was moved, so this must make a real, durable write.
    fn ready(&self) -> Result<(), String>;
    fn public(&self) -> H32;
}

pub struct LocalAnchor { conn: std::sync::Mutex<Connection>, secret: [u8; 32] }

impl LocalAnchor {
    pub fn open(path: &Path, secret: [u8; 32]) -> Result<Self, String> {
        let conn = Connection::open(path).map_err(|e| e.to_string())?;
        conn.busy_timeout(std::time::Duration::from_secs(10)).map_err(|e| e.to_string())?;
        conn.execute_batch("CREATE TABLE IF NOT EXISTS checkpoint (seq INTEGER PRIMARY KEY, head BLOB NOT NULL, sig BLOB NOT NULL);
                            CREATE TABLE IF NOT EXISTS ready (id INTEGER PRIMARY KEY CHECK (id = 1), n INTEGER NOT NULL);")
            .map_err(|e| e.to_string())?;
        Ok(LocalAnchor { conn: std::sync::Mutex::new(conn), secret })
    }
}

fn row_to_cp(seq: i64, head: Vec<u8>, sig: Vec<u8>, anchor_pub: H32) -> Result<SignedCheckpoint, String> {
    Ok(SignedCheckpoint { seq: seq as u64, head: head.try_into().map_err(|_| "bad head")?, anchor_pub,
                          sig: sig.try_into().map_err(|_| "bad sig")? })
}

impl Anchor for LocalAnchor {
    fn public(&self) -> H32 { public_key(&self.secret) }
    fn latest(&self) -> Result<Option<SignedCheckpoint>, String> {
        let c = self.conn.lock().unwrap();
        let r: Option<(i64, Vec<u8>, Vec<u8>)> = c.query_row("SELECT seq, head, sig FROM checkpoint ORDER BY seq DESC LIMIT 1", [],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?))).optional().map_err(|e| e.to_string())?;
        r.map(|(s, h, g)| row_to_cp(s, h, g, self.public())).transpose()
    }
    fn advance(&self, seq: u64, head: &H32) -> Result<SignedCheckpoint, String> {
        let mut c = self.conn.lock().unwrap();
        let tx = c.transaction_with_behavior(TransactionBehavior::Immediate).map_err(|e| e.to_string())?;
        let pubk = self.public();
        // Idempotent for an IDENTICAL checkpoint: concurrent re-anchoring of the same (seq, head) must not fail
        // (found by acceptance test A14: an opener racing a committer). A different head at an existing seq is a fork.
        let existing: Option<(Vec<u8>, Vec<u8>)> = tx.query_row("SELECT head, sig FROM checkpoint WHERE seq = ?1", [seq as i64],
            |r| Ok((r.get(0)?, r.get(1)?))).optional().map_err(|e| e.to_string())?;
        if let Some((h, s)) = existing {
            if h.as_slice() == &head[..] { return row_to_cp(seq as i64, h, s, pubk); }
            return Err(format!("anchor refuses fork: seq {seq} already anchored with a different head"));
        }
        let last: Option<i64> = tx.query_row("SELECT MAX(seq) FROM checkpoint", [], |r| r.get(0)).map_err(|e| e.to_string())?;
        if let Some(l) = last { if seq as i64 <= l { return Err(format!("anchor is monotonic: seq {seq} <= {l}")); } }
        let sig = sign(&self.secret, &checkpoint_message(seq, head, &pubk));
        tx.execute("INSERT INTO checkpoint (seq, head, sig) VALUES (?1, ?2, ?3)", params![seq as i64, &head[..], &sig[..]]).map_err(|e| e.to_string())?;
        tx.commit().map_err(|e| e.to_string())?;
        Ok(SignedCheckpoint { seq, head: *head, anchor_pub: pubk, sig })
    }
    fn ready(&self) -> Result<(), String> {
        let mut c = self.conn.lock().unwrap();
        let tx = c.transaction_with_behavior(TransactionBehavior::Immediate).map_err(|e| e.to_string())?;
        tx.execute("INSERT INTO ready (id, n) VALUES (1, 1) ON CONFLICT(id) DO UPDATE SET n = n + 1", []).map_err(|e| e.to_string())?;
        tx.commit().map_err(|e| e.to_string())
    }
}

/// An anchor that cannot be reached: used to show that a missing anchor BLOCKS rather than silently passes.
pub struct UnreachableAnchor(pub H32);
impl Anchor for UnreachableAnchor {
    fn public(&self) -> H32 { self.0 }
    fn latest(&self) -> Result<Option<SignedCheckpoint>, String> { Err("anchor unreachable".into()) }
    fn advance(&self, _: u64, _: &H32) -> Result<SignedCheckpoint, String> { Err("anchor unreachable".into()) }
    fn ready(&self) -> Result<(), String> { Err("anchor unreachable".into()) }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn tmp() -> std::path::PathBuf { std::env::temp_dir().join(format!("anchor-ut-{}.db", hex32(&new_id16()))) }
    fn hex32(b: &[u8]) -> String { b.iter().map(|x| format!("{x:02x}")).collect() }
    #[test]
    fn monotonic_refuses_lower_unseen_seq() {   // kills C18
        let a = LocalAnchor::open(&tmp(), new_secret()).unwrap();
        a.advance(5, &[1u8; 32]).unwrap();
        assert!(a.advance(3, &[2u8; 32]).is_err(), "a lower, never-anchored seq must be refused");
        assert!(a.advance(5, &[9u8; 32]).is_err(), "a different head at an anchored seq is a fork");
        assert_eq!(a.advance(5, &[1u8; 32]).unwrap().seq, 5, "identical re-anchor is idempotent");
        assert!(a.advance(6, &[3u8; 32]).is_ok());
    }
    #[test]
    fn checkpoints_verify_only_under_the_anchor_key() {
        let a = LocalAnchor::open(&tmp(), new_secret()).unwrap();
        let cp = a.advance(1, &[4u8; 32]).unwrap();
        assert!(cp.valid_for(&a.public()));
        assert!(!cp.valid_for(&public_key(&new_secret())));
        let mut t = cp.clone(); t.head[0] ^= 1; assert!(!t.valid_for(&a.public()));
    }
    #[test]
    fn ready_notices_a_moved_file_that_reads_and_repeated_advances_miss() {
        let (p, away) = (tmp(), tmp()); let a = LocalAnchor::open(&p, new_secret()).unwrap();
        let cp = a.advance(1, &[4u8; 32]).unwrap(); a.ready().unwrap();
        std::fs::rename(&p, &away).unwrap();
        assert_eq!(a.latest().unwrap().as_ref(), Some(&cp)); assert_eq!(a.advance(1, &[4u8; 32]).unwrap(), cp);
        assert!(a.ready().is_err()); assert!(a.advance(2, &[5u8; 32]).is_err());
        std::fs::rename(&away, &p).unwrap(); a.ready().unwrap();
        assert_eq!(a.latest().unwrap(), Some(cp), "being ready records no checkpoint");
    }
}
