//! Cathedral WITNESS — an external, append-only, fork-refusing checkpoint custodian (C-CUSTODY-001 candidate).
//!
//! The core discloses `(seq, prev, head)` per ledger position. The witness accepts only an append-only extension of
//! what it has already recorded: an identical resubmission is idempotent (an interrupted acknowledgement can be
//! retried), a different head at a recorded position is a **fork** and is refused and kept as conflict evidence,
//! and it never signs two heads for one position. It signs `(seq, head)` with its own key.
//!
//! **What this does and does not establish.** The protocol detects rollback and history replacement by anyone who
//! controls the core and its local anchor but NOT the witness. Whether the witness is actually outside that control
//! is an administrative fact (separate operator, host, credentials), not something code can establish. In this
//! campaign the witness runs on the same host as root-owned tests, so independent custody is **not** demonstrated.
use cathedral_types::*;
use rusqlite::{params, Connection, OptionalExtension, TransactionBehavior};
use std::path::Path;
use std::sync::Mutex;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WitnessRefusal {
    /// A different head was presented for a position the witness has already recorded.
    Fork { seq: u64 },
    /// The submission does not start at or before the witness's next position.
    Gap { expected: u64, got: u64 },
    /// A link's `prev` does not equal the head before it.
    BrokenLink { seq: u64 },
    Unavailable(String),
}

pub trait Witness: Send {
    fn public(&self) -> H32;
    fn latest(&self) -> Result<Option<WitnessCheckpoint>, String>;
    fn witness(&self, links: &[LinkRecord]) -> Result<WitnessCheckpoint, WitnessRefusal>;
}

/// The append-only decision, separated from storage so it can be checked by Kani.
/// `stored(seq)` returns the recorded (prev, head) at `seq`; `last` is the highest recorded seq (0 = none).
/// Returns the links to append, in order.
pub fn decide<'a, F: Fn(u64) -> Option<(H32, H32)>>(stored: F, last: u64, links: &'a [LinkRecord]) -> Result<Vec<&'a LinkRecord>, WitnessRefusal> {
    decide_from(genesis(), stored, last, links)
}
/// `decide` with the genesis head as a parameter (keeps the decision free of BLAKE3 for bounded model checking).
pub fn decide_from<'a, F: Fn(u64) -> Option<(H32, H32)>>(genesis_head: H32, stored: F, last: u64, links: &'a [LinkRecord]) -> Result<Vec<&'a LinkRecord>, WitnessRefusal> {
    let triples: Vec<(u64, H32, H32)> = links.iter().map(|l| (l.seq, l.prev, l.head)).collect();
    decide_generic(genesis_head, stored, last, &triples).map(|idx| idx.into_iter().map(|i| &links[i]).collect())
}

/// The append-only decision itself, generic over the head type so Kani can check THIS function with small heads
/// (production instantiates it with H32 through `decide_from`). Returns the indices of the links to append.
pub fn decide_generic<H: Copy + Eq, F: Fn(u64) -> Option<(H, H)>>(genesis_head: H, stored: F, last: u64, links: &[(u64, H, H)]) -> Result<Vec<usize>, WitnessRefusal> {
    let mut cursor = last;
    let mut cursor_head = if last == 0 { genesis_head } else { stored(last).map(|(_, h)| h).ok_or(WitnessRefusal::Unavailable("store corrupt".into()))? };
    let mut out = Vec::new();
    for (i, &(seq, prev, head)) in links.iter().enumerate() {
        if seq == 0 { return Err(WitnessRefusal::Gap { expected: cursor + 1, got: 0 }); }
        if seq <= cursor {
            match stored(seq) {
                Some((p, h)) if p == prev && h == head => continue,
                _ => return Err(WitnessRefusal::Fork { seq }),
            }
        }
        if seq != cursor + 1 { return Err(WitnessRefusal::Gap { expected: cursor + 1, got: seq }); }
        if prev != cursor_head { return Err(WitnessRefusal::BrokenLink { seq }); }
        out.push(i);
        cursor = seq; cursor_head = head;
    }
    Ok(out)
}

pub struct LocalWitness { conn: Mutex<Connection>, secret: [u8; 32] }

impl LocalWitness {
    pub fn open(path: &Path, secret: [u8; 32]) -> Result<Self, String> {
        let new = !path.exists();
        let conn = Connection::open(path).map_err(|e| e.to_string())?;
        if new { use std::os::unix::fs::PermissionsExt; let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)); }
        conn.busy_timeout(std::time::Duration::from_secs(30)).map_err(|e| e.to_string())?;
        conn.execute_batch("PRAGMA journal_mode=DELETE; PRAGMA synchronous=FULL;
            CREATE TABLE IF NOT EXISTS witnessed (seq INTEGER PRIMARY KEY, prev BLOB NOT NULL, head BLOB NOT NULL);
            CREATE TABLE IF NOT EXISTS conflicts (n INTEGER PRIMARY KEY AUTOINCREMENT, seq INTEGER NOT NULL, presented TEXT NOT NULL, reason TEXT NOT NULL);")
            .map_err(|e| e.to_string())?;
        Ok(LocalWitness { conn: Mutex::new(conn), secret })
    }
    fn sign(&self, seq: u64, head: H32) -> WitnessCheckpoint {
        let pubk = public_key(&self.secret);
        WitnessCheckpoint { seq, head, witness_pub: pubk, sig: sign(&self.secret, &witness_message(seq, &head, &pubk)) }
    }
    /// Recorded conflict evidence (presented forks and broken submissions), oldest first.
    pub fn conflicts(&self) -> Vec<(u64, String)> {
        let c = self.conn.lock().unwrap();
        let mut q = c.prepare("SELECT seq, reason FROM conflicts ORDER BY n").unwrap();
        q.query_map([], |r| Ok((r.get::<_, i64>(0)? as u64, r.get(1)?))).unwrap().map(|r| r.unwrap()).collect()
    }
}

fn h32(v: Vec<u8>) -> Option<H32> { v.try_into().ok() }

impl Witness for LocalWitness {
    fn public(&self) -> H32 { public_key(&self.secret) }
    fn latest(&self) -> Result<Option<WitnessCheckpoint>, String> {
        let c = self.conn.lock().map_err(|e| e.to_string())?;
        let r: Option<(i64, Vec<u8>)> = c.query_row("SELECT seq, head FROM witnessed ORDER BY seq DESC LIMIT 1", [], |r| Ok((r.get(0)?, r.get(1)?)))
            .optional().map_err(|e| e.to_string())?;
        Ok(r.and_then(|(s, h)| h32(h).map(|h| self.sign(s as u64, h))))
    }
    fn witness(&self, links: &[LinkRecord]) -> Result<WitnessCheckpoint, WitnessRefusal> {
        let un = |e: rusqlite::Error| WitnessRefusal::Unavailable(e.to_string());
        let mut c = self.conn.lock().map_err(|e| WitnessRefusal::Unavailable(e.to_string()))?;
        let tx = c.transaction_with_behavior(TransactionBehavior::Immediate).map_err(un)?;
        let last: i64 = tx.query_row("SELECT COALESCE(MAX(seq), 0) FROM witnessed", [], |r| r.get(0)).map_err(un)?;
        let stored = |s: u64| -> Option<(H32, H32)> {
            tx.query_row("SELECT prev, head FROM witnessed WHERE seq = ?1", [s as i64], |r| Ok((r.get::<_, Vec<u8>>(0)?, r.get::<_, Vec<u8>>(1)?)))
                .optional().ok().flatten().and_then(|(p, h)| Some((h32(p)?, h32(h)?)))
        };
        match decide(stored, last as u64, links) {
            Ok(add) => {
                for l in add {
                    tx.execute("INSERT INTO witnessed (seq, prev, head) VALUES (?1, ?2, ?3)", params![l.seq as i64, &l.prev[..], &l.head[..]]).map_err(un)?;
                }
                let (s, h): (i64, Vec<u8>) = tx.query_row("SELECT seq, head FROM witnessed ORDER BY seq DESC LIMIT 1", [], |r| Ok((r.get(0)?, r.get(1)?)))
                    .optional().map_err(un)?.unwrap_or((0, genesis().to_vec()));
                tx.commit().map_err(un)?;
                if std::env::var("CATHEDRAL_WITNESS_DROP_ACK").as_deref() == Ok("1") {
                    // fault injection: recorded durably, acknowledgement lost
                    return Err(WitnessRefusal::Unavailable("acknowledgement lost (fault injection)".into()));
                }
                Ok(self.sign(s as u64, h32(h).unwrap()))
            }
            Err(e) => {
                let seq = match &e { WitnessRefusal::Fork { seq } | WitnessRefusal::BrokenLink { seq } => *seq, WitnessRefusal::Gap { got, .. } => *got, _ => 0 };
                tx.execute("INSERT INTO conflicts (seq, presented, reason) VALUES (?1, ?2, ?3)",
                    params![seq as i64, serde_json::to_string(links).unwrap_or_default(), format!("{e:?}")]).map_err(un)?;
                tx.commit().map_err(un)?;
                Err(e)
            }
        }
    }
}

/// A witness the core cannot reach.
pub struct UnreachableWitness(pub H32);
impl Witness for UnreachableWitness {
    fn public(&self) -> H32 { self.0 }
    fn latest(&self) -> Result<Option<WitnessCheckpoint>, String> { Err("witness unreachable".into()) }
    fn witness(&self, _: &[LinkRecord]) -> Result<WitnessCheckpoint, WitnessRefusal> { Err(WitnessRefusal::Unavailable("witness unreachable".into())) }
}

// ---------------------------------------------------------------- socket transport (witness as a separate process)
pub mod net {
    use super::*;
    use std::io::{Read, Write};
    use std::os::unix::net::{UnixListener, UnixStream};

    #[derive(serde::Serialize, serde::Deserialize)]
    #[serde(tag = "op", rename_all = "snake_case")]
    pub enum Req { Latest, Witness { links: Vec<LinkRecord> } }

    fn send(s: &mut UnixStream, v: &serde_json::Value) -> std::io::Result<()> {
        let b = serde_json::to_vec(v)?; s.write_all(&(b.len() as u32).to_be_bytes())?; s.write_all(&b)
    }
    fn recv(s: &mut UnixStream, max: usize) -> Option<Vec<u8>> {
        let mut l = [0u8; 4]; s.read_exact(&mut l).ok()?; let n = u32::from_be_bytes(l) as usize;
        if n > max { return None; }
        let mut b = vec![0u8; n]; s.read_exact(&mut b).ok()?; Some(b)
    }
    fn peer_uid(s: &UnixStream) -> Option<u32> {
        use std::os::unix::io::AsRawFd;
        let mut cred = libc::ucred { pid: 0, uid: 0, gid: 0 };
        let mut len = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
        let rc = unsafe { libc::getsockopt(s.as_raw_fd(), libc::SOL_SOCKET, libc::SO_PEERCRED, &mut cred as *mut _ as *mut libc::c_void, &mut len) };
        if rc == 0 { Some(cred.uid) } else { None }
    }

    /// Serve `w` on `sock`, answering only peers whose uid is in `allow`. `max` bounds the number of connections.
    pub fn serve(w: &LocalWitness, sock: &Path, allow: &[u32], max: Option<u64>, ready: impl FnOnce()) {
        let _ = std::fs::remove_file(sock);
        let l = UnixListener::bind(sock).expect("bind witness socket");
        { use std::os::unix::fs::PermissionsExt; std::fs::set_permissions(sock, std::fs::Permissions::from_mode(0o777)).unwrap(); }
        ready();
        let mut n = 0u64;
        for conn in l.incoming() {
            let Ok(mut s) = conn else { continue };
            let _ = s.set_read_timeout(Some(std::time::Duration::from_secs(5)));
            let resp = match peer_uid(&s) {
                Some(u) if allow.contains(&u) => match recv(&mut s, 1 << 24).and_then(|b| serde_json::from_slice::<Req>(&b).ok()) {
                    Some(Req::Latest) => serde_json::json!({ "latest": w.latest() }),
                    Some(Req::Witness { links }) => match w.witness(&links) {
                        Ok(cp) => serde_json::json!({ "witnessed": cp }),
                        Err(WitnessRefusal::Unavailable(m)) if m.contains("fault injection") => { n += 1; if max.is_some_and(|m| n >= m) { break } continue; }
                        Err(e) => serde_json::json!({ "refused": format!("{e:?}") }),
                    },
                    None => serde_json::json!({ "refused": "malformed request" }),
                },
                u => serde_json::json!({ "transport_refused": format!("peer uid {u:?} not authorized") }),
            };
            let _ = send(&mut s, &resp);
            n += 1;
            if max.is_some_and(|m| n >= m) { break; }
        }
    }

    /// Client side, used by the core. The witness key is pinned by the caller; responses are checked against it.
    pub struct SocketWitness { pub sock: std::path::PathBuf, pub pinned: H32 }
    impl SocketWitness {
        fn call(&self, req: &Req) -> Result<serde_json::Value, String> {
            let mut s = UnixStream::connect(&self.sock).map_err(|e| format!("connect: {e}"))?;
            // P0.3/P0.1: a witness that accepts but never answers costs each caller at most this, once per attempt
            let _ = s.set_read_timeout(Some(std::time::Duration::from_secs(3)));
            let _ = s.set_write_timeout(Some(std::time::Duration::from_secs(3)));
            send(&mut s, &serde_json::to_value(req).unwrap()).map_err(|e| e.to_string())?;
            let b = recv(&mut s, 1 << 20).ok_or("no response (connection closed)")?;
            serde_json::from_slice(&b).map_err(|e| e.to_string())
        }
    }
    impl Witness for SocketWitness {
        fn public(&self) -> H32 { self.pinned }
        fn latest(&self) -> Result<Option<WitnessCheckpoint>, String> {
            let v = self.call(&Req::Latest)?;
            let r: Result<Option<WitnessCheckpoint>, String> = serde_json::from_value(v["latest"].clone()).map_err(|e| format!("bad response: {e} {v}"))?;
            r
        }
        fn witness(&self, links: &[LinkRecord]) -> Result<WitnessCheckpoint, WitnessRefusal> {
            let v = self.call(&Req::Witness { links: links.to_vec() }).map_err(WitnessRefusal::Unavailable)?;
            if let Some(cp) = v.get("witnessed") { return serde_json::from_value(cp.clone()).map_err(|e| WitnessRefusal::Unavailable(e.to_string())); }
            let msg = v.to_string();
            if msg.contains("Fork") { let seq = msg.split("seq: ").nth(1).and_then(|t| t.split(|c: char| !c.is_ascii_digit()).next()).and_then(|d| d.parse().ok()).unwrap_or(0); return Err(WitnessRefusal::Fork { seq }); }
            Err(WitnessRefusal::Unavailable(msg))
        }
    }
}

#[cfg(kani)]
mod proofs;

#[cfg(test)]
mod tests {
    use super::*;
    fn link(seq: u64, prev: H32, head: u8) -> LinkRecord { LinkRecord { seq, prev, head: [head; 32] } }
    fn tmp() -> std::path::PathBuf { std::env::temp_dir().join(format!("witness-unit-{}.db", hex_id())) }
    fn hex_id() -> String { new_id16().iter().map(|b| format!("{b:02x}")).collect() }
    #[test]
    fn append_idempotent_fork_gap_and_broken_link() {
        let w = LocalWitness::open(&tmp(), new_secret()).unwrap();
        let a = link(1, genesis(), 1); let b = link(2, [1; 32], 2);
        let cp = w.witness(&[a.clone(), b.clone()]).unwrap();
        assert_eq!((cp.seq, cp.head), (2, [2; 32])); assert!(cp.valid_for(&w.public()));
        assert_eq!(w.witness(&[a.clone(), b.clone()]).unwrap(), cp, "identical resubmission is idempotent (same signature)");
        assert_eq!(w.witness(&[link(2, [1; 32], 9)]).unwrap_err(), WitnessRefusal::Fork { seq: 2 });
        assert_eq!(w.witness(&[link(4, [2; 32], 4)]).unwrap_err(), WitnessRefusal::Gap { expected: 3, got: 4 });
        assert_eq!(w.witness(&[link(3, [7; 32], 3)]).unwrap_err(), WitnessRefusal::BrokenLink { seq: 3 });
        assert_eq!(w.latest().unwrap().unwrap(), cp, "refusals change nothing");
        assert_eq!(w.conflicts().len(), 3, "every refused submission is kept as conflict evidence");
        // mutation run 3: the conflict record names the position concerned (fork 2, gap at 4, broken link 3)
        assert_eq!(w.conflicts().iter().map(|c| c.0).collect::<Vec<_>>(), vec![2, 4, 3]);
        assert!(w.conflicts()[0].1.contains("Fork"));
    }
    #[test]
    fn zero_seq_gap_payload_and_store_mode() { // mutation run 3: decide_generic Gap payload; LocalWitness::open chmod
        let p = tmp(); let w = LocalWitness::open(&p, new_secret()).unwrap();
        assert_eq!(w.witness(&[link(0, genesis(), 1)]).unwrap_err(), WitnessRefusal::Gap { expected: 1, got: 0 });
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(std::fs::metadata(&p).unwrap().permissions().mode() & 0o777, 0o600, "witness store is owner-only");
    }
}
