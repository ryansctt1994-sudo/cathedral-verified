//! Stateful fuzzing of the protected core: fuzzer-chosen sequences of commits, grant replays, revocations (including of
//! a grant about to be used), out-of-order vetoes, policy installs, reopen, snapshot / rollback (core-only and
//! combined), and journal tampering, against a WITNESSED core. Invariants checked after every step:
//!   I1  an open store's export verifies (replay: no commit under veto, after revocation, under a stale epoch, or reused)
//!   I2  a grant that committed once never commits again
//!   I3  a commit attempted while the veto is engaged is refused with Vetoed
//!   I4  a core-only rollback to an older seq is never accepted on reopen
//!   I5  a combined core+anchor rollback below the witnessed seq is never accepted (C-CUSTODY-001 with witness)
//!   I6  a journal tamper is never accepted unless the exported package is unchanged
#![no_main]
use cathedral_core::Refusal;
use cathedral_fuzz::*;
use cathedral_types::*;
use libfuzzer_sys::fuzz_target;
use std::collections::HashSet;

fuzz_target!(|data: &[u8]| {
    if data.len() > 64 { return; }
    let fx = Fx::new();
    let mut core = Some(fx.open(true).expect("fresh open"));
    let mut used: Vec<(Proposal, SignedGrant)> = Vec::new();
    let mut committed: HashSet<[u8; 16]> = HashSet::new();
    let mut snaps: Vec<(Vec<u8>, Vec<u8>, u64)> = Vec::new();
    let mut veto_seq = 0u64; let mut veto_on = false;
    let keys = ["a", "b", "c/d"];
    let mut it = data.iter().copied();
    while let Some(op) = it.next() {
        let arg = it.next().unwrap_or(0);
        if core.is_none() { core = fx.open(true).ok(); if core.is_none() { return; } }
        let c = core.as_mut().unwrap();
        match op % 10 {
            0 | 1 => { // honest commit
                let (p, g) = fx.request(c, keys[(arg % 3) as usize], &[arg]);
                match c.submit(&p, Some(&g), now()) {
                    Ok(_) => { assert!(!veto_on, "I3: committed while vetoed"); assert!(committed.insert(g.grant.grant_id)); used.push((p, g)); }
                    Err(Refusal::Vetoed) => assert!(veto_on),
                    Err(e) => panic!("honest commit refused: {e:?}"),
                }
            }
            2 => if let Some((p, g)) = used.get(arg as usize % used.len().max(1)).cloned() { // replay a consumed grant
                assert!(c.submit(&p, Some(&g), now()).is_err(), "I2: consumed grant re-committed");
            },
            3 => { // revoke a fresh grant, then try to use it
                let (p, g) = fx.request(c, keys[(arg % 3) as usize], &[arg]);
                c.control(&fx.issuer.revoke(g.grant.grant_id), now()).unwrap();
                assert!(c.submit(&p, Some(&g), now()).is_err(), "revoked grant committed");
            }
            4 => { // veto control: valid next seq, or a replay / skip
                let s = if arg % 4 == 0 { veto_seq } else if arg % 4 == 1 { veto_seq + 2 } else { veto_seq + 1 };
                let on = arg % 2 == 0;
                match c.control(&SignedControl::new(&fx.veto, ControlBody::Veto { veto_seq: s, engaged: on }), now()) {
                    Ok(_) => { assert_eq!(s, veto_seq + 1); veto_seq = s; veto_on = on; }
                    Err(_) => assert_ne!(s, veto_seq + 1),
                }
            }
            5 => { // policy install (new epoch invalidates outstanding grants)
                let a = c.authority().unwrap();
                let pol = Policy { version: arg as u64, rules: vec![Rule { key_prefix: String::new(), max_value_len: 64 }] };
                c.control(&SignedControl::new(&fx.governor, ControlBody::InstallPolicy { epoch: a.epoch + 1, prev_policy_digest: a.policy_digest, policy: pol }), now()).unwrap();
            }
            6 => { core = None; core = Some(fx.open(true).expect("I1: honest store must reopen")); }
            7 => { let seq = c.custody().unwrap().local_seq; core = None;
                   snaps.push((std::fs::read(fx.dir.join("core.db")).unwrap(), std::fs::read(fx.dir.join("anchor.db")).unwrap(), seq)); }
            8 => if let Some((db, an, seq)) = snaps.get(arg as usize % snaps.len().max(1)).cloned() { // rollback attack
                let now_seq = c.custody().unwrap().local_seq; let wit = c.custody().unwrap().witnessed_seq.unwrap();
                core = None;
                let cur = (std::fs::read(fx.dir.join("core.db")).unwrap(), std::fs::read(fx.dir.join("anchor.db")).unwrap());
                std::fs::write(fx.dir.join("core.db"), &db).unwrap();
                let combined = arg % 2 == 1; if combined { std::fs::write(fx.dir.join("anchor.db"), &an).unwrap(); }
                let r = fx.open(true);
                if seq < now_seq && !combined { assert!(r.is_err(), "I4: core-only rollback accepted"); }
                if combined && seq < wit { assert!(r.is_err(), "I5: combined rollback below the witness accepted"); }
                drop(r);
                std::fs::write(fx.dir.join("core.db"), &cur.0).unwrap(); std::fs::write(fx.dir.join("anchor.db"), &cur.1).unwrap();
            },
            _ => { // tamper one byte of one journal body, as a malicious DB owner
                let before = c.export().unwrap(); core = None;
                let conn = rusqlite::Connection::open(fx.dir.join("core.db")).unwrap();
                let rows: Vec<(i64, String)> = { let mut q = conn.prepare("SELECT seq, body FROM journal ORDER BY seq").unwrap();
                    q.query_map([], |r| Ok((r.get(0)?, r.get(1)?))).unwrap().map(|r| r.unwrap()).collect() };
                if !rows.is_empty() {
                    let (seq, body) = rows[arg as usize % rows.len()].clone();
                    let mut b = body.clone().into_bytes(); let i = (arg as usize * 7919) % b.len(); b[i] ^= 1;
                    if let Ok(nb) = String::from_utf8(b) {
                        conn.execute("UPDATE journal SET body = ?1 WHERE seq = ?2", rusqlite::params![nb, seq]).unwrap();
                        drop(conn);
                        match fx.open(true) {
                            Ok(c2) => assert_eq!(c2.export().unwrap().entries, before.entries, "I6: tampered journal accepted (seq {seq}, byte {i})"),
                            Err(_) => { let conn = rusqlite::Connection::open(fx.dir.join("core.db")).unwrap();
                                        conn.execute("UPDATE journal SET body = ?1 WHERE seq = ?2", rusqlite::params![body, seq]).unwrap(); }
                        }
                    }
                }
            }
        }
        if let Some(c) = core.as_ref() { cathedral_core::verifier::verify(&c.export().unwrap(), &fx.keys(), None).expect("I1: export verifies"); }
    }
});

