//! `cathedral` — core-owner service and tools (MVP-002 candidate). Requests carry a proposal+grant or a signed control.
//!   cathedral serve     --config=FILE [--max-requests=N]   core owner: Unix socket, SO_PEERCRED allowlist
//!   cathedral submit    --socket=PATH --request=FILE        client: exit 0 committed, 3 refused, 4 transport refused
//!   cathedral apply-one --config=FILE --request=FILE        direct apply as the core owner (crash-test harness)
//!   cathedral export    --config=FILE --out=FILE            write the reproduction package
//!   cathedral witness-serve --store=DB --secret-file=F --socket=S --allow-uids=U[,U] [--max-requests=N]
//!   cathedral custody   --config=FILE                       print local / anchored / witnessed positions
//!   cathedral try-read  --path=FILE                         exit 0 readable, 13 permission denied, 2 other error
//! The server always uses its own clock; a client cannot supply `now`.
use cathedral_anchor::LocalAnchor;
use cathedral_core::{Config, Core};
use cathedral_types::*;
use serde::{Deserialize, Serialize};
use std::io::{Read, Write};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::PathBuf;

#[derive(Deserialize)]
struct FileConfig { db: PathBuf, issuer_pub: String, runtime_secret_file: PathBuf, anchor_db: PathBuf, anchor_secret_file: PathBuf,
                    governor_pub: String, veto_pub: String, genesis_policy_file: PathBuf,
                    socket: Option<PathBuf>, allow_uids: Option<Vec<u32>>,
                    /// Optional external witness (C-CUSTODY-001): pinned key + socket of a separate witness process.
                    witness_pub: Option<String>, witness_socket: Option<PathBuf> }

/// Either a proposal (with its grant) or a signed control. Unknown fields are refused.
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Request { pub proposal: Option<Proposal>, pub grant: Option<SignedGrant>, pub control: Option<SignedControl> }

fn arg(name: &str) -> Option<String> {
    std::env::args().find_map(|a| a.strip_prefix(&format!("--{name}=")).map(|s| s.to_string()))
}
fn need(name: &str) -> String { arg(name).unwrap_or_else(|| { eprintln!("missing --{name}="); std::process::exit(64) }) }
fn h32(s: &str) -> H32 { hex::decode(s).expect("hex key").try_into().expect("32-byte key") }
fn read_secret(p: &PathBuf) -> [u8; 32] {
    let s = std::fs::read_to_string(p).expect("secret file"); hex::decode(s.trim()).expect("hex").try_into().expect("32 bytes")
}
fn now() -> u64 { std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs() }

fn open_core(cfg_path: &str) -> (Core, FileConfig) {
    let fc: FileConfig = serde_json::from_str(&std::fs::read_to_string(cfg_path).expect("config")).expect("config json");
    let anchor_secret = read_secret(&fc.anchor_secret_file);
    let anchor = LocalAnchor::open(&fc.anchor_db, anchor_secret).expect("anchor");
    let genesis_policy: SignedControl = serde_json::from_str(&std::fs::read_to_string(&fc.genesis_policy_file).expect("genesis policy")).expect("genesis json");
    let cfg = Config { db: fc.db.clone(), issuer_pub: h32(&fc.issuer_pub), runtime_secret: read_secret(&fc.runtime_secret_file),
                       anchor_pub: public_key(&anchor_secret), governor_pub: h32(&fc.governor_pub), veto_pub: h32(&fc.veto_pub), genesis_policy,
                       witness_pub: fc.witness_pub.as_deref().map(h32) };
    let opened = match (&cfg.witness_pub, &fc.witness_socket) {
        (Some(k), Some(sock)) => { let w = cathedral_witness::net::SocketWitness { sock: sock.clone(), pinned: *k }; Core::open_witnessed(cfg, Box::new(anchor), Box::new(w)) }
        (None, None) => Core::open(cfg, Box::new(anchor)),
        _ => { println!("{}", serde_json::json!({"open_refused": "witness_pub and witness_socket must be given together"})); std::process::exit(5) }
    };
    match opened {
        Ok(c) => (c, fc),
        Err(e) => { println!("{}", serde_json::json!({"open_refused": e.to_string()})); std::process::exit(5) }
    }
}

fn respond(core: &mut Core, req: &Request) -> serde_json::Value {
    match (&req.proposal, &req.control) {
        (Some(p), None) => match core.submit_with_clock(p, req.grant.as_ref(), &now) {
            Ok(r) => serde_json::json!({"committed": r}),
            Err(e) => serde_json::json!({"refused": e.to_string()}),
        },
        (None, Some(c)) if req.grant.is_none() => match core.control(c, now()) {
            Ok(e) => serde_json::json!({"committed": e}),
            Err(e) => serde_json::json!({"refused": e.to_string()}),
        },
        _ => serde_json::json!({"refused": "request must carry exactly one of proposal or control"}),
    }
}

fn peer_uid(s: &UnixStream) -> Option<u32> {
    use std::os::unix::io::AsRawFd;
    let mut cred = libc::ucred { pid: 0, uid: 0, gid: 0 };
    let mut len = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
    let rc = unsafe { libc::getsockopt(s.as_raw_fd(), libc::SOL_SOCKET, libc::SO_PEERCRED, &mut cred as *mut _ as *mut libc::c_void, &mut len) };
    if rc == 0 { Some(cred.uid) } else { None }
}

fn send(s: &mut UnixStream, v: &serde_json::Value) {
    let b = serde_json::to_vec(v).unwrap(); let _ = s.write_all(&(b.len() as u32).to_be_bytes()); let _ = s.write_all(&b);
}
fn recv(s: &mut UnixStream, max: usize) -> Option<Vec<u8>> {
    let mut l = [0u8; 4]; s.read_exact(&mut l).ok()?; let n = u32::from_be_bytes(l) as usize;
    if n > max { return None; }
    let mut b = vec![0u8; n]; s.read_exact(&mut b).ok()?; Some(b)
}

/// How long a client has to deliver its whole request, and to take its reply. A client that is slower is cut off.
const CLIENT_DEADLINE: std::time::Duration = std::time::Duration::from_secs(2);
/// Connections read at once; beyond this a new connection is refused at once instead of queued.
const MAX_CONNECTIONS: usize = 128;
/// Work requests waiting for the core; beyond this work is refused as busy. Stop orders have their own, larger lane.
const MAX_QUEUED_WORK: usize = 64;
const MAX_QUEUED_STOPS: usize = 1024;

/// Read one length-prefixed frame, all of it before `deadline`. The per-read timeout alone is not enough: a client that sends one
/// byte every few seconds never trips it (P0.1: that held a veto up for 20 s behind three connections).
fn recv_by(s: &mut UnixStream, max: usize, deadline: std::time::Instant) -> Option<Vec<u8>> {
    fn fill(s: &mut UnixStream, buf: &mut [u8], deadline: std::time::Instant) -> Option<()> {
        let mut got = 0;
        while got < buf.len() {
            let left = deadline.checked_duration_since(std::time::Instant::now()).filter(|d| !d.is_zero())?;
            s.set_read_timeout(Some(left)).ok()?;
            match s.read(&mut buf[got..]) { Ok(0) => return None, Ok(n) => got += n,
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}, Err(_) => return None }
        }
        Some(())
    }
    let mut l = [0u8; 4]; fill(s, &mut l, deadline)?; let n = u32::from_be_bytes(l) as usize;
    if n > max { return None; }
    let mut b = vec![0u8; n]; fill(s, &mut b, deadline)?; Some(b)
}

struct Job { req: Request, reply: std::sync::mpsc::SyncSender<serde_json::Value> }
#[derive(Default)]
struct Lanes { stops: std::collections::VecDeque<Job>, work: std::collections::VecDeque<Job> }
struct Queue { lanes: std::sync::Mutex<Lanes>, ready: std::sync::Condvar }

/// A stop order (engaging the veto, or revoking a grant) correctly signed by the key that holds that role. Checked before queueing,
/// so a forged "stop" cannot use the priority lane; the core checks it again.
fn is_stop(req: &Request, veto_pub: &H32, issuer_pub: &H32) -> bool {
    match (&req.proposal, &req.control, &req.grant) {
        (None, Some(c), None) => match &c.body {
            ControlBody::Veto { engaged: true, .. } => c.signer == *veto_pub && c.signature_valid(),
            ControlBody::Revoke { .. } => c.signer == *issuer_pub && c.signature_valid(),
            _ => false,
        },
        _ => false,
    }
}

/// One connection: read the request by the deadline, queue it, wait for the core's answer, send it with a write timeout.
/// The core never touches a socket, so no client can stall it.
fn handle(mut s: UnixStream, q: &Queue, veto_pub: H32, issuer_pub: H32) {
    let deadline = std::time::Instant::now() + CLIENT_DEADLINE;
    let resp = match recv_by(&mut s, 1 << 20, deadline).and_then(|b| serde_json::from_slice::<Request>(&b).ok()) {
        None => serde_json::json!({"refused": "malformed request"}),
        Some(req) => {
            let stop = is_stop(&req, &veto_pub, &issuer_pub);
            let (tx, rx) = std::sync::mpsc::sync_channel(1);
            let queued = {
                let mut l = q.lanes.lock().unwrap();
                let (lane, cap) = if stop { (&mut l.stops, MAX_QUEUED_STOPS) } else { (&mut l.work, MAX_QUEUED_WORK) };
                if lane.len() < cap { lane.push_back(Job { req, reply: tx }); true } else { false }
            };
            if queued { q.ready.notify_one(); rx.recv().unwrap_or_else(|_| serde_json::json!({"refused": "service stopped"})) }
            else { serde_json::json!({"refused": "busy"}) }
        }
    };
    let _ = s.set_write_timeout(Some(CLIENT_DEADLINE));
    send(&mut s, &resp);
}

fn serve() {
    use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
    use std::sync::Arc;
    let (mut core, fc) = open_core(&need("config"));
    let sock = fc.socket.clone().expect("socket in config");
    let allow: Vec<u32> = fc.allow_uids.clone().unwrap_or_default();
    let max: Option<u64> = arg("max-requests").map(|s| s.parse().unwrap());
    let (veto_pub, issuer_pub) = (h32(&fc.veto_pub), h32(&fc.issuer_pub));
    let _ = std::fs::remove_file(&sock);
    let l = UnixListener::bind(&sock).expect("bind");
    { use std::os::unix::fs::PermissionsExt; std::fs::set_permissions(&sock, std::fs::Permissions::from_mode(0o777)).unwrap(); }
    let q = Arc::new(Queue { lanes: std::sync::Mutex::new(Lanes::default()), ready: std::sync::Condvar::new() });
    let served = Arc::new(AtomicU64::new(0));
    let open = Arc::new(AtomicUsize::new(0));
    {
        let (q, served, open) = (q.clone(), served.clone(), open.clone());
        std::thread::spawn(move || for conn in l.incoming() {
            let Ok(mut s) = conn else { continue };
            let done = |served: &AtomicU64, q: &Queue| { served.fetch_add(1, Ordering::SeqCst); q.ready.notify_all(); };
            match peer_uid(&s) {
                Some(u) if allow.contains(&u) => {
                    if open.fetch_add(1, Ordering::SeqCst) >= MAX_CONNECTIONS {
                        open.fetch_sub(1, Ordering::SeqCst);
                        let _ = s.set_write_timeout(Some(CLIENT_DEADLINE));
                        send(&mut s, &serde_json::json!({"refused": "busy"})); done(&served, &q); continue;
                    }
                    let (q, served, open) = (q.clone(), served.clone(), open.clone());
                    std::thread::spawn(move || { handle(s, &q, veto_pub, issuer_pub); open.fetch_sub(1, Ordering::SeqCst); done(&served, &q); });
                }
                u => { let _ = s.set_write_timeout(Some(CLIENT_DEADLINE));
                       send(&mut s, &serde_json::json!({"transport_refused": format!("peer uid {u:?} not authorized")})); done(&served, &q); }
            }
        });
    }
    println!("READY"); std::io::stdout().flush().unwrap();
    // The core's own loop: stop orders first, then work in arrival order.
    loop {
        let job = {
            let mut lanes = q.lanes.lock().unwrap();
            loop {
                if let Some(j) = lanes.stops.pop_front().or_else(|| lanes.work.pop_front()) { break Some(j); }
                if max.is_some_and(|m| served.load(Ordering::SeqCst) >= m) { break None; }
                lanes = q.ready.wait_timeout(lanes, std::time::Duration::from_millis(200)).unwrap().0;
            }
        };
        let Some(job) = job else { return };
        let _ = job.reply.send(respond(&mut core, &job.req));
    }
}

fn submit() {
    let mut s = match UnixStream::connect(need("socket")) { Ok(s) => s, Err(e) => { eprintln!("connect: {e}"); std::process::exit(4) } };
    let body = std::fs::read(need("request")).expect("request");
    let _ = s.write_all(&(body.len() as u32).to_be_bytes()); let _ = s.write_all(&body);
    let resp = recv(&mut s, 1 << 22).expect("response");
    let v: serde_json::Value = serde_json::from_slice(&resp).unwrap();
    println!("{v}");
    std::process::exit(if v.get("committed").is_some() { 0 } else if v.get("transport_refused").is_some() { 4 } else { 3 });
}

fn main() {
    match std::env::args().nth(1).as_deref() {
        Some("serve") => serve(),
        Some("submit") => submit(),
        Some("apply-one") => {
            let (mut core, _) = open_core(&need("config"));
            let req: Request = serde_json::from_str(&std::fs::read_to_string(need("request")).unwrap()).unwrap();
            let v = respond(&mut core, &req); println!("{v}");
            std::process::exit(if v.get("committed").is_some() { 0 } else { 3 });
        }
        Some("export") => {
            let (core, _) = open_core(&need("config"));
            std::fs::write(need("out"), serde_json::to_vec_pretty(&core.export().unwrap()).unwrap()).unwrap();
        }
        Some("witness-serve") => {
            // the witness process: its own store and key, ideally under its own uid / host / operator
            let w = cathedral_witness::LocalWitness::open(std::path::Path::new(&need("store")), read_secret(&PathBuf::from(need("secret-file")))).expect("witness store");
            let allow: Vec<u32> = need("allow-uids").split(',').map(|u| u.parse().unwrap()).collect();
            let max: Option<u64> = arg("max-requests").map(|s| s.parse().unwrap());
            cathedral_witness::net::serve(&w, std::path::Path::new(&need("socket")), &allow, max, || { println!("READY"); std::io::stdout().flush().unwrap(); });
        }
        Some("custody") => {
            let (core, _) = open_core(&need("config"));
            let c = core.custody().unwrap();
            println!("{}", serde_json::json!({"local_seq": c.local_seq, "anchored_seq": c.anchored_seq, "witnessed_seq": c.witnessed_seq}));
        }
        Some("try-read") => match std::fs::read(need("path")) {
            Ok(_) => std::process::exit(0),
            Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => std::process::exit(13),
            Err(e) => { eprintln!("{e}"); std::process::exit(2) }
        },
        _ => { eprintln!("usage: cathedral serve|submit|apply-one|export|try-read ..."); std::process::exit(64) }
    }
}
