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
        (Some(p), None) => match core.submit(p, req.grant.as_ref(), now()) {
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

fn serve() {
    let (mut core, fc) = open_core(&need("config"));
    let sock = fc.socket.clone().expect("socket in config");
    let allow: Vec<u32> = fc.allow_uids.clone().unwrap_or_default();
    let max: Option<u64> = arg("max-requests").map(|s| s.parse().unwrap());
    let _ = std::fs::remove_file(&sock);
    let l = UnixListener::bind(&sock).expect("bind");
    { use std::os::unix::fs::PermissionsExt; std::fs::set_permissions(&sock, std::fs::Permissions::from_mode(0o777)).unwrap(); }
    println!("READY"); std::io::stdout().flush().unwrap();
    let mut served = 0u64;
    for conn in l.incoming() {
        let Ok(mut s) = conn else { continue };
        let _ = s.set_read_timeout(Some(std::time::Duration::from_secs(5)));
        match peer_uid(&s) {
            Some(u) if allow.contains(&u) => {
                let resp = match recv(&mut s, 1 << 20).and_then(|b| serde_json::from_slice::<Request>(&b).ok()) {
                    Some(req) => respond(&mut core, &req),
                    None => serde_json::json!({"refused": "malformed request"}),
                };
                send(&mut s, &resp);
            }
            u => send(&mut s, &serde_json::json!({"transport_refused": format!("peer uid {u:?} not authorized")})),
        }
        served += 1;
        if max.is_some_and(|m| served >= m) { break; }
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
