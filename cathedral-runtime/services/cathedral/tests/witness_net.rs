//! MVP-002 qualification — witness transport tests written to adjudicate mutation run 3 survivors in
//! crates/cathedral-witness/src/lib.rs (net module). Runs the real `cathedral witness-serve` process.
use cathedral_types::*;
use cathedral_witness::{net::SocketWitness, Witness, WitnessRefusal};
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

const BIN: &str = env!("CARGO_BIN_EXE_cathedral");
struct KillOnDrop(std::process::Child);
impl Drop for KillOnDrop { fn drop(&mut self) { let _ = self.0.kill(); let _ = self.0.wait(); } }

fn dir() -> PathBuf {
    let d = std::env::temp_dir().join(format!("cathedral-wnet-{}", hex::encode(new_id16()))); std::fs::create_dir_all(&d).unwrap();
    use std::os::unix::fs::PermissionsExt; std::fs::set_permissions(&d, std::fs::Permissions::from_mode(0o755)).unwrap(); d
}
fn serve(d: &Path, secret: &[u8; 32], allow: &str, max: Option<u32>, drop_ack: bool) -> (KillOnDrop, PathBuf) {
    std::fs::write(d.join("w.key"), hex::encode(secret)).unwrap();
    let sock = d.join("w.sock");
    let mut c = Command::new(BIN);
    c.args(["witness-serve", &format!("--store={}", d.join("w.db").display()), &format!("--secret-file={}", d.join("w.key").display()),
            &format!("--socket={}", sock.display()), &format!("--allow-uids={allow}")]).stdout(Stdio::piped());
    if let Some(m) = max { c.arg(format!("--max-requests={m}")); }
    if drop_ack { c.env("CATHEDRAL_WITNESS_DROP_ACK", "1"); }
    let mut child = c.spawn().unwrap();
    { use std::io::BufRead; let mut l = String::new(); std::io::BufReader::new(child.stdout.as_mut().unwrap()).read_line(&mut l).unwrap(); assert_eq!(l.trim(), "READY"); }
    (KillOnDrop(child), sock)
}
/// Raw client in Python, optionally as another uid: sends one length-prefixed frame of `body` (padded to `size` bytes).
fn raw(sock: &Path, body: &str, size: usize, uid: Option<u32>) -> String {
    // the send may fail with EPIPE/ECONNRESET when the server (correctly) refuses an oversized frame without reading it;
    // the response is read regardless. Runs in the socket's directory so another uid has an accessible cwd.
    let code = "import socket,struct,sys\n\
s=socket.socket(socket.AF_UNIX);s.connect(sys.argv[1]);b=sys.argv[2].encode();b=b+b' '*(int(sys.argv[3])-len(b))\n\
try:\n  s.sendall(struct.pack('>I',len(b))+b)\nexcept OSError: pass\n\
try:\n  h=s.recv(4,socket.MSG_WAITALL);n=struct.unpack('>I',h)[0];r=b''\n  while len(r)<n:\n    c=s.recv(n-len(r))\n    if not c: break\n    r+=c\n  print(r.decode())\n\
except Exception as e: print('NO_RESPONSE',type(e).__name__)";
    let mut c = Command::new("/usr/bin/python3"); c.args(["-I", "-c", code, sock.to_str().unwrap(), body, &size.to_string()]).current_dir(sock.parent().unwrap());
    if let Some(u) = uid { c.uid(u).gid(u); }
    let o = c.output().unwrap();
    format!("{}{}", String::from_utf8_lossy(&o.stdout).trim(), String::from_utf8_lossy(&o.stderr).trim())
}
fn link(seq: u64, prev: H32, head: u8) -> LinkRecord { LinkRecord { seq, prev, head: [head; 32] } }

#[test]
fn wn01_witness_refuses_peers_outside_its_allowlist() { // net::peer_uid -> Some(0), allow guard -> true
    assert_eq!(unsafe { libc::geteuid() }, 0, "needs root to run a client under another uid (no silent skip)");
    let d = dir(); let (_w, sock) = serve(&d, &new_secret(), "0", None, false);
    let r = raw(&sock, r#"{"op":"latest"}"#, 15, Some(65534));
    assert!(r.contains("transport_refused"), "an unprivileged peer must be refused by the witness: {r}");
    let r = raw(&sock, r#"{"op":"latest"}"#, 15, None);
    assert!(r.contains("latest"), "the allowed peer is served: {r}");
}

#[test]
fn wn02_witness_frame_limit_is_exactly_sixteen_mebibytes() { // net::recv > vs == / >=
    let d = dir(); let (_w, sock) = serve(&d, &new_secret(), "0", None, false);
    let r = raw(&sock, r#"{"op":"latest"}"#, 1 << 24, None);
    assert!(r.contains("latest"), "a 16 MiB request is read: {}", &r[..r.len().min(120)]);
    let r = raw(&sock, r#"{"op":"latest"}"#, (1 << 24) + 1, None);
    assert!(r.contains("malformed request"), "16 MiB + 1 is refused unread: {}", &r[..r.len().min(120)]);
}

#[test]
fn wn03_max_requests_is_honoured_on_normal_and_dropped_acknowledgements() { // net::serve n += 1, >= (both paths)
    let d = dir(); let secret = new_secret();
    // normal path: exits after exactly 2 connections
    let (mut w, sock) = serve(&d, &secret, "0", Some(2), false);
    let sw = SocketWitness { sock: sock.clone(), pinned: public_key(&secret) };
    sw.latest().unwrap(); sw.latest().unwrap();
    let t = std::time::Instant::now();
    loop { if w.0.try_wait().unwrap().is_some() { break; } assert!(t.elapsed().as_secs() < 10, "server must exit after --max-requests"); std::thread::sleep(std::time::Duration::from_millis(20)); }
    // fault-injection path: the dropped acknowledgement still counts, and the server keeps serving until the limit
    let d2 = dir(); let (mut w2, sock2) = serve(&d2, &secret, "0", Some(2), true);
    let sw2 = SocketWitness { sock: sock2.clone(), pinned: public_key(&secret) };
    assert!(matches!(sw2.witness(&[link(1, genesis(), 1)]), Err(WitnessRefusal::Unavailable(_))), "acknowledgement dropped");
    assert_eq!(sw2.latest().unwrap().unwrap().seq, 1, "the second request is still served; the dropped one was recorded");
    let t = std::time::Instant::now();
    loop { if w2.0.try_wait().unwrap().is_some() { break; } assert!(t.elapsed().as_secs() < 10, "server must exit after --max-requests"); std::thread::sleep(std::time::Duration::from_millis(20)); }
}

#[test]
fn wn04_socket_client_reports_the_forked_position() { // SocketWitness::witness fork-seq parsing
    let d = dir(); let secret = new_secret(); let (_w, sock) = serve(&d, &secret, "0", None, false);
    let sw = SocketWitness { sock, pinned: public_key(&secret) };
    sw.witness(&[link(1, genesis(), 1), link(2, [1; 32], 2), link(3, [2; 32], 3)]).unwrap();
    assert_eq!(sw.witness(&[link(3, [2; 32], 9)]).unwrap_err(), WitnessRefusal::Fork { seq: 3 });
    assert_eq!(sw.witness(&[link(12, [2; 32], 9)]).unwrap_err() != WitnessRefusal::Fork { seq: 0 }, true);
}
