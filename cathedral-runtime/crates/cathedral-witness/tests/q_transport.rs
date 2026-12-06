
use cathedral_types::{genesis, new_id16, new_secret, LinkRecord};
use cathedral_witness::{LocalWitness, Witness, WitnessRefusal, net::{serve, SocketWitness}};
use std::{path::PathBuf, sync::mpsc, thread, time::Duration};

fn fixture() -> (PathBuf, LocalWitness) {
    let id: String = new_id16().iter().map(|b| format!("{b:02x}")).collect();
    let dir = std::env::temp_dir().join(format!("cat-qw-{id}"));
    std::fs::create_dir(&dir).unwrap();
    let w = LocalWitness::open(&dir.join("w.db"), new_secret()).unwrap();
    (dir, w)
}
fn start(dir: &std::path::Path, w: LocalWitness) -> (SocketWitness, thread::JoinHandle<()>) {
    let sock = dir.join("s");
    let pubkey = w.public();
    let socket = sock.clone();
    let (tx, rx) = mpsc::channel();
    let uid = unsafe { libc::geteuid() };
    let worker = thread::spawn(move || serve(&w, &socket, &[uid], Some(1), || tx.send(()).unwrap()));
    rx.recv_timeout(Duration::from_secs(5)).unwrap();
    (SocketWitness { sock, pinned: pubkey }, worker)
}
fn link() -> LinkRecord { LinkRecord { seq: 1, prev: genesis(), head: [42; 32] } }


 // Run each transport case in its own process so concurrent tests never mutate
 // the parent process environment. Child output is retained on assertion failure.
 fn isolate(test: &str, drop_ack: &str) -> bool {
     if std::env::var("CATHEDRAL_Q_TRANSPORT_CHILD").as_deref() == Ok(test) {
         assert_eq!(std::env::var("CATHEDRAL_WITNESS_DROP_ACK").as_deref(), Ok(drop_ack));
         return false;
     }
     let output = std::process::Command::new(std::env::current_exe().unwrap())
         .args(["--exact", test, "--nocapture", "--test-threads=1"])
         .env("CATHEDRAL_Q_TRANSPORT_CHILD", test)
         .env("CATHEDRAL_WITNESS_DROP_ACK", drop_ack)
         .output().unwrap();
     assert!(output.status.success(), "transport child failed:\n{}\n{}",
         String::from_utf8_lossy(&output.stdout), String::from_utf8_lossy(&output.stderr));
     true
 }

#[test]
fn q04_ordinary_storage_refusal_is_explicit() {
    if isolate("q04_ordinary_storage_refusal_is_explicit", "0") { return; }
    let (dir, w) = fixture();
    let db = rusqlite::Connection::open(dir.join("w.db")).unwrap();
    db.execute_batch("CREATE TRIGGER q04 BEFORE INSERT ON witnessed BEGIN SELECT RAISE(ABORT,'Q04_STORAGE_REFUSAL'); END;").unwrap();
    drop(db);
    let (client, worker) = start(&dir, w);
    let refusal = client.witness(&[link()]).unwrap_err();
    worker.join().unwrap();
    assert!(matches!(refusal, WitnessRefusal::Unavailable(ref s) if s.contains("refused") && s.contains("Q04_STORAGE_REFUSAL")), "Q04_EXPLICIT_REFUSAL_LOST: {refusal:?}");
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn q05_lost_ack_is_transport_loss_after_durable_write() {
    if isolate("q05_lost_ack_is_transport_loss_after_durable_write", "1") { return; }
    let (dir, w) = fixture();
    let (client, worker) = start(&dir, w);
    let refusal = client.witness(&[link()]).unwrap_err();
    worker.join().unwrap();
    assert!(matches!(refusal, WitnessRefusal::Unavailable(ref s) if s == "no response (connection closed)"), "Q05_LOST_ACK_NOT_TRANSPORT_LOSS: {refusal:?}");
    let db = rusqlite::Connection::open(dir.join("w.db")).unwrap();
    let row: (i64, Vec<u8>) = db.query_row("SELECT seq, head FROM witnessed", [], |r| Ok((r.get(0)?, r.get(1)?))).unwrap();
    assert_eq!(row, (1, vec![42u8; 32]), "Q05_ACK_LOSS_MUST_PRESERVE_WRITE");
    drop(db);
    std::fs::remove_dir_all(dir).unwrap();
}
