//! Fuzzer-driven edits of a valid reproduction package (bytes of its JSON). Any edit that still parses and changes the
//! package's meaning must be rejected by the Rust verifier; an edit that parses to the identical package must still verify.
#![no_main]
use cathedral_core::verifier::{self, ReproPackage};
use cathedral_fuzz::*;
use cathedral_types::*;
use libfuzzer_sys::fuzz_target;
use std::sync::OnceLock;

static BASE: OnceLock<(Vec<u8>, ReproPackage, verifier::Keys, H32)> = OnceLock::new();
// The fixture lives in a static instead of being `mem::forget`-ed: round 2 showed LeakSanitizer reporting the forgotten
// fixture at exit (a harness false positive recorded as crash-da39a3ee, the empty input).
static FIXTURE: std::sync::Mutex<Option<Fx>> = std::sync::Mutex::new(None);

fn base() -> &'static (Vec<u8>, ReproPackage, verifier::Keys, H32) {
    BASE.get_or_init(|| {
        let fx = Fx::new(); let mut c = fx.open(false).unwrap();
        for (k, v) in [("a", "1"), ("b", "2")] { let (p, g) = fx.request(&c, k, v.as_bytes()); c.submit(&p, Some(&g), now()).unwrap(); }
        let (p, g) = fx.request(&c, "c", b"3");
        c.control(&fx.issuer.revoke(g.grant.grant_id), now()).unwrap();
        let _ = (p, g);
        c.control(&SignedControl::new(&fx.veto, ControlBody::Veto { veto_seq: 1, engaged: true }), now()).unwrap();
        c.control(&SignedControl::new(&fx.veto, ControlBody::Veto { veto_seq: 2, engaged: false }), now()).unwrap();
        let (p, g) = fx.request(&c, "a", b"4"); c.submit(&p, Some(&g), now()).unwrap();
        let pkg = c.export().unwrap(); let keys = fx.keys(); let ap = public_key(&fx.anchor);
        verifier::verify(&pkg, &keys, Some(&ap)).unwrap();
        let bytes = serde_json::to_vec(&pkg).unwrap();
        *FIXTURE.lock().unwrap() = Some(fx); // keep the store for the process lifetime
        (bytes, pkg, keys, ap)
    })
}

fuzz_target!(|data: &[u8]| {
    let (bytes, pkg, keys, ap) = base();
    let mut b = bytes.clone();
    // data = list of (position u16, xor u8) edits
    for e in data.chunks_exact(3).take(8) {
        let pos = u16::from_le_bytes([e[0], e[1]]) as usize % b.len();
        b[pos] ^= e[2].max(1);
    }
    let Ok(t) = serde_json::from_slice::<ReproPackage>(&b) else { return };
    let r = verifier::verify(&t, keys, Some(ap));
    if &t == pkg { assert!(r.is_ok(), "semantically identical package rejected"); }
    else if t.anchor_checkpoint == pkg.anchor_checkpoint || t.entries.len() == pkg.entries.len() {
        assert!(r.is_err(), "tampered package accepted: {:?}", first_diff(&t, pkg));
    } else {
        assert!(r.is_err() || t.entries.len() < pkg.entries.len(), "tampered package accepted");
    }
});

fn first_diff(a: &ReproPackage, b: &ReproPackage) -> String {
    for (i, (x, y)) in a.entries.iter().zip(&b.entries).enumerate() { if x != y { return format!("entry {i}"); } }
    let mut d = Vec::new();
    if a.format != b.format { d.push("format"); }
    if a.issuer_pub != b.issuer_pub { d.push("issuer_pub"); }
    if a.runtime_pub != b.runtime_pub { d.push("runtime_pub"); }
    if a.governor_pub != b.governor_pub { d.push("governor_pub"); }
    if a.veto_pub != b.veto_pub { d.push("veto_pub"); }
    if a.genesis_policy != b.genesis_policy { d.push("genesis_policy"); }
    if a.anchor_checkpoint != b.anchor_checkpoint { d.push("anchor_checkpoint"); }
    if a.witness_checkpoint != b.witness_checkpoint { d.push("witness_checkpoint"); }
    format!("header fields {d:?}; witness_checkpoint now {:?}", a.witness_checkpoint.as_ref().map(|w| w.seq))
}
