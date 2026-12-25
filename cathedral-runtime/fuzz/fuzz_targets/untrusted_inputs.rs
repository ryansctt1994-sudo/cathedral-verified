//! Arbitrary bytes into every untrusted decoder, then into submit / control / verify.
//! Nothing may panic; nothing may change protected or authority state (no valid signature can be produced by the fuzzer).
#![no_main]
use cathedral_fuzz::*;
use cathedral_types::*;
use libfuzzer_sys::fuzz_target;
use std::sync::Mutex;

static FX: Mutex<Option<(Fx, cathedral_core::Core, (u64, u64, u64, u64), H32)>> = Mutex::new(None);

fuzz_target!(|data: &[u8]| {
    let mut g = FX.lock().unwrap();
    if g.is_none() {
        let fx = Fx::new(); let mut c = fx.open(false).unwrap();
        let (p, gr) = fx.request(&c, "a", b"1"); c.submit(&p, Some(&gr), now()).unwrap();
        let counts = c.counts().unwrap(); let root = c.state_root().unwrap();
        *g = Some((fx, c, counts, root));
    }
    let (fx, core, counts, root) = g.as_mut().unwrap();
    if let Ok(p) = serde_json::from_slice::<Proposal>(data) {
        let _ = cathedral_policy::evaluate(&core.authority().unwrap().policy, &p.key, p.value.len());
        let _ = core.submit(&p, None, now());
    }
    if let Ok(v) = serde_json::from_slice::<serde_json::Value>(data) {
        if let (Ok(p), Ok(gr)) = (serde_json::from_value::<Proposal>(v["proposal"].clone()), serde_json::from_value::<SignedGrant>(v["grant"].clone())) {
            assert!(core.submit(&p, Some(&gr), now()).is_err(), "fuzzer-built grant committed");
        }
    }
    if let Ok(c) = serde_json::from_slice::<SignedControl>(data) { assert!(core.control(&c, now()).is_err(), "fuzzer-built control applied"); }
    if let Ok(pkg) = serde_json::from_slice::<cathedral_core::verifier::ReproPackage>(data) { let _ = cathedral_core::verifier::verify(&pkg, &fx.keys(), None); }
    if let Ok(pol) = serde_json::from_slice::<Policy>(data) { let _ = cathedral_policy::evaluate(&pol, "a", 1); let _ = policy_digest(&pol); }
    assert_eq!(core.counts().unwrap(), *counts, "protected tables changed");
    assert_eq!(core.state_root().unwrap(), *root);
});
