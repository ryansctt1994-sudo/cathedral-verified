"""P0 targeted mutation check: each mutant undoes one part of one P0 fix in a fresh copy; the named tests must fail.
COMPILE_ERROR is never a kill. Usage: python3 -I p0_mutants.py RUNTIME_DIR OUT_DIR"""
import json, os, shutil, subprocess, sys
SRC, OUT = sys.argv[1], sys.argv[2]; os.makedirs(OUT, exist_ok=True)
C, S, W = "crates/cathedral-core/src/lib.rs", "services/cathedral/src/main.rs", "crates/cathedral-witness/src/lib.rs"
P, CORE = ["-p", "cathedral", "--test", "p0_operational"], ["-p", "cathedral-core"]
ONLY = set(sys.argv[3].split(",")) if len(sys.argv) > 3 else None
M = [
 ("P1a", "veto delay", S, "            let left = deadline.checked_duration_since(std::time::Instant::now()).filter(|d| !d.is_zero())?;\n            s.set_read_timeout(Some(left)).ok()?;",
  "            let _ = deadline; s.set_read_timeout(Some(std::time::Duration::from_secs(5))).ok()?;", "per-read timeout only (no request deadline)", P + ["p01"]),
 ("P1b", "veto delay", S, "std::thread::spawn(move || { handle(s, &q, veto_pub, issuer_pub); open.fetch_sub(1, Ordering::SeqCst); done(&served, &q); });",
  "{ handle(s, &q, veto_pub, issuer_pub); open.fetch_sub(1, Ordering::SeqCst); done(&served, &q); }", "connections read one at a time again", P + ["p01"]),
 ("P2a", "two-phase commit", C, "        self.anchor.prepare(&Intent { seq, prev, head: exec, entry: body }).map_err(Refusal::AnchorMissing)?;\n",
  "        let _ = body;\n", "no phase 1 for work", P + ["p04"]),
 ("P2b", "two-phase commit", C, "        core.recover()?; // before the consistency check", "        // core.recover()?; // before the consistency check", "no recovery at open", CORE + ["--test", "p0_two_phase"]),
 ("P2c", "two-phase commit", C, "    verifier::verify(&pkg, keys, None).map_err(|m| Refusal::StoreInconsistent(format!(\"the prepared entry does not verify: {m}\")))?;",
  "    let _ = (&pkg, keys);", "rolled-forward entry not re-verified", CORE + ["--test", "p0_two_phase", "t02"]),
 ("P2d", "two-phase commit", C, "    if i.seq != local_seq + 1 || i.prev != local_head {", "    if i.seq != local_seq + 1 {", "intent's predecessor not checked", CORE + ["--test", "p0_two_phase", "t03"]),
 ("P3a", "witness batching", C, "ORDER BY seq LIMIT ?2\").ok()?;", "ORDER BY seq LIMIT ?2 * 1000000\").ok()?;", "whole backlog in one request", CORE + ["--test", "p0_witness"]),
 ("P3b", "witness batching", C, "            if (links.len() as u64) < self.witness_batch || budget.is_some_and(|b| started.elapsed() >= b) { return Some(self.witnessed.get().0); }",
  "            return Some(self.witnessed.get().0);", "only one batch per sync", CORE + ["--test", "p0_witness"]),
 ("P4a", "expiry at the boundary", C, "        let now = clock().max(now);\n        if now > g.grant.not_after { return Err(Refusal::Expired); }\n", "", "no in-transaction expiry check", CORE + ["--test", "p0_expiry"]),
 ("P4b", "expiry at the boundary", C, "        let now = clock().max(now);\n", "", "in-transaction check uses the arrival time", CORE + ["--test", "p0_expiry"]),
 ("P4c", "expiry at the boundary", S, "core.submit_with_clock(p, req.grant.as_ref(), &now)", "core.submit(p, req.grant.as_ref(), now())", "service decides expiry at arrival", P + ["p02"]),
]
env = dict(os.environ, CARGO_TARGET_DIR="/home/claude/mut-target", CARGO_TERM_COLOR="never", CARGO_INCREMENTAL="0")
res = []
for mid, area, f, old, new, what, args in M:
    if ONLY and mid not in ONLY: continue
    d = f"/home/claude/mut-work/{mid}"; shutil.rmtree(d, ignore_errors=True)
    shutil.copytree(SRC, d, ignore=shutil.ignore_patterns("target", "evidence*", ".git"))
    p = os.path.join(d, f); s = open(p).read(); n = s.count(old)
    if n != 1: res.append({"id": mid, "verdict": f"NOT_APPLIED (found {n})"}); print(res[-1], flush=True); continue
    open(p, "w").write(s.replace(old, new))
    b = subprocess.run(["cargo", "test", "--locked", "--offline", "--no-run"] + args[:4], cwd=d, env=env, capture_output=True, text=True)
    if b.returncode != 0: v = "COMPILE_ERROR"
    else:
        r = subprocess.run(["cargo", "test", "--locked", "--offline"] + args, cwd=d, env=env, capture_output=True, text=True, timeout=900)
        open(os.path.join(OUT, f"{mid}.log"), "w").write(r.stdout[-6000:] + r.stderr[-3000:])
        v = "KILLED" if r.returncode != 0 else "SURVIVED"
    res.append({"id": mid, "area": area, "mutation": what, "tests": " ".join(args), "verdict": v}); print(res[-1], flush=True)
json.dump(res, open(os.path.join(OUT, "p0_mutants.json" if not ONLY else "p0_mutants_rerun.json"), "w"), indent=1)
