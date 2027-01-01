#!/usr/bin/env python3
"""MVP-002 hand-written mutants for enforcement code that cargo-mutants does not generate.

cargo-mutants 27.1.0 does not mutate code under a `#[cfg(...)]` attribute. The C-GATE-001 enforcement block in
`Core::submit` (veto and revocation checked INSIDE the commit transaction) is `#[cfg(not(feature = "defect-gate001"))]`,
so the tool generated no mutants for it. These mutants remove each check. Each mutant runs in a FRESH copy of the
tree with refreshed mtimes and its own target directory (no stale-build reuse: the MVP-001 run-1 lesson), after an
unmutated baseline control in the same harness. Test command = the full workspace suite with --features interleave.

usage: hand_mutants_002.py OUT_DIR
"""
import json, os, shutil, subprocess, sys, tempfile, time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
CORE = "crates/cathedral-core/src/lib.rs"
MUTANTS = [
    ("H01", "C-GATE-001 veto checked inside the commit transaction", CORE,
     "            if a.veto_active { return Err(Refusal::Vetoed); }\n", ""),
    ("H02", "C-GATE-001 revocation checked inside the commit transaction", CORE,
     "            if tx.query_row(\"SELECT 1 FROM revoked WHERE grant_id = ?1\", [&g.grant.grant_id[..]], |_| Ok(())).optional().map_err(st)?.is_some() {\n"
     "                return Err(Refusal::Revoked);\n            }\n", ""),
]

def copy_tree(dst):
    ign = shutil.ignore_patterns("target", "evidence-002", ".git", "corpus", "artifacts*")
    shutil.copytree(ROOT, dst, ignore=ign)
    now = time.time()
    for d, _, fs in os.walk(dst):
        for f in fs: os.utime(os.path.join(d, f), (now, now))

def run_tests(tree, log):
    env = dict(os.environ, CARGO_TARGET_DIR=os.path.join(tree, "target"), STRESS_SEEDS="1-2")
    cmd = ["cargo", "test", "--workspace", "--features", "cathedral-core/interleave", "--profile", "mutants"]
    t = time.time()
    with open(log, "w") as fh:
        rc = subprocess.call(cmd, cwd=tree, stdout=fh, stderr=subprocess.STDOUT, env=env, timeout=1800)
    out = open(log).read()
    failed = sorted({l.split()[1] for l in out.splitlines() if l.startswith("test ") and l.rstrip().endswith("FAILED")})
    return rc, failed, round(time.time() - t)

def main():
    out = os.path.abspath(sys.argv[1]); os.makedirs(out, exist_ok=True)
    results = []
    for mid, what, path, old, new in [("BASELINE", "unmutated control", None, None, None)] + MUTANTS:
        tree = tempfile.mkdtemp(prefix=f"cathedral-hm-{mid}-")
        os.chmod(tree, 0o755)  # a09 / w09 exec a copy as other uids; keep the tree traversable
        copy_tree(os.path.join(tree, "src")); src = os.path.join(tree, "src")
        if path:
            p = os.path.join(src, path); s = open(p).read()
            assert s.count(old) == 1, f"{mid}: pattern must occur exactly once"
            open(p, "w").write(s.replace(old, new))
        rc, failed, secs = run_tests(src, os.path.join(out, f"{mid}.log"))
        if mid == "BASELINE":
            status = "PASS" if rc == 0 else "BASELINE_FAILED"
        else:
            status = "KILLED" if rc != 0 and failed else ("SURVIVED" if rc == 0 else "BUILD_OR_INFRA_FAILURE")
        results.append({"id": mid, "what": what, "status": status, "rc": rc, "killing_tests": failed, "seconds": secs})
        print(f"{mid:9} {status:10} {secs:5}s {','.join(failed)}", flush=True)
        shutil.rmtree(tree, ignore_errors=True)
        if mid == "BASELINE" and status != "PASS": print("baseline failed: campaign invalid"); break
    json.dump(results, open(os.path.join(out, "hand_mutants_results.json"), "w"), indent=1)

if __name__ == "__main__":
    main()
