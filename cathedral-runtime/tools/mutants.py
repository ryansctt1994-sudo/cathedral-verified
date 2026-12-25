"""MVP-001 enforcement mutation campaign. Each mutant replaces one exact string (must occur exactly once) in a
fresh copy of the workspace; the full `cargo test --workspace` suite must fail. COMPILE_ERROR is never a kill."""
import json, os, re, shutil, subprocess, sys, tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
OUT = os.path.join(ROOT, "evidence", "mutation"); os.makedirs(os.path.join(OUT, "logs"), exist_ok=True)
ENV = dict(os.environ, CARGO_TARGET_DIR="/tmp/cr-mut-target", CARGO_TERM_COLOR="never")
C, A, V, S, T = ("crates/cathedral-core/src/lib.rs", "crates/cathedral-anchor/src/lib.rs", "crates/cathedral-core/src/verifier.rs",
                 "services/cathedral/src/main.rs", "crates/cathedral-types/src/lib.rs")
M = [
 ("C01", "CAT-I02 authorization", C, "        if g.grant.issuer != self.cfg.issuer_pub { return Err(Refusal::UnknownIssuer); }\n", "", "submit ignores issuer identity"),
 ("C02", "CAT-I02 authorization", C, "        if !g.signature_valid() { return Err(Refusal::BadSignature); }\n", "", "submit skips grant signature check"),
 ("C03", "CAT-I03 expiry", C, "        if now > g.grant.not_after { return Err(Refusal::Expired); }\n", "", "submit ignores expiry"),
 ("C04", "CAT-I03 expiry", C, "if now > g.grant.not_after", "if now >= g.grant.not_after", "expiry off by one second"),
 ("C05", "CAT-I02 scope", C, "        if g.grant.key != proposal.key || g.grant.value_hash != value_hash(&proposal.value) { return Err(Refusal::ScopeMismatch); }\n", "", "grant scope not enforced"),
 ("C06", "CAT-I03 revocation", C, "            return Err(Refusal::Revoked);", "", "revocation ignored at commit"),
 ("C07", "CAT-I03 consumption", C, "            return Err(Refusal::Consumed);", "", "consumed grant accepted again"),
 ("C08", "CAT-I04 prior root", C, "        if prior != g.grant.prior_root { return Err(Refusal::PriorRootMismatch); }\n", "", "prior-state root not bound"),
 ("C09", "CAT-I05 post root", C, "        if post != proposal.claimed_post_root { return Err(Refusal::PostRootMismatch); }\n", "", "claimed post-state root not checked"),
 ("C10", "CAT-I07 atomic consumption", C, "        tx.execute(\"INSERT INTO consumed (grant_id, seq) VALUES (?1, ?2)\", params![&g.grant.grant_id[..], seq as i64]).map_err(st)?;\n", "", "consumption not recorded in the commit"),
 ("C11", "CAT-I06 predecessor", C, "Some((s, e)) => (s as u64 + 1, arr32(e)?)", "Some((s, _e)) => (s as u64 + 1, genesis())", "journal predecessor link not chained"),
 ("C12", "evidence binding", C, "observation_message(&exec, now, &runtime_pub)", "observation_message(&[0u8; 32], now, &runtime_pub)", "observation signature not bound to execution"),
 ("C13", "CAT-I12 rollback", C, "        if cp_seq > local_seq {", "        if false {", "rollback (anchor ahead) not detected"),
 ("C14", "CAT-I12 rollback", C, "        if at != Some(cp_head) {", "        if false {", "fork/rewrite at anchored seq not detected"),
 ("C15", "CAT-I12 missing anchor", C, "        let latest = self.anchor.latest().map_err(Refusal::AnchorMissing)?;", "        let latest = self.anchor.latest().unwrap_or(None);", "unreachable anchor treated as empty"),
 ("C16", "CAT-I12 anchor identity", C, "        if anchor.public() != cfg.anchor_pub {", "        if false {", "anchor key not checked"),
 ("C17", "CAT-I12 anchor fork", A, "            if h.as_slice() == &head[..] { return row_to_cp(seq as i64, h, s, pubk); }\n            return Err(", "            return row_to_cp(seq as i64, h, s, pubk);\n            #[allow(unreachable_code)] return Err(", "anchor accepts a different head at an anchored seq"),
 ("C18", "CAT-I12 anchor monotonic", A, "        if let Some(l) = last { if seq as i64 <= l { return Err(format!(\"anchor is monotonic: seq {seq} <= {l}\")); } }\n", "        let _ = last;\n", "anchor accepts lower unseen seq"),
 ("C19", "CAT-I03 revocation authenticity", C, "        if !rev.signature_valid() { return Err(Refusal::BadSignature); }\n", "", "revocation signature not checked"),
 ("C20", "CAT-I03 revocation authenticity", C, "        if rev.issuer != self.cfg.issuer_pub { return Err(Refusal::UnknownIssuer); }\n", "", "revocation issuer not checked"),
 ("C21", "CAT-I08 mediated access", S, "            Some(u) if allow.contains(&u) => {", "            Some(_u) => {", "socket accepts any peer uid"),
 ("C22", "CAT-I16 verifier", V, "        if e.prev != prev { return Err(format!(\"seq {n}: predecessor link broken\")); }\n", "", "verifier skips predecessor link"),
 ("C23", "CAT-I16 verifier", V, "        if e.exec_commitment != exec { return Err(format!(\"seq {n}: execution commitment does not recompute\")); }\n", "", "verifier skips execution commitment"),
 ("C24", "CAT-I16 verifier", V, "        if &e.runtime_pub != runtime_pub || !cathedral_types::verify(", "        if false && !cathedral_types::verify(", "verifier skips observation signature"),
 ("C25", "CAT-I16 verifier", V, "        if at != Some(cp.head) { return Err(format!(\"journal disagrees with anchor checkpoint at seq {}\", cp.seq)); }\n", "", "verifier skips anchor checkpoint (truncation)"),
 ("C26", "CAT-I16 verifier", V, "        if !seen.insert(g.grant.grant_id) { return Err(format!(\"seq {n}: grant reused\")); }\n", "        seen.insert(g.grant.grant_id);\n", "verifier accepts reused grant"),
 ("C27", "crypto primitive", T, "        Ok(vk) => vk.verify_strict(msg, &ed25519_dalek::Signature::from_bytes(sig)).is_ok(),", "        Ok(_vk) => { let _ = (msg, sig); true }", "Ed25519 verify always true"),
 ("C28", "CAT-I05 state root", T, "    for (k, v) in sorted { e.put_bytes(k.as_bytes()); e.put_bytes(v); }", "    for (k, v) in sorted { e.put_bytes(k.as_bytes()); let _ = v; }", "state root ignores values"),
 ("C29", "CAT-I08 file isolation", C, "        if new { restrict(&cfg.db); }", "        if new { let _ = restrict; }", "DB file not chmod 0600"),
 ("C30", "CAT-I01 / server clock", S, "    match core.submit(&req.proposal, req.grant.as_ref(), now()) {", "    match core.submit(&req.proposal, req.grant.as_ref(), 0) {", "service uses a fixed (attacker-favourable) clock"),
]


def copy_ws():
    d = tempfile.mkdtemp(prefix="crmut-"); dst = os.path.join(d, "ws")
    shutil.copytree(ROOT, dst, ignore=shutil.ignore_patterns("target", "evidence", ".git", "__pycache__"))
    # copytree preserves mtimes; with a shared CARGO_TARGET_DIR, cargo would then REUSE a previous mutant's build of a
    # file this mutant did not touch (run 1 was invalidated by exactly this). Refresh every mtime to force a rebuild.
    import time
    t = time.time()
    for dp, _, fs in os.walk(dst):
        for f in fs: os.utime(os.path.join(dp, f), (t, t))
    return dst


res = []
# baseline control: the unmutated workspace through the identical harness must pass
_b = copy_ws(); _r = subprocess.run(["cargo", "test", "--workspace", "--no-fail-fast"], cwd=_b, capture_output=True, text=True, timeout=1800, env=ENV)
open(os.path.join(OUT, "logs", "BASELINE.log"), "w").write(_r.stdout + _r.stderr)
print("BASELINE", "PASS" if _r.returncode == 0 else "FAIL", flush=True)
if _r.returncode != 0: sys.exit("baseline control failed; mutation results would be meaningless")
shutil.rmtree(os.path.dirname(_b), ignore_errors=True)
for mid, inv, path, old, new, desc in M:
    dst = copy_ws(); p = os.path.join(dst, path); s = open(p).read(); n = s.count(old)
    rec = {"id": mid, "invariant": inv, "file": path, "description": desc, "occurrences": n}
    if n != 1:
        rec["outcome"] = "INVALID_MUTANT"; res.append(rec); print(f"{mid} INVALID ({n} occurrences) {desc}", flush=True); continue
    open(p, "w").write(s.replace(old, new))
    r = subprocess.run(["cargo", "test", "--workspace", "--no-fail-fast"], cwd=dst, capture_output=True, text=True, timeout=1800, env=ENV)
    t = r.stdout + r.stderr
    failed = sorted(set(re.findall(r"^test (\S+) \.\.\. FAILED", t, re.M) + re.findall(r"^test (\S+ - \(line \d+\)) - compile fail \.\.\. FAILED", t, re.M)))
    rec["outcome"] = "COMPILE_ERROR" if ("could not compile" in t and not failed) else ("KILLED" if failed else ("SURVIVED" if r.returncode == 0 else "ERROR"))
    rec["killing_tests"] = failed
    open(os.path.join(OUT, "logs", f"{mid}.log"), "w").write(t)
    shutil.rmtree(os.path.dirname(dst), ignore_errors=True)
    res.append(rec); print(f"{mid} {rec['outcome']:13} {desc[:50]:50} {','.join(failed)[:110]}", flush=True)
json.dump(res, open(os.path.join(OUT, "mutation_results.json"), "w"), indent=1)
c = {}
for r in res: c[r["outcome"]] = c.get(r["outcome"], 0) + 1
print(c)
