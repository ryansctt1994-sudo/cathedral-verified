#!/usr/bin/env python3
"""Independent verifier for cathedral-runtime-repro-v0 packages (Python; shares no code with the Rust verifier).

Implements docs/CANONICAL_ENCODING.md from scratch: replays every journal entry from genesis and recomputes
state roots, grant binding, execution commitments, predecessor links, observation signatures and the anchor
checkpoint. Requires: blake3 (pip install blake3), cryptography.

usage: verify_repro.py PACKAGE.json --issuer=HEX --runtime=HEX [--anchor=HEX]
exit 0 = VERIFIED, 1 = verification failed, 2 = usage/dependency error
"""
import json, struct, sys

try:
    import blake3
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    from cryptography.exceptions import InvalidSignature
except ImportError as e:  # never silently pass
    print(f"DEPENDENCY_MISSING: {e}"); sys.exit(2)

CTX = {"STATE_ROOT": "cathedral-runtime v0 state-root", "VALUE": "cathedral-runtime v0 value", "PROPOSAL": "cathedral-runtime v0 proposal",
       "GRANT": "cathedral-runtime v0 grant", "EXEC": "cathedral-runtime v0 execution-commitment", "GENESIS": "cathedral-runtime v0 genesis"}


class Enc:
    def __init__(self, tag): self.b = bytearray(); self.bytes(tag.encode())
    def bytes(self, x): self.b += struct.pack(">I", len(x)) + bytes(x); return self
    def u64(self, n): self.b += struct.pack(">Q", n); return self
    def out(self): return bytes(self.b)


def H(ctx, data): return blake3.blake3(data, derive_key_context=CTX[ctx]).digest()
def hx(s): return bytes.fromhex(s)
GENESIS = H("GENESIS", b"")


def state_root(state):
    e = Enc("cathedral v0 state").u64(len(state))
    for k in sorted(state, key=lambda k: k.encode()): e.bytes(k.encode()).bytes(state[k])
    return H("STATE_ROOT", e.out())


def ed_ok(pub, msg, sig):
    try: Ed25519PublicKey.from_public_bytes(pub).verify(sig, msg); return True
    except (InvalidSignature, ValueError): return False


def grant_canonical(g):
    return (Enc("cathedral v0 grant").u64(g["version"]).bytes(hx(g["grant_id"])).bytes(hx(g["issuer"])).bytes(g["key"].encode())
            .bytes(hx(g["value_hash"])).bytes(hx(g["prior_root"])).u64(g["not_after"]).out())


def verify(pkg, issuer, runtime, anchor):
    if pkg.get("format") != "cathedral-runtime-repro-v0": return "unknown format"
    if hx(pkg["issuer_pub"]) != issuer: return "issuer key differs"
    if hx(pkg["runtime_pub"]) != runtime: return "runtime key differs"
    state, prev, seen = {}, GENESIS, set()
    for i, e in enumerate(pkg["entries"]):
        n = i + 1
        if e["seq"] != n: return f"entry {i}: seq {e['seq']} != {n}"
        if hx(e["prev"]) != prev: return f"seq {n}: predecessor link broken"
        prior = state_root(state)
        if hx(e["prior_root"]) != prior: return f"seq {n}: prior root mismatch"
        p, sg = e["proposal"], e["grant"]; g = sg["grant"]
        gc = grant_canonical(g)
        if hx(g["issuer"]) != issuer or not ed_ok(issuer, Enc("cathedral v0 sig grant").bytes(gc).out(), hx(sg["sig"])): return f"seq {n}: grant signature invalid"
        if hx(g["prior_root"]) != prior: return f"seq {n}: grant not bound to prior root"
        if g["key"] != p["key"] or hx(g["value_hash"]) != H("VALUE", hx(p["value"])): return f"seq {n}: grant scope mismatch"
        if e["observed_at"] > g["not_after"]: return f"seq {n}: used after expiry"
        if g["grant_id"] in seen: return f"seq {n}: grant reused"
        seen.add(g["grant_id"])
        state2 = dict(state); state2[p["key"]] = hx(p["value"])
        post = state_root(state2)
        if hx(e["post_root"]) != post or hx(p["claimed_post_root"]) != post: return f"seq {n}: post root mismatch"
        ph = H("PROPOSAL", Enc("cathedral v0 proposal").bytes(b"SET").bytes(p["key"].encode()).bytes(hx(p["value"])).bytes(hx(p["claimed_post_root"])).out())
        gh = H("GRANT", Enc("cathedral v0 signed-grant").bytes(gc).bytes(hx(sg["sig"])).out())
        ex = H("EXEC", Enc("cathedral v0 exec").u64(n).bytes(prev).bytes(prior).bytes(ph).bytes(gh).bytes(post).out())
        if hx(e["exec_commitment"]) != ex: return f"seq {n}: execution commitment mismatch"
        obs = Enc("cathedral v0 sig observation").bytes(Enc("cathedral v0 observation").bytes(ex).u64(e["observed_at"]).bytes(runtime).out()).out()
        if hx(e["runtime_pub"]) != runtime or not ed_ok(runtime, obs, hx(e["obs_sig"])): return f"seq {n}: observation signature invalid"
        state, prev = state2, ex
    cp = pkg.get("anchor_checkpoint")
    if anchor is not None:
        if cp is None: return "anchor key given but package has no checkpoint"
        if hx(cp["anchor_pub"]) != anchor: return "anchor key differs"
        msg = Enc("cathedral v0 sig checkpoint").bytes(Enc("cathedral v0 checkpoint").u64(cp["seq"]).bytes(hx(cp["head"])).bytes(anchor).out()).out()
        if not ed_ok(anchor, msg, hx(cp["sig"])): return "anchor checkpoint signature invalid"
        at = GENESIS if cp["seq"] == 0 else (hx(pkg["entries"][cp["seq"] - 1]["exec_commitment"]) if cp["seq"] <= len(pkg["entries"]) else None)
        if at != hx(cp["head"]): return f"journal disagrees with anchor checkpoint at seq {cp['seq']}"
    return ("OK", len(pkg["entries"]), state_root(state).hex(), prev.hex())


def main(argv):
    args = {a.split("=", 1)[0]: a.split("=", 1)[1] for a in argv[2:] if "=" in a}
    if len(argv) < 2 or "--issuer" not in args or "--runtime" not in args: print(__doc__); return 2
    pkg = json.load(open(argv[1]))
    r = verify(pkg, hx(args["--issuer"]), hx(args["--runtime"]), hx(args["--anchor"]) if "--anchor" in args else None)
    if isinstance(r, tuple): print(f"VERIFIED entries={r[1]} final_root={r[2]} head={r[3]}"); return 0
    print(f"FAILED: {r}"); return 1


if __name__ == "__main__":
    sys.exit(main(sys.argv))
