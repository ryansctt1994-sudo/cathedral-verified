#!/usr/bin/env python3
"""Independent verifier for cathedral-runtime-repro-v1 packages (Python; shares no code with the Rust verifier).

Implements docs/CANONICAL_ENCODING.md and docs/POLICY_SPEC.md from the text: replays every ledger entry from
genesis, recomputes state roots, grant binding, transition and control commitments, predecessor links,
observation signatures and the anchor checkpoint, and replays authority (policy installation, veto, revocation)
so that every transition must have been admissible at ITS ledger position. Cathedral Law (the policy evaluator)
is re-implemented here independently.

Requires: blake3 (pip install blake3), cryptography.
usage: verify_repro.py PACKAGE.json --issuer=HEX --runtime=HEX --governor=HEX --veto=HEX [--anchor=HEX] [--witness=HEX]
--witness: also require the package's witness checkpoint to be signed by this (pinned) key and to match the ledger;
           reports how many entries are EXTERNALLY WITNESSED (the rest are LOCALLY_COMMITTED only).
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
       "GRANT": "cathedral-runtime v0 grant", "GENESIS": "cathedral-runtime v0 genesis",
       "EXEC_V1": "cathedral-runtime v1 transition-commitment", "CONTROL_EXEC": "cathedral-runtime v1 control-commitment",
       "CONTROL": "cathedral-runtime v1 control", "POLICY": "cathedral-runtime v1 policy"}
FORMAT = "cathedral-runtime-repro-v1"


class Enc:
    def __init__(self, tag): self.b = bytearray(); self.bytes(tag.encode())
    def bytes(self, x): self.b += struct.pack(">I", len(x)) + bytes(x); return self
    def u64(self, n): self.b += struct.pack(">Q", n); return self
    def raw(self, x): self.b += x; return self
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


# ---------------------------------------------------------------- Cathedral Law (independent re-implementation)
KEY_CHARS = set(b"abcdefghijklmnopqrstuvwxyz0123456789._/-")
def policy_well_formed(pol):
    rules = pol["rules"]
    return len(rules) <= 64 and all(len(r["key_prefix"].encode()) <= 128 and set(r["key_prefix"].encode()) <= KEY_CHARS for r in rules)

def law(pol, key, value_len):
    """Returns the reason name; 'Allowed' admits."""
    if not policy_well_formed(pol): return "PolicyMalformed"
    k = key.encode()
    if len(k) == 0: return "KeyEmpty"
    if len(k) > 128: return "KeyTooLong"
    if not set(k) <= KEY_CHARS: return "KeyCharset"
    if key.startswith("cathedral/"): return "KeyReserved"
    if value_len > 65536: return "ValueTooLong"
    for r in pol["rules"]:
        if key.startswith(r["key_prefix"]):
            return "RuleValueTooLong" if value_len > r["max_value_len"] else "Allowed"
    return "NoMatchingRule"

def policy_canonical(pol):
    out = struct.pack(">I", len(b"cathedral v1 policy")) + b"cathedral v1 policy" + struct.pack(">QQ", pol["version"], len(pol["rules"]))
    for r in pol["rules"]:
        p = r["key_prefix"].encode(); out += struct.pack(">I", len(p)) + p + struct.pack(">Q", r["max_value_len"])
    return out

def policy_digest(pol): return H("POLICY", policy_canonical(pol))


# ---------------------------------------------------------------- controls
def control_body_canonical(b):
    e = Enc("cathedral v1 control")
    t = b["type"]
    if t == "install_policy": e.bytes(b"install-policy").u64(b["epoch"]).bytes(hx(b["prev_policy_digest"])).bytes(policy_canonical(b["policy"]))
    elif t == "veto": e.bytes(b"veto").u64(b["veto_seq"]).u64(1 if b["engaged"] else 0)
    elif t == "revoke": e.bytes(b"revoke").bytes(hx(b["grant_id"]))
    else: raise ValueError(f"unknown control type {t}")
    return e.out()

def control_sig_ok(c):
    body = control_body_canonical(c["body"]); signer = hx(c["signer"])
    return ed_ok(signer, Enc("cathedral v1 sig control").bytes(body).bytes(signer).out(), hx(c["sig"]))

def control_hash(c):
    return H("CONTROL", Enc("cathedral v1 control").bytes(control_body_canonical(c["body"])).bytes(hx(c["signer"])).bytes(hx(c["sig"])).out())


def grant_canonical(g):
    return (Enc("cathedral v1 grant").u64(g["version"]).bytes(hx(g["grant_id"])).bytes(hx(g["issuer"])).bytes(g["key"].encode())
            .bytes(hx(g["value_hash"])).bytes(hx(g["prior_root"])).u64(g["not_after"]).bytes(hx(g["policy_digest"])).u64(g["authority_epoch"]).out())


def obs_ok(runtime, ex, e):
    obs = Enc("cathedral v0 sig observation").bytes(Enc("cathedral v0 observation").bytes(ex).u64(e["observed_at"]).bytes(runtime).out()).out()
    return hx(e["runtime_pub"]) == runtime and ed_ok(runtime, obs, hx(e["obs_sig"]))


def verify(pkg, issuer, runtime, governor, veto, anchor, witness=None):
    if pkg.get("format") != FORMAT: return "unknown format"
    if hx(pkg["issuer_pub"]) != issuer: return "issuer key differs"
    if hx(pkg["runtime_pub"]) != runtime: return "runtime key differs"
    if hx(pkg["governor_pub"]) != governor or hx(pkg["veto_pub"]) != veto: return "governance keys differ"
    g0 = pkg["genesis_policy"]; b0 = g0["body"]
    if not (b0["type"] == "install_policy" and b0["epoch"] == 1 and hx(b0["prev_policy_digest"]) == bytes(32)
            and hx(g0["signer"]) == governor and control_sig_ok(g0) and policy_well_formed(b0["policy"])):
        return "genesis policy is not a governor-signed InstallPolicy at epoch 1"
    policy = b0["policy"]; pdig = policy_digest(policy); epoch, veto_seq, veto_on = 1, 0, False
    state, prev, consumed, revoked = {}, GENESIS, set(), set()
    for i, e in enumerate(pkg["entries"]):
        n = i + 1
        if e["seq"] != n: return f"entry {i}: seq {e['seq']} != {n}"
        if hx(e["prev"]) != prev: return f"seq {n}: predecessor link broken"
        if e["kind"] == "control":
            c = e["control"]; b = c["body"]
            ex = H("CONTROL_EXEC", Enc("cathedral v1 control-entry").u64(n).bytes(prev).bytes(control_hash(c)).out())
            if hx(e["exec_commitment"]) != ex: return f"seq {n}: control commitment mismatch"
            if not obs_ok(runtime, ex, e): return f"seq {n}: observation signature invalid"
            if not control_sig_ok(c): return f"seq {n}: control signature invalid"
            if b["type"] == "install_policy":
                if hx(c["signer"]) != governor: return f"seq {n}: policy not installed by the governor"
                if b["epoch"] != epoch + 1 or hx(b["prev_policy_digest"]) != pdig or not policy_well_formed(b["policy"]): return f"seq {n}: policy installation out of order"
                epoch, policy = b["epoch"], b["policy"]; pdig = policy_digest(policy)
            elif b["type"] == "veto":
                if hx(c["signer"]) != veto: return f"seq {n}: veto not signed by the veto authority"
                if b["veto_seq"] != veto_seq + 1: return f"seq {n}: veto out of order"
                veto_seq, veto_on = b["veto_seq"], bool(b["engaged"])
            else:
                if hx(c["signer"]) != issuer: return f"seq {n}: revocation not signed by the issuer"
                if b["grant_id"] in revoked: return f"seq {n}: duplicate revocation"
                revoked.add(b["grant_id"])
            prev = ex; continue
        if e["kind"] != "transition": return f"seq {n}: unknown entry kind"
        prior = state_root(state)
        if hx(e["prior_root"]) != prior: return f"seq {n}: prior root mismatch"
        p, sg = e["proposal"], e["grant"]; g = sg["grant"]
        gc = grant_canonical(g)
        if g["version"] != 2: return f"seq {n}: unsupported grant version"
        if hx(g["issuer"]) != issuer or not ed_ok(issuer, Enc("cathedral v0 sig grant").bytes(gc).out(), hx(sg["sig"])): return f"seq {n}: grant signature invalid"
        if hx(g["prior_root"]) != prior: return f"seq {n}: grant not bound to prior root"
        if g["key"] != p["key"] or hx(g["value_hash"]) != H("VALUE", hx(p["value"])): return f"seq {n}: grant scope mismatch"
        if e["observed_at"] > g["not_after"]: return f"seq {n}: used after expiry"
        if veto_on: return f"seq {n}: committed while the veto was engaged"
        if g["grant_id"] in revoked: return f"seq {n}: grant was revoked before this commit"
        if g["authority_epoch"] != epoch or hx(g["policy_digest"]) != pdig: return f"seq {n}: grant not issued under the authority in force"
        if e["authority_epoch"] != epoch or hx(e["policy_digest"]) != pdig or e["veto_seq"] != veto_seq: return f"seq {n}: recorded authority state mismatch"
        reason = law(policy, p["key"], len(hx(p["value"])))
        if reason != "Allowed": return f"seq {n}: Cathedral Law denies this transition ({reason})"
        if g["grant_id"] in consumed: return f"seq {n}: grant reused"
        consumed.add(g["grant_id"])
        state2 = dict(state); state2[p["key"]] = hx(p["value"])
        post = state_root(state2)
        if hx(e["post_root"]) != post or hx(p["claimed_post_root"]) != post: return f"seq {n}: post root mismatch"
        ph = H("PROPOSAL", Enc("cathedral v0 proposal").bytes(b"SET").bytes(p["key"].encode()).bytes(hx(p["value"])).bytes(hx(p["claimed_post_root"])).out())
        gh = H("GRANT", Enc("cathedral v0 signed-grant").bytes(gc).bytes(hx(sg["sig"])).out())
        ex = H("EXEC_V1", Enc("cathedral v1 transition").u64(n).bytes(prev).bytes(prior).bytes(ph).bytes(gh).bytes(post)
               .bytes(pdig).u64(epoch).u64(veto_seq).out())
        if hx(e["exec_commitment"]) != ex: return f"seq {n}: execution commitment mismatch"
        if not obs_ok(runtime, ex, e): return f"seq {n}: observation signature invalid"
        state, prev = state2, ex
    cp = pkg.get("anchor_checkpoint")
    if anchor is not None:
        if cp is None: return "anchor key given but package has no checkpoint"
        if hx(cp["anchor_pub"]) != anchor: return "anchor key differs"
        msg = Enc("cathedral v0 sig checkpoint").bytes(Enc("cathedral v0 checkpoint").u64(cp["seq"]).bytes(hx(cp["head"])).bytes(anchor).out()).out()
        if not ed_ok(anchor, msg, hx(cp["sig"])): return "anchor checkpoint signature invalid"
        at = GENESIS if cp["seq"] == 0 else (hx(pkg["entries"][cp["seq"] - 1]["exec_commitment"]) if cp["seq"] <= len(pkg["entries"]) else None)
        if at != hx(cp["head"]): return f"journal disagrees with anchor checkpoint at seq {cp['seq']}"
    witnessed = None
    if witness is not None:
        w = pkg.get("witness_checkpoint")
        if w is None: return "witness key given but package has no witness checkpoint"
        if hx(w["witness_pub"]) != witness: return "witness key differs"
        msg = Enc("cathedral v1 sig witness").bytes(Enc("cathedral v1 witness").u64(w["seq"]).bytes(hx(w["head"])).bytes(witness).out()).out()
        if not ed_ok(witness, msg, hx(w["sig"])): return "witness checkpoint signature invalid"
        at = GENESIS if w["seq"] == 0 else (hx(pkg["entries"][w["seq"] - 1]["exec_commitment"]) if w["seq"] <= len(pkg["entries"]) else None)
        if at != hx(w["head"]): return f"ledger disagrees with the witness at seq {w['seq']}"
        witnessed = w["seq"]
    return ("OK", len(pkg["entries"]), state_root(state).hex(), prev.hex(), witnessed)


def main(argv):
    args = {a.split("=", 1)[0]: a.split("=", 1)[1] for a in argv[2:] if "=" in a}
    if len(argv) < 2 or not all(k in args for k in ("--issuer", "--runtime", "--governor", "--veto")): print(__doc__); return 2
    pkg = json.load(open(argv[1]))
    try:
        r = verify(pkg, hx(args["--issuer"]), hx(args["--runtime"]), hx(args["--governor"]), hx(args["--veto"]),
                   hx(args["--anchor"]) if "--anchor" in args else None, hx(args["--witness"]) if "--witness" in args else None)
    except (KeyError, TypeError, ValueError, IndexError) as e:  # malformed package: a failure, never a pass
        r = f"malformed package: {type(e).__name__}: {e}"
    if isinstance(r, tuple):
        print(f"VERIFIED entries={r[1]} final_root={r[2]} head={r[3]}" + (f" witnessed={r[4]}" if r[4] is not None else "")); return 0
    print(f"FAILED: {r}"); return 1


if __name__ == "__main__":
    sys.exit(main(sys.argv))
