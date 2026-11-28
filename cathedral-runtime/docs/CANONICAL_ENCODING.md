# Cathedral Runtime v0 — Canonical Encoding and Commitments (normative)

This spec lets an independent implementation recompute every commitment. `tools/verify_repro.py` was written against this text alone.

**Deviation from the proposed stack:** the plan named deterministic CBOR. MVP-001 uses this smaller length-prefixed format instead, because it can be re-implemented exactly in about 20 lines. It has no map ordering, float or indefinite-length rules to get wrong. Migrating to CBOR is a separate decision.

## Primitives

| Primitive | Definition |
|---|---|
| `bytes(b)` | `u32_be(len(b)) ‖ b` |
| `u64(n)` | `u64_be(n)` |
| `Enc(tag)` | starts with `bytes(utf8(tag))`, then appends fields in the order listed |
| `H(ctx, data)` | `BLAKE3.derive_key(ctx, data)`, 32 bytes |
| Signatures | Ed25519 with `verify_strict`, over the bytes shown |

## Contexts (`H`)

| Name | Context string |
|---|---|
| STATE_ROOT | `cathedral-runtime v0 state-root` |
| VALUE | `cathedral-runtime v0 value` |
| PROPOSAL | `cathedral-runtime v0 proposal` |
| GRANT | `cathedral-runtime v0 grant` |
| EXEC | `cathedral-runtime v0 execution-commitment` |
| GENESIS | `cathedral-runtime v0 genesis`; `genesis = H(GENESIS, "")` |

## Structures

```
state_root(S)   = H(STATE_ROOT, Enc("cathedral v0 state") u64(|S|) {bytes(key) bytes(value)} for keys sorted bytewise)
value_hash(v)   = H(VALUE, v)
proposal        = Enc("cathedral v0 proposal") bytes("SET") bytes(key) bytes(value) bytes(claimed_post_root)
proposal_hash   = H(PROPOSAL, proposal)
grant           = Enc("cathedral v0 grant") u64(version) bytes(grant_id[16]) bytes(issuer[32]) bytes(key)
                  bytes(value_hash) bytes(prior_root) u64(not_after)
grant signature = Ed25519(issuer, Enc("cathedral v0 sig grant") bytes(grant))
grant_hash      = H(GRANT, Enc("cathedral v0 signed-grant") bytes(grant) bytes(sig))
revocation sig  = Ed25519(issuer, Enc("cathedral v0 sig revocation") bytes(Enc("cathedral v0 revocation") bytes(grant_id) bytes(issuer)))
```

## Dual commitment

The **execution commitment** is deterministic. It contains no clock or host data.

```
exec_n = H(EXEC, Enc("cathedral v0 exec") u64(n) bytes(exec_{n-1}) bytes(prior_root) bytes(proposal_hash) bytes(grant_hash) bytes(post_root))
exec_0 = genesis
```

The **observation commitment** binds the execution commitment to time and runtime identity, and is signed by the runtime key:

```
obs_sig = Ed25519(runtime, Enc("cathedral v0 sig observation") bytes(Enc("cathedral v0 observation") bytes(exec_n) u64(observed_at) bytes(runtime_pub)))
```

Re-executing the same history reproduces every `exec_n` byte-for-byte. Only `observed_at` and `obs_sig` differ between runs.

## Anchor checkpoint

```
sig = Ed25519(anchor, Enc("cathedral v0 sig checkpoint") bytes(Enc("cathedral v0 checkpoint") u64(seq) bytes(head) bytes(anchor_pub)))
```

The anchor accepts `(seq, head)` only in these cases:
- `seq` exceeds every anchored seq; or
- `(seq, head)` is already stored, in which case it is an idempotent re-anchor.

A different `head` at an anchored `seq` is refused as a fork.
