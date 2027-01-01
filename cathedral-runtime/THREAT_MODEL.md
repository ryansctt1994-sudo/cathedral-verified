# Threat Model — CATHEDRAL-RUNTIME-MVP-001

## Assets

- **Protected state:** a key-value map.
- **Authorization consumption records.**
- **The journal**, which is the evidence.

## Trust domains (logical; MVP-001 runs on one Linux host)

| Domain | Holds | May | May not |
|---|---|---|---|
| Untrusted client / intelligence (any uid in `allow_uids`) | nothing secret | send `{proposal, grant}` over the core socket | read or write the DB, the keys or the anchor (kernel-enforced: directory 0700, DB 0600); bypass the core |
| Issuer | issuer secret key | sign scoped, expiring, prior-root-bound SET grants and revocations | touch protected state |
| Core owner (the uid running `cathedral serve`) | DB, runtime secret key | commit state, only via `Core::submit` | accept anything the checks refuse |
| Anchor | anchor secret key, anchor store | sign monotonic `(seq, head)` checkpoints | move backwards or accept a fork |
| Verifier (Rust, and independent Python) | public keys only | replay and judge an exported journal | — |

## In scope (tested)

- Forged, unsigned, expired, revoked, replayed or out-of-scope grants.
- Stale prior-state roots and false claimed post-state roots.
- A peer uid not on the allowlist.
- Direct file access by an unprivileged uid.
- Crash before or after commit.
- Concurrent redemption by threads and processes.
- Tampering with exported receipts: field edits, reordering, deletion, truncation.
- Direct DB-row tampering by the DB owner, detected by the verifiers.
- Rolling back the protected DB file.
- A forked journal at an anchored seq.
- An unreachable or wrong-key anchor.
- An anchor that stops recording while the core runs. Work is refused until the anchor records again and holds every earlier entry. Engaging the veto and revoking a grant are still accepted, and the reply says `anchored: false`.
- A compromised runtime replaying a grant in a forged journal (detected by both verifiers).

## Out of scope for MVP-001 (stated, not claimed)

- **A compromised host root or core-owner account.** It can read every key on the host, including the anchor key, which MVP-001 keeps in the same host and process. A Linux uid boundary cannot defend against root.
- **Anchor custody.** The anchor is a separate store with a separate key, but not a separate operator or host, so rollback of the anchor store itself is not defended.
- **Entries the anchor does not hold yet.** Since P0.2 (Jan 2027) every entry is prepared at the anchor before it is committed, and an entry lost after that is rolled forward at the next open, so the one-entry gap for work is closed (tests p04, p05, t01–t06). What remains: stop orders accepted while the anchor cannot be reached are committed without an intent, and a rollback that removes them before the anchor returns is not revealed by the anchor. Deleting the anchor's intent row is the same threat as deleting its checkpoints: the anchor's custody is assumed, not shown. A configured witness still covers what it has signed.
- **Freshness of the host clock.** The service uses its own clock, and clock integrity is assumed.
- **Physical attacks, side channels, denial of service.**
- **External effects:** the outbox records `NO_EXTERNAL_EFFECT` only. Also CAT-I10 (algorithm negotiation; MVP-001 has a single algorithm and no negotiation path), CAT-I14 (safety veto) and CAT-I15 (governance UI).
- **Key rotation and multiple issuers.**
