# Source Selection Manifest — Roadmap 00

Every decision cites evidence from the audit series: SELFTEST-001, the Dropbox sweep and CATHEDRAL-ASSURANCE-002.

**MVP-001 copies no code from any earlier project.** Every line is new. Earlier projects supplied *design lessons*, and where a lesson was used it's named below. This keeps provenance simple: no inherited defects and no licensing ambiguity.

| Candidate | Evidence on record | Decision | Lesson used in MVP-001 |
|---|---|---|---|
| **VGI** (`V.-G.-I-` @ `36acf75`) | 68/68 at the pin as root; 6/6 reviewer attacks prevented; repo suite missed 9/29 protection mutants (7 killed by probes) | **Design reference** (best-qualified prior core) | Grant-then-owner architecture; prevention-asserting tests; state the joint-rollback limit openly; mutation-test the owner |
| **A717 Rust** (Dropbox) | Did not compile as shipped; dummy invariant; chain head = delta hash; R1 candidate 25/25, 5/5 reversion kills | **Not reused**; lesson adopted | Claimed post-state root checked against recomputation (CAT-I05); predecessor-chained execution commitment (CAT-I06) |
| **Chronicle** (cathedral-verified) | 15/15 adversarial checks reproduced | **Design reference** | Hash-chained journal; tamper suite (edit, reorder, delete, truncate) |
| **Chronicle MMR** | Python and Node pass 8,197/8,197 BLAKE3 vectors; same author | **Deferred**: MMR not needed for one linear journal | BLAKE3 with domain separation |
| **A717 disk replay v01–v03** | Chains verify and detect tamper; not byte-reproducible (timestamp inside the hash) | **Not reused**; lesson adopted | **Dual commitment**: deterministic `exec_n` with no clock, plus a separately signed observation |
| **Weaver_Os signed release** | Key substitution passed the in-package verifier; caught only by a pinned fingerprint; self-verifying package | **Lesson adopted** | Core verifies against **configured** issuer and anchor keys, never keys shipped beside the data (CAT-I01, anchor key test C16) |
| **Weaver_Os `verify-receipts.sh`** | False green: exit 0 with zero receipts | **Lesson adopted** | No silent skips: A09 fails if not run as root; A18 fails if verifier dependencies are missing; mutation baseline control |
| **Introspection Twin / Rekor** | Consistency resolved only after authenticating tree heads ourselves | **Lesson adopted** | Anchor checkpoints are signed and checked against the configured anchor key |
| **QR-002** | Strict decoding and contract errors found by exhaustive checks | **Lesson adopted** | One small normative encoding (`docs/CANONICAL_ENCODING.md`), re-implemented independently in Python |
| **Assurance Lab** | 32/32 finite-state campaign reproduced | **Method adopted** | Mutation-first qualification; every enforcement check has a mutant |
| **Cathedral Authority v0–v0.2** | 33/56/74 tests pass | **Deferred to roadmap 02** (policy layer) | — |
| **Schema Pack v0** | 37 pass | **Deferred** (typed contracts beyond SET) | — |
| **CAB-001** | Archive never recovered | **Rebuilt, not reconstructed.** MVP-001's S/A/J/Q transaction is a new implementation of the same goal | — |
| **ZOREL/AEGIS** | Runs in software; versions 3–5 HMAC fallback, "NOT post-quantum"; simulated latch | **Excluded** from MVP-001 (CAT-I14 not in scope) | — |
| **Sentinel-Substrate** | All three copies unbuildable (missing workspace root or crate) | **Excluded** until recovered | — |
| **cathedral-os-code-v6** | No lockfile; frost API drift | **Excluded**. Lesson: MVP-001 commits `Cargo.lock` and `rust-toolchain.toml` | — |
| **ANGELA, Quillan, Lumen, Δ717, T81VM/TAIOS** | Forks, untested or advisory | **Excluded** from the trusted path (untrusted proposers or optional adapters later) | — |
