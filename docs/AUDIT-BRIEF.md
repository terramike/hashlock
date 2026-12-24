# HashLock — audit brief for SOL

> **Post-audit addendum (2026-12-24).** SOL's verdict was REVISE; the
> report is filed at `docs/audits/2026-12-24-sol/REPORT.md`. Finding
> **HL-01 rejected this brief's relay claim**: the design decision below
> stating that lock-time blob verification makes "the worst a relay can
> do is withhold service" is **false for confidentiality** — verification
> establishes integrity of the signed bytes, not their secrecy, and the
> relay (like Xaman itself) can obtain the signed blob and its hash,
> which are the key material. That bullet is marked superseded in place;
> the original wording is left standing as the record of what was
> claimed and audited. **Mike ruled HL-01 the same day: BOTH, STAGED** —
> v2 ships as an honestly labeled **wallet-assisted bearer-secret lock**
> (trust boundary: Xaman, the configured relay, and the user's device —
> see README "Security model" and spec §4), and wallet-exclusive
> confidentiality becomes a separate future mode (spec §11 roadmap; not
> designed yet). "Only your key opens it" is a v1-only claim.

**Product:** HashLock — lock any file to an XRPL rAddress.
v1: seed-held Ed25519 wallets (ECDH wrap + signature-derived self-lock).
v2: Xaman-held accounts, any key type, keyed by the **hash of a signed,
never-submitted transaction**.
**Author direction (Mike, 2026-12-23/24):** built in the open; simplicity
is the top product requirement; nothing mainnet until separately gated.
**This brief:** scope, claims, evidence, and the questions we most want
attacked. Everything cited is in this repo unless marked local-only.

## Claims and their evidence

1. **v1 crypto round-trips and rejects wrong keys.**
   `test/siglock.test.mjs` — 13 tests incl. negatives (wrong wallet,
   re-addressed package, flipped ciphertext byte, tampered salt,
   pubkey/address mismatch, secp256k1 rejection). Local proofs that
   preceded the build: `~/workspace/sigcrypt-proof/` (local-only).
2. **Xaman signs the pinned challenge without mutating it.**
   Live test 2026-12-23, real Xaman app, testnet account: both delivered
   blobs decode with zero changes to every pinned field (Sequence 0,
   Fee 12, LastLedgerSequence 100000000, Memo). Receipt:
   `docs/live-test-receipt-2026-12-23.json`; fixtures:
   `test/fixtures/xaman-sign1.hex`, `xaman-variant.hex` (real blobs).
3. **Xaman signing is deterministic in practice.**
   The identical challenge was signed 8 times in the research phase and
   produced the identical tx hash every time; the production challenge
   added 3 more identical hashes (lock, rehearsal, unlock). Note the
   test account is **secp256k1** — determinism here is stack behavior
   (RFC 6979-style), not a spec guarantee. Flagged as a standing risk.
4. **The tx hash is usable key material, and only it opens the file.**
   `test/siglock-v2.test.mjs` — HKDF(txid) → AES-256-GCM round-trip with
   the real sign-#1 hash; the variant challenge's hash is rejected;
   the txid never appears in the package (asserted by test).
5. **The full production path works end-to-end.**
   2026-12-23 ~23:53–23:57 PT, shipped CLI, testnet: `lock-xaman`
   (blob verified by the CLI itself) → rehearsal (pasted hash matched)
   → `unlock-xaman` (pasted hash decrypted; output sha256 identical to
   the lock-time plaintext). Recorded in `docs/v2-spec.md` §10.
6. **Repeat-payload delivery is unreliable — and the design routes
   around it.** Identical-repeat payloads delivered 0/3 in the live test
   despite correct on-device signing; novel payloads delivered 2/2.
   v2 unlock therefore never needs the blob: Xaman displays the hash
   after signing, the user pastes it, the hash is the key. Also why the
   CLI deletes the payload once it has the hash (spent requests were
   lingering in the user's Xaman Events).

## Design decisions on the record

- **Hash-keyed, not signature-keyed** (the pivot, claim 6).
- **The txid is a bearer secret**: never stored in a package, never
  logged, accepted only via env var or interactive prompt — never a CLI
  argument. Spec §4.
- **Lock-time blob verification is mandatory** (mutation check, key
  derivation check, signature verification, txid recompute). This is
  what makes an untrusted payload relay safe for integrity: the worst a
  relay can do is withhold service. Spec §5.1, §7.
  **[SUPERSEDED 2026-12-24 — the last sentence is wrong for
  confidentiality and was rejected as HL-01: verification proves the
  bytes are what the wallet signed; it does not keep them secret from
  the relay that carried them. See the addendum at the top of this
  brief.]**
- **Rehearsal is opt-in** (`--rehearsal`), never default — Mike's ruling:
  streamlined wins.
- **Per-user Xaman credentials**; direct API or a user-hosted proxy
  Worker (`xaman-proxy/`). A leaked Xaman app pair can only create sign
  requests.
- **MAINNET is fenced** behind `HASHLOCK_ALLOW_MAINNET=1` in the CLI; first mainnet lock is a
  separate authorization.
- **`MemoType: 'SigLock'` is a frozen wire constant** — the working name
  inside the signed bytes of the first live test. Documented in the spec
  §2 header note and README. Signed bytes don't get renamed.
- **Preflight bug, owned**: the first account preflight read a
  counterparty's (faucet's) key from the account's history and reported
  the account as Ed25519; it is secp256k1. Fixed the same night
  (self-signed txs only); recorded in the receipt and research note.

## Questions we most want attacked

1. Is HKDF(txid) sound as the sole key source? (txid = SHA-512Half of
   prefix ‖ signed blob; the blob includes the deterministic signature.)
   Any preimage/length-extension angle we're missing?
2. Is the pinned challenge really unsubmittable and harmless on every
   account shape (funded/unfunded, mainnet start-sequence rules,
   regular-key accounts)? What breaks if an account's start sequence
   is 0 (brand-new account) — should the tool refuse such accounts?
3. The mutation check compares the pinned field subset
   (`PINNED_FIELDS` in `src/lib-v2.mjs`). Is the subset complete — can
   Xaman add a field (NetworkID, SigningPubKey pre-fill, a second Memo)
   that our comparison misses but that changes the hash between lock
   and unlock?
4. AAD binds mode + address. Sufficient binding? Should the package
   format or network also be bound in?
5. The unlock hash transits a chat/prompt on its way from Xaman to the
   tool (spec §9.4). Is the stated risk honest and complete? Any way to
   shorten that hop without a resident app (out of scope by design)?
6. v1: any flaw in the Ed25519→Curve25519 ECDH wrap, or in reusing the
   salt as HKDF salt for both wrap and (self-sig) key derivation?
7. Package JSON parsing: any injection or type-confusion risk in
   `unlock`/`unlockXaman` on a hostile package file?

## Out of scope for this audit

- The throwaway test harness (`xaman-test/`, local-only, not in this
  repo) and the test Worker that carried the live test.
- Tangem-backed Xaman accounts (untested; documented LLS-overrule case).
- Anything mainnet: no mainnet payload has been created with this code.

## State at brief time

25/25 tests green (`npm test`), Node ≥ 20, deps pinned
(@noble/curves 1.9.7, @noble/hashes 1.8.0, xrpl ^4.7.0,
ripple-binary-codec 2.11.1). Repo public from this commit — windows open.
