**Named HashLock by Mike, 2026-12-24.** "SigLock" below is the working name used during research and the live test; it survives only as the frozen MemoType wire constant in the signed challenge bytes.
# SigLock v2 research — can Xaman signing key a file?

**Question (Mike, 2026-12-23):** seed signing in v1; Xaman signing as v2, if possible.
**Answer, short:** plausible, not proven. The cryptography is deterministic; the
open risk is Xaman's payload handling, and only a live test with the real app
settles it. Nothing in v2 should be built until that test passes.
Researched 2026-12-23. No Xaman account, API key, or wallet was touched.

## Why v2 needs a different route than v1

v1's send-to-address mode converts the recipient's Ed25519 key to Curve25519
and does ECDH. That conversion needs the recipient's **secret**, and Xaman
never exposes it. So v2 must use v1's other pattern — the *self-sig* pattern:
a deterministic signature over a fixed challenge is HKDF'd into the file key.
With Xaman, the "signature" would be the `TxnSignature` of a crafted,
never-submitted transaction whose Memo carries the challenge.

## What the evidence says

**1. The crypto layer is deterministic — proven locally.**
Ed25519 signing is deterministic by design. `docs/xaman-spike.mjs` signs a
fully-pinned XRPL transaction twice with a throwaway xrpl.js wallet:
byte-identical signed blobs, identical `TxnSignature` fields. Changing any
signed field by the minimum amount (`LastLedgerSequence` +1, Fee 12→13)
changes the blob. **So: same signed bytes in → same signature out, every
time. The whole v2 question is whether we control the signed bytes.**

**2. Xaman has no arbitrary-message signing.**
XRPL-Connect's docs state it flatly for the Xaman adapter: "Arbitrary message
signing is not supported". The wallet-kit adapter spells out
the consequence: "Xaman does **not** return a compact ECDSA/Ed25519
signature. Instead it creates a `SignIn` payload with the message encoded as
a hex Memo … and returns the signed transaction blob as the proof",
and warns the proof "is an XRPL transaction blob, not a bare signature".
That's fine for us — a blob is enough, we can decode it and take the
`TxnSignature` — but it means v2 signs *transactions*, never raw challenges.

**3. Sign-only payloads exist and return the signed blob.**
Xaman payload options include `submit`, and production code
uses exactly our shape: create a payload with `options: { submit: false}`,
then read the signed transaction hex from the resolved payload's
`response.hex`. So "sign this, submit nothing, hand me the blob"
is a real, used Xaman flow — not a hack we're inventing.

**4. The risk: Xaman may mutate the fields we need frozen.**
Two independent sources say the returned transaction is not guaranteed to be
the transaction you sent:

- The xrpl-connect Xaman adapter has an option
`maxLastLedgerSequenceExtension` — "Maximum ledgers Xaman may extend a
supplied `LastLedgerSequence` in sign-only requests. Default: `50`; use
`0` for exact preservation". Adapters don't build guards
like that for behaviour that never happens.
- Xaman's own issue tracker documents a case where, for Tangem-card signing,
Xaman overruled a developer-supplied `LastLedgerSequence` — and the
reporter's complaint is precisely that this breaks "the rule that the
payload outcome must match the developer's intent".

Any field Xaman fills or extends at sign time (Sequence, Fee,
LastLedgerSequence, NetworkID) is a field that can differ between the lock
signing and an unlock signing months later — and per the spike, one digit of
difference produces a completely different key and a bricked file.

**5. What we can pin, and the design that follows.**
A v2 challenge transaction would pin *every* signed field: TransactionType
(`AccountSet`, no set/clear flags — a no-op), Account, Sequence, Fee,
LastLedgerSequence, Flags (tfFullyCanonicalSig), SigningPubKey (empty), and
the challenge in a Memo (`SIGLOCK-SELF-V1:` + per-file salt, hex-encoded).
Two deliberate choices to test:
- **Pin Sequence to a past value** (e.g. 0 once the account has moved past
it): the blob can then never validate if anyone ever submits it — the
challenge transaction is unsubmittable by construction.
- **Record the SigningPubKey** in the package and verify on unlock that the
same key signed (protects against a regular-key change silently changing
the key material).

## Verdict

| Layer | Status |
|---|---|
| Ed25519 determinism | ✅ proven locally (spike) |
| Sign-only Xaman payload returning a blob | ✅ documented + used in production code |
| Extracting a stable key from the blob | ✅ follows from 1+2, same as v1 self-sig |
| Xaman returning the *identical* blob for an identical pinned payload, twice | ❓ **unproven — the v2 gate** |
| Long-term stability across Xaman app updates | ⚠️ inherent risk, see below |

## The one test that settles it (needs Mike + his Xaman)

Throwaway/testnet only, per standing gates. Nothing here is built yet.

**The account: Mike's existing Xaman testnet account is fine — better than
a fresh one** (Mike asked, 2026-12-23), provided it passes preflight:

- It has already transacted (Sequence > 0), so a challenge pinned to
Sequence 0 can never validate even if it were somehow submitted.
- The test is sign-only (`submit: false`): nothing is submitted, no fee is
charged, no funds move, the account does not change.
- Conditions: the signing key must be **Ed25519** (not secp256k1, not a
Tangem card — Tangem is exactly the documented LastLedgerSequence-overrule
case), master key not disabled. A set RegularKey isn't a blocker but gets
recorded: the test notes which key actually signed.
- Preflight is built and read-only: `node docs/xaman-preflight.mjs
<rAddress>` checks all of the above from public testnet data (verified live
2026-12-23 — it correctly flagged a secp256k1 testnet account and an
unfunded one). Mike supplies just the rAddress; no seed ever.

**The harness runs through Cloudflare, not this VM.** Established
2026-12-12 (XAO Passport work): this VM's egress gets WAF 403 on every
xumm.app path, while a throwaway Cloudflare Worker reached the Xaman API
cleanly with valid credentials. So the payload-creating harness is a
throwaway Worker in that same proven shape.

1. **Credentials: Mike chose his existing personal Xaman app (2026-12-23).**
Reality check the same day: no personal-app pair is retrievable by Alfred —
there is no `~/.xrpl/xaman.env` on this VM (the September plan to create one
was never approved), and the pairs that exist (eLudu5, XAO Passport) live
only as write-only Cloudflare Worker secrets. So Mike supplies the pair at
test time from his Xaman dev console / password manager, entered as secrets
on the throwaway test Worker — never in chat, never in a file Alfred keeps.
Risk note, from the XRPL-skill record: a leaked Xaman API key can only
create sign requests (push notifications), it cannot sign or move funds.
**The harness is built and validated** (`xaman-test/`: thin token-gated
Worker proxy + local driver; offline validation confirms its PASS and FAIL
paths both behave). What remains is deploy + secret entry + the address.
2. Preflight Mike's existing testnet account (above).
3. We create payload #1: the fully-pinned challenge transaction above,
`options.submit: false`, testnet forced. Mike signs it in Xaman.
4. We capture `response.hex`, decode it, and record (a) every decoded field
vs. what we sent, (b) the `TxnSignature`.
5. Payload #2, byte-identical to #1. Mike signs again.
6. **PASS:** decoded fields identical to sent (no mutation) *and*
`TxnSignature` identical across both signs. v2 is buildable as designed.
**FAIL (mutation):** v2 as designed is dead; the fallback is a different
trust model — Xaman signature as an *ownership proof* gating a key held
elsewhere — which is a product decision for Mike, not a silent pivot.
7. Repeat step 5 a day later (ideally after an app restart) before trusting
it with anything real.

## Live test result — 2026-12-23 (Mike's existing Xaman testnet account)

Full receipt: `xaman-test/receipt-2026-12-23.json`. Account
`r5C18kwmzhzMeTusLWz9L8CJFqN56Fqqf` (testnet). Harness: throwaway Worker
`siglock-xaman-test` + local driver; Mike supplied his personal Xaman app
pair as Worker secrets (the app shows in Xaman as "eLudu5").

**Corrections to the plan above, learned live:**
- The test account's master key is **secp256k1** (`029A3D…`, verified to
derive to the address), not Ed25519. The preflight's Ed25519 report was
Alfred's bug: it read the SigningPubKey from the only tx in the account's
history — a faucet payment *to* the account, signed by the faucet. The
account had never signed a testnet tx before this test. Preflight fixed:
only self-signed txs are trusted; otherwise key type = unknown.
- The pinned tx carries **no Flags field**: Xaman rejected the first
payload (error 622 — AccountSet must use SetFlag/ClearFlag over the legacy
Flags field). Xaman validates payload semantics; it does not blind-sign.

**Crypto layer — PASS, with receipts:**
- Both delivered blobs decode with **zero field mutations**: Sequence 0,
Fee 12, LastLedgerSequence 100000000, Memo all preserved. The
LLS-extension risk (item 4) did **not** materialize.
- Identical challenge signed 7 times (across payloads #1–#3): the app
displayed the identical tx hash `92E926…1794` every time. Xaman's
secp256k1 signing is deterministic in practice (RFC 6979-style) —
demonstrated, though not an algorithm-spec guarantee like Ed25519.
- Both delivered signatures verify cryptographically. HKDF over sign #1's
TxnSignature → AES-256-GCM round-trip byte-identical; the variant
challenge's signature is rejected as key material. The delivered
TxnSignature is fully usable as the v2 file key source.

**Delivery layer — SPLIT, and it's the new gate:**
- Novel payloads: 2/2 delivered their signed blob on the first sign
(#1 salt-aa, #4 salt-bb variant).
- Identical-repeat payloads: 0/2 delivered (#2, #3), despite successful
on-device signing with the correct hash shown. #2 was resolved by the
platform as *unsigned*; #3 sat in the app's Events as an open request.
Leading hypothesis: platform/app dedup on the identical signed blob;
alternative: stuck local request state. Mechanism not established.

**Consequence:** the original step-6 PASS criterion (two delivered blobs,
identical) was not met — not because the signatures differ (they don't;
the hashes prove it) but because the repeat signatures were never handed
back. v2's unlock *is* a repeat signature, so this is the deciding
question. Step 7 is now the gate: a **delayed** repeat (next day, fresh
session) of payload #1's exact content. Delivers → v2 viable with a
same-session-repeat caveat. Jams → v2 as designed is not viable on Xaman;
fallback trust model is Mike's decision.

**Resolution — same night, Mike's call ("keep going until we get it or
pin v2", then "spec it and prep it for production"):** a fourth repeat
payload (#5 overall, after a cancel + fresh app session) also signed
correctly and also did not deliver — repeats went 0/3. But the repeats
were never actually needed: **Xaman displays the signed transaction's
hash after every signing**, and every repeat displayed the verified hash.
v2 was therefore re-specified as **hash-keyed** (key = HKDF(tx hash);
spec: `docs/v2-spec.md`): unlock needs only the displayed hash, pasted by
the user — the delivery jam is routed around entirely, and the delayed
repeat test is moot. v2 was built to that spec the same night and the
full production path ran live on testnet: lock (blob delivered + verified
by the CLI) → rehearsal (repeat signing, pasted hash matched) → unlock
(pasted hash decrypted, byte-identical). The step-7 delayed-repeat
question remains technically open but no longer gates anything.

## Standing risk even if the test passes

v1 seed files depend only on mathematics. v2 Xaman files would also depend
on a vendor app's signing behaviour staying byte-stable across updates. A
future Xaman change to autofill/extension behaviour would brick existing v2
files with no recovery path (there is no seed to fall back to). That risk
belongs on the package format and the README if v2 is ever built — stated,
not buried.
