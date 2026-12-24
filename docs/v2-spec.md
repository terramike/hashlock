# HashLock v2 — Xaman signing (hash-keyed) — SPEC v1.0

**The normative wire format is `docs/WIRE-FORMAT.md`.** Where this spec
and WIRE-FORMAT.md ever disagree on a constant, field, or encoding,
WIRE-FORMAT.md governs (it is written from the code the fixtures prove);
this document explains the design around it.

**Name: HashLock** (Mike, 2026-12-24 — self-explanatory beats clever; the
file key literally is derived from the hash). One frozen exception: the
challenge's `MemoType` is the literal string `SigLock`, the working name
in the signed bytes of the first live test (2026-12-23). It is a wire
constant, verified against real Xaman fixtures; brand names never rename
signed data.

**Status:** spec for production build. Authorized by Mike 2026-12-23 ("spec it
and prep it for production") after the live testnet test the same night
(receipt: `xaman-test/receipt-2026-12-23.json`, research: `docs/v2-xaman-research.md`).
**Gates that remain Mike's, unchanged:** nothing published or pushed without
his word; the first live *mainnet* lock is a separate go; seeds/keys never in
chat; `~/.xrpl/policy.json` untouched.

## 1. What v2 is

HashLock v1 locks a file to a seed-held Ed25519 wallet. v2 locks a file to a
**Xaman-held account** — any key type (Ed25519 or secp256k1), no seed ever
leaves the phone. The user signs a crafted, never-submitted transaction in
Xaman; the **hash of the signed transaction** is HKDF'd into the file key.

Why the hash and not the signature (the design pivot, proven 2026-12-23):
Xaman's platform reliably delivers the signed blob for a payload's *first*
signing, but identical-repeat payloads signed successfully on-device were
not delivered back (0/3 across the live test). The app, however, **displays
the transaction hash after every signing** — 8/8 signings of the test
challenge showed the identical, verified hash. The hash commits to the
signature, so it is equivalent key material — and it is available on every
unlock, delivered or not.

## 2. The challenge transaction (pinned, byte-exact)

```json
{
  "TransactionType": "AccountSet",
  "Account": "<rAddress>",
  "Sequence": 0,
  "Fee": "12",
  "LastLedgerSequence": 100000000,
  "Memos": [{ "Memo": {
      "MemoType":  hex("SigLock"),
      "MemoData":  hex("HASHLOCK-SELF-V2:" + hex(salt))
  }}]
}
```

- `salt` = 16 random bytes per file, generated at lock, stored in the package
  (base64). Its lowercase hex form (32 chars) goes in the Memo.
- **No `Flags` field.** Xaman rejects one on AccountSet (error 622, live
  2026-12-23); the signer applies tfFullyCanonicalSig itself.
- Sequence 0 + far-future LastLedgerSequence: on any account whose start
  sequence is past 0 the blob can never validate — unsubmittable by
  construction. Payloads are always created `submit: false`.
- Every field above is part of the signed bytes; any change changes the
  hash and therefore the key. The package stores everything needed to
  rebuild this transaction byte-identically (account, salt, network).

## 3. Key derivation

```
txidBytes = SHA-512Half( 0x54584E00 ‖ signedBlobBytes )     // the XRPL tx id
fileKey   = HKDF-SHA256( ikm = txidBytes, salt = salt,
                         info = "hashlock-v2-xaman", len = 32 )
cipher    = AES-256-GCM, random 12-byte nonce,
            AAD = "hashlock:v2:xaman-hash:<rAddress>"
```

## 4. The txid is a bearer secret

The txid **is** the key source. Therefore:

- It is **never stored** in the package, a receipt, a log, or a file.
- It is held in memory only, for the duration of one lock/unlock operation.
- At unlock it is entered exactly once, **on the user's own machine**:
  via the tool's local no-echo prompt, or the local `$HASHLOCK_UNLOCK_HASH`
  environment variable. It must **never be sent through agent chat or any
  messaging channel** — a hash sitting in a chat transcript is key
  material sitting in a transcript. It is single-purpose and worthless
  for anything except this one file.
- CLI input only via `$HASHLOCK_UNLOCK_HASH` or the local no-echo
  prompt — never a command-line argument (same rule as seeds), never
  chat.
- Anyone holding a package **and** its txid can open the file. The package
  alone reveals nothing (see §6 for what it does contain).

**Security model (ruled by Mike, 2026-12-24, adopting SOL audit HL-01):
v2 is a wallet-assisted bearer-secret lock — NOT wallet-exclusive
encryption.** The wallet's signature creates the lock, but the resulting
txid is a bearer secret that the wallet does not exclusively hold. The
following are **inside the v2 confidentiality boundary** — each can
obtain the signed blob or its hash, and therefore the key material:

- **Xaman** — creates the payload, returns the signed blob, displays the
  hash.
- **The configured relay** — the Xaman API path, or the user-hosted
  proxy (§7) when one is configured. Lock-time blob verification (§5.1)
  gives integrity *against* a relay — the returned bytes are exactly
  what the wallet signed — but it cannot give confidentiality *from* a
  relay: the relay sees the blob by design.
- **The user's device** — the phone displaying the hash and the machine
  where the hash is entered; the hash passes through both in the clear.

Any claim wording for v2 must say "wallet-assisted bearer-secret lock."
"Only your key opens it" is a v1 (seed-held) claim and must never be
applied to v2. Wallet-exclusive confidentiality for Xaman-held accounts
is a separate future mode (§11 roadmap) — not a property of this design,
and not obtainable by adjusting the KDF: the input's distribution, not
the derivation, is the boundary.

## 5. Flows

### 5.1 Lock
0. **Account eligibility is established BEFORE any payload exists**
   (HL-G2-A), and **re-established fresh before EVERY signing request**
   — the initial lock, a rehearsal, and every unlock (HL-G2-A.1). An
   account eligible at lock time may not be eligible later, and neither
   the direct transport nor a rehearsal inherits an earlier check. The
   tool queries the account's live state (`account_info` on the
   network's public RPC) and refuses — before any Xaman request —
   unless: the account exists, its live `Sequence` is an integer **> 0**,
   and its master key is **not disabled**. Regular-key-only accounts
   (master disabled) are unsupported and rejected with that explanation:
   the file's key is bound to the master key's signature, so an account
   that cannot sign with its master key cannot be a HashLock account.
   The RPC evidence itself is validated strictly: HTTP success, a
   result with status `success` from a **validated** ledger, the exact
   requested account identity, and present, well-typed `Sequence` and
   `Flags` — a missing field is never defaulted into a passing value
   (an unknown master-key state is not an enabled master key). The
   proxy Worker performs the identical check server-side before
   creating a payload.
1. Agent generates the salt, builds the challenge (§2), creates a Xaman
   payload (`submit:false`, `expire:15`, `force_network` = package network)
   using the user's own Xaman app credentials (§7).
2. **Pre-sign verification — the complete comparison procedure.** Before
   presenting the signing URL, the tool prints the exact expected
   challenge: TransactionType `AccountSet`; the Account; Sequence 0;
   Fee 12 drops; LastLedgerSequence 100000000; **exactly one Memo**,
   with MemoType `SigLock` and the full MemoData string; and **no other
   fields anywhere in the transaction**. The user compares EVERY item
   against what Xaman displays before signing. **The refusal rule: if
   Xaman does not let the user inspect any of these fields, or shows
   anything extra or different, the user must NOT sign** — a field
   added before signing becomes part of a valid signature, so an
   uninspectable field is an unverifiable one. What makes this
   trustworthy: the challenge is constructed from parameters
   (by the user's own proxy Worker, or by the local tool on the direct
   path), and the user's comparison in Xaman is against the tool's
   printed summary — **pre-sign content trust rests on that construction
   + comparison, not on any relay's say-so**. The signed blob is then
   verified field-exact after signing (§5.1 step 4).
   Why the signed challenge cannot be submitted for an eligible account:
   it pins `Sequence: 0` while the account's live sequence is > 0
   (step 0), so the ledger would reject it as stale. Nothing can rescue
   it: adding a `TicketSequence` (or any field) changes the signed
   bytes and invalidates the signature, and the exact-schema verifier
   (§5.1 step 4) rejects any extra field regardless.
3. User opens the payload in Xaman (account + network matching the package)
   and signs. Nothing is submitted; no fee; no account change.
4. Agent polls for the resolved payload and takes `response.hex`. On this
   first signing, delivery is the reliable path (2/2 live).
5. Agent verifies the blob before trusting it — all four checks mandatory:
   a. every pinned field matches the sent transaction exactly (no mutation);
   b. `SigningPubKey` derives to the account (both key types supported);
   c. the signature verifies over the signing hash;
   d. the recomputed txid equals the platform-reported `txid`.
   Any failure → abort, no package written.
6. Agent derives the key (§3), encrypts, writes the package (§6). The txid
   is dropped from memory.
7. **Rehearsal (OPT-IN, `--rehearsal` — Mike ruled 2026-12-24: streamlined
   by default, no rehearsal):** eligibility is re-checked fresh
   (step 0), then the agent creates a second, identical payload; user
   signs again and enters the displayed hash at the local no-echo
   prompt; agent compares it (in memory) to the lock hash. Match → the
   unlock path is shown to reproduce **at that moment**, before the
   user relies on the file. That is all a rehearsal proves: it cannot
   guarantee that future Xaman or wallet software will keep producing
   the identical hash for the identical challenge. Mismatch → abort
   and destroy the package. Available for high-value files; never the
   default flow.

### 5.2 Unlock
1. Agent reads the package, establishes the account's eligibility
   FRESH (§5.1 step 0 — an unlock is a signing request, and eligibility
   is never inherited from lock time), rebuilds the challenge
   byte-identically, creates a payload, and — as at lock — prints the
   complete expected challenge for the user to compare in Xaman before
   signing, under the same refusal rule (§5.1 step 2).
2. Xaman displays the hash. The user enters it **on their own machine**
   at the tool's local no-echo prompt (or via the local
   `$HASHLOCK_UNLOCK_HASH` env var) — never through agent chat (§4).
   (If the payload happens to resolve with a blob, the agent extracts the
   txid itself and the manual entry is unnecessary — same key either way.)
3. Agent normalizes the hash (trim, uppercase, must be 64 hex chars),
   derives the key, decrypts. GCM authentication is the verdict on the
   KEY: success proves **possession of the correct decryption
   material** — the entered hash is the one the file was locked with.
   It does not by itself prove that a fresh wallet signature was just
   made (the hash is a bearer secret; whoever holds it, whenever they
   obtained it, derives the same key). Failure = clean error, nothing
   written.
4. **Events cleanup:** the moment the agent has the hash, it DELETEs the
   payload (best-effort). A signed request that never resolves otherwise
   lingers in the user's Xaman Events until expiry — observed live
   2026-12-23 ("still stuck in Events"); with the hash in hand the request
   is spent, so the product clears it itself.

## 6. Package format (v2)

```json
{
  "format": "hashlock", "version": 2, "mode": "xaman-hash",
  "to": "<rAddress>",
  "network": "TESTNET" | "MAINNET",
  "signingPubKey": "<hex, as returned at lock — public, on-chain data>",
  "filename": "<optional>", "size": 0, "created": "<ISO>",
  "salt": "<base64 16B>", "fileNonce": "<base64 12B>", "fileCt": "<base64>"
}
```

The optional `recovery` field (`"verified"` | `"unverified"`, §5.1
step 7) is **unauthenticated metadata**: it is not covered by the AEAD,
anyone can flip it without affecting decryption, and it must never be
presented as evidence that a rehearsal happened. A package without the
field is recovery-unverified. See `docs/WIRE-FORMAT.md`.

`signingPubKey` is recorded so unlock can warn *before* signing if the
account's current key differs from the lock-time key (e.g. a regular-key
rotation — which changes the signature, the hash, and bricks the file; the
warning is the user's chance to switch back first). It is public data and
is **not** key material: the key comes only from the txid (§4).

## 7. Credentials & transport (per-user, local-first)

- Payload creation needs a Xaman app API key/secret pair. Following the
  Airlock rule — individuals run their own — **each user supplies their own
  Xaman app credentials** to their own agent: `$XAMAN_API_KEY` /
  `$XAMAN_API_SECRET`, or the vault. Never in a package, never logged.
  (Scope of a leaked pair, stated exactly: it **cannot sign or move
  funds** — signing happens only in the user's Xaman, by the user's
  hand. It is still a real credential, not a harmless one: it can
  create sign requests under the app, and it can read back or delete
  payloads created under the app — including their returned signed
  blobs, which are v2 key material. Guard it accordingly.)
- Transport: direct to `https://xaman.app/api/v1/platform/payload` when the
  agent's network can reach it. When it cannot (this VM's egress is
  WAF-blocked by xumm.app, proven 2026-12-12 and again 2026-12-23), the
  agent talks to a **user-hosted proxy**: `xaman-proxy/worker.mjs`, a thin
  token-gated Cloudflare Worker the user deploys to *their own* Cloudflare
  account with *their own* Xaman secrets as Worker secrets. Agent-side
  config: `$HASHLOCK_XAMAN_PROXY_URL` + `$HASHLOCK_XAMAN_PROXY_TOKEN`.
  The proxy holds no state — but "sees only payload traffic" must not be
  read as "sees nothing sensitive": payload traffic includes the signed
  blob and its hash, which ARE the v2 key material (§4). Whoever operates
  the relay is inside the v2 confidentiality boundary.
- The agent never signs anything. Signing happens only in the user's Xaman,
  by the user's hand, per payload.

## 8. Key-type support

v2 is key-type agnostic — the signature is never used directly, only its
hash. Ed25519 and secp256k1 accounts both work (the live test account is
secp256k1). Determinism is required either way: it is a spec guarantee for
Ed25519 and demonstrated stack behavior (RFC 6979-style, 8/8 identical
hashes) for Xaman's secp256k1 signing. Tangem-backed accounts are out of
scope until separately tested (the documented LLS-overrule case was
Tangem).

## 9. Risks (stated, not buried)

0. **Confidentiality boundary (HL-01).** v2 is a wallet-assisted
   bearer-secret lock: Xaman, the configured relay, and the user's device
   all can obtain the signed blob or its hash, and package + hash = the
   file. v2 must never be described as wallet-exclusive encryption. See
   §4 for the full model and §11 for the future exclusive mode.
1. **Vendor behavior.** v2 depends on Xaman (a) signing the pinned fields
   without mutation — verified tonight, both blobs clean, LLS preserved;
   (b) deterministic signing — verified 8/8 tonight; (c) displaying the tx
   hash after signing — verified 7/7 repeat displays tonight. A future
   Xaman change to any of these can brick v2 files. The lock-time
   rehearsal (§5.1 step 7) catches (a)+(b) per-file at lock; (c) is exercised
   by the rehearsal's paste step as well.
2. **Key rotation.** Setting a regular key, disabling the master, or moving
   the account to a different signing key after lock changes the hash →
   the file will not open until the original key signs again.
   `signingPubKey` in the package exists to warn about exactly this.
3. **Repeat-delivery jam.** Irrelevant to the hash flow (unlock never
   needs the blob), but recorded: identical-repeat payloads were not
   delivered 0/3 in the live test; first-sign payloads delivered 2/2.
4. **Hash handling.** The hash is entered only on the user's own machine
   — the local no-echo prompt or the local env var (§4). It must never
   travel through agent chat or any messaging channel: a hash in a chat
   log is key material sitting in a transcript, and it opens that one
   file — nothing else, ever.

## 10. Production build list — ALL DONE 2026-12-23

- [x] `src/lib-v2.mjs` — challenge build, blob verification, txid, KDF,
      lock/unlock. Key-type-agnostic address derivation.
- [x] `src/xaman-client.mjs` — payload create/poll; direct + proxy
      transports; credentials from env only.
- [x] CLI — `lock-xaman`, `unlock-xaman`, `info` v2 fields; hash via env /
      prompt only. MAINNET gated behind `HASHLOCK_ALLOW_MAINNET=1`.
- [x] `xaman-proxy/worker.mjs` + deploy README — productionized from the
      tested throwaway (same code shape that passed live).
- [x] `test/siglock-v2.test.mjs` — fixtures are tonight's **real** Xaman
      blobs (testnet): verification, txid recompute, mutation detection,
      round-trip, wrong-hash rejection, both key types' address derivation.
      Suite total 25/25 (v1 13 + v2 12).
- [x] README v2 section, incl. §9 risks in short form.
- [x] **Live testnet end-to-end via the production code path, 2026-12-23
      ~23:53–23:57 PT:** `lock-xaman` (payload 9341b319 — blob verified by
      the CLI: zero mutations, valid signature) → rehearsal (payload
      63ab7341 — pasted hash matched the lock hash, CLI-confirmed) →
      `unlock-xaman` (payload 0cd687a0 — blob window elapsed as expected
      for a repeat, pasted hash `EEBFA6…` decrypted the file; output
      sha256 `563d5cec…` = lock-time plaintext sha256, byte-identical).
      The unlock hash was produced identically across 3 signings of the
      production challenge, on top of the night's earlier 8/8.

## 11. Decisions recorded / open

- Recorded: hash-keyed (not signature-keyed); per-user credentials;
  user-hosted proxy; secp256k1 in scope; Tangem out.
- Ruled by Mike 2026-12-24: **rehearsal is opt-in, never default**
  (streamlined wins); **the product clears spent requests from Xaman
  Events itself** (payload DELETE after the hash is in hand); **simplicity
  is the top product requirement**; name to be self-explanatory with
  Latin roots (his pick from candidates).
- Ruled by Mike 2026-12-24 (SOL audit HL-01, **BOTH, STAGED**): v2
  ships as an honestly labeled **wallet-assisted bearer-secret lock**
  (§4 security model); wallet-exclusive confidentiality becomes a
  separate later mode instead of a claim on this one.
- **Roadmap — exclusive mode (future, separate mode; NOT designed
  yet):** wallet-exclusive confidentiality for Xaman-held accounts. It
  requires a source of key material that the signing services (Xaman,
  any relay) never see — a local key agreement or an independent
  user-held secret are possible directions, unexamined. No design work
  is authorized by this spec; it is recorded here so the boundary of
  the current design stays explicit.
- Open for Mike: first mainnet lock (a separate go — the testnet
  production-path test is green); publishing/sharing route.

## Amendment A1 — LastLedgerSequence (2026-12-24)

§2's pinned `LastLedgerSequence: 100000000` is superseded for new
locks: the value was already expired on mainnet (ledger >108M), Xaman
replaced it before signing, and verification refused the mutation —
the first mainnet lock failed on this. New locks use 4294967295 (the
uint32 maximum; the challenge is never submitted, so the field only
needs to be identical across time). Packages record their value in
the optional `challengeLls` field; a package without it rebuilds with
the legacy 100000000, keeping every pre-amendment package unlockable.
Full text: docs/WIRE-FORMAT.md, amendment A1.
