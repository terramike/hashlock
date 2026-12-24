# HashLock wire format — FROZEN (HL-09)

Normative as implemented in `src/lib.mjs` (v1) and `src/lib-v2.mjs` (v2)
at the SOL re-review candidate commit. If code and this document ever
disagree, the code that the fixtures prove governs, and the disagreement
is a bug in this document. **No constant in this document may be renamed
or altered for branding or any other reason** — every value below feeds
signed bytes or key derivation; changing one bricks every existing
package. (Precedent: the challenge `MemoType` is the literal string
`SigLock`, the product's working name on the night the format was proven
live. It stays.)

## Common

- Package: a single JSON object. `format: "hashlock"`. Field sets are
  closed — unknown fields are rejected (`src/validate-package.mjs`).
- Binary fields are base64 (canonical, padded). Hex fields are uppercase.
- All AES is AES-256-GCM; the 16-byte GCM tag is appended to the
  ciphertext in a single `fileCt` / `wrappedKey` field.
- All HKDF is HKDF-SHA256 with a 32-byte output.

## v1 (`version: 1`, `src/lib.mjs`)

- Modes: `ecdh`, `self-sig`.
- AAD: the FILE cipher carries `hashlock:v1:<mode>:<rAddress>` (UTF-8)
  in both modes. The v1 `ecdh` WRAP cipher has **no AAD** (frozen as
  implemented; noted for the next format version, not changed here).
- `ecdh`: Ed25519→Curve25519 conversion of the recipient key; ephemeral
  X25519 keypair per lock; wrap key = HKDF(ikm = X25519 shared secret,
  salt = package salt, info = `hashlock-v1-wrap`); the random 32-byte
  file key is wrapped with AES-256-GCM under the wrap key
  (`wrappedKey` = 48 bytes: 32 wrapped + 16 tag; `wrapNonce` 12 bytes).
- `self-sig`: challenge = UTF-8 bytes of `HASHLOCK-SELF-V1:` followed by
  the raw 16-byte salt; file key = HKDF(ikm = the Ed25519 signature over
  the challenge, salt = package salt, info = `hashlock-v1-self`).
- Package fields: `format, version, mode, to, filename, size, created,
  salt (16), fileNonce (12), fileCt (>= 16)`, plus for `ecdh`:
  `ephPub (32), wrapNonce (12), wrappedKey (48)`.
- Seeds: Ed25519 family seeds only (`sEd…`); the seed TYPE is decoded
  and validated before derivation (HL-04). secp256k1 family seeds are
  rejected, never converted.

## v2 (`version: 2`, `mode: "xaman-hash"`, `src/lib-v2.mjs`)

- Challenge transaction (exact field schema — no other top-level fields
  are permitted in the signed blob; HL-02):
  `TransactionType: "AccountSet"`, `Account`, `Sequence: 0`,
  `Fee: "12"`, `LastLedgerSequence: 100000000`, and exactly one Memo:
  `MemoType = hex("SigLock")` (frozen, see above),
  `MemoData = hex("HASHLOCK-SELF-V2:" + hex(salt))` with salt 16 bytes
  (32 lowercase hex chars).
- Verification of a returned blob requires: exact schema (any extra
  field rejects), canonical re-encoding byte-equality, SigningPubKey
  derives to `Account`, signature verifies (Ed25519 over the raw
  canonical signing data; secp256k1 over its SHA-512Half — HL-03), and
  the recomputed txid equals the platform-reported txid when one is
  supplied.
- txid = SHA-512Half(`"TXN\0"` ‖ signed blob bytes).
- File key = HKDF(ikm = txid bytes, salt = package salt,
  info = `hashlock-v2-xaman`).
- AAD: `hashlock:v2:xaman-hash:<rAddress>`.
- Package fields: `format, version, mode, to, network`
  (`"TESTNET"` | `"MAINNET"`, exact case), `signingPubKey` (66-char
  uppercase hex, or `null` — Amendment A2), `filename, size, created, salt (16),
  fileNonce (12), fileCt (>= 16)`, optional `recovery` (HL-08, HL-G7-B).
- `recovery`, when present, is `"verified"` (a lock-time rehearsal
  reproduced the hash) or `"unverified"` (no rehearsal). It is
  **unauthenticated metadata**: it is NOT covered by the AEAD, so anyone
  can flip it in the package without affecting decryption, and it must
  never be treated as evidence that a rehearsal happened. A package
  with no `recovery` field is recovery-unverified. Tools must present
  it exactly that way (e.g. `recovery (unauthenticated): unverified —
  not evidence of rehearsal`).
- The txid is never a package field. It enters the tool only via
  `HASHLOCK_UNLOCK_HASH` or the no-echo local prompt (HL-07).

## Test vectors

`docs/test-vectors.json` — for each fixture (two live Xaman blobs, one
generated Ed25519, one generated secp256k1): the salt, the txid, and a
SHA-256 fingerprint of the HKDF-derived file key, sufficient for an
independent implementation to reproduce the txid and key-derivation
steps byte-for-byte.

## Amendment A1 — LastLedgerSequence (2026-12-24, production)

The pinned value above (100000000) is retained verbatim as the
historical record and remains the correct value for every package
locked before this amendment. It failed in production: mainnet's
ledger index passed 108M, so the value was already expired there, and
Xaman silently replaced it before signing; blob verification then
correctly refused the mutated challenge and the first mainnet lock
aborted. The challenge is never submitted — the field's only function
is to be identical at lock and unlock time.

Effective for new locks from this amendment:
- `LastLedgerSequence` is **4294967295** (the uint32 maximum).
- The package records the value it was locked with in a new optional
  field, `challengeLls` (integer 1..4294967295).
- A package WITHOUT `challengeLls` is a pre-amendment package and
  rebuilds its unlock challenge with 100000000.
- The proxy accepts an optional `lls` in the create body (validated
  the same way) so unlocks of legacy packages build the legacy
  challenge server-side; absent means the new value.

## Amendment A2 — signingPubKey may be null (2026-12-24, production)

`signingPubKey` is recorded evidence only: it plays no role in key
derivation, the AAD, or decryption, and no unlock path consumes it.
The browser lock flow reads it from the account's most recent ledger
transaction — but an account that has only ever signed off-ledger
(exactly what HashLock asks of it) has no transaction to read from,
and requiring the field made such accounts unable to lock from the
browser at all. Effective from this amendment:

- The field remains REQUIRED and present in every v2 package, but
  its value may be `null`, meaning "not recorded".
- The validator accepts `null` or a well-formed 66-char key; any
  other value remains invalid.
- The CLI is unaffected: it reads the key from the verified signed
  blob and always records the real value.

No other wire element changes: MemoType, domain strings, HKDF inputs,
AAD and field set are untouched, and pre-amendment packages remain
unlockable byte-for-byte.
