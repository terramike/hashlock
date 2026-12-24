# Filing — SOL HashLock audit, 2026-12-24

**Verdict: REVISE.** Target `terramike/hashlock @ aec69ae`. Governing
artifact: `docs/AUDIT-BRIEF.md`. SOL's full report and evidence are filed
byte-exact beside this note (REPORT.md, FINDINGS-DETAIL.md,
NEEDS-VALIDATION.md, findings.json; original zip retained by Alfred).
Mike pasted the verdict in the HashLock chat 2026-12-24 00:39 PT with his
appended instruction: "Go on fixes, adopt sols leans and interview my
parts." That appended go — not the verdict alone — authorizes the fix work.

## SOL's final ruling (verbatim)

> HashLock — REVISE
> V1 cryptographic concept — RETAIN
> V2 research direction — RETAIN
> Wallet-exclusive V2 confidentiality claim — REJECT
> Testnet development — CONTINUE
> Production qualification — HOLD
> Mainnet — HOLD

## What this verdict does and does not authorize

- It does NOT authorize mainnet anything, production use, or any release
  claim of wallet-exclusive v2 confidentiality (explicitly REJECTED).
- Testnet development continues. The engineering corrections (HL-02
  through HL-09) proceed on Mike's appended go.
- HL-01 (the v2 confidentiality boundary) is a product decision reserved
  to Mike; SOL's two acceptable directions are in the report. No v2
  design work that depends on that boundary proceeds until Mike rules.

## Alfred's independent spot-checks (2026-12-24, this VM, pinned deps)

SOL could not execute code in his sandbox; two of his source-level
findings were reproduced locally before any fix work:

- **HL-03 CONFIRMED.** A genuine Ed25519-signed challenge blob (xrpl
  Wallet, production challenge builder) fails `verifySignedBlob` with
  "signature does not verify." Root cause as SOL stated: Ed25519 is
  verified against the SHA-512Half digest; XRPL Ed25519 signs the raw
  canonical signing data. The live test account was secp256k1, so the
  live test never exercised this path.
- **HL-04 CONFIRMED.** A genuine secp256k1 family seed (`snh…`) passed
  to v1 `walletFromSeed` is silently accepted and derives an unrelated
  Ed25519 identity (observed: ED-prefixed key, address
  `rau9eLo5Tx4TKGvja79LdT5TmLiEms9zRu` for the test seed) instead of
  being rejected.

## Mike's ruling on HL-01 (2026-12-24 00:48 PT)

**Both, staged.** v2 ships as an honestly labeled wallet-assisted
bearer-secret lock — Xaman, the configured relay, and the user's device
are named inside the trust boundary in all product copy. Wallet-exclusive
confidentiality becomes a separate later mode, designed on its own, not
bolted onto v2. This settles HL-G1 for the staged path: the approved v2
confidentiality model is the bearer model, disclosed.

## Re-review battery owed to SOL (from the verdict)

HL-G1 approved v2 confidentiality model · HL-G2 exact challenge
verification incl. extra-field negatives · HL-G3 independent Ed25519 +
secp256k1 fixtures · HL-G4 strict seed/package parser tests · HL-G5
mocked Worker authorization/transport tests · HL-G6 secret-handling and
redaction tests · HL-G7 atomic file creation and recovery-failure tests ·
HL-G8 frozen wire specification + reproducible dependency verification.
No item in the battery requires a mainnet transaction.
