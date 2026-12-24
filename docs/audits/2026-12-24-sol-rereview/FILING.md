# Filing — SOL HashLock re-review, 2026-12-24

**Verdict: REVISE — confined residuals.** Target `terramike/hashlock @
ccede44`. Mike pasted the verdict in the HashLock chat 2026-12-24 00:59 PT
with his appended instruction: "Go on fixes and adopt leans." That
appended go authorizes the confined correction round below — nothing
else. (One block of mermaid-diagram CSS from SOL's chat UI arrived inside
the paste between the HL-G5-A paragraphs; it is UI artifact noise, not
audit content, and is omitted from this filing.)

## SOL's final ruling (verbatim)

> HashLock @ ccede44 — REVISE
> Mike's staged confidentiality model — ACCEPTED
> Original Ed25519 verification defect — CLOSED — SOURCE
> Original seed-type defect — CLOSED — SOURCE
> Original signed-field subset defect — CLOSED — SOURCE
> Testnet development — CONTINUE
> Production qualification — HOLD
> Mainnet — HOLD

Gate rulings: HL-G1 CLOSED · HL-G3 CLOSED — SOURCE · HL-G2, G4, G5, G6,
G7 PARTIAL · HL-G8 OPEN. "Do not reopen this architectural decision
during the next correction round." "Do not add wallet-exclusive
encryption to this correction round."

## Confined correction list (the whole scope of the next round)

- **HL-G2-A** — Pre-sign account eligibility and transaction safety:
  establish account eligibility before signing; reject unknown or
  unsupported account states; establish the non-submission property of
  the actual permitted challenge; trusted pre-sign verification, or
  explicitly include the relay in the transaction-safety trust boundary.
- **HL-G4-A** — Bounded input read (the 512 MiB cap currently applies
  after the whole file is in memory); validate `mode` as an exact string
  before the field-set lookup; explicit `authTagLength: 16` in GCM
  configuration.
- **HL-G5-A** — Client deadline must cover the response BODY, not just
  fetch headers; regression: headers fast, body stalls.
- **HL-G5-B** — Signing URL must be bound to the payload UUID, not just
  scheme + hostname.
- **HL-G5-C** — Worker: bounded body read before the size check,
  no regex coercion of non-strings, upstream redirect rejection +
  abortable deadlines, `Cache-Control: no-store` on signed material.
- **HL-G6-A** — Secret prompt: EOF/error handlers, terminal restored on
  every exit, waiting operation terminates; payload cleanup attempted
  whenever a UUID + capability were acquired, even if later validation
  fails; remove spec language permitting the hash through agent chat.
- **HL-G7-A** — writeFileSafe: verify all bytes written, remove
  incomplete temp files on failure, preserve the previous destination;
  tests must inject real write/publication failures.
- **HL-G7-B** — `recovery` is unauthenticated metadata, never evidence
  of rehearsal; packages without the field are recovery-unverified.
  Do not modify the existing v2 AAD.
- **HL-G8** — Make WIRE-FORMAT.md authoritative and reconcile
  everything to it: spec §2 MemoType (docs say `HashLock`, code is the
  frozen `SigLock` — Alfred's rename sed caused this), spec §3 HKDF
  info + AAD prefix, spec §6 format string, README v1 domain string;
  reconcile package.json ↔ package-lock.json and demonstrate a clean
  `npm ci`; Worker deploy guide gains WORKER_SECRET + capability
  requirements; add a regression test over docs/test-vectors.json.
  Also (from HL-G1): the README's v1 exclusivity wording must
  distinguish the ECDH *sender* (who necessarily holds plaintext + file
  key at lock time) from unauthorized third parties.

## Alfred's verification at filing time

HL-G8's doc conflicts confirmed by inspection before filing
(docs/v2-spec.md:43, :65, :154; README.md:69 — code constants are the
correct ones in every case; the documents are what drifted).
