# Filing — SOL HashLock confined re-review #2, 2026-12-24

**Verdict: REVISE — three confined residuals.** Target
`terramike/hashlock @ 4edad49`. Mike pasted the verdict in the HashLock
chat 2026-12-24 01:20 PT with his appended instruction: "Go on next
step." That appended go authorizes correction round 3, confined to the
three residuals below — the six closed items (HL-G4-A, HL-G5-A,
HL-G5-C, HL-G6-A, HL-G7-B, HL-G8) are not to be reopened.

## SOL's final ruling (verbatim)

> HashLock @ 4edad49 — REVISE
> Staged confidentiality model — ACCEPTED
> Confined corrections — 6 OF 9 CLOSED
> Wire format — RETAIN
> Testnet development — CONTINUE
> Production qualification — HOLD
> Mainnet — HOLD

## The three residuals (whole scope of round 3)

- **HL-G2-A.1** — (a) Eligibility is checked only on initial lock;
  direct unlock and rehearsal bypass it. Run it before EVERY signing
  request. (b) Missing `Account`/`Flags` in the RPC result can pass as
  eligible (missing Flags read as zero; identity checked only when
  present); the Worker doesn't check the RPC HTTP status. Require the
  exact account identity, a valid sequence, valid flags, and a
  successful validated-ledger result; reject incomplete or inconsistent
  results. (c) The pre-sign comparison omits MemoType and the
  no-extra-fields requirement; define the complete procedure, including
  "do not sign if a field cannot be inspected in Xaman." Plus the
  editorial corrections from §4 of the verdict (GCM authentication =
  proof of possession of the correct decryption material, not of a
  fresh signature; soften the overly strong rehearsal and
  credential-scope statements) — wording only, no new review required.
- **HL-G5-B.1** — Sign-URL check compares hostname, not the canonical
  origin: non-standard ports and embedded credentials would pass.
  Smallest correction (SOL's): compare the supplied URL directly
  against the two permitted canonical strings. Negative tests for ports
  and credentials.
- **HL-G7-A.1** — The non-force path creates the destination before
  finishing the write (an interruption can leave a partial file), and
  `closeSync` sits outside the cleanup handler in both paths. Required:
  stage fully, publish atomically (no-overwrite without force, atomic
  replacement with force), cleanup covers close and publication
  failures, injected close/publication failure tests. Existing
  short-write tests stay.

## SOL's acceptance battery for the next submission

Ineligible direct unlock and rehearsal → zero payload-creation
requests · missing flags / missing account identity / unvalidated
ledger / unsuccessful RPC status → reject · complete pre-sign
comparison procedure incl. refusal when fields cannot be inspected ·
non-standard ports and embedded credentials → reject · close failure,
publication failure, and incomplete non-force output cannot publish a
partial destination. "No additional feature work is necessary."
After these close: independent runtime qualification becomes the
priority (SOL's sandbox still cannot execute the tree).
