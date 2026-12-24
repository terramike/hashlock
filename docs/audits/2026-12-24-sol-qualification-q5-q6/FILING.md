# Filing — SOL HashLock runtime qualification review (Q5/Q6 + Q6-F1), 2026-12-24

**Verdict: REVISE — CONFINED.** Mike pasted the verdict in the
HashLock chat 2026-12-24 02:57 PT with no appended instruction. This
filing records it; the verdict alone authorizes nothing. SOL's §7
scope is SOL's approval of a next submission, not Mike's go.

## SOL's dispositions (verbatim summary of his register)

- Previous source approval RETAINED; all previously closed findings
  remain closed. No wire-format, AAD, or wallet-exclusive work.
- HL-Q5 — PASS (evidence limitation: he reviewed the transcription;
  Mike must retain the original screenshot).
- HL-Q6 — functional PASS; **procedural RETEST required**.
- HL-Q2 — independent execution still pending (his environment).
- HL-Q3-A — still outstanding until he inspects the retained script
  and output (the evidence ZIP exists, retained by Alfred; handoff is
  Mike's).
- Q6-F1 — FIX REQUIRED, option B adopted: Worker upstream fetch →
  `redirect: 'manual'`, reject 300–399 before reading bodies, close
  rejected bodies, CLI transport unchanged; deployed-Worker
  integration test required to close (mocked Node tests insufficient).
  His correction to Alfred's diagnosis: `fetch_redirect_error` is
  default-on for compatibility dates ≥ 2026-12-22; earlier dates need
  the explicit flag. Failure was fail-closed.

## Items that are Alfred's errors, recorded as such

- **HL-Q6-A (procedural blocker):** the lock hash reached the CLI by
  Mike pasting it in chat — at Alfred's instruction, repeating the
  Dec 23 pattern. The approved spec (docs/v2-spec.md §4) and README
  prohibit transmitting the hash; env/prompt entry only. Alfred's
  report disclosed the chat transmission but treated file/log absence
  as sufficient; SOL is correct that it is not. The Q6 test file's
  bearer secret is treated as exposed. Closure requires a retest with
  a new disposable file, a new challenge, and the hash entered
  directly on Mike's own machine — never through chat.
- **HL-Q6-B (record correction):** Alfred's Q5/Q6 report claimed the
  CLI "verified the returned blob each time." For the rehearsal path
  that is not what the approved source does: `src/cli.mjs` reads the
  supplied hash and compares it with the original transaction hash;
  it does not retrieve and independently verify a second signed blob.
  The report's evidence classification must be corrected (retrieval
  of the same decryption material: yes; matching rehearsal hash: yes;
  recovery: yes; independent second signature: no; second-blob
  verification: no; future recovery guaranteed: no), including which
  input the unlock actually used.

## Already satisfied

SOL recommends deleting the temporary Worker and revoking its test
credentials when qualification completes: the throwaway Worker was
deleted on Mike's word earlier tonight (2026-12-24 ~02:54 PT,
verified absent + URL 404) and the local test tokens were shredded.

## Status

Production qualification PENDING; mainnet HOLD. Nothing in this
filing starts the confined fix, the record correction, or the Q6
retest — those wait for Mike's word.
