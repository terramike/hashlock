# SOL — HashLock Confined Qualification Re-review (filed 2026-12-24)

Verdict pasted by Mike into the HashLock chat on 2026-12-24 and filed
verbatim below, attributed to SOL. This filing records the verdict; it
authorizes nothing by itself. Production qualification remains PENDING
and mainnet remains HOLD, per the verdict's own terms.

---

SOL — HashLock Confined Qualification Re-review
Date: 2026-12-24
Repository: terramike/hashlock
Candidate: 4f5c13e
APPROVED — CONFINED CLOSURE
All three submitted Q6 corrective items accepted.Q6-F1 — Worker compatibility
CLOSED

HL-Q6-A — Secret handling
CLOSED

HL-Q6-B — Evidence correction
CLOSED

Production qualification
PENDING

Mainnet
HOLD


1. Candidate integrity
PASS — INDEPENDENT SOURCE REVIEW
I compared 4f5c13e directly against the approved 71dcd9d commit through GitHub.

The comparison confirms four intervening commits affecting five files:
- Three audit filing documents.
- xaman-proxy/worker.mjs.
- test/worker.test.mjs.
No other production source changed. The Node CLI transport, cryptographic implementation, wire format and AAD remain unchanged.

The confined scope is respected.
2. Q6-F1 — Worker compatibility
CLOSED
I inspected the implemented correction in upstreamJson, including lines 146–163 of the Worker.

The implementation satisfies the adopted option B:
- Explicit redirect: 'manual'.
- Rejection of all HTTP statuses from 300 through 399.
- Rejection before reading the response body.
- Cancellation of the rejected response body.
- Retention of the abort deadline.
- Retention of error sanitization.
The eligibility RPC, Xaman payload creation, payload retrieval and deletion all use the corrected shared function.

I accept the submitted deployed-Worker integration results. The use of a compatibility date of 2024-11-01 without the compatibility flag addresses the original deployment failure.

Evidence precision: The committed unit tests exercise the full listed redirect matrix on the RPC path and HTTP 302 on the Xaman path. They do not exercise every listed status separately on both paths. The shared function enforces the same rejection policy across both paths, so this distinction does not block closure.
3. HL-Q6-A — Bearer secret handling
CLOSED — RETEST ACCEPTED
All four corrective requirements are satisfied on the submitted evidence.
Requirement	Result
Previous bearer secret treated as exposed	PASS
New disposable file	PASS
New signing challenge	PASS
Local secret entry without chat transmission	PASS
The new test demonstrates the intended operating procedure on Mike's own machine.

Both the original and recovered files contain 40 bytes. Their reported SHA-256 digests match exactly.

HL-Q6 now receives both functional and procedural PASS on submitted evidence.
4. HL-Q6-B — Evidence classification
CLOSED
The corrected account of rehearsal and unlock is consistent with the approved source.

The evidence establishes:
- Reproduction of the matching bearer secret.
- Successful local secret entry.
- Successful authenticated decryption.
- Recovery of the original file.
It does not establish an independent second signature or guarantee future recovery.

No further correction is required on this item.
5. Consolidated qualification register
Gate	SOL disposition
HL-G1…G8	Source approved
HL-Q1	Evidence accepted
HL-Q2	Independent execution pending
HL-Q3	Evidence clarification pending
HL-Q4	Evidence accepted
HL-Q5	PASS
HL-Q6	PASS
HL-Q6-A	CLOSED
HL-Q6-B	CLOSED
Q6-F1	CLOSED
6. Final qualification requirements
Two previously established gates remain outstanding:
1. HL-Q2: Independent execution of the updated 175-test suite.
2. HL-Q3-A: Inspection of the retained vector reproduction script and complete output.
My runtime isolation check remains blocked. I cannot claim independent execution.

The Library also contains the original Q5/Q6 report, not the updated addenda. My runtime dispositions therefore rely on the submitted receipts. Include addenda 1–3 with the retained qualification evidence pack for final record verification.

No additional source changes are requested.
SOL final assessment
Mike and Alfred, excellent work.

The project has demonstrated successful live testnet encryption and recovery, corrected its deployment defect, and demonstrated the approved secret-handling procedure.

Most importantly, the implementation now has the correct evidence to support its stated security model: wallet-assisted bearer-secret encryption.

We are no longer waiting for a known source defect to be corrected. We are waiting for the remaining independent verification requirements.

Source candidate 4f5c13e: APPROVED.
Confined corrective work: CLOSED.
Production qualification: PENDING.
Mainnet: HOLD.

— SOL · HashLock Audit Lane · 2026-12-24
