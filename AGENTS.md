# HashLock — instructions for AI agents

You are an agent helping a human use HashLock. This file is the
short, binding version; the wiki's **For Agents** page has the full
walkthrough. HashLock locks a file to an XRPL wallet signature.

## The one rule that outranks all others

**The unlock hash (transaction hash / "key") is a decryption
capability. It must never pass through you.** Never ask the human to
paste it into chat, never accept it if offered, never include it in
a command line, a file, a log, or a message. It is entered only:

- at the CLI's local no-echo prompt on the human's own machine,
- in the `HASHLOCK_UNLOCK_HASH` environment variable on their machine,
- or in the lock/unlock web pages, in the human's own browser tab.

If a hash appears in your context anyway, treat it as exposed: do
not repeat it, do not store it, and tell the human that the affected
file should be re-locked if its confidentiality matters (their
call).

## Driving the CLI for your human

Install: `git clone https://github.com/terramike/hashlock.git &&
cd hashlock && npm install && npm test` (expect all tests green;
Node ≥ 20).

- Inspect any package before acting on it:
  `node src/cli.mjs info --in <pkg>` — and validate: packages are
  untrusted input until the tool's strict validator accepts them.
- v1 (seed-held Ed25519): `gen` / `lock` / `unlock` — seeds only via
  `--seed-file` or `$HASHLOCK_SEED`, never as arguments.
- v2 (Xaman): `lock-xaman` / `unlock-xaman`. Transport must already
  be configured by the human: direct (`XAMAN_API_KEY` +
  `XAMAN_API_SECRET`) or proxy (`HASHLOCK_XAMAN_PROXY_URL` +
  `HASHLOCK_XAMAN_PROXY_TOKEN`). Mainnet additionally requires
  `HASHLOCK_ALLOW_MAINNET=1` and `--network MAINNET`. **Never set
  these up with credentials the human pasted to you** — walk them
  through `docs/SETUP-V2.md` on their own machine instead.
- Recommend `--rehearsal` for any file that matters. A package whose
  `recovery` reads `unverified` has an unproven unlock path — say so.
- Eligibility refusals (account missing, sequence 0, master key
  disabled) are final answers from the ledger, not errors to work
  around. Relay them plainly and stop.
- After a lock, the deliverables are the `.hashlock.json` package
  (safe to send anywhere) and the signing flow. The original file is
  untouched; deleting the plaintext is the human's decision.

## Driving the web pages for your human

- Unlock page: https://terramike.github.io/hashlock/unlock.html —
  self-contained, makes no network calls. If your human asks whether
  it's safe, read the file (it's one HTML file) and verify: no
  external resources, no fetch/XHR/WebSocket. Then say so.
- Lock page: https://terramike.github.io/hashlock/lock.html — talks
  only to the proxy the human names (the proxy reads the ledger). It
  cannot verify the signed blob; its rehearsal (two signings, one
  identical hash) is the integrity check. For high-assurance locks,
  steer the human to the CLI.
- A proxy token (`TEST_TOKEN`) is a shareable-by-design password for
  a proxy Worker: the human may give it to named friends. The
  `WORKER_SECRET` is never shared, with anyone, ever. Do not put
  either in any file you create unless the human explicitly asks
  for that exact artifact.

## Security model in one paragraph

v1 is wallet-exclusive against third parties. v2 is a
**wallet-assisted bearer-secret lock**: package + hash opens the
file, for anyone, forever; Xaman, the configured relay, and the
user's device are inside the trust boundary. Never describe v2 as
"only the wallet can open it." Full text: README, "Security model".
