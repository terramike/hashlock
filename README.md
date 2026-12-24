# HashLock

**Lock a file so it can only be opened with an XRPL wallet.**

HashLock encrypts a file and ties the key to a signature from your
wallet. No password to invent, no key file to store: if you can sign
with the wallet, you can open the file. If you can't, the file is
ciphertext — to you and to everyone else.

Two ways to lock, depending on where your key lives:

- **v1 — seed-held Ed25519 wallets.** Fully local, no servers anywhere
  in the flow. The claim is exact: only the key behind the address
  opens the file.
- **v2 — Xaman-held accounts (any key type).** You sign a pinned,
  never-submitted transaction in Xaman, and the *hash* of that signed
  transaction becomes the file key. The claim here is different and
  weaker, on purpose and on the label: v2 is a **wallet-assisted
  bearer-secret lock**. Read the security model below before trusting
  it — it takes two minutes and it is the whole ballgame.

## Try it in 60 seconds (v1)

You need [Node.js](https://nodejs.org) 20 or newer.

```sh
git clone https://github.com/terramike/hashlock.git
cd hashlock
npm install
npm test            # 180 tests, incl. the negative cases

echo "my secret" > notes.txt
node src/cli.mjs gen    --out wallet.json                    # a fresh wallet (0600)
node src/cli.mjs lock   --in notes.txt --out notes.hashlock.json --recipient wallet.json
node src/cli.mjs unlock --in notes.hashlock.json --out notes-back.txt --seed-file wallet.json
diff notes.txt notes-back.txt   # no output: byte-identical
```

That wallet from `gen` is a starter wallet — the tool says so when it
creates it. Back it up like any seed, or use a wallet you already
control. **No key, no file** (see Limits).

v1 commands:

```sh
node src/cli.mjs lock   --in file.txt --out file.hashlock.json \
                        --recipient wallet.json                 # or --to <rAddress> --pubkey <ED…hex>
node src/cli.mjs lock   --in file.txt --out file.hashlock.json \
                        --self --seed-file wallet.json          # lock to yourself
node src/cli.mjs unlock --in file.hashlock.json --out file.txt \
                        --seed-file wallet.json
node src/cli.mjs info   --in file.hashlock.json
```

Seeds are read from `--seed-file` or `$HASHLOCK_SEED` — never a CLI
argument (arguments land in shell history). Package metadata includes
the original filename unless `--no-name` is passed.

## Security model — who can open your file

**v1 (seed-held, both modes): wallet-exclusive — against third
parties.** Key material is derived from a seed or a signature that
never leaves the holder's own wallet and machine. No server, no
relay, no platform is in the flow at all, and no third party ever
sees anything that can open the file. One necessary precision for
`ecdh` mode (locking *to* someone): exclusivity is against
*unauthorized third parties*, not against the sender — whoever locks
a file for you necessarily holds the plaintext and generates the file
key at lock time. After that moment, only the recipient's key opens
the package. In `self-sig` mode there is no sender; only your key
opens it, full stop. That sentence belongs to v1.

**v2 (Xaman-held): wallet-assisted bearer-secret.** The file key is
derived from the hash of your signed transaction, and that hash is a
**bearer secret**: anyone holding the package *and* the hash can open
the file. Signing proves the wallet authorized the lock, but the hash
itself is not exclusive to the wallet. These parties are **inside
the v2 trust boundary** — each of them can obtain the signed blob or
its hash, and therefore the key material:

- **Xaman** — the platform creates the payload, returns the signed
  blob, and displays the hash. Xaman can see both.
- **The configured relay** — the Xaman API path itself, or your own
  proxy Worker (`xaman-proxy/`), which forwards payloads and receives
  the signed blob in response. Whoever operates the relay is inside
  the boundary. (Lock-time blob verification protects *integrity*
  against a relay — it cannot protect *confidentiality* from one.)
- **Your device** — the phone showing the hash and the machine where
  you enter it. The hash passes through both in the clear.

So v2's honest claim is: *your wallet's signature creates the lock,
and the resulting hash is the key — a key that Xaman, your relay, and
your device also handle.* If a file needs confidentiality *from*
those parties, v2 is the wrong tool today. A future **exclusive
mode** — wallet-exclusive confidentiality for Xaman-held accounts —
is on the roadmap (spec §11); it is not designed yet, because it
requires key material the signing services never see. (Ruling: Mike,
2026-12-24, adopting SOL audit finding HL-01 — v2 ships honestly
labeled; exclusivity is a separate later mode, not a patch to this
one.)

Crypto: AES-256-GCM throughout, HKDF-SHA256 for key derivation,
@noble/curves for the Ed25519/X25519 work. Wire format:
`docs/WIRE-FORMAT.md`.

One naming note, because you'll see it in the tool's output: the
transaction MemoType still reads `SigLock`, the working name from the
first live test. It's inside the signed bytes, and signed bytes don't
get renamed.

## v2 — Xaman-held accounts

```sh
node src/cli.mjs lock-xaman   --in file.txt --out file.hashlock.json \
                              --account <rAddress> --network TESTNET
node src/cli.mjs unlock-xaman --in file.hashlock.json --out file.txt
```

**Setup comes first** — v2 needs a Xaman app key pair, and either a
direct connection or your own proxy Worker. It's a one-time,
ten-minute job, walked through click-by-click in
**[docs/SETUP-V2.md](docs/SETUP-V2.md)**. Do the testnet run there
before you lock anything real.

Once a proxy exists, there's also a
**[browser lock page](https://terramike.github.io/hashlock/lock.html)**
(source: `lock.html` in this repo): connect to the proxy, choose a
file, sign in Xaman, paste the hash, download the package — the file
is encrypted in the page and never leaves the device. It's how you
share the locking side with friends: the guide's "lock page"
section explains the proxy token and what sharing it does and
doesn't allow.

How it works, in short:

- `lock-xaman` creates a Xaman payload carrying a pinned, no-op
  AccountSet whose Memo holds a per-file challenge. You sign it
  (sign-only — nothing is submitted, no fee is taken). The CLI
  verifies the returned blob field-by-field against the challenge it
  printed for you, then derives the file key from the signed
  transaction's **hash** via HKDF-SHA256 and encrypts with
  AES-256-GCM.
- Before **every** payload is created — the lock, a rehearsal, every
  unlock — the tool checks the account's live state on the network's
  public RPC: the account must exist, its live sequence must be > 0,
  and its master key must not be disabled (regular-key-only accounts
  are unsupported — the file key is bound to the master key's
  signature). Ineligible accounts are refused before any Xaman
  request is made.
- An optional **rehearsal** (`--rehearsal`) signs the identical
  challenge a second time right after locking and compares the hash —
  proof, at that moment, that the unlock path works for that file.
  Recommended for anything you can't afford to lose. A rehearsal
  proves reproducibility when it runs; it cannot guarantee future
  wallet software will keep producing the identical hash.
- `unlock-xaman` recreates the identical payload; you sign and enter
  the displayed hash **on your own machine**. That hash is never
  stored in the package, never logged, and is accepted only via
  `$HASHLOCK_UNLOCK_HASH` or the local no-echo prompt — never a CLI
  argument, never a chat message. Spent payloads are deleted, so
  requests don't pile up in your Xaman Events.
- Mainnet is gated on **both** ends: `ALLOW_MAINNET=1` on the proxy
  (if you use one) **and** `HASHLOCK_ALLOW_MAINNET=1` on your
  machine. The setup guide covers both, together, in one place.

**v2 risks (short form of spec §9):** the trust boundary above, plus
a dependency on Xaman signing the pinned fields unchanged, signing
deterministically, and displaying the tx hash after signing — all
verified live repeatedly on testnet and mainnet (2026-12-23/24).
A future Xaman change to any of these can brick v2 files. Rotating
the account's signing key (adding a regular key, disabling the
master) after locking also bricks the file; the package records the
lock-time signing key so the CLI can warn. Identical repeat payloads
are often *not* delivered back by the platform — the hash-paste flow
exists precisely because of that; it is normal, not an error.

## Sharing a locked file

Your recipient needs nothing installed: point them at the
**[live unlock page](https://terramike.github.io/hashlock/unlock.html)**
(source: `unlock.html` in this repo — a single file that makes no
network calls; they drop the package in, paste the key, and the
vault opens).

Send the `.hashlock.json` package anywhere you like — it's
ciphertext. To let someone open it, they also need **the hash**.
Package + hash = the file opens, for whoever holds both, with no
account and no expiry. Treat the hash exactly like the file's
contents: send it through a *different* channel than the package,
and understand that anyone you give it to can pass it on — it cannot
be revoked. (Locking a fresh copy per recipient gives each person a
different hash, so a leak tells you which channel it came from; it
still can't un-leak the contents.)

## Limits — read before trusting it

- **v1 is Ed25519 / seed-held only.** secp256k1 XRPL accounts are
  rejected explicitly in v1; the Curve25519 conversion and signature
  determinism are Ed25519 properties. (v2 is key-type agnostic — the
  signature is never used directly, only its hash.)
- **No key, no file.** Lose the seed (v1) or the signing key behind
  the account (v2) and the file is gone. There is no recovery wrap.
- **The original file is untouched.** Locking produces an encrypted
  copy; deleting the plaintext afterwards is your decision, and it's
  what makes the lock mean something.

## Status

- **v1 + v2 built and live.** 180 tests, all passing. Full
  production-path round trips (lock → rehearsal → unlock,
  byte-identical) completed on testnet and, on 2026-12-24, on
  **mainnet** — the first mainnet lock is done and its recovery
  rehearsal verified.
- **Audited by SOL** (independent auditor, 2026-12-24): source
  closure **approved** at the audited candidate, and the confined
  qualification re-review closed every corrective item (worker
  redirect handling, bearer-secret procedure, evidence record) —
  filings in `docs/audits/`. SOL's register still lists *production
  qualification* as pending two verification items on the auditor's
  side (his independent test execution and evidence-pack
  inspection); the project's owner proceeded to mainnet use on
  2026-12-24 with that noted on the record.
- **Two production defects were found and fixed on launch day** —
  exactly the kind testnet couldn't surface: the public mainnet RPC
  endpoint originally configured refuses Cloudflare Worker traffic
  (switched to `s1.ripple.com`), and the challenge's original
  `LastLedgerSequence` value had expired on mainnet (Amendment A1:
  new locks pin the maximum value; older packages remain unlockable —
  see `docs/WIRE-FORMAT.md`).
- Spec: `docs/v2-spec.md`. This is not SIGNET (the physical-key
  platform) and not the agent-work-token spec — separate lanes.
