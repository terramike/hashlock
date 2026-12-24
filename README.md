# HashLock

**Sign it in Xaman.** (Named by Mike, 2026-12-24 — the lock literally is a
hash: the file key is derived from the hash of your signed transaction.
The on-chain MemoType tag still reads `SigLock`, the working name from the
first live test — it's part of the signed bytes, and signed bytes don't
get renamed.)

Lock a file to an XRPL **rAddress**. v1 is for **seed-held, Ed25519**
wallets: only whoever holds the key behind the address can open it —
that claim is v1's, and it is exact. v2 is for **Xaman-held** accounts
(any key type): you sign a pinned, never-submitted transaction in Xaman
and the *hash* of the signed transaction becomes the file key. v2's claim
is different and weaker, on purpose and on the label: v2 is a
**wallet-assisted bearer-secret lock** — read the security model below
before trusting it.

> Working name only. This is not SIGNET (the physical-key platform) and not
> the agent-work-token spec — separate lanes.

## Security model — who can open your file

**v1 (seed-held, both modes): wallet-exclusive — against third
parties.** The key material is derived from a seed or a signature that
never leaves the holder's own wallet and machine. No server, no relay,
no platform is in the flow at all, and no third party ever sees anything
that can open the file. One necessary precision for `ecdh` mode:
exclusivity is against *unauthorized third parties*, not against the
sender — whoever locks a file *for* you necessarily holds the plaintext
and generates the file key at lock time. After that moment, only the
recipient's key opens the package. In `self-sig` mode there is no
sender; only your key opens it, full stop. That sentence belongs to v1.

**v2 (Xaman-held): wallet-assisted bearer-secret.** The file key is
derived from the hash of your signed transaction, and that hash is a
**bearer secret**: anyone holding the package *and* the hash can open
the file. Signing proves the wallet authorized the lock, but the hash
itself is not exclusive to the wallet. These parties are **inside the
v2 trust boundary** — each of them can obtain the signed blob or its
hash, and therefore the key material:

- **Xaman** — the platform creates the payload, returns the signed blob,
  and displays the hash. Xaman can see both.
- **The configured relay** — the transport your agent uses: the Xaman
  API path itself, or your user-hosted proxy Worker (`xaman-proxy/`),
  which forwards payloads and receives the signed blob in response.
  Whoever operates the relay is inside the boundary. (Lock-time blob
  verification protects *integrity* against a relay — it cannot protect
  *confidentiality* from one.)
- **Your device** — the phone showing the hash and the machine where
  you enter it. The hash passes through both in the clear.

So v2's honest claim is: *your wallet's signature creates the lock, and
the resulting hash is the key — a key that Xaman, your relay, and your
device also handle.* If a file needs confidentiality *from* those
parties, v2 is the wrong tool today. A future **exclusive mode** —
wallet-exclusive confidentiality for Xaman-held accounts — is on the
roadmap (spec §11); it is not designed yet, because it requires key
material the signing services never see. (Ruling: Mike, 2026-12-24,
adopting SOL audit finding HL-01 — v2 ships honestly labeled;
exclusivity is a separate later mode, not a patch to this one.)

## The two modes

**Lock to someone (`ecdh`)** — the sender knows only the recipient's public
key + rAddress (the pubkey is public on-chain for any account that has
signed; an address alone is a one-way hash of it, so the pubkey has to come
from somewhere). The sender necessarily knows the plaintext and the file
key at the moment of locking — "exclusive" above means exclusive against
everyone *except* that sender and the recipient. The recipient's Ed25519 key is converted to Curve25519, an
ephemeral X25519 exchange wraps a random file key, and the rAddress is bound
into the file encryption as authenticated data — a package can't be
re-pointed at a different address.

**Lock to yourself (`self-sig`)** — a deterministic Ed25519 signature over a
domain-separated challenge (`HASHLOCK-SELF-V1:` + a per-file salt stored in
the package) is HKDF'd into the file key. No key is stored anywhere;
re-signing the same challenge re-derives it. v2 adapts this pattern to
Xaman — keyed on the signed transaction's *hash* instead of the raw
signature; see the v2 section below.

Crypto: AES-256-GCM throughout, HKDF-SHA256 for key derivation,
@noble/curves for the Ed25519/X25519 work.

## Use

```sh
npm install
npm test            # 13 tests, incl. the negative cases

node src/cli.mjs gen    --out wallet.json                       # throwaway wallet (0600)
node src/cli.mjs lock   --in file.txt --out file.hashlock.json \
                        --recipient wallet.json                 # or --to <rAddress> --pubkey <ED…hex>
node src/cli.mjs lock   --in file.txt --out file.hashlock.json \
                        --self --seed-file wallet.json
node src/cli.mjs unlock --in file.hashlock.json --out file.txt \
                        --seed-file wallet.json
node src/cli.mjs info   --in file.hashlock.json
```

Seeds are read from `--seed-file` or `$HASHLOCK_SEED` — never a CLI argument
(arguments land in shell history). Package metadata includes the original
filename unless `--no-name` is passed.

## Package format (v1)

JSON: `format`, `version`, `mode` (`ecdh` | `self-sig`), `to` (rAddress),
`filename`, `size`, `created`, plus base64 key/ciphertext fields. The full
field list is in `src/lib.mjs`.

## v2 — Xaman-held accounts (hash-keyed)

Full spec: `docs/v2-spec.md`. The short version:

- `lock-xaman` creates a Xaman payload carrying a pinned, no-op AccountSet
  whose Memo holds a per-file challenge. You sign it (sign-only — nothing
  is submitted, no fee). The CLI verifies the returned blob field-by-field,
  then derives the file key from the signed transaction's **hash** via
  HKDF-SHA256 and encrypts with AES-256-GCM.
- An optional **rehearsal** (`--rehearsal`, off by default) signs the
  identical challenge a second time right after locking and compares the
  displayed hash — evidence, at that moment, that the signing reproduces
  and the unlock path works, for files that warrant it. A rehearsal
  proves reproducibility when it runs; it cannot guarantee that future
  Xaman or wallet software will keep producing the identical hash.
- Before EVERY payload is created — the initial lock, a rehearsal
  (checked fresh), and every unlock — the tool checks the account's
  live state on the network's public RPC: the account must exist, its
  live sequence must be > 0, and its master key must not be disabled
  (regular-key-only accounts are unsupported — the file key is bound to
  the master key's signature). The RPC answer itself is validated
  strictly (successful, validated-ledger, exact account identity,
  present Sequence and Flags — nothing missing counts as passing).
  Ineligible accounts are refused before any Xaman request; the proxy
  Worker runs the identical check server-side.
- Before showing the signing link, the tool prints the complete
  expected challenge (account, `AccountSet`, Sequence 0, Fee 12,
  LastLedgerSequence 4294967295, exactly one Memo with MemoType
  `SigLock` and the full MemoData string — and no other fields) —
  compare every item against what Xaman displays before you sign, and
  if Xaman won't let you inspect a field, or shows anything extra or
  different, **do not sign**. The signed challenge cannot be submitted
  for an eligible account: it pins Sequence 0 against a live sequence
  > 0, and adding any field (e.g. a TicketSequence) would invalidate
  the signature — the tool's exact-schema verifier rejects extra
  fields regardless.
- `unlock-xaman` recreates the identical payload; you sign and enter the
  displayed hash on your own machine. That hash *is* the key material:
  it is never stored in the package, never logged, and is accepted only
  via `$HASHLOCK_UNLOCK_HASH` or the local no-echo prompt — never a CLI
  argument, never agent chat. Once it has the hash,
  the tool deletes the payload, so spent requests don't pile up in your
  Xaman Events.
- Transport: your own Xaman app credentials, direct or through a
  user-hosted proxy Worker (`xaman-proxy/`) when the agent's network can't
  reach the Xaman API. Mainnet flows require `HASHLOCK_ALLOW_MAINNET=1`.

```sh
node src/cli.mjs lock-xaman   --in file.txt --out file.hashlock.json \
                              --account <rAddress> --network TESTNET
node src/cli.mjs unlock-xaman --in file.hashlock.json --out file.txt
```

**v2 risks (short form of spec §9):** first, the trust boundary above —
v2 is a bearer-secret lock, not wallet-exclusive encryption; Xaman, the
configured relay, and your device all handle the key material. Beyond
that, v2 depends on Xaman signing the
pinned fields unchanged, signing deterministically, and displaying the tx
hash after signing — all verified live on testnet 2026-12-23 (zero field
mutations; the production challenge's hash identical across 3 signings;
full lock → rehearsal → unlock loop byte-identical). A future Xaman
change to any of these can brick v2 files. Rotating the account's signing
key (regular key, master disable) after lock also bricks the file; the
package records the lock-time signing key so the CLI can warn. Identical
repeat payloads are often *not* delivered back by the platform — the
hash-paste flow exists precisely because of that; it is normal, not an
error.

## Limits — read before trusting it

- **v1 is Ed25519 / seed-held only.** secp256k1 XRPL accounts are rejected
  explicitly in v1; the Curve25519 conversion and signature determinism are
  Ed25519 properties. (v2 is key-type agnostic — the signature is never
  used directly, only its hash.)
- **No key, no file.** Lose the seed (v1) or the signing key behind the
  account (v2) and the file is gone. There is no recovery wrap.
- **Audited once, REVISE.** SOL's source audit (2026-12-24,
  `docs/audits/2026-12-24-sol/`) returned REVISE: v1 concept and v2
  research direction retained, wallet-exclusive v2 claim rejected
  (see the security model above), mainnet and production HOLD. The
  HL-02…HL-09 corrections are implemented with regression tests;
  re-review is pending. Throwaway keys / testnet only until Mike says
  otherwise; nothing here has touched a real wallet or mainnet.

## Status

v1 built and tested 2026-12-23 (13/13 tests, CLI smoke test byte-identical
in both modes, wrong-wallet unlock rejected). v2 spec'd and built the same
night after a live Xaman testnet test: 25/25 tests total, and a full
production-path testnet loop (lock → rehearsal → unlock) completed
byte-identical through the shipped CLI. Nothing published, pushed, or
announced; first mainnet lock awaits Mike's separate go.
