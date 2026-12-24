# HashLock v2 — setup guide

v2 locks files to a **Xaman-held** account: you sign in the Xaman app
and the signed transaction's hash becomes the file key. Before your
first lock there is a one-time setup — a Xaman app key pair, and a
choice of how the tool talks to Xaman. Budget ten minutes. Do the
whole thing on **testnet first**; the last section moves you to
mainnet when you're ready.

> New to HashLock entirely? Start with the 60-second v1 quickstart in
> the [README](../README.md) — no setup at all. Come back here when
> you want to lock to an account that lives in Xaman.

## Before you start

- **Node.js 20 or newer** — check with `node --version`.
- **Git** — to clone the repo (or download the ZIP from GitHub).
- **A Xaman account** holding the XRPL account you want to lock to.
  For the testnet run, that account needs a testnet balance — Xaman
  can show the same account on testnet; fund it from any testnet
  faucet.
- For the proxy path only: a free **Cloudflare** account.

## Install

```sh
git clone https://github.com/terramike/hashlock.git
cd hashlock
npm install
npm test     # 180 tests — a green run means the tool is intact
```

On Windows the same commands work in PowerShell; the only difference
in this guide is how environment variables are set, and both
spellings are shown everywhere they appear.

## Step 1 — get a Xaman app key pair

The tool talks to Xaman through a developer app that you own.

1. Sign in to the **Xaman developer console** (apps.xumm.dev — if
   that address has moved, follow the Developer link from
   xaman.dev). Use the same identity as your Xaman app.
2. **Create an app.** Any name is fine ("HashLock" is a good one).
3. The console shows an **API Key** and an **API Secret**. Copy both
   somewhere safe right now — treat the pair like a password. (What
   it can do if leaked: create sign requests and read/delete that
   app's payloads. It cannot sign anything and cannot move funds.)

## Step 2 — pick how the tool reaches Xaman

**Direct** — your machine talks to the Xaman API itself. Simplest;
start here. Choose this unless you hit the problem below.

**Proxy** — a small Worker *you* host on Cloudflare holds the key
pair and passes requests along. Choose this if your machine's
network can't reach the Xaman API (some networks and agent sandboxes
can't — the direct attempt will fail with a transport error), or if
you'd rather the keys lived on Cloudflare than on your machine. The
proxy builds the challenge itself and checks account eligibility
server-side; it never sees your file or your hash.

### Direct

Set two environment variables, then you're done with setup:

```sh
export XAMAN_API_KEY="your-api-key"
export XAMAN_API_SECRET="your-api-secret"
```

```powershell
# PowerShell
$env:XAMAN_API_KEY = "your-api-key"
$env:XAMAN_API_SECRET = "your-api-secret"
```

### Proxy (Cloudflare Worker)

1. In the Cloudflare dashboard, open **Workers & Pages** and click
   **Create** → **Create Worker** (the "Hello World" starter is
   fine). Name it `hashlock-proxy` and **Deploy**.
2. Open the Worker → **Edit code**. Select all, delete, and paste in
   the contents of `xaman-proxy/worker.mjs` from this repo (on
   GitHub, the file page has a "copy raw file" button — two
   overlapping squares — that copies it whole). **Deploy** again.
3. Open the Worker's **Settings → Variables and Secrets** and add
   four **Secrets**:
   - `XAMAN_API_KEY` — from Step 1
   - `XAMAN_API_SECRET` — from Step 1
   - `TEST_TOKEN` — a gate token you invent; the tool presents it on
     every call so strangers can't use your Worker. Generate one:
     `openssl rand -hex 16` (or in PowerShell:
     `-join ((1..32) | ForEach-Object { '{0:x2}' -f (Get-Random -Max 256) })`)
   - `WORKER_SECRET` — another random value, generated the same way.
     The Worker uses it to sign per-payload access tokens.
4. Note the Worker's address — it looks like
   `https://hashlock-proxy.<your-subdomain>.workers.dev`.
5. Point the tool at it:

```sh
export HASHLOCK_XAMAN_PROXY_URL="https://hashlock-proxy.<your-subdomain>.workers.dev"
export HASHLOCK_XAMAN_PROXY_TOKEN="<your TEST_TOKEN>"
```

```powershell
# PowerShell
$env:HASHLOCK_XAMAN_PROXY_URL = "https://hashlock-proxy.<your-subdomain>.workers.dev"
$env:HASHLOCK_XAMAN_PROXY_TOKEN = "<your TEST_TOKEN>"
```

Handy on Windows: put those two lines (plus the mainnet one from
Step 3, when you're ready for it) in a file called `hashlock-env.ps1`
next to the repo, and run `. .\hashlock-env.ps1` at the start of
each session instead of re-typing them.

## Step 3 — mainnet (when you're ready, not before)

Testnet needs nothing in this section. Mainnet is deliberately
gated in **two** places, and both switches are needed:

- **On the proxy** (skip if you're direct): in the Worker's
  Variables and Secrets, add a **plain-text Variable** (not a
  Secret) named `ALLOW_MAINNET` with the value `1`.
- **On your machine:**

```sh
export HASHLOCK_ALLOW_MAINNET=1
```

```powershell
$env:HASHLOCK_ALLOW_MAINNET = "1"
```

…and pass `--network MAINNET` to `lock-xaman`. With either switch
missing, mainnet commands refuse — that's the design, not an error.

## Step 4 — your first lock (testnet)

```sh
echo "practice file" > practice.txt
node src/cli.mjs lock-xaman --in practice.txt --out practice.hashlock.json \
  --account <your rAddress> --network TESTNET --rehearsal
```

What happens, in order:

1. **"account eligible on TESTNET…"** — the tool checked your
   account on the live ledger (exists, active, master key enabled).
2. **The expected challenge is printed** — every field of the
   transaction you're about to sign. When Xaman shows you the
   request, compare. If Xaman won't let you inspect a field, or
   shows anything different — **do not sign**. This comparison is
   the security habit that makes the tool trustworthy.
3. **A sign link appears.** Open it, review, sign in Xaman. The
   transaction is sign-only: nothing is submitted, no fee is taken,
   your sequence doesn't move.
4. **"blob verified"** — the tool checked the signed result
   field-by-field. Then the rehearsal creates a second, identical
   request: sign that one too.
5. **The hash prompt.** After signing, Xaman displays the
   transaction hash, and the tool asks you to enter it. Three things
   that feel like bugs and aren't:
   - **You can't see what you type.** The prompt hides input on
     purpose (the hash is a key). Type or paste blind, then Enter.
   - **Paste is right-click** in a classic Windows console
     (Ctrl+V doesn't paste there); in Windows Terminal it's
     Ctrl+Shift+V.
   - **Never paste the hash anywhere else** — not into a chat, not
     into a note you share. It is the key to the file.
6. **"rehearsal hash matches"** and the package is written. You now
   hold `practice.hashlock.json`: your file, encrypted, provably
   openable by re-signing.

Unlocking is the mirror image:

```sh
node src/cli.mjs unlock-xaman --in practice.hashlock.json --out practice-back.txt
diff practice.txt practice-back.txt   # no output: byte-identical
```

One more normal-but-weird thing: at unlock, the tool may sit quietly
for up to a minute before the hash prompt appears. It's listening
for Xaman to hand back the signed result; identical repeat payloads
often aren't delivered, the wait expires, and the prompt appears.
Wait it out — don't kill it.

## Sharing a locked file

The `.hashlock.json` package is ciphertext — send it anywhere. The
recipient also needs **the hash** (see the README's sharing
section): package + hash opens the file for whoever holds both,
with no account and no expiry, so send the hash through a different
channel than the package and treat it like the file itself.

Recipients don't need this setup at all — send them the
**[live unlock page](https://terramike.github.io/hashlock/unlock.html)**:
they drop the package in, paste the hash, and download the opened
file. The page is a single self-contained file (`unlock.html` in the
repo) that runs entirely on their device.

## The lock page — and sharing your proxy with friends

Once your proxy is up, you don't need the command line to lock
files — and neither do your friends. The
**[lock page](https://terramike.github.io/hashlock/lock.html)**
(source: `lock.html` in this repo) does the whole flow in a browser:
connect to a proxy, choose a file, sign in Xaman, paste the hash,
download the locked package. The file is encrypted in the page, on
the locker’s device — the proxy only creates sign requests and never
sees the file or the key. The rehearsal is built in. One honest
difference from the CLI: the page can't verify the signed
transaction cryptographically, so it relies on the rehearsal (two
signings, one identical hash) where the CLI also checks the blob.

**What "proxy for friends" means.** Your proxy holds your Xaman app
keys, and the **proxy token** (`TEST_TOKEN`) is the password for
using it. To let a friend lock files through your setup, send them
two things, through different channels like everything else in
HashLock:

1. The lock-page link with your proxy address attached:
   `https://terramike.github.io/hashlock/lock.html?proxy=<your proxy address>`
2. The token, separately.

With those, a friend can create HashLock sign requests — for
**their own** account, signed in **their own** Xaman — without a
developer console, a Cloudflare account, or a command line.

**What the token does and doesn't allow.** It lets someone ask your
Worker to create sign requests. It does **not** let anyone sign
anything (signing happens in the account holder's Xaman, with their
key), move funds, or create any other kind of transaction — the
Worker builds only the one pinned, no-op HashLock challenge, and
even signed, that challenge submits nothing. Your Xaman app secret
never leaves the Worker.

**Can it be open to everyone?** The token is not what makes the
proxy safe — the challenge-only construction is. The token is what
keeps it *usable*: without it, anyone on the internet could burn
your Xaman app's rate limits (breaking your own locking), spend
your Cloudflare free tier, and put sign requests under your app's
name in strangers' Xaman apps — the fastest way to get an app
flagged. Keep it to people you actually hand it to. If a token
leaks or a friendship ends, change `TEST_TOKEN` in the Worker's
dashboard settings — everyone needs the new one from that moment.

## Troubleshooting

- **`no Xaman transport configured`** — neither the direct variables
  nor the proxy pair are set in *this* terminal session. Environment
  variables don't survive closing the window; re-set them (or re-run
  your `hashlock-env.ps1`).
- **`account … does not exist`** — the account isn't funded on the
  network you named. Check the `--network` flag matches where the
  account actually lives.
- **`master key disabled`** — regular-key-only accounts are
  unsupported by design; the file key is bound to the master key's
  signature.
- **`MAINNET is gated` / `MAINNET is not enabled on this proxy`** —
  one of the two Step 3 switches is missing.
- **`Xaman mutated the challenge`** — the signed transaction came
  back different from the challenge printed. Do not try to work
  around this; the refusal is the tool protecting you. (On builds
  from before Amendment A1 this fired on every mainnet lock — update
  to the current code.)
- **The rehearsal seems to complete instantly** — Xaman sometimes
  resolves an identical payload without a fresh slide-to-sign. Known
  platform behavior; the hash comparison is what matters.
- **A leftover request sits in Xaman Events** — sign-only and
  unsubmitted; it can do nothing. Delete it or let it expire.
