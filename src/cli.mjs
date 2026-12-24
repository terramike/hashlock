#!/usr/bin/env node
// HashLock v1 CLI — seed-held wallets only. Throwaway keys / testnet only per Mike's gates.
// Seeds are read from a file or the HASHLOCK_SEED env var — never a CLI argument
// (arguments land in shell history and process listings).
import { readFileSync, writeFileSync, existsSync, unlinkSync } from 'node:fs';
import { basename } from 'node:path';
import { createInterface } from 'node:readline/promises';
import { generateWallet, walletFromSeed, lockToAddress, lockSelf, unlock, sha256hex } from './lib.mjs';
import {
  buildChallengeTx, verifySignedBlob, lockXaman, unlockXaman, challengeForPackage,
  normalizeTxid, newSalt,
} from './lib-v2.mjs';
import { transportFromEnv, createSignPayload, pollPayload, deletePayload } from './xaman-client.mjs';

function args(argv) {
  const out = { _: [] };
  for (let i = 0; i < argv.length; i++) {
    if (argv[i].startsWith('--')) { out[argv[i].slice(2)] = argv[i + 1] && !argv[i + 1].startsWith('--') ? argv[++i] : true; }
    else out._.push(argv[i]);
  }
  return out;
}
const die = (msg) => { console.error('hashlock: ' + msg); process.exit(1); };

function readSeed(a) {
  if (a['seed-file']) {
    const raw = readFileSync(a['seed-file'], 'utf8').trim();
    try { return JSON.parse(raw).seed || die(`no "seed" field in ${a['seed-file']}`); }
    catch { return raw.split(/\s+/)[0]; } // plain-text seed file
  }
  if (process.env.HASHLOCK_SEED) return process.env.HASHLOCK_SEED;
  die('no seed: pass --seed-file <file> or set HASHLOCK_SEED (seeds are never taken as CLI arguments)');
}
function readWalletJson(path) {
  try { return JSON.parse(readFileSync(path, 'utf8')); }
  catch { die(`cannot read wallet file ${path}`); }
}

// The unlock hash is key material (v2 spec §4): env or interactive prompt
// only, never a CLI argument, never printed back.
async function readUnlockHash() {
  if (process.env.HASHLOCK_UNLOCK_HASH) return process.env.HASHLOCK_UNLOCK_HASH;
  const rl = createInterface({ input: process.stdin, output: process.stderr });
  try { return await rl.question('Paste the transaction hash Xaman shows (64 hex chars): '); }
  finally { rl.close(); }
}
function networkOf(a) {
  const n = String(a.network || 'TESTNET').toUpperCase();
  if (n !== 'TESTNET' && n !== 'MAINNET') die('--network must be TESTNET or MAINNET');
  if (n === 'MAINNET' && process.env.HASHLOCK_ALLOW_MAINNET !== '1') {
    die('MAINNET is gated: set HASHLOCK_ALLOW_MAINNET=1 to run a mainnet flow (see docs/v2-spec.md)');
  }
  return n;
}

const [cmd, ...rest] = process.argv.slice(2);
const a = args(rest);

try {
  if (cmd === 'gen') {
    if (!a.out) die('gen needs --out <wallet.json>');
    if (existsSync(a.out)) die(`${a.out} already exists — refusing to overwrite a wallet file`);
    const w = generateWallet();
    writeFileSync(a.out, JSON.stringify(w, null, 2) + '\n', { mode: 0o600 });
    console.log(`throwaway wallet written to ${a.out} (0600)`);
    console.log(`  address : ${w.address}`);
    console.log(`  pubkey  : ${w.publicKeyHex}`);
    console.log('  WARNING: test/throwaway use only. A seed in a file is a seed at risk.');

  } else if (cmd === 'lock') {
    if (!a.in || !a.out) die('lock needs --in <file> --out <package.hashlock.json>');
    const plaintext = readFileSync(a.in);
    const filename = a['no-name'] ? null : basename(a.in);
    let pkg;
    if (a.self) {
      const wallet = walletFromSeed(readSeed(a));
      pkg = lockSelf(plaintext, wallet, { filename });
      console.log(`self-locked to ${wallet.address}`);
    } else {
      let to = a.to, pubkey = a.pubkey;
      if (a.recipient) { const r = readWalletJson(a.recipient); to = to || r.address; pubkey = pubkey || r.publicKeyHex || r.publicKey; }
      if (!to) die('lock needs --to <rAddress> (or --recipient <wallet.json>)');
      if (!pubkey) die('lock needs --pubkey <ED... hex> — an rAddress alone is a hash; the pubkey is public on-chain for any account that has signed');
      pkg = lockToAddress(plaintext, { recipientPubKey: pubkey, to, filename });
      console.log(`locked to ${to}`);
    }
    writeFileSync(a.out, JSON.stringify(pkg, null, 2) + '\n');
    console.log(`package : ${a.out} (${JSON.stringify(pkg).length} bytes, mode ${pkg.mode}, plaintext sha256 ${sha256hex(plaintext).slice(0, 12)}…)`);

  } else if (cmd === 'unlock') {
    if (!a.in || !a.out) die('unlock needs --in <package.hashlock.json> --out <file>');
    if (existsSync(a.out) && !a.force) die(`${a.out} already exists — pass --force to overwrite`);
    const pkg = JSON.parse(readFileSync(a.in, 'utf8'));
    const wallet = walletFromSeed(readSeed(a));
    const plaintext = unlock(pkg, wallet);
    writeFileSync(a.out, plaintext);
    console.log(`unlocked ${a.in} -> ${a.out}`);
    console.log(`  sha256: ${sha256hex(plaintext)} (${plaintext.length} bytes)`);

  } else if (cmd === 'lock-xaman') {
    if (!a.in || !a.out) die('lock-xaman needs --in <file> --out <package.hashlock.json> --account <rAddress>');
    if (!a.account) die('lock-xaman needs --account <rAddress> (the Xaman account that will sign)');
    const network = networkOf(a);
    const plaintext = readFileSync(a.in);
    const filename = a['no-name'] ? null : basename(a.in);
    const transport = transportFromEnv();
    const saltBytes = newSalt();
    const tx = buildChallengeTx(a.account, saltBytes);
    const p1 = await createSignPayload(transport, tx, { network });
    console.log(`sign in Xaman (${network}, account ${a.account}) — sign-only, submits nothing:`);
    console.log(`  ${p1.signUrl}`);
    const res = await pollPayload(transport, p1.uuid, {
      onState: (m) => { if (m.app_opened) console.log('  …request opened in Xaman, waiting for the signature'); },
    });
    if (!res.meta?.signed || !res.response?.hex) die('payload resolved without a signed blob — no package written');
    const v = verifySignedBlob(tx, res.response.hex, { reportedTxid: res.response.txid });
    console.log(`blob verified: zero field mutations, signature valid, signer key ${v.keyType}`);
    const pkg = lockXaman(plaintext, {
      address: a.account, network, saltBytes, txidHex: v.txid, signingPubKey: v.signingPubKey, filename,
    });
    writeFileSync(a.out, JSON.stringify(pkg, null, 2) + '\n');
    console.log(`package : ${a.out} (mode xaman-hash, plaintext sha256 ${sha256hex(plaintext).slice(0, 12)}…)`);
    if (a.rehearsal) { // opt-in only (Mike's ruling 2026-12-24: streamlined by default)
      const p2 = await createSignPayload(transport, tx, { network });
      console.log('\nREHEARSAL — prove the unlock before you rely on this file.');
      console.log(`Sign the identical challenge again: ${p2.signUrl}`);
      const pasted = normalizeTxid(await readUnlockHash());
      await deletePayload(transport, p2.uuid).catch(() => {}); // clear it from Xaman Events
      if (pasted !== v.txid) {
        unlinkSync(a.out);
        die('rehearsal hash does NOT match the lock hash — package destroyed. Do not re-lock until this is understood.');
      }
      console.log('rehearsal hash matches — unlock path proven for this file.');
    }

  } else if (cmd === 'unlock-xaman') {
    if (!a.in || !a.out) die('unlock-xaman needs --in <package.hashlock.json> --out <file>');
    if (existsSync(a.out) && !a.force) die(`${a.out} already exists — pass --force to overwrite`);
    const pkg = JSON.parse(readFileSync(a.in, 'utf8'));
    if (pkg.version !== 2 || pkg.mode !== 'xaman-hash') die('not a v2 xaman-hash package');
    const network = pkg.network || 'TESTNET';
    if (network === 'MAINNET' && process.env.HASHLOCK_ALLOW_MAINNET !== '1') {
      die('this is a MAINNET package: set HASHLOCK_ALLOW_MAINNET=1 to run its unlock flow');
    }
    const transport = transportFromEnv();
    const tx = challengeForPackage(pkg);
    const p = await createSignPayload(transport, tx, { network });
    console.log(`sign in Xaman (${network}, account ${pkg.to}) — sign-only, submits nothing:`);
    console.log(`  ${p.signUrl}`);
    let txid = null;
    try {
      const res = await pollPayload(transport, p.uuid, { timeoutMs: 60000, intervalMs: 4000 });
      if (res.meta?.signed && res.response?.hex) {
        txid = verifySignedBlob(tx, res.response.hex, { reportedTxid: res.response.txid }).txid;
        console.log('signed blob delivered — hash taken from the blob, no paste needed.');
      }
    } catch { /* not delivered in the window — the paste path below is the normal one */ }
    if (!txid) txid = normalizeTxid(await readUnlockHash());
    // The request is spent the moment we have the hash — clear it out of
    // the user's Xaman Events instead of leaving it sitting there.
    await deletePayload(transport, p.uuid).catch(() => {});
    const plaintext = unlockXaman(pkg, txid);
    writeFileSync(a.out, plaintext);
    console.log(`unlocked ${a.in} -> ${a.out}`);
    console.log(`  sha256: ${sha256hex(plaintext)} (${plaintext.length} bytes)`);

  } else if (cmd === 'info') {
    if (!a.in) die('info needs --in <package.hashlock.json>');
    const pkg = JSON.parse(readFileSync(a.in, 'utf8'));
    for (const k of ['format', 'version', 'mode', 'to', 'network', 'signingPubKey', 'filename', 'size', 'created']) {
      if (pkg[k] !== undefined && pkg[k] !== null) console.log(`${k.padEnd(14)}: ${pkg[k]}`);
    }

  } else {
    console.log(`HashLock — lock a file to an XRPL rAddress

  v1 (seed-held Ed25519 wallets):
  hashlock gen    --out <wallet.json>
  hashlock lock   --in <file> --out <pkg> --to <rAddress> --pubkey <ED…hex>
  hashlock lock   --in <file> --out <pkg> --recipient <wallet.json>
  hashlock lock   --in <file> --out <pkg> --self --seed-file <wallet.json>
  hashlock unlock --in <pkg> --out <file> --seed-file <wallet.json> [--force]

  v2 (Xaman-held accounts, hash-keyed — docs/v2-spec.md):
  hashlock lock-xaman   --in <file> --out <pkg> --account <rAddress> [--network TESTNET|MAINNET] [--rehearsal] [--no-name]
  hashlock unlock-xaman --in <pkg> --out <file> [--force]
  hashlock info         --in <pkg>

  Seeds come from --seed-file or $HASHLOCK_SEED, never a CLI argument.
  The v2 unlock hash comes from $HASHLOCK_UNLOCK_HASH or an interactive
  prompt, never a CLI argument. Xaman transport: $XAMAN_API_KEY +
  $XAMAN_API_SECRET (direct) or $HASHLOCK_XAMAN_PROXY_URL +
  $HASHLOCK_XAMAN_PROXY_TOKEN (user-hosted proxy). MAINNET flows require
  $HASHLOCK_ALLOW_MAINNET=1.`);
    process.exit(cmd ? 1 : 0);
  }
} catch (e) { die(e.message); }
