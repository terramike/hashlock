#!/usr/bin/env node
// HashLock CLI. Seeds are read from a file or the HASHLOCK_SEED env var —
// never a CLI argument (arguments land in shell history and process lists).
// The v2 unlock hash likewise comes from $HASHLOCK_UNLOCK_HASH or a
// no-echo interactive prompt — never a CLI argument, never agent chat
// (SOL audit 2026-12-24, HL-07).
//
// Post-audit hardening wired here: strict package validation before any
// network request (HL-06), payload DELETE attempted on every exit path
// (HL-07 — cleanup, not revocation), atomic exclusive 0600 outputs with
// explicit --force overwrite and input/output alias refusal (HL-08),
// plaintext digests only behind --verbose (HL-07).
import { readFileSync, statSync, openSync, readSync, closeSync } from 'node:fs';
import { basename } from 'node:path';
import { generateWallet, walletFromSeed, lockToAddress, lockSelf, unlock, sha256hex } from './lib.mjs';
import {
  buildChallengeTx, verifySignedBlob, lockXaman, unlockXaman, challengeForPackage,
  normalizeTxid, newSalt,
} from './lib-v2.mjs';
import { parsePackageJson, isValidRAddress, MAX_PACKAGE_JSON_BYTES } from './validate-package.mjs';
import { writeFileSafe, assertNotAlias } from './fs-safe.mjs';
import { readSecretNoEcho } from './secret-prompt.mjs';
import { transportFromEnv, createSignPayload, pollPayload, deletePayload } from './xaman-client.mjs';
import { assertAccountEligible } from './account-check.mjs';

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
// HL-G4-A: package files are read BOUNDED. The size cap is enforced from
// the file's stat BEFORE any read, and again during the read itself (a
// file that grows between stat and read still cannot exceed the cap) —
// the previous flow read the whole file into memory and only then let
// parsePackageJson apply its cap, so an oversized input was fully
// resident before rejection.
function readPackageText(path) {
  let size;
  try { size = statSync(path).size; } catch { die(`cannot read package file ${path}`); }
  if (size > MAX_PACKAGE_JSON_BYTES) {
    die(`package file ${path} is ${size} bytes — over the ${MAX_PACKAGE_JSON_BYTES}-byte cap; refusing to read it into memory`);
  }
  const fd = openSync(path, 'r');
  try {
    const chunks = [];
    let total = 0;
    const buf = Buffer.alloc(64 * 1024);
    for (;;) {
      const n = readSync(fd, buf, 0, buf.length, null);
      if (n === 0) break;
      total += n;
      if (total > MAX_PACKAGE_JSON_BYTES) {
        die(`package file ${path} grew past the ${MAX_PACKAGE_JSON_BYTES}-byte cap while reading; refusing`);
      }
      chunks.push(Buffer.from(buf.subarray(0, n)));
    }
    return Buffer.concat(chunks).toString('utf8');
  } finally { closeSync(fd); }
}
function readWalletJson(path) {
  try { return JSON.parse(readFileSync(path, 'utf8')); }
  catch { die(`cannot read wallet file ${path}`); }
}

function writeOut(path, data, a, { mode = 0o600 } = {}) {
  try { writeFileSafe(path, data, { force: !!a.force, mode }); }
  catch (e) {
    if (e.code === 'EEXIST') die(`${path} already exists — pass --force to overwrite`);
    throw e;
  }
}

// The unlock hash is key material (v2 spec §4): env or a no-echo prompt
// only, never a CLI argument, never printed back, never via agent chat.
async function readUnlockHash() {
  if (process.env.HASHLOCK_UNLOCK_HASH) return process.env.HASHLOCK_UNLOCK_HASH;
  return readSecretNoEcho({ prompt: 'Paste the transaction hash Xaman shows (64 hex chars, input hidden): ' });
}
function networkOf(a) {
  const n = String(a.network || 'TESTNET').toUpperCase();
  if (n !== 'TESTNET' && n !== 'MAINNET') die('--network must be TESTNET or MAINNET');
  if (n === 'MAINNET' && process.env.HASHLOCK_ALLOW_MAINNET !== '1') {
    die('MAINNET is gated: set HASHLOCK_ALLOW_MAINNET=1 to run a mainnet flow (see docs/v2-spec.md)');
  }
  return n;
}
// HL-G2-A.1: eligibility is established before EVERY payload creation —
// initial lock, rehearsal (a FRESH check; the account can become
// ineligible after the original lock), and unlock, on every transport.
// The proxy Worker checks its own routes too, but the direct transport
// has no Worker, so the CLI never delegates this gate.
async function checkEligibleOrDie(account, network) {
  try {
    const acct = await assertAccountEligible(account, { network });
    console.log(`account eligible on ${network}: live sequence ${acct.sequence}, master key enabled`);
    return acct;
  } catch (e) { die(e.message); }
}
// HL-G2-A pre-sign verification, completed by HL-G2-A.1: the summary
// covers the COMPLETE permitted challenge — every field, the MemoType,
// exactly one memo, and the absence of anything else — and states the
// refusal rule: a field the user cannot inspect in Xaman is a field
// they must not sign over. Trust rests on the challenge being
// constructed from parameters (locally, or by the user's own Worker)
// plus this comparison — never on a relay's say-so.
function printChallengeSummary(tx, network) {
  const memo = tx.Memos[0].Memo;
  const memoTypeText = Buffer.from(memo.MemoType, 'hex').toString('utf8');
  const memoDataText = Buffer.from(memo.MemoData, 'hex').toString('utf8');
  console.log('expected challenge — compare EVERY line with what Xaman shows BEFORE you sign:');
  console.log('  TransactionType    : AccountSet (sign-only — submits nothing)');
  console.log(`  Account            : ${tx.Account}`);
  console.log(`  network            : ${network}`);
  console.log('  Sequence           : 0');
  console.log('  Fee                : 12 drops');
  console.log(`  LastLedgerSequence : ${tx.LastLedgerSequence}`);
  console.log('  Memos              : exactly ONE memo, containing:');
  console.log(`    MemoType         : ${memoTypeText}`);
  console.log(`    MemoData         : ${memoDataText}`);
  console.log('  — and NO other fields anywhere in the transaction.');
  console.log('If Xaman does not let you inspect any of these fields, or shows anything extra or different — DO NOT SIGN.');
}
function gateMainnet(network) {
  if (network === 'MAINNET' && process.env.HASHLOCK_ALLOW_MAINNET !== '1') {
    die('this is a MAINNET package: set HASHLOCK_ALLOW_MAINNET=1 to run its unlock flow');
  }
}

const [cmd, ...rest] = process.argv.slice(2);
const a = args(rest);
const verbose = !!a.verbose;

try {
  if (cmd === 'gen') {
    if (!a.out) die('gen needs --out <wallet.json>');
    const w = generateWallet();
    writeOut(a.out, JSON.stringify(w, null, 2) + '\n', {}); // exclusive, 0600
    console.log(`throwaway wallet written to ${a.out} (0600)`);
    console.log(`  address : ${w.address}`);
    console.log(`  pubkey  : ${w.publicKeyHex}`);
    console.log('  WARNING: test/throwaway use only. A seed in a file is a seed at risk.');

  } else if (cmd === 'lock') {
    if (!a.in || !a.out) die('lock needs --in <file> --out <package.hashlock.json>');
    assertNotAlias(a.in, a.out);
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
    writeOut(a.out, JSON.stringify(pkg, null, 2) + '\n', a, { mode: 0o644 });
    console.log(`package : ${a.out} (${JSON.stringify(pkg).length} bytes, mode ${pkg.mode})`);
    if (verbose) console.log(`  plaintext sha256: ${sha256hex(plaintext)}`);

  } else if (cmd === 'unlock') {
    if (!a.in || !a.out) die('unlock needs --in <package.hashlock.json> --out <file>');
    assertNotAlias(a.in, a.out);
    const pkg = parsePackageJson(readPackageText(a.in)); // HL-06: validate first
    const wallet = walletFromSeed(readSeed(a));
    const plaintext = unlock(pkg, wallet);
    writeOut(a.out, plaintext, a); // 0600, exclusive unless --force
    console.log(`unlocked ${a.in} -> ${a.out} (${plaintext.length} bytes)`);
    if (verbose) console.log(`  sha256: ${sha256hex(plaintext)}`);

  } else if (cmd === 'lock-xaman') {
    if (!a.in || !a.out) die('lock-xaman needs --in <file> --out <package.hashlock.json> --account <rAddress>');
    if (!a.account) die('lock-xaman needs --account <rAddress> (the Xaman account that will sign)');
    if (!isValidRAddress(a.account)) die('--account is not a valid rAddress');
    assertNotAlias(a.in, a.out);
    const network = networkOf(a);
    // HL-G2-A: eligibility is established BEFORE any payload exists —
    // an ineligible account is refused before any Xaman request is made.
    await checkEligibleOrDie(a.account, network);
    const plaintext = readFileSync(a.in);
    const filename = a['no-name'] ? null : basename(a.in);
    const transport = transportFromEnv();
    const saltBytes = newSalt();
    const saltHex = saltBytes.toString('hex');
    const tx = buildChallengeTx(a.account, saltBytes);
    const p1 = await createSignPayload(transport, tx, { network, challenge: { account: a.account, saltHex, lls: tx.LastLedgerSequence } });
    printChallengeSummary(tx, network);
    console.log(`sign in Xaman (${network}, account ${a.account}) — sign-only, submits nothing:`);
    console.log(`  ${p1.signUrl}`);
    let v = null, failure = null;
    try {
      const res = await pollPayload(transport, p1.uuid, {
        capability: p1.capability,
        onState: (m) => { if (m.app_opened) console.log('  …request opened in Xaman, waiting for the signature'); },
      });
      if (!res.meta?.signed || !res.response?.hex) throw new Error('payload resolved without a signed blob — no package written');
      v = verifySignedBlob(tx, res.response.hex, { reportedTxid: res.response.txid ?? null });
    } catch (e) { failure = e; }
    // HL-07: the payload is spent (or dead) either way — always attempt
    // cleanup, on success and on failure. Cleanup is not revocation.
    await deletePayload(transport, p1.uuid, { capability: p1.capability }).catch(() => {});
    if (failure) die(failure.message);
    console.log(`blob verified: exact challenge, signature valid, signer key ${v.keyType}`);

    // HL-08: rehearsal runs BEFORE the package is written — a failed
    // rehearsal leaves no package behind and touches no existing file.
    let recovery = 'unverified';
    if (a.rehearsal) { // opt-in only (Mike's ruling 2026-12-24: streamlined by default)
      // HL-G2-A.1: the rehearsal is a NEW signing request — eligibility
      // is re-established FRESH before its payload is created. The
      // account may have become ineligible since the lock's check.
      await checkEligibleOrDie(a.account, network);
      const p2 = await createSignPayload(transport, tx, { network, challenge: { account: a.account, saltHex, lls: tx.LastLedgerSequence } });
      console.log('\nREHEARSAL — prove the unlock before you rely on this file.');
      console.log(`Sign the identical challenge again: ${p2.signUrl}`);
      let pasted = null, rFailure = null;
      try { pasted = normalizeTxid(await readUnlockHash()); } catch (e) { rFailure = e; }
      await deletePayload(transport, p2.uuid, { capability: p2.capability }).catch(() => {});
      if (rFailure) die(rFailure.message);
      if (pasted !== v.txid) {
        die('rehearsal hash does NOT match the lock hash — no package was written. Do not re-lock until this is understood.');
      }
      recovery = 'verified';
      console.log('rehearsal hash matches — unlock path proven for this file.');
    }
    const pkg = lockXaman(plaintext, {
      address: a.account, network, saltBytes, txidHex: v.txid, signingPubKey: v.signingPubKey, filename, recovery, challengeLls: tx.LastLedgerSequence,
    });
    writeOut(a.out, JSON.stringify(pkg, null, 2) + '\n', a, { mode: 0o644 });
    console.log(`package : ${a.out} (mode xaman-hash, recovery ${recovery})`);
    if (verbose) console.log(`  plaintext sha256: ${sha256hex(plaintext)}`);

  } else if (cmd === 'unlock-xaman') {
    if (!a.in || !a.out) die('unlock-xaman needs --in <package.hashlock.json> --out <file>');
    assertNotAlias(a.in, a.out);
    // HL-06: the package is fully validated BEFORE any network request —
    // a hostile package must not be able to trigger a signing request.
    const pkg = parsePackageJson(readPackageText(a.in));
    if (pkg.version !== 2 || pkg.mode !== 'xaman-hash') die('not a v2 xaman-hash package');
    const network = pkg.network; // validator guarantees TESTNET | MAINNET, no defaulting
    gateMainnet(network);
    // HL-G2-A.1: unlock is a signing request too — eligibility is
    // established before its payload is created, on every transport.
    // (An account eligible at lock time may not be eligible now.)
    await checkEligibleOrDie(pkg.to, network);
    const transport = transportFromEnv();
    const tx = challengeForPackage(pkg);
    const saltHex = Buffer.from(pkg.salt, 'base64').toString('hex');
    const p = await createSignPayload(transport, tx, { network, challenge: { account: pkg.to, saltHex, lls: tx.LastLedgerSequence } });
    printChallengeSummary(tx, network);
    console.log(`sign in Xaman (${network}, account ${pkg.to}) — sign-only, submits nothing:`);
    console.log(`  ${p.signUrl}`);
    let txid = null, failure = null;
    try {
      try {
        const res = await pollPayload(transport, p.uuid, { capability: p.capability, timeoutMs: 60000, intervalMs: 4000 });
        if (res.meta?.signed && res.response?.hex) {
          txid = verifySignedBlob(tx, res.response.hex, { reportedTxid: res.response.txid ?? null }).txid;
          console.log('signed blob delivered — hash taken from the blob, no paste needed.');
        }
      } catch { /* not delivered in the window — the paste path below is the normal one */ }
      if (!txid) txid = normalizeTxid(await readUnlockHash());
    } catch (e) { failure = e; }
    // The request is spent the moment we have the hash (and dead if we
    // failed) — clear it out of the user's Xaman Events on every path.
    await deletePayload(transport, p.uuid, { capability: p.capability }).catch(() => {});
    if (failure) die(failure.message);
    const plaintext = unlockXaman(pkg, txid);
    writeOut(a.out, plaintext, a); // 0600, exclusive unless --force
    console.log(`unlocked ${a.in} -> ${a.out} (${plaintext.length} bytes)`);
    console.log(`  recovery (unauthenticated): ${pkg.recovery ?? 'unverified'} — not evidence of rehearsal`);
    if (verbose) console.log(`  sha256: ${sha256hex(plaintext)}`);

  } else if (cmd === 'info') {
    if (!a.in) die('info needs --in <package.hashlock.json>');
    const pkg = parsePackageJson(readPackageText(a.in));
    for (const k of ['format', 'version', 'mode', 'to', 'network', 'signingPubKey', 'filename', 'size', 'created']) {
      if (pkg[k] !== undefined && pkg[k] !== null) console.log(`${k.padEnd(14)}: ${pkg[k]}`);
    }
    // HL-G7-B: `recovery` is UNAUTHENTICATED metadata — it is not covered
    // by the AEAD, anyone can flip it without touching the ciphertext,
    // and a missing field means unverified. It is presented exactly that
    // way, never as proof a rehearsal happened.
    if (pkg.version === 2) {
      console.log(`${'recovery (unauthenticated)'.padEnd(14)}: ${pkg.recovery ?? 'unverified'} — not evidence of rehearsal`);
    }

  } else {
    console.log(`HashLock — lock a file to an XRPL rAddress

  v1 (seed-held Ed25519 wallets):
  hashlock gen    --out <wallet.json>
  hashlock lock   --in <file> --out <pkg> --to <rAddress> --pubkey <ED…hex> [--force]
  hashlock lock   --in <file> --out <pkg> --recipient <wallet.json>
  hashlock lock   --in <file> --out <pkg> --self --seed-file <wallet.json>
  hashlock unlock --in <pkg> --out <file> --seed-file <wallet.json> [--force]

  v2 (Xaman-held accounts, hash-keyed — docs/v2-spec.md):
  hashlock lock-xaman   --in <file> --out <pkg> --account <rAddress> [--network TESTNET|MAINNET] [--rehearsal] [--no-name] [--force]
  hashlock unlock-xaman --in <pkg> --out <file> [--force]
  hashlock info         --in <pkg>

  Seeds come from --seed-file or $HASHLOCK_SEED, never a CLI argument.
  The v2 unlock hash comes from $HASHLOCK_UNLOCK_HASH or a no-echo
  interactive prompt, never a CLI argument. Xaman transport: $XAMAN_API_KEY +
  $XAMAN_API_SECRET (direct) or $HASHLOCK_XAMAN_PROXY_URL +
  $HASHLOCK_XAMAN_PROXY_TOKEN (user-hosted proxy; the proxy builds the
  challenge itself). MAINNET flows require $HASHLOCK_ALLOW_MAINNET=1.
  Plaintext digests print only with --verbose.`);
    process.exit(cmd ? 1 : 0);
  }
} catch (e) { die(e.message); }
