// HashLock — unlock.html (recipient page) tests.
//
// The page is a WebCrypto port of lib-v2's unlockXaman. These tests load
// the page's actual script headlessly and prove it opens real packages
// produced by the shipped library, with the shipped derivation — not a
// re-implementation that could drift.

import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { webcrypto } from 'node:crypto';
import { lockXaman, newSalt } from '../src/lib-v2.mjs';
import { generateWallet, lockToAddress } from '../src/lib.mjs';

const html = readFileSync(new URL('../unlock.html', import.meta.url), 'utf8');
const script = html.match(/<script>([\s\S]*?)<\/script>/)[1];
const load = new Function('crypto', 'document', script + '\nreturn { hashlockUnlock, hlCheckPackage };');
const { hashlockUnlock, hlCheckPackage } = load(webcrypto, undefined);

const TXID = 'A'.repeat(63) + '1'; // fixed, valid 64-hex
const ADDR = 'rHb9CJAWyB4rj91VRWn96DkukG4bwdtyTh'; // well-known example address shape (checksum-valid)

function makePkg(plaintext, txid = TXID) {
  return lockXaman(Buffer.from(plaintext), {
    address: ADDR, network: 'TESTNET', saltBytes: newSalt(), txidHex: txid,
    signingPubKey: 'ED' + '11'.repeat(32), filename: 'note.txt', recovery: 'verified',
  });
}

test('page opens a real lib-v2 package, byte-identical', async () => {
  const pkg = makePkg('the recipient page works — ✓ unicode too');
  const out = await hashlockUnlock(pkg, TXID, webcrypto.subtle);
  assert.equal(Buffer.from(out).toString('utf8'), 'the recipient page works — ✓ unicode too');
});

test('page accepts the key with spaces and uppercase (pasted from Xaman)', async () => {
  const pkg = makePkg('paste tolerance');
  const messy = '  ' + TXID.toLowerCase().replace(/(.{8})/g, '$1 ') + ' ';
  const out = await hashlockUnlock(pkg, messy, webcrypto.subtle);
  assert.equal(Buffer.from(out).toString('utf8'), 'paste tolerance');
});

test('wrong key is refused as WRONG_KEY (GCM auth), not garbage output', async () => {
  const pkg = makePkg('secret');
  await assert.rejects(() => hashlockUnlock(pkg, 'B'.repeat(64), webcrypto.subtle), /WRONG_KEY/);
});

test('short / malformed key is refused as BAD_KEY before any crypto', async () => {
  const pkg = makePkg('secret');
  await assert.rejects(() => hashlockUnlock(pkg, 'abc123', webcrypto.subtle), /BAD_KEY/);
});

test('a v1 package is refused with the plain-language V1 code', async () => {
  const w = generateWallet();
  const v1 = lockToAddress(Buffer.from('v1 file'), { recipientPubKey: w.publicKeyHex, to: w.address, filename: 'x.txt' });
  assert.throws(() => hlCheckPackage(v1), /V1_PACKAGE/);
});

test('a non-HashLock JSON is refused', () => {
  assert.throws(() => hlCheckPackage({ hello: 'world' }), /NOT_HASHLOCK/);
  assert.throws(() => hlCheckPackage(null), /NOT_HASHLOCK/);
});

test('the page makes no network-capable references (recipient safety invariant)', () => {
  assert.ok(!/<script[^>]+src=/i.test(html), 'no external scripts');
  assert.ok(!/<link[^>]+href=/i.test(html), 'no external stylesheets/fonts');
  assert.ok(!/\bfetch\s*\(/.test(html), 'no fetch()');
  assert.ok(!/XMLHttpRequest|WebSocket|EventSource|sendBeacon/.test(html), 'no other network APIs');
  assert.ok(!/<img[^>]+src=/i.test(html), 'no external images');
});

test('the key field is masked by default (a screenshot must not leak the key)', () => {
  assert.match(html, /<input type="password" id="key"/);
  assert.match(html, /id="keyToggle"/);
});
