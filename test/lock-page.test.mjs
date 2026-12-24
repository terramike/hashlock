// HashLock — lock.html (sender page) tests.
//
// The page is a WebCrypto port of lib-v2's lockXaman. These tests load
// the page's actual script headlessly and prove the packages it builds
// are accepted by the shipped strict validator AND opened by the
// shipped CLI library — the page and the tool can never drift apart.

import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { webcrypto } from 'node:crypto';
import { unlockXaman } from '../src/lib-v2.mjs';
import { parsePackageJson } from '../src/validate-package.mjs';

const html = readFileSync(new URL('../lock.html', import.meta.url), 'utf8');
const script = html.match(/<script>([\s\S]*?)<\/script>/)[1];
const load = new Function('crypto', 'document', script + '\nreturn { hashlockLock, hashlockUnlockBytes, hlSaltFromHex, hlFetchSigningPubKey };');
const { hashlockLock, hashlockUnlockBytes, hlSaltFromHex, hlFetchSigningPubKey } = load(webcrypto, undefined);

const TXID = 'C'.repeat(63) + '7';
const ADDR = 'rHb9CJAWyB4rj91VRWn96DkukG4bwdtyTh';
const PUB = 'ED' + '22'.repeat(32);
const SALT_HEX = 'ab'.repeat(16);

test('page-built package passes the strict validator and the CLI opens it', async () => {
  const plain = new TextEncoder().encode('locked by the page, opened by the tool — ✓');
  const pkg = await hashlockLock({
    plaintext: plain, txidHex: TXID, saltBytes: hlSaltFromHex(SALT_HEX),
    address: ADDR, network: 'TESTNET', signingPubKey: PUB, filename: 'note.txt', recovery: 'verified',
  }, webcrypto);
  const validated = parsePackageJson(JSON.stringify(pkg)); // throws unless the audited validator accepts it
  assert.equal(validated.challengeLls, 4294967295);
  const back = unlockXaman(validated, TXID);
  assert.equal(Buffer.from(back).toString('utf8'), 'locked by the page, opened by the tool — ✓');
});

test('page self-check re-opens its own package; a wrong hash fails', async () => {
  const plain = new TextEncoder().encode('self check');
  const pkg = await hashlockLock({
    plaintext: plain, txidHex: TXID, saltBytes: hlSaltFromHex(SALT_HEX),
    address: ADDR, network: 'MAINNET', signingPubKey: PUB, filename: 'a.bin', recovery: 'unverified',
  }, webcrypto);
  const back = await hashlockUnlockBytes(pkg, TXID, webcrypto.subtle);
  assert.equal(Buffer.from(back).toString('utf8'), 'self check');
  await assert.rejects(() => hashlockUnlockBytes(pkg, 'D'.repeat(64), webcrypto.subtle));
});

test('the package salt is the challenge salt (bound to the signed MemoData)', async () => {
  const pkg = await hashlockLock({
    plaintext: new Uint8Array([1, 2, 3]), txidHex: TXID, saltBytes: hlSaltFromHex(SALT_HEX),
    address: ADDR, network: 'TESTNET', signingPubKey: PUB, filename: null, recovery: 'unverified',
  }, webcrypto);
  assert.equal(Buffer.from(pkg.salt, 'base64').toString('hex'), SALT_HEX);
});

test('the page talks only to the user-named proxy (no hardcoded RPC hosts)', () => {
  // Browsers cannot call the public XRPL RPC (CORS preflight fails) —
  // the pubkey lookup goes through the proxy like everything else.
  const urls = [...html.matchAll(/https:\/\/[a-z0-9.-]+/gi)].map((m) => m[0].toLowerCase());
  const allowed = new Set(['https://github.com', 'https://terramike.github.io']);
  for (const u of urls) assert.ok(allowed.has(u), 'unexpected external host in lock.html: ' + u);
  assert.ok(!/ripple\.com|rippletest\.net/.test(html), 'no direct RPC endpoints in the page');
  assert.ok(!/<script[^>]+src=/i.test(html), 'no external scripts');
  assert.ok(!/<link[^>]+href=/i.test(html), 'no external stylesheets/fonts');
});

test('pubkey lookup goes to the proxy /pubkey route with the token', async () => {
  const PUB = 'ED' + '44'.repeat(32);
  let seen = null;
  const fakeFetch = async (url, init) => {
    seen = { url, init };
    return { ok: true, json: async () => ({ signingPubKey: PUB }) };
  };
  const out = await hlFetchSigningPubKey('https://proxy.example', 'tok123', ADDR, 'TESTNET', fakeFetch);
  assert.equal(out, PUB);
  assert.equal(seen.url, 'https://proxy.example/pubkey');
  assert.equal(seen.init.headers['X-Test-Token'], 'tok123');
  assert.deepEqual(JSON.parse(seen.init.body), { account: ADDR, network: 'TESTNET' });
});

test('both hash fields are masked by default (a screenshot must not leak the key)', () => {
  assert.match(html, /<input type="password" id="hash1"/);
  assert.match(html, /<input type="password" id="hash2"/);
});

test('Amendment A2: a failed pubkey lookup yields null, and a null-key package validates + opens', async () => {
  const errFetch = async () => ({ ok: false, json: async () => ({ error: 'no signed transaction found' }) });
  const pub = await hlFetchSigningPubKey('https://proxy.example', 'tok', ADDR, 'MAINNET', errFetch);
  assert.equal(pub, null);
  const pkg = await hashlockLock({
    plaintext: new TextEncoder().encode('a2'), txidHex: TXID, saltBytes: hlSaltFromHex(SALT_HEX),
    address: ADDR, network: 'MAINNET', signingPubKey: null, filename: 'a2.txt', recovery: 'verified',
  }, webcrypto);
  assert.equal(pkg.signingPubKey, null);
  assert.equal(parsePackageJson(JSON.stringify(pkg)).signingPubKey, null);
});
