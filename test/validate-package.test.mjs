// HL-06 / HL-G4 — strict package validation. A package is an untrusted
// instruction source: every hostile variant below must be rejected by
// validatePackage/parsePackageJson, which the CLI runs BEFORE any network
// request (proven end-to-end in cli-e2e.test.mjs with a counting stub
// transport server).
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { generateWallet, walletFromSeed, lockToAddress, lockSelf } from '../src/lib.mjs';
import { lockXaman } from '../src/lib-v2.mjs';
import { validatePackage, parsePackageJson, MAX_PACKAGE_JSON_BYTES } from '../src/validate-package.mjs';

const recip = generateWallet();
const recipWallet = walletFromSeed(recip.seed);
const plain = Buffer.from('validation test payload');
const v1ecdh = () => lockToAddress(plain, { recipientPubKey: recip.publicKeyHex, to: recip.address });
const v1self = () => lockSelf(plain, recipWallet);
const TXID = 'AB'.repeat(32);
const v2 = () => lockXaman(plain, {
  address: recip.address, network: 'TESTNET', saltBytes: Buffer.alloc(16, 7),
  txidHex: TXID, signingPubKey: recip.publicKeyHex, recovery: 'unverified',
});
const b64 = (buf) => Buffer.from(buf).toString('base64');
const reB64 = (s, bytes) => b64(bytes);

test('HL-06: well-formed v1 (both modes) and v2 packages validate', () => {
  for (const pkg of [v1ecdh(), v1self(), v2()]) assert.equal(validatePackage(pkg), pkg);
  assert.equal(parsePackageJson(JSON.stringify(v2())).mode, 'xaman-hash');
});

const hostile = (name, make, pattern) => test(`HL-06 NEGATIVE: ${name}`, () => {
  assert.throws(() => validatePackage(make()), pattern);
});

hostile('wrong format string', () => ({ ...v2(), format: 'siglock' }), /format must be/);
hostile('version 3', () => ({ ...v2(), version: 3 }), /version must be/);
hostile('version as string', () => ({ ...v2(), version: '2' }), /version must be/);
hostile('unknown mode', () => ({ ...v2(), mode: 'xaman-sig' }), /mode must be exactly one of/);
hostile('unknown extra field', () => ({ ...v2(), backdoor: 'x' }), /unknown field "backdoor"/);
hostile('missing salt', () => { const p = v2(); delete p.salt; return p; }, /missing field "salt"/);
hostile('address with a bad checksum', () => ({ ...v2(), to: recip.address.slice(0, -1) + (recip.address.endsWith('q') ? 'r' : 'q') }), /not a valid rAddress/);
hostile('address of the wrong type', () => ({ ...v2(), to: 12345 }), /not a valid rAddress/);
hostile('network lowercase', () => ({ ...v2(), network: 'testnet' }), /network.*TESTNET.*MAINNET/);
hostile('network undefined value', () => ({ ...v2(), network: 'DEVNET' }), /network.*TESTNET.*MAINNET/);
hostile('network missing (no silent default)', () => { const p = v2(); delete p.network; return p; }, /missing field "network"/);
hostile('salt 15 bytes', () => ({ ...v2(), salt: reB64(null, Buffer.alloc(15)) }), /"salt" must decode to 16 bytes/);
hostile('salt 17 bytes', () => ({ ...v2(), salt: reB64(null, Buffer.alloc(17)) }), /"salt" must decode to 16 bytes/);
hostile('fileNonce 13 bytes', () => ({ ...v2(), fileNonce: reB64(null, Buffer.alloc(13)) }), /"fileNonce" must decode to 12 bytes/);
hostile('ephPub 31 bytes (v1 ecdh)', () => ({ ...v1ecdh(), ephPub: reB64(null, Buffer.alloc(31)) }), /"ephPub" must decode to 32 bytes/);
hostile('wrappedKey 47 bytes (tag truncated)', () => ({ ...v1ecdh(), wrappedKey: reB64(null, Buffer.alloc(47)) }), /"wrappedKey" must decode to 48 bytes/);
hostile('wrappedKey 49 bytes', () => ({ ...v1ecdh(), wrappedKey: reB64(null, Buffer.alloc(49)) }), /"wrappedKey" must decode to 48 bytes/);
hostile('fileCt shorter than a GCM tag', () => { const p = { ...v2(), fileCt: reB64(null, Buffer.alloc(15)) }; p.size = 0; return p; }, /at least 16 bytes/);
hostile('size does not match fileCt', () => ({ ...v2(), size: 9999 }), /does not match fileCt/);
hostile('size negative', () => ({ ...v2(), size: -1 }), /"size" must be/);
hostile('non-canonical base64 (whitespace)', () => ({ ...v2(), salt: v2().salt.slice(0, 8) + ' ' + v2().salt.slice(8) }), /not canonical base64/);
hostile('non-canonical base64 (bad padding)', () => ({ ...v2(), salt: v2().salt.replace(/=$/, '') + '===' }), /not canonical base64/);
hostile('base64 field of the wrong type', () => ({ ...v2(), salt: 42 }), /must be a non-empty base64 string/);
hostile('signingPubKey too short', () => ({ ...v2(), signingPubKey: '02AB' }), /signingPubKey/);
hostile('signingPubKey bad prefix', () => ({ ...v2(), signingPubKey: '04' + 'AB'.repeat(32) }), /signingPubKey/);
hostile('bogus recovery label', () => ({ ...v2(), recovery: 'probably-fine' }), /"recovery" must be/);
hostile('created not a date', () => ({ ...v2(), created: 'yesterday-ish' }), /"created" must be/);
hostile('filename too long', () => ({ ...v2(), filename: 'x'.repeat(256) }), /"filename" must be/);
hostile('array instead of object', () => [1, 2, 3], /must be a JSON object/);
hostile('null package', () => null, /must be a JSON object/);

test('HL-06 NEGATIVE: duplicate top-level JSON keys are rejected at parse time', () => {
  const good = JSON.stringify(v2());
  const dup = good.replace('"mode":', '"salt":"AAAAAAAAAAAAAAAAAAAAAA==","mode":');
  assert.throws(() => parsePackageJson(dup), /duplicate field "salt"/);
});

test('HL-06 NEGATIVE: oversized package text is rejected (cap is injectable for tests)', () => {
  assert.throws(() => parsePackageJson(JSON.stringify(v2()), { maxBytes: 64 }), /size cap/);
  assert.ok(MAX_PACKAGE_JSON_BYTES >= 64 * 1024 * 1024, 'production cap is generous, not a toy');
});

hostile('HL-G4-A: mode as an ARRAY (template coercion would stringify it to a valid key)',
  () => ({ ...v2(), mode: ['xaman-hash'] }), /mode must be exactly one of/);
hostile('HL-G4-A: mode as a number', () => ({ ...v1self(), mode: 0 }), /mode must be exactly one of/);
hostile('HL-G4-A: mode as an object', () => ({ ...v2(), mode: { toString: () => 'xaman-hash' } }), /mode must be exactly one of/);
hostile('HL-G4-A: mode missing entirely', () => { const p = v2(); delete p.mode; return p; }, /mode must be exactly one of/);

test('HL-06: v1 packages carry no network field and reject one if added', () => {
  assert.throws(() => validatePackage({ ...v1self(), network: 'TESTNET' }), /unknown field "network"/);
});
