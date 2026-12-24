// SigLock v2 tests — offline. Fixtures are REAL signed blobs from the live
// Xaman test of 2026-12-23 (testnet, Mike's throwaway test account):
//   fixtures/xaman-sign1.hex   — challenge salt 0xaa×16, domain SIGLOCK-SELF-V1:
//   fixtures/xaman-variant.hex — challenge salt 0xbb×16, same domain
// Their txids were reported by the Xaman platform AND displayed in-app.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import {
  buildChallengeTx, LEGACY_CHALLENGE_LLS, verifySignedBlob, txidFromBlob, verifyTxSignature,
  rAddressFromXrplPubKey, keyTypeOf, normalizeTxid, keyFromTxid,
  lockXaman, unlockXaman, challengeForPackage, DOMAIN_V2,
} from '../src/lib-v2.mjs';
import { pinnedTx } from './historical-challenge.mjs';
import { decode, encode } from 'ripple-binary-codec';

const ADDR = 'r5C18kwmzhzMeTusLWz9L8CJFqN56Fqqf';
const DOMAIN_V1 = 'SIGLOCK-SELF-V1:';
const SALT_AA = Buffer.alloc(16, 0xaa);
const SALT_BB = Buffer.alloc(16, 0xbb);
const blob1 = readFileSync(new URL('./fixtures/xaman-sign1.hex', import.meta.url), 'utf8').trim();
const blobV = readFileSync(new URL('./fixtures/xaman-variant.hex', import.meta.url), 'utf8').trim();
const TXID_1 = '92E926A9BBCC2DE1386ECB9ECDC81786720FBA7B2B8CD0CA4E49837591151794';
const TXID_V = 'AC4718F99DACCC095CF1738A04AB98AD6D01A780197C4CF530B36A02A1452DF8';
const sent1 = buildChallengeTx(ADDR, SALT_AA, DOMAIN_V1, LEGACY_CHALLENGE_LLS); // live fixture: pre-amendment (A1)
const sentV = buildChallengeTx(ADDR, SALT_BB, DOMAIN_V1, LEGACY_CHALLENGE_LLS); // live fixture: pre-amendment (A1)

test('challenge builder reproduces the exact tx sent in the live test', () => {
  assert.deepEqual(sent1, pinnedTx(ADDR));
});

test('txid recomputed from blob equals the platform-reported txid (both fixtures)', () => {
  assert.equal(txidFromBlob(blob1), TXID_1);
  assert.equal(txidFromBlob(blobV), TXID_V);
});

test('verifySignedBlob: zero mutations, secp key, valid signature, txid cross-check', () => {
  const v = verifySignedBlob(sent1, blob1, { reportedTxid: TXID_1 });
  assert.equal(v.txid, TXID_1);
  assert.equal(v.keyType, 'secp256k1');
  assert.equal(v.signingPubKey, '029A3D3125B3495A94706A560E610284B7E3C6D4303D3560A75063D77F9F7301F0');
  const vv = verifySignedBlob(sentV, blobV, { reportedTxid: TXID_V });
  assert.equal(vv.txid, TXID_V);
});

test('address derivation from the fixture secp256k1 key', () => {
  assert.equal(rAddressFromXrplPubKey('029A3D3125B3495A94706A560E610284B7E3C6D4303D3560A75063D77F9F7301F0'), ADDR);
  assert.equal(keyTypeOf('029A3D3125B3495A94706A560E610284B7E3C6D4303D3560A75063D77F9F7301F0'), 'secp256k1');
});

test('mutation detection: a re-encoded blob with Fee changed is caught by name', () => {
  const d = decode(blob1);
  d.Fee = '13';
  const tampered = encode(d);
  assert.throws(() => verifySignedBlob(sent1, tampered, { reportedTxid: null }), /mutated the challenge: Fee/);
});

test('signature verification rejects a blob whose signature was replaced', () => {
  const d = decode(blob1);
  const d2 = decode(blobV);
  d.TxnSignature = d2.TxnSignature; // valid DER, wrong message
  assert.equal(verifyTxSignature(d), false);
});

test('lock/unlock round-trip keyed by the real sign1 txid', () => {
  const plain = Buffer.from('SigLock v2 production-path round trip. ' + 'q'.repeat(500));
  const pkg = lockXaman(plain, {
    address: ADDR, network: 'TESTNET', saltBytes: SALT_AA,
    txidHex: TXID_1, signingPubKey: '029A3D3125B3495A94706A560E610284B7E3C6D4303D3560A75063D77F9F7301F0',
    filename: 'note.txt',
  });
  assert.equal(pkg.version, 2);
  assert.equal(pkg.mode, 'xaman-hash');
  const out = unlockXaman(pkg, TXID_1.toLowerCase()); // paste path is case-insensitive
  assert.deepEqual(out, plain);
});

test('wrong challenge hash cannot open the file', () => {
  const pkg = lockXaman(Buffer.from('secret'), {
    address: ADDR, network: 'TESTNET', saltBytes: SALT_AA, txidHex: TXID_1, signingPubKey: '029A3D3125B3495A94706A560E610284B7E3C6D4303D3560A75063D77F9F7301F0',
  });
  assert.throws(() => unlockXaman(pkg, TXID_V));
});

test('the package never contains the txid (bearer secret, spec §4)', () => {
  const pkg = lockXaman(Buffer.from('secret'), {
    address: ADDR, network: 'TESTNET', saltBytes: SALT_AA, txidHex: TXID_1, signingPubKey: '029A3D3125B3495A94706A560E610284B7E3C6D4303D3560A75063D77F9F7301F0',
  });
  assert.ok(!JSON.stringify(pkg).includes(TXID_1));
  assert.ok(!JSON.stringify(pkg).toLowerCase().includes(TXID_1.toLowerCase()));
});

test('package rebuilds its own unlock challenge byte-identically', () => {
  const pkg = lockXaman(Buffer.from('x'), {
    address: ADDR, network: 'TESTNET', saltBytes: SALT_AA, txidHex: TXID_1, signingPubKey: '029A3D3125B3495A94706A560E610284B7E3C6D4303D3560A75063D77F9F7301F0',
  });
  assert.deepEqual(challengeForPackage(pkg), buildChallengeTx(ADDR, SALT_AA, DOMAIN_V2));
});

test('normalizeTxid: trims, uppercases, rejects malformed hashes', () => {
  assert.equal(normalizeTxid('  ' + TXID_1.toLowerCase() + '\n'), TXID_1);
  assert.throws(() => normalizeTxid('abc123'), /64-character hex/);
  assert.throws(() => normalizeTxid('Z'.repeat(64)), /64-character hex/);
});

test('keyFromTxid is deterministic and salt-sensitive', () => {
  assert.deepEqual(keyFromTxid(TXID_1, SALT_AA), keyFromTxid(TXID_1, SALT_AA));
  assert.notDeepEqual(keyFromTxid(TXID_1, SALT_AA), keyFromTxid(TXID_1, SALT_BB));
});
