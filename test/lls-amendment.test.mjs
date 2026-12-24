// Amendment A1 (2026-12-24) — LastLedgerSequence. The legacy pinned
// value 100000000 is expired on mainnet (ledger past 108M), so Xaman
// replaced it before signing and verification refused the mutation.
// New locks pin the uint32 maximum; packages record their value in
// `challengeLls`; field-less packages are legacy and rebuild with the
// original value, so pre-amendment packages remain unlockable.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import {
  buildChallengeTx, lockXaman, unlockXaman, challengeForPackage,
  CHALLENGE_LLS, LEGACY_CHALLENGE_LLS,
} from '../src/lib-v2.mjs';
import { parsePackageJson, validatePackage } from '../src/validate-package.mjs';

const ACCOUNT = 'r5C18kwmzhzMeTusLWz9L8CJFqN56Fqqf';
const SALT = Buffer.alloc(16, 7);
const TXID = 'AB'.repeat(32);
const PUB = 'ED' + 'A'.repeat(64);

test('A1: new challenges pin the uint32 maximum by default', () => {
  assert.equal(CHALLENGE_LLS, 4294967295);
  assert.equal(LEGACY_CHALLENGE_LLS, 100000000);
  assert.equal(buildChallengeTx(ACCOUNT, SALT).LastLedgerSequence, 4294967295);
  assert.equal(buildChallengeTx(ACCOUNT, SALT, undefined, LEGACY_CHALLENGE_LLS).LastLedgerSequence, 100000000);
  assert.throws(() => buildChallengeTx(ACCOUNT, SALT, undefined, 0), /1\.\.4294967295/);
  assert.throws(() => buildChallengeTx(ACCOUNT, SALT, undefined, 4294967296), /1\.\.4294967295/);
});

test('A1: a new package records challengeLls and rebuilds the identical challenge', () => {
  const pkg = lockXaman(Buffer.from('a1 round trip'), {
    address: ACCOUNT, network: 'MAINNET', saltBytes: SALT, txidHex: TXID, signingPubKey: PUB,
  });
  assert.equal(pkg.challengeLls, 4294967295);
  const parsed = parsePackageJson(JSON.stringify(pkg));
  assert.equal(challengeForPackage(parsed).LastLedgerSequence, 4294967295);
  assert.deepEqual(unlockXaman(parsed, TXID), Buffer.from('a1 round trip'));
});

test('A1: a legacy package (no challengeLls) rebuilds with the legacy value and still unlocks', () => {
  const pkg = lockXaman(Buffer.from('legacy bytes'), {
    address: ACCOUNT, network: 'TESTNET', saltBytes: SALT, txidHex: TXID, signingPubKey: PUB,
    challengeLls: LEGACY_CHALLENGE_LLS,
  });
  delete pkg.challengeLls; // exactly the pre-amendment on-disk shape
  const parsed = parsePackageJson(JSON.stringify(pkg));
  assert.equal(challengeForPackage(parsed).LastLedgerSequence, 100000000);
  assert.deepEqual(unlockXaman(parsed, TXID), Buffer.from('legacy bytes'));
});

test('A1: the validator rejects malformed challengeLls values', () => {
  const pkg = lockXaman(Buffer.from('x'), {
    address: ACCOUNT, network: 'TESTNET', saltBytes: SALT, txidHex: TXID, signingPubKey: PUB,
  });
  for (const bad of [0, -1, 4294967296, 1.5, '4294967295', null]) {
    assert.throws(() => validatePackage({ ...pkg, challengeLls: bad }), /challengeLls/, String(bad));
  }
});

test('Amendment A2: signingPubKey may be null (not recorded); garbage still fails', () => {
  const pkg = lockXaman(Buffer.from('a2'), {
    address: ACCOUNT, network: 'MAINNET', saltBytes: SALT, txidHex: TXID, signingPubKey: null,
  });
  assert.equal(pkg.signingPubKey, null);
  assert.equal(validatePackage(pkg).signingPubKey, null);
  assert.deepEqual(unlockXaman(pkg, TXID), Buffer.from('a2'));
  assert.throws(() => validatePackage({ ...pkg, signingPubKey: 'ZZZ' }), /signingPubKey/);
  assert.throws(() => validatePackage({ ...pkg, signingPubKey: undefined }), /signingPubKey|missing/);
});
