// HL-03 / HL-G3 — genuine locally generated XRPL signed challenge blobs,
// one per key type, asserted through verifySignedBlob. Fixtures were made
// by test/make-signing-fixtures.mjs with throwaway wallets (public data
// only). The Ed25519 fixture is the regression case: the pre-audit
// verifier fed SHA-512Half to the Ed25519 verifier and could never accept
// a genuine Ed25519 blob.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { verifySignedBlob, verifyTxSignature } from '../src/lib-v2.mjs';
import { decode } from 'ripple-binary-codec';

const load = (n) => JSON.parse(readFileSync(new URL(`./fixtures/${n}.json`, import.meta.url), 'utf8'));
const ed = load('signed-ed25519');
const secp = load('signed-secp256k1');

test('HL-03: genuine Ed25519-signed challenge verifies end to end', () => {
  const v = verifySignedBlob(ed.challenge, ed.blob, { reportedTxid: ed.txid });
  assert.equal(v.keyType, 'ed25519');
  assert.equal(v.txid, ed.txid);
  assert.equal(v.signingPubKey, ed.publicKey);
});

test('HL-03: genuine secp256k1-signed challenge verifies end to end', () => {
  const v = verifySignedBlob(secp.challenge, secp.blob, { reportedTxid: secp.txid });
  assert.equal(v.keyType, 'secp256k1');
  assert.equal(v.txid, secp.txid);
});

test('HL-03: verifyTxSignature is true for both fixtures, false after a signature swap', () => {
  assert.equal(verifyTxSignature(decode(ed.blob)), true);
  assert.equal(verifyTxSignature(decode(secp.blob)), true);
  const swapped = decode(ed.blob);
  swapped.TxnSignature = decode(secp.blob).TxnSignature;
  assert.equal(verifyTxSignature(swapped), false);
});

test('HL-02/HL-07: reportedTxid is required, and a mismatch error names no hash', () => {
  assert.throws(() => verifySignedBlob(ed.challenge, ed.blob), /reportedTxid must be supplied/);
  assert.throws(() => verifySignedBlob(ed.challenge, ed.blob, {}), /reportedTxid must be supplied/);
  try {
    verifySignedBlob(ed.challenge, ed.blob, { reportedTxid: secp.txid });
    assert.unreachable('mismatched reportedTxid must throw');
  } catch (e) {
    assert.match(e.message, /hash mismatch/);
    assert.ok(!e.message.includes(ed.txid), 'error must not contain the recomputed hash');
    assert.ok(!e.message.includes(secp.txid), 'error must not contain the reported hash');
  }
});
