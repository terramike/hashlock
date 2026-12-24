// HL-04 / HL-G3 — walletFromSeed must judge the SEED's family type, not
// the derived key's prefix. Regression case: a genuine secp256k1 family
// seed (s...) was silently accepted by the pre-audit code, which derived
// an unrelated Ed25519 identity from it.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { generateSeed } from 'ripple-keypairs';
import { generateWallet, walletFromSeed } from '../src/lib.mjs';

test('HL-04: a valid secp256k1 family seed is rejected before derivation', () => {
  const secpSeed = generateSeed({ algorithm: 'ecdsa-secp256k1' });
  assert.ok(!secpSeed.startsWith('sEd'), 'precondition: secp family seeds are not sEd');
  assert.throws(() => walletFromSeed(secpSeed), /secp256k1 family seed/);
});

test('HL-04: an Ed25519 family seed (sEd...) still loads, explicitly derived as Ed25519', () => {
  const edSeed = generateSeed({ algorithm: 'ed25519' });
  assert.ok(edSeed.startsWith('sEd'));
  const w = walletFromSeed(edSeed);
  assert.ok(w.publicKeyHex.startsWith('ED'));
  assert.equal(w.secret32.length, 32);
});

test('HL-04: garbage and truncated seeds are rejected as invalid, not mis-typed', () => {
  assert.throws(() => walletFromSeed('not-a-seed'), /invalid seed/);
  assert.throws(() => walletFromSeed('sEd'), /invalid seed/);
  assert.throws(() => walletFromSeed(''), /invalid seed/);
});

test('HL-04: generateWallet round-trips through the strict loader', () => {
  const w = generateWallet();
  assert.equal(walletFromSeed(w.seed).address, w.address);
});
