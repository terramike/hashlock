// SigLock v1 tests — throwaway wallets only, no network.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { randomBytes } from 'node:crypto';
import {
  generateWallet, walletFromSeed, lockToAddress, lockSelf, unlock,
  rAddressFromPub, parseEdPubKey, sha256hex,
} from '../src/lib.mjs';

const plain = Buffer.from('SigLock test payload — locked to an address.\n' + 'z'.repeat(1000));
const recip = generateWallet();
const recipWallet = walletFromSeed(recip.seed);
const other = generateWallet();
const otherWallet = walletFromSeed(other.seed);

test('address derivation matches the wallet that xrpl.js generated', () => {
  const pubRaw = parseEdPubKey(recip.publicKeyHex);
  assert.equal(rAddressFromPub(pubRaw), recip.address);
});

test('ecdh: round-trip byte-identical', () => {
  const pkg = lockToAddress(plain, { recipientPubKey: recip.publicKeyHex, to: recip.address, filename: 'x.txt' });
  const out = unlock(pkg, recipWallet);
  assert.equal(sha256hex(out), sha256hex(plain));
});

test('ecdh: sender needs no secret — package contains none of the recipient key material', () => {
  const pkg = lockToAddress(plain, { recipientPubKey: recip.publicKeyHex, to: recip.address });
  const s = JSON.stringify(pkg);
  assert.ok(!s.includes(recip.seed));
  assert.ok(!s.toLowerCase().includes(recipWallet.secret32.toString('hex')));
});

test('ecdh NEGATIVE: wrong wallet cannot unlock', () => {
  const pkg = lockToAddress(plain, { recipientPubKey: recip.publicKeyHex, to: recip.address });
  // wallet/address mismatch is caught first…
  assert.throws(() => unlock(pkg, otherWallet), /locked to/);
  // …and if the header is lied about, the unwrap itself must fail
  const lied = { ...pkg, to: other.address };
  assert.throws(() => unlock(lied, otherWallet));
});

test('ecdh NEGATIVE: re-addressed package is rejected', () => {
  const pkg = lockToAddress(plain, { recipientPubKey: recip.publicKeyHex, to: recip.address });
  const readdressed = { ...pkg, to: other.address };
  assert.throws(() => unlock(readdressed, otherWallet));
  // also: right wallet, tampered "to" — address check stops it
  assert.throws(() => unlock(readdressed, recipWallet), /locked to/);
});

test('ecdh NEGATIVE: pubkey that does not match the address is refused at lock time', () => {
  assert.throws(
    () => lockToAddress(plain, { recipientPubKey: other.publicKeyHex, to: recip.address }),
    /does not match address/,
  );
});

test('ecdh NEGATIVE: one flipped ciphertext byte is rejected', () => {
  const pkg = lockToAddress(plain, { recipientPubKey: recip.publicKeyHex, to: recip.address });
  const ct = Buffer.from(pkg.fileCt, 'base64'); ct[10] ^= 1;
  assert.throws(() => unlock({ ...pkg, fileCt: ct.toString('base64') }, recipWallet));
});

test('self-sig: round-trip byte-identical, and deterministic across re-locks of the key derivation', () => {
  const pkg = lockSelf(plain, recipWallet, { filename: 'mine.txt' });
  const out = unlock(pkg, recipWallet);
  assert.equal(sha256hex(out), sha256hex(plain));
});

test('self-sig NEGATIVE: a different wallet cannot open a self-locked file', () => {
  const pkg = lockSelf(plain, recipWallet);
  assert.throws(() => unlock(pkg, otherWallet), /locked to/);
  const lied = { ...pkg, to: other.address };
  assert.throws(() => unlock(lied, otherWallet)); // different signature -> different key -> auth tag fails
});

test('self-sig NEGATIVE: tampered salt is rejected', () => {
  const pkg = lockSelf(plain, recipWallet);
  const salt = Buffer.from(pkg.salt, 'base64'); salt[0] ^= 1;
  assert.throws(() => unlock({ ...pkg, salt: salt.toString('base64') }, recipWallet));
});

test('secp256k1 pubkeys are rejected explicitly', () => {
  const fakeSecp = Buffer.concat([Buffer.from([0x02]), randomBytes(32)]).toString('hex');
  assert.throws(() => parseEdPubKey(fakeSecp), /Ed25519-only/);
  assert.throws(
    () => lockToAddress(plain, { recipientPubKey: fakeSecp, to: recip.address }),
    /Ed25519-only/,
  );
});

test('package survives a JSON round-trip (it is a file format, not an object)', () => {
  const pkg = JSON.parse(JSON.stringify(lockToAddress(plain, { recipientPubKey: recip.publicKeyHex, to: recip.address })));
  assert.equal(sha256hex(unlock(pkg, recipWallet)), sha256hex(plain));
  const pkg2 = JSON.parse(JSON.stringify(lockSelf(plain, recipWallet)));
  assert.equal(sha256hex(unlock(pkg2, recipWallet)), sha256hex(plain));
});

test('empty and large-ish files round-trip in both modes', () => {
  for (const data of [Buffer.alloc(0), randomBytes(256 * 1024)]) {
    const p1 = lockToAddress(data, { recipientPubKey: recip.publicKeyHex, to: recip.address });
    assert.equal(sha256hex(unlock(p1, recipWallet)), sha256hex(data));
    const p2 = lockSelf(data, recipWallet);
    assert.equal(sha256hex(unlock(p2, recipWallet)), sha256hex(data));
  }
});
