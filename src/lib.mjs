// HashLock v1 — core library.
//
// Two modes, both Ed25519-only in v1:
//
//  1. "ecdh"     — lock a file TO an rAddress. The sender needs only the
//                  recipient's public key + address. The recipient's Ed25519
//                  key is converted to Curve25519; an ephemeral X25519 key
//                  exchange wraps a random file key. Unlocking needs the
//                  recipient's secret (seed-held wallets only).
//                  Proven in ~/workspace/sigcrypt-proof/proof2.mjs.
//
//  2. "self-sig" — lock a file to YOURSELF. A deterministic Ed25519 signature
//                  over a domain-separated challenge is HKDF'd into the file
//                  key. No key is ever stored; re-signing the same challenge
//                  re-derives it. This is the pattern Xaman signing would use
//                  in v2 (Xaman never exposes a secret, so mode 1 cannot work
//                  for Xaman-held keys).
//                  Proven in ~/workspace/sigcrypt-proof/proof.mjs.
//
// Limits, established — do not rediscover:
//  - secp256k1 XRPL accounts are NOT supported in v1. The Curve25519
//    conversion and the deterministic-signature property are Ed25519-only.
//    Both modes reject non-Ed25519 keys explicitly.
//  - The sender needs the recipient's PUBLIC KEY, not just the rAddress
//    (an address is a one-way hash of the key). The pubkey is public on-chain
//    for any account that has signed, so this is a lookup, not a secret.

import { createCipheriv, createDecipheriv, hkdfSync, randomBytes, createHash } from 'node:crypto';
import { ed25519, x25519, edwardsToMontgomeryPub, edwardsToMontgomeryPriv } from '@noble/curves/ed25519.js';
import { sha256 } from '@noble/hashes/sha2.js';
import { ripemd160 } from '@noble/hashes/legacy.js';
import xrpl from 'xrpl';
import { decodeSeed } from 'ripple-keypairs';
import { validatePackage } from './validate-package.mjs';

export const FORMAT = 'hashlock';
export const VERSION = 1;
const DOMAIN_SELF = 'HASHLOCK-SELF-V1:';
const HKDF_WRAP = 'hashlock-v1-wrap';
const HKDF_SELF = 'hashlock-v1-self';

// ---------- address derivation (verified byte-for-byte vs xrpl.js in proof 2) ----------
const ALPHABET = 'rpshnaf39wBUDNEGHJKLM4PQRST7VWXYZ2bcdeCg65jkm8oFqi1tuvAxyz';
function b58checkEncode(version, payload) {
  const body = Buffer.concat([Buffer.from(version), Buffer.from(payload)]);
  const check = sha256(sha256(body)).subarray(0, 4);
  const full = Buffer.concat([body, Buffer.from(check)]);
  let n = BigInt('0x' + Buffer.from(full).toString('hex'));
  let out = '';
  while (n > 0n) { out = ALPHABET[Number(n % 58n)] + out; n /= 58n; }
  for (const byte of full) { if (byte === 0) out = 'r' + out; else break; }
  return out;
}

/** Raw 32-byte Ed25519 pubkey -> rAddress. */
export function rAddressFromPub(pubRaw) {
  if (pubRaw.length !== 32) throw new Error(`expected 32-byte Ed25519 pubkey, got ${pubRaw.length} bytes`);
  const accountID = ripemd160(sha256(Buffer.concat([Buffer.from([0xed]), Buffer.from(pubRaw)])));
  return b58checkEncode([0x00], accountID);
}

/**
 * Normalise an XRPL Ed25519 public key to its raw 32 bytes.
 * Accepts: 33-byte XRPL form (ED prefix, hex, as xrpl.js returns it) or raw 32 bytes hex.
 * Throws on secp256k1 keys (they start 02/03 and are also 33 bytes — the ED prefix is the tell).
 */
export function parseEdPubKey(input) {
  const buf = Buffer.isBuffer(input) ? input : Buffer.from(String(input).trim(), 'hex');
  if (buf.length === 33 && buf[0] === 0xed) return buf.subarray(1);
  if (buf.length === 32) return buf;
  if (buf.length === 33 && (buf[0] === 0x02 || buf[0] === 0x03)) {
    throw new Error('secp256k1 public key — HashLock v1 is Ed25519-only');
  }
  throw new Error(`unrecognised public key (${buf.length} bytes); expected ED-prefixed XRPL Ed25519 key or raw 32-byte key`);
}

/** Validate that a pubkey actually belongs to an rAddress. Returns true or throws. */
export function assertPubKeyMatchesAddress(pubRaw, rAddress) {
  const derived = rAddressFromPub(pubRaw);
  if (derived !== rAddress) {
    throw new Error(`public key does not match address: key derives to ${derived}, not ${rAddress}`);
  }
  return true;
}

/**
 * Load a wallet from an sEd... family seed. Returns { address, publicKeyHex, secret32 }.
 * secret32 is the raw 32-byte Ed25519 secret noble expects (xrpl privateKey minus ED prefix).
 * The caller owns the secret — never log it, never put it in a package.
 */
export function walletFromSeed(seedString) {
  const seed = String(seedString).trim();
  // HL-04 fix (SOL audit 2026-12-24): validate the SEED's own family type
  // before any derivation. Wallet.fromSeed defaults to Ed25519 derivation,
  // so checking the derived key's prefix (the old code) silently accepted a
  // secp256k1 family seed and derived a DIFFERENT Ed25519 identity from it.
  // decodeSeed reports the type encoded in the seed itself; only an
  // Ed25519-type seed may proceed, and derivation is then pinned to it.
  let decoded;
  try { decoded = decodeSeed(seed); }
  catch { throw new Error('invalid seed (expected an sEd... Ed25519 family seed)'); }
  if (decoded.type !== 'ed25519') {
    throw new Error('secp256k1 family seed — HashLock v1 is Ed25519-only (this seed would derive a different identity under Ed25519)');
  }
  let w;
  try { w = xrpl.Wallet.fromSeed(seed, { algorithm: 'ed25519' }); }
  catch { throw new Error('invalid seed (expected an sEd... Ed25519 family seed)'); }
  if (!w.publicKey.startsWith('ED')) {
    throw new Error('secp256k1 seed — HashLock v1 is Ed25519-only');
  }
  return {
    address: w.classicAddress,
    publicKeyHex: w.publicKey,
    secret32: Buffer.from(w.privateKey.slice(2), 'hex'),
  };
}

/** Generate a throwaway Ed25519 wallet (tests / local use only). */
export function generateWallet() {
  const w = xrpl.Wallet.generate();
  return { seed: w.seed, address: w.classicAddress, publicKeyHex: w.publicKey };
}

const aadFor = (mode, rAddress) => Buffer.from(`${FORMAT}:v${VERSION}:${mode}:${rAddress}`, 'utf8');
const b64 = (b) => Buffer.from(b).toString('base64');
const unb64 = (s) => Buffer.from(s, 'base64');

// ---------- mode 1: lock TO an rAddress (ECDH wrap) ----------
export function lockToAddress(plaintext, { recipientPubKey, to, filename = null } = {}) {
  const pubRaw = parseEdPubKey(recipientPubKey);
  assertPubKeyMatchesAddress(pubRaw, to);

  const fileKey = randomBytes(32);
  const salt = randomBytes(16);

  const recipU = edwardsToMontgomeryPub(pubRaw);
  const ephPriv = randomBytes(32);
  const ephPub = x25519.getPublicKey(ephPriv);
  const shared = x25519.getSharedSecret(ephPriv, recipU);
  const wrapKey = Buffer.from(hkdfSync('sha256', Buffer.from(shared), salt, HKDF_WRAP, 32));
  const wrapNonce = randomBytes(12);
  const wc = createCipheriv('aes-256-gcm', wrapKey, wrapNonce, { authTagLength: 16 });
  const wrappedKey = Buffer.concat([wc.update(fileKey), wc.final(), wc.getAuthTag()]);

  const fileNonce = randomBytes(12);
  const fc = createCipheriv('aes-256-gcm', fileKey, fileNonce, { authTagLength: 16 });
  fc.setAAD(aadFor('ecdh', to));
  const fileCt = Buffer.concat([fc.update(plaintext), fc.final(), fc.getAuthTag()]);

  return {
    format: FORMAT, version: VERSION, mode: 'ecdh',
    to, filename, size: plaintext.length,
    created: new Date().toISOString(),
    salt: b64(salt), ephPub: b64(ephPub),
    wrapNonce: b64(wrapNonce), wrappedKey: b64(wrappedKey),
    fileNonce: b64(fileNonce), fileCt: b64(fileCt),
  };
}

// ---------- mode 2: lock to YOURSELF (signature-derived key) ----------
export function lockSelf(plaintext, wallet, { filename = null } = {}) {
  const salt = randomBytes(16);
  const challenge = Buffer.concat([Buffer.from(DOMAIN_SELF), salt]);
  const sig = ed25519.sign(challenge, wallet.secret32);
  const fileKey = Buffer.from(hkdfSync('sha256', Buffer.from(sig), salt, HKDF_SELF, 32));

  const fileNonce = randomBytes(12);
  const fc = createCipheriv('aes-256-gcm', fileKey, fileNonce, { authTagLength: 16 });
  fc.setAAD(aadFor('self-sig', wallet.address));
  const fileCt = Buffer.concat([fc.update(plaintext), fc.final(), fc.getAuthTag()]);

  return {
    format: FORMAT, version: VERSION, mode: 'self-sig',
    to: wallet.address, filename, size: plaintext.length,
    created: new Date().toISOString(),
    salt: b64(salt),
    fileNonce: b64(fileNonce), fileCt: b64(fileCt),
  };
}

// ---------- unlock (either mode, with the seed behind the address) ----------
export function unlock(pkg, wallet) {
  validatePackage(pkg); // HL-06: strict validation before any crypto
  if (pkg.version !== VERSION) throw new Error(`unsupported HashLock version: ${pkg.version}`);
  if (pkg.to !== wallet.address) {
    throw new Error(`package is locked to ${pkg.to}, but this seed is ${wallet.address}`);
  }

  let fileKey;
  if (pkg.mode === 'ecdh') {
    const myUpriv = edwardsToMontgomeryPriv(wallet.secret32);
    const shared = x25519.getSharedSecret(myUpriv, unb64(pkg.ephPub));
    const wrapKey = Buffer.from(hkdfSync('sha256', Buffer.from(shared), unb64(pkg.salt), HKDF_WRAP, 32));
    const wkd = unb64(pkg.wrappedKey);
    const wd = createDecipheriv('aes-256-gcm', wrapKey, unb64(pkg.wrapNonce), { authTagLength: 16 });
    wd.setAuthTag(wkd.subarray(-16));
    fileKey = Buffer.concat([wd.update(wkd.subarray(0, -16)), wd.final()]); // throws if wrong wallet
  } else if (pkg.mode === 'self-sig') {
    const salt = unb64(pkg.salt);
    const challenge = Buffer.concat([Buffer.from(DOMAIN_SELF), salt]);
    const sig = ed25519.sign(challenge, wallet.secret32);
    fileKey = Buffer.from(hkdfSync('sha256', Buffer.from(sig), salt, HKDF_SELF, 32));
  } else {
    throw new Error(`unknown HashLock mode: ${pkg.mode}`);
  }

  const fkd = unb64(pkg.fileCt);
  const fd = createDecipheriv('aes-256-gcm', fileKey, unb64(pkg.fileNonce), { authTagLength: 16 });
  fd.setAAD(aadFor(pkg.mode, pkg.to)); // address + mode are bound in — re-pointing the package fails here
  fd.setAuthTag(fkd.subarray(-16));
  return Buffer.concat([fd.update(fkd.subarray(0, -16)), fd.final()]);
}

export const sha256hex = (b) => createHash('sha256').update(b).digest('hex');
