// HashLock v2 — Xaman-held accounts, hash-keyed. Spec: docs/v2-spec.md.
//
// The user signs a pinned, never-submitted AccountSet in Xaman. The file key
// is HKDF(tx hash of the signed blob). The hash is a bearer secret: it is
// never stored in a package, never logged, memory-only (spec §4).
//
// Key-type agnostic: the signature itself is never used as key material, so
// Ed25519 and secp256k1 accounts both work. Deterministic signing is still
// load-bearing — a different signature is a different blob is a different
// hash is a bricked file. Live evidence 2026-12-23: 8/8 identical hashes.

import { createCipheriv, createDecipheriv, hkdfSync, randomBytes, createHash } from 'node:crypto';
import { ed25519 } from '@noble/curves/ed25519.js';
import { secp256k1 } from '@noble/curves/secp256k1.js';
import { sha256, sha512 } from '@noble/hashes/sha2.js';
import { ripemd160 } from '@noble/hashes/legacy.js';
import { decode, encode, encodeForSigning } from 'ripple-binary-codec';

export const FORMAT = 'hashlock';
export const VERSION = 2;
export const MODE = 'xaman-hash';
export const DOMAIN_V2 = 'HASHLOCK-SELF-V2:';
const HKDF_INFO = 'hashlock-v2-xaman';
const TX_HASH_PREFIX = Buffer.from([0x54, 0x58, 0x4e, 0x00]); // 'TXN\0'

const aadFor = (rAddress) => Buffer.from(`${FORMAT}:v${VERSION}:${MODE}:${rAddress}`, 'utf8');
const b64 = (b) => Buffer.from(b).toString('base64');
const unb64 = (s) => Buffer.from(s, 'base64');
const hexU = (b) => Buffer.from(b).toString('hex').toUpperCase();

// ---------- address derivation, both key types ----------
// XRPL account ID = RIPEMD160(SHA256(pubkey bytes as stored, 33 bytes)) —
// the ED prefix is part of the stored Ed25519 key; secp keys start 02/03.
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

export function rAddressFromXrplPubKey(pubKeyHex) {
  const pub = Buffer.from(String(pubKeyHex).trim(), 'hex');
  if (pub.length !== 33 || ![0xed, 0x02, 0x03].includes(pub[0])) {
    throw new Error('expected a 33-byte XRPL public key (ED… Ed25519 or 02/03… secp256k1)');
  }
  return b58checkEncode([0x00], ripemd160(sha256(pub)));
}

export function keyTypeOf(pubKeyHex) {
  const first = Buffer.from(String(pubKeyHex).trim(), 'hex')[0];
  return first === 0xed ? 'ed25519' : 'secp256k1';
}

// ---------- the pinned challenge (spec §2) ----------
export function buildChallengeTx(address, saltBytes, domain = DOMAIN_V2) {
  if (!Buffer.isBuffer(saltBytes) || saltBytes.length !== 16) throw new Error('salt must be 16 bytes');
  const memoText = domain + Buffer.from(saltBytes).toString('hex'); // 32 lowercase hex chars
  return {
    TransactionType: 'AccountSet',
    Account: address,
    Sequence: 0,
    Fee: '12',
    LastLedgerSequence: 100000000,
    Memos: [{
      Memo: {
        // 'SigLock' is a FROZEN WIRE CONSTANT (the working name when the
        // format was proven live, 2026-12-23). It is part of the signed
        // bytes; the product's name (HashLock) never renames signed data.
        MemoType: Buffer.from('SigLock', 'utf8').toString('hex').toUpperCase(),
        MemoData: Buffer.from(memoText, 'utf8').toString('hex').toUpperCase(),
      },
    }],
  };
}

// ---------- txid + signature verification ----------
/** XRPL transaction id: SHA-512Half of (hash prefix ‖ signed blob). */
export function txidFromBlob(blobHex) {
  const blob = Buffer.from(String(blobHex).trim(), 'hex');
  return hexU(createHash('sha512').update(Buffer.concat([TX_HASH_PREFIX, blob])).digest().subarray(0, 32));
}

/** Verify an XRPL signature (either key type) over a decoded signed tx. */
export function verifyTxSignature(decodedTx) {
  const signingData = Buffer.from(encodeForSigning(decodedTx), 'hex');
  const hash = sha512(signingData).subarray(0, 32);
  const pub = Buffer.from(decodedTx.SigningPubKey, 'hex');
  const sigHex = String(decodedTx.TxnSignature).toLowerCase();
  if (pub[0] === 0xed) {
    return ed25519.verify(Buffer.from(sigHex, 'hex'), hash, pub.subarray(1));
  }
  const sig = secp256k1.Signature.fromDER(sigHex);
  return secp256k1.verify(sig, hash, pub);
}

const PINNED_FIELDS = ['TransactionType', 'Account', 'Sequence', 'Fee', 'LastLedgerSequence', 'Memos'];
/** Field-by-field diff of the pinned subset: [] means Xaman changed nothing. */
export function mutations(sentTx, decodedTx) {
  const out = [];
  for (const f of PINNED_FIELDS) {
    if (JSON.stringify(sentTx[f]) !== JSON.stringify(decodedTx[f])) {
      out.push({ field: f, sent: sentTx[f], got: decodedTx[f] });
    }
  }
  return out;
}

/**
 * Full lock-time verification of a delivered signed blob (spec §5.1 step 4).
 * Returns { txid, signingPubKey, keyType } or throws with the reason.
 * `reportedTxid` (from the platform) is cross-checked when provided.
 */
export function verifySignedBlob(sentTx, blobHex, { reportedTxid = null } = {}) {
  const decodedTx = decode(String(blobHex).trim());
  const muts = mutations(sentTx, decodedTx);
  if (muts.length) {
    throw new Error(`Xaman mutated the challenge: ${muts.map((m) => m.field).join(', ')}`);
  }
  const derived = rAddressFromXrplPubKey(decodedTx.SigningPubKey);
  if (derived !== sentTx.Account) {
    throw new Error(`signing key derives to ${derived}, not ${sentTx.Account}`);
  }
  if (!verifyTxSignature(decodedTx)) throw new Error('signature does not verify');
  const txid = txidFromBlob(blobHex);
  if (reportedTxid && txid !== String(reportedTxid).toUpperCase()) {
    throw new Error(`txid mismatch: recomputed ${txid}, platform reported ${reportedTxid}`);
  }
  return { txid, signingPubKey: decodedTx.SigningPubKey, keyType: keyTypeOf(decodedTx.SigningPubKey), decodedTx };
}

// ---------- key derivation + file encryption (spec §3) ----------
export function normalizeTxid(input) {
  const s = String(input).trim().toUpperCase().replace(/\s+/g, '');
  if (!/^[0-9A-F]{64}$/.test(s)) throw new Error('expected a 64-character hex transaction hash');
  return s;
}

export function keyFromTxid(txidHex, saltBytes) {
  const txid = Buffer.from(normalizeTxid(txidHex), 'hex');
  return Buffer.from(hkdfSync('sha256', txid, Buffer.from(saltBytes), HKDF_INFO, 32));
}

/** Encrypt once the lock-time blob is verified. txid is used and dropped. */
export function lockXaman(plaintext, { address, network, saltBytes, txidHex, signingPubKey, filename = null }) {
  const fileKey = keyFromTxid(txidHex, saltBytes);
  const fileNonce = randomBytes(12);
  const fc = createCipheriv('aes-256-gcm', fileKey, fileNonce);
  fc.setAAD(aadFor(address));
  const fileCt = Buffer.concat([fc.update(plaintext), fc.final(), fc.getAuthTag()]);
  return {
    format: FORMAT, version: VERSION, mode: MODE,
    to: address, network, signingPubKey,
    filename, size: plaintext.length,
    created: new Date().toISOString(),
    salt: b64(saltBytes), fileNonce: b64(fileNonce), fileCt: b64(fileCt),
  };
}

/** Decrypt with a user-supplied txid (from Xaman's screen or a delivered blob). */
export function unlockXaman(pkg, txidHex) {
  if (!pkg || pkg.format !== FORMAT) throw new Error('not a HashLock package');
  if (pkg.version !== VERSION || pkg.mode !== MODE) {
    throw new Error(`not a v2 xaman-hash package (version ${pkg.version}, mode ${pkg.mode})`);
  }
  const fileKey = keyFromTxid(txidHex, unb64(pkg.salt));
  const fkd = unb64(pkg.fileCt);
  const fd = createDecipheriv('aes-256-gcm', fileKey, unb64(pkg.fileNonce));
  fd.setAAD(aadFor(pkg.to));
  fd.setAuthTag(fkd.subarray(-16));
  return Buffer.concat([fd.update(fkd.subarray(0, -16)), fd.final()]); // throws on wrong hash
}

/** Rebuild the exact challenge a package needs for an unlock signing. */
export function challengeForPackage(pkg, domain = DOMAIN_V2) {
  return buildChallengeTx(pkg.to, unb64(pkg.salt), domain);
}

/** Encode a challenge tx to the txjson shape payload APIs expect (same object). */
export const challengeTxjson = (tx) => tx;
export { encode as encodeTx, decode as decodeTx };
export const newSalt = () => randomBytes(16);
