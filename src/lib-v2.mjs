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
import { sha256 } from '@noble/hashes/sha2.js';
import { ripemd160 } from '@noble/hashes/legacy.js';
import { decode, encode, encodeForSigning } from 'ripple-binary-codec';
import { verify as keypairsVerify } from 'ripple-keypairs';
import { validatePackage } from './validate-package.mjs';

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
// LastLedgerSequence values. The challenge is never submitted, so the
// field's only job is to be IDENTICAL at lock and unlock time. The
// original value (100000000) was already in the past on mainnet by
// 2026-12-24 (ledger past 108M): Xaman silently replaced the expired
// value before signing, and blob verification correctly refused the
// mutated challenge — the first mainnet lock failed on exactly this.
// New locks use the uint32 maximum, which no ledger reaches and no
// signer needs to repair. Packages record the value they were locked
// with (`challengeLls`); a package without the field is legacy and
// rebuilds with LEGACY_CHALLENGE_LLS, so pre-amendment packages stay
// unlockable. (Amendment 2026-12-24, Mike's production call; see
// docs/WIRE-FORMAT.md amendment A1.)
export const CHALLENGE_LLS = 4294967295;
export const LEGACY_CHALLENGE_LLS = 100000000;

export function buildChallengeTx(address, saltBytes, domain = DOMAIN_V2, lls = CHALLENGE_LLS) {
  if (!Buffer.isBuffer(saltBytes) || saltBytes.length !== 16) throw new Error('salt must be 16 bytes');
  if (!Number.isSafeInteger(lls) || lls < 1 || lls > 4294967295) throw new Error('lls must be an integer in 1..4294967295');
  const memoText = domain + Buffer.from(saltBytes).toString('hex'); // 32 lowercase hex chars
  return {
    TransactionType: 'AccountSet',
    Account: address,
    Sequence: 0,
    Fee: '12',
    LastLedgerSequence: lls,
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

/**
 * Verify an XRPL signature (either key type) over a decoded signed tx.
 *
 * HL-03 fix (SOL audit 2026-12-24): the two algorithms sign DIFFERENT
 * inputs — secp256k1 signs SHA-512Half(signing data), Ed25519 signs the
 * raw signing data. The previous implementation fed the hash to both,
 * which made every genuine Ed25519 blob fail verification. Delegating to
 * ripple-keypairs' verify() — the standard XRPL implementation — keeps
 * the algorithm-specific input handling in exactly one audited place.
 */
export function verifyTxSignature(decodedTx) {
  try {
    return keypairsVerify(encodeForSigning(decodedTx), String(decodedTx.TxnSignature), String(decodedTx.SigningPubKey));
  } catch { return false; }
}

const PINNED_FIELDS = ['TransactionType', 'Account', 'Sequence', 'Fee', 'LastLedgerSequence', 'Memos'];
// The ONLY fields a returned signed challenge may carry: the pinned set we
// sent, plus the two fields the signer itself adds. Anything else —
// TicketSequence, Flags, Signers, NetworkID, extra AccountSet fields — is
// a rejection, by name (HL-02: a subset comparison cannot see additions,
// and a Sequence-0 ticket transaction is submittable, so additions are a
// safety issue, not a style issue).
const PERMITTED_TX_FIELDS = new Set([...PINNED_FIELDS, 'SigningPubKey', 'TxnSignature']);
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
 * Exact-schema check of a returned signed challenge (HL-02). Throws naming
 * the offending field when:
 *   - the blob carries ANY top-level field outside the permitted set
 *   - any pinned field differs from what was sent (incl. the whole Memos
 *     array, so extra/altered Memo fields are caught too)
 *   - the blob is not the canonical encoding of its own decoded form
 */
export function assertExactChallenge(sentTx, decodedTx, blobHex) {
  for (const f of Object.keys(decodedTx)) {
    if (!PERMITTED_TX_FIELDS.has(f)) {
      throw new Error(`signed challenge carries an unexpected field: ${f}`);
    }
  }
  if (typeof decodedTx.SigningPubKey !== 'string' || typeof decodedTx.TxnSignature !== 'string') {
    throw new Error('signed challenge is missing SigningPubKey or TxnSignature');
  }
  const muts = mutations(sentTx, decodedTx);
  if (muts.length) {
    throw new Error(`Xaman mutated the challenge: ${muts.map((m) => m.field).join(', ')}`);
  }
  const reencoded = encode(decodedTx);
  if (reencoded.toUpperCase() !== String(blobHex).trim().toUpperCase()) {
    throw new Error('signed blob is not the canonical encoding of the challenge');
  }
}

/**
 * Full lock-time verification of a delivered signed blob (spec §5.1 step 4).
 * Returns { txid, signingPubKey, keyType } or throws with the reason.
 * `reportedTxid` is REQUIRED whenever the transport supplies one: callers
 * must pass the platform-reported hash explicitly (or null only when the
 * transport genuinely provides none) — silently skipping the cross-check
 * is no longer possible. The mismatch error never prints either hash
 * (HL-07: the txid is a bearer secret).
 */
export function verifySignedBlob(sentTx, blobHex, { reportedTxid } = {}) {
  if (reportedTxid === undefined) {
    throw new Error('reportedTxid must be supplied (pass null only when the transport provides no hash)');
  }
  const decodedTx = decode(String(blobHex).trim());
  assertExactChallenge(sentTx, decodedTx, blobHex);
  const derived = rAddressFromXrplPubKey(decodedTx.SigningPubKey);
  if (derived !== sentTx.Account) {
    throw new Error(`signing key derives to ${derived}, not ${sentTx.Account}`);
  }
  if (!verifyTxSignature(decodedTx)) throw new Error('signature does not verify');
  const txid = txidFromBlob(blobHex);
  if (reportedTxid !== null && txid !== String(reportedTxid).toUpperCase()) {
    throw new Error('transaction hash mismatch: the delivered blob does not match the hash reported by the platform');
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
export function lockXaman(plaintext, { address, network, saltBytes, txidHex, signingPubKey, filename = null, recovery = undefined, challengeLls = CHALLENGE_LLS }) {
  const fileKey = keyFromTxid(txidHex, saltBytes);
  const fileNonce = randomBytes(12);
  const fc = createCipheriv('aes-256-gcm', fileKey, fileNonce, { authTagLength: 16 });
  fc.setAAD(aadFor(address));
  const fileCt = Buffer.concat([fc.update(plaintext), fc.final(), fc.getAuthTag()]);
  const pkg = {
    format: FORMAT, version: VERSION, mode: MODE,
    to: address, network, signingPubKey, challengeLls,
    filename, size: plaintext.length,
    created: new Date().toISOString(),
    salt: b64(saltBytes), fileNonce: b64(fileNonce), fileCt: b64(fileCt),
  };
  // HL-08: an unrehearsed package must say so on its face. `recovery` is
  // "verified" only when a rehearsal re-signing reproduced the lock hash.
  if (recovery !== undefined) pkg.recovery = recovery;
  return pkg;
}

/** Decrypt with a user-supplied txid (from Xaman's screen or a delivered blob). */
export function unlockXaman(pkg, txidHex) {
  validatePackage(pkg); // HL-06: strict validation before any crypto
  if (pkg.version !== VERSION || pkg.mode !== MODE) {
    throw new Error(`not a v2 xaman-hash package (version ${pkg.version}, mode ${pkg.mode})`);
  }
  const fileKey = keyFromTxid(txidHex, unb64(pkg.salt));
  const fkd = unb64(pkg.fileCt);
  const fd = createDecipheriv('aes-256-gcm', fileKey, unb64(pkg.fileNonce), { authTagLength: 16 });
  fd.setAAD(aadFor(pkg.to));
  fd.setAuthTag(fkd.subarray(-16));
  return Buffer.concat([fd.update(fkd.subarray(0, -16)), fd.final()]); // throws on wrong hash
}

/** Rebuild the exact challenge a package needs for an unlock signing. */
export function challengeForPackage(pkg, domain = DOMAIN_V2) {
  // Amendment A1: packages locked before the amendment carry no
  // challengeLls field — they were locked with the legacy value.
  return buildChallengeTx(pkg.to, unb64(pkg.salt), domain, pkg.challengeLls ?? LEGACY_CHALLENGE_LLS);
}

/** Encode a challenge tx to the txjson shape payload APIs expect (same object). */
export const challengeTxjson = (tx) => tx;
export { encode as encodeTx, decode as decodeTx };
export const newSalt = () => randomBytes(16);
