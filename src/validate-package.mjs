// HashLock — strict package validation (SOL audit 2026-12-24, HL-06).
//
// A package file is an UNTRUSTED instruction source until this module has
// accepted it: it drives cryptographic operations and, in v2, a signing
// request. Every command must run parsePackageJson + validatePackage
// BEFORE any network request, file effect, or crypto operation.
//
// Rules enforced (per package version + mode):
//   - exact field set: unknown fields are rejected, missing fields rejected
//   - exact format / version / mode strings
//   - `to` is a checksum-valid classic rAddress
//   - v2 `network` is exactly "TESTNET" or "MAINNET" (no defaulting here)
//   - canonical base64 only (re-encoding must reproduce the string)
//   - decoded lengths: salt 16, fileNonce 12, wrapNonce 12, ephPub 32,
//     wrappedKey exactly 48 (32-byte key + 16-byte GCM tag),
//     fileCt >= 16 (a bare GCM tag), GCM tag is the final 16 bytes
//   - `size`, when checked, must equal fileCt length - 16
//   - duplicate top-level JSON keys are rejected at parse time
//   - total package JSON size is capped

import { decodeAccountID } from 'ripple-address-codec';

export const MAX_PACKAGE_JSON_BYTES = 512 * 1024 * 1024; // 512 MiB of JSON text
export const GCM_TAG_BYTES = 16;

const COMMON = ['format', 'version', 'mode', 'to', 'filename', 'size', 'created'];
const FIELD_SETS = {
  '1:ecdh': [...COMMON, 'salt', 'ephPub', 'wrapNonce', 'wrappedKey', 'fileNonce', 'fileCt'],
  '1:self-sig': [...COMMON, 'salt', 'fileNonce', 'fileCt'],
  '2:xaman-hash': [...COMMON, 'network', 'signingPubKey', 'challengeLls', 'salt', 'fileNonce', 'fileCt', 'recovery'],
};
// `recovery` is the only optional field anywhere (HL-08 labelling).
const OPTIONAL = new Set(['recovery', 'filename', 'challengeLls']);

const fail = (msg) => { throw new Error(`invalid package: ${msg}`); };

/** Parse package JSON text: size cap + duplicate top-level key rejection. */
export function parsePackageJson(text, { maxBytes = MAX_PACKAGE_JSON_BYTES } = {}) {
  if (typeof text !== 'string') fail('package must be JSON text');
  if (Buffer.byteLength(text, 'utf8') > maxBytes) fail(`package exceeds the ${maxBytes}-byte size cap`);
  rejectDuplicateTopLevelKeys(text);
  let pkg;
  try { pkg = JSON.parse(text); } catch { fail('package is not valid JSON'); }
  return validatePackage(pkg);
}

// Minimal depth-tracking scan: collects keys at object depth 1 only.
// Good enough for duplicate detection on a flat package format; the full
// structural validation below does the rest.
function rejectDuplicateTopLevelKeys(text) {
  const seen = new Set();
  let depth = 0, inStr = false, esc = false, strStart = -1;
  for (let i = 0; i < text.length; i++) {
    const c = text[i];
    if (inStr) {
      if (esc) { esc = false; continue; }
      if (c === '\\') { esc = true; continue; }
      if (c === '"') {
        inStr = false;
        if (depth === 1) {
          // A string at depth 1 is a key iff the next non-space char is ':'
          let j = i + 1;
          while (j < text.length && /\s/.test(text[j])) j++;
          if (text[j] === ':') {
            const key = JSON.parse(text.slice(strStart, i + 1));
            if (seen.has(key)) fail(`duplicate field "${key}"`);
            seen.add(key);
          }
        }
      }
      continue;
    }
    if (c === '"') { inStr = true; strStart = i; continue; }
    if (c === '{' || c === '[') depth++;
    else if (c === '}' || c === ']') depth--;
  }
}

export function isValidRAddress(s) {
  if (typeof s !== 'string' || !/^r[1-9A-HJ-NP-Za-km-z]{24,34}$/.test(s)) return false;
  try { return decodeAccountID(s).length === 20; } catch { return false; }
}

function canonicalB64(value, field) {
  if (typeof value !== 'string' || value.length === 0) fail(`field "${field}" must be a non-empty base64 string`);
  if (!/^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/.test(value)) {
    fail(`field "${field}" is not canonical base64`);
  }
  const buf = Buffer.from(value, 'base64');
  if (buf.toString('base64') !== value) fail(`field "${field}" is not canonical base64`);
  return buf;
}

function expectLen(value, field, len) {
  const buf = canonicalB64(value, field);
  if (buf.length !== len) fail(`field "${field}" must decode to ${len} bytes, got ${buf.length}`);
  return buf;
}

/** Validate a parsed package object. Returns it unchanged or throws. */
export function validatePackage(pkg) {
  if (!pkg || typeof pkg !== 'object' || Array.isArray(pkg)) fail('package must be a JSON object');
  if (pkg.format !== 'hashlock') fail(`format must be "hashlock", got ${JSON.stringify(pkg.format)}`);
  if (pkg.version !== 1 && pkg.version !== 2) fail(`version must be 1 or 2, got ${JSON.stringify(pkg.version)}`);
  // HL-G4-A: `mode` must be an exact STRING from the known set BEFORE it
  // is used to build the field-set lookup key. Template interpolation
  // coerces non-strings — an array ["ecdh"] stringifies to "ecdh" and
  // would otherwise pass the lookup with a non-string mode.
  const KNOWN_MODES = ['ecdh', 'self-sig', 'xaman-hash'];
  if (typeof pkg.mode !== 'string' || !KNOWN_MODES.includes(pkg.mode)) {
    fail(`mode must be exactly one of ${KNOWN_MODES.map((m) => `"${m}"`).join(', ')}, got ${JSON.stringify(pkg.mode) ?? typeof pkg.mode}`);
  }
  const key = `${pkg.version}:${pkg.mode}`;
  const fields = FIELD_SETS[key];
  if (!fields) fail(`unknown mode ${JSON.stringify(pkg.mode)} for version ${pkg.version}`);
  for (const k of Object.keys(pkg)) {
    if (!fields.includes(k)) fail(`unknown field "${k}"`);
  }
  for (const f of fields) {
    if (!OPTIONAL.has(f) && !(f in pkg)) fail(`missing field "${f}"`);
  }
  if (!isValidRAddress(pkg.to)) fail(`field "to" is not a valid rAddress: ${JSON.stringify(pkg.to)}`);
  if (pkg.filename !== undefined && pkg.filename !== null) {
    if (typeof pkg.filename !== 'string' || pkg.filename.length > 255) fail('field "filename" must be a string of at most 255 chars or null');
  }
  if (!Number.isSafeInteger(pkg.size) || pkg.size < 0) fail('field "size" must be a non-negative integer');
  if (typeof pkg.created !== 'string' || Number.isNaN(Date.parse(pkg.created))) {
    fail('field "created" must be an ISO date string');
  }

  expectLen(pkg.salt, 'salt', 16);
  expectLen(pkg.fileNonce, 'fileNonce', 12);
  const fileCt = canonicalB64(pkg.fileCt, 'fileCt');
  if (fileCt.length < GCM_TAG_BYTES) fail(`field "fileCt" must be at least ${GCM_TAG_BYTES} bytes (GCM tag), got ${fileCt.length}`);
  if (fileCt.length - GCM_TAG_BYTES !== pkg.size) {
    fail(`field "size" (${pkg.size}) does not match fileCt plaintext length (${fileCt.length - GCM_TAG_BYTES})`);
  }

  if (pkg.version === 1 && pkg.mode === 'ecdh') {
    expectLen(pkg.ephPub, 'ephPub', 32);
    expectLen(pkg.wrapNonce, 'wrapNonce', 12);
    expectLen(pkg.wrappedKey, 'wrappedKey', 48); // 32-byte file key + 16-byte GCM tag
  }
  if (pkg.version === 2) {
    if (pkg.network !== 'TESTNET' && pkg.network !== 'MAINNET') {
      fail(`field "network" must be exactly "TESTNET" or "MAINNET", got ${JSON.stringify(pkg.network)}`);
    }
    // Amendment A2: null is allowed — it means "not recorded". The
    // browser lock flow cannot always learn the key: an account that
    // has only ever signed off-ledger has no transaction on the
    // ledger to read it from. The field plays no role in key
    // derivation or decryption; the CLI always records the real key
    // from the verified signed blob.
    if (pkg.signingPubKey !== null && (typeof pkg.signingPubKey !== 'string' || !/^(ED|02|03)[0-9A-Fa-f]{64}$/i.test(pkg.signingPubKey))) {
      fail('field "signingPubKey" must be null or a 33-byte XRPL public key in hex (ED… / 02… / 03…)');
    }
    if (pkg.challengeLls !== undefined && (!Number.isSafeInteger(pkg.challengeLls) || pkg.challengeLls < 1 || pkg.challengeLls > 4294967295)) {
      fail('field "challengeLls" must be an integer in 1..4294967295');
    }
    if (pkg.recovery !== undefined && pkg.recovery !== 'unverified' && pkg.recovery !== 'verified') {
      fail(`field "recovery" must be "unverified" or "verified", got ${JSON.stringify(pkg.recovery)}`);
    }
  }
  return pkg;
}
