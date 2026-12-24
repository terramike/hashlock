// HL-G8 — published derivation vectors must reproduce from the fixtures.
// docs/test-vectors.json is part of the frozen wire-format evidence: an
// independent implementation should reach the same txid and the same
// HKDF-derived key from the same blob + salt. This test recomputes both
// from the fixture blobs and asserts equality with the published values,
// so the vectors can never silently drift from the code.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { createHash } from 'node:crypto';
import { txidFromBlob, keyFromTxid } from '../src/lib-v2.mjs';

const vectorsDoc = JSON.parse(readFileSync(new URL('../docs/test-vectors.json', import.meta.url), 'utf8'));
const fingerprint = (keyBytes) => createHash('sha256').update(keyBytes).digest('hex');

const BLOB_FILES = {
  'live-xaman-sign1': './fixtures/xaman-sign1.hex',
  'live-xaman-variant': './fixtures/xaman-variant.hex',
};

for (const v of vectorsDoc.vectors) {
  test(`HL-G8 vectors: ${v.name} reproduces (txid + HKDF key fingerprint)`, () => {
    let blob;
    if (BLOB_FILES[v.name]) {
      blob = readFileSync(new URL(BLOB_FILES[v.name], import.meta.url), 'utf8').trim();
    } else {
      const fixture = JSON.parse(readFileSync(new URL(`./fixtures/${v.name}.json`, import.meta.url), 'utf8'));
      blob = fixture.blob;
      assert.equal(fixture.address, v.account, 'vector account matches the fixture');
      assert.equal(fixture.txid, v.txid, 'vector txid matches the fixture record');
    }
    const txid = txidFromBlob(blob);
    assert.equal(txid, v.txid, 'recomputed txid must equal the published vector');
    const key = keyFromTxid(txid, Buffer.from(v.saltHex, 'hex'));
    assert.equal(fingerprint(key), v.keyFingerprintSha256, 'recomputed HKDF key fingerprint must equal the published vector');
  });
}

test('HL-G8 vectors: the document carries exactly the four expected vectors', () => {
  assert.deepEqual(
    vectorsDoc.vectors.map((v) => v.name).sort(),
    ['live-xaman-sign1', 'live-xaman-variant', 'signed-ed25519', 'signed-secp256k1'],
  );
});
