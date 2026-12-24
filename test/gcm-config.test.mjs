// HL-G4-A — the GCM authentication-tag length is an explicit cryptographic
// invariant (16 bytes), not an accident of Node's defaults. SOL's closure
// requirement: "Explicitly set authTagLength: 16 in the GCM cipher
// configuration." This is a source-invariant regression: every
// createCipheriv/createDecipheriv call in the two crypto libraries must
// carry the option, so a future call site cannot silently omit it.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';

for (const file of ['../src/lib.mjs', '../src/lib-v2.mjs']) {
  test(`HL-G4-A: every GCM construction in ${file} sets authTagLength: 16 explicitly`, () => {
    const src = readFileSync(new URL(file, import.meta.url), 'utf8');
    // All GCM call sites are single-line; check per line so nested calls
    // in the argument list (unb64(...)) cannot truncate the match.
    const calls = src.split('\n').filter((l) => /create(?:Cipher|Decipher)iv\('aes-256-gcm'/.test(l));
    assert.ok(calls.length > 0, 'expected at least one GCM construction');
    for (const c of calls) {
      assert.match(c, /authTagLength: 16/, `GCM call without explicit authTagLength: ${c.trim()}`);
    }
  });
}

test('HL-G4-A: a tampered GCM tag still fails decryption (tag is really verified)', async () => {
  const { generateWallet, walletFromSeed, lockSelf, unlock } = await import('../src/lib.mjs');
  const w = generateWallet();
  const wallet = walletFromSeed(w.seed);
  const pkg = lockSelf(Buffer.from('tag check'), wallet);
  const raw = Buffer.from(pkg.fileCt, 'base64');
  raw[raw.length - 1] ^= 0x01; // flip one bit in the tag itself
  const tampered = { ...pkg, fileCt: raw.toString('base64') };
  assert.throws(() => unlock(tampered, wallet), /authenticate|Unsupported state/);
});
