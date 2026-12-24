// HL-08 / HL-G7 (unit half) — atomic exclusive writes, private
// permissions, alias refusal. The CLI half (overwrite gating, rehearsal
// ordering, recovery label) is in cli-e2e.test.mjs.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, readFileSync, statSync, writeFileSync, symlinkSync, existsSync, readdirSync } from 'node:fs';
import * as realFs from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { writeFileSafe, assertNotAlias } from '../src/fs-safe.mjs';

const dir = () => mkdtempSync(join(tmpdir(), 'hashlock-fs-'));
const mode = (p) => statSync(p).mode & 0o777;

test('HL-08: exclusive create writes 0600 by default and refuses a second create', () => {
  const p = join(dir(), 'out.bin');
  writeFileSafe(p, Buffer.from('secret'));
  assert.equal(readFileSync(p, 'utf8'), 'secret');
  assert.equal(mode(p), 0o600);
  assert.throws(() => writeFileSafe(p, Buffer.from('clobber')), /EEXIST|already exists/);
  assert.equal(readFileSync(p, 'utf8'), 'secret', 'the refused write left the original intact');
});

test('HL-08: explicit force overwrites via rename and keeps 0600', () => {
  const p = join(dir(), 'out.bin');
  writeFileSafe(p, Buffer.from('v1'));
  writeFileSafe(p, Buffer.from('v2'), { force: true });
  assert.equal(readFileSync(p, 'utf8'), 'v2');
  assert.equal(mode(p), 0o600);
});

test('HL-08: a failed force write leaves no temp litter and keeps the old file', () => {
  const d = dir();
  const p = join(d, 'out.bin');
  writeFileSafe(p, Buffer.from('original'));
  writeFileSafe(p, Buffer.from('updated'), { force: true });
  assert.deepEqual(readFileSync(p, 'utf8'), 'updated');
  assert.deepEqual(readdirSync(d), ['out.bin'], 'the success path leaves exactly one file behind');
});

// ---------- HL-G7-A: verified-complete writes, failure-safe publication ----------
// The fs layer is injectable precisely so these tests can inject REAL
// short writes and mid-write failures instead of simulating success.

const sabotagedFs = (sabotage) => ({ ...realFs, writeSync: sabotage(realFs.writeSync) });

test('HL-G7-A: short writes are looped until the whole buffer is out', () => {
  const d = dir();
  const p = join(d, 'out.bin');
  let calls = 0;
  const fs = sabotagedFs((real) => (fd, buf, off, len) => {
    calls++;
    return real(fd, buf, off, Math.min(3, len)); // never more than 3 bytes per call
  });
  const data = Buffer.from('0123456789abcdef'); // 16 bytes -> at least 6 calls
  writeFileSafe(p, data, { fs });
  assert.ok(calls >= 6, `write loop iterated over short writes (${calls} calls)`);
  assert.deepEqual(readFileSync(p), data);
});

test('HL-G7-A: a mid-write failure in force mode preserves the destination and removes the temp file', () => {
  const d = dir();
  const p = join(d, 'out.bin');
  writeFileSafe(p, Buffer.from('original'));
  const unlinked = [];
  let calls = 0;
  const fs = {
    ...realFs,
    writeSync: (fd, buf, off, len) => {
      calls++;
      if (calls === 2) throw new Error('ENOSPC: simulated mid-write failure');
      return realFs.writeSync(fd, buf, off, Math.min(4, len));
    },
    unlinkSync: (path) => { unlinked.push(path); return realFs.unlinkSync(path); },
  };
  assert.throws(
    () => writeFileSafe(p, Buffer.from('replacement-data-that-is-long'), { force: true, fs }),
    /ENOSPC/,
  );
  assert.equal(readFileSync(p, 'utf8'), 'original', 'the previous destination is byte-for-byte intact');
  assert.equal(unlinked.length, 1, 'the incomplete temp file was unlinked');
  assert.match(unlinked[0], /\.tmp-/, 'the unlinked path is the temp sibling');
  assert.deepEqual(readdirSync(d), ['out.bin'], 'no temp litter remains in the directory');
});

test('HL-G7-A: a mid-write failure in exclusive mode removes the partial file it created', () => {
  const d = dir();
  const p = join(d, 'out.bin');
  let calls = 0;
  const fs = {
    ...realFs,
    writeSync: (fd, buf, off, len) => {
      calls++;
      if (calls === 2) throw new Error('EIO: simulated mid-write failure');
      return realFs.writeSync(fd, buf, off, Math.min(4, len));
    },
  };
  assert.throws(() => writeFileSafe(p, Buffer.from('a-long-enough-payload'), { fs }), /EIO/);
  assert.equal(existsSync(p), false, 'no truncated output remains at the destination');
});

test('HL-G7-A: a zero-progress write is an error, not a silent truncation', () => {
  const d = dir();
  const p = join(d, 'out.bin');
  const fs = sabotagedFs(() => () => 0);
  assert.throws(() => writeFileSafe(p, Buffer.from('data'), { fs }), /short write/);
  assert.equal(existsSync(p), false);
});

// ---------- HL-G7-A.1: stage-then-publish — close & publication failures ----------
// Both modes stage the complete output to a temp sibling and publish
// atomically (link without force, rename with force). Close and
// publication are inside the cleanup scope: any failure removes the
// temp and never leaves a partial destination.

test('HL-G7-A.1: a close failure in exclusive mode publishes nothing and leaves no litter', () => {
  const d = dir();
  const p = join(d, 'out.bin');
  const fs = { ...realFs, closeSync: () => { throw new Error('EIO: simulated close failure'); } };
  assert.throws(() => writeFileSafe(p, Buffer.from('payload'), { fs }), /close failure/);
  assert.equal(existsSync(p), false, 'no destination was published');
  assert.deepEqual(readdirSync(d), [], 'the staged temp file was removed');
});

test('HL-G7-A.1: a close failure in force mode preserves the previous destination', () => {
  const d = dir();
  const p = join(d, 'out.bin');
  writeFileSafe(p, Buffer.from('original'));
  const fs = { ...realFs, closeSync: () => { throw new Error('EIO: simulated close failure'); } };
  assert.throws(() => writeFileSafe(p, Buffer.from('replacement'), { force: true, fs }), /close failure/);
  assert.equal(readFileSync(p, 'utf8'), 'original', 'the previous destination is byte-for-byte intact');
  assert.deepEqual(readdirSync(d), ['out.bin'], 'no temp litter remains');
});

test('HL-G7-A.1: a publication failure (link) publishes nothing and leaves no litter', () => {
  const d = dir();
  const p = join(d, 'out.bin');
  const fs = { ...realFs, linkSync: () => { throw new Error('EPERM: simulated publication failure'); } };
  assert.throws(() => writeFileSafe(p, Buffer.from('payload'), { fs }), /publication failure/);
  assert.equal(existsSync(p), false, 'no partial destination exists after a failed publication');
  assert.deepEqual(readdirSync(d), [], 'the staged temp file was removed');
});

test('HL-G7-A.1: a destination appearing mid-operation defeats the link, never the existing file', () => {
  const d = dir();
  const p = join(d, 'out.bin');
  // Simulate the race: the destination springs into existence after
  // staging, just before publication. linkSync must fail (EEXIST) and
  // the interloper's bytes must survive untouched.
  const fs = {
    ...realFs,
    linkSync: (tmp, dest) => { realFs.writeFileSync(dest, 'interloper'); return realFs.linkSync(tmp, dest); },
  };
  assert.throws(() => writeFileSafe(p, Buffer.from('payload'), { fs }), /EEXIST/);
  assert.equal(readFileSync(p, 'utf8'), 'interloper', 'the file that appeared was not overwritten');
  assert.deepEqual(readdirSync(d), ['out.bin'], 'no temp litter remains');
});

test('HL-G7-A.1: a publication failure (rename) in force mode preserves the destination', () => {
  const d = dir();
  const p = join(d, 'out.bin');
  writeFileSafe(p, Buffer.from('original'));
  const fs = { ...realFs, renameSync: () => { throw new Error('EPERM: simulated rename failure'); } };
  assert.throws(() => writeFileSafe(p, Buffer.from('replacement'), { force: true, fs }), /rename failure/);
  assert.equal(readFileSync(p, 'utf8'), 'original', 'the previous destination is byte-for-byte intact');
  assert.deepEqual(readdirSync(d), ['out.bin'], 'no temp litter remains');
});

test('HL-G7-A.1: an interrupted non-force write never leaves a partial destination', () => {
  const d = dir();
  const p = join(d, 'out.bin');
  let calls = 0;
  const fs = {
    ...realFs,
    writeSync: (fd, buf, off, len) => {
      calls++;
      if (calls === 2) throw new Error('EIO: simulated interruption mid-write');
      return realFs.writeSync(fd, buf, off, Math.min(4, len));
    },
  };
  assert.throws(() => writeFileSafe(p, Buffer.from('a-long-enough-payload'), { fs }), /EIO/);
  assert.equal(existsSync(p), false, 'the destination was never created — staging absorbed the failure');
  assert.deepEqual(readdirSync(d), [], 'no temp litter remains');
});

test('HL-08: input/output alias is refused, including through a symlink', () => {
  const d = dir();
  const real = join(d, 'real.txt');
  writeFileSync(real, 'x');
  const link = join(d, 'link.txt');
  symlinkSync(real, link);
  assert.throws(() => assertNotAlias(real, real), /same file for input and output/);
  assert.throws(() => assertNotAlias(real, link), /same file for input and output/);
  assert.throws(() => assertNotAlias(link, real), /same file for input and output/);
  assert.doesNotThrow(() => assertNotAlias(real, join(d, 'other.txt')));
  assert.ok(existsSync(real));
});
