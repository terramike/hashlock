// HashLock — safe output-file handling (SOL audit 2026-12-24, HL-08;
// re-review HL-G7-A).
//
// Rules:
//   - outputs are created exclusively ('wx') — no check-then-write race
//   - overwrite happens ONLY with an explicit force flag, and then via a
//     temp file + rename in the same directory (a crash never leaves a
//     truncated destination, and a failed operation never destroys the
//     previous output)
//   - secret-bearing outputs (decrypted files, wallet files) are 0600
//   - input path == output path is refused (including via symlinks)
//   - every write is VERIFIED complete: writeSync may legally write
//     fewer bytes than requested, so writes loop until the buffer is
//     fully out (HL-G7-A); a short total is an error, never a file
//   - on ANY failure after creation, the incomplete file (temp sibling,
//     or the fresh exclusive file) is removed and a pre-existing
//     destination is left byte-for-byte untouched (HL-G7-A)
//
// The fs implementation is injectable (the `fs` option) so tests can
// simulate short writes and mid-write failures against the real logic.

import * as nodeFs from 'node:fs';
import { resolve, dirname, basename } from 'node:path';
import { randomBytes } from 'node:crypto';

function canonical(p, fsImpl) {
  try { return fsImpl.realpathSync(p); } catch { return resolve(p); }
}

/** Refuse when input and output name the same file (path- or symlink-wise). */
export function assertNotAlias(inputPath, outputPath, fsImpl = nodeFs) {
  if (canonical(inputPath, fsImpl) === canonical(outputPath, fsImpl)) {
    throw new Error(`refusing to use the same file for input and output: ${outputPath}`);
  }
}

/** Write the ENTIRE buffer, looping over short writes. Throws on a
 *  zero-progress write or any write error. */
function writeAll(fsImpl, fd, data) {
  const buf = Buffer.isBuffer(data) ? data : Buffer.from(data);
  let off = 0;
  while (off < buf.length) {
    const n = fsImpl.writeSync(fd, buf, off, buf.length - off);
    if (!Number.isInteger(n) || n <= 0) {
      throw new Error(`short write: only ${off} of ${buf.length} bytes reached the file`);
    }
    off += n;
  }
}

/**
 * Write `data` to `path` atomically and exclusively.
 * Without force: fails if the file exists (no race — 'wx' is the check);
 * a failed write removes the partial file it created.
 * With force: writes a temp sibling and renames over the destination;
 * a failed write removes the temp file and preserves the destination.
 */
export function writeFileSafe(path, data, { force = false, mode = 0o600, fs: fsImpl = nodeFs } = {}) {
  if (!force) {
    const fd = fsImpl.openSync(path, 'wx', mode);
    try {
      writeAll(fsImpl, fd, data);
    } catch (e) {
      try { fsImpl.closeSync(fd); } catch { /* already closed */ }
      try { fsImpl.unlinkSync(path); } catch { /* nothing to remove */ }
      throw e;
    }
    fsImpl.closeSync(fd);
    return;
  }
  const tmp = resolve(dirname(path), `.${basename(path)}.tmp-${randomBytes(6).toString('hex')}`);
  const fd = fsImpl.openSync(tmp, 'wx', mode);
  try {
    writeAll(fsImpl, fd, data);
  } catch (e) {
    try { fsImpl.closeSync(fd); } catch { /* already closed */ }
    try { fsImpl.unlinkSync(tmp); } catch { /* nothing to remove */ }
    throw e;
  }
  fsImpl.closeSync(fd);
  try { fsImpl.renameSync(tmp, path); }
  catch (e) { try { fsImpl.unlinkSync(tmp); } catch { /* already gone */ } throw e; }
}
