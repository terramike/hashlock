// HashLock — safe output-file handling (SOL audit 2026-12-24, HL-08;
// re-review HL-G7-A; re-review #2 HL-G7-A.1).
//
// Rules:
//   - NOTHING is ever written to the destination directly (HL-G7-A.1):
//     the complete output is staged in a temp file in the destination
//     directory, fully written and closed, and only then PUBLISHED —
//     so an interruption at any point can never leave a partial file
//     at the destination
//   - publication without force is an atomic no-overwrite link: if the
//     destination already exists (or appears mid-operation), the link
//     fails and the destination is untouched — no check-then-write race
//   - publication with force (explicit flag only) is an atomic rename
//     over the destination
//   - secret-bearing outputs (decrypted files, wallet files) are 0600
//   - input path == output path is refused (including via symlinks)
//   - every write is VERIFIED complete: writeSync may legally write
//     fewer bytes than requested, so writes loop until the buffer is
//     fully out (HL-G7-A); a short total is an error, never a file
//   - close and publication are INSIDE the failure-cleanup scope: on
//     ANY failure (write, close, publish) the temp file is removed and
//     a pre-existing destination is left byte-for-byte untouched
//
// The fs implementation is injectable (the `fs` option) so tests can
// simulate short writes and mid-write/close/publication failures
// against the real logic.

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
 * Write `data` to `path` by staging, then atomic publication
 * (HL-G7-A.1). Both paths stage the COMPLETE output in a temp sibling
 * (write loop + close, all inside the cleanup scope) and publish only
 * once the staged bytes are whole:
 *   - without force: linkSync(temp, path) — atomic, fails with EEXIST
 *     if the destination exists or appears mid-operation — then the
 *     temp name is unlinked. The destination never holds partial data.
 *   - with force: renameSync(temp, path) — atomic replacement.
 * Any failure at write, close, or publish removes the temp file and
 * leaves a pre-existing destination byte-for-byte untouched.
 */
export function writeFileSafe(path, data, { force = false, mode = 0o600, fs: fsImpl = nodeFs } = {}) {
  const tmp = resolve(dirname(path), `.${basename(path)}.tmp-${randomBytes(6).toString('hex')}`);
  try {
    const fd = fsImpl.openSync(tmp, 'wx', mode);
    try {
      writeAll(fsImpl, fd, data);
      fsImpl.closeSync(fd);
    } catch (e) {
      // Write OR close failed. Best-effort close (a failed close may
      // already have released the fd), then the outer handler removes
      // the staged temp — nothing was ever published.
      try { fsImpl.closeSync(fd); } catch { /* already closed */ }
      throw e;
    }
    if (force) {
      fsImpl.renameSync(tmp, path);
    } else {
      fsImpl.linkSync(tmp, path); // EEXIST if the destination is (or became) present
      fsImpl.unlinkSync(tmp);
    }
  } catch (e) {
    try { fsImpl.unlinkSync(tmp); } catch { /* already gone (published or never created) */ }
    throw e;
  }
}
