// HashLock — safe output-file handling (SOL audit 2026-12-24, HL-08).
//
// Rules:
//   - outputs are created exclusively ('wx') — no check-then-write race
//   - overwrite happens ONLY with an explicit force flag, and then via a
//     temp file + rename in the same directory (a crash never leaves a
//     truncated destination, and a failed operation never destroys the
//     previous output)
//   - secret-bearing outputs (decrypted files, wallet files) are 0600
//   - input path == output path is refused (including via symlinks)

import { openSync, writeSync, closeSync, renameSync, unlinkSync, realpathSync } from 'node:fs';
import { resolve, dirname, basename } from 'node:path';
import { randomBytes } from 'node:crypto';

function canonical(p) {
  try { return realpathSync(p); } catch { return resolve(p); }
}

/** Refuse when input and output name the same file (path- or symlink-wise). */
export function assertNotAlias(inputPath, outputPath) {
  if (canonical(inputPath) === canonical(outputPath)) {
    throw new Error(`refusing to use the same file for input and output: ${outputPath}`);
  }
}

/**
 * Write `data` to `path` atomically and exclusively.
 * Without force: fails if the file exists (no race — 'wx' is the check).
 * With force: writes a temp sibling and renames over the destination.
 */
export function writeFileSafe(path, data, { force = false, mode = 0o600 } = {}) {
  if (!force) {
    const fd = openSync(path, 'wx', mode);
    try { writeSync(fd, data); } finally { closeSync(fd); }
    return;
  }
  const tmp = resolve(dirname(path), `.${basename(path)}.tmp-${randomBytes(6).toString('hex')}`);
  const fd = openSync(tmp, 'wx', mode);
  try { writeSync(fd, data); } finally { closeSync(fd); }
  try { renameSync(tmp, path); }
  catch (e) { try { unlinkSync(tmp); } catch { /* already gone */ } throw e; }
}
