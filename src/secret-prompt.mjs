// HashLock — no-echo secret prompt (SOL audit 2026-12-24, HL-07).
//
// The v2 unlock hash is key material. It must not be typed into an echoing
// terminal (shoulder-surfing, scrollback, screen recordings) and must never
// travel through agent chat. On a TTY this reads in raw mode with echo off.
// On a non-TTY (piped stdin) it reads one line — pipes have no echo to
// suppress. Either way the value is never printed back.

/**
 * Read one secret line. `input`/`output` are injectable for tests.
 * Resolves with the trimmed line. Rejects on Ctrl-C.
 */
export function readSecretNoEcho({ input = process.stdin, output = process.stderr, prompt = '' } = {}) {
  return new Promise((resolvePromise, rejectPromise) => {
    if (prompt) output.write(prompt);
    const tty = typeof input.setRawMode === 'function' && input.isTTY;
    let buf = '';
    let settled = false;
    const finish = (fn, val) => {
      if (settled) return;
      settled = true;
      try { if (tty) input.setRawMode(false); } catch { /* stream gone */ }
      input.pause?.();
      input.removeListener?.('data', onData);
      fn(val);
    };
    const onData = (chunk) => {
      const s = Buffer.isBuffer(chunk) ? chunk.toString('utf8') : String(chunk);
      for (const ch of s) {
        if (ch === '\n' || ch === '\r') { output.write('\n'); return finish(resolvePromise, buf.trim()); }
        if (ch === '\u0003') return finish(rejectPromise, new Error('aborted')); // Ctrl-C
        if (ch === '\u0004') return finish(resolvePromise, buf.trim()); // Ctrl-D / EOF
        if (ch === '\u007f' || ch === '\b') { buf = buf.slice(0, -1); continue; }
        if (ch >= ' ') buf += ch; // ignore other control chars; never echo
      }
    };
    if (tty) input.setRawMode(true);
    input.resume?.();
    input.on('data', onData);
  });
}
