// HashLock — no-echo secret prompt (SOL audit 2026-12-24, HL-07;
// re-review HL-G6-A).
//
// The v2 unlock hash is key material. It must not be typed into an echoing
// terminal (shoulder-surfing, scrollback, screen recordings) and must never
// travel through agent chat. On a TTY this reads in raw mode with echo off.
// On a non-TTY (piped stdin) it reads one line — pipes have no echo to
// suppress. Either way the value is never printed back.
//
// Termination contract (HL-G6-A): the returned promise ALWAYS settles.
// Newline resolves; Ctrl-C rejects; Ctrl-D in raw mode resolves with what
// was typed (the TTY EOF gesture); the stream ENDING (closed pipe, EOF
// before a newline) rejects with a defined error; a stream ERROR rejects
// with a defined error. Terminal raw mode is restored on every exit path.

/**
 * Read one secret line. `input`/`output` are injectable for tests.
 * Resolves with the trimmed line.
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
      input.removeListener?.('data', onData);
      input.removeListener?.('end', onEnd);
      input.removeListener?.('error', onError);
      input.pause?.();
      fn(val);
    };
    const onData = (chunk) => {
      const s = Buffer.isBuffer(chunk) ? chunk.toString('utf8') : String(chunk);
      for (const ch of s) {
        if (ch === '\n' || ch === '\r') { output.write('\n'); return finish(resolvePromise, buf.trim()); }
        if (ch === '\u0003') return finish(rejectPromise, new Error('aborted')); // Ctrl-C
        if (ch === '\u0004') return finish(resolvePromise, buf.trim()); // Ctrl-D in raw mode (TTY EOF gesture)
        if (ch === '\u007f' || ch === '\b') { buf = buf.slice(0, -1); continue; }
        if (ch >= ' ') buf += ch; // ignore other control chars; never echo
      }
    };
    const onEnd = () => finish(
      rejectPromise,
      new Error('input ended before a complete secret was entered (EOF) — nothing was read'),
    );
    const onError = (e) => finish(
      rejectPromise,
      new Error(`input stream failed while reading the secret: ${e?.message || 'unknown error'}`),
    );
    if (tty) input.setRawMode(true);
    input.on('data', onData);
    input.on('end', onEnd);
    input.on('error', onError);
    input.resume?.();
  });
}
