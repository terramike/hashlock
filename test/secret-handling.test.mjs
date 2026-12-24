// HL-07 / HL-G6 — bearer-secret handling: no-echo prompt, sanitized
// transport errors, and no hash material in diagnostics.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { EventEmitter } from 'node:events';
import { readSecretNoEcho } from '../src/secret-prompt.mjs';
import { createSignPayload, transportFromEnv } from '../src/xaman-client.mjs';

class FakeTty extends EventEmitter {
  constructor() { super(); this.isTTY = true; this.rawModes = []; }
  setRawMode(m) { this.rawModes.push(m); }
  resume() { return this; }
  pause() { return this; }
}
const sink = { write() {} };

test('HL-07: the no-echo prompt uses raw mode, never echoes, and restores the terminal', async () => {
  const input = new FakeTty();
  const written = [];
  const p = readSecretNoEcho({ input, output: { write: (s) => written.push(s) }, prompt: 'hash: ' });
  input.emit('data', Buffer.from('AB12'));
  input.emit('data', Buffer.from('\x7f')); // backspace removes the 2
  input.emit('data', Buffer.from('34\r'));
  assert.equal(await p, 'AB134');
  assert.deepEqual(input.rawModes, [true, false], 'raw mode on for the read, off afterwards');
  assert.ok(!written.join('').includes('AB1'), 'secret characters are never written to the output');
});

test('HL-07: Ctrl-C aborts the prompt instead of returning a partial secret', async () => {
  const input = new FakeTty();
  const p = readSecretNoEcho({ input, output: sink });
  input.emit('data', Buffer.from('partial\u0003'));
  await assert.rejects(p, /aborted/);
});

test('HL-G6-A: EOF mid-entry (stream ends without a newline) rejects with a defined error and restores the terminal', async () => {
  const input = new FakeTty();
  const p = readSecretNoEcho({ input, output: sink });
  input.emit('data', Buffer.from('partial-hash-no-newline'));
  input.emit('end'); // pipe closed / stdin EOF before the line completed
  await assert.rejects(p, /input ended before a complete secret was entered \(EOF\)/);
  assert.deepEqual(input.rawModes, [true, false], 'raw mode restored on the EOF path');
});

test('HL-G6-A: a stream error mid-entry rejects with a defined error and restores the terminal', async () => {
  const input = new FakeTty();
  const p = readSecretNoEcho({ input, output: sink });
  input.emit('data', Buffer.from('partial'));
  input.emit('error', new Error('tty exploded'));
  await assert.rejects(p, /input stream failed while reading the secret: tty exploded/);
  assert.deepEqual(input.rawModes, [true, false], 'raw mode restored on the error path');
});

test('HL-G6-A: the prompt promise settles exactly once even when end follows a newline', async () => {
  const input = new FakeTty();
  const p = readSecretNoEcho({ input, output: sink });
  input.emit('data', Buffer.from('abc\n'));
  assert.equal(await p, 'abc');
  // After settlement our listeners are gone; late stream events cannot
  // change the outcome. (A dummy error listener stands in for the
  // stream's own handling — EventEmitter throws on an unlistened 'error'.)
  input.on('error', () => {});
  input.emit('end');
  input.emit('error', new Error('late error'));
  assert.equal(await p, 'abc');
});

test('HL-07: a piped (non-TTY) stdin still yields one line, trimmed', async () => {
  const input = new EventEmitter();
  input.resume = () => input; input.pause = () => input;
  const p = readSecretNoEcho({ input, output: sink });
  input.emit('data', Buffer.from('  deadbeef  \n'));
  assert.equal(await p, 'deadbeef');
});

test('HL-07: upstream error bodies are never echoed into client errors', async (t) => {
  const original = globalThis.fetch;
  t.after(() => { globalThis.fetch = original; });
  globalThis.fetch = async () => new Response(JSON.stringify({ debug: 'RESPONSE-BODY-SECRET-XYZ' }), { status: 500 });
  const transport = { kind: 'direct', key: 'k', secret: 's' };
  await assert.rejects(
    createSignPayload(transport, { TransactionType: 'AccountSet' }, {}),
    (e) => {
      assert.match(e.message, /status 500/);
      assert.ok(!e.message.includes('RESPONSE-BODY-SECRET-XYZ'), 'raw upstream body leaked into the error');
      return true;
    },
  );
});

test('HL-07: a create response without a uuid fails without echoing the body', async (t) => {
  const original = globalThis.fetch;
  t.after(() => { globalThis.fetch = original; });
  globalThis.fetch = async () => new Response(JSON.stringify({ blob: 'RESPONSE-BODY-SECRET-XYZ' }), { status: 200 });
  const transport = { kind: 'direct', key: 'k', secret: 's' };
  await assert.rejects(createSignPayload(transport, {}, {}), (e) => {
    assert.ok(!e.message.includes('RESPONSE-BODY-SECRET-XYZ'));
    return true;
  });
});

test('HL-07: transportFromEnv refuses a non-HTTPS, non-loopback proxy origin', () => {
  assert.throws(
    () => transportFromEnv({ HASHLOCK_XAMAN_PROXY_URL: 'http://proxy.example.com', HASHLOCK_XAMAN_PROXY_TOKEN: 't' }),
    /must be https/,
  );
});
