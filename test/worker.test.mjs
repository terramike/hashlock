// HL-05 / HL-G5 — the proxy Worker builds the challenge itself and gates
// per-payload access with HMAC capabilities; the client refuses unsafe
// transports. Everything here is mocked: the Worker's upstream fetch and
// the client's fetch are stubs. No live provider calls.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import worker from '../xaman-proxy/worker.mjs';
import { createSignPayload, getPayload, deletePayload } from '../src/xaman-client.mjs';

const UUID = '123e4567-e89b-42d3-a456-426614174000';
const ENV = {
  TEST_TOKEN: 'agent-token', WORKER_SECRET: 'worker-secret',
  XAMAN_API_KEY: 'k', XAMAN_API_SECRET: 's',
};
const ACCOUNT = 'r5C18kwmzhzMeTusLWz9L8CJFqN56Fqqf';
const SALT_HEX = 'aa'.repeat(16);

function stubUpstream(t, handler) {
  const original = globalThis.fetch;
  const calls = [];
  globalThis.fetch = async (url, init) => { calls.push({ url, init }); return handler(url, init); };
  t.after(() => { globalThis.fetch = original; });
  return calls;
}
const req = (method, path, { token = ENV.TEST_TOKEN, capability, body } = {}) => new Request(`https://proxy.example${path}`, {
  method,
  headers: {
    ...(token ? { 'X-Test-Token': token } : {}),
    ...(capability ? { 'X-Capability': capability } : {}),
    'Content-Type': 'application/json',
  },
  body: body ? JSON.stringify(body) : undefined,
});
const createOk = (t) => stubUpstream(t, async () => new Response(
  JSON.stringify({ uuid: UUID, next: { always: `https://xumm.app/sign/${UUID}` } }), { status: 200 }));

test('HL-05: the Worker rejects arbitrary txjson — it builds the challenge itself', async (t) => {
  stubUpstream(t, async () => { throw new Error('upstream must not be called'); });
  const r = await worker.fetch(req('POST', '/create', {
    body: { txjson: { TransactionType: 'Payment', Amount: '1000000' }, options: { submit: true } },
  }), ENV);
  assert.equal(r.status, 400);
});

test('HL-05: the Worker rejects unknown body keys and malformed salt/account', async (t) => {
  createOk(t);
  for (const body of [
    { account: ACCOUNT, saltHex: SALT_HEX, options: {} },
    { account: ACCOUNT, saltHex: 'zz' },
    { account: ACCOUNT, saltHex: SALT_HEX.toUpperCase() },
    { account: 'not-an-address', saltHex: SALT_HEX },
    { account: ACCOUNT },
  ]) {
    const r = await worker.fetch(req('POST', '/create', { body }), ENV);
    assert.equal(r.status, 400, JSON.stringify(body));
  }
});

test('HL-05: a valid create makes the Worker build the pinned challenge, sign-only, TESTNET', async (t) => {
  const calls = createOk(t);
  const r = await worker.fetch(req('POST', '/create', { body: { account: ACCOUNT, saltHex: SALT_HEX } }), ENV);
  assert.equal(r.status, 200);
  const j = await r.json();
  assert.equal(j.uuid, UUID);
  assert.ok(j.capability && /^[0-9a-f]{64}$/.test(j.capability), 'create returns an HMAC capability');
  assert.equal(calls.length, 1);
  const sent = JSON.parse(calls[0].init.body);
  assert.equal(sent.options.submit, false);
  assert.equal(sent.options.force_network, 'TESTNET');
  assert.equal(sent.options.expire, 15);
  assert.equal(sent.txjson.TransactionType, 'AccountSet');
  assert.equal(sent.txjson.Sequence, 0);
  assert.equal(sent.txjson.Flags, undefined);
  const memo = sent.txjson.Memos[0].Memo;
  assert.equal(Buffer.from(memo.MemoData, 'hex').toString(), 'HASHLOCK-SELF-V2:' + SALT_HEX);
  assert.equal(Buffer.from(memo.MemoType, 'hex').toString(), 'SigLock'); // frozen wire constant
});

test('HL-05: MAINNET is refused by default and allowed only with ALLOW_MAINNET=1 on the Worker', async (t) => {
  const calls = createOk(t);
  const denied = await worker.fetch(req('POST', '/create', { body: { account: ACCOUNT, saltHex: SALT_HEX, network: 'MAINNET' } }), ENV);
  assert.equal(denied.status, 403);
  const allowed = await worker.fetch(
    req('POST', '/create', { body: { account: ACCOUNT, saltHex: SALT_HEX, network: 'MAINNET' } }),
    { ...ENV, ALLOW_MAINNET: '1' },
  );
  assert.equal(allowed.status, 200);
  assert.equal(JSON.parse(calls[0].init.body).options.force_network, 'MAINNET');
});

test('HL-05: GET/DELETE require the per-payload capability — agent token alone is not enough', async (t) => {
  stubUpstream(t, async (url, init) => init.method === 'POST'
    ? new Response(JSON.stringify({ uuid: UUID, next: { always: `https://xumm.app/sign/${UUID}` } }), { status: 200 })
    : new Response(JSON.stringify({ meta: { signed: true } }), { status: 200 }));
  const created = await (await worker.fetch(req('POST', '/create', { body: { account: ACCOUNT, saltHex: SALT_HEX } }), ENV)).json();
  const noCap = await worker.fetch(req('GET', `/result/${UUID}`), ENV);
  assert.equal(noCap.status, 403);
  const wrongCap = await worker.fetch(req('GET', `/result/${UUID}`, { capability: 'f'.repeat(64) }), ENV);
  assert.equal(wrongCap.status, 403);
  const ok = await worker.fetch(req('GET', `/result/${UUID}`, { capability: created.capability }), ENV);
  assert.equal(ok.status, 200);
  const del = await worker.fetch(req('DELETE', `/result/${UUID}`, { capability: created.capability }), ENV);
  assert.equal(del.status, 200);
  const otherPayload = await worker.fetch(req('GET', '/result/123e4567-e89b-42d3-a456-426614174999', { capability: created.capability }), ENV);
  assert.equal(otherPayload.status, 403, 'a capability for one payload must not open another');
});

test('HL-05: the agent gate token is required for every route', async (t) => {
  createOk(t);
  const r = await worker.fetch(req('POST', '/create', { token: null, body: { account: ACCOUNT, saltHex: SALT_HEX } }), ENV);
  assert.equal(r.status, 401);
});

// ---------- client side ----------

const proxyTransport = { kind: 'proxy', base: 'https://proxy.example', token: 'agent-token' };
const CH = { account: ACCOUNT, saltHex: SALT_HEX };

test('HL-05 client: proxy create sends { account, saltHex, network } — never a transaction', async (t) => {
  let sentBody = null, sentInit = null;
  stubUpstream(t, async (url, init) => {
    sentInit = init; sentBody = JSON.parse(init.body);
    return new Response(JSON.stringify({ uuid: UUID, signUrl: `https://xumm.app/sign/${UUID}`, capability: 'cap-1' }), { status: 200 });
  });
  const p = await createSignPayload(proxyTransport, null, { network: 'TESTNET', challenge: CH });
  assert.equal(p.uuid, UUID);
  assert.equal(p.capability, 'cap-1');
  assert.deepEqual(Object.keys(sentBody).sort(), ['account', 'network', 'saltHex']);
  assert.equal(sentInit.redirect, 'error', 'redirects must be refused, not followed');
});

test('HL-05 client: the capability is presented on GET and DELETE', async (t) => {
  const seen = [];
  stubUpstream(t, async (url, init) => { seen.push(init.headers['X-Capability']); return new Response('{}', { status: 200 }); });
  await getPayload(proxyTransport, UUID, { capability: 'cap-1' });
  await deletePayload(proxyTransport, UUID, { capability: 'cap-1' });
  assert.deepEqual(seen, ['cap-1', 'cap-1']);
});

test('HL-05 client: a signing URL on an unexpected origin is refused', async (t) => {
  stubUpstream(t, async () => new Response(
    JSON.stringify({ uuid: UUID, signUrl: 'https://evil.example/sign/x', capability: 'c' }), { status: 200 }));
  await assert.rejects(createSignPayload(proxyTransport, null, { challenge: CH }), /unexpected origin/);
});

test('HL-05 client: requests carry an abortable deadline that actually fires', async (t) => {
  let sawSignal = false;
  stubUpstream(t, async (url, init) => new Promise((_, reject) => {
    sawSignal = init.signal instanceof AbortSignal;
    init.signal.addEventListener('abort', () => reject(Object.assign(new Error('aborted'), { name: 'AbortError' })));
  }));
  const started = Date.now();
  await assert.rejects(
    createSignPayload(proxyTransport, null, { challenge: CH, timeoutMs: 60 }),
    /timed out after 60 ms/,
  );
  assert.ok(sawSignal, 'fetch received an AbortSignal');
  assert.ok(Date.now() - started < 5000, 'deadline fired promptly, not at the 30 s default');
});

test('HL-05 client: oversized responses are rejected before parsing', async (t) => {
  stubUpstream(t, async () => new Response('x'.repeat(1024 * 1024 + 16), { status: 200 }));
  await assert.rejects(createSignPayload(proxyTransport, null, { challenge: CH }), /size bound/);
});
