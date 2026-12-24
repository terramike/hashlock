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
const isRpcCall = (url, init) => String(url).includes('rippletest') || String(url).includes('ripple.com')
  || String(init?.body || '').includes('account_info');
const rpcOkResponse = () => new Response(
  JSON.stringify({ result: { status: 'success', validated: true, account_data: { Account: ACCOUNT, Sequence: 749006, Flags: 0 } } }), { status: 200 });
const payloadCalls = (calls) => calls.filter((c) => String(c.url).includes('xaman.app'));
const createOk = (t) => stubUpstream(t, async (url, init) => isRpcCall(url, init)
  ? rpcOkResponse()
  : new Response(JSON.stringify({ uuid: UUID, next: { always: `https://xumm.app/sign/${UUID}` } }), { status: 200 }));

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
  assert.equal(payloadCalls(calls).length, 1, 'exactly one upstream payload create (after the eligibility RPC)');
  const sent = JSON.parse(payloadCalls(calls)[0].init.body);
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
  assert.equal(JSON.parse(payloadCalls(calls)[0].init.body).options.force_network, 'MAINNET');
});

test('HL-05: GET/DELETE require the per-payload capability — agent token alone is not enough', async (t) => {
  stubUpstream(t, async (url, init) => isRpcCall(url, init)
    ? rpcOkResponse()
    : init.method === 'POST'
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

// ---------- HL-G2-A: server-side eligibility ----------

const rpcStub = (t, result) => stubUpstream(t, async (url, init) => isRpcCall(url, init)
  ? new Response(JSON.stringify({ result }), { status: 200 })
  : new Response(JSON.stringify({ uuid: UUID, next: { always: `https://xumm.app/sign/${UUID}` } }), { status: 200 }));

test('HL-G2-A worker: a nonexistent account is refused before any payload is created', async (t) => {
  const calls = rpcStub(t, { error: 'actNotFound' });
  const r = await worker.fetch(req('POST', '/create', { body: { account: ACCOUNT, saltHex: SALT_HEX } }), ENV);
  assert.equal(r.status, 400);
  assert.match((await r.json()).error, /does not exist on TESTNET/);
  assert.equal(payloadCalls(calls).length, 0, 'no upstream payload create for an ineligible account');
});

test('HL-G2-A worker: sequence 0 and master-disabled accounts are refused with reasons', async () => {
  // (fresh stubs per case via direct fetch replacement)
  const original = globalThis.fetch;
  try {
    for (const [accountData, pattern] of [
      [{ Account: ACCOUNT, Sequence: 0, Flags: 0 }, /live sequence > 0/],
      [{ Account: ACCOUNT, Sequence: 5, Flags: 0x00100000 }, /regular-key-only accounts are unsupported/],
    ]) {
      globalThis.fetch = async (url, init) => isRpcCall(url, init)
        ? new Response(JSON.stringify({ result: { status: 'success', validated: true, account_data: accountData } }), { status: 200 })
        : new Response(JSON.stringify({ uuid: UUID, next: { always: 'x' } }), { status: 200 });
      const r = await worker.fetch(req('POST', '/create', { body: { account: ACCOUNT, saltHex: SALT_HEX } }), ENV);
      assert.equal(r.status, 400);
      assert.match((await r.json()).error, pattern);
    }
  } finally { globalThis.fetch = original; }
});

test('HL-G2-A.1 worker: incomplete or inconsistent RPC evidence fails closed (502), no payload created', async (t) => {
  // Mirrors src/account-check.mjs: HTTP status is checked, and missing
  // Flags / missing Account / unvalidated / non-success results are
  // never defaulted into eligibility.
  const cases = [
    ['RPC HTTP 500', () => new Response('server error', { status: 500 })],
    ['missing Flags', () => new Response(JSON.stringify({ result: { status: 'success', validated: true, account_data: { Account: ACCOUNT, Sequence: 100 } } }), { status: 200 })],
    ['missing Account', () => new Response(JSON.stringify({ result: { status: 'success', validated: true, account_data: { Sequence: 100, Flags: 0 } } }), { status: 200 })],
    ['unvalidated ledger', () => new Response(JSON.stringify({ result: { status: 'success', validated: false, account_data: { Account: ACCOUNT, Sequence: 100, Flags: 0 } } }), { status: 200 })],
    ['non-success status', () => new Response(JSON.stringify({ result: { status: 'error', error: 'tooBusy' } }), { status: 200 })],
  ];
  let current = null;
  const calls = stubUpstream(t, async (url, init) => isRpcCall(url, init)
    ? current()
    : new Response(JSON.stringify({ uuid: UUID, next: { always: `https://xumm.app/sign/${UUID}` } }), { status: 200 }));
  for (const [name, rpcResponse] of cases) {
    current = rpcResponse;
    const before = payloadCalls(calls).length;
    const r = await worker.fetch(req('POST', '/create', { body: { account: ACCOUNT, saltHex: SALT_HEX } }), ENV);
    assert.equal(r.status, 502, name);
    assert.equal(payloadCalls(calls).length, before, `${name}: no upstream payload create`);
  }
});

test('HL-G2-A worker: an unreachable eligibility RPC fails closed (502), no payload created', async (t) => {
  const calls = stubUpstream(t, async (url, init) => {
    if (isRpcCall(url, init)) throw new Error('connection refused');
    return new Response(JSON.stringify({ uuid: UUID }), { status: 200 });
  });
  const r = await worker.fetch(req('POST', '/create', { body: { account: ACCOUNT, saltHex: SALT_HEX } }), ENV);
  assert.equal(r.status, 502);
  assert.equal(payloadCalls(calls).length, 0);
});

// ---------- HL-G5-C: Worker boundary hygiene ----------

test('HL-G5-C worker: an oversize body is refused (413) before parsing or upstream calls', async (t) => {
  const calls = createOk(t);
  const r = await worker.fetch(req('POST', '/create', {
    body: { account: ACCOUNT, saltHex: SALT_HEX, pad: 'x'.repeat(4096) },
  }), ENV);
  assert.equal(r.status, 413);
  assert.equal(calls.length, 0, 'oversize body rejected before any upstream call');
});

test('HL-G5-C worker: a streamed oversize body (no Content-Length) is refused during the read', async (t) => {
  const calls = createOk(t);
  const stream = new ReadableStream({
    start(controller) {
      controller.enqueue(new TextEncoder().encode('{"account":"'));
      controller.enqueue(new TextEncoder().encode('x'.repeat(4096)));
      controller.enqueue(new TextEncoder().encode('"}'));
      controller.close();
    },
  });
  const request = new Request('https://proxy.example/create', {
    method: 'POST',
    headers: { 'X-Test-Token': ENV.TEST_TOKEN, 'Content-Type': 'application/json' },
    body: stream,
    duplex: 'half',
  });
  assert.equal(request.headers.get('content-length'), null, 'precondition: no declared length');
  const r = await worker.fetch(request, ENV);
  assert.equal(r.status, 413);
  assert.equal(calls.length, 0);
});

test('HL-G5-C worker: non-string fields are rejected, never regex-coerced', async (t) => {
  createOk(t);
  for (const body of [
    { account: 12345, saltHex: SALT_HEX },
    { account: ACCOUNT, saltHex: [SALT_HEX] }, // String([x]) === x would pass a bare regex test
    { account: ACCOUNT, saltHex: SALT_HEX, network: 42 },
    { account: [ACCOUNT], saltHex: SALT_HEX },
  ]) {
    const r = await worker.fetch(req('POST', '/create', { body }), ENV);
    assert.equal(r.status, 400, JSON.stringify(body));
  }
});

test('HL-G5-C worker: upstream calls refuse redirects and carry an abort deadline', async (t) => {
  const calls = createOk(t);
  const r = await worker.fetch(req('POST', '/create', { body: { account: ACCOUNT, saltHex: SALT_HEX } }), ENV);
  assert.equal(r.status, 200);
  assert.ok(calls.length >= 2, 'eligibility RPC + payload create both went upstream');
  for (const c of calls) {
    // Q6-F1 option B supersedes the mechanism, not the requirement:
    // redirect:'manual' + explicit 300–399 rejection refuses redirects
    // on every Workers compatibility date ('error' throws without the
    // fetch_redirect_error flag — the live Q6 finding). The refusal
    // behavior itself is proven by the Q6-F1 tests below.
    assert.equal(c.init.redirect, 'manual', 'upstream redirects must be refused (manual + status rejection)');
    assert.ok(c.init.signal instanceof AbortSignal, 'upstream calls must carry an abortable deadline');
  }
});

test('HL-G5-C worker: responses carrying payload material are Cache-Control: no-store', async (t) => {
  stubUpstream(t, async (url, init) => isRpcCall(url, init)
    ? rpcOkResponse()
    : init.method === 'POST'
      ? new Response(JSON.stringify({ uuid: UUID, next: { always: `https://xumm.app/sign/${UUID}` } }), { status: 200 })
      : new Response(JSON.stringify({ meta: { signed: true }, response: { hex: 'ABCD' } }), { status: 200 }));
  const created = await worker.fetch(req('POST', '/create', { body: { account: ACCOUNT, saltHex: SALT_HEX } }), ENV);
  assert.equal(created.headers.get('Cache-Control'), 'no-store');
  const { capability } = await created.json();
  const got = await worker.fetch(req('GET', `/result/${UUID}`, { capability }), ENV);
  assert.equal(got.status, 200);
  assert.equal(got.headers.get('Cache-Control'), 'no-store', 'the signed-blob response must not be cached');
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
  await assert.rejects(createSignPayload(proxyTransport, null, { challenge: CH }), /not the canonical signing URL/);
});

test('HL-G5-B client: a signing URL on the RIGHT host for the WRONG payload is refused', async (t) => {
  const OTHER = '123e4567-e89b-42d3-a456-426614174999';
  stubUpstream(t, async () => new Response(
    JSON.stringify({ uuid: UUID, signUrl: `https://xumm.app/sign/${OTHER}`, capability: 'c' }), { status: 200 }));
  await assert.rejects(createSignPayload(proxyTransport, null, { challenge: CH }), /not the canonical signing URL/);
});

test('HL-G5-B client: the xaman.app host alias passes when the path is this payload', async (t) => {
  stubUpstream(t, async () => new Response(
    JSON.stringify({ uuid: UUID, signUrl: `https://xaman.app/sign/${UUID}`, capability: 'c' }), { status: 200 }));
  const p = await createSignPayload(proxyTransport, null, { challenge: CH });
  assert.equal(p.signUrl, `https://xaman.app/sign/${UUID}`);
});

test('HL-G5-B client: a signing URL with extra path or query is refused', async (t) => {
  for (const signUrl of [`https://xumm.app/sign/${UUID}/extra`, `https://xumm.app/sign/${UUID}?next=evil`, `https://xumm.app.evil.example/sign/${UUID}`]) {
    stubUpstream(t, async () => new Response(JSON.stringify({ uuid: UUID, signUrl, capability: 'c' }), { status: 200 }));
    await assert.rejects(createSignPayload(proxyTransport, null, { challenge: CH }), /not the canonical signing URL/, signUrl);
  }
});

test('HL-G5-B.1 client: non-canonical origins reject — ports, credentials, trailing slash, fragment', async (t) => {
  // HL-G5-B.1: validation is now exact string comparison against the
  // two canonical URLs. The port and credential shapes below PASSED
  // the old hostname/path check (hostname matches, path matches) —
  // they must reject now.
  for (const signUrl of [
    `https://xumm.app:8443/sign/${UUID}`,
    `https://user:password@xumm.app/sign/${UUID}`,
    `https://user@xaman.app/sign/${UUID}`,
    `https://xumm.app/sign/${UUID}/`,
    `https://xumm.app/sign/${UUID}#frag`,
    `http://xumm.app/sign/${UUID}`,
  ]) {
    stubUpstream(t, async () => new Response(JSON.stringify({ uuid: UUID, signUrl, capability: 'c' }), { status: 200 }));
    await assert.rejects(createSignPayload(proxyTransport, null, { challenge: CH }), /not the canonical signing URL/, signUrl);
  }
  // …and both canonical forms still pass.
  for (const signUrl of [`https://xumm.app/sign/${UUID}`, `https://xaman.app/sign/${UUID}`]) {
    stubUpstream(t, async () => new Response(JSON.stringify({ uuid: UUID, signUrl, capability: 'c' }), { status: 200 }));
    const p = await createSignPayload(proxyTransport, null, { challenge: CH });
    assert.equal(p.signUrl, signUrl);
  }
});

test('HL-G5-A client: the deadline covers a STALLED BODY, not just stalled headers', async (t) => {
  stubUpstream(t, async (url, init) => {
    // Headers are available immediately; the body never delivers a byte.
    const stream = new ReadableStream({
      start(controller) {
        init.signal.addEventListener('abort', () => {
          const e = new Error('aborted'); e.name = 'AbortError';
          try { controller.error(e); } catch { /* already closed */ }
        });
      },
    });
    return new Response(stream, { status: 200, headers: { 'Content-Type': 'application/json' } });
  });
  const started = Date.now();
  await assert.rejects(
    createSignPayload(proxyTransport, null, { challenge: CH, timeoutMs: 80 }),
    /timed out after 80 ms/,
  );
  assert.ok(Date.now() - started < 5000, 'the body stall hit the deadline, not a hang');
});

test('HL-G6-A client: when create-response validation fails, the live payload is deleted before the error propagates', async (t) => {
  const methods = [];
  stubUpstream(t, async (url, init) => {
    methods.push(init.method);
    if (init.method === 'POST') {
      return new Response(JSON.stringify({
        uuid: UUID, signUrl: 'https://evil.example/sign/x', capability: 'cap-9',
      }), { status: 200 });
    }
    return new Response('{}', { status: 200 });
  });
  await assert.rejects(createSignPayload(proxyTransport, null, { challenge: CH }), /not the canonical signing URL/);
  assert.deepEqual(methods, ['POST', 'DELETE'], 'cleanup DELETE followed the refused create');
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

// Q6-F1 (option B): the Worker's upstream fetch must refuse every 3xx —
// never follow, never forward credentials, never read the body first.
// The stub IS the upstream here: any second fetch call would be a follow.
for (const code of [300, 301, 302, 303, 304, 307, 308]) {
  test(`Q6-F1: eligibility RPC redirect ${code} is refused, not followed`, async (t) => {
    const calls = stubUpstream(t, async () => new Response(null, {
      status: code, headers: { Location: 'https://elsewhere.example/steal' },
    }));
    const r = await worker.fetch(req('POST', '/create', { body: { account: ACCOUNT, saltHex: SALT_HEX, network: 'TESTNET' } }), ENV);
    assert.equal(r.status, 502);
    assert.match((await r.json()).error, /upstream redirect refused/);
    assert.equal(calls.length, 1, 'exactly one upstream call — no follow');
    assert.ok(!calls.some((c) => String(c.url).includes('elsewhere.example')), 'redirect target never contacted');
  });
}

test('Q6-F1: Xaman-leg redirect is refused and credentials are never forwarded', async (t) => {
  const calls = stubUpstream(t, async (url, init) => isRpcCall(url, init)
    ? rpcOkResponse()
    : new Response(null, { status: 302, headers: { Location: 'https://elsewhere.example/steal' } }));
  const r = await worker.fetch(req('POST', '/create', { body: { account: ACCOUNT, saltHex: SALT_HEX, network: 'TESTNET' } }), ENV);
  assert.equal(r.status, 502);
  assert.match((await r.json()).error, /upstream redirect refused/);
  const xamanCalls = payloadCalls(calls);
  assert.equal(xamanCalls.length, 1, 'one Xaman call — the redirect was not followed');
  assert.ok(!calls.some((c) => String(c.url).includes('elsewhere.example')), 'no call ever carried credentials to the redirect target');
});

test('Q6-F1: a redirect without a Location header is still refused (status-based)', async (t) => {
  stubUpstream(t, async () => new Response(null, { status: 302 }));
  const r = await worker.fetch(req('POST', '/create', { body: { account: ACCOUNT, saltHex: SALT_HEX, network: 'TESTNET' } }), ENV);
  assert.equal(r.status, 502);
  assert.match((await r.json()).error, /upstream redirect refused/);
});

test('Q6-F1: normal upstream operation is unchanged (control)', async (t) => {
  createOk(t);
  const r = await worker.fetch(req('POST', '/create', { body: { account: ACCOUNT, saltHex: SALT_HEX, network: 'TESTNET' } }), ENV);
  assert.equal(r.status, 200);
  assert.equal((await r.json()).uuid, UUID);
});

test('A1: the Worker pins the uint32-max LLS by default, honors an explicit legacy lls, rejects bad lls', async (t) => {
  const calls = createOk(t);
  const r1 = await worker.fetch(req('POST', '/create', { body: { account: ACCOUNT, saltHex: SALT_HEX } }), ENV);
  assert.equal(r1.status, 200);
  assert.equal(JSON.parse(payloadCalls(calls)[0].init.body).txjson.LastLedgerSequence, 4294967295);
  const r2 = await worker.fetch(req('POST', '/create', { body: { account: ACCOUNT, saltHex: SALT_HEX, lls: 100000000 } }), ENV);
  assert.equal(r2.status, 200);
  assert.equal(JSON.parse(payloadCalls(calls)[1].init.body).txjson.LastLedgerSequence, 100000000);
  for (const bad of [0, 4294967296, 1.5, '100000000']) {
    const r = await worker.fetch(req('POST', '/create', { body: { account: ACCOUNT, saltHex: SALT_HEX, lls: bad } }), ENV);
    assert.equal(r.status, 400, String(bad));
  }
});

test('CORS: preflight is answered before the token gate, and responses carry the origin header', async (t) => {
  createOk(t);
  const pre = await worker.fetch(new Request('https://proxy.example/create', {
    method: 'OPTIONS',
    headers: { Origin: 'https://terramike.github.io', 'Access-Control-Request-Method': 'POST', 'Access-Control-Request-Headers': 'content-type, x-test-token' },
  }), ENV);
  assert.equal(pre.status, 204);
  assert.equal(pre.headers.get('Access-Control-Allow-Origin'), '*');
  assert.match(pre.headers.get('Access-Control-Allow-Headers') || '', /X-Test-Token/);
  const r = await worker.fetch(req('POST', '/create', { body: { account: ACCOUNT, saltHex: SALT_HEX } }), ENV);
  assert.equal(r.status, 200);
  assert.equal(r.headers.get('Access-Control-Allow-Origin'), '*');
});

test('/pubkey: returns the SigningPubKey from the account\u2019s latest tx; fails closed without one', async (t) => {
  const PUB = 'ED' + '33'.repeat(32);
  stubUpstream(t, async (url, init) => String(init?.body || '').includes('account_tx')
    ? new Response(JSON.stringify({ result: { status: 'success', transactions: [{ tx: { SigningPubKey: PUB } }] } }), { status: 200 })
    : new Response(JSON.stringify({}), { status: 500 }));
  const r = await worker.fetch(req('POST', '/pubkey', { body: { account: ACCOUNT, network: 'TESTNET' } }), ENV);
  assert.equal(r.status, 200);
  assert.equal((await r.json()).signingPubKey, PUB);

  stubUpstream(t, async () => new Response(JSON.stringify({ result: { status: 'success', transactions: [] } }), { status: 200 }));
  const r2 = await worker.fetch(req('POST', '/pubkey', { body: { account: ACCOUNT, network: 'TESTNET' } }), ENV);
  assert.equal(r2.status, 502);
});
