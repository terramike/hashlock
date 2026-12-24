// CLI end-to-end tests (child processes, loopback stub transport only —
// no live network). Covers the cross-module orderings the unit tests
// cannot: HL-06 validation BEFORE transport, HL-07 payload cleanup on
// success and failure paths, HL-08 overwrite gating / alias refusal /
// rehearsal-before-write / recovery labelling, HL-07 verbose-only digests.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { createServer } from 'node:http';
import { mkdtempSync, readFileSync, writeFileSync, statSync, existsSync, truncateSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import xrpl from 'xrpl';
import { buildChallengeTx, lockXaman, LEGACY_CHALLENGE_LLS } from '../src/lib-v2.mjs';

const CLI = new URL('../src/cli.mjs', import.meta.url).pathname;
const dir = () => mkdtempSync(join(tmpdir(), 'hashlock-cli-'));
const UUID = '123e4567-e89b-42d3-a456-426614174000';
const edFixture = JSON.parse(readFileSync(new URL('./fixtures/signed-ed25519.json', import.meta.url), 'utf8'));

// Async spawn, deliberately NOT spawnSync: the stub transport lives in
// THIS process, and a blocking spawn would freeze the event loop that
// must answer the child's HTTP requests (deadlock until the transport
// deadline — the original failure mode of this suite).
function runCli(argv, { env = {}, input } = {}) {
  const clean = { ...process.env };
  for (const k of Object.keys(clean)) if (k.startsWith('HASHLOCK_') || k.startsWith('XAMAN_')) delete clean[k];
  return new Promise((resolve, reject) => {
    const child = spawn('node', [CLI, ...argv], { env: { ...clean, ...env } });
    let stdout = '', stderr = '';
    const killer = setTimeout(() => child.kill('SIGKILL'), 60000);
    child.stdout.on('data', (c) => { stdout += c; });
    child.stderr.on('data', (c) => { stderr += c; });
    child.on('error', reject);
    child.on('close', (status) => { clearTimeout(killer); resolve({ status, stdout, stderr }); });
    child.stdin.end(input ?? '');
  });
}

// A loopback stub emulating the proxy Worker's surface. `handler` decides
// each response; every hit is recorded for assertions.
async function stubServer(handler) {
  const hits = [];
  const server = createServer((req, res) => {
    let body = '';
    req.on('data', (c) => { body += c; });
    req.on('end', () => {
      hits.push({ method: req.method, url: req.url, body });
      const out = handler(req, body);
      res.writeHead(out.status ?? 200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify(out.json ?? {}));
    });
  });
  await new Promise((r) => server.listen(0, '127.0.0.1', r));
  return { hits, url: `http://127.0.0.1:${server.address().port}`, close: () => server.close() };
}
const proxyEnv = (url) => ({ HASHLOCK_XAMAN_PROXY_URL: url, HASHLOCK_XAMAN_PROXY_TOKEN: 'agent-token' });
// HL-G2-A: lock-xaman checks live account state over JSON-RPC before any
// payload exists. The stub answers account_info for any account as
// healthy (sequence > 0, master enabled); the RPC base is pointed at the
// same stub server via HASHLOCK_XRPL_RPC_URL.
// HL-G2-A.1: the answer carries the FULL strict evidence shape —
// status "success", validated: true, and the exact requested account
// identity echoed back — because the CLI now rejects anything less.
const rpcHealthy = (body) => {
  if (!body.includes('account_info')) return null;
  let account = null;
  try { account = JSON.parse(body).params[0].account; } catch { /* strict CLI will reject */ }
  return { json: { result: { status: 'success', validated: true, account_data: { Account: account, Sequence: 424242, Flags: 0 } } } };
};
const lockEnv = (url) => ({ ...proxyEnv(url), HASHLOCK_XRPL_RPC_URL: url });

test('HL-06 e2e: a hostile package is rejected BEFORE any transport request', async () => {
  const stub = await stubServer(() => ({ json: { uuid: UUID } }));
  try {
    const d = dir();
    const pkgPath = join(d, 'hostile.json');
    const hostile = { ...lockXaman(Buffer.from('x'), {
      address: edFixture.address, network: 'TESTNET', saltBytes: Buffer.alloc(16, 0x11),
      txidHex: edFixture.txid, signingPubKey: edFixture.publicKey,
    }), network: 'testnet' }; // lowercase network: invalid, must stop the flow
    writeFileSync(pkgPath, JSON.stringify(hostile));
    const r = await runCli(['unlock-xaman', '--in', pkgPath, '--out', join(d, 'out.bin')], { env: proxyEnv(stub.url) });
    assert.notEqual(r.status, 0);
    assert.match(r.stderr, /invalid package/);
    assert.equal(stub.hits.length, 0, 'no transport request may fire for an invalid package');
  } finally { stub.close(); }
});

test('HL-06/07/08 e2e: valid v2 unlock via stub — bytes, 0600, DELETE cleanup', async () => {
  const stub = await stubServer((req, body) => {
    const rpc = rpcHealthy(body);
    if (rpc) return rpc;
    if (req.method === 'POST') return { json: { uuid: UUID, signUrl: `https://xumm.app/sign/${UUID}`, capability: 'cap' } };
    if (req.method === 'GET') return { json: { meta: { signed: true, resolved: true }, response: { hex: edFixture.blob, txid: edFixture.txid } } };
    return { json: {} };
  });
  try {
    const d = dir();
    const plain = Buffer.from('cli e2e unlock payload');
    const pkg = lockXaman(plain, {
      address: edFixture.address, network: 'TESTNET', saltBytes: Buffer.alloc(16, 0x11),
      txidHex: edFixture.txid, signingPubKey: edFixture.publicKey, recovery: 'unverified',
      challengeLls: LEGACY_CHALLENGE_LLS, // the fixture blob is pre-amendment (A1)
    });
    delete pkg.challengeLls; // pre-amendment packages carry no such field
    const pkgPath = join(d, 'pkg.json');
    writeFileSync(pkgPath, JSON.stringify(pkg, null, 2));
    const out = join(d, 'out.bin');
    const r = await runCli(['unlock-xaman', '--in', pkgPath, '--out', out], { env: lockEnv(stub.url) });
    assert.equal(r.status, 0, r.stderr);
    assert.deepEqual(readFileSync(out), plain);
    assert.equal(statSync(out).mode & 0o777, 0o600, 'decrypted output is 0600');
    assert.ok(stub.hits.some((h) => h.method === 'DELETE'), 'the spent payload was deleted');
    assert.ok(!r.stdout.includes('sha256'), 'no plaintext digest in default output (HL-07)');
  } finally { stub.close(); }
});

test('HL-08 e2e: unrehearsed lock-xaman labels the package recovery:"unverified" and cleans up', async () => {
  const wallet = xrpl.Wallet.generate('ed25519');
  const stub = await stubServer((req, body) => {
    const rpc = rpcHealthy(body);
    if (rpc) return rpc;
    if (req.method === 'POST') {
      const { saltHex } = JSON.parse(body);
      const tx = buildChallengeTx(wallet.classicAddress, Buffer.from(saltHex, 'hex'));
      const signed = wallet.sign(tx);
      stub.pending = { hex: signed.tx_blob, txid: signed.hash };
      return { json: { uuid: UUID, signUrl: `https://xumm.app/sign/${UUID}`, capability: 'cap' } };
    }
    if (req.method === 'GET') return { json: { meta: { signed: true, resolved: true }, response: stub.pending } };
    return { json: {} };
  });
  try {
    const d = dir();
    const inPath = join(d, 'note.txt');
    writeFileSync(inPath, 'lock me via stub');
    const pkgPath = join(d, 'pkg.json');
    const r = await runCli(['lock-xaman', '--in', inPath, '--out', pkgPath, '--account', wallet.classicAddress], { env: lockEnv(stub.url) });
    assert.equal(r.status, 0, r.stderr);
    assert.match(r.stdout, /account eligible on TESTNET: live sequence 424242/);
    assert.match(r.stdout, /compare EVERY line with what Xaman shows/, 'pre-sign challenge summary is printed (HL-G2-A)');
    const pkg = JSON.parse(readFileSync(pkgPath, 'utf8'));
    assert.equal(pkg.recovery, 'unverified');
    assert.ok(stub.hits.some((h) => h.method === 'DELETE'), 'lock payload deleted after success');
  } finally { stub.close(); }
});

test('HL-08 e2e: a failed rehearsal leaves NO package behind', async () => {
  const wallet = xrpl.Wallet.generate('ed25519');
  const stub = await stubServer((req, body) => {
    const rpc = rpcHealthy(body);
    if (rpc) return rpc;
    if (req.method === 'POST') {
      const { saltHex } = JSON.parse(body);
      const tx = buildChallengeTx(wallet.classicAddress, Buffer.from(saltHex, 'hex'));
      const signed = wallet.sign(tx);
      stub.pending = { hex: signed.tx_blob, txid: signed.hash };
      return { json: { uuid: UUID, signUrl: `https://xumm.app/sign/${UUID}`, capability: 'cap' } };
    }
    if (req.method === 'GET') return { json: { meta: { signed: true, resolved: true }, response: stub.pending } };
    return { json: {} };
  });
  try {
    const d = dir();
    const inPath = join(d, 'note.txt');
    writeFileSync(inPath, 'rehearse me');
    const pkgPath = join(d, 'pkg.json');
    const r = await runCli(
      ['lock-xaman', '--in', inPath, '--out', pkgPath, '--account', wallet.classicAddress, '--rehearsal'],
      { env: { ...lockEnv(stub.url), HASHLOCK_UNLOCK_HASH: '00'.repeat(32) } }, // wrong on purpose
    );
    assert.notEqual(r.status, 0);
    assert.match(r.stderr, /rehearsal hash does NOT match/);
    assert.ok(!existsSync(pkgPath), 'no package file exists after a failed rehearsal');
  } finally { stub.close(); }
});

test('HL-G2-A e2e: an ineligible account is refused BEFORE any Xaman request', async () => {
  const stub = await stubServer((req, body) => {
    if (body.includes('account_info')) return { json: { result: { error: 'actNotFound' } } };
    return { json: { uuid: UUID, signUrl: `https://xumm.app/sign/${UUID}`, capability: 'cap' } };
  });
  try {
    const d = dir();
    const inPath = join(d, 'note.txt');
    writeFileSync(inPath, 'never locked');
    const wallet = xrpl.Wallet.generate('ed25519');
    const r = await runCli(
      ['lock-xaman', '--in', inPath, '--out', join(d, 'pkg.json'), '--account', wallet.classicAddress],
      { env: lockEnv(stub.url) },
    );
    assert.notEqual(r.status, 0);
    assert.match(r.stderr, /does not exist on TESTNET/);
    assert.equal(stub.hits.filter((h) => h.url === '/create').length, 0, 'no payload may be created for an ineligible account');
    assert.equal(stub.hits.length, 1, 'the only request made was the eligibility RPC');
  } finally { stub.close(); }
});

test('HL-G2-A.1 e2e: an ineligible account on UNLOCK is refused with zero payload creations', async () => {
  const stub = await stubServer((req, body) => {
    if (body.includes('account_info')) {
      let account = null;
      try { account = JSON.parse(body).params[0].account; } catch { /* strict CLI will reject */ }
      // Master key disabled since the lock — eligible then, ineligible now.
      return { json: { result: { status: 'success', validated: true, account_data: { Account: account, Sequence: 424242, Flags: 0x00100000 } } } };
    }
    return { json: { uuid: UUID, signUrl: `https://xumm.app/sign/${UUID}`, capability: 'cap' } };
  });
  try {
    const d = dir();
    const pkg = lockXaman(Buffer.from('locked while eligible'), {
      address: edFixture.address, network: 'TESTNET', saltBytes: Buffer.alloc(16, 0x11),
      txidHex: edFixture.txid, signingPubKey: edFixture.publicKey, recovery: 'unverified',
    });
    const pkgPath = join(d, 'pkg.json');
    writeFileSync(pkgPath, JSON.stringify(pkg, null, 2));
    const r = await runCli(['unlock-xaman', '--in', pkgPath, '--out', join(d, 'out.bin')], { env: lockEnv(stub.url) });
    assert.notEqual(r.status, 0);
    assert.match(r.stderr, /master key disabled — regular-key-only accounts are unsupported/);
    assert.equal(stub.hits.filter((h) => h.url === '/create').length, 0, 'no payload may be created for an ineligible unlock');
    assert.equal(stub.hits.length, 1, 'the only request made was the eligibility RPC');
  } finally { stub.close(); }
});

test('HL-G2-A.1 e2e: an ineligible account on DIRECT unlock never reaches the transport', async () => {
  // Direct transport (the user's own Xaman app credentials, no Worker):
  // the eligibility gate lives in the CLI, so an ineligible account dies
  // before createSignPayload — the only network call is the stubbed RPC.
  const stub = await stubServer((req, body) => {
    if (body.includes('account_info')) return { json: { result: { error: 'actNotFound' } } };
    return { json: {} };
  });
  try {
    const d = dir();
    const pkg = lockXaman(Buffer.from('direct unlock target'), {
      address: edFixture.address, network: 'TESTNET', saltBytes: Buffer.alloc(16, 0x11),
      txidHex: edFixture.txid, signingPubKey: edFixture.publicKey, recovery: 'unverified',
    });
    const pkgPath = join(d, 'pkg.json');
    writeFileSync(pkgPath, JSON.stringify(pkg, null, 2));
    const r = await runCli(['unlock-xaman', '--in', pkgPath, '--out', join(d, 'out.bin')], {
      env: { XAMAN_API_KEY: 'test-key', XAMAN_API_SECRET: 'test-secret', HASHLOCK_XRPL_RPC_URL: stub.url },
    });
    assert.notEqual(r.status, 0);
    assert.match(r.stderr, /does not exist on TESTNET/);
    assert.equal(stub.hits.length, 1, 'only the eligibility RPC was made — no payload creation on any transport');
  } finally { stub.close(); }
});

test('HL-G2-A.1 e2e: rehearsal re-checks eligibility FRESH — an account gone ineligible gets no second payload', async () => {
  const wallet = xrpl.Wallet.generate('ed25519');
  let rpcCalls = 0;
  const stub = await stubServer((req, body) => {
    if (body.includes('account_info')) {
      rpcCalls++;
      if (rpcCalls === 1) {
        return { json: { result: { status: 'success', validated: true, account_data: { Account: wallet.classicAddress, Sequence: 424242, Flags: 0 } } } };
      }
      // Second check (the rehearsal's): the master key has been disabled.
      return { json: { result: { status: 'success', validated: true, account_data: { Account: wallet.classicAddress, Sequence: 424242, Flags: 0x00100000 } } } };
    }
    if (req.method === 'POST') {
      const { saltHex } = JSON.parse(body);
      const tx = buildChallengeTx(wallet.classicAddress, Buffer.from(saltHex, 'hex'));
      const signed = wallet.sign(tx);
      stub.pending = { hex: signed.tx_blob, txid: signed.hash };
      return { json: { uuid: UUID, signUrl: `https://xumm.app/sign/${UUID}`, capability: 'cap' } };
    }
    if (req.method === 'GET') return { json: { meta: { signed: true, resolved: true }, response: stub.pending } };
    return { json: {} };
  });
  try {
    const d = dir();
    const inPath = join(d, 'note.txt');
    writeFileSync(inPath, 'rehearse with a fresh check');
    const pkgPath = join(d, 'pkg.json');
    const r = await runCli(
      ['lock-xaman', '--in', inPath, '--out', pkgPath, '--account', wallet.classicAddress, '--rehearsal'],
      { env: { ...lockEnv(stub.url), HASHLOCK_UNLOCK_HASH: '00'.repeat(32) } },
    );
    assert.notEqual(r.status, 0);
    assert.match(r.stderr, /master key disabled/);
    assert.equal(rpcCalls, 2, 'eligibility was checked twice: lock, then fresh for the rehearsal');
    assert.equal(stub.hits.filter((h) => h.url === '/create').length, 1, 'only the initial lock payload was created — no rehearsal payload');
    assert.ok(!existsSync(pkgPath), 'no package written when the rehearsal eligibility check fails');
  } finally { stub.close(); }
});

test('HL-G6-A e2e: when blob verification fails after signing, the payload is still deleted', async () => {
  const wallet = xrpl.Wallet.generate('ed25519');
  const stub = await stubServer((req, body) => {
    const rpc = rpcHealthy(body);
    if (rpc) return rpc;
    if (req.method === 'POST') return { json: { uuid: UUID, signUrl: `https://xumm.app/sign/${UUID}`, capability: 'cap' } };
    if (req.method === 'GET') {
      // A validly signed blob — of the WRONG challenge (different salt).
      // Verification must reject it, and cleanup must still run.
      const wrongTx = buildChallengeTx(wallet.classicAddress, Buffer.alloc(16, 0x99));
      const signed = wallet.sign(wrongTx);
      return { json: { meta: { signed: true, resolved: true }, response: { hex: signed.tx_blob, txid: signed.hash } } };
    }
    return { json: {} };
  });
  try {
    const d = dir();
    const inPath = join(d, 'note.txt');
    writeFileSync(inPath, 'verify me');
    const pkgPath = join(d, 'pkg.json');
    const r = await runCli(
      ['lock-xaman', '--in', inPath, '--out', pkgPath, '--account', wallet.classicAddress],
      { env: lockEnv(stub.url) },
    );
    assert.notEqual(r.status, 0);
    assert.match(r.stderr, /mutated the challenge/);
    assert.ok(stub.hits.some((h) => h.method === 'DELETE'), 'DELETE attempted even though validation failed');
    assert.ok(!existsSync(pkgPath), 'no package written for an unverified blob');
  } finally { stub.close(); }
});

test('HL-G7-B e2e: a hand-flipped recovery:"verified" still decrypts — and is never called proof', async () => {
  const stub = await stubServer((req, body) => {
    const rpc = rpcHealthy(body);
    if (rpc) return rpc;
    if (req.method === 'POST') return { json: { uuid: UUID, signUrl: `https://xumm.app/sign/${UUID}`, capability: 'cap' } };
    if (req.method === 'GET') return { json: { meta: { signed: true, resolved: true }, response: { hex: edFixture.blob, txid: edFixture.txid } } };
    return { json: {} };
  });
  try {
    const d = dir();
    const plain = Buffer.from('recovery semantics payload');
    const pkg = lockXaman(plain, {
      address: edFixture.address, network: 'TESTNET', saltBytes: Buffer.alloc(16, 0x11),
      txidHex: edFixture.txid, signingPubKey: edFixture.publicKey, recovery: 'unverified',
      challengeLls: LEGACY_CHALLENGE_LLS, // the fixture blob is pre-amendment (A1)
    });
    delete pkg.challengeLls; // pre-amendment packages carry no such field
    pkg.recovery = 'verified'; // hand-flipped by "an attacker": unauthenticated field
    const pkgPath = join(d, 'pkg.json');
    writeFileSync(pkgPath, JSON.stringify(pkg, null, 2));

    const info = await runCli(['info', '--in', pkgPath]);
    assert.equal(info.status, 0, info.stderr);
    assert.match(info.stdout, /recovery \(unauthenticated\): verified — not evidence of rehearsal/);

    const out = join(d, 'out.bin');
    const r = await runCli(['unlock-xaman', '--in', pkgPath, '--out', out], { env: lockEnv(stub.url) });
    assert.equal(r.status, 0, r.stderr);
    assert.deepEqual(readFileSync(out), plain, 'ciphertext authentication is unaffected by the flipped label');
    assert.match(r.stdout, /recovery \(unauthenticated\): verified — not evidence of rehearsal/);
  } finally { stub.close(); }
});

test('HL-G7-B e2e: a package with NO recovery field displays as unverified', async () => {
  const d = dir();
  const pkg = lockXaman(Buffer.from('x'), {
    address: edFixture.address, network: 'TESTNET', saltBytes: Buffer.alloc(16, 0x11),
    txidHex: edFixture.txid, signingPubKey: edFixture.publicKey,
  });
  assert.equal(pkg.recovery, undefined);
  const pkgPath = join(d, 'pkg.json');
  writeFileSync(pkgPath, JSON.stringify(pkg, null, 2));
  const info = await runCli(['info', '--in', pkgPath]);
  assert.equal(info.status, 0, info.stderr);
  assert.match(info.stdout, /recovery \(unauthenticated\): unverified — not evidence of rehearsal/);
});

test('HL-G4-A e2e: an oversized package file is refused from its stat, before being read', async () => {
  const d = dir();
  const big = join(d, 'big.json');
  writeFileSync(big, '{}');
  truncateSync(big, 512 * 1024 * 1024 + 1); // sparse: stat reports > cap without allocating
  const started = Date.now();
  const r = await runCli(['info', '--in', big]);
  assert.notEqual(r.status, 0);
  assert.match(r.stderr, /over the \d+-byte cap; refusing to read it into memory/);
  assert.ok(Date.now() - started < 10000, 'refusal came from the stat, not after a full read');
});

test('HL-08/HL-07 e2e: v1 CLI round-trip, overwrite gating, alias refusal, verbose digests', async () => {
  const d = dir();
  const walletPath = join(d, 'wallet.json');
  let r = await runCli(['gen', '--out', walletPath]);
  assert.equal(r.status, 0, r.stderr);
  assert.equal(statSync(walletPath).mode & 0o777, 0o600, 'wallet file is 0600');
  r = await runCli(['gen', '--out', walletPath]);
  assert.notEqual(r.status, 0, 'gen refuses to overwrite an existing wallet');

  const inPath = join(d, 'plain.txt');
  writeFileSync(inPath, 'v1 cli round trip');
  const pkgPath = join(d, 'pkg.json');
  r = await runCli(['lock', '--in', inPath, '--out', inPath, '--self', '--seed-file', walletPath]);
  assert.notEqual(r.status, 0, 'input == output is refused');
  r = await runCli(['lock', '--in', inPath, '--out', pkgPath, '--self', '--seed-file', walletPath]);
  assert.equal(r.status, 0, r.stderr);

  const outPath = join(d, 'out.txt');
  r = await runCli(['unlock', '--in', pkgPath, '--out', outPath, '--seed-file', walletPath]);
  assert.equal(r.status, 0, r.stderr);
  assert.equal(readFileSync(outPath, 'utf8'), 'v1 cli round trip');
  assert.equal(statSync(outPath).mode & 0o777, 0o600);
  assert.ok(!r.stdout.includes('sha256'), 'no plaintext digest by default');

  r = await runCli(['unlock', '--in', pkgPath, '--out', outPath, '--seed-file', walletPath]);
  assert.notEqual(r.status, 0, 'overwrite without --force is refused');
  assert.match(r.stderr, /--force/);
  r = await runCli(['unlock', '--in', pkgPath, '--out', outPath, '--seed-file', walletPath, '--force', '--verbose']);
  assert.equal(r.status, 0, r.stderr);
  assert.ok(r.stdout.includes('sha256'), '--verbose prints the digest');
});
