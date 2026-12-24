// CLI end-to-end tests (child processes, loopback stub transport only —
// no live network). Covers the cross-module orderings the unit tests
// cannot: HL-06 validation BEFORE transport, HL-07 payload cleanup on
// success and failure paths, HL-08 overwrite gating / alias refusal /
// rehearsal-before-write / recovery labelling, HL-07 verbose-only digests.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { createServer } from 'node:http';
import { mkdtempSync, readFileSync, writeFileSync, statSync, existsSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import xrpl from 'xrpl';
import { buildChallengeTx, lockXaman } from '../src/lib-v2.mjs';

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
  const stub = await stubServer((req) => {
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
    });
    const pkgPath = join(d, 'pkg.json');
    writeFileSync(pkgPath, JSON.stringify(pkg, null, 2));
    const out = join(d, 'out.bin');
    const r = await runCli(['unlock-xaman', '--in', pkgPath, '--out', out], { env: proxyEnv(stub.url) });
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
    const r = await runCli(['lock-xaman', '--in', inPath, '--out', pkgPath, '--account', wallet.classicAddress], { env: proxyEnv(stub.url) });
    assert.equal(r.status, 0, r.stderr);
    const pkg = JSON.parse(readFileSync(pkgPath, 'utf8'));
    assert.equal(pkg.recovery, 'unverified');
    assert.ok(stub.hits.some((h) => h.method === 'DELETE'), 'lock payload deleted after success');
  } finally { stub.close(); }
});

test('HL-08 e2e: a failed rehearsal leaves NO package behind', async () => {
  const wallet = xrpl.Wallet.generate('ed25519');
  const stub = await stubServer((req, body) => {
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
      { env: { ...proxyEnv(stub.url), HASHLOCK_UNLOCK_HASH: '00'.repeat(32) } }, // wrong on purpose
    );
    assert.notEqual(r.status, 0);
    assert.match(r.stderr, /rehearsal hash does NOT match/);
    assert.ok(!existsSync(pkgPath), 'no package file exists after a failed rehearsal');
  } finally { stub.close(); }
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
