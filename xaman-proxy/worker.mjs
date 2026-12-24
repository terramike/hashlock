// HashLock v2 — user-hosted Xaman payload proxy (spec §7, hardened per
// SOL audit 2026-12-24, HL-05).
//
// Deploy this to YOUR OWN Cloudflare account. It holds YOUR Xaman app
// key/secret as Worker secrets. Earlier versions of this proxy forwarded
// arbitrary transaction JSON from the caller; this one does not. The
// Worker BUILDS the one permitted HashLock challenge itself and enforces
// policy at its own boundary:
//
//   POST /create          body { account, saltHex, network? } — the Worker
//                         constructs the pinned challenge (§ below), always
//                         submit:false, expire 15 min, force_network from
//                         the validated network. MAINNET is refused unless
//                         the ALLOW_MAINNET Worker secret is exactly "1".
//   GET  /result/<uuid>   requires the per-payload capability token
//   DELETE /result/<uuid> requires the per-payload capability token
//
// The capability is HMAC-SHA256(uuid) under the WORKER_SECRET Worker
// secret, returned once at create time. Holding the agent token alone no
// longer authorizes reading or deleting arbitrary payloads.
//
// The challenge the Worker builds (must byte-match src/lib-v2.mjs):
//   AccountSet, Sequence 0, Fee "12", LastLedgerSequence 100000000, one
//   Memo { MemoType: hex("SigLock") [frozen wire constant],
//          MemoData: hex("HASHLOCK-SELF-V2:" + saltHex) }.
//   No Flags field (Xaman rejects it on AccountSet, error 622).
//
// Secrets (set as Worker secrets, never in code):
//   XAMAN_API_KEY, XAMAN_API_SECRET — your Xaman developer app pair
//   TEST_TOKEN                       — agent gate token (X-Test-Token)
//   WORKER_SECRET                    — HMAC key for capability tokens
//   ALLOW_MAINNET                    — optional; "1" permits MAINNET
// Agent-side config: HASHLOCK_XAMAN_PROXY_URL=<this Worker's URL>,
//                    HASHLOCK_XAMAN_PROXY_TOKEN=<TEST_TOKEN value>
// See README.md in this folder for deploy steps.

const XAMAN = 'https://xaman.app/api/v1/platform/payload';
const DOMAIN = 'HASHLOCK-SELF-V2:';
const MAX_BODY_BYTES = 2048;
const EXPIRE_MINUTES = 15;

const te = new TextEncoder();
const hexOf = (s) => [...te.encode(s)].map((b) => b.toString(16).padStart(2, '0')).join('').toUpperCase();

export function buildChallenge(account, saltHex) {
  return {
    TransactionType: 'AccountSet',
    Account: account,
    Sequence: 0,
    Fee: '12',
    LastLedgerSequence: 100000000,
    Memos: [{
      Memo: {
        MemoType: hexOf('SigLock'), // frozen wire constant — see src/lib-v2.mjs
        MemoData: hexOf(DOMAIN + saltHex),
      },
    }],
  };
}

async function capabilityFor(env, uuid) {
  const key = await crypto.subtle.importKey(
    'raw', te.encode(env.WORKER_SECRET), { name: 'HMAC', hash: 'SHA-256' }, false, ['sign'],
  );
  const sig = await crypto.subtle.sign('HMAC', key, te.encode(uuid));
  return [...new Uint8Array(sig)].map((b) => b.toString(16).padStart(2, '0')).join('');
}

function timingSafeEqual(a, b) {
  if (typeof a !== 'string' || typeof b !== 'string' || a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return diff === 0;
}

const ACCOUNT_RE = /^r[1-9A-HJ-NP-Za-km-z]{24,34}$/;
const SALT_RE = /^[0-9a-f]{32}$/;
const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

export default {
  async fetch(request, env) {
    if (!env.TEST_TOKEN || request.headers.get('X-Test-Token') !== env.TEST_TOKEN) {
      return json({ error: 'unauthorized' }, 401);
    }
    if (!env.XAMAN_API_KEY || !env.XAMAN_API_SECRET || !env.WORKER_SECRET) {
      return json({ error: 'worker is missing required secrets (XAMAN_API_KEY / XAMAN_API_SECRET / WORKER_SECRET)' }, 500);
    }
    const url = new URL(request.url);
    const headers = {
      'X-API-Key': env.XAMAN_API_KEY,
      'X-API-Secret': env.XAMAN_API_SECRET,
      'Content-Type': 'application/json',
    };

    if (request.method === 'POST' && url.pathname === '/create') {
      const raw = await request.text();
      if (raw.length > MAX_BODY_BYTES) return json({ error: 'request body too large' }, 413);
      let body;
      try { body = JSON.parse(raw); } catch { return json({ error: 'body must be JSON' }, 400); }
      if (!body || typeof body !== 'object' || Array.isArray(body)) return json({ error: 'body must be an object' }, 400);
      const keys = Object.keys(body).sort();
      const permitted = ['account', 'saltHex', 'network'];
      if (keys.some((k) => !permitted.includes(k))) {
        return json({ error: 'only { account, saltHex, network } are accepted — this proxy builds the transaction itself' }, 400);
      }
      if (!ACCOUNT_RE.test(body.account || '')) return json({ error: 'account is not a valid rAddress shape' }, 400);
      if (!SALT_RE.test(body.saltHex || '')) return json({ error: 'saltHex must be 32 lowercase hex chars (16 bytes)' }, 400);
      const network = body.network === undefined ? 'TESTNET' : body.network;
      if (network !== 'TESTNET' && network !== 'MAINNET') return json({ error: 'network must be TESTNET or MAINNET' }, 400);
      if (network === 'MAINNET' && env.ALLOW_MAINNET !== '1') {
        return json({ error: 'MAINNET is not enabled on this proxy (ALLOW_MAINNET secret is not "1")' }, 403);
      }
      const upstream = await fetch(XAMAN, {
        method: 'POST', headers,
        body: JSON.stringify({
          txjson: buildChallenge(body.account, body.saltHex),
          options: { submit: false, expire: EXPIRE_MINUTES, force_network: network, multisign: false },
        }),
      });
      const j = await upstream.json().catch(() => ({}));
      if (!upstream.ok || !j.uuid) return json({ error: 'xaman upstream request failed' }, upstream.ok ? 502 : upstream.status);
      return json({ uuid: j.uuid, signUrl: j.next?.always || null, capability: await capabilityFor(env, j.uuid) });
    }

    const m = url.pathname.match(/^\/result\/([0-9a-f-]{36})$/i);
    if ((request.method === 'GET' || request.method === 'DELETE') && m && UUID_RE.test(m[1])) {
      const expected = await capabilityFor(env, m[1]);
      if (!timingSafeEqual(request.headers.get('X-Capability') || '', expected)) {
        return json({ error: 'missing or invalid capability for this payload' }, 403);
      }
      const r = await fetch(`${XAMAN}/${m[1]}`, { method: request.method, headers });
      const j = await r.json().catch(() => ({}));
      if (!r.ok) return json({ error: 'xaman upstream request failed' }, r.status);
      return json(j, r.status);
    }
    return json({ error: 'not found' }, 404);
  },
};

const json = (obj, status = 200) =>
  new Response(JSON.stringify(obj), { status, headers: { 'Content-Type': 'application/json' } });
