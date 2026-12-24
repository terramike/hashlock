// HashLock v2 — user-hosted Xaman payload proxy (spec §7, hardened per
// SOL audit 2026-12-24, HL-05, and re-review HL-G2-A / HL-G5-C).
//
// Deploy this to YOUR OWN Cloudflare account. It holds YOUR Xaman app
// key/secret as Worker secrets. Earlier versions of this proxy forwarded
// arbitrary transaction JSON from the caller; this one does not. The
// Worker BUILDS the one permitted HashLock challenge itself and enforces
// policy at its own boundary:
//
//   POST /create          body { account, saltHex, network? } — the Worker
//                         first establishes the account's live eligibility
//                         (exists, live Sequence > 0, master key not
//                         disabled — HL-G2-A), then constructs the pinned
//                         challenge (§ below), always submit:false,
//                         expire 15 min, force_network from the validated
//                         network. MAINNET is refused unless the
//                         ALLOW_MAINNET Worker secret is exactly "1".
//   GET  /result/<uuid>   requires the per-payload capability token
//   DELETE /result/<uuid> requires the per-payload capability token
//
// The capability is HMAC-SHA256(uuid) under the WORKER_SECRET Worker
// secret, returned once at create time. Holding the agent token alone no
// longer authorizes reading or deleting arbitrary payloads.
//
// Boundary hygiene (HL-G5-C): request bodies are size-capped DURING the
// read (Content-Length precheck + streaming count) and rejected before
// any parsing; body fields are type-checked as strings before any
// pattern is applied (no regex coercion of non-strings); every upstream
// request refuses redirects and runs under an abortable deadline that
// covers the response body; responses carrying payload material are
// served Cache-Control: no-store.
//
// The challenge the Worker builds (must byte-match src/lib-v2.mjs):
//   AccountSet, Sequence 0, Fee "12", LastLedgerSequence 4294967295
//   (amendment A1; the client may pin the legacy 100000000 when an
//   unlock targets a pre-amendment package), one
//   Memo { MemoType: hex("SigLock") [frozen wire constant],
//          MemoData: hex("HASHLOCK-SELF-V2:" + saltHex) }.
//   No Flags field (Xaman rejects it on AccountSet, error 622).
//
// Secrets (set as Worker secrets, never in code):
//   XAMAN_API_KEY, XAMAN_API_SECRET — your Xaman developer app pair
//   TEST_TOKEN                       — agent gate token (X-Test-Token)
//   WORKER_SECRET                    — HMAC key for capability tokens
//   ALLOW_MAINNET                    — optional; "1" permits MAINNET
//   XRPL_RPC_URL                     — optional eligibility-RPC override
// Agent-side config: HASHLOCK_XAMAN_PROXY_URL=<this Worker's URL>,
//                    HASHLOCK_XAMAN_PROXY_TOKEN=<TEST_TOKEN value>
// See README.md in this folder for deploy steps.

const XAMAN = 'https://xaman.app/api/v1/platform/payload';
const DOMAIN = 'HASHLOCK-SELF-V2:';
const MAX_BODY_BYTES = 2048;
const EXPIRE_MINUTES = 15;
const UPSTREAM_TIMEOUT_MS = 15000;
// Eligibility RPC per network (HL-G2-A) — must match src/account-check.mjs.
const RPC_BASES = {
  TESTNET: 'https://s.altnet.rippletest.net:51234',
  MAINNET: 'https://s1.ripple.com:51234',
};
const LSF_DISABLE_MASTER = 0x00100000; // AccountRoot flag lsfDisableMasterKey

const te = new TextEncoder();
const hexOf = (s) => [...te.encode(s)].map((b) => b.toString(16).padStart(2, '0')).join('').toUpperCase();

// Keep in sync with src/lib-v2.mjs (CHALLENGE_LLS / LEGACY_CHALLENGE_LLS,
// amendment A1): new challenges use the uint32 maximum; the client pins
// the legacy value explicitly when an unlock targets a pre-amendment
// package.
const CHALLENGE_LLS = 4294967295;

export function buildChallenge(account, saltHex, lls = CHALLENGE_LLS) {
  return {
    TransactionType: 'AccountSet',
    Account: account,
    Sequence: 0,
    Fee: '12',
    LastLedgerSequence: lls,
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

/**
 * Read a request body with the byte cap enforced DURING the read
 * (HL-G5-C): a declared Content-Length over the cap is refused up front,
 * and a streamed body is refused the moment it crosses the cap — the
 * oversize body is never fully resident and never reaches JSON.parse.
 * Returns { text } or { tooLarge: true }.
 */
async function readBodyCapped(request, maxBytes) {
  const declared = Number(request.headers.get('content-length'));
  if (Number.isFinite(declared) && declared > maxBytes) return { tooLarge: true };
  if (!request.body || typeof request.body.getReader !== 'function') {
    const text = await request.text();
    return te.encode(text).byteLength > maxBytes ? { tooLarge: true } : { text };
  }
  const reader = request.body.getReader();
  const chunks = [];
  let total = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    total += value.byteLength;
    if (total > maxBytes) {
      try { await reader.cancel(); } catch { /* already closed */ }
      return { tooLarge: true };
    }
    chunks.push(value);
  }
  const buf = new Uint8Array(total);
  let off = 0;
  for (const c of chunks) { buf.set(c, off); off += c.byteLength; }
  return { text: new TextDecoder().decode(buf) };
}

/**
 * One upstream JSON call (HL-G5-C): redirects refused, and the abortable
 * deadline stays armed until the response BODY has been fully read.
 * Returns { ok, status, json } — json is {} when the body is not JSON.
 *
 * Q6-F1 (option B, SOL ruling 2026-12-24): redirects are refused with
 * redirect:'manual' + an explicit 300–399 rejection. The previous
 * redirect:'error' throws synchronously in Cloudflare Workers unless
 * the fetch_redirect_error compatibility flag is set (default only for
 * compatibility dates >= 2026-12-22) — a by-the-README deploy failed
 * every upstream call. 'manual' is valid on every compatibility date,
 * returns the 3xx response without contacting the redirect target, and
 * the status check below rejects it before its body is read.
 */
async function upstreamJson(url, init, timeoutMs = UPSTREAM_TIMEOUT_MS) {
  const ac = new AbortController();
  const timer = setTimeout(() => ac.abort(), timeoutMs);
  try {
    const r = await fetch(url, { ...init, redirect: 'manual', signal: ac.signal });
    if (r.status >= 300 && r.status < 400) {
      try { await r.body?.cancel(); } catch { /* body already closed */ }
      throw new Error('upstream redirect refused');
    }
    const text = await r.text();
    let j = {};
    try { j = JSON.parse(text); } catch { /* non-JSON upstream body */ }
    return { ok: r.ok, status: r.status, json: j };
  } catch (e) {
    if (e?.message === 'upstream redirect refused') throw e;
    if (e?.name === 'AbortError') throw new Error(`upstream request timed out after ${timeoutMs} ms`);
    throw new Error('upstream request failed');
  } finally { clearTimeout(timer); }
}

/**
 * HL-G2-A server-side eligibility, tightened by HL-G2-A.1 — semantically
 * identical to src/account-check.mjs: the RPC evidence is validated
 * strictly (HTTP success, result status "success", VALIDATED ledger,
 * exact account identity, PRESENT well-typed Sequence and Flags — a
 * missing field is never defaulted into a passing value). Returns null
 * when eligible, or a user-facing reason string when the account is
 * known-ineligible. Throws when the evidence is incomplete or
 * inconsistent (unknown state is not eligibility; the route fails
 * closed with 502).
 */
async function eligibilityRefusal(env, account, network) {
  const base = env.XRPL_RPC_URL || RPC_BASES[network];
  const { ok, status, json: res } = await upstreamJson(base, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ method: 'account_info', params: [{ account, ledger_index: 'validated' }] }),
  });
  if (!ok) throw new Error(`eligibility check failed: the ${network} RPC returned status ${status}`);
  const result = res?.result;
  if (!result || typeof result !== 'object') throw new Error('eligibility check failed: malformed RPC response');
  if (result.error === 'actNotFound') {
    return `account ${account} does not exist on ${network} (not funded/activated) — HashLock v2 requires an existing account`;
  }
  if (result.status !== 'success') {
    throw new Error(`eligibility check failed: the RPC result status is ${typeof result.status === 'string' ? JSON.stringify(result.status) : 'missing'} — only a successful result is evidence`);
  }
  if (result.validated !== true) {
    throw new Error('eligibility check failed: the RPC result is not from a validated ledger');
  }
  const data = result.account_data;
  if (!data || typeof data !== 'object') {
    throw new Error('eligibility check failed: the RPC result carries no account_data');
  }
  if (typeof data.Account !== 'string' || data.Account !== account) {
    throw new Error('eligibility check failed: the RPC answered for a different account (or none) — the account identity is required evidence');
  }
  if (!Number.isInteger(data.Sequence)) {
    throw new Error('eligibility check failed: the RPC result carries a missing or invalid Sequence — the live sequence is required evidence');
  }
  if (!Number.isInteger(data.Flags)) {
    throw new Error('eligibility check failed: the RPC result carries missing or invalid Flags — an unknown master-key state is not an enabled master key');
  }
  if (data.Sequence <= 0) {
    return `account ${account} has live sequence ${data.Sequence} on ${network} — HashLock v2 requires a live sequence > 0, so the pinned Sequence-0 challenge is unsubmittable against it`;
  }
  if ((data.Flags & LSF_DISABLE_MASTER) !== 0) {
    return `account ${account} has its master key disabled — regular-key-only accounts are unsupported: the HashLock file key is bound to the master key's signature`;
  }
  return null;
}

// CORS: the browser lock page (lock.html, hosted on GitHub Pages) calls
// this Worker cross-origin. CORS is NOT the security boundary here — the
// X-Test-Token gate and the per-payload HMAC capabilities are — so the
// origin wildcard is safe: it lets the public page be hosted anywhere
// while every actual operation still requires the token. Preflight
// (OPTIONS) requests carry no token by design and are answered before
// the gate.
const CORS_HEADERS = {
  'Access-Control-Allow-Origin': '*',
  'Access-Control-Allow-Methods': 'POST, GET, DELETE, OPTIONS',
  'Access-Control-Allow-Headers': 'Content-Type, X-Test-Token, X-Capability',
  'Access-Control-Max-Age': '86400',
};

/**
 * The account's signing public key, read from its most recent validated
 * transaction. Exists for the browser lock page: browsers cannot call
 * the public RPC directly (its preflight fails CORS), so the page asks
 * the proxy — the one server it already talks to. The value is public
 * ledger data; the browser uses it only for the package's
 * key-change-warning field. Throws on incomplete evidence, like the
 * eligibility check.
 */
async function signingPubKeyFor(env, account, network) {
  const base = env.XRPL_RPC_URL || RPC_BASES[network];
  const { ok, status, json: res } = await upstreamJson(base, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ method: 'account_tx', params: [{ account, limit: 1, ledger_index: 'validated' }] }),
  });
  if (!ok) throw new Error(`pubkey lookup failed: the ${network} RPC returned status ${status}`);
  const tx = res?.result?.transactions?.[0]?.tx;
  const pub = tx?.SigningPubKey;
  if (typeof pub !== 'string' || !/^(ED[0-9A-F]{64}|0[23][0-9A-F]{64})$/i.test(pub)) {
    throw new Error(`no signed transaction found for ${account} on ${network} — the account cannot have signed a HashLock challenge`);
  }
  return pub.toUpperCase();
}

export default {
  async fetch(request, env) {
    if (request.method === 'OPTIONS') {
      return new Response(null, { status: 204, headers: CORS_HEADERS });
    }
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
      const bodyRead = await readBodyCapped(request, MAX_BODY_BYTES);
      if (bodyRead.tooLarge) return json({ error: 'request body too large' }, 413);
      let body;
      try { body = JSON.parse(bodyRead.text); } catch { return json({ error: 'body must be JSON' }, 400); }
      if (!body || typeof body !== 'object' || Array.isArray(body)) return json({ error: 'body must be an object' }, 400);
      const keys = Object.keys(body).sort();
      const permitted = ['account', 'saltHex', 'network', 'lls'];
      if (keys.some((k) => !permitted.includes(k))) {
        return json({ error: 'only { account, saltHex, network, lls } are accepted — this proxy builds the transaction itself' }, 400);
      }
      // HL-G5-C: explicit string type checks BEFORE any pattern is
      // applied — a regex test on a non-string would silently coerce it.
      if (typeof body.account !== 'string' || !ACCOUNT_RE.test(body.account)) {
        return json({ error: 'account is not a valid rAddress shape' }, 400);
      }
      if (body.lls !== undefined && (!Number.isSafeInteger(body.lls) || body.lls < 1 || body.lls > 4294967295)) {
        return json({ error: 'lls must be an integer in 1..4294967295' }, 400);
      }
      if (typeof body.saltHex !== 'string' || !SALT_RE.test(body.saltHex)) {
        return json({ error: 'saltHex must be 32 lowercase hex chars (16 bytes)' }, 400);
      }
      if (body.network !== undefined && typeof body.network !== 'string') {
        return json({ error: 'network must be TESTNET or MAINNET' }, 400);
      }
      const network = body.network === undefined ? 'TESTNET' : body.network;
      if (network !== 'TESTNET' && network !== 'MAINNET') return json({ error: 'network must be TESTNET or MAINNET' }, 400);
      if (network === 'MAINNET' && env.ALLOW_MAINNET !== '1') {
        return json({ error: 'MAINNET is not enabled on this proxy (ALLOW_MAINNET secret is not "1")' }, 403);
      }
      // HL-G2-A: eligibility is established server-side, before any
      // payload is created upstream.
      let refusal;
      try { refusal = await eligibilityRefusal(env, body.account, network); }
      catch (e) { return json({ error: e.message }, 502); }
      if (refusal) return json({ error: refusal }, 400);

      const upstream = await upstreamJson(XAMAN, {
        method: 'POST', headers,
        body: JSON.stringify({
          txjson: buildChallenge(body.account, body.saltHex, body.lls),
          options: { submit: false, expire: EXPIRE_MINUTES, force_network: network, multisign: false },
        }),
      }).catch((e) => ({ ok: false, status: 502, json: {}, error: e.message }));
      if (upstream.error) return json({ error: upstream.error }, 502);
      const j = upstream.json;
      if (!upstream.ok || !j.uuid) return json({ error: 'xaman upstream request failed' }, upstream.ok ? 502 : upstream.status);
      return json(
        { uuid: j.uuid, signUrl: j.next?.always || null, capability: await capabilityFor(env, j.uuid) },
        200, { noStore: true },
      );
    }

    if (request.method === 'POST' && url.pathname === '/pubkey') {
      const bodyRead = await readBodyCapped(request, MAX_BODY_BYTES);
      if (bodyRead.tooLarge) return json({ error: 'request body too large' }, 413);
      let body;
      try { body = JSON.parse(bodyRead.text); } catch { return json({ error: 'body must be JSON' }, 400); }
      if (!body || typeof body !== 'object' || Array.isArray(body)) return json({ error: 'body must be an object' }, 400);
      const keys = Object.keys(body).sort();
      if (keys.some((k) => !['account', 'network'].includes(k))) {
        return json({ error: 'only { account, network } are accepted' }, 400);
      }
      if (typeof body.account !== 'string' || !ACCOUNT_RE.test(body.account)) {
        return json({ error: 'account is not a valid rAddress shape' }, 400);
      }
      if (body.network !== 'TESTNET' && body.network !== 'MAINNET') {
        return json({ error: 'network must be TESTNET or MAINNET' }, 400);
      }
      try {
        return json({ signingPubKey: await signingPubKeyFor(env, body.account, body.network) }, 200, { noStore: true });
      } catch (e) { return json({ error: e.message }, 502); }
    }

    const m = url.pathname.match(/^\/result\/([0-9a-f-]{36})$/i);
    if ((request.method === 'GET' || request.method === 'DELETE') && m && UUID_RE.test(m[1])) {
      const presented = request.headers.get('X-Capability');
      if (typeof presented !== 'string') {
        return json({ error: 'missing or invalid capability for this payload' }, 403);
      }
      const expected = await capabilityFor(env, m[1]);
      if (!timingSafeEqual(presented, expected)) {
        return json({ error: 'missing or invalid capability for this payload' }, 403);
      }
      const r = await upstreamJson(`${XAMAN}/${m[1]}`, { method: request.method, headers })
        .catch((e) => ({ ok: false, status: 502, json: {}, error: e.message }));
      if (r.error) return json({ error: r.error }, 502);
      if (!r.ok) return json({ error: 'xaman upstream request failed' }, r.status);
      // Carries payload material (incl. the signed blob): never cache.
      return json(r.json, r.status, { noStore: true });
    }
    return json({ error: 'not found' }, 404);
  },
};

const json = (obj, status = 200, { noStore = false } = {}) => new Response(JSON.stringify(obj), {
  status,
  headers: {
    'Content-Type': 'application/json',
    'Access-Control-Allow-Origin': '*',
    ...(noStore ? { 'Cache-Control': 'no-store' } : {}),
  },
});
