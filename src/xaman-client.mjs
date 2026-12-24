// Xaman payload client — spec §7, hardened per SOL audit 2026-12-24
// (HL-05 client side, HL-07 error hygiene). Two transports:
//
//  direct : POST https://xaman.app/api/v1/platform/payload with the user's
//           own XAMAN_API_KEY / XAMAN_API_SECRET (headers X-API-Key /
//           X-API-Secret). Use when the agent's network can reach xaman.app.
//  proxy  : a user-hosted Worker (xaman-proxy/worker.mjs) holding the
//           user's Xaman secrets. The proxy BUILDS the permitted challenge
//           itself from { account, saltHex, network } — this client never
//           sends it a transaction. Create returns a per-payload capability
//           token that GET/DELETE of that payload must present.
//
// Hardening, all transports:
//   - proxy origin must be https: (http: allowed only for loopback dev)
//   - redirects are refused (redirect: 'error') — a payload flow must never
//     be silently re-pointed at another origin
//   - every request has an abortable deadline (default 30 s)
//   - response bodies are size-bounded before parsing
//   - errors carry a status code only — upstream response bodies are never
//     echoed (they can contain payload data and, indirectly, key material)
//   - the signing URL is accepted only on a canonical Xaman origin
//
// Credentials are read from env only, never logged, never written anywhere.

const DIRECT_BASE = 'https://xaman.app/api/v1/platform/payload';
const DEFAULT_TIMEOUT_MS = 30_000;
const MAX_RESPONSE_BYTES = 1024 * 1024;
const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const SIGN_HOSTS = ['xumm.app', 'xaman.app'];

export function transportFromEnv(env = process.env) {
  if (env.HASHLOCK_XAMAN_PROXY_URL && env.HASHLOCK_XAMAN_PROXY_TOKEN) {
    assertProxyOrigin(env.HASHLOCK_XAMAN_PROXY_URL);
    return { kind: 'proxy', base: env.HASHLOCK_XAMAN_PROXY_URL.replace(/\/$/, ''), token: env.HASHLOCK_XAMAN_PROXY_TOKEN };
  }
  if (env.XAMAN_API_KEY && env.XAMAN_API_SECRET) {
    return { kind: 'direct', key: env.XAMAN_API_KEY, secret: env.XAMAN_API_SECRET };
  }
  throw new Error(
    'no Xaman transport configured: set XAMAN_API_KEY + XAMAN_API_SECRET (direct) ' +
    'or HASHLOCK_XAMAN_PROXY_URL + HASHLOCK_XAMAN_PROXY_TOKEN (user-hosted proxy) — see docs/v2-spec.md §7'
  );
}

export function assertProxyOrigin(rawUrl) {
  let u;
  try { u = new URL(rawUrl); } catch { throw new Error('proxy URL is not a valid URL'); }
  const loopback = ['127.0.0.1', 'localhost', '::1'].includes(u.hostname);
  if (u.protocol === 'https:') return u;
  if (u.protocol === 'http:' && loopback) return u; // local dev / tests only
  throw new Error('proxy origin must be https: (http: is allowed only for loopback)');
}

function assertSignUrl(signUrl, uuid) {
  // HL-G5-B: the signing destination is BOUND to the payload. The only
  // acceptable URLs are the canonical ones for THIS uuid on a canonical
  // Xaman host — a URL on the right host pointing at a DIFFERENT payload
  // is a substitution, and is refused like any other forgery.
  const canonical = SIGN_HOSTS.map((h) => `https://${h}/sign/${uuid}`);
  if (!signUrl) return canonical[0];
  if (typeof signUrl !== 'string') throw new Error('payload response carried an invalid signing URL');
  let u;
  try { u = new URL(signUrl); } catch { throw new Error('payload response carried an invalid signing URL'); }
  const pathUuid = u.pathname.startsWith('/sign/') ? u.pathname.slice('/sign/'.length) : '';
  const ok = u.protocol === 'https:' && SIGN_HOSTS.includes(u.hostname)
    && u.pathname === `/sign/${uuid}` && pathUuid.toLowerCase() === String(uuid).toLowerCase()
    && !u.search && !u.hash;
  if (!ok) {
    throw new Error('payload response carried a signing URL that is not the canonical signing URL for this payload — refusing to present it');
  }
  return signUrl;
}

async function readBoundedJson(r) {
  if (!r.body || typeof r.body.getReader !== 'function') {
    const t = await r.text();
    if (t.length > MAX_RESPONSE_BYTES) throw new Error('transport response exceeded the size bound');
    try { return JSON.parse(t); } catch { return {}; }
  }
  const reader = r.body.getReader();
  const chunks = [];
  let total = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    total += value.byteLength;
    if (total > MAX_RESPONSE_BYTES) { try { await reader.cancel(); } catch { /* ignore */ } throw new Error('transport response exceeded the size bound'); }
    chunks.push(Buffer.from(value));
  }
  const text = Buffer.concat(chunks).toString('utf8');
  try { return JSON.parse(text); } catch { return {}; }
}

async function call(transport, method, path, { body, capability, timeoutMs = DEFAULT_TIMEOUT_MS } = {}) {
  let url, headers;
  if (transport.kind === 'proxy') {
    assertProxyOrigin(transport.base);
    url = transport.base + path;
    headers = { 'X-Test-Token': transport.token, 'Content-Type': 'application/json' };
    if (capability) headers['X-Capability'] = capability;
  } else {
    url = DIRECT_BASE + path;
    headers = { 'X-API-Key': transport.key, 'X-API-Secret': transport.secret, 'Content-Type': 'application/json' };
  }
  const ac = new AbortController();
  const timer = setTimeout(() => ac.abort(), timeoutMs);
  try {
    let r;
    try {
      r = await fetch(url, {
        method, headers, redirect: 'error', signal: ac.signal,
        body: body ? JSON.stringify(body) : undefined,
      });
    } catch (e) {
      if (e?.name === 'AbortError') throw new Error(`Xaman transport request timed out after ${timeoutMs} ms`);
      throw new Error('Xaman transport request failed (network error)');
    }
    // HL-G5-A: the deadline stays armed until the response BODY has been
    // fully read and size-checked — a response whose headers arrive
    // instantly but whose body stalls must still hit the deadline.
    let j;
    try {
      j = await readBoundedJson(r);
    } catch (e) {
      if (e?.name === 'AbortError' || ac.signal.aborted) {
        throw new Error(`Xaman transport request timed out after ${timeoutMs} ms`);
      }
      if (/size bound/.test(e.message)) throw e;
      j = {}; // unparseable body: same treatment as before, callers validate shape
    }
    if (!r.ok) throw new Error(`Xaman transport request failed (status ${r.status})`);
    return j;
  } finally { clearTimeout(timer); }
}

/**
 * Create a sign-only payload. For the proxy transport the caller passes
 * `challenge: { account, saltHex }` — the Worker builds the transaction;
 * the client never sends txjson to the proxy. Returns
 * { uuid, signUrl, capability } (capability is proxy-only).
 */
export async function createSignPayload(transport, txjson, { network = 'TESTNET', expireMinutes = 15, challenge = null, timeoutMs } = {}) {
  let j;
  if (transport.kind === 'proxy') {
    if (!challenge?.account || !challenge?.saltHex) {
      throw new Error('proxy transport requires challenge { account, saltHex } — the Worker builds the transaction');
    }
    j = await call(transport, 'POST', '/create', {
      body: { account: challenge.account, saltHex: challenge.saltHex, network },
      ...(timeoutMs ? { timeoutMs } : {}),
    });
  } else {
    j = await call(transport, 'POST', '', {
      body: { txjson, options: { submit: false, expire: expireMinutes, force_network: network, multisign: false } },
      ...(timeoutMs ? { timeoutMs } : {}),
    });
  }
  if (!j.uuid || !UUID_RE.test(j.uuid)) throw new Error('payload create returned no valid uuid');
  let signUrl;
  try {
    signUrl = assertSignUrl(j.next?.always || j.signUrl, j.uuid);
  } catch (e) {
    // HL-G6-A: the payload EXISTS upstream even though its response
    // failed validation. A UUID (+ capability, when issued) is already
    // in hand, so cleanup is attempted before the error propagates —
    // a refused response must not leave a live sign request behind.
    await deletePayload(transport, j.uuid, { capability: j.capability || null }).catch(() => {});
    throw e;
  }
  return { uuid: j.uuid, signUrl, capability: j.capability || null };
}

/** One payload read. Returns the raw payload JSON (meta + response). */
export async function getPayload(transport, uuid, { capability = null } = {}) {
  if (!UUID_RE.test(uuid)) throw new Error('invalid payload uuid');
  return call(transport, 'GET', transport.kind === 'proxy' ? `/result/${uuid}` : `/${uuid}`, { capability });
}

/**
 * Cancel/delete a payload. Used to clear a spent request out of the user's
 * Xaman Events once the flow has what it needs. Best-effort: callers should
 * not fail the operation if this errors. Deletion is cleanup only — it is
 * NOT cryptographic revocation (SOL HL-07).
 */
export async function deletePayload(transport, uuid, { capability = null } = {}) {
  if (!UUID_RE.test(uuid)) throw new Error('invalid payload uuid');
  return call(transport, 'DELETE', transport.kind === 'proxy' ? `/result/${uuid}` : `/${uuid}`, { capability });
}

/**
 * Poll until the payload resolves (signed / cancelled / expired) or times out.
 * onState(meta) is called per poll for progress display. Returns payload JSON.
 */
export async function pollPayload(transport, uuid, { capability = null, timeoutMs = 15 * 60 * 1000, intervalMs = 5000, onState = null } = {}) {
  const deadline = Date.now() + timeoutMs;
  for (;;) {
    const j = await getPayload(transport, uuid, { capability });
    const m = j.meta || {};
    if (onState) onState(m, j);
    if (m.signed || m.cancelled || m.expired || m.resolved) return j;
    if (Date.now() > deadline) throw new Error(`payload did not resolve within ${Math.round(timeoutMs / 60000)} minutes`);
    await new Promise((s) => setTimeout(s, intervalMs));
  }
}
