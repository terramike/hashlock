// Xaman payload client — spec §7. Two transports:
//
//  direct : POST https://xaman.app/api/v1/platform/payload with the user's
//           own XAMAN_API_KEY / XAMAN_API_SECRET (headers X-API-Key /
//           X-API-Secret). Use when the agent's network can reach xaman.app.
//  proxy  : a user-hosted, token-gated Worker (xaman-proxy/worker.mjs)
//           holding the user's Xaman secrets. Agent side needs only
//           HASHLOCK_XAMAN_PROXY_URL + HASHLOCK_XAMAN_PROXY_TOKEN.
//           This is the transport proven live 2026-12-23 (this VM's egress
//           is WAF-blocked by xumm.app).
//
// Proxy wins when both are configured. Credentials are read from env only,
// never logged, never written anywhere.

const DIRECT_BASE = 'https://xaman.app/api/v1/platform/payload';

export function transportFromEnv(env = process.env) {
  if (env.HASHLOCK_XAMAN_PROXY_URL && env.HASHLOCK_XAMAN_PROXY_TOKEN) {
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

async function call(transport, method, path, body) {
  let url, headers;
  if (transport.kind === 'proxy') {
    url = transport.base + path;
    headers = { 'X-Test-Token': transport.token, 'Content-Type': 'application/json' };
  } else {
    url = DIRECT_BASE + path;
    headers = { 'X-API-Key': transport.key, 'X-API-Secret': transport.secret, 'Content-Type': 'application/json' };
  }
  const r = await fetch(url, { method, headers, body: body ? JSON.stringify(body) : undefined });
  const j = await r.json().catch(() => ({}));
  if (!r.ok) throw new Error(`Xaman API ${method} ${path} failed (${r.status}): ${JSON.stringify(j).slice(0, 240)}`);
  return j;
}

/** Create a sign-only payload. Returns { uuid, signUrl }. */
export async function createSignPayload(transport, txjson, { network = 'TESTNET', expireMinutes = 15 } = {}) {
  const body = transport.kind === 'proxy'
    ? { txjson, options: { submit: false, expire: expireMinutes, force_network: network } }
    : { txjson, options: { submit: false, expire: expireMinutes, force_network: network, multisign: false } };
  const j = await call(transport, 'POST', transport.kind === 'proxy' ? '/create' : '', body);
  if (!j.uuid) throw new Error(`payload create returned no uuid: ${JSON.stringify(j).slice(0, 240)}`);
  return { uuid: j.uuid, signUrl: j.next?.always || `https://xumm.app/sign/${j.uuid}` };
}

/** One payload read. Returns the raw payload JSON (meta + response). */
export async function getPayload(transport, uuid) {
  return call(transport, 'GET', transport.kind === 'proxy' ? `/result/${uuid}` : `/${uuid}`);
}

/**
 * Cancel/delete a payload. Used to clear a spent request out of the user's
 * Xaman Events once the flow has what it needs (the pasted hash) — a signed
 * request that never resolves otherwise lingers in Events until expiry.
 * Best-effort: callers should not fail the operation if this errors.
 */
export async function deletePayload(transport, uuid) {
  return call(transport, 'DELETE', transport.kind === 'proxy' ? `/result/${uuid}` : `/${uuid}`);
}

/**
 * Poll until the payload resolves (signed / cancelled / expired) or times out.
 * onState(meta) is called per poll for progress display. Returns payload JSON.
 */
export async function pollPayload(transport, uuid, { timeoutMs = 15 * 60 * 1000, intervalMs = 5000, onState = null } = {}) {
  const deadline = Date.now() + timeoutMs;
  for (;;) {
    const j = await getPayload(transport, uuid);
    const m = j.meta || {};
    if (onState) onState(m, j);
    if (m.signed || m.cancelled || m.expired || m.resolved) return j;
    if (Date.now() > deadline) throw new Error(`payload ${uuid} did not resolve within ${Math.round(timeoutMs / 60000)} minutes`);
    await new Promise((s) => setTimeout(s, intervalMs));
  }
}
