// HashLock v2 — user-hosted Xaman payload proxy (spec §7).
//
// Deploy this to YOUR OWN Cloudflare account. It holds YOUR Xaman app
// key/secret as Worker secrets and forwards exactly two calls for your
// agent, gated by a token only your agent knows:
//
//   POST /create        -> POST https://xaman.app/api/v1/platform/payload
//   GET  /result/<uuid> -> GET  https://xaman.app/api/v1/platform/payload/<uuid>
//
// Why it exists: some agent hosts cannot reach the Xaman API directly
// (WAF blocks). Cloudflare egress can. The proxy is stateless, stores
// nothing, and a leaked Xaman API pair can only create sign requests —
// it cannot sign or move funds. Signing always happens in your Xaman.
//
// Secrets (set as Worker secrets, never in code):
//   XAMAN_API_KEY, XAMAN_API_SECRET  — your Xaman developer app pair
//   TEST_TOKEN                       — a random string your agent presents
//                                      as the X-Test-Token header
// Agent-side config: HASHLOCK_XAMAN_PROXY_URL=<this Worker's URL>,
//                    HASHLOCK_XAMAN_PROXY_TOKEN=<TEST_TOKEN value>
// See README.md in this folder for deploy steps.

const XAMAN = 'https://xaman.app/api/v1/platform/payload';

export default {
  async fetch(request, env) {
    if (!env.TEST_TOKEN || request.headers.get('X-Test-Token') !== env.TEST_TOKEN) {
      return json({ error: 'unauthorized' }, 401);
    }
    const url = new URL(request.url);
    if (!env.XAMAN_API_KEY || !env.XAMAN_API_SECRET) {
      return json({ error: 'Xaman credentials not set on this Worker (XAMAN_API_KEY / XAMAN_API_SECRET secrets are missing)' }, 500);
    }
    const headers = {
      'X-API-Key': env.XAMAN_API_KEY,
      'X-API-Secret': env.XAMAN_API_SECRET,
      'Content-Type': 'application/json',
    };
    if (request.method === 'POST' && url.pathname === '/create') {
      const body = await request.text(); // client supplies { txjson, options } verbatim
      const r = await fetch(XAMAN, { method: 'POST', headers, body });
      return json(await r.json(), r.status);
    }
    const m = url.pathname.match(/^\/result\/([0-9a-f-]{36})$/i);
    if (request.method === 'GET' && m) {
      const r = await fetch(`${XAMAN}/${m[1]}`, { headers });
      return json(await r.json(), r.status);
    }
    if (request.method === 'DELETE' && m) {
      // Lets the agent clear a signed request out of the user's Xaman
      // Events once it has what it needs (the flow is hash-based, so the
      // payload itself is spent the moment the user pastes the hash).
      const r = await fetch(`${XAMAN}/${m[1]}`, { method: 'DELETE', headers });
      return json(await r.json(), r.status);
    }
    return json({ error: 'not found' }, 404);
  },
};

const json = (obj, status = 200) =>
  new Response(JSON.stringify(obj), { status, headers: { 'Content-Type': 'application/json' } });
