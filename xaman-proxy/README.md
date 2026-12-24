# HashLock v2 — Xaman payload proxy

A thin, token-gated Cloudflare Worker that lets your agent create Xaman
sign payloads when the agent's own network cannot reach the Xaman API
(some hosts are WAF-blocked by xumm.app; Cloudflare egress is not).
Spec: `../docs/v2-spec.md` §7.

**You deploy it to your own Cloudflare account, with your own Xaman app
credentials.** It is stateless and stores nothing.

## What it forwards

| Route | Forwards to |
|---|---|
| `POST /create` | `POST https://xaman.app/api/v1/platform/payload` |
| `GET /result/<uuid>` | `GET https://xaman.app/api/v1/platform/payload/<uuid>` |

Every request must carry your token as the `X-Test-Token` header.

## Deploy

1. Create a Xaman developer app at https://apps.xaman.dev and note its
   API key + secret. (A leaked pair can only create sign requests — it
   cannot sign or move funds. Signing happens only in your Xaman.)
2. Create a Cloudflare Worker from `worker.mjs` in this folder.
3. Add three Worker **secrets** (encrypted, never in code):
   - `XAMAN_API_KEY` — your Xaman app key
   - `XAMAN_API_SECRET` — your Xaman app secret
   - `TEST_TOKEN` — a random string you invent; your agent must present it
4. Deploy, then configure your agent:
   - `HASHLOCK_XAMAN_PROXY_URL` = the Worker's URL
   - `HASHLOCK_XAMAN_PROXY_TOKEN` = the `TEST_TOKEN` value

If your agent's network reaches `xaman.app` directly, skip the proxy and
give the agent `XAMAN_API_KEY` / `XAMAN_API_SECRET` instead.

## Provenance

This is the productionized form of the throwaway proxy used in the live
HashLock v2 test on 2026-12-23 (`../xaman-test/`), where it carried four
payloads end-to-end against the real Xaman API.
