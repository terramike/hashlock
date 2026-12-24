# HashLock v2 — Xaman payload proxy

A token-gated Cloudflare Worker that lets your agent create Xaman sign
payloads when the agent's own network cannot reach the Xaman API (some
hosts are WAF-blocked by xumm.app; Cloudflare egress is not). Spec:
`../docs/v2-spec.md` §7.

**You deploy it to your own Cloudflare account, with your own Xaman app
credentials.** It is stateless and stores nothing.

The Worker does **not** forward arbitrary transactions. It builds the
one permitted HashLock challenge itself from `{ account, saltHex,
network }`, always sign-only (`submit: false`), after checking the
account's live eligibility on the network's public RPC (must exist,
live sequence > 0, master key not disabled). MAINNET is refused unless
the `ALLOW_MAINNET` secret is exactly `1`.

## Routes and authorization

| Route | Authorization | Effect |
|---|---|---|
| `POST /create` | `X-Test-Token` (agent gate) | Worker builds the challenge, creates the payload upstream, returns `{ uuid, signUrl, capability }` |
| `GET /result/<uuid>` | `X-Test-Token` **and** `X-Capability` | Returns the upstream payload state |
| `DELETE /result/<uuid>` | `X-Test-Token` **and** `X-Capability` | Deletes the payload upstream |

**The capability is a per-payload token**: `HMAC-SHA256(uuid)` under the
`WORKER_SECRET` Worker secret, computed by the Worker and returned once
in the `/create` response. The agent must present it as the
`X-Capability` header on every read/delete of that payload. A capability
for one payload authorizes nothing for any other, and holding the agent
gate token (`TEST_TOKEN`) alone no longer authorizes reading or
deleting arbitrary payloads. If `WORKER_SECRET` is unset the Worker
refuses to run at all — there is no capability-less mode.

## Deploy

1. Create a Xaman developer app at https://apps.xaman.dev and note its
   API key + secret. (Scope of a leaked pair, stated exactly: it cannot
   sign or move funds — signing happens only in your Xaman. It can
   still create sign requests under your app, and read back or delete
   payloads created under your app, including their returned signed
   blobs — treat it as a real credential.)
2. Create a Cloudflare Worker from `worker.mjs` in this folder.
3. Add four Worker **secrets** (encrypted, never in code):
   - `XAMAN_API_KEY` — your Xaman app key
   - `XAMAN_API_SECRET` — your Xaman app secret
   - `TEST_TOKEN` — a random string you invent; your agent must present
     it as the `X-Test-Token` header (the agent gate)
   - `WORKER_SECRET` — a second, independent random string; the HMAC key
     for the per-payload capability tokens described above. Use a
     different value from `TEST_TOKEN`.
   - Optional: `ALLOW_MAINNET` = `1` permits MAINNET payloads (default:
     TESTNET only).
4. Deploy, then configure your agent:
   - `HASHLOCK_XAMAN_PROXY_URL` = the Worker's URL
   - `HASHLOCK_XAMAN_PROXY_TOKEN` = the `TEST_TOKEN` value

If your agent's network reaches `xaman.app` directly, skip the proxy and
give the agent `XAMAN_API_KEY` / `XAMAN_API_SECRET` instead.

## Provenance

This is the productionized, hardened form of the throwaway proxy used in
the live HashLock v2 test on 2026-12-23, where the pattern carried four
payloads end-to-end against the real Xaman API.
