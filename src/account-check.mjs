// HashLock — pre-sign account eligibility (SOL re-review 2026-12-24,
// HL-G2-A; re-review #2 HL-G2-A.1).
//
// The exact-schema verifier (HL-02) operates AFTER the user has signed;
// it cannot stop a user being shown a substituted transaction, and the
// challenge's non-submission property depends on the account's LIVE
// state. So eligibility is established BEFORE EVERY payload is created
// — the initial lock, a rehearsal (fresh check), and every unlock:
//
//   - the account must exist on the network,
//   - its live Sequence must be an integer > 0 (the challenge pins
//     Sequence 0; against a live sequence > 0 the signed blob is stale
//     and can never validate — and adding a TicketSequence or any other
//     field would change the signed bytes, invalidating the signature),
//   - its master key must NOT be disabled. The file key is bound to the
//     master key's signature, so regular-key-only accounts (master
//     disabled) are unsupported.
//
// The RPC evidence itself is validated strictly (HL-G2-A.1): an HTTP
// success, a result with status "success" from a VALIDATED ledger, the
// exact requested account identity, and PRESENT, well-typed Sequence
// and Flags. A missing field is never defaulted into a passing value —
// an unknown master-key state is not an enabled master-key state.
//
// The fetcher is injectable: tests stub it, production uses the network's
// public JSON-RPC endpoint. No Xaman involvement at this step.

import { isValidRAddress } from './validate-package.mjs';

export const RPC_BASES = {
  TESTNET: 'https://s.altnet.rippletest.net:51234',
  MAINNET: 'https://s1.ripple.com:51234',
};
export const LSF_DISABLE_MASTER = 0x00100000; // AccountRoot flag lsfDisableMasterKey

export function rpcBaseFor(network, env = process.env) {
  return env.HASHLOCK_XRPL_RPC_URL || RPC_BASES[network];
}

/**
 * Fetch account_info for `address`. Returns
 * { exists, sequence, masterDisabled } — sequence/masterDisabled are null
 * when the account does not exist. Throws on transport/RPC failure (an
 * unknown state is NOT eligibility).
 */
export async function fetchAccountInfo(address, { network = 'TESTNET', rpcBase = null, fetchImpl = null, timeoutMs = 15000, env = process.env } = {}) {
  const base = rpcBase || rpcBaseFor(network, env);
  const doFetch = fetchImpl || globalThis.fetch;
  const ac = new AbortController();
  const timer = setTimeout(() => ac.abort(), timeoutMs);
  let j;
  try {
    const r = await doFetch(base, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      redirect: 'error',
      signal: ac.signal,
      body: JSON.stringify({ method: 'account_info', params: [{ account: address, ledger_index: 'validated' }] }),
    });
    j = await r.json().catch(() => null); // body read stays inside the deadline
    if (!r.ok) throw new Error(`account check failed: the ${network} RPC returned status ${r.status}`);
  } catch (e) {
    if (e?.name === 'AbortError') throw new Error(`account check timed out after ${timeoutMs} ms`);
    if (/^account check/.test(e?.message || '')) throw e;
    throw new Error('account check failed: the network RPC could not be reached');
  } finally { clearTimeout(timer); }
  return interpretAccountInfo(j, address);
}

/**
 * Strictly interpret an account_info response body (HL-G2-A.1). Returns
 * { exists, sequence, masterDisabled }; throws a named reason for every
 * incomplete or inconsistent result. The ONLY non-throwing negative is
 * a clean actNotFound, which the caller turns into "does not exist".
 * Kept semantically identical to the eligibility check in
 * xaman-proxy/worker.mjs.
 */
export function interpretAccountInfo(j, address) {
  const res = j?.result;
  if (!res || typeof res !== 'object') throw new Error('account check failed: malformed RPC response');
  if (res.error === 'actNotFound') {
    return { exists: false, sequence: null, masterDisabled: null };
  }
  if (res.status !== 'success') {
    throw new Error(`account check failed: the RPC result status is ${typeof res.status === 'string' ? JSON.stringify(res.status) : 'missing'} — only a successful result is evidence`);
  }
  if (res.validated !== true) {
    throw new Error('account check failed: the RPC result is not from a validated ledger');
  }
  const data = res.account_data;
  if (!data || typeof data !== 'object') {
    throw new Error('account check failed: the RPC result carries no account_data');
  }
  if (typeof data.Account !== 'string' || data.Account !== address) {
    throw new Error('account check failed: the RPC answered for a different account (or none) — the account identity is required evidence');
  }
  if (!Number.isInteger(data.Sequence)) {
    throw new Error('account check failed: the RPC result carries a missing or invalid Sequence — the live sequence is required evidence');
  }
  if (!Number.isInteger(data.Flags)) {
    throw new Error('account check failed: the RPC result carries missing or invalid Flags — an unknown master-key state is not an enabled master key');
  }
  return {
    exists: true,
    sequence: data.Sequence,
    masterDisabled: (data.Flags & LSF_DISABLE_MASTER) !== 0,
  };
}

/**
 * Assert the account may be used for a v2 lock. Returns the account info
 * on success; throws a precise, user-facing reason otherwise.
 */
export async function assertAccountEligible(address, opts = {}) {
  const network = opts.network || 'TESTNET';
  if (!isValidRAddress(address)) throw new Error(`not a valid rAddress: ${address}`);
  const info = await fetchAccountInfo(address, { ...opts, network });
  if (!info.exists) {
    throw new Error(`account ${address} does not exist on ${network} (not funded/activated) — HashLock v2 requires an existing account`);
  }
  if (!Number.isInteger(info.sequence) || info.sequence <= 0) {
    throw new Error(`account ${address} has live sequence ${info.sequence} on ${network} — HashLock v2 requires a live sequence > 0, so the pinned Sequence-0 challenge is unsubmittable against it`);
  }
  if (info.masterDisabled) {
    throw new Error(`account ${address} has its master key disabled — regular-key-only accounts are unsupported: the HashLock file key is bound to the master key's signature`);
  }
  return info;
}
