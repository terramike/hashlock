// HL-G2-A — pre-sign account eligibility. All RPC access is stubbed
// through the injectable fetcher; no live network. Shapes covered:
// healthy, not found, sequence 0, master disabled, RPC failure.
// HL-G2-A.1 — the RPC evidence is validated strictly: HTTP success,
// result status "success", validated ledger, exact account identity,
// and PRESENT Sequence and Flags are all required; anything missing
// or inconsistent rejects.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { fetchAccountInfo, assertAccountEligible, LSF_DISABLE_MASTER } from '../src/account-check.mjs';

const ADDR = 'r5C18kwmzhzMeTusLWz9L8CJFqN56Fqqf';
const rpcStub = (result) => async (url, init) => {
  const sent = JSON.parse(init.body);
  assert.equal(sent.method, 'account_info');
  assert.equal(sent.params[0].account, ADDR);
  assert.equal(init.redirect, 'error', 'RPC fetch must refuse redirects');
  assert.ok(init.signal instanceof AbortSignal, 'RPC fetch must carry a deadline signal');
  return { ok: true, status: 200, json: async () => ({ result }) };
};
const HEALTHY = { status: 'success', validated: true, account_data: { Account: ADDR, Sequence: 749006, Flags: 0 } };
const info = (over = {}) => rpcStub({ ...HEALTHY, account_data: { ...HEALTHY.account_data, ...over } });

test('HL-G2-A: a healthy account is eligible (exists, sequence > 0, master enabled)', async () => {
  const r = await assertAccountEligible(ADDR, { fetchImpl: info() });
  assert.deepEqual(r, { exists: true, sequence: 749006, masterDisabled: false });
});

test('HL-G2-A: a not-found account is rejected as nonexistent', async () => {
  await assert.rejects(
    assertAccountEligible(ADDR, { fetchImpl: rpcStub({ error: 'actNotFound' }) }),
    /does not exist on TESTNET/,
  );
  const raw = await fetchAccountInfo(ADDR, { fetchImpl: rpcStub({ error: 'actNotFound' }) });
  assert.equal(raw.exists, false);
});

test('HL-G2-A: an account at live sequence 0 is rejected (challenge must be unsubmittable)', async () => {
  await assert.rejects(
    assertAccountEligible(ADDR, { fetchImpl: info({ Sequence: 0 }) }),
    /requires a live sequence > 0/,
  );
});

test('HL-G2-A: a master-disabled (regular-key-only) account is rejected with the explanation', async () => {
  await assert.rejects(
    assertAccountEligible(ADDR, { fetchImpl: info({ Flags: LSF_DISABLE_MASTER }) }),
    /master key disabled — regular-key-only accounts are unsupported/,
  );
});

test('HL-G2-A: an RPC failure is an error, never silent eligibility', async () => {
  await assert.rejects(
    assertAccountEligible(ADDR, { fetchImpl: async () => { throw new Error('socket hangup'); } }),
    /could not be reached/,
  );
  await assert.rejects(
    assertAccountEligible(ADDR, {
      fetchImpl: async () => ({ ok: false, status: 503, json: async () => ({}) }),
    }),
    /returned status 503/,
  );
});

test('HL-G2-A: an RPC answering for a different account is rejected', async () => {
  await assert.rejects(
    assertAccountEligible(ADDR, { fetchImpl: info({ Account: 'rHb9CJAWyB4rj91VRWn96DkukG4bwdtyTh' }) }),
    /different account/,
  );
});

test('HL-G2-A: an invalid address never reaches the RPC', async () => {
  let called = false;
  await assert.rejects(
    assertAccountEligible('not-an-address', { fetchImpl: async () => { called = true; } }),
    /not a valid rAddress/,
  );
  assert.equal(called, false);
});

// ---------- HL-G2-A.1: strict RPC evidence — nothing missing passes ----------

test('HL-G2-A.1: missing Flags rejects — an unknown master-key state is not an enabled one', async () => {
  const { Flags, ...noFlags } = HEALTHY.account_data;
  await assert.rejects(
    assertAccountEligible(ADDR, { fetchImpl: rpcStub({ ...HEALTHY, account_data: noFlags }) }),
    /missing or invalid Flags/,
  );
});

test('HL-G2-A.1: missing Account identity rejects (identity is required evidence)', async () => {
  const { Account, ...noAccount } = HEALTHY.account_data;
  await assert.rejects(
    assertAccountEligible(ADDR, { fetchImpl: rpcStub({ ...HEALTHY, account_data: noAccount }) }),
    /different account \(or none\)/,
  );
});

test('HL-G2-A.1: an unvalidated-ledger result rejects', async () => {
  await assert.rejects(
    assertAccountEligible(ADDR, { fetchImpl: rpcStub({ ...HEALTHY, validated: false }) }),
    /not from a validated ledger/,
  );
});

test('HL-G2-A.1: a non-success result status rejects', async () => {
  await assert.rejects(
    assertAccountEligible(ADDR, { fetchImpl: rpcStub({ ...HEALTHY, status: 'error', error: 'tooBusy' }) }),
    /result status is "error"/,
  );
});

test('HL-G2-A.1: an unsuccessful RPC HTTP status (500) rejects before any result is trusted', async () => {
  await assert.rejects(
    assertAccountEligible(ADDR, {
      fetchImpl: async () => ({ ok: false, status: 500, json: async () => ({ result: HEALTHY }) }),
    }),
    /returned status 500/,
  );
});

test('HL-G2-A.1: missing Sequence rejects (the live sequence is required evidence)', async () => {
  const { Sequence, ...noSeq } = HEALTHY.account_data;
  await assert.rejects(
    assertAccountEligible(ADDR, { fetchImpl: rpcStub({ ...HEALTHY, account_data: noSeq }) }),
    /missing or invalid Sequence/,
  );
});

test('HL-G2-A.1: the SOL synthetic — Sequence only, no Account/Flags/status/validated — rejects', async () => {
  // The exact incomplete shape from the re-review: it satisfied the old
  // conditions (missing Flags read as 0, identity unchecked when absent).
  await assert.rejects(
    assertAccountEligible(ADDR, { fetchImpl: rpcStub({ account_data: { Sequence: 100 } }) }),
    /result status is missing/,
  );
});
