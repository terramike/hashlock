// v2 preflight (read-only, public data): is a candidate Xaman testnet account
// fit for the SigLock v2 determinism test?
//   node docs/xaman-preflight.mjs <rAddress>
// Checks, from XRPL TESTNET public data only (no seed, no Xaman API):
//   - account exists on testnet and has transacted (Sequence, last SigningPubKey)
//   - signing key type: ED… = Ed25519 (required) / 02…|03… = secp256k1 (reject)
//   - master key not disabled, and whether a RegularKey is set (recorded either way)
// Nothing is signed or submitted. Mainnet is never queried.
const address = process.argv[2];
if (!address) { console.error('usage: node docs/xaman-preflight.mjs <rAddress>'); process.exit(1); }

const RPC = 'https://s.altnet.rippletest.net:51234/';
async function rpc(method, params) {
  const r = await fetch(RPC, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ method, params: [params] }) });
  const j = await r.json();
  return j.result;
}

const info = await rpc('account_info', { account: address, ledger_index: 'validated' });
if (info.error === 'actNotFound') {
  console.log(`❌ ${address} — not found on TESTNET (unfunded, or it's a mainnet-only account)`);
  process.exit(0);
}
if (!info.account_data) { console.log('❌ account_info failed:', JSON.stringify(info).slice(0, 200)); process.exit(1); }

const d = info.account_data;
const f = info.account_flags || {};
console.log(`account        : ${address} (testnet)`);
console.log(`sequence       : ${d.Sequence}  ${d.Sequence > 0 ? '✅ >0 — a Sequence-0 challenge blob can never validate' : '⚠️ 0 — fresh account'}`);
console.log(`balance (drops): ${d.Balance}`);
console.log(`master disabled: ${f.disableMasterKey ? '❌ YES — master key disabled, signing would use another key' : '✅ no'}`);
console.log(`regular key    : ${d.RegularKey ? `⚠️ set (${d.RegularKey}) — test must record which key actually signs` : '✅ none set'}`);

const txs = await rpc('account_tx', { account: address, ledger_index_min: -1, ledger_index_max: -1, descending: true, limit: 20 });
let pub = null;
for (const t of txs.transactions || []) {
  const tx = t.tx || t.tx_json || {};
  // ONLY transactions this account itself signed (Account === address).
  // Bug caught live 2026-12-23: the first version took any SigningPubKey in
  // the account's history — including counterparties' (a faucet payment TO
  // the account carried the FAUCET's Ed25519 key, and the account was
  // misreported as Ed25519 when its master key is secp256k1).
  if (tx.Account !== address) continue;
  if (tx.SigningPubKey) { pub = tx.SigningPubKey; break; }
}
if (!pub) {
  console.log('signing key    : ❓ unknown — this account has never signed a testnet transaction in its visible history, so its key type cannot be read from public data. First signature will reveal it (and a secp256k1 result changes the v2 risk picture — see research note).');
} else if (pub.startsWith('ED')) {
  console.log(`signing key    : ✅ Ed25519 (${pub.slice(0, 18)}…) — v2-eligible`);
} else {
  console.log(`signing key    : ❌ not Ed25519 (${pub.slice(0, 2)}…) — v2 needs Ed25519, this account is out`);
}
