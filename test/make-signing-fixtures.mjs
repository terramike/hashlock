// Generates the local signing fixtures used by signing-fixtures.test.mjs
// (SOL audit 2026-12-24, HL-03 / HL-G3): a genuine XRPL Ed25519-signed and
// a genuine secp256k1-signed HashLock challenge blob, produced with
// xrpl.js Wallet.sign over the exact pinned challenge (fixed test salt).
//
// Throwaway wallets only — seeds are generated, used, and DISCARDED by
// this script; only public data (address, public key, signed blob, txid)
// is written to the fixtures. Re-running regenerates fresh throwaway
// fixtures with the same shape.
//
//   node test/make-signing-fixtures.mjs
import { writeFileSync } from 'node:fs';
import xrpl from 'xrpl';
import { buildChallengeTx } from '../src/lib-v2.mjs';

const SALT = Buffer.alloc(16, 0x11); // fixed test salt — not a user salt

function fixtureFor(algorithm) {
  const w = xrpl.Wallet.generate(algorithm);
  const tx = buildChallengeTx(w.classicAddress, SALT);
  const { tx_blob, hash } = w.sign(tx);
  return {
    keyType: algorithm === 'ed25519' ? 'ed25519' : 'secp256k1',
    address: w.classicAddress,
    publicKey: w.publicKey,
    saltHex: SALT.toString('hex'),
    challenge: tx,
    blob: tx_blob,
    txid: hash,
  };
}

for (const [name, algorithm] of [['signed-ed25519', 'ed25519'], ['signed-secp256k1', 'ecdsa-secp256k1']]) {
  const f = fixtureFor(algorithm);
  writeFileSync(new URL(`./fixtures/${name}.json`, import.meta.url), JSON.stringify(f, null, 2) + '\n');
  console.log(`${name}: ${f.keyType} ${f.address} txid ${f.txid.slice(0, 16)}…`);
}
