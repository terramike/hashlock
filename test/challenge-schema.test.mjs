// HL-02 / HL-G2 — the returned signed challenge must match an EXACT
// permitted-field schema, not a subset. Every negative case below is a
// VALIDLY SIGNED blob (real signatures over the modified transaction, made
// with throwaway wallets): pre-audit code accepted the extra-field cases
// because it only compared the six fields it sent. A Sequence-0 blob with
// a TicketSequence is the dangerous one — ticket transactions make
// Sequence 0 submittable, so "the signature is valid" is not enough.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import xrpl from 'xrpl';
import { buildChallengeTx, verifySignedBlob } from '../src/lib-v2.mjs';
import { decode, encode } from 'ripple-binary-codec';

const SALT = Buffer.alloc(16, 0x22);
const edWallet = xrpl.Wallet.generate('ed25519');
const secpWallet = xrpl.Wallet.generate('ecdsa-secp256k1');

function signVariant(wallet, mutate) {
  const tx = buildChallengeTx(wallet.classicAddress, SALT);
  mutate(tx);
  const { tx_blob, hash } = wallet.sign(tx);
  // Verification is always against the PRISTINE challenge we intended to send.
  return { sent: buildChallengeTx(wallet.classicAddress, SALT), blob: tx_blob, hash };
}

test('HL-02 baseline: an unmodified signed challenge verifies (both key types)', () => {
  for (const w of [edWallet, secpWallet]) {
    const { sent, blob, hash } = signVariant(w, () => {});
    assert.equal(verifySignedBlob(sent, blob, { reportedTxid: hash }).txid, hash);
  }
});

test('HL-02 NEGATIVE: validly signed +TicketSequence is rejected by name', () => {
  const { sent, blob, hash } = signVariant(secpWallet, (tx) => { tx.TicketSequence = 7; });
  assert.throws(() => verifySignedBlob(sent, blob, { reportedTxid: hash }), /unexpected field: TicketSequence/);
});

test('HL-02 NEGATIVE: validly signed +Flags is rejected by name', () => {
  const { sent, blob, hash } = signVariant(edWallet, (tx) => { tx.Flags = 0x80000000; });
  assert.throws(() => verifySignedBlob(sent, blob, { reportedTxid: hash }), /unexpected field: Flags/);
});

test('HL-02 NEGATIVE: validly signed +NetworkID is rejected by name', () => {
  const { sent, blob, hash } = signVariant(secpWallet, (tx) => { tx.NetworkID = 21338; });
  assert.throws(() => verifySignedBlob(sent, blob, { reportedTxid: hash }), /unexpected field: NetworkID/);
});

test('HL-02 NEGATIVE: a blob carrying +Signers (multisign shape) is rejected by name', () => {
  // xrpl.js Wallet.sign refuses to sign a tx containing Signers, so this
  // case is built by adding the field to a genuinely signed blob and
  // re-encoding. That is sufficient: the schema gate must fire by name
  // BEFORE signature verification is even reached.
  const { sent, blob, hash } = signVariant(secpWallet, () => {});
  const d = decode(blob);
  d.Signers = [{ Signer: { Account: secpWallet.classicAddress, SigningPubKey: secpWallet.publicKey, TxnSignature: 'AB'.repeat(32) } }];
  assert.throws(() => verifySignedBlob(sent, encode(d), { reportedTxid: hash }), /unexpected field: Signers/);
});

test('HL-02 NEGATIVE: an extra Memo field is rejected (whole-array comparison)', () => {
  const { sent, blob, hash } = signVariant(edWallet, (tx) => {
    tx.Memos[0].Memo.MemoFormat = Buffer.from('text/plain').toString('hex').toUpperCase();
  });
  assert.throws(() => verifySignedBlob(sent, blob, { reportedTxid: hash }), /mutated the challenge: Memos/);
});

test('HL-02 NEGATIVE: a second Memo is rejected', () => {
  const { sent, blob, hash } = signVariant(edWallet, (tx) => {
    tx.Memos.push({ Memo: { MemoType: '00', MemoData: '00' } });
  });
  assert.throws(() => verifySignedBlob(sent, blob, { reportedTxid: hash }), /mutated the challenge: Memos/);
});

test('HL-02 NEGATIVE: a changed pinned field in a validly signed blob is rejected by name', () => {
  const { sent, blob, hash } = signVariant(secpWallet, (tx) => { tx.Fee = '100'; });
  assert.throws(() => verifySignedBlob(sent, blob, { reportedTxid: hash }), /mutated the challenge: Fee/);
});

test('HL-02 NEGATIVE: trailing garbage after the blob is rejected (non-canonical)', () => {
  const { sent, blob, hash } = signVariant(edWallet, () => {});
  assert.throws(() => verifySignedBlob(sent, blob + 'AB', { reportedTxid: hash }));
});

test('HL-02 NEGATIVE: a blob signed by a different key than the account is rejected', () => {
  const tx = buildChallengeTx(edWallet.classicAddress, SALT);
  const { tx_blob, hash } = secpWallet.sign(tx); // secp key signing for the ed account
  assert.throws(() => verifySignedBlob(tx, tx_blob, { reportedTxid: hash }), /derives to/);
});
