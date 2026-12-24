// v2 spike (evidence only, NOT a v2 build): is XRPL Ed25519 transaction
// signing deterministic over a fully-pinned transaction, and what breaks it?
// Throwaway wallet, local only, nothing submitted anywhere.
import xrpl from 'xrpl';

const w = xrpl.Wallet.generate(); // Ed25519 by default in xrpl.js
console.log('throwaway account:', w.classicAddress, 'pubkey prefix:', w.publicKey.slice(0, 2));

// A candidate SigLock v2 challenge transaction: never submitted, sign-only.
// The SigLock salt rides in a Memo. EVERY field that enters the signature is pinned.
const pinnedTx = {
  TransactionType: 'AccountSet',
  Account: w.classicAddress,
  Sequence: 0,
  Fee: '12',
  LastLedgerSequence: 100000000, // far-future, pinned — the risky field, see research note
  Flags: 2147483648, // tfFullyCanonicalSig
  Memos: [{
    Memo: {
      MemoType: Buffer.from('SigLock').toString('hex').toUpperCase(),
      MemoData: Buffer.from('SIGLOCK-SELF-V1:' + 'aa'.repeat(16)).toString('hex').toUpperCase(),
    },
  }],
};

const s1 = w.sign(pinnedTx);
const s2 = w.sign(pinnedTx);
console.log('sign #1 tx_blob:', s1.tx_blob.slice(0, 40) + '…');
console.log('sign #2 tx_blob:', s2.tx_blob.slice(0, 40) + '…');
console.log('DETERMINISTIC over identical pinned tx:', s1.tx_blob === s2.tx_blob, '| hash equal:', s1.hash === s2.hash);

// What breaks it: change any signed field by the smallest amount.
const mutated = w.sign({ ...pinnedTx, LastLedgerSequence: pinnedTx.LastLedgerSequence + 1 });
console.log('LastLedgerSequence +1 changes the blob:', mutated.tx_blob !== s1.tx_blob);
const mutatedFee = w.sign({ ...pinnedTx, Fee: '13' });
console.log('Fee 12 -> 13 changes the blob:      ', mutatedFee.tx_blob !== s1.tx_blob);

// And the TxnSignature extracted from the blob is a stable key input IF the blob is stable:
// decode both blobs and compare TxnSignature fields directly.
const codec = await import('ripple-binary-codec');
const t1 = codec.decode(s1.tx_blob), t2 = codec.decode(s2.tx_blob);
console.log('TxnSignature fields identical:', t1.TxnSignature === t2.TxnSignature);
