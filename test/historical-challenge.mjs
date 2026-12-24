// The exact challenge transaction from the first live Xaman test
// (2026-12-23), preserved verbatim for the fixture tests. This is a
// historical artifact: the domain string is the v1-era 'SIGLOCK-SELF-V1:'
// and the MemoType is 'SigLock' — both are inside the signed bytes of the
// recorded fixture blobs and must never change. Production challenges are
// built by src/lib-v2.mjs (domain 'HASHLOCK-SELF-V2:'); the MemoType wire
// constant 'SigLock' is shared by both, deliberately (see docs/v2-spec.md).
export const pinnedTx = (account) => ({
  TransactionType: 'AccountSet',
  Account: account,
  Sequence: 0,
  Fee: '12',
  LastLedgerSequence: 100000000,
  Memos: [{
    Memo: {
      MemoType: Buffer.from('SigLock').toString('hex').toUpperCase(),
      MemoData: Buffer.from('SIGLOCK-SELF-V1:' + 'aa'.repeat(16)).toString('hex').toUpperCase(),
    },
  }],
});
