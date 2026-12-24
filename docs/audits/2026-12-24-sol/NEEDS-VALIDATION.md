# Independently reviewed records needing validation

No severity assigned. See findings.json for full trace and validation plan.

## Relay observes sufficient input to derive the v2 file key
The normal proxy-mediated lock flow passes the signed blob through the Worker before the client computes the transaction hash. A relay that retains that blob and later obtains the encrypted package has the inputs required for decryption without another wallet signature. Neither unauthorized access to a real package nor actual retention of signed blobs is established.

Blockers:
- Required OS isolation failed to start (NETLINK_ROUTE permission denied); target dependencies unavailable.
- Actual provider/relay retention or access to real packages is not established.

Validation:
- local: Use fresh synthetic blob and dummy plaintext. Mock relay capture; derive txid and check dummy package decryption without wallet interaction.
- deployment: Owner reviews provider, Worker and observability access/retention without live audit requests.

## Signed payload verification does not enforce the exact authorized transaction template
The source compares six selected fields, not the complete signed transaction. Additional fields can escape that comparison. The signer-address and signature checks require the correct key and valid signed bytes but do not establish that the signer authorized only the intended template. The complete Memos array is checked. No unauthorized signature, submission, or ledger acceptance was demonstrated.

Blockers:
- Target execution not permitted: bwrap network isolation failed with NETLINK_ROUTE permission error, and pinned Node dependencies absent.
- Actual provider acceptance, signature-display and ledger eligibility for additional fields depend on external Xaman and ledger behavior; do not infer them from source.

Validation:
- local: Use a synthetic local secp256k1 wallet; serialize the normal dummy challenge, and independently sign the same challenge with one extra field in the decoded transaction; call verifySignedBlob with the original challenge and signed variant. Require rejection for any nonpermitted extra field (including a test-only TicketSequence), unknown Flags and noncanonical blob encoding. Do not submit either blob. Exercise protocol preflight only in a local ledger fixture if submission-safety claims require it.

# Unvalidated candidate fingerprints

- cli/output-nonexclusive-create
- cli/plaintext-output-default-mode
- cli/readUnlockHash-terminal-echo
- cli/unlock-package-presign-validation
- hashlock.proxy.unscoped-app-capability
- hashlock.v2.unverified-presign-destination
- hashlock:v1:walletFromSeed-algorithm-selection
- hashlock:v2:verifyTxSignature-ed25519-prehash

These are candidate leads only, not findings. Review the candidate bank and linked coverage units.
