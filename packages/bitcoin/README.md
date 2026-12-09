# Bitcoin transactions and CKB SPV proofs

Use this ESM package with @ckb-ccc/core in Node or a browser. Build with `npm ci --prefix . --ignore-scripts && npm test --prefix .` from this directory. No RPC is needed for the fixtures.

- `parseBitcoin` returns display-order txids, inputs, outputs and witness-stripped bytes. `checkPayer` checks the previous output and optionally verifies a native P2WPKH SIGHASH_ALL signature.
- `commitmentScript`, `buildPsbt` and `assertSignedPsbt` bind a cell reference and protect the exact output order. Keep signing and broadcasting in the caller.
- `readCoinbase` and `scanCommitments` use a caller-supplied canonical block source. The scan range includes both endpoints. Unavailable blocks are errors.
- `fetchProofGroup` accepts queries in witness order, aligns minimum depths, resolves the pinned type and returns one live dependency. Discard a rotated group and try again. The contract must verify each proof, transaction and application rule before releasing funds.

See test/bitcoin.mjs for executable fixtures, including all three BTCC purposes and a chain reorganization.
