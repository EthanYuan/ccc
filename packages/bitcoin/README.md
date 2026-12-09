# Bitcoin transactions and CKB SPV proofs

Use this ESM package with @ckb-ccc/core in Node or a browser. Build with `npm ci --prefix . --ignore-scripts && npm test --prefix .` from this directory. No RPC is needed for the fixtures.

- Check all three commitment purposes against the Rust vectors. Changing the creation header changes the digest. The package manifests and lockfiles introduce the optional Bitcoin package.
- Read display-order transaction IDs and witness-stripped bytes. Reject 64-byte ambiguity, duplicate markers and mismatched payment outputs.
- Verify the previous output and the SIGHASH_ALL signature. Reject a changed payment amount, wrong key or missing witness.
- Preserve the requested output order and exact fee. Check the previous amounts, reject duplicate inputs and detect wallet changes.
- Check the instance, height, position and depth against a live CKB dependency. The contract still verifies inclusion.
- Align query depths and discard the complete proof group when the live client rotates. Exercise the retry with two transactions.
