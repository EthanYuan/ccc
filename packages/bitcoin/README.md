# Bitcoin transactions and CKB SPV proofs

Use this ESM package with @ckb-ccc/core in Node or a browser. Build with `npm ci --prefix . --ignore-scripts && npm test --prefix .` from this directory. No RPC is needed for the fixtures.

- `parseBitcoin` returns display-order txids, inputs, outputs and witness-stripped bytes. `checkPayer` checks the previous output and optionally verifies a native P2WPKH SIGHASH_ALL signature.
- `commitmentScript`, `buildPsbt` and `assertSignedPsbt` encode a digest and protect the exact output order. Keep signing and broadcasting in the caller.
- `readCoinbase` and `scanCommitments` use a caller-supplied canonical block source. The scan range includes both endpoints. Unavailable blocks are errors.
- `fetchProofGroup` accepts queries in witness order, aligns minimum depths, resolves the pinned type and returns one live dependency. Discard a rotated group and try again. The contract must verify each proof, transaction and application rule before releasing funds.

## BTCC v0

Choose your own binary name (1–65535 bytes) and payload. The optional compact helpers describe byte layouts. No application registration is required.

```ts
import { commitment, commitmentScript, checkCommitment, parseBitcoin } from "@ckb-ccc/bitcoin";

const utf8 = new TextEncoder();
const digest = commitment(utf8.encode("org.example/log/v1"), utf8.encode("abc"));
const script = commitmentScript(digest);
// Given raw Bitcoin transaction bytes, check the exact script.
checkCommitment(parseBitcoin(raw), digest);
```

The digest above is `0x1faabfbb510a9b8e312a4b7368de23438f277aaf29e756558e4964cb5944167b`. Use `buildPsbt(digest, undefined, inputs, outputs, fee)` and `scanCommitments(source, first, last, digest)`. A script match alone does not prove inclusion or authorization.

| Example | Digest | Output rule |
| --- | --- | --- |
| [Race](https://github.com/EthanYuan/btc-mining-pool-race) seal | `cellCommitment(ref)` | Any exact match |
| [Pay](https://github.com/EthanYuan/btc-ckb-pay) order | `cellCommitment(ref, { index: vout })` | `{ unique: true, otherOutput: vout }` |
| Pay buyer authorization or listing fill | `cellCommitment(ref, { index: vout, hash: recipient.hash() })` | Same rule, with signature and delivery checks in Pay |

`ref` holds an outpoint and its creation block hash. The compact layouts use contexts 01–03 respectively. To migrate, pass a digest to the script, matching, PSBT and scan functions. Choose the output rule explicitly. The unique rule counts every script starting with `6a2442544343`, even one with the wrong length. See [tests](test/bitcoin.mjs) for executable examples.
