import assert from "node:assert/strict";
import test from "node:test";
import { readFileSync } from "node:fs";
import { ccc, mol } from "@ckb-ccc/core";
import { Transaction } from "@scure/btc-signer";
import {
  commitment,
  buildPsbt,
  parseBitcoin,
  checkCommitment,
  checkPayer,
  fetchProof,
  proofCodec,
  decodeClient,
} from "../dist/index.js";
const fixture = JSON.parse(
  readFileSync("./test/vectors/cell-commitment-v0.json"),
);
const a = fixture.buyer_authorization,
  c = fixture.ckb,
  h = (s) => "0x" + s;
const cell = {
  outPoint: { txHash: h(c.tx_hash_hex), index: c.output_index },
  blockHash: h(c.creation_block_hash_hex),
};
const purpose = {
  vout: 1,
  recipient: ccc.Script.fromBytes(h(c.recipient_script_molecule_hex)),
};
const input = { previousTx: h(a.previous_tx_stripped_hex), vout: 0 };
const outputs = [
  { script: h("0014" + a.payer_pkh_hex), amount: 4500n },
  { script: h(a.payee_script_hex), amount: 200000n },
];
const tx = parseBitcoin(h(a.signed_tx_hex));
test("section 5 all three digests match Rust and bind the creation header", () => {
  for (const [i, p] of [undefined, { vout: 1 }, purpose].entries()) {
    const expected = h(fixture.cases[i].commit_hex);
    assert.equal(commitment(cell, p), expected);
    assert.notEqual(
      commitment({ ...cell, blockHash: h("00".repeat(32)) }, p),
      expected,
    );
  }
  assert.throws(() => commitment(cell, { vout: -1 }));
  assert.throws(() => commitment({ ...cell, blockHash: "0x03" }));
});
test("section 5 exact unsigned PSBT, full previous output, checked amount", () => {
  const psbt = buildPsbt(cell, purpose, [input], outputs, 500n);
  const result = Transaction.fromPSBT(ccc.bytesFrom(psbt), {
    allowUnknownOutputs: true,
  });
  assert.equal(ccc.hexFrom(result.unsignedTx), h(a.stripped_tx_hex));
  assert.equal(result.getInput(0).witnessUtxo.amount, 205000n);
  assert.throws(() => buildPsbt(cell, purpose, [input], outputs, 499n));
  assert.throws(() =>
    buildPsbt(cell, purpose, [input, input], outputs, 205500n),
  );
  assert.throws(() =>
    buildPsbt(
      cell,
      purpose,
      [input],
      [
        outputs[0],
        { ...outputs[1], script: "0x6a2442544343" + "55".repeat(32) },
      ],
      500n,
    ),
  );
  assert.throws(() => buildPsbt(cell, { vout: 3 }, [input], outputs, 500n));
});
test("section 4 txid, witness stripping and BIP143 authorization", () => {
  assert.equal(tx.txid, a.txid_display_hex);
  assert.equal(tx.stripped, h(a.stripped_tx_hex));
  assert.throws(() => parseBitcoin("0x" + "00".repeat(64)));
  assert.equal(
    checkPayer(tx, 0, input.previousTx, h(a.payer_pkh_hex), true).signature,
    h(a.der_signature_with_hashtype_hex),
  );
  assert.throws(() =>
    checkPayer(tx, 1, input.previousTx, h(a.payer_pkh_hex), true),
  );
  assert.throws(() =>
    checkPayer(tx, 0, input.previousTx, h("00".repeat(20)), true),
  );
  assert.throws(() =>
    checkPayer(
      parseBitcoin(h(a.stripped_tx_hex)),
      0,
      input.previousTx,
      h(a.payer_pkh_hex),
      true,
    ),
  );
  const damaged = parseBitcoin(
    h(a.signed_tx_hex.replace("9411000000000000", "9511000000000000")),
  );
  assert.throws(() =>
    checkPayer(damaged, 0, input.previousTx, h(a.payer_pkh_hex), true),
  );
  checkCommitment(tx, cell, purpose);
  assert.throws(() => checkCommitment(tx, cell, { vout: 0 }));
  assert.throws(() =>
    checkCommitment(
      {
        ...tx,
        outputs: [...tx.outputs, { script: "0x6a2442544343", amount: 0n }],
      },
      cell,
      purpose,
    ),
  );
});
test("section 4 rotated client, wrong height, wrong type, depth and missing proof", async () => {
  const type = ccc.Script.from({
    codeHash: h("33".repeat(32)),
    hashType: "type",
    args: "0x",
  });
  const point = { tx_hash: cell.outPoint.txHash, index: "0x1" };
  const data = new Uint8Array(113);
  data[37] = 21;
  const raw = ccc.hexFrom(
    proofCodec.encode({
      index: 1,
      height: 19,
      transactionProof: "0x01",
      headers: [],
    }),
  );
  const request = { txid: tx.txid, height: 19, index: 1, depth: 2 };
  const service = async () => ({ spv_client: point, proof: raw });
  let calls = 0;
  const ckb = {
    getCellLiveNoCache: async () =>
      ++calls === 1
        ? undefined
        : { cellOutput: { type }, outputData: ccc.hexFrom(data) },
  };
  const proof = await fetchProof(ckb, service, type.hash(), request);
  assert.equal(proof.proof, raw);
  assert.equal(calls, 2);
  for (const change of [{ index: 2 }, { height: 18 }, { depth: 3 }])
    await assert.rejects(
      fetchProof(ckb, service, type.hash(), { ...request, ...change }),
    );
  await assert.rejects(fetchProof(ckb, service, h("11".repeat(32)), request));
  await assert.rejects(
    fetchProof(
      ckb,
      async () => ({ spv_client: point, proof: "0x" }),
      type.hash(),
      request,
    ),
  );
  assert.throws(() => decodeClient("0x00"));
});
test("section 5 known and unknown Bitcoin funding inputs", () => {
  const wrong = h(
    a.previous_tx_stripped_hex.replace("c820030000", "c920030000"),
  );
  assert.throws(() => checkPayer(tx, 0, wrong, h(a.payer_pkh_hex), false));
  assert.throws(() =>
    buildPsbt(
      cell,
      purpose,
      [input, input],
      [outputs[0], { ...outputs[1], amount: 405000n }],
      500n,
    ),
  );
  const flag = parseBitcoin(h(a.signed_tx_hex));
  flag.inputs[0].witness[0][flag.inputs[0].witness[0].length - 1] = 2;
  assert.throws(() =>
    checkPayer(flag, 0, input.previousTx, h(a.payer_pkh_hex), true),
  );
  assert.throws(() =>
    checkPayer(tx, 0, input.previousTx, h("00".repeat(20)), false),
  );
});
test("group queries align the tip and retry every proof on rotation", async () => {
  const { fetchProofGroup } = await import("../dist/index.js");
  const type = ccc.Script.from({
    codeHash: h("33".repeat(32)),
    hashType: "type",
    args: "0x",
  });
  const data = new Uint8Array(113);
  data[37] = 30;
  const client = {
    getCellLiveNoCache: async () => ({
      cellOutput: { type },
      outputData: ccc.hexFrom(data),
    }),
  };
  const queries = [
    { txid: tx.txid, height: 10, index: 1, depth: 0 },
    { txid: tx.txid, height: 25, index: 0, depth: 5 },
  ];
  const calls = [];
  const service = async (q) => {
    calls.push(q);
    return {
      spv_client: {
        tx_hash: cell.outPoint.txHash,
        index: calls.length === 1 ? "0x1" : "0x2",
      },
      proof: ccc.hexFrom(
        proofCodec.encode({ ...q, transactionProof: "0x01", headers: [] }),
      ),
    };
  };
  const group = await fetchProofGroup(client, service, type.hash(), queries);
  assert.equal(group.proofs.length, 2);
  assert.equal(group.dep.outPoint.index, 2n);
  assert.deepEqual(
    calls.map((q) => q.depth),
    [20, 5, 20, 5],
  );
  await assert.rejects(fetchProofGroup(client, service, type.hash(), []));
  let i = 0;
  await assert.rejects(
    fetchProofGroup(
      client,
      async (q) => ({
        ...(await service(q)),
        spv_client: {
          tx_hash: cell.outPoint.txHash,
          index: ++i % 2 ? "0x1" : "0x2",
        },
      }),
      type.hash(),
      queries,
    ),
    /rotated/,
  );
  await assert.rejects(
    fetchProofGroup(client, service, type.hash(), [
      { ...queries[0], height: 0xffffffff, depth: 1 },
    ]),
  );
});
test("block reader checks the coinbase, locates all marked transactions and rejects reorgs", async () => {
  const { readCoinbase, scanCommitments } = await import("../dist/index.js");
  const coinbase = h(readFileSync("./test/vectors/genesis.hex", "utf8").trim());
  const block = {
    hash: "ab".repeat(32),
    transactions: [coinbase, h(a.signed_tx_hex)],
  };
  const source = { block: async () => block, hash: async () => block.hash };
  const found = await readCoinbase(source, 0);
  assert.equal(found.index, 0);
  assert.equal(found.txid, parseBitcoin(coinbase).txid);
  const matches = await scanCommitments(source, 2, 3, cell, purpose);
  assert.deepEqual(
    matches.map((m) => [m.height, m.index]),
    [
      [3, 1],
      [2, 1],
    ],
  );
  await assert.rejects(
    readCoinbase({ ...source, hash: async () => "00".repeat(32) }, 0),
    /reorg/,
  );
  await assert.rejects(
    readCoinbase(
      {
        ...source,
        block: async () => ({ ...block, transactions: [h(a.signed_tx_hex)] }),
      },
      0,
    ),
    /coinbase/,
  );
  await assert.rejects(scanCommitments(source, 3, 2, cell), /range/);
});
test("read a mined Testnet4 coinbase with a nonstandard signed version", async () => {
  const coin = JSON.parse(readFileSync("./test/vectors/testnet4-165526.json"));
  const { readCoinbase } = await import("../dist/index.js");
  const source = {
    hash: async () => coin.block,
    block: async () => ({ hash: coin.block, transactions: [h(coin.raw)] }),
  };
  const seen = await readCoinbase(source, coin.height);
  assert.equal(seen.txid, coin.txid);
  assert.equal(parseBitcoin(seen.stripped).txid, coin.txid);
  assert.equal(seen.stripped.slice(2, 10), coin.raw.slice(0, 8));
  assert.equal(seen.inputs[0].vout, 0xffffffff);
  assert.throws(() => parseBitcoin(h(coin.raw.slice(0, -2))));
});
