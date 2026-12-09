import assert from "node:assert/strict";
import test from "node:test";
import { readFileSync } from "node:fs";
import { ccc } from "@ckb-ccc/core";
import {
  commitment,
  parseBitcoin,
  checkCommitment,
  checkPayer,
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
