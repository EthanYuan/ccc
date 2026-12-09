import { ccc } from "@ckb-ccc/core";
import { Transaction } from "@scure/btc-signer";
import { secp256k1 } from "@noble/curves/secp256k1.js";

export type Reference = { outPoint: ccc.OutPointLike; blockHash: ccc.Hex };
export type Payment = { vout: number; recipient?: ccc.ScriptLike };
export type Output = { script: ccc.Hex; amount: bigint };
const marker = "0x6a2442544343";
function requireThat(ok: unknown, reason: string): asserts ok {
  if (!ok) throw Error(reason);
}
function index(n: number) {
  requireThat(
    Number.isInteger(n) && n >= 0 && n <= 0xffffffff,
    "invalid uint32",
  );
  return n;
}
function hash(s: ccc.Hex) {
  requireThat(/^0x[0-9a-f]{64}$/i.test(s), "invalid hash");
  return ccc.bytesFrom(s);
}

/** The seal omits the output index. A payment may additionally bind a full CKB script. */
export function commitment(ref: Reference, payment?: Payment): ccc.Hex {
  const p = ccc.OutPoint.from(ref.outPoint);
  index(Number(p.index));
  hash(p.txHash);
  const payload = payment
    ? ccc.bytesConcat(
        [payment.recipient ? 3 : 2],
        p.toBytes(),
        hash(ref.blockHash),
        ccc.numToBytes(index(payment.vout), 4),
        payment.recipient ? ccc.Script.from(payment.recipient).hash() : [],
      )
    : ccc.bytesConcat([1], p.toBytes(), hash(ref.blockHash));
  return ccc.hashCkb(
    ccc.bytesConcat(ccc.bytesFrom("ckb-btc/commit/v0", "utf8"), payload),
  );
}
export function commitmentScript(ref: Reference, payment?: Payment): ccc.Hex {
  return ccc.hexFrom(ccc.bytesConcat(marker, commitment(ref, payment)));
}
const options = { allowUnknownOutputs: true, allowUnknownInputs: true };
export function parseBitcoin(raw: ccc.Hex) {
  const tx = Transaction.fromRaw(ccc.bytesFrom(raw), {
    ...options,
    // Mined transactions may use arbitrary int32 versions. PSBT policy stays strict.
    allowUnknownVersion: true,
    disableScriptCheck: true,
  });
  const stripped = tx.toBytes(true, false);
  requireThat(
    tx.inputsLength && tx.outputsLength && stripped.length !== 64,
    "invalid Bitcoin transaction",
  );
  const outputs: Output[] = Array.from({ length: tx.outputsLength }, (_, i) => {
    const out = tx.getOutput(i);
    requireThat(out.script && out.amount !== undefined, "missing output");
    return { script: ccc.hexFrom(out.script), amount: out.amount };
  });
  const inputs = Array.from({ length: tx.inputsLength }, (_, i) => {
    const input = tx.getInput(i);
    requireThat(input.txid && input.index !== undefined, "missing outpoint");
    return {
      txid: ccc.hexFrom(input.txid).slice(2),
      vout: input.index,
      witness: input.finalScriptWitness ?? [],
    };
  });
  return { txid: tx.id, stripped: ccc.hexFrom(stripped), inputs, outputs };
}
export type Parsed = ReturnType<typeof parseBitcoin>;
export function checkCommitment(tx: Parsed, ref: Reference, payment?: Payment) {
  const marked = tx.outputs.filter((o) => o.script.startsWith(marker));
  requireThat(
    !payment ||
      (marked.length === 1 &&
        tx.outputs[payment.vout] &&
        !tx.outputs[payment.vout]!.script.startsWith(marker)),
    "ambiguous payment",
  );
  requireThat(
    marked.some((o) => o.script === commitmentScript(ref, payment)),
    "commitment mismatch",
  );
}
/** Bind the outpoint to a native SegWit key. For signed recipients, verify the entire SIGHASH_ALL message. */
export function checkPayer(
  tx: Parsed,
  vin: number,
  previous: ccc.Hex,
  pkh: ccc.Hex,
  authorize: boolean,
) {
  const input = tx.inputs[index(vin)],
    prev = parseBitcoin(previous);
  requireThat(input && input.txid === prev.txid, "previous txid mismatch");
  const spent = prev.outputs[input.vout];
  requireThat(
    pkh.length === 42 && spent && spent.script === "0x0014" + pkh.slice(2),
    "wrong P2WPKH input",
  );
  if (!authorize) return undefined;
  const [sig, key] = input.witness;
  requireThat(
    input.witness.length === 2 &&
      sig &&
      key &&
      sig.at(-1) === 1 &&
      key.length === 33 &&
      ccc.hexFrom(ccc.btcEcdsaPublicKeyHash(key)) === pkh,
    "invalid authorization key or signature type",
  );
  const t = Transaction.fromRaw(ccc.bytesFrom(tx.stripped), options);
  const msg = t.preimageWitnessV0(
    vin,
    ccc.bytesConcat("0x76a914", pkh, "0x88ac"),
    1,
    spent.amount,
  );
  requireThat(
    secp256k1.verify(sig.slice(0, -1), msg, key, {
      format: "der",
      prehash: false,
    }),
    "invalid SIGHASH_ALL",
  );
  return { pubkey: ccc.hexFrom(key), signature: ccc.hexFrom(sig) };
}
