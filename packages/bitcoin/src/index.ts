import { ccc, mol } from "@ckb-ccc/core";
import { Transaction } from "@scure/btc-signer";
import { secp256k1 } from "@noble/curves/secp256k1.js";

export type Reference = { outPoint: ccc.OutPointLike; blockHash: ccc.Hex };
export type Payment = { vout: number; recipient?: ccc.ScriptLike };
export type Output = { script: ccc.Hex; amount: bigint };
export type Funding = { previousTx: ccc.Hex; vout: number; sequence?: number };
const marker = "0x6a2442544343";
const max = 2100000000000000n;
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
/** The wallet chooses spendable inputs. Output order and exact fee are part of the request. */
export function buildPsbt(
  ref: Reference,
  payment: Payment | undefined,
  inputs: Funding[],
  outputs: Output[],
  fee: bigint,
): ccc.Hex {
  const tx = new Transaction({ ...options, version: 2 });
  requireThat(inputs.length > 0 && fee >= 0n, "missing funds");
  const seen = new Set<string>();
  let total = 0n;
  for (const i of inputs) {
    const prev = parseBitcoin(i.previousTx),
      out = prev.outputs[index(i.vout)];
    const id = prev.txid + ":" + i.vout;
    requireThat(out && !seen.has(id), "missing or duplicate funding output");
    seen.add(id);
    total += out.amount;
    requireThat(total <= max, "funding exceeds Bitcoin supply");
    const script = ccc.bytesFrom(out.script),
      witness =
        script.length >= 4 &&
        script.length <= 42 &&
        script[1] === script.length - 2 &&
        (script[0] === 0 || (script[0]! >= 81 && script[0]! <= 96));
    tx.addInput({
      txid: prev.txid,
      index: i.vout,
      sequence: index(i.sequence ?? 0xfffffffd),
      nonWitnessUtxo: ccc.bytesFrom(i.previousTx),
      ...(witness ? { witnessUtxo: { amount: out.amount, script } } : {}),
    });
  }
  if (payment)
    requireThat(outputs[index(payment.vout)], "missing payment output");
  for (const out of outputs) {
    requireThat(
      out.amount >= 0n &&
        (!payment || !ccc.hexFrom(out.script).startsWith(marker)),
      "invalid or marked payment output",
    );
    total -= out.amount;
    tx.addOutput({ amount: out.amount, script: ccc.bytesFrom(out.script) });
  }
  requireThat(total === fee, "fee mismatch");
  tx.addOutput({
    amount: 0n,
    script: ccc.bytesFrom(commitmentScript(ref, payment)),
  });
  return ccc.hexFrom(tx.toPSBT());
}
export function assertSignedPsbt(unsigned: ccc.Hex, signed: ccc.Hex) {
  const before = Transaction.fromPSBT(ccc.bytesFrom(unsigned), options);
  const after = Transaction.fromPSBT(ccc.bytesFrom(signed), options);
  requireThat(
    ccc.hexFrom(before.unsignedTx) === ccc.hexFrom(after.unsignedTx),
    "wallet changed payment",
  );
  if (!after.isFinal) after.finalize();
  return parseBitcoin(ccc.hexFrom(after.extract()));
}

export function decodeClient(raw: ccc.Hex) {
  const b = ccc.bytesFrom(raw);
  requireThat(b.length === 113, "invalid SPV Client");
  const first = mol.Uint32.decode(b.slice(33, 37)),
    height = mol.Uint32.decode(b.slice(37, 41));
  requireThat(first <= height, "invalid SPV range");
  return {
    id: b[0]!,
    hash: ccc.hexFrom(b.slice(1, 33).reverse()).slice(2),
    first,
    height,
  };
}
export const proofCodec = mol.table({
  index: mol.Uint32,
  height: mol.Uint32,
  transactionProof: mol.Bytes,
  headers: mol.vector(mol.array(mol.Byte, 72)),
});
export type ProofQuery = {
  txid: string;
  height: number;
  index: number;
  depth: number;
};
export type ProofService = (q: ProofQuery) => Promise<{
  spv_client: { tx_hash: ccc.Hex; index: string };
  proof: ccc.Hex;
}>;
export function proofRpc(
  url: string,
  send: typeof fetch = fetch,
): ProofService {
  return async (q) => {
    const response = await send(url, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({
        jsonrpc: "2.0",
        id: 1,
        method: "getTxProof",
        params: [q.txid, q.index, q.depth],
      }),
      redirect: "error",
      signal: AbortSignal.timeout(30000),
    });
    requireThat(response.ok, "proof HTTP failure");
    const r = await response.json();
    requireThat(r?.id === 1 && !r.error && r.result, "proof RPC failure");
    return r.result;
  };
}
/** Resolve a live dependency and check instance, range and proof position. The lock verifies inclusion. */
export async function fetchProof(
  ckb: Pick<ccc.Client, "getCellLiveNoCache">,
  service: ProofService,
  instance: ccc.Hex,
  q: ProofQuery,
) {
  hash(instance);
  index(q.index);
  index(q.height);
  index(q.depth);
  index(q.height + q.depth);
  requireThat(/^[0-9a-f]{64}$/.test(q.txid), "invalid txid");
  for (let i = 0; i < 3; i++) {
    const r = await service(q),
      p = proofCodec.decode(r.proof);
    requireThat(
      p.index === q.index &&
        p.height === q.height &&
        ccc.bytesFrom(p.transactionProof).length > 0,
      "proof position mismatch",
    );
    const outPoint = ccc.OutPoint.from({
      txHash: r.spv_client.tx_hash,
      index: r.spv_client.index,
    });
    const cell = await ckb.getCellLiveNoCache(outPoint, true, true);
    if (!cell) continue;
    requireThat(
      cell.cellOutput.type?.hash() === instance,
      "wrong SPV instance",
    );
    const client = decodeClient(cell.outputData);
    requireThat(
      client.first <= q.height && client.height >= q.height + q.depth,
      "insufficient depth",
    );
    return {
      proof: r.proof,
      client,
      dep: ccc.CellDep.from({ outPoint, depType: "code" }),
    };
  }
  throw Error("SPV client rotated");
}

/** Align all requested depths to one tip. A rotation invalidates the entire set.
 * The consumer still authenticates each txid and proof inside its contract. */
export async function fetchProofGroup(
  ckb: Pick<ccc.Client, "getCellLiveNoCache">,
  service: ProofService,
  instance: ccc.Hex,
  queries: readonly ProofQuery[],
) {
  requireThat(queries.length > 0, "empty proof group");
  const tip = queries.reduce(
    (t, q) => Math.max(t, index(index(q.height) + index(q.depth))),
    0,
  );
  const aligned = queries.map((q) => ({ ...q, depth: tip - q.height }));
  for (let attempt = 0; attempt < 3; attempt++) {
    const result = await Promise.all(
      aligned.map((q) => fetchProof(ckb, service, instance, q)),
    );
    const { client, dep } = result[0]!;
    if (result.some((p) => !p.dep.outPoint.eq(dep.outPoint))) continue;
    const live = await ckb.getCellLiveNoCache(dep.outPoint, true, true);
    if (!live) continue;
    requireThat(
      live.cellOutput.type?.hash() === instance,
      "wrong SPV instance",
    );
    const current = decodeClient(live.outputData);
    requireThat(
      current.height === client.height &&
        current.hash === client.hash &&
        current.first === client.first,
      "inconsistent client",
    );
    return { dep, client, proofs: result.map((p) => p.proof) };
  }
  throw Error("SPV client rotated during group lookup");
}

export interface BitcoinBlocks {
  block(
    height: number,
  ): Promise<{ hash: string; transactions: readonly ccc.Hex[] }>;
  hash(height: number): Promise<string>;
}
async function canonical(source: BitcoinBlocks, height: number) {
  const block = await source.block(index(height));
  requireThat(
    /^[a-f0-9]{64}$/.test(block.hash) && block.transactions.length,
    "invalid block",
  );
  requireThat((await source.hash(height)) === block.hash, "Bitcoin reorg");
  return block;
}
export async function readCoinbase(source: BitcoinBlocks, height: number) {
  const block = await canonical(source, height);
  const tx = parseBitcoin(block.transactions[0]!);
  requireThat(
    tx.inputs.length === 1 &&
      tx.inputs[0]!.txid === "0".repeat(64) &&
      tx.inputs[0]!.vout === 0xffffffff,
    "not a coinbase",
  );
  return { ...tx, height, index: 0, blockHash: block.hash };
}

/** Descending inclusive scan. Fail on missing blocks or a changed chain tip. */
export async function scanCommitments(
  source: BitcoinBlocks,
  first: number,
  last: number,
  ref: Reference,
  payment?: Payment,
) {
  requireThat(index(first) <= index(last), "invalid block range");
  const expected = commitmentScript(ref, payment);
  const tip = await source.hash(last);
  const matches = [];
  for (let height = last; height >= first; height--) {
    const block = await canonical(source, height);
    for (const [position, raw] of block.transactions.entries()) {
      const tx = parseBitcoin(raw);
      if (!tx.outputs.some((o) => o.script === expected)) continue;
      if (payment) checkCommitment(tx, ref, payment);
      matches.push({ ...tx, height, index: position, blockHash: block.hash });
    }
  }
  requireThat(tip === (await source.hash(last)), "Bitcoin reorg");
  return matches;
}
