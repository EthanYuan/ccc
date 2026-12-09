import { ccc } from "@ckb-ccc/core";

export type Reference = { outPoint: ccc.OutPointLike; blockHash: ccc.Hex };
export type Payment = { vout: number; recipient?: ccc.ScriptLike };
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
