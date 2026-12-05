import { shake128 } from "@noble/hashes/sha3";

/** Domain-separation tag of the recipient acknowledgement secret. */
export const ACK_DOMAIN = "farewell-ack-v1";

/**
 * Acknowledgement secret a = SHAKE128("farewell-ack-v1" || sk)[0..16), as a 128-bit big-endian integer.
 * sk is the 16-byte AES key (big-endian encoding of the 128-bit integer s XOR s').
 * Must match packages/site/lib/ack.ts.
 */
export function deriveAck(sk: bigint): bigint {
  const tag = new TextEncoder().encode(ACK_DOMAIN);
  const skBytes = new Uint8Array(16);
  let v = sk;
  for (let i = 15; i >= 0; i--) {
    skBytes[i] = Number(v & 0xffn);
    v >>= 8n;
  }
  const input = new Uint8Array(tag.length + 16);
  input.set(tag, 0);
  input.set(skBytes, tag.length);
  let out = 0n;
  for (const b of shake128(input, { dkLen: 16 })) out = (out << 8n) | BigInt(b);
  return out;
}
