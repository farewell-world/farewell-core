/**
 * Reference implementation of the Farewell delivery package and its
 * commitment, matching circuits/farewell_delivery.circom (v3).
 *
 *   line = "Farewell-Package: v1:<sender>:<index>:<s>:<ctHash>:<enc>:<kdf>"
 *          (174 ASCII bytes, lowercase hex, fixed width)
 *   cm   = PoseidonModular(PackBytes(line))  = Poseidon6(6 x 31-byte LE chunks)
 *
 * The site (packages/site/lib/delivery/package.ts) and the claimer tools
 * implement the same definition.
 */
import { ethers } from "ethers";
import { poseidon6 } from "poseidon-lite";

export const DELIVERY_PACKAGE_PREFIX = "Farewell-Package: v1:";
export const DELIVERY_PACKAGE_LENGTH = 174;
export const ENC_AES_128_GCM = 0x01;
export const KDF_RANDOM = 0x00;
export const KDF_SHAKE128 = 0x01;

const PACK_SIZE = 31;

function hexField(value: bigint, width: number): string {
  const h = value.toString(16);
  if (h.length > width) throw new Error(`value does not fit in ${width} hex chars`);
  return h.padStart(width, "0");
}

export function buildDeliveryPackage(opts: {
  sender: string;
  index: number | bigint;
  s: bigint;
  ciphertext: ethers.BytesLike;
  enc?: number;
  kdf?: number;
}): string {
  const sender = ethers.getAddress(opts.sender).slice(2).toLowerCase();
  const ctHash = ethers.keccak256(opts.ciphertext).slice(2).toLowerCase();
  const line =
    DELIVERY_PACKAGE_PREFIX +
    [
      sender,
      hexField(BigInt(opts.index), 8),
      hexField(opts.s, 32),
      ctHash,
      hexField(BigInt(opts.enc ?? ENC_AES_128_GCM), 2),
      hexField(BigInt(opts.kdf ?? KDF_RANDOM), 2),
    ].join(":");
  if (line.length !== DELIVERY_PACKAGE_LENGTH) throw new Error(`bad package length ${line.length}`);
  return line;
}

export function computeDeliveryCommitment(line: string): bigint {
  const bytes = ethers.toUtf8Bytes(line);
  if (bytes.length !== DELIVERY_PACKAGE_LENGTH) throw new Error(`bad package length ${bytes.length}`);
  const chunks: bigint[] = [];
  for (let i = 0; i < Math.ceil(DELIVERY_PACKAGE_LENGTH / PACK_SIZE); i++) {
    let acc = 0n;
    for (let j = 0; j < PACK_SIZE; j++) {
      const idx = i * PACK_SIZE + j;
      if (idx < bytes.length) acc += BigInt(bytes[idx]) << BigInt(8 * j);
    }
    chunks.push(acc);
  }
  return poseidon6(chunks);
}

export function deliveryCommitmentHex(line: string): string {
  return "0x" + computeDeliveryCommitment(line).toString(16).padStart(64, "0");
}
