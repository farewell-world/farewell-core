# Farewell Delivery Proof Structure

This document explains the Farewell delivery proof architecture: the delivery package and its commitment, the zk-email
circuit, the contract verification flow, and the data structures that bridge the off-chain claimer tools with on-chain
verification.

## Overview

A rewarded message pays its claimer only after a Groth16 proof (built on the zk-email framework) shows that:

1. A DKIM-signed email was sent by a trusted provider key (DKIM signature verification).
2. Its `To:` header contains a recipient whose salted Poseidon hash is stored on-chain.
3. Its signed body contains the message's **delivery package**: the on-chain key share `s`, the ciphertext digest
   `keccak256(C)`, and the scheme identifiers, bound to the message identifier. The package hashes to the **delivery
   commitment** that the sender stored at creation.

Point 3 is what makes the proof meaningful: the package contains `s`, which is secret until release, so a valid proof
implies that `s` was actually delivered. A proof over public metadata alone (for example a hash of the ciphertext) does
not verify. Since `s` is a uniform 128-bit value, the commitment reveals nothing about the plaintext.

## Delivery Package and Commitment

The package is a single fixed-width ASCII line (174 bytes, lowercase hex, no `0x`):

```
Farewell-Package: v1:<sender>:<index>:<s>:<ctHash>:<enc>:<kdf>
```

| Field    | Width  | Meaning                                                             |
| -------- | ------ | ------------------------------------------------------------------- |
| `sender` | 40 hex | Message owner's Ethereum address                                    |
| `index`  | 8 hex  | Message index in the owner's message array (uint32)                 |
| `s`      | 32 hex | On-chain key share `s` (128-bit, big-endian)                        |
| `ctHash` | 64 hex | `keccak256(C)`, where `C` is the stored payload bytes (`m.payload`) |
| `enc`    | 2 hex  | Payload cipher: `01` = AES-128-GCM                                  |
| `kdf`    | 2 hex  | Recipient share: `00` = random `s'`, `01` = `SHAKE128(passphrase)`  |

`enc`/`kdf` are derived from the on-chain `cryptoScheme` string: `""` or `"AES-128-GCM"` gives `01/00`,
`"AES-128-GCM;SHAKE128"` gives `01/01`.

The commitment is

```
deliveryCommitment = PoseidonModular(PackBytes(line))
```

`PackBytes` packs the 174 bytes little-endian into `ceil(174/31) = 6` BN254 field elements, so this is a single
`Poseidon(6)`. The value is a native field element, stored on-chain as `bytes32` (`m.deliveryCommitment`) and emitted by
the circuit as `publicSignals[2]`.

Example (checked against the circuit witness):

```
line = Farewell-Package: v1:70997970c51812dc3a010c7d01b50e0d17dc79c8:00000003:0123456789abcdef0011223344556677:d4fd4e189132273036449fc9e11198c739161b4c0116a9a2dccdfa1c492006f1:01:01
cm   = 18352845072214692923367189201388938440120396020658475521867075969706756090292
```

Reference implementations: `packages/site/lib/delivery/package.ts` (site), `test/helpers/deliveryPackage.ts` (contract
tests), `tools/prove_zkemail.mjs` and `farewell_claimer.py` (claimer).

**Sender side.** The sender knows `s` (it computed the XOR split client-side), the ciphertext `C`, and the index the
message will receive (`messageCount(sender)` before the add). It computes `deliveryCommitment` and passes it to
`addMessageWithReward` / `addMessageWithConfidentialReward`. The index must be read immediately before sending; a
concurrent add from the same account would shift it and make the message unprovable.

**Why not hash `C` in-circuit, or use the DKIM `bh=` value.** `C` can reach 10 KB, far beyond `maxBodyLength = 1024`, so
it enters the package only through `keccak256(C)`. Using the DKIM body hash as the commitment is not possible because
the sender cannot predict the canonical body bytes a provider will sign (MIME boundaries, quoted-printable encoding,
footers).

## Delivery Email Body

The claimer sends a plain-text email to each recipient. The body contains the ciphertext (for convenience; it is also
recoverable from the chain) and ends with the package line:

```
A Farewell message has been released to you. ...

Farewell-Ciphertext:
<hex(C), wrapped at 64 characters per line>

Farewell-Package: v1:<sender>:<index>:<s>:<ctHash>:<enc>:<kdf>
```

The package line must be the last content of the text body and must appear verbatim (lowercase hex). The prover
precomputes the SHA-256 state of everything before the line (`shaPrecomputeSelector = "Farewell-Package: "`), so only
the tail enters the circuit. Quoted-printable soft line breaks inside the line are allowed; the circuit removes them
before extraction.

## End-to-End Flow

```
1. MESSAGE CREATION (sender)
   Encrypt payload C = AES-128-GCM(sk, m), split sk = s XOR s'
   Store recipientEmailHashes[i] = Poseidon(PackBytes(email_i), sender)
   Store deliveryCommitment = Poseidon6(PackBytes(package line))

2. RELEASE
   User marked deceased; message becomes claimable

3. CLAIM & RETRIEVE (claimer)
   claim() grants FHEVM decryption rights on s; retrieve() returns C
   Claimer decrypts s, rebuilds the package line, checks it hashes to
   deliveryCommitment, downloads the claim package JSON

4. SEND & PROVE (claimer tool)
   Email each recipient: C + package line
   Save the DKIM-signed .eml, generate the Groth16 proof

5. PROOF SUBMISSION
   proveDelivery(user, messageIndex, recipientIndex, proof) per recipient
   Bitmap updated for each proven recipient

6. REWARD
   When all recipients are proven, claimReward()
```

## Claim Package (Input to Claimer)

```json
{
  "version": 3,
  "type": "farewell-claim-package",
  "owner": "0x1234567890123456789012345678901234567890",
  "messageIndex": 0,
  "recipients": ["alice@example.com"],
  "skShare": "1234567890...",
  "encryptedPayload": "0x...",
  "contentHash": "0x...",
  "deliveryPackage": "Farewell-Package: v1:...",
  "deliveryCommitment": "0x...",
  "subject": "Farewell Message",
  "cryptoScheme": "AES-128-GCM;SHAKE128",
  "senderName": "Alice"
}
```

- `skShare`: decrypted on-chain share `s`
- `encryptedPayload`: AES-128-GCM packed format `0x` + IV(12) + ciphertext + tag (this is `C`)
- `contentHash`: the on-chain message hash `m.hash` (informational; not used by the proof)
- `deliveryPackage`, `deliveryCommitment`: the line to email and its commitment, computed by the UI from `owner`,
  `messageIndex`, `skShare`, `encryptedPayload`, `cryptoScheme`. Tools recompute and check them.

## Circuit: FarewellDelivery (v3)

`circuits/farewell_delivery.circom` wraps `@zk-email/circuits::EmailVerifier` (with `removeSoftLineBreaks = 1`).

**Parameters:**
`maxHeadersLength=1024, maxBodyLength=1024, maxRecipientBytes=256, n=121, k=17, markerLen=21, packageLen=174`

**Private Farewell inputs:** `recipientEmailStart`, `recipientEmailLength`, `packageStart` (offset of
`Farewell-Package: v1:` in the decoded body), plus the standard EmailVerifier inputs.

| Index | Signal               | Computation                                                                                      | On-chain check                  |
| ----- | -------------------- | ------------------------------------------------------------------------------------------------ | ------------------------------- |
| `[0]` | `recipientHash`      | `PoseidonModular(PackBytes(To: value) ‖ senderAddress)`, value anchored to the signed `to:` line | `== m.recipientEmailHashes[i]`  |
| `[1]` | `dkimKeyHash`        | `EmailVerifier.pubkeyHash` over the RSA modulus chunks                                           | `_isTrustedDkimKey(pubkeyHash)` |
| `[2]` | `deliveryCommitment` | `PoseidonModular(PackBytes(174 decoded body bytes at packageStart))`, prefix checked             | `== m.deliveryCommitment`       |
| `[3]` | `senderAddress`      | public input                                                                                     | `== uint160(user)`              |

**Salted Recipient Hash.** Salting with the sender address prevents cross-user dictionary attacks on recipient
commitments.

**Recipient To: Binding.** The recipient bytes are revealed from the DKIM-signed header at `recipientEmailStart` and
pinned to the `To:` field value. Under relaxed header canonicalization field names are lowercased and whitespace around
the colon is removed, so the circuit requires the three bytes before the value to be `to:`, preceded by CRLF (or at
header offset 0), and the value to be followed by CRLF. The value cannot contain CR or LF because its hash must equal
the sender's commitment to a plain address. Hence a proof verifies only if the signed `To:` line is exactly
`to:<recipient>`; an address placed in `Subject:`, `Reply-To:`, or next to other `To:` recipients does not verify. The
claimer must send with the bare recipient address as the only `To:` value. Without this binding a claimer could put the
address in any signed header and mail itself.

**Package Body Binding.** `RevealSubstring` constrains the 174 revealed bytes to equal the decoded body at
`packageStart`; `RemoveSoftLineBreaks` constrains the decoded body to be the soft-line-break-free version of the
DKIM-hashed body; the prefix `Farewell-Package: v1:` is checked; the bytes are packed and hashed. The body padding
beyond `emailBodyLength` is constrained to zero, so the line cannot be placed outside the signed body.

**Size.** 1,980,462 non-linear + 728,572 linear constraints (circom 2.2.3), within a 2^22 Powers of Tau. The header-wide
uniqueness scan of earlier versions is gone: the To: anchoring makes it unnecessary for soundness.

## Contract Verification

`FarewellExtension._verifyZkEmailProof(proof, m, recipientIndex, user)` checks, in order: at least 4 public signals;
`[0]` equals the stored recipient hash; `[1]` is a trusted DKIM key; `[2]` equals `m.deliveryCommitment`; `[3]` equals
the owner address; the Groth16 verifier accepts. On success `proveDelivery` sets bit `recipientIndex` of
`provenRecipientsBitmap` and emits `DeliveryProven`. `claimReward` requires all bits set.

`resetClaim` (after the 72 h delivery deadline) reverts with `DeliveryAlreadyProven` when every recipient is already
proven, so a third party cannot reset a completed delivery and collect the reward. Otherwise it clears partial proofs,
so the next claimer must prove every recipient itself.

## DeliveryProofJson Format

```json
{
  "version": 1,
  "type": "farewell-delivery-proof",
  "owner": "0x1234567890123456789012345678901234567890",
  "messageIndex": 0,
  "recipients": [
    {
      "recipientIndex": 0,
      "email": "alice@example.com",
      "proof": {
        "pA": ["0x...", "0x..."],
        "pB": [
          ["0x...", "0x..."],
          ["0x...", "0x..."]
        ],
        "pC": ["0x...", "0x..."],
        "publicSignals": ["0x<recipientHash>", "0x<dkimKeyHash>", "0x<deliveryCommitment>", "0x<senderAddress>"]
      }
    }
  ]
}
```

## DKIM Key Registry

Trusted DKIM public key hashes are seeded on-chain via `setTrustedDkimKey(bytes32(0), hash, true)`. The hashes are
`PoseidonLarge(121, 17)` of the RSA modulus, the same hash the circuit produces via `EmailVerifier.pubkeyHash`.
Rotation: `scripts/fetch-dkim-keys.ts --refresh`, then `wire-zkemail.ts`.

## Prover Integration (FAREWELL_PROVER_CMD)

The claimer shells out to `FAREWELL_PROVER_CMD` per recipient:

- **stdin**: one JSON line `{"recipient", "senderAddress", "deliveryCommitment"}` followed by the raw .eml.
- **stdout**: `{pA, pB, pC, publicSignals}` with the 4 signals
  `[recipientHash, dkimKeyHash, deliveryCommitment, senderAddress]`.

The reference implementation is `tools/prove_zkemail.mjs` in farewell-claimer. It locates the package line in the
decoded body, checks that it hashes to `deliveryCommitment` before proving, and uses
`shaPrecomputeSelector: "Farewell-Package: "`. It needs `tools/artifacts/farewell_delivery.wasm` and
`farewell_delivery_final.zkey` built from the v3 circuit.

## Security Properties

**Proven (sending level):**

- The email was signed by a trusted DKIM key (DKIM unforgeability, trusted key registry)
- The `To:` header contains a committed recipient
- The signed body contains the delivery package of this message, including `s` (collision resistance of Poseidon,
  Groth16 knowledge soundness)
- The proof is bound to this sender and message index (they are inside the package)

**Not proven:**

- That the recipient read the email or that the provider delivered it to the inbox
- That the recipient holds `s'`
- Anything about the plaintext (by design; the commitment is independent of it)

## Related Documentation

- [Claimer User Guide](./claimer-guide.md) — Step-by-step workflow
- [zk.email Documentation](https://docs.zk.email/) — Circuit design and verification
