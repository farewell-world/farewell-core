# farewell-core / circuits

The Groth16 circuit that backs Farewell's `proveDelivery` flow lives here. The claimer (`farewell-claimer`) uses it to
prove a DKIM-signed email was delivered to a specific recipient; the Farewell contract verifies the proof on-chain
before accepting a `claimReward` call.

This directory contains the circuit source. All build artifacts (`.r1cs`, `.wasm`, `.zkey`, `verification_key.json`) are
**not** committed (see `.gitignore`) — they're regenerated from source on demand, and the final proving/verification
artifacts for each circuit version are published alongside the corresponding release.

## Files

- `farewell_delivery.circom` — the circuit (~200 lines). Wraps `@zk-email/circuits::EmailVerifier` with
  Farewell-specific signal extraction (salted recipient Poseidon hash, delivery-package commitment).
- `build.sh` — compiles the circuit and prints the constraint count.
- `setup.sh` — downloads the Hermez Powers of Tau Phase 1 file and runs the single-party Phase 2 contribution.
- `README.md` — this file.
- `.gitignore` — everything in `build/` and any `.ptau` file.

## Public signals

The circuit emits three public outputs followed by one public input, in order — these are the `publicSignals` array the
Farewell contract inspects in `FarewellExtension.sol::_verifyZkEmailProof`:

| Index | Signal               | Source                                                                                                                                                                                | On-chain check                                                                      |
| ----- | -------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ----------------------------------------------------------------------------------- |
| `[0]` | `recipientHash`      | `PoseidonModular(PackBytes(recipientEmail) ‖ senderAddress)`; `recipientEmail` must be the full value of the signed `To:` header (canonical line `to:<recipientEmail>` between CRLFs) | `publicSignals[0] == m.recipientEmailHashes[recipientIndex]`                        |
| `[1]` | `dkimKeyHash`        | `EmailVerifier.pubkeyHash` — native `Poseidon` over the RSA pubkey chunks                                                                                                             | `_isTrustedDkimKey(publicSignals[1])` (membership in `trustedDkimKeys[bytes32(0)]`) |
| `[2]` | `deliveryCommitment` | `PoseidonModular(PackBytes(packageLine))` over the 174-byte package line in the DKIM-signed body                                                                                      | `publicSignals[2] == m.deliveryCommitment`                                          |
| `[3]` | `senderAddress`      | public input                                                                                                                                                                          | `publicSignals[3] == uint160(user)`                                                 |

### Delivery package binding (v3)

The sender commits, at message creation, to the package the claimer must deliver. The package is one fixed-width ASCII
line (lowercase hex, 174 bytes):

```
Farewell-Package: v1:<sender 40>:<index 8>:<s 32>:<keccak256(C) 64>:<enc 2>:<kdf 2>
```

`sender` and `index` identify the message, `s` is the on-chain key share (128 bits), `keccak256(C)` binds the stored
ciphertext `m.payload`, `enc` is `01` (AES-128-GCM) and `kdf` is `00` (random `s'`) or `01` (SHAKE128 passphrase
derivation). The stored value is `deliveryCommitment = PoseidonModular(PackBytes(line))`, i.e. one `Poseidon(6)` over
six 31-byte little-endian chunks.

The circuit reveals 174 bytes of the soft-line-break-decoded body at the prover-supplied offset `packageStart`, checks
the `Farewell-Package: v1:` prefix, packs and hashes the bytes, and outputs the result as `publicSignals[2]`. A valid
proof therefore shows that the DKIM-signed body contains `s`, not only public metadata, so a claimer cannot collect the
reward without sending the key share. Since `s` is uniform, the commitment reveals nothing about the plaintext.

The ciphertext `C` itself is not hashed in-circuit (it can reach 10 KB, far beyond `maxBodyLength`). The claimer places
`C` before the package line and the prover precomputes the SHA-256 state of everything before the line
(`shaPrecomputeSelector = "Farewell-Package: "`), so only the short tail enters the circuit.

## Prerequisites

- `circom` 2.1.x or 2.2.x on `PATH` (Rust binary — no npm install). Install from
  https://github.com/iden3/circom/releases, or via Cargo: `cargo install --git https://github.com/iden3/circom.git`.
- `node` with the dev dependencies installed: `npm ci` at the repo root. This installs `circomlib`,
  `@zk-email/circuits`, `@zk-email/helpers`, `snarkjs`, and `poseidon-lite`.
- About 4 GB free disk for the Phase 1 `.ptau` file (temporary — deleted after Phase 2 completes).

## Build

```bash
bash circuits/build.sh
```

This compiles to `circuits/build/farewell_delivery.{r1cs,sym}` and
`circuits/build/farewell_delivery_js/farewell_delivery.wasm`, then prints the constraint count. Last measured (v3 with
To: binding, circom 2.2.3): 1,980,462 non-linear + 728,572 linear constraints, 2,662,945 wires, requiring a Powers of
Tau of at least 2^22.

Test the To: header binding (needs only the wasm):

```bash
node --test circuits/test/to-header-binding.test.mjs
```

## Trusted setup

```bash
bash circuits/setup.sh
```

Downloads `powersOfTau28_hez_final_22.ptau` from the Hermez ceremony, runs `snarkjs groth16 setup`, contributes a
single-party randomness beacon, and exports `circuits/build/verification_key.json`.

The resulting `farewell_delivery_final.zkey` is large (~400 MB). It is not committed; it is published with the
corresponding release as a versioned asset, alongside `farewell_delivery.wasm` (~17 MB) and `verification_key.json` (~10
KB).

### Trust model

This is a single-party Phase 2 contribution. It is suitable for Sepolia POC work — the contribution randomness is an
identifier the user provides at setup time, and the only trust you need is "the deployer ran this once and threw away
the randomness". A production mainnet deployment would coordinate a multi-party ceremony with independent contributors
and publish the contribution transcript.

### Current Sepolia setup (4 Dec 2026)

`contracts/zkemail/FarewellGroth16Verifier.sol` holds the verification key of this setup; only the 14 VK constants
changed from the previous key.

- Circuit: `farewell_delivery.circom`, sha256 `b29b59ad2fb3c65365250b605946396c9df178504f9c8f2a7cb8a704261d8378`.
- Phase 1: `powersOfTau28_hez_final_22.ptau` (Hermez).
- Phase 2: single contribution named `farewell-testnet-poc-v3`, randomness from `openssl rand -hex 32`, not kept.
  Circuit hash
  `47d93baf 97a235f3 0e5e3095 207e7906 07af2198 3204290d 1e4fc61c fdea6d8e 801addc7 75205f1d ceb107a0 17db49d8 285e9e60 018e1168 3187a2b5 c8576cb6`,
  contribution hash
  `7fe36421 7d7e7018 7fda7b17 d086e781 919ecd99 7f3c6208 eae19ee6 ac93ab77 eec4c7dc cb4a806f 25fefb17 98ccf3d0 6b71efde 06b85bb1 d7787817 d8284ec8`.
- sha256 of the artifacts: `farewell_delivery_final.zkey`
  `9dabde5547dfe2faed9c03cf9cd82d1b114f4dc37096352a866731798900b0ee`, `verification_key.json`
  `f475892b3e6ecebc43b557ebcbfb9071f2d7e49cc0b504941be187dc9b2cc9eb`, `farewell_delivery.r1cs`
  `1f72885aaa25184d34c6f38550c8afcb46c1a984aa4847ec7aa2d974f3a7c217`, `farewell_delivery.wasm`
  `75a9bba64eee0aa262d4b903d08afe1e70a4ca3cd957e3cb801e5176663de7f8`.
- Sepolia: `FarewellGroth16Verifier` at `0xDE5B03ed2b070422fB8F551bB9552401128eb1D3` (inner `Groth16VerifierRaw`
  `0x09791017A21e3958Dbbfc7eB4Bd2d7F4b2829e0f`), wired into the core `0x2e54f11aA462750bF0fAAe78eeB986b838B44ffF`
  (redeployed 2026-12-04) with `setZkEmailVerifier`. It replaces `0x0A316335a46648F39676E6bCf4c67F53EF3F16e8`, whose key
  does not match the current circuit.

## Bounds and their justification

Declared in the `component main = FarewellDelivery(…)` line at the end of `farewell_delivery.circom`:

| Parameter           | Value   | Rationale                                                                                                                                                                    |
| ------------------- | ------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `maxHeadersLength`  | 1024    | Covers standard Gmail / Outlook / Yahoo headers. Must be a multiple of 64 (SHA-256 block size).                                                                              |
| `maxBodyLength`     | 1024    | Only the body tail from the 64-byte block containing the package line enters the circuit (the prefix, including the ciphertext, is SHA-precomputed). Must be multiple of 64. |
| `maxRecipientBytes` | 256     | Matches `@zk-email`'s `EMAIL_ADDR_MAX_BYTES`. Comfortably covers RFC 5321's 64-byte local-part + 253-byte domain.                                                            |
| `n`, `k`            | 121, 17 | 2048-bit RSA chunking; standard `@zk-email` convention. Supports Gmail / Outlook / Yahoo / iCloud DKIM keys.                                                                 |

Increasing any of these recompiles the circuit, invalidates the Powers of Tau ceiling (may need a larger ptau),
regenerates the verifier contract, and requires a redeploy. Treat bounds as a committed interface.
