import { FhevmType } from "@fhevm/hardhat-plugin";
import { Farewell, Farewell__factory, FarewellExtension, FarewellExtension__factory } from "../types";
import { HardhatEthersSigner } from "@nomicfoundation/hardhat-ethers/signers";
import { expect } from "chai";
import { ContractRunner } from "ethers";
import { ethers, fhevm } from "hardhat";
import { buildDeliveryPackage, deliveryCommitmentHex } from "./helpers/deliveryPackage";
import { deriveAck } from "./helpers/ack";

// Open re-delivery: after a proven delivery (any mode), any address may obtain the released data
// (s, recipient contact, hint, sender name) through claimForRedelivery, without any reward.

// connect() is overridden so that contract.connect(signer) keeps the extension methods
// (typechain's Farewell.connect returns plain Farewell).
type FarewellFull = Omit<Farewell, "connect"> &
  Omit<FarewellExtension, "connect"> & {
    connect(runner?: ContractRunner | null): FarewellFull;
  };

const PASSIVE = 0;
const SEMI_PASSIVE = 1;
const ACTIVE = 2;

const ADD_MSG_SEL = "addMessage(bytes32[],bytes32,bytes32,bytes,bytes,string,string)";
const ADD_MSG_REWARD_HINT_SEL =
  "addMessageWithReward(bytes32[],bytes32,bytes32,bytes,bytes,string,string,bytes32[],bytes32,bytes,bytes32[],bytes32,address,uint256)";
const REGISTER_NAME_SEL = "register(bytes32[],bytes32,bytes,uint64,uint64)";

const CHECK_IN = 86400;
const GRACE = 86400;
const DELIVERY_DEADLINE = 72 * 60 * 60;
const REWARD = ethers.parseEther("0.1");
const PUBKEY_HASH = 12345n;

const S = 0x0123456789abcdef0011223344556677n;
const S_PRIME = 0xfedcba98765432100f1e2d3c4b5a6978n;
const ACK = deriveAck(S ^ S_PRIME);

const EMAIL = "recipient@example.com";
const HINT = "our first city";
const NAME = "Alice";
const PAYLOAD = ethers.toUtf8Bytes("ciphertext-placeholder");
const RECIPIENT_HASH = ethers.keccak256(ethers.toUtf8Bytes(EMAIL));

const RECIPIENT_WALLET = new ethers.Wallet(ethers.keccak256(ethers.toUtf8Bytes("farewell-test-recipient-key")));
const PSI = 0x5a5a5a5a0123456789abcdef5a5a5a5an;

function words(text: string, bytes: number): bigint[] {
  const padded = new Uint8Array(bytes);
  padded.set(ethers.toUtf8Bytes(text), 0);
  const out: bigint[] = [];
  for (let i = 0; i < padded.length; i += 32) out.push(BigInt(ethers.hexlify(padded.subarray(i, i + 32))));
  return out;
}

async function deployFixture() {
  const [owner] = await ethers.getSigners();
  const ext = await (await ethers.getContractFactory("FarewellExtension")).deploy(owner.address);
  await ext.waitForDeployment();
  const core = await (await ethers.getContractFactory("Farewell")).deploy(owner.address, await ext.getAddress());
  await core.waitForDeployment();
  const address = await core.getAddress();
  const abi = [
    ...Farewell__factory.abi,
    ...FarewellExtension__factory.abi.filter(
      (e) =>
        e.type !== "constructor" && !Farewell__factory.abi.some((c) => "name" in c && "name" in e && c.name === e.name),
    ),
  ];
  return { contract: new ethers.Contract(address, abi, owner) as unknown as FarewellFull, address };
}

describe("Open re-delivery (claimForRedelivery)", function () {
  let sender: HardhatEthersSigner;
  let claimer: HardhatEthersSigner; // claimer of record, proves delivery and is paid
  let other: HardhatEthersSigner; // first re-deliverer
  let second: HardhatEthersSigner;
  let third: HardhatEthersSigner;
  let c: FarewellFull;
  let addr: string;

  before(async function () {
    [sender, claimer, other, second, third] = await ethers.getSigners();
  });

  beforeEach(async function () {
    ({ contract: c, address: addr } = await deployFixture());
    // The sender registers with an encrypted display name
    const enc = fhevm.createEncryptedInput(addr, sender.address);
    for (const w of words(NAME, 128)) enc.add256(w);
    enc.add32(ethers.toUtf8Bytes(NAME).length);
    const e = await enc.encrypt();
    await (
      await c.connect(sender)[REGISTER_NAME_SEL](e.handles.slice(0, 4), e.handles[4], e.inputProof, CHECK_IN, GRACE)
    ).wait();
    // zk.email verifier (always true) and a trusted DKIM key
    const v = await (await ethers.getContractFactory("MockGroth16Verifier")).deploy();
    await v.waitForDeployment();
    await (await c.connect(sender).setZkEmailVerifier(await v.getAddress())).wait();
    await (await c.connect(sender).setTrustedDkimKey(ethers.ZeroHash, PUBKEY_HASH, true)).wait();
  });

  // ---------------- helpers ----------------

  /** Rewarded message with a passphrase hint; returns its index and delivery commitment. */
  async function addRewarded(): Promise<{ index: number; commitment: string }> {
    const enc = fhevm.createEncryptedInput(addr, sender.address);
    for (const w of words(EMAIL, 224)) enc.add256(w);
    enc.add128(S);
    enc.add32(ethers.toUtf8Bytes(EMAIL).length);
    const e = await enc.encrypt();
    const hintEnc = fhevm.createEncryptedInput(addr, sender.address);
    for (const w of words(HINT, 64)) hintEnc.add256(w);
    hintEnc.add32(ethers.toUtf8Bytes(HINT).length);
    const h = await hintEnc.encrypt();
    const index = Number(await c.messageCount(sender.address));
    const commitment = deliveryCommitmentHex(
      buildDeliveryPackage({ sender: sender.address, index, s: S, ciphertext: PAYLOAD }),
    );
    await (
      await c
        .connect(sender)
        [
          ADD_MSG_REWARD_HINT_SEL
        ](e.handles.slice(0, 7), e.handles[8], e.handles[7], PAYLOAD, e.inputProof, "", "AES-128-GCM", h.handles.slice(0, 2), h.handles[2], h.inputProof, [RECIPIENT_HASH], commitment, ethers.ZeroAddress, 0, { value: REWARD })
    ).wait();
    return { index, commitment };
  }

  async function addPlain(): Promise<number> {
    const enc = fhevm.createEncryptedInput(addr, sender.address);
    for (const w of words(EMAIL, 224)) enc.add256(w);
    enc.add128(S);
    enc.add32(ethers.toUtf8Bytes(EMAIL).length);
    const e = await enc.encrypt();
    await (
      await c
        .connect(sender)
        [ADD_MSG_SEL](e.handles.slice(0, 7), e.handles[8], e.handles[7], PAYLOAD, e.inputProof, "", "AES-128-GCM")
    ).wait();
    return Number(await c.messageCount(sender.address)) - 1;
  }

  async function setMode(index: number, mode: number) {
    const enc = fhevm.createEncryptedInput(addr, sender.address);
    enc.add128(mode === ACTIVE ? ACK : PSI);
    const e = await enc.encrypt();
    const theta =
      mode === SEMI_PASSIVE
        ? ethers.keccak256(
            ethers.AbiCoder.defaultAbiCoder().encode(["uint256", "address"], [PSI, RECIPIENT_WALLET.address]),
          )
        : ethers.ZeroHash;
    await (await c.connect(sender).setDeliveryMode(index, mode, theta, e.handles[0], e.inputProof)).wait();
  }

  async function kill() {
    await ethers.provider.send("evm_increaseTime", [CHECK_IN + GRACE + 1]);
    await ethers.provider.send("evm_mine", []);
    await (await c.connect(claimer).markDeceased(sender.address)).wait();
  }

  async function killAndClaim(index: number) {
    await kill();
    await (await c.connect(claimer).claim(sender.address, index)).wait();
  }

  /** Prove delivery through the path of `mode`, as the claimer of record. */
  async function prove(index: number, mode: number, commitment: string) {
    if (mode === PASSIVE) {
      const proof = {
        pA: [0n, 0n] as [bigint, bigint],
        pB: [
          [0n, 0n],
          [0n, 0n],
        ] as [[bigint, bigint], [bigint, bigint]],
        pC: [0n, 0n] as [bigint, bigint],
        publicSignals: [BigInt(RECIPIENT_HASH), PUBKEY_HASH, BigInt(commitment), BigInt(sender.address)],
      };
      await (await c.connect(claimer).proveDelivery(sender.address, index, 0, proof)).wait();
    } else if (mode === SEMI_PASSIVE) {
      await (await c.connect(other).releaseReceiptSalt(sender.address, index)).wait();
      const { chainId } = await ethers.provider.getNetwork();
      const [theta] = await c.getReceiptCommitment(sender.address, index);
      const sig = await RECIPIENT_WALLET.signTypedData(
        { name: "Farewell", version: "1", chainId, verifyingContract: addr },
        {
          Receipt: [
            { name: "owner", type: "address" },
            { name: "messageIndex", type: "uint256" },
            { name: "commitment", type: "bytes32" },
            { name: "claimer", type: "address" },
          ],
        },
        { owner: sender.address, messageIndex: index, commitment: theta, claimer: claimer.address },
      );
      await (
        await c.connect(claimer).proveSignedReceipt(sender.address, index, RECIPIENT_WALLET.address, PSI, sig)
      ).wait();
    } else {
      const enc = fhevm.createEncryptedInput(addr, claimer.address);
      enc.add128(ACK);
      const g = await enc.encrypt();
      await (await c.connect(claimer).acknowledgeReceipt(sender.address, index, g.handles[0], g.inputProof)).wait();
      const st = await c.getDeliveryStatus(sender.address, index);
      const dec = await fhevm.publicDecrypt([st.pendingHandle]);
      await (await c.connect(other).resolveAcknowledgement(sender.address, index, true, dec.decryptionProof)).wait();
    }
  }

  /** Full setup: rewarded message in `mode`, sender deceased, claimed, delivery proven. */
  async function provenMessage(mode: number): Promise<number> {
    const { index, commitment } = await addRewarded();
    if (mode !== PASSIVE) await setMode(index, mode);
    await killAndClaim(index);
    await prove(index, mode, commitment);
    return index;
  }

  /** What a re-deliverer reads and decrypts: s, the recipient e-mail, the hint and the sender's name. */
  async function decryptAs(who: HardhatEthersSigner, index: number) {
    const r = await c.connect(who).retrieveForRedelivery(sender.address, index);
    const s = await fhevm.userDecryptEuint(FhevmType.euint128, r.skShare, addr, who);
    const emailLen = await fhevm.userDecryptEuint(FhevmType.euint32, r.emailByteLen, addr, who);
    const limb0 = await fhevm.userDecryptEuint(FhevmType.euint256, r.encodedRecipientEmail[0], addr, who);
    const hint0 = await fhevm.userDecryptEuint(FhevmType.euint256, r.hintLimbs[0], addr, who);
    const hintLen = await fhevm.userDecryptEuint(FhevmType.euint32, r.hintByteLen, addr, who);
    const name0 = await fhevm.userDecryptEuint(FhevmType.euint256, r.nameLimbs[0], addr, who);
    const nameLen = await fhevm.userDecryptEuint(FhevmType.euint32, r.nameByteLen, addr, who);
    return { s, emailLen, limb0, hint0, hintLen, name0, nameLen, payload: r.payload };
  }

  // ---------------- tests ----------------

  for (const [label, mode] of [
    ["Passive (zk.email proof)", PASSIVE],
    ["SemiPassive (signed receipt)", SEMI_PASSIVE],
    ["Active (acknowledgement)", ACTIVE],
  ] as const) {
    it(`${label}: opens the message to any address after the proof, without reward`, async function () {
      const index = await provenMessage(mode);

      // The claimer of record is paid once; the reward state is not touched by re-delivery
      await (await c.connect(claimer).claimReward(sender.address, index)).wait();

      const balBefore = await ethers.provider.getBalance(addr);
      expect(await c.getRedeliveryStatus(sender.address, index, other.address)).to.deep.eq([true, false]);
      await expect(c.connect(other).claimForRedelivery(sender.address, index))
        .to.emit(c, "RedeliveryGranted")
        .withArgs(sender.address, index, other.address);
      expect(await c.getRedeliveryStatus(sender.address, index, other.address)).to.deep.eq([true, true]);

      const d = await decryptAs(other, index);
      expect(d.s).to.eq(S);
      expect(d.emailLen).to.eq(BigInt(ethers.toUtf8Bytes(EMAIL).length));
      expect(d.limb0).to.eq(words(EMAIL, 224)[0]);
      expect(d.hint0).to.eq(words(HINT, 64)[0]);
      expect(d.hintLen).to.eq(BigInt(ethers.toUtf8Bytes(HINT).length));
      expect(d.name0).to.eq(words(NAME, 128)[0]);
      expect(d.nameLen).to.eq(BigInt(ethers.toUtf8Bytes(NAME).length));
      expect(d.payload).to.eq(ethers.hexlify(PAYLOAD));

      // claimedBy, the reward and the delivery state are unchanged; the re-deliverer cannot take the reward
      expect(await ethers.provider.getBalance(addr)).to.eq(balBefore);
      const st = await c.getDeliveryStatus(sender.address, index);
      expect(st.claimer).to.eq(claimer.address);
      const info = await c.getMessageRewardInfo(sender.address, index);
      expect(info.reward).to.eq(0n);
      await expect(c.connect(other).claimReward(sender.address, index)).to.be.revertedWithCustomError(c, "NotClaimant");
    });
  }

  it("leaves the reward payable to the claimer of record when re-delivery happens first", async function () {
    const index = await provenMessage(PASSIVE);
    await (await c.connect(other).claimForRedelivery(sender.address, index)).wait();
    await expect(c.connect(other).claimReward(sender.address, index)).to.be.revertedWithCustomError(c, "NotClaimant");
    const info = await c.getMessageRewardInfo(sender.address, index);
    expect(info.reward).to.eq(REWARD);
    expect(info.provenRecipientsBitmap).to.eq(1n);
    const before = await ethers.provider.getBalance(claimer.address);
    const r = await (await c.connect(claimer).claimReward(sender.address, index)).wait();
    const after = await ethers.provider.getBalance(claimer.address);
    expect(after + r!.gasUsed * r!.gasPrice - before).to.eq(REWARD);
  });

  it("works for a second and a third caller, and is idempotent per caller", async function () {
    const index = await provenMessage(PASSIVE);
    // Without the call, an address holds no ACL access to s
    const { skShare } = await c.connect(claimer).retrieve(sender.address, index);
    let denied = false;
    try {
      await fhevm.userDecryptEuint(FhevmType.euint128, skShare, addr, third);
    } catch {
      denied = true;
    }
    expect(denied).to.eq(true);
    for (const who of [other, second, third]) {
      await expect(c.connect(who).claimForRedelivery(sender.address, index))
        .to.emit(c, "RedeliveryGranted")
        .withArgs(sender.address, index, who.address);
      expect((await decryptAs(who, index)).s).to.eq(S);
    }
    // A repeated call succeeds without a second grant or event
    await expect(c.connect(second).claimForRedelivery(sender.address, index)).to.not.emit(c, "RedeliveryGranted");
    expect(await c.getRedeliveryStatus(sender.address, index, second.address)).to.deep.eq([true, true]);
    expect((await c.getDeliveryStatus(sender.address, index)).claimer).to.eq(claimer.address);
  });

  it("keeps resetClaim refused after a proven delivery, before and after re-delivery", async function () {
    const index = await provenMessage(PASSIVE);
    await ethers.provider.send("evm_increaseTime", [DELIVERY_DEADLINE + 1]);
    await ethers.provider.send("evm_mine", []);
    await expect(c.connect(other).resetClaim(sender.address, index)).to.be.revertedWithCustomError(
      c,
      "DeliveryAlreadyProven",
    );
    await (await c.connect(other).claimForRedelivery(sender.address, index)).wait();
    await expect(c.connect(other).resetClaim(sender.address, index)).to.be.revertedWithCustomError(
      c,
      "DeliveryAlreadyProven",
    );
    // A new rewarded claim stays impossible: the message is still claimed by the claimer of record
    await expect(c.connect(other).claim(sender.address, index)).to.be.revertedWithCustomError(c, "AlreadyClaimed");
  });

  it("is refused while the sender is alive", async function () {
    const { index } = await addRewarded();
    await expect(c.connect(other).claimForRedelivery(sender.address, index)).to.be.revertedWithCustomError(
      c,
      "NotDeliverable",
    );
    expect(await c.getRedeliveryStatus(sender.address, index, other.address)).to.deep.eq([false, false]);
  });

  it("is refused before the proof in every mode (unclaimed, claimed, wrong acknowledgement)", async function () {
    for (const mode of [PASSIVE, SEMI_PASSIVE, ACTIVE]) {
      const { index } = await addRewarded();
      if (mode !== PASSIVE) await setMode(index, mode);
    }
    await kill();
    for (const index of [0, 1, 2]) {
      // Unclaimed
      await expect(c.connect(other).claimForRedelivery(sender.address, index)).to.be.revertedWithCustomError(
        c,
        "DeliveryNotProven",
      );
      await (await c.connect(claimer).claim(sender.address, index)).wait();
      // Claimed but not proven
      await expect(c.connect(other).claimForRedelivery(sender.address, index)).to.be.revertedWithCustomError(
        c,
        "DeliveryNotProven",
      );
      expect(await c.getRedeliveryStatus(sender.address, index, other.address)).to.deep.eq([false, false]);
    }
    // A wrong acknowledgement does not open the message
    const enc = fhevm.createEncryptedInput(addr, claimer.address);
    enc.add128(7n);
    const g = await enc.encrypt();
    await (await c.connect(claimer).acknowledgeReceipt(sender.address, 2, g.handles[0], g.inputProof)).wait();
    const st = await c.getDeliveryStatus(sender.address, 2);
    const dec = await fhevm.publicDecrypt([st.pendingHandle]);
    await (await c.connect(other).resolveAcknowledgement(sender.address, 2, false, dec.decryptionProof)).wait();
    await expect(c.connect(other).claimForRedelivery(sender.address, 2)).to.be.revertedWithCustomError(
      c,
      "DeliveryNotProven",
    );
    // retrieveForRedelivery serves only addresses that obtained access
    await expect(c.connect(other).retrieveForRedelivery(sender.address, 0)).to.be.revertedWithCustomError(
      c,
      "NotClaimant",
    );
  });

  it("is refused for a message without reward (no proof possible) and for a revoked message", async function () {
    const plain = await addPlain();
    const revoked = await addPlain();
    await (await c.connect(sender).revokeMessage(revoked)).wait();
    await killAndClaim(plain);
    await expect(c.connect(other).claimForRedelivery(sender.address, plain)).to.be.revertedWithCustomError(
      c,
      "DeliveryNotProven",
    );
    await expect(c.connect(other).claimForRedelivery(sender.address, revoked)).to.be.revertedWithCustomError(
      c,
      "MessageWasRevoked",
    );
    await expect(c.connect(other).claimForRedelivery(sender.address, 99)).to.be.revertedWithCustomError(
      c,
      "InvalidIndex",
    );
    // Without a proof the claim can still be reset after the deadline, so the message cannot be buried
    await ethers.provider.send("evm_increaseTime", [DELIVERY_DEADLINE + 1]);
    await ethers.provider.send("evm_mine", []);
    await expect(c.connect(other).resetClaim(sender.address, plain)).to.emit(c, "ClaimReset");
  });
});
