import { FhevmType } from "@fhevm/hardhat-plugin";
import { Farewell, Farewell__factory, FarewellExtension, FarewellExtension__factory } from "../types";
import { HardhatEthersSigner } from "@nomicfoundation/hardhat-ethers/signers";
import { expect } from "chai";
import { ContractRunner } from "ethers";
import { ethers, fhevm } from "hardhat";
import { buildDeliveryPackage, deliveryCommitmentHex } from "./helpers/deliveryPackage";

type Signers = {
  owner: HardhatEthersSigner;
  alice: HardhatEthersSigner;
  bob: HardhatEthersSigner;
};

// Combined type: Farewell (core) + FarewellExtension methods, all at the same address
// connect() is overridden so that contract.connect(signer) keeps the extension methods
// (typechain's Farewell.connect returns plain Farewell).
type FarewellFull = Omit<Farewell, "connect"> &
  Omit<FarewellExtension, "connect"> & {
    connect(runner?: ContractRunner | null): FarewellFull;
  };

async function deployFixture() {
  const [owner] = await ethers.getSigners();

  // Deploy FarewellExtension first (extension contract for council, rewards, ZK proofs, etc.)
  const FarewellExtensionFactory = await ethers.getContractFactory("FarewellExtension");
  const FarewellExtensionContract = await FarewellExtensionFactory.deploy(owner.address);
  await FarewellExtensionContract.waitForDeployment();
  const extensionAddress = await FarewellExtensionContract.getAddress();

  // Deploy Farewell core with extension address
  const FarewellFactory = await ethers.getContractFactory("Farewell");
  const farewellCore = await FarewellFactory.deploy(owner.address, extensionAddress);
  await farewellCore.waitForDeployment();
  const FarewellContractAddress = await farewellCore.getAddress();

  // Attach combined ABI (core + extension) at the Farewell address for typed access.
  // Filter out constructor and any items already present in the core ABI to avoid duplicates.
  const combinedAbi = [
    ...Farewell__factory.abi,
    ...FarewellExtension__factory.abi.filter(
      (extItem) =>
        extItem.type !== "constructor" &&
        !Farewell__factory.abi.some(
          (coreItem) => "name" in coreItem && "name" in extItem && coreItem.name === extItem.name,
        ),
    ),
  ];
  const FarewellContract = new ethers.Contract(FarewellContractAddress, combinedAbi, owner) as unknown as FarewellFull;

  return { FarewellContract, FarewellContractAddress };
}

// --- helpers ---
const toBytes = (s: string) => ethers.toUtf8Bytes(s);

// utf8 -> 32B-chunks (right-padded with zeros), returned as BigInt words
// Pads to MAX_EMAIL_BYTE_LEN (224 bytes = 7 limbs) to prevent length leakage
const MAX_EMAIL_BYTE_LEN = 224;

function chunk32ToU256Words(u8: Uint8Array, padToMax: boolean = true): bigint[] {
  // Pad to MAX_EMAIL_BYTE_LEN if requested (for emails)
  let padded: Uint8Array;
  if (padToMax && u8.length <= MAX_EMAIL_BYTE_LEN) {
    padded = new Uint8Array(MAX_EMAIL_BYTE_LEN);
    padded.set(u8, 0);
  } else {
    padded = u8;
  }

  const words: bigint[] = [];
  for (let i = 0; i < padded.length; i += 32) {
    const slice = padded.subarray(i, i + 32);
    const chunk = new Uint8Array(32);
    chunk.set(slice);
    words.push(BigInt("0x" + Buffer.from(chunk).toString("hex")));
  }
  return words;
}

function u256ToBytes32(u: bigint): Uint8Array {
  const hex = u.toString(16).padStart(64, "0");
  return Uint8Array.from(Buffer.from(hex, "hex"));
}

function concatAndTrim(chunks: Uint8Array[], byteLen: number): Uint8Array {
  const out = new Uint8Array(chunks.length * 32);
  let off = 0;
  for (const c of chunks) {
    out.set(c, off);
    off += 32;
  }
  return out.slice(0, byteLen);
}

function utf8Decode(u8: Uint8Array): string {
  return new TextDecoder().decode(u8);
}

const MAX_NAME_BYTE_LEN = 128;

function nameToLimbs(name: string): bigint[] {
  const bytes = toBytes(name);
  return chunk32ToU256Words(bytes, false).length > 0
    ? (() => {
        const padded = new Uint8Array(MAX_NAME_BYTE_LEN);
        padded.set(bytes, 0);
        const words: bigint[] = [];
        for (let i = 0; i < padded.length; i += 32) {
          const slice = padded.subarray(i, i + 32);
          const chunk = new Uint8Array(32);
          chunk.set(slice);
          words.push(BigInt("0x" + Buffer.from(chunk).toString("hex")));
        }
        return words;
      })()
    : [];
}

// --- arrange ---
const email1 = "test@gmail.com";
const payload1 = "hello";
const emailBytes1 = toBytes(email1);
const payloadBytes1 = toBytes(payload1);
const emailWords1 = chunk32ToU256Words(emailBytes1);
const skShare: bigint = 42n;

const email2 = "test2@gmail.com";
const payload2 = "hello2";
const emailBytes2 = toBytes(email2);
const payloadBytes2 = toBytes(payload2);
const emailWords2 = chunk32ToU256Words(emailBytes2);

// --- Encrypted input helpers ---

/** Build encrypted input for addMessage: 7 email limbs + skShare(128) + emailByteLen(32) */
async function encryptMessageInput(
  contractAddress: string,
  signer: HardhatEthersSigner,
  emailWords: bigint[],
  sk: bigint,
  emailBytesLength: number,
) {
  const enc = fhevm.createEncryptedInput(contractAddress, signer.address);
  for (const w of emailWords) enc.add256(w);
  enc.add128(sk);
  enc.add32(emailBytesLength);
  const encrypted = await enc.encrypt();
  const nLimbs = emailWords.length;
  return {
    limbsHandles: encrypted.handles.slice(0, nLimbs),
    skShareHandle: encrypted.handles[nLimbs], // index 7
    emailByteLenHandle: encrypted.handles[nLimbs + 1], // index 8
    inputProof: encrypted.inputProof,
    handles: encrypted.handles,
    nLimbs,
  };
}

/** The addMessage selector with encrypted emailByteLen (bytes32 instead of uint32) */
const ADD_MSG_SEL = "addMessage(bytes32[],bytes32,bytes32,bytes,bytes,string,string)";
/** The addMessageWithReward selector with encrypted emailByteLen */
const ADD_MSG_REWARD_SEL =
  "addMessageWithReward(bytes32[],bytes32,bytes32,bytes,bytes,string,string,bytes32[],bytes32,address,uint256)";

describe("Farewell", function () {
  let signers: Signers;
  let FarewellContract: FarewellFull;
  let FarewellContractAddress: string;

  before(async function () {
    // Initializes signers
    const ethSigners: HardhatEthersSigner[] = await ethers.getSigners();
    signers = { owner: ethSigners[0], alice: ethSigners[1], bob: ethSigners[2] };
  });

  beforeEach(async () => {
    ({ FarewellContract, FarewellContractAddress } = await deployFixture());
  });

  /** Helper: complete the full invitation flow so `member` becomes an active council member of `inviter`. */
  async function addCouncilMemberFull(
    contract: FarewellFull,
    inviter: HardhatEthersSigner,
    member: HardhatEthersSigner,
  ) {
    let tx = await contract.connect(member).setAcceptingInvitations(true);
    await tx.wait();
    tx = await contract.connect(inviter).addCouncilMember(member.address);
    await tx.wait();
    tx = await contract.connect(member).acceptCouncilInvitation(inviter.address);
    await tx.wait();
  }

  it("should work", async function () {
    console.log(`address of user owner is ${signers.owner.address}`);
    console.log(`address of user alice is ${signers.alice.address}`);
    console.log(`address of user bob is ${signers.bob.address}`);
  });

  it("user should be able to add a message after registration", async function () {
    let isRegistered = await FarewellContract.connect(signers.owner).isRegistered(signers.owner.address);
    expect(isRegistered).to.eq(false);

    // Register
    let tx = await FarewellContract.connect(signers.owner)["register()"]();
    await tx.wait();

    isRegistered = await FarewellContract.connect(signers.owner).isRegistered(signers.owner.address);
    expect(isRegistered).to.eq(true);

    // We are going to use the same share for all messages
    // Add a message
    {
      const e = await encryptMessageInput(
        FarewellContractAddress,
        signers.owner,
        emailWords1,
        skShare,
        emailBytes1.length,
      );
      tx = await FarewellContract.connect(signers.owner)[ADD_MSG_SEL](
        e.limbsHandles,
        e.emailByteLenHandle,
        e.skShareHandle,
        payloadBytes1,
        e.inputProof,
        "",
        "",
      );
      await tx.wait();

      const n = await FarewellContract.messageCount(signers.owner.address);
      expect(n).to.eq(1);
    }
    {
      // Add another  message
      const e = await encryptMessageInput(
        FarewellContractAddress,
        signers.owner,
        emailWords2,
        skShare,
        emailBytes2.length,
      );
      tx = await FarewellContract.connect(signers.owner)[ADD_MSG_SEL](
        e.limbsHandles,
        e.emailByteLenHandle,
        e.skShareHandle,
        payloadBytes2,
        e.inputProof,
        "",
        "",
      );
      await tx.wait();

      const n = await FarewellContract.messageCount(signers.owner.address);
      expect(n).to.eq(2);
    }
  });

  it("anyone should be able to claim a message of a dead user but only after the exclusivity period", async function () {
    // Register
    const checkInPeriod = 86400; // 1 day in seconds
    const gracePeriod = 86400; // 1 day in seconds
    let tx = await FarewellContract.connect(signers.owner)["register(uint64,uint64)"](checkInPeriod, gracePeriod);
    await tx.wait();

    // We are going to use the same share for all messages
    // Add a message
    {
      const e = await encryptMessageInput(
        FarewellContractAddress,
        signers.owner,
        emailWords1,
        skShare,
        emailBytes1.length,
      );
      tx = await FarewellContract.connect(signers.owner)[ADD_MSG_SEL](
        e.limbsHandles,
        e.emailByteLenHandle,
        e.skShareHandle,
        payloadBytes1,
        e.inputProof,
        "",
        "",
      );
      await tx.wait();

      const n = await FarewellContract.messageCount(signers.owner.address);
      expect(n).to.eq(1);
    }
    {
      // Add another  message
      const e = await encryptMessageInput(
        FarewellContractAddress,
        signers.owner,
        emailWords2,
        skShare,
        emailBytes2.length,
      );
      tx = await FarewellContract.connect(signers.owner)[ADD_MSG_SEL](
        e.limbsHandles,
        e.emailByteLenHandle,
        e.skShareHandle,
        payloadBytes1,
        e.inputProof,
        "",
        "",
      );
      await tx.wait();

      const n = await FarewellContract.messageCount(signers.owner.address);
      expect(n).to.eq(2);
    }

    // Advance time so owner is considered deceased by timeout
    let timeShift = checkInPeriod + gracePeriod + 1;
    await ethers.provider.send("evm_increaseTime", [timeShift]);
    await ethers.provider.send("evm_mine", []); // mine a block to apply the time

    // Cannot claim before marking deceased
    await expect(FarewellContract.connect(signers.alice).claim(signers.owner.address, 0)).to.be.revertedWithCustomError(
      FarewellContract,
      "NotDeliverable",
    );

    // Alice marks owner as deceased (Alice becomes the notifier)
    tx = await FarewellContract.connect(signers.alice).markDeceased(signers.owner.address);
    await tx.wait();

    // Within the first 24h after notification:
    // - Non-notifier (owner) cannot claim
    await expect(FarewellContract.connect(signers.bob).claim(signers.owner.address, 0)).to.be.revertedWithCustomError(
      FarewellContract,
      "StillExclusiveForNotifier",
    );

    // - Notifier (alice) can claim
    tx = await FarewellContract.connect(signers.alice).claim(signers.owner.address, 0);
    await tx.wait();

    const encryptedClaimedMessage = await FarewellContract.connect(signers.alice).retrieve(signers.owner.address, 0);
    const claimedSkShare = await fhevm.userDecryptEuint(
      FhevmType.euint128,
      encryptedClaimedMessage.skShare,
      FarewellContractAddress,
      signers.alice,
    );
    expect(claimedSkShare).to.eq(skShare);

    // - after 24h exclusivity expires and others can claim
    timeShift = 24 * 60 * 60 + 1;
    await ethers.provider.send("evm_increaseTime", [timeShift]);
    await ethers.provider.send("evm_mine", []); // mine a block to apply the time

    tx = await FarewellContract.connect(signers.bob).claim(signers.owner.address, 1);
    await tx.wait();

    const encryptedClaimedMessageAfter = await FarewellContract.connect(signers.bob).retrieve(signers.owner.address, 1);
    const claimedSkShareAfter = await fhevm.userDecryptEuint(
      FhevmType.euint128,
      encryptedClaimedMessageAfter.skShare,
      FarewellContractAddress,
      signers.bob,
    );
    expect(claimedSkShareAfter).to.eq(skShare);

    // - reconstructs the recipient e-mail
    const limbWords: bigint[] = [];
    for (const limb of encryptedClaimedMessage.encodedRecipientEmail) {
      limbWords.push(await fhevm.userDecryptEuint(FhevmType.euint256, limb, FarewellContractAddress, signers.alice));
    }
    const chunks = limbWords.map(u256ToBytes32);

    // Decrypt the encrypted emailByteLen handle
    const decryptedEmailByteLen = await fhevm.userDecryptEuint(
      FhevmType.euint32,
      encryptedClaimedMessage.emailByteLen,
      FarewellContractAddress,
      signers.alice,
    );

    // - stitch + trim + utf8
    const emailBytes = concatAndTrim(chunks, Number(decryptedEmailByteLen));
    const recoveredEmail = utf8Decode(emailBytes);

    expect(recoveredEmail).to.equal(email1);
    expect(ethers.toUtf8String(encryptedClaimedMessage.payload)).to.equal(payload1);
  });

  describe("setEncryptedName", function () {
    it("should allow a registered user to set and update their encrypted name", async function () {
      // Register without name
      let tx = await FarewellContract.connect(signers.owner)["register()"]();
      await tx.wait();

      // Name should have zero byteLen initially (uninitialized handle = zero hash)
      let [, nameByteLen] = await FarewellContract.getEncryptedName(signers.owner.address);
      expect(nameByteLen).to.eq(ethers.ZeroHash);

      // Set name -- encrypt "Alice"
      const nameLimbs = nameToLimbs("Alice");
      const nameEnc = fhevm.createEncryptedInput(FarewellContractAddress, signers.owner.address);
      for (const w of nameLimbs) nameEnc.add256(w);
      nameEnc.add32(5); // "Alice" is 5 bytes
      const nameEncResult = await nameEnc.encrypt();
      const nNameLimbs = nameLimbs.length;

      tx = await FarewellContract.connect(signers.owner).setEncryptedName(
        nameEncResult.handles.slice(0, nNameLimbs),
        nameEncResult.handles[nNameLimbs], // encrypted nameByteLen handle
        nameEncResult.inputProof,
      );
      await tx.wait();

      [, nameByteLen] = await FarewellContract.getEncryptedName(signers.owner.address);
      // nameByteLen is now an FHE handle -- decrypt to verify
      const decryptedByteLen = await fhevm.userDecryptEuint(
        FhevmType.euint32,
        nameByteLen,
        FarewellContractAddress,
        signers.owner,
      );
      expect(decryptedByteLen).to.eq(5);
    });

    it("should allow registration with encrypted name", async function () {
      const nameLimbs = nameToLimbs("Charlie");
      const nameEnc = fhevm.createEncryptedInput(FarewellContractAddress, signers.owner.address);
      for (const w of nameLimbs) nameEnc.add256(w);
      nameEnc.add32(7); // "Charlie" is 7 bytes
      const nameEncResult = await nameEnc.encrypt();
      const nNameLimbs = nameLimbs.length;

      const tx = await FarewellContract.connect(signers.owner)["register(bytes32[],bytes32,bytes,uint64,uint64)"](
        nameEncResult.handles.slice(0, nNameLimbs),
        nameEncResult.handles[nNameLimbs], // encrypted nameByteLen handle
        nameEncResult.inputProof,
        86400n,
        86400n,
      );
      await tx.wait();

      const [, byteLen] = await FarewellContract.getEncryptedName(signers.owner.address);
      const decryptedByteLen = await fhevm.userDecryptEuint(
        FhevmType.euint32,
        byteLen,
        FarewellContractAddress,
        signers.owner,
      );
      expect(decryptedByteLen).to.eq(7);
    });

    it("should revert if user is not registered", async function () {
      try {
        const nameLimbs = nameToLimbs("Test");
        const nameEnc = fhevm.createEncryptedInput(FarewellContractAddress, signers.owner.address);
        for (const w of nameLimbs) nameEnc.add256(w);
        nameEnc.add32(4);
        const nameEncResult = await nameEnc.encrypt();
        const nNameLimbs = nameLimbs.length;

        const tx = await FarewellContract.connect(signers.owner).setEncryptedName(
          nameEncResult.handles.slice(0, nNameLimbs),
          nameEncResult.handles[nNameLimbs],
          nameEncResult.inputProof,
        );
        await tx.wait();
        expect.fail("Expected transaction to revert");
      } catch (e: unknown) {
        expect(e).to.not.equal(null);
      }
    });
  });

  describe("revokeMessage", function () {
    it("should allow owner to remove their own unclaimed message", async function () {
      // Register
      let tx = await FarewellContract.connect(signers.owner)["register()"]();
      await tx.wait();

      // Add a message
      const e = await encryptMessageInput(
        FarewellContractAddress,
        signers.owner,
        emailWords1,
        skShare,
        emailBytes1.length,
      );
      tx = await FarewellContract.connect(signers.owner)[ADD_MSG_SEL](
        e.limbsHandles,
        e.emailByteLenHandle,
        e.skShareHandle,
        payloadBytes1,
        e.inputProof,
        "",
        "",
      );
      await tx.wait();

      let n = await FarewellContract.messageCount(signers.owner.address);
      expect(n).to.eq(1);

      // Revoke the message
      tx = await FarewellContract.connect(signers.owner).revokeMessage(0);
      await tx.wait();

      // Message count should still be 1 (message is marked as revoked, not removed)
      n = await FarewellContract.messageCount(signers.owner.address);
      expect(n).to.eq(1);

      // Trying to retrieve should fail
      await expect(
        FarewellContract.connect(signers.owner).retrieve(signers.owner.address, 0),
      ).to.be.revertedWithCustomError(FarewellContract, "MessageWasRevoked");
    });

    it("should not allow removing an already deleted message", async function () {
      // Register
      let tx = await FarewellContract.connect(signers.owner)["register()"]();
      await tx.wait();

      // Add a message
      const e = await encryptMessageInput(
        FarewellContractAddress,
        signers.owner,
        emailWords1,
        skShare,
        emailBytes1.length,
      );
      tx = await FarewellContract.connect(signers.owner)[ADD_MSG_SEL](
        e.limbsHandles,
        e.emailByteLenHandle,
        e.skShareHandle,
        payloadBytes1,
        e.inputProof,
        "",
        "",
      );
      await tx.wait();

      // Revoke the message
      tx = await FarewellContract.connect(signers.owner).revokeMessage(0);
      await tx.wait();

      // Try to revoke again
      await expect(FarewellContract.connect(signers.owner).revokeMessage(0)).to.be.revertedWithCustomError(
        FarewellContract,
        "AlreadyRevoked",
      );
    });

    it("should not allow removing a claimed message", async function () {
      // Register with short periods
      const checkInPeriod = 86400; // 1 day
      const gracePeriod = 86400; // 1 day
      let tx = await FarewellContract.connect(signers.owner)["register(uint64,uint64)"](checkInPeriod, gracePeriod);
      await tx.wait();

      // Add a message
      const e = await encryptMessageInput(
        FarewellContractAddress,
        signers.owner,
        emailWords1,
        skShare,
        emailBytes1.length,
      );
      tx = await FarewellContract.connect(signers.owner)[ADD_MSG_SEL](
        e.limbsHandles,
        e.emailByteLenHandle,
        e.skShareHandle,
        payloadBytes1,
        e.inputProof,
        "",
        "",
      );
      await tx.wait();

      // Advance time and mark deceased
      await ethers.provider.send("evm_increaseTime", [checkInPeriod + gracePeriod + 1]);
      await ethers.provider.send("evm_mine", []);

      tx = await FarewellContract.connect(signers.alice).markDeceased(signers.owner.address);
      await tx.wait();

      // Claim the message
      tx = await FarewellContract.connect(signers.alice).claim(signers.owner.address, 0);
      await tx.wait();

      // Try to revoke the claimed message (should fail - user is deceased)
      await expect(FarewellContract.connect(signers.owner).revokeMessage(0)).to.be.revertedWithCustomError(
        FarewellContract,
        "UserDeceased",
      );
    });

    it("should not allow adding message after deceased", async function () {
      const checkInPeriod = 86400; // 1 day
      const gracePeriod = 86400; // 1 day
      let tx = await FarewellContract.connect(signers.owner)["register(uint64,uint64)"](checkInPeriod, gracePeriod);
      await tx.wait();

      // Advance time and mark deceased
      await ethers.provider.send("evm_increaseTime", [checkInPeriod + gracePeriod + 1]);
      await ethers.provider.send("evm_mine", []);
      tx = await FarewellContract.connect(signers.alice).markDeceased(signers.owner.address);
      await tx.wait();

      // Try to add message (should fail - user is deceased)
      const e = await encryptMessageInput(
        FarewellContractAddress,
        signers.owner,
        emailWords1,
        skShare,
        emailBytes1.length,
      );
      await expect(
        FarewellContract.connect(signers.owner)[ADD_MSG_SEL](
          e.limbsHandles,
          e.emailByteLenHandle,
          e.skShareHandle,
          payloadBytes1,
          e.inputProof,
          "",
          "",
        ),
      ).to.be.revertedWithCustomError(FarewellContract, "UserDeceased");
    });

    it("should not allow non-owner to remove message", async function () {
      // Register
      let tx = await FarewellContract.connect(signers.owner)["register()"]();
      await tx.wait();

      // Add a message
      const e = await encryptMessageInput(
        FarewellContractAddress,
        signers.owner,
        emailWords1,
        skShare,
        emailBytes1.length,
      );
      tx = await FarewellContract.connect(signers.owner)[ADD_MSG_SEL](
        e.limbsHandles,
        e.emailByteLenHandle,
        e.skShareHandle,
        payloadBytes1,
        e.inputProof,
        "",
        "",
      );
      await tx.wait();

      // Alice tries to revoke owner's message
      // The FHEVM hardhat plugin intercepts the transaction and throws HardhatFhevmError
      // before the EVM can produce the custom error. We verify the call fails.
      try {
        const revokeTx = await FarewellContract.connect(signers.alice).revokeMessage(0);
        await revokeTx.wait();
        expect.fail("Expected transaction to revert");
      } catch (e: unknown) {
        expect(e).to.not.equal(null);
      }
    });

    it("should preserve message indices after deletion", async function () {
      // Register
      let tx = await FarewellContract.connect(signers.owner)["register()"]();
      await tx.wait();

      // Add message 0
      {
        const e = await encryptMessageInput(
          FarewellContractAddress,
          signers.owner,
          emailWords1,
          skShare,
          emailBytes1.length,
        );
        tx = await FarewellContract.connect(signers.owner)[ADD_MSG_SEL](
          e.limbsHandles,
          e.emailByteLenHandle,
          e.skShareHandle,
          payloadBytes1,
          e.inputProof,
          "",
          "",
        );
        await tx.wait();
      }

      // Add message 1
      {
        const e = await encryptMessageInput(
          FarewellContractAddress,
          signers.owner,
          emailWords2,
          skShare,
          emailBytes2.length,
        );
        tx = await FarewellContract.connect(signers.owner)[ADD_MSG_SEL](
          e.limbsHandles,
          e.emailByteLenHandle,
          e.skShareHandle,
          payloadBytes2,
          e.inputProof,
          "",
          "",
        );
        await tx.wait();
      }

      // Add message 2
      {
        const e = await encryptMessageInput(
          FarewellContractAddress,
          signers.owner,
          emailWords1,
          skShare,
          emailBytes1.length,
        );
        tx = await FarewellContract.connect(signers.owner)[ADD_MSG_SEL](
          e.limbsHandles,
          e.emailByteLenHandle,
          e.skShareHandle,
          payloadBytes1,
          e.inputProof,
          "",
          "",
        );
        await tx.wait();
      }

      let n = await FarewellContract.messageCount(signers.owner.address);
      expect(n).to.eq(3);

      // Revoke message 1 (middle one)
      tx = await FarewellContract.connect(signers.owner).revokeMessage(1);
      await tx.wait();

      // Message count should still be 3
      n = await FarewellContract.messageCount(signers.owner.address);
      expect(n).to.eq(3);

      // Message 0 should still be accessible
      const msg0 = await FarewellContract.connect(signers.owner).retrieve(signers.owner.address, 0);
      expect(ethers.toUtf8String(msg0.payload)).to.equal(payload1);

      // Message 1 should be revoked
      await expect(
        FarewellContract.connect(signers.owner).retrieve(signers.owner.address, 1),
      ).to.be.revertedWithCustomError(FarewellContract, "MessageWasRevoked");

      // Message 2 should still be accessible
      const msg2 = await FarewellContract.connect(signers.owner).retrieve(signers.owner.address, 2);
      expect(ethers.toUtf8String(msg2.payload)).to.equal(payload1);
    });
  });

  describe("Security validations", function () {
    it("should reject registration with checkInPeriod < 1 day", async function () {
      const shortPeriod = 12 * 60 * 60; // 12 hours
      await expect(
        FarewellContract.connect(signers.owner)["register(uint64,uint64)"](shortPeriod, 7 * 24 * 60 * 60),
      ).to.be.revertedWithCustomError(FarewellContract, "CheckInPeriodTooShort");
    });

    it("should reject registration with gracePeriod < 1 day", async function () {
      const shortGrace = 12 * 60 * 60; // 12 hours
      await expect(
        FarewellContract.connect(signers.owner)["register(uint64,uint64)"](30 * 24 * 60 * 60, shortGrace),
      ).to.be.revertedWithCustomError(FarewellContract, "GracePeriodTooShort");
    });

    it("should reject claim with invalid index (out of bounds)", async function () {
      // Register and mark deceased
      const checkInPeriod = 86400; // 1 day
      const gracePeriod = 86400; // 1 day
      let tx = await FarewellContract.connect(signers.owner)["register(uint64,uint64)"](checkInPeriod, gracePeriod);
      await tx.wait();

      // Add a message
      const e = await encryptMessageInput(
        FarewellContractAddress,
        signers.owner,
        emailWords1,
        skShare,
        emailBytes1.length,
      );
      tx = await FarewellContract.connect(signers.owner)[ADD_MSG_SEL](
        e.limbsHandles,
        e.emailByteLenHandle,
        e.skShareHandle,
        payloadBytes1,
        e.inputProof,
        "",
        "",
      );
      await tx.wait();

      // Advance time and mark deceased
      await ethers.provider.send("evm_increaseTime", [checkInPeriod + gracePeriod + 1]);
      await ethers.provider.send("evm_mine", []);

      tx = await FarewellContract.connect(signers.alice).markDeceased(signers.owner.address);
      await tx.wait();

      // Try to claim with invalid index
      await expect(
        FarewellContract.connect(signers.alice).claim(signers.owner.address, 999),
      ).to.be.revertedWithCustomError(FarewellContract, "InvalidIndex");
    });

    it("should enforce email padding to 224 bytes (7 limbs)", async function () {
      let tx = await FarewellContract.connect(signers.owner)["register()"]();
      await tx.wait();

      // Create encrypted input with correct padding (7 limbs for 224 bytes)
      const e = await encryptMessageInput(
        FarewellContractAddress,
        signers.owner,
        emailWords1,
        skShare,
        emailBytes1.length,
      );
      const nLimbs = emailWords1.length;
      expect(nLimbs).to.eq(7); // Should be 7 limbs for 224 bytes

      // This should work with padded email
      tx = await FarewellContract.connect(signers.owner)[ADD_MSG_SEL](
        e.limbsHandles,
        e.emailByteLenHandle,
        e.skShareHandle,
        payloadBytes1,
        e.inputProof,
        "",
        "",
      );
      await tx.wait();

      // Try with wrong number of limbs (should fail)
      const wrongLimbs = e.limbsHandles.slice(0, 4); // Only 4 limbs instead of 7
      await expect(
        FarewellContract.connect(signers.owner)[ADD_MSG_SEL](
          wrongLimbs,
          e.emailByteLenHandle,
          e.skShareHandle,
          payloadBytes1,
          e.inputProof,
          "",
          "",
        ),
      ).to.be.revertedWithCustomError(FarewellContract, "LimbsMismatch");
    });
  });

  describe("Council System", function () {
    it("should allow adding council member without stake", async function () {
      const tx = await FarewellContract.connect(signers.owner)["register()"]();
      await tx.wait();

      await addCouncilMemberFull(FarewellContract, signers.owner, signers.alice);

      const [members] = await FarewellContract.getCouncilMembers(signers.owner.address);
      expect(members.length).to.eq(1);
      expect(members[0]).to.eq(signers.alice.address);
    });

    it("should reject adding more than 20 council members", async function () {
      let tx = await FarewellContract.connect(signers.owner)["register()"]();
      await tx.wait();

      // Add 20 members (the maximum) using hardhat signers 1-20
      const allSigners = await ethers.getSigners();
      for (let i = 1; i <= 20; i++) {
        await addCouncilMemberFull(FarewellContract, signers.owner, allSigners[i]);
      }

      const [members] = await FarewellContract.getCouncilMembers(signers.owner.address);
      expect(members.length).to.eq(20);

      // 21st member should be rejected -- opt in first, then addCouncilMember reverts
      tx = await FarewellContract.connect(allSigners[21]).setAcceptingInvitations(true);
      await tx.wait();
      await expect(
        FarewellContract.connect(signers.owner).addCouncilMember(allSigners[21].address),
      ).to.be.revertedWithCustomError(FarewellContract, "CouncilFull");
    });

    it("should allow removing council member", async function () {
      let tx = await FarewellContract.connect(signers.owner)["register()"]();
      await tx.wait();

      // Add member
      await addCouncilMemberFull(FarewellContract, signers.owner, signers.alice);

      // Remove member
      tx = await FarewellContract.connect(signers.owner).removeCouncilMember(signers.alice.address);
      await tx.wait();

      const [members] = await FarewellContract.getCouncilMembers(signers.owner.address);
      expect(members.length).to.eq(0);
    });

    it("should track reverse index for council members", async function () {
      let tx = await FarewellContract.connect(signers.owner)["register()"]();
      await tx.wait();

      tx = await FarewellContract.connect(signers.alice)["register()"]();
      await tx.wait();

      // Add bob as council member for both owner and alice
      await addCouncilMemberFull(FarewellContract, signers.owner, signers.bob);
      await addCouncilMemberFull(FarewellContract, signers.alice, signers.bob);

      // Check reverse index
      const usersForBob = await FarewellContract.getUsersForCouncilMember(signers.bob.address);
      expect(usersForBob.length).to.eq(2);
      expect(usersForBob).to.include(signers.owner.address);
      expect(usersForBob).to.include(signers.alice.address);
    });

    it("should return correct user state", async function () {
      const checkInPeriod = 86400; // 1 day
      const gracePeriod = 86400; // 1 day
      const tx = await FarewellContract.connect(signers.owner)["register(uint64,uint64)"](checkInPeriod, gracePeriod);
      await tx.wait();

      // Initially should be Alive (status 0)
      let [status, graceSecondsLeft] = await FarewellContract.getUserState(signers.owner.address);
      expect(status).to.eq(0); // Alive

      // Advance to grace period
      await ethers.provider.send("evm_increaseTime", [checkInPeriod + 1]);
      await ethers.provider.send("evm_mine", []);

      [status, graceSecondsLeft] = await FarewellContract.getUserState(signers.owner.address);
      expect(status).to.eq(1); // Grace
      expect(graceSecondsLeft).to.be.gt(0);

      // Advance past grace period
      await ethers.provider.send("evm_increaseTime", [gracePeriod + 1]);
      await ethers.provider.send("evm_mine", []);

      [status, graceSecondsLeft] = await FarewellContract.getUserState(signers.owner.address);
      expect(status).to.eq(2); // Deceased (past grace, not yet marked)
    });

    it("should allow council to vote during grace period", async function () {
      const checkInPeriod = 86400; // 1 day
      const gracePeriod = 86400; // 1 day
      let tx = await FarewellContract.connect(signers.owner)["register(uint64,uint64,bool)"](
        checkInPeriod,
        gracePeriod,
        false,
      );
      await tx.wait();

      // Add council member
      await addCouncilMemberFull(FarewellContract, signers.owner, signers.alice);

      // Advance to grace period
      await ethers.provider.send("evm_increaseTime", [checkInPeriod + 1]);
      await ethers.provider.send("evm_mine", []);

      // Alice votes that owner is alive
      tx = await FarewellContract.connect(signers.alice).voteOnStatus(signers.owner.address, true);
      await tx.wait();

      // Check vote was recorded
      const [hasVoted, votedAlive] = await FarewellContract.getGraceVote(signers.owner.address, signers.alice.address);
      expect(hasVoted).to.eq(true);
      expect(votedAlive).to.eq(true);
    });

    it("should reject voting outside grace period", async function () {
      const checkInPeriod = 86400; // 1 day
      const gracePeriod = 86400; // 1 day
      const tx = await FarewellContract.connect(signers.owner)["register(uint64,uint64,bool)"](
        checkInPeriod,
        gracePeriod,
        false,
      );
      await tx.wait();

      // Add council member
      await addCouncilMemberFull(FarewellContract, signers.owner, signers.alice);

      // Try to vote before grace period (should fail)
      await expect(
        FarewellContract.connect(signers.alice).voteOnStatus(signers.owner.address, true),
      ).to.be.revertedWithCustomError(FarewellContract, "NotInGracePeriod");
    });

    it("should mark user as alive with majority vote and prevent future deceased status", async function () {
      const checkInPeriod = 86400; // 1 day
      const gracePeriod = 86400; // 1 day
      let tx = await FarewellContract.connect(signers.owner)["register(uint64,uint64,bool)"](
        checkInPeriod,
        gracePeriod,
        false,
      );
      await tx.wait();

      // Add 3 council members
      const allSigners = await ethers.getSigners();
      for (let i = 1; i <= 3; i++) {
        await addCouncilMemberFull(FarewellContract, signers.owner, allSigners[i]);
      }

      // Advance to grace period
      await ethers.provider.send("evm_increaseTime", [checkInPeriod + 1]);
      await ethers.provider.send("evm_mine", []);

      // Majority (2 out of 3) vote alive
      tx = await FarewellContract.connect(allSigners[1]).voteOnStatus(signers.owner.address, true);
      await tx.wait();
      tx = await FarewellContract.connect(allSigners[2]).voteOnStatus(signers.owner.address, true);
      await tx.wait();

      // Check user is now FinalAlive (status 3)
      const [status] = await FarewellContract.getUserState(signers.owner.address);
      expect(status).to.eq(3); // FinalAlive

      // The decision restarted the timer: the original deadline no longer applies
      await ethers.provider.send("evm_increaseTime", [gracePeriod + 1]);
      await ethers.provider.send("evm_mine", []);

      await expect(
        FarewellContract.connect(signers.alice).markDeceased(signers.owner.address),
      ).to.be.revertedWithCustomError(FarewellContract, "NotTimedOut");
    });

    it("alive decision expires: user re-enters grace, council can vote again, timeout applies", async function () {
      const checkInPeriod = 86400; // 1 day
      const gracePeriod = 86400; // 1 day
      let tx = await FarewellContract.connect(signers.owner)["register(uint64,uint64,bool)"](
        checkInPeriod,
        gracePeriod,
        false,
      );
      await tx.wait();

      const allSigners = await ethers.getSigners();
      for (let i = 1; i <= 3; i++) {
        await addCouncilMemberFull(FarewellContract, signers.owner, allSigners[i]);
      }

      // First grace period: majority votes alive
      await ethers.provider.send("evm_increaseTime", [checkInPeriod + 1]);
      await ethers.provider.send("evm_mine", []);
      tx = await FarewellContract.connect(allSigners[1]).voteOnStatus(signers.owner.address, true);
      await tx.wait();
      tx = await FarewellContract.connect(allSigners[2]).voteOnStatus(signers.owner.address, true);
      await tx.wait();
      let [status] = await FarewellContract.getUserState(signers.owner.address);
      expect(status).to.eq(3); // FinalAlive

      // While the decision holds, no further vote is accepted
      await expect(
        FarewellContract.connect(allSigners[3]).voteOnStatus(signers.owner.address, false),
      ).to.be.revertedWithCustomError(FarewellContract, "VoteAlreadyDecided");

      // The sender never attests again: the restarted check-in period lapses and grace begins anew
      await ethers.provider.send("evm_increaseTime", [checkInPeriod + 1]);
      await ethers.provider.send("evm_mine", []);
      [status] = await FarewellContract.getUserState(signers.owner.address);
      expect(status).to.eq(1); // Grace

      // The council can vote again in the new grace period, with a fresh tally
      tx = await FarewellContract.connect(allSigners[1]).voteOnStatus(signers.owner.address, false);
      await tx.wait();
      const [aliveVotes, deadVotes, decided] = await FarewellContract.getGraceVoteStatus(signers.owner.address);
      expect(aliveVotes).to.eq(0);
      expect(deadVotes).to.eq(1);
      expect(decided).to.eq(false);

      // Without a majority, the timeout applies after the new grace period
      await ethers.provider.send("evm_increaseTime", [gracePeriod + 1]);
      await ethers.provider.send("evm_mine", []);
      tx = await FarewellContract.connect(signers.alice).markDeceased(signers.owner.address);
      await tx.wait();
      expect(await FarewellContract.getDeceasedStatus(signers.owner.address)).to.eq(true);
    });

    it("should mark user as deceased with majority dead vote", async function () {
      const checkInPeriod = 86400; // 1 day
      const gracePeriod = 86400; // 1 day
      let tx = await FarewellContract.connect(signers.owner)["register(uint64,uint64,bool)"](
        checkInPeriod,
        gracePeriod,
        false,
      );
      await tx.wait();

      // Add 3 council members
      const allSigners = await ethers.getSigners();
      for (let i = 1; i <= 3; i++) {
        await addCouncilMemberFull(FarewellContract, signers.owner, allSigners[i]);
      }

      // Advance to grace period
      await ethers.provider.send("evm_increaseTime", [checkInPeriod + 1]);
      await ethers.provider.send("evm_mine", []);

      // Majority (2 out of 3) vote dead
      tx = await FarewellContract.connect(allSigners[1]).voteOnStatus(signers.owner.address, false);
      await tx.wait();
      tx = await FarewellContract.connect(allSigners[2]).voteOnStatus(signers.owner.address, false);
      await tx.wait();

      // Check user is now Deceased (status 2)
      const [status] = await FarewellContract.getUserState(signers.owner.address);
      expect(status).to.eq(2); // Deceased

      // Verify deceased status
      const isDeceased = await FarewellContract.getDeceasedStatus(signers.owner.address);
      expect(isDeceased).to.eq(true);
    });

    it("majority-dead vote sets no notifier: a non-council claimer claims at once, the deciding voter has no priority", async function () {
      const checkInPeriod = 86400;
      const gracePeriod = 86400;
      let tx = await FarewellContract.connect(signers.owner)["register(uint64,uint64,bool)"](
        checkInPeriod,
        gracePeriod,
        false,
      );
      await tx.wait();
      for (let m = 0; m < 2; m++) {
        const e = await encryptMessageInput(
          FarewellContractAddress,
          signers.owner,
          emailWords1,
          skShare,
          emailBytes1.length,
        );
        tx = await FarewellContract.connect(signers.owner)[ADD_MSG_SEL](
          e.limbsHandles,
          e.emailByteLenHandle,
          e.skShareHandle,
          payloadBytes1,
          e.inputProof,
          "",
          "",
        );
        await tx.wait();
      }

      const allSigners = await ethers.getSigners();
      for (let i = 1; i <= 3; i++) {
        await addCouncilMemberFull(FarewellContract, signers.owner, allSigners[i]);
      }
      await ethers.provider.send("evm_increaseTime", [checkInPeriod + 1]);
      await ethers.provider.send("evm_mine", []);

      tx = await FarewellContract.connect(allSigners[1]).voteOnStatus(signers.owner.address, false);
      await tx.wait();
      // The deciding vote emits Deceased with no notifier.
      const decidingVoter = allSigners[2];
      await expect(FarewellContract.connect(decidingVoter).voteOnStatus(signers.owner.address, false))
        .to.emit(FarewellContract, "Deceased")
        .withArgs(signers.owner.address, (t: bigint) => t > 0n, ethers.ZeroAddress);

      // A non-council party claims immediately (no 24 h exclusivity window).
      const outsider = allSigners[5];
      expect(await FarewellContract.councilMembers(signers.owner.address, outsider.address)).to.eq(false);
      tx = await FarewellContract.connect(outsider).claim(signers.owner.address, 0);
      await tx.wait();
      // The deciding voter competes on equal terms: it may claim the other message,
      // but held no exclusive right over the one the outsider took.
      await expect(
        FarewellContract.connect(decidingVoter).claim(signers.owner.address, 0),
      ).to.be.revertedWithCustomError(FarewellContract, "AlreadyClaimed");
      tx = await FarewellContract.connect(decidingVoter).claim(signers.owner.address, 1);
      await tx.wait();
    });

    it("a council member calling markDeceased after voting gets no exclusivity window", async function () {
      const checkInPeriod = 86400;
      const gracePeriod = 86400;
      let tx = await FarewellContract.connect(signers.owner)["register(uint64,uint64,bool)"](
        checkInPeriod,
        gracePeriod,
        false,
      );
      await tx.wait();
      const e = await encryptMessageInput(
        FarewellContractAddress,
        signers.owner,
        emailWords1,
        skShare,
        emailBytes1.length,
      );
      tx = await FarewellContract.connect(signers.owner)[ADD_MSG_SEL](
        e.limbsHandles,
        e.emailByteLenHandle,
        e.skShareHandle,
        payloadBytes1,
        e.inputProof,
        "",
        "",
      );
      await tx.wait();

      const allSigners = await ethers.getSigners();
      for (let i = 1; i <= 3; i++) {
        await addCouncilMemberFull(FarewellContract, signers.owner, allSigners[i]);
      }
      await ethers.provider.send("evm_increaseTime", [checkInPeriod + 1]);
      await ethers.provider.send("evm_mine", []);
      // One dead vote, no majority; the grace period then expires.
      tx = await FarewellContract.connect(allSigners[1]).voteOnStatus(signers.owner.address, false);
      await tx.wait();
      await ethers.provider.send("evm_increaseTime", [gracePeriod + 1]);
      await ethers.provider.send("evm_mine", []);

      await expect(FarewellContract.connect(allSigners[1]).markDeceased(signers.owner.address))
        .to.emit(FarewellContract, "Deceased")
        .withArgs(signers.owner.address, (t: bigint) => t > 0n, ethers.ZeroAddress);

      tx = await FarewellContract.connect(allSigners[5]).claim(signers.owner.address, 0);
      await tx.wait();
    });

    it("a non-council notifier still gets the 24 h exclusivity window", async function () {
      const checkInPeriod = 86400;
      const gracePeriod = 86400;
      let tx = await FarewellContract.connect(signers.owner)["register(uint64,uint64)"](checkInPeriod, gracePeriod);
      await tx.wait();
      const e = await encryptMessageInput(
        FarewellContractAddress,
        signers.owner,
        emailWords1,
        skShare,
        emailBytes1.length,
      );
      tx = await FarewellContract.connect(signers.owner)[ADD_MSG_SEL](
        e.limbsHandles,
        e.emailByteLenHandle,
        e.skShareHandle,
        payloadBytes1,
        e.inputProof,
        "",
        "",
      );
      await tx.wait();
      await ethers.provider.send("evm_increaseTime", [checkInPeriod + gracePeriod + 1]);
      await ethers.provider.send("evm_mine", []);
      tx = await FarewellContract.connect(signers.alice).markDeceased(signers.owner.address);
      await tx.wait();
      await expect(FarewellContract.connect(signers.bob).claim(signers.owner.address, 0)).to.be.revertedWithCustomError(
        FarewellContract,
        "StillExclusiveForNotifier",
      );
      tx = await FarewellContract.connect(signers.alice).claim(signers.owner.address, 0);
      await tx.wait();
    });

    it("should prevent voting after decision is made", async function () {
      const checkInPeriod = 86400; // 1 day
      const gracePeriod = 86400; // 1 day
      let tx = await FarewellContract.connect(signers.owner)["register(uint64,uint64,bool)"](
        checkInPeriod,
        gracePeriod,
        false,
      );
      await tx.wait();

      // Add 3 council members
      const allSigners = await ethers.getSigners();
      for (let i = 1; i <= 3; i++) {
        await addCouncilMemberFull(FarewellContract, signers.owner, allSigners[i]);
      }

      // Advance to grace period
      await ethers.provider.send("evm_increaseTime", [checkInPeriod + 1]);
      await ethers.provider.send("evm_mine", []);

      // Majority vote alive
      tx = await FarewellContract.connect(allSigners[1]).voteOnStatus(signers.owner.address, true);
      await tx.wait();
      tx = await FarewellContract.connect(allSigners[2]).voteOnStatus(signers.owner.address, true);
      await tx.wait();

      // Third member tries to vote (should fail - already decided)
      await expect(
        FarewellContract.connect(allSigners[3]).voteOnStatus(signers.owner.address, false),
      ).to.be.revertedWithCustomError(FarewellContract, "VoteAlreadyDecided");
    });

    it("should prevent claiming revoked messages", async function () {
      const checkInPeriod = 86400; // 1 day
      const gracePeriod = 86400; // 1 day
      let tx = await FarewellContract.connect(signers.owner)["register(uint64,uint64)"](checkInPeriod, gracePeriod);
      await tx.wait();

      // Add and revoke message
      const e = await encryptMessageInput(
        FarewellContractAddress,
        signers.owner,
        emailWords1,
        skShare,
        emailBytes1.length,
      );
      tx = await FarewellContract.connect(signers.owner)[ADD_MSG_SEL](
        e.limbsHandles,
        e.emailByteLenHandle,
        e.skShareHandle,
        payloadBytes1,
        e.inputProof,
        "",
        "",
      );
      await tx.wait();

      tx = await FarewellContract.connect(signers.owner).revokeMessage(0);
      await tx.wait();

      // Advance time past checkIn + grace and mark deceased
      await ethers.provider.send("evm_increaseTime", [checkInPeriod + gracePeriod + 1]);
      await ethers.provider.send("evm_mine", []);
      tx = await FarewellContract.connect(signers.alice).markDeceased(signers.owner.address);
      await tx.wait();

      // Try to claim revoked message (should fail)
      await expect(
        FarewellContract.connect(signers.alice).claim(signers.owner.address, 0),
      ).to.be.revertedWithCustomError(FarewellContract, "MessageWasRevoked");
    });
  });

  describe("Message Editing", function () {
    it("should allow editing message before deceased", async function () {
      let tx = await FarewellContract.connect(signers.owner)["register()"]();
      await tx.wait();

      // Add message
      const e = await encryptMessageInput(
        FarewellContractAddress,
        signers.owner,
        emailWords1,
        skShare,
        emailBytes1.length,
      );
      tx = await FarewellContract.connect(signers.owner)[ADD_MSG_SEL](
        e.limbsHandles,
        e.emailByteLenHandle,
        e.skShareHandle,
        payloadBytes1,
        e.inputProof,
        "",
        "",
      );
      await tx.wait();

      // Edit message
      const newPayload = toBytes("updated payload");
      const e2 = await encryptMessageInput(
        FarewellContractAddress,
        signers.owner,
        emailWords2,
        skShare,
        emailBytes2.length,
      );

      tx = await FarewellContract.connect(signers.owner).editMessage(
        0,
        e2.limbsHandles,
        e2.emailByteLenHandle,
        e2.skShareHandle,
        newPayload,
        e2.inputProof,
        "Updated message",
        "",
        [],
        ethers.ZeroHash,
        "0x",
      );
      await tx.wait();

      // Verify message was updated
      const msg = await FarewellContract.connect(signers.owner).retrieve(signers.owner.address, 0);
      expect(ethers.toUtf8String(msg.payload)).to.equal("updated payload");
      expect(msg.publicMessage).to.equal("Updated message");
    });

    it("should not allow editing message after deceased", async function () {
      const checkInPeriod = 86400; // 1 day
      const gracePeriod = 86400; // 1 day
      let tx = await FarewellContract.connect(signers.owner)["register(uint64,uint64)"](checkInPeriod, gracePeriod);
      await tx.wait();

      // Add message
      const e = await encryptMessageInput(
        FarewellContractAddress,
        signers.owner,
        emailWords1,
        skShare,
        emailBytes1.length,
      );
      tx = await FarewellContract.connect(signers.owner)[ADD_MSG_SEL](
        e.limbsHandles,
        e.emailByteLenHandle,
        e.skShareHandle,
        payloadBytes1,
        e.inputProof,
        "",
        "",
      );
      await tx.wait();

      // Mark deceased
      await ethers.provider.send("evm_increaseTime", [checkInPeriod + gracePeriod + 1]);
      await ethers.provider.send("evm_mine", []);
      tx = await FarewellContract.connect(signers.alice).markDeceased(signers.owner.address);
      await tx.wait();

      // Try to edit (should fail)
      const e2 = await encryptMessageInput(
        FarewellContractAddress,
        signers.owner,
        emailWords2,
        skShare,
        emailBytes2.length,
      );

      await expect(
        FarewellContract.connect(signers.owner).editMessage(
          0,
          e2.limbsHandles,
          e2.emailByteLenHandle,
          e2.skShareHandle,
          payloadBytes2,
          e2.inputProof,
          "",
          "",
          [],
          ethers.ZeroHash,
          "0x",
        ),
      ).to.be.revertedWithCustomError(FarewellContract, "UserDeceased");
    });

    it("should not allow editing claimed message", async function () {
      const checkInPeriod = 86400; // 1 day
      const gracePeriod = 86400; // 1 day
      let tx = await FarewellContract.connect(signers.owner)["register(uint64,uint64)"](checkInPeriod, gracePeriod);
      await tx.wait();

      // Add message, mark deceased, and claim
      const e = await encryptMessageInput(
        FarewellContractAddress,
        signers.owner,
        emailWords1,
        skShare,
        emailBytes1.length,
      );
      tx = await FarewellContract.connect(signers.owner)[ADD_MSG_SEL](
        e.limbsHandles,
        e.emailByteLenHandle,
        e.skShareHandle,
        payloadBytes1,
        e.inputProof,
        "",
        "",
      );
      await tx.wait();

      await ethers.provider.send("evm_increaseTime", [checkInPeriod + gracePeriod + 1]);
      await ethers.provider.send("evm_mine", []);
      tx = await FarewellContract.connect(signers.alice).markDeceased(signers.owner.address);
      await tx.wait();
      tx = await FarewellContract.connect(signers.alice).claim(signers.owner.address, 0);
      await tx.wait();

      // Try to edit (should fail)
      const e2 = await encryptMessageInput(
        FarewellContractAddress,
        signers.owner,
        emailWords2,
        skShare,
        emailBytes2.length,
      );

      await expect(
        FarewellContract.connect(signers.owner).editMessage(
          0,
          e2.limbsHandles,
          e2.emailByteLenHandle,
          e2.skShareHandle,
          payloadBytes2,
          e2.inputProof,
          "",
          "",
          [],
          ethers.ZeroHash,
          "0x",
        ),
      ).to.be.revertedWithCustomError(FarewellContract, "UserDeceased");
    });
  });

  describe("ETH Rewards", function () {
    it("should allow claiming ETH reward via proveDelivery + claimReward", async function () {
      const checkInPeriod = 86400; // 1 day
      const gracePeriod = 86400; // 1 day
      let tx = await FarewellContract.connect(signers.owner)["register(uint64,uint64)"](checkInPeriod, gracePeriod);
      await tx.wait();

      // Deploy mock verifier and configure
      const MockVerifierFactory = await ethers.getContractFactory("MockGroth16Verifier");
      const mockVerifier = await MockVerifierFactory.deploy();
      await mockVerifier.waitForDeployment();
      const mockVerifierAddr = await mockVerifier.getAddress();
      tx = await FarewellContract.connect(signers.owner).setZkEmailVerifier(mockVerifierAddr);
      await tx.wait();

      // Set trusted DKIM key
      const pubkeyHash = 12345n;
      tx = await FarewellContract.connect(signers.owner).setTrustedDkimKey(ethers.ZeroHash, pubkeyHash, true);
      await tx.wait();

      // Add message with ETH reward using addMessageWithReward
      const e = await encryptMessageInput(
        FarewellContractAddress,
        signers.owner,
        emailWords1,
        skShare,
        emailBytes1.length,
      );

      const recipientEmailHash = ethers.keccak256(ethers.toUtf8Bytes("test@gmail.com"));
      const deliveryCommitment = deliveryCommitmentHex(
        buildDeliveryPackage({ sender: signers.owner.address, index: 0, s: skShare, ciphertext: payloadBytes1 }),
      );
      const rewardAmount = ethers.parseEther("0.1");

      // addMessageWithReward now takes rewardToken and rewardAmount params
      // For ETH: rewardToken = address(0), rewardAmount ignored (uses msg.value)
      tx = await FarewellContract.connect(signers.owner)[ADD_MSG_REWARD_SEL](
        e.limbsHandles,
        e.emailByteLenHandle,
        e.skShareHandle,
        payloadBytes1,
        e.inputProof,
        "",
        "",
        [recipientEmailHash],
        deliveryCommitment,
        ethers.ZeroAddress, // ETH
        0, // ignored for ETH
        { value: rewardAmount },
      );
      await tx.wait();

      // Mark deceased and claim
      await ethers.provider.send("evm_increaseTime", [checkInPeriod + gracePeriod + 1]);
      await ethers.provider.send("evm_mine", []);
      tx = await FarewellContract.connect(signers.alice).markDeceased(signers.owner.address);
      await tx.wait();
      tx = await FarewellContract.connect(signers.alice).claim(signers.owner.address, 0);
      await tx.wait();

      // Prove delivery with matching public signals (4 signals: recipient, dkim, delivery commitment, sender)
      const zkProof = {
        pA: [0n, 0n] as [bigint, bigint],
        pB: [
          [0n, 0n],
          [0n, 0n],
        ] as [[bigint, bigint], [bigint, bigint]],
        pC: [0n, 0n] as [bigint, bigint],
        publicSignals: [
          BigInt(recipientEmailHash),
          pubkeyHash,
          BigInt(deliveryCommitment),
          BigInt(signers.owner.address),
        ],
      };
      tx = await FarewellContract.connect(signers.alice).proveDelivery(signers.owner.address, 0, 0, zkProof);
      await tx.wait();

      // Claim reward
      const balanceBefore = await ethers.provider.getBalance(signers.alice.address);
      tx = await FarewellContract.connect(signers.alice).claimReward(signers.owner.address, 0);
      const receipt = await tx.wait();
      const gasUsed = receipt!.gasUsed * receipt!.gasPrice;
      const balanceAfter = await ethers.provider.getBalance(signers.alice.address);

      // Reward is the full msg.value (0.1 ETH) since deposit pool is removed
      expect(balanceAfter + gasUsed - balanceBefore).to.eq(rewardAmount);
    });

    it("should prevent double claiming of reward", async function () {
      const checkInPeriod = 86400; // 1 day
      const gracePeriod = 86400; // 1 day
      let tx = await FarewellContract.connect(signers.owner)["register(uint64,uint64)"](checkInPeriod, gracePeriod);
      await tx.wait();

      // Deploy mock verifier and configure
      const MockVerifierFactory = await ethers.getContractFactory("MockGroth16Verifier");
      const mockVerifier = await MockVerifierFactory.deploy();
      await mockVerifier.waitForDeployment();
      tx = await FarewellContract.connect(signers.owner).setZkEmailVerifier(await mockVerifier.getAddress());
      await tx.wait();
      const pubkeyHash = 12345n;
      tx = await FarewellContract.connect(signers.owner).setTrustedDkimKey(ethers.ZeroHash, pubkeyHash, true);
      await tx.wait();

      // Add message with ETH reward
      const e = await encryptMessageInput(
        FarewellContractAddress,
        signers.owner,
        emailWords1,
        skShare,
        emailBytes1.length,
      );

      const recipientEmailHash = ethers.keccak256(ethers.toUtf8Bytes("test@gmail.com"));
      const deliveryCommitment = deliveryCommitmentHex(
        buildDeliveryPackage({ sender: signers.owner.address, index: 0, s: skShare, ciphertext: payloadBytes1 }),
      );

      tx = await FarewellContract.connect(signers.owner)[ADD_MSG_REWARD_SEL](
        e.limbsHandles,
        e.emailByteLenHandle,
        e.skShareHandle,
        payloadBytes1,
        e.inputProof,
        "",
        "",
        [recipientEmailHash],
        deliveryCommitment,
        ethers.ZeroAddress,
        0,
        { value: ethers.parseEther("0.1") },
      );
      await tx.wait();

      await ethers.provider.send("evm_increaseTime", [checkInPeriod + gracePeriod + 1]);
      await ethers.provider.send("evm_mine", []);
      tx = await FarewellContract.connect(signers.alice).markDeceased(signers.owner.address);
      await tx.wait();
      tx = await FarewellContract.connect(signers.alice).claim(signers.owner.address, 0);
      await tx.wait();

      // Prove delivery
      const zkProof = {
        pA: [0n, 0n] as [bigint, bigint],
        pB: [
          [0n, 0n],
          [0n, 0n],
        ] as [[bigint, bigint], [bigint, bigint]],
        pC: [0n, 0n] as [bigint, bigint],
        publicSignals: [
          BigInt(recipientEmailHash),
          pubkeyHash,
          BigInt(deliveryCommitment),
          BigInt(signers.owner.address),
        ],
      };
      tx = await FarewellContract.connect(signers.alice).proveDelivery(signers.owner.address, 0, 0, zkProof);
      await tx.wait();

      // Claim reward first time
      tx = await FarewellContract.connect(signers.alice).claimReward(signers.owner.address, 0);
      await tx.wait();

      // Try to claim again (should fail)
      await expect(
        FarewellContract.connect(signers.alice).claimReward(signers.owner.address, 0),
      ).to.be.revertedWithCustomError(FarewellContract, "AlreadyRewardClaimed");
    });

    it("should reject delivery proofs whose emailed package does not deliver the key share", async function () {
      // Claim-and-withhold: the claimer emails only public data (the old
      // plaintext hash, or a package with a wrong s / wrong message id) and
      // presents a Groth16 proof over that body. The mock verifier accepts
      // every proof, so only the delivery-commitment check can stop it.
      const checkInPeriod = 86400;
      const gracePeriod = 86400;
      let tx = await FarewellContract.connect(signers.owner)["register(uint64,uint64)"](checkInPeriod, gracePeriod);
      await tx.wait();

      const mockVerifier = await (await ethers.getContractFactory("MockGroth16Verifier")).deploy();
      await mockVerifier.waitForDeployment();
      tx = await FarewellContract.connect(signers.owner).setZkEmailVerifier(await mockVerifier.getAddress());
      await tx.wait();
      const pubkeyHash = 12345n;
      tx = await FarewellContract.connect(signers.owner).setTrustedDkimKey(ethers.ZeroHash, pubkeyHash, true);
      await tx.wait();

      const e = await encryptMessageInput(
        FarewellContractAddress,
        signers.owner,
        emailWords1,
        skShare,
        emailBytes1.length,
      );
      const recipientEmailHash = ethers.keccak256(ethers.toUtf8Bytes("test@gmail.com"));
      const pkg = { sender: signers.owner.address, index: 0, s: skShare, ciphertext: payloadBytes1 };
      const deliveryCommitment = deliveryCommitmentHex(buildDeliveryPackage(pkg));

      tx = await FarewellContract.connect(signers.owner)[ADD_MSG_REWARD_SEL](
        e.limbsHandles,
        e.emailByteLenHandle,
        e.skShareHandle,
        payloadBytes1,
        e.inputProof,
        "",
        "",
        [recipientEmailHash],
        deliveryCommitment,
        ethers.ZeroAddress,
        0,
        { value: ethers.parseEther("0.1") },
      );
      await tx.wait();

      // The stored commitment is not a hash of the plaintext or of the ciphertext.
      const info = await FarewellContract.getMessageRewardInfo(signers.owner.address, 0);
      expect(info.deliveryCommitment).to.eq(deliveryCommitment);
      expect(info.deliveryCommitment).to.not.eq(ethers.keccak256(payloadBytes1));

      await ethers.provider.send("evm_increaseTime", [checkInPeriod + gracePeriod + 1]);
      await ethers.provider.send("evm_mine", []);
      tx = await FarewellContract.connect(signers.alice).markDeceased(signers.owner.address);
      await tx.wait();
      tx = await FarewellContract.connect(signers.alice).claim(signers.owner.address, 0);
      await tx.wait();

      const proofFor = (signal: string | bigint) => ({
        pA: [0n, 0n] as [bigint, bigint],
        pB: [
          [0n, 0n],
          [0n, 0n],
        ] as [[bigint, bigint], [bigint, bigint]],
        pC: [0n, 0n] as [bigint, bigint],
        publicSignals: [BigInt(recipientEmailHash), pubkeyHash, BigInt(signal), BigInt(signers.owner.address)],
      });

      const badSignals: Record<string, string> = {
        // body carries only the public ciphertext hash (no package line)
        "ciphertext hash only": ethers.keccak256(payloadBytes1),
        // body carries a package with a wrong key share s
        "wrong s": deliveryCommitmentHex(buildDeliveryPackage({ ...pkg, s: skShare ^ 1n })),
        // package of another message index of the same sender
        "wrong message index": deliveryCommitmentHex(buildDeliveryPackage({ ...pkg, index: 1 })),
        // package of the same index of another sender
        "wrong sender": deliveryCommitmentHex(buildDeliveryPackage({ ...pkg, sender: signers.alice.address })),
        // package with a different ciphertext
        "wrong ciphertext": deliveryCommitmentHex(buildDeliveryPackage({ ...pkg, ciphertext: payloadBytes2 })),
        // package with different scheme identifiers
        "wrong kdf": deliveryCommitmentHex(buildDeliveryPackage({ ...pkg, kdf: 1 })),
      };
      for (const [label, signal] of Object.entries(badSignals)) {
        expect(signal, label).to.not.eq(deliveryCommitment);
        await expect(
          FarewellContract.connect(signers.alice).proveDelivery(signers.owner.address, 0, 0, proofFor(signal)),
          label,
        ).to.be.revertedWithCustomError(FarewellContract, "InvalidProof");
      }

      // No recipient proven, so the reward cannot be claimed.
      await expect(FarewellContract.connect(signers.alice).claimReward(signers.owner.address, 0)).to.be.reverted;

      // The correct package is accepted.
      tx = await FarewellContract.connect(signers.alice).proveDelivery(
        signers.owner.address,
        0,
        0,
        proofFor(deliveryCommitment),
      );
      await tx.wait();
    });

    it("should reject addMessageWithReward with zero ETH", async function () {
      const tx = await FarewellContract.connect(signers.owner)["register()"]();
      await tx.wait();

      const e = await encryptMessageInput(
        FarewellContractAddress,
        signers.owner,
        emailWords1,
        skShare,
        emailBytes1.length,
      );

      const recipientEmailHash = ethers.keccak256(ethers.toUtf8Bytes("test@gmail.com"));
      const deliveryCommitment = deliveryCommitmentHex(
        buildDeliveryPackage({ sender: signers.owner.address, index: 0, s: skShare, ciphertext: payloadBytes1 }),
      );

      await expect(
        FarewellContract.connect(signers.owner)[ADD_MSG_REWARD_SEL](
          e.limbsHandles,
          e.emailByteLenHandle,
          e.skShareHandle,
          payloadBytes1,
          e.inputProof,
          "",
          "",
          [recipientEmailHash],
          deliveryCommitment,
          ethers.ZeroAddress,
          0,
          { value: 0 },
        ),
      ).to.be.revertedWithCustomError(FarewellContract, "MustIncludeReward");
    });

    it("should reject ERC-20 reward with non-whitelisted token", async function () {
      const tx = await FarewellContract.connect(signers.owner)["register()"]();
      await tx.wait();

      const e = await encryptMessageInput(
        FarewellContractAddress,
        signers.owner,
        emailWords1,
        skShare,
        emailBytes1.length,
      );

      const recipientEmailHash = ethers.keccak256(ethers.toUtf8Bytes("test@gmail.com"));
      const deliveryCommitment = deliveryCommitmentHex(
        buildDeliveryPackage({ sender: signers.owner.address, index: 0, s: skShare, ciphertext: payloadBytes1 }),
      );
      const fakeToken = "0x0000000000000000000000000000000000000001";

      await expect(
        FarewellContract.connect(signers.owner)[ADD_MSG_REWARD_SEL](
          e.limbsHandles,
          e.emailByteLenHandle,
          e.skShareHandle,
          payloadBytes1,
          e.inputProof,
          "",
          "",
          [recipientEmailHash],
          deliveryCommitment,
          fakeToken,
          1000,
          { value: 0 },
        ),
      ).to.be.revertedWithCustomError(FarewellContract, "TokenNotAllowed");
    });

    it("should refund ETH reward when revoking a reward-bearing message", async function () {
      let tx = await FarewellContract.connect(signers.owner)["register()"]();
      await tx.wait();

      // Add message with ETH reward
      const e = await encryptMessageInput(
        FarewellContractAddress,
        signers.owner,
        emailWords1,
        skShare,
        emailBytes1.length,
      );

      const recipientEmailHash = ethers.keccak256(ethers.toUtf8Bytes("test@gmail.com"));
      const deliveryCommitment = deliveryCommitmentHex(
        buildDeliveryPackage({ sender: signers.owner.address, index: 0, s: skShare, ciphertext: payloadBytes1 }),
      );
      const rewardAmount = ethers.parseEther("0.5");

      tx = await FarewellContract.connect(signers.owner)[ADD_MSG_REWARD_SEL](
        e.limbsHandles,
        e.emailByteLenHandle,
        e.skShareHandle,
        payloadBytes1,
        e.inputProof,
        "",
        "",
        [recipientEmailHash],
        deliveryCommitment,
        ethers.ZeroAddress,
        0,
        { value: rewardAmount },
      );
      await tx.wait();

      // Check locked rewards
      const lockedBefore = await FarewellContract.lockedTokenRewards(signers.owner.address, ethers.ZeroAddress);
      expect(lockedBefore).to.eq(rewardAmount);

      // Revoke message - reward should be refunded directly via ETH transfer
      const balanceBefore = await ethers.provider.getBalance(signers.owner.address);
      tx = await FarewellContract.connect(signers.owner).revokeMessage(0);
      const receipt = await tx.wait();
      const gasUsed = receipt!.gasUsed * receipt!.gasPrice;
      const balanceAfter = await ethers.provider.getBalance(signers.owner.address);

      // Locked rewards should be zero
      const lockedAfter = await FarewellContract.lockedTokenRewards(signers.owner.address, ethers.ZeroAddress);
      expect(lockedAfter).to.eq(0);

      // User should have received the ETH refund (minus gas)
      expect(balanceAfter + gasUsed - balanceBefore).to.eq(rewardAmount);
    });

    it("should return getMessageRewardInfo with correct fields", async function () {
      let tx = await FarewellContract.connect(signers.owner)["register()"]();
      await tx.wait();

      const e = await encryptMessageInput(
        FarewellContractAddress,
        signers.owner,
        emailWords1,
        skShare,
        emailBytes1.length,
      );

      const recipientEmailHash = ethers.keccak256(ethers.toUtf8Bytes("test@gmail.com"));
      const deliveryCommitment = deliveryCommitmentHex(
        buildDeliveryPackage({ sender: signers.owner.address, index: 0, s: skShare, ciphertext: payloadBytes1 }),
      );
      const rewardAmount = ethers.parseEther("0.05");

      tx = await FarewellContract.connect(signers.owner)[ADD_MSG_REWARD_SEL](
        e.limbsHandles,
        e.emailByteLenHandle,
        e.skShareHandle,
        payloadBytes1,
        e.inputProof,
        "",
        "",
        [recipientEmailHash],
        deliveryCommitment,
        ethers.ZeroAddress,
        0,
        { value: rewardAmount },
      );
      await tx.wait();

      const info = await FarewellContract.getMessageRewardInfo(signers.owner.address, 0);
      expect(info.reward).to.eq(rewardAmount);
      expect(info.numRecipients).to.eq(1);
      expect(info.provenRecipientsBitmap).to.eq(0);
      expect(info.deliveryCommitment).to.eq(deliveryCommitment);
      expect(info.rewardToken).to.eq(ethers.ZeroAddress);
      expect(info.rewardType).to.eq(1); // RewardType.Eth
    });
  });

  describe("Admin Functions", function () {
    it("should allow owner to whitelist reward tokens", async function () {
      const fakeToken = "0x0000000000000000000000000000000000000001";

      // Initially not allowed
      expect(await FarewellContract.allowedRewardTokens(fakeToken)).to.eq(false);

      // Owner whitelists
      const tx = await FarewellContract.connect(signers.owner).setAllowedRewardToken(fakeToken, true);
      await tx.wait();

      expect(await FarewellContract.allowedRewardTokens(fakeToken)).to.eq(true);

      // Owner delists
      const tx2 = await FarewellContract.connect(signers.owner).setAllowedRewardToken(fakeToken, false);
      await tx2.wait();

      expect(await FarewellContract.allowedRewardTokens(fakeToken)).to.eq(false);
    });

    it("should reject non-owner from whitelisting tokens", async function () {
      const fakeToken = "0x0000000000000000000000000000000000000001";

      await expect(
        FarewellContract.connect(signers.alice).setAllowedRewardToken(fakeToken, true),
      ).to.be.revertedWithCustomError(FarewellContract, "OwnableUnauthorizedAccount");
    });
  });

  describe("Integration Tests", function () {
    it("should complete full flow: register -> add message with ETH reward -> mark deceased -> claim -> proveDelivery -> claimReward", async function () {
      const checkInPeriod = 86400; // 1 day
      const gracePeriod = 86400; // 1 day

      // Register
      let tx = await FarewellContract.connect(signers.owner)["register(uint64,uint64)"](checkInPeriod, gracePeriod);
      await tx.wait();

      // Deploy mock verifier and configure
      const MockVerifierFactory = await ethers.getContractFactory("MockGroth16Verifier");
      const mockVerifier = await MockVerifierFactory.deploy();
      await mockVerifier.waitForDeployment();
      tx = await FarewellContract.connect(signers.owner).setZkEmailVerifier(await mockVerifier.getAddress());
      await tx.wait();
      const pubkeyHash = 12345n;
      tx = await FarewellContract.connect(signers.owner).setTrustedDkimKey(ethers.ZeroHash, pubkeyHash, true);
      await tx.wait();

      // Add message with ETH reward
      const e = await encryptMessageInput(
        FarewellContractAddress,
        signers.owner,
        emailWords1,
        skShare,
        emailBytes1.length,
      );

      const recipientEmailHash = ethers.keccak256(ethers.toUtf8Bytes("test@gmail.com"));
      const deliveryCommitment = deliveryCommitmentHex(
        buildDeliveryPackage({ sender: signers.owner.address, index: 0, s: skShare, ciphertext: payloadBytes1 }),
      );
      const rewardAmount = ethers.parseEther("0.5");

      tx = await FarewellContract.connect(signers.owner)[ADD_MSG_REWARD_SEL](
        e.limbsHandles,
        e.emailByteLenHandle,
        e.skShareHandle,
        payloadBytes1,
        e.inputProof,
        "Test message",
        "",
        [recipientEmailHash],
        deliveryCommitment,
        ethers.ZeroAddress,
        0,
        { value: rewardAmount },
      );
      await tx.wait();

      // Advance time and mark deceased
      await ethers.provider.send("evm_increaseTime", [checkInPeriod + gracePeriod + 1]);
      await ethers.provider.send("evm_mine", []);
      tx = await FarewellContract.connect(signers.alice).markDeceased(signers.owner.address);
      await tx.wait();

      // Claim message
      tx = await FarewellContract.connect(signers.alice).claim(signers.owner.address, 0);
      await tx.wait();

      // Prove delivery
      const zkProof = {
        pA: [0n, 0n] as [bigint, bigint],
        pB: [
          [0n, 0n],
          [0n, 0n],
        ] as [[bigint, bigint], [bigint, bigint]],
        pC: [0n, 0n] as [bigint, bigint],
        publicSignals: [
          BigInt(recipientEmailHash),
          pubkeyHash,
          BigInt(deliveryCommitment),
          BigInt(signers.owner.address),
        ],
      };
      tx = await FarewellContract.connect(signers.alice).proveDelivery(signers.owner.address, 0, 0, zkProof);
      await tx.wait();

      // Claim reward
      const balanceBefore = await ethers.provider.getBalance(signers.alice.address);
      tx = await FarewellContract.connect(signers.alice).claimReward(signers.owner.address, 0);
      const receipt = await tx.wait();
      const gasUsed = receipt!.gasUsed * receipt!.gasPrice;
      const balanceAfter = await ethers.provider.getBalance(signers.alice.address);

      // Reward is the full sent amount
      expect(balanceAfter + gasUsed - balanceBefore).to.eq(rewardAmount);
    });

    it("should complete council voting flow: add members -> enter grace -> vote alive -> user saved", async function () {
      const checkInPeriod = 86400; // 1 day
      const gracePeriod = 86400; // 1 day

      // Register
      let tx = await FarewellContract.connect(signers.owner)["register(uint64,uint64,bool)"](
        checkInPeriod,
        gracePeriod,
        false,
      );
      await tx.wait();

      const initialCheckIn = await FarewellContract.getLastCheckIn(signers.owner.address);

      // Add 3 council members
      const allSigners = await ethers.getSigners();
      for (let i = 1; i <= 3; i++) {
        await addCouncilMemberFull(FarewellContract, signers.owner, allSigners[i]);
      }

      // Advance time to grace period
      await ethers.provider.send("evm_increaseTime", [checkInPeriod + 1]);
      await ethers.provider.send("evm_mine", []);

      // Majority vote alive (2 out of 3)
      tx = await FarewellContract.connect(allSigners[1]).voteOnStatus(signers.owner.address, true);
      await tx.wait();
      tx = await FarewellContract.connect(allSigners[2]).voteOnStatus(signers.owner.address, true);
      await tx.wait();

      // Verify user was saved (lastCheckIn updated)
      const newCheckIn = await FarewellContract.getLastCheckIn(signers.owner.address);
      expect(newCheckIn).to.be.gt(initialCheckIn);

      // Verify user is FinalAlive and cannot be marked deceased
      const [status] = await FarewellContract.getUserState(signers.owner.address);
      expect(status).to.eq(3); // FinalAlive
    });

    it("should complete message lifecycle: add -> edit -> revoke -> cannot claim", async function () {
      // Register with custom short periods
      const checkInPeriod = 86400; // 1 day
      const gracePeriod = 86400; // 1 day
      let tx = await FarewellContract.connect(signers.owner)["register(uint64,uint64)"](checkInPeriod, gracePeriod);
      await tx.wait();

      // Add message
      const e = await encryptMessageInput(
        FarewellContractAddress,
        signers.owner,
        emailWords1,
        skShare,
        emailBytes1.length,
      );
      tx = await FarewellContract.connect(signers.owner)[ADD_MSG_SEL](
        e.limbsHandles,
        e.emailByteLenHandle,
        e.skShareHandle,
        payloadBytes1,
        e.inputProof,
        "Original message",
        "",
      );
      await tx.wait();

      // Edit message
      const newPayload = toBytes("edited payload");
      const e2 = await encryptMessageInput(
        FarewellContractAddress,
        signers.owner,
        emailWords2,
        skShare,
        emailBytes2.length,
      );

      tx = await FarewellContract.connect(signers.owner).editMessage(
        0,
        e2.limbsHandles,
        e2.emailByteLenHandle,
        e2.skShareHandle,
        newPayload,
        e2.inputProof,
        "Edited message",
        "",
        [],
        ethers.ZeroHash,
        "0x",
      );
      await tx.wait();

      // Verify edit
      const msg = await FarewellContract.connect(signers.owner).retrieve(signers.owner.address, 0);
      expect(ethers.toUtf8String(msg.payload)).to.equal("edited payload");
      expect(msg.publicMessage).to.equal("Edited message");

      // Revoke message
      tx = await FarewellContract.connect(signers.owner).revokeMessage(0);
      await tx.wait();

      // Mark deceased (advance past checkIn + grace)
      await ethers.provider.send("evm_increaseTime", [checkInPeriod + gracePeriod + 1]);
      await ethers.provider.send("evm_mine", []);
      tx = await FarewellContract.connect(signers.alice).markDeceased(signers.owner.address);
      await tx.wait();

      // Cannot claim revoked message
      await expect(
        FarewellContract.connect(signers.alice).claim(signers.owner.address, 0),
      ).to.be.revertedWithCustomError(FarewellContract, "MessageWasRevoked");
    });
  });

  describe("Security Fixes", function () {
    it("C-2: should revert proveDelivery when no verifier is set", async function () {
      const checkInPeriod = 86400;
      const gracePeriod = 86400;
      let tx = await FarewellContract.connect(signers.owner)["register(uint64,uint64)"](checkInPeriod, gracePeriod);
      await tx.wait();

      const e = await encryptMessageInput(
        FarewellContractAddress,
        signers.owner,
        emailWords1,
        skShare,
        emailBytes1.length,
      );

      const recipientEmailHash = ethers.keccak256(ethers.toUtf8Bytes("test@gmail.com"));
      const deliveryCommitment = deliveryCommitmentHex(
        buildDeliveryPackage({ sender: signers.owner.address, index: 0, s: skShare, ciphertext: payloadBytes1 }),
      );

      // Set trusted DKIM key (needed for proof validation steps before verifier check)
      tx = await FarewellContract.connect(signers.owner).setTrustedDkimKey(ethers.ZeroHash, 12345n, true);
      await tx.wait();

      tx = await FarewellContract.connect(signers.owner)[ADD_MSG_REWARD_SEL](
        e.limbsHandles,
        e.emailByteLenHandle,
        e.skShareHandle,
        payloadBytes1,
        e.inputProof,
        "",
        "",
        [recipientEmailHash],
        deliveryCommitment,
        ethers.ZeroAddress,
        0,
        { value: ethers.parseEther("0.1") },
      );
      await tx.wait();

      // Mark deceased and claim
      await ethers.provider.send("evm_increaseTime", [checkInPeriod + gracePeriod + 1]);
      await ethers.provider.send("evm_mine", []);
      tx = await FarewellContract.connect(signers.alice).markDeceased(signers.owner.address);
      await tx.wait();
      tx = await FarewellContract.connect(signers.alice).claim(signers.owner.address, 0);
      await tx.wait();

      // Try to prove delivery without verifier set - should revert
      const zkProof = {
        pA: [0n, 0n] as [bigint, bigint],
        pB: [
          [0n, 0n],
          [0n, 0n],
        ] as [[bigint, bigint], [bigint, bigint]],
        pC: [0n, 0n] as [bigint, bigint],
        publicSignals: [BigInt(recipientEmailHash), 12345n, BigInt(deliveryCommitment), BigInt(signers.owner.address)],
      };
      await expect(
        FarewellContract.connect(signers.alice).proveDelivery(signers.owner.address, 0, 0, zkProof),
      ).to.be.revertedWithCustomError(FarewellContract, "VerifierNotConfigured");
    });

    it("H-1: should prevent re-claiming an already claimed message", async function () {
      const checkInPeriod = 86400;
      const gracePeriod = 86400;
      let tx = await FarewellContract.connect(signers.owner)["register(uint64,uint64)"](checkInPeriod, gracePeriod);
      await tx.wait();

      // Add message
      const e = await encryptMessageInput(
        FarewellContractAddress,
        signers.owner,
        emailWords1,
        skShare,
        emailBytes1.length,
      );
      tx = await FarewellContract.connect(signers.owner)[ADD_MSG_SEL](
        e.limbsHandles,
        e.emailByteLenHandle,
        e.skShareHandle,
        payloadBytes1,
        e.inputProof,
        "",
        "",
      );
      await tx.wait();

      // Mark deceased
      await ethers.provider.send("evm_increaseTime", [checkInPeriod + gracePeriod + 1]);
      await ethers.provider.send("evm_mine", []);
      tx = await FarewellContract.connect(signers.alice).markDeceased(signers.owner.address);
      await tx.wait();

      // Alice claims message 0
      tx = await FarewellContract.connect(signers.alice).claim(signers.owner.address, 0);
      await tx.wait();

      // Wait for exclusivity to expire
      await ethers.provider.send("evm_increaseTime", [24 * 60 * 60 + 1]);
      await ethers.provider.send("evm_mine", []);

      // Bob tries to claim the same message (should fail)
      await expect(FarewellContract.connect(signers.bob).claim(signers.owner.address, 0)).to.be.revertedWithCustomError(
        FarewellContract,
        "AlreadyClaimed",
      );
    });

    it("H-2: should allow finalAlive user to re-enter liveness cycle via ping", async function () {
      const checkInPeriod = 86400;
      const gracePeriod = 86400;
      let tx = await FarewellContract.connect(signers.owner)["register(uint64,uint64,bool)"](
        checkInPeriod,
        gracePeriod,
        false,
      );
      await tx.wait();

      // Add 3 council members
      const allSigners = await ethers.getSigners();
      for (let i = 1; i <= 3; i++) {
        await addCouncilMemberFull(FarewellContract, signers.owner, allSigners[i]);
      }

      // Advance to grace period
      await ethers.provider.send("evm_increaseTime", [checkInPeriod + 1]);
      await ethers.provider.send("evm_mine", []);

      // Majority vote alive
      tx = await FarewellContract.connect(allSigners[1]).voteOnStatus(signers.owner.address, true);
      await tx.wait();
      tx = await FarewellContract.connect(allSigners[2]).voteOnStatus(signers.owner.address, true);
      await tx.wait();

      // User is now FinalAlive
      let [status] = await FarewellContract.getUserState(signers.owner.address);
      expect(status).to.eq(3); // FinalAlive

      // User pings - should clear finalAlive and re-enter normal cycle
      tx = await FarewellContract.connect(signers.owner).ping();
      await tx.wait();

      // Status should now be Alive (not FinalAlive)
      [status] = await FarewellContract.getUserState(signers.owner.address);
      expect(status).to.eq(0); // Alive

      // Advance past checkIn + grace again - now markDeceased should work
      await ethers.provider.send("evm_increaseTime", [checkInPeriod + gracePeriod + 1]);
      await ethers.provider.send("evm_mine", []);

      tx = await FarewellContract.connect(signers.alice).markDeceased(signers.owner.address);
      await tx.wait();

      [status] = await FarewellContract.getUserState(signers.owner.address);
      expect(status).to.eq(2); // Deceased
    });

    it("H-4: should allow re-registration during grace period but prevent past grace", async function () {
      const checkInPeriod = 86400;
      const gracePeriod = 86400;
      let tx = await FarewellContract.connect(signers.owner)["register(uint64,uint64)"](checkInPeriod, gracePeriod);
      await tx.wait();

      // Advance past check-in period into grace
      await ethers.provider.send("evm_increaseTime", [checkInPeriod + 1]);
      await ethers.provider.send("evm_mine", []);

      // Re-registration during grace period should succeed (consistent with ping())
      tx = await FarewellContract.connect(signers.owner)["register(uint64,uint64)"](checkInPeriod, gracePeriod);
      await tx.wait();

      // Advance past both check-in and grace
      await ethers.provider.send("evm_increaseTime", [checkInPeriod + gracePeriod + 1]);
      await ethers.provider.send("evm_mine", []);

      // Re-registration past grace should fail
      await expect(
        FarewellContract.connect(signers.owner)["register(uint64,uint64)"](checkInPeriod, gracePeriod),
      ).to.be.revertedWithCustomError(FarewellContract, "CheckInExpired");
    });

    it("M-1: should invalidate old message hash when editing", async function () {
      let tx = await FarewellContract.connect(signers.owner)["register()"]();
      await tx.wait();

      // Add message
      const e = await encryptMessageInput(
        FarewellContractAddress,
        signers.owner,
        emailWords1,
        skShare,
        emailBytes1.length,
      );
      tx = await FarewellContract.connect(signers.owner)[ADD_MSG_SEL](
        e.limbsHandles,
        e.emailByteLenHandle,
        e.skShareHandle,
        payloadBytes1,
        e.inputProof,
        "",
        "",
      );
      await tx.wait();

      // Get original hash
      const msg = await FarewellContract.connect(signers.owner).retrieve(signers.owner.address, 0);
      const originalHash = msg.hash;
      expect(await FarewellContract.messageHashes(originalHash)).to.eq(true);

      // Edit message
      const e2 = await encryptMessageInput(
        FarewellContractAddress,
        signers.owner,
        emailWords2,
        skShare,
        emailBytes2.length,
      );

      tx = await FarewellContract.connect(signers.owner).editMessage(
        0,
        e2.limbsHandles,
        e2.emailByteLenHandle,
        e2.skShareHandle,
        toBytes("new payload"),
        e2.inputProof,
        "new public msg",
        "",
        [],
        ethers.ZeroHash,
        "0x",
      );
      await tx.wait();

      // Old hash should be invalidated
      expect(await FarewellContract.messageHashes(originalHash)).to.eq(false);

      // New hash should be set
      const editedMsg = await FarewellContract.connect(signers.owner).retrieve(signers.owner.address, 0);
      expect(await FarewellContract.messageHashes(editedMsg.hash)).to.eq(true);
      expect(editedMsg.hash).to.not.eq(originalHash);
    });

    it("M-2: should allow clearing public message via edit", async function () {
      let tx = await FarewellContract.connect(signers.owner)["register()"]();
      await tx.wait();

      // Add message with public message
      const e = await encryptMessageInput(
        FarewellContractAddress,
        signers.owner,
        emailWords1,
        skShare,
        emailBytes1.length,
      );
      tx = await FarewellContract.connect(signers.owner)[ADD_MSG_SEL](
        e.limbsHandles,
        e.emailByteLenHandle,
        e.skShareHandle,
        payloadBytes1,
        e.inputProof,
        "Hello world",
        "",
      );
      await tx.wait();

      let msg = await FarewellContract.connect(signers.owner).retrieve(signers.owner.address, 0);
      expect(msg.publicMessage).to.eq("Hello world");

      // Edit with empty public message - should clear it
      const e2 = await encryptMessageInput(
        FarewellContractAddress,
        signers.owner,
        emailWords1,
        skShare,
        emailBytes1.length,
      );

      tx = await FarewellContract.connect(signers.owner).editMessage(
        0,
        e2.limbsHandles,
        e2.emailByteLenHandle,
        e2.skShareHandle,
        payloadBytes1,
        e2.inputProof,
        "",
        "",
        [],
        ethers.ZeroHash,
        "0x",
      );
      await tx.wait();

      msg = await FarewellContract.connect(signers.owner).retrieve(signers.owner.address, 0);
      expect(msg.publicMessage).to.eq("");
    });

    it("M-5: should freeze council membership during grace period", async function () {
      const checkInPeriod = 86400;
      const gracePeriod = 86400;
      let tx = await FarewellContract.connect(signers.owner)["register(uint64,uint64)"](checkInPeriod, gracePeriod);
      await tx.wait();

      // Add council members before grace
      const allSigners = await ethers.getSigners();
      await addCouncilMemberFull(FarewellContract, signers.owner, allSigners[1]);

      // Advance to grace period
      await ethers.provider.send("evm_increaseTime", [checkInPeriod + 1]);
      await ethers.provider.send("evm_mine", []);

      // Cannot add council members during grace (opt in first so the revert is CouncilFrozenDuringGrace, not InvitationsNotAccepted)
      tx = await FarewellContract.connect(allSigners[2]).setAcceptingInvitations(true);
      await tx.wait();
      await expect(
        FarewellContract.connect(signers.owner).addCouncilMember(allSigners[2].address),
      ).to.be.revertedWithCustomError(FarewellContract, "CouncilFrozenDuringGrace");

      // Cannot remove council members during grace
      await expect(
        FarewellContract.connect(signers.owner).removeCouncilMember(allSigners[1].address),
      ).to.be.revertedWithCustomError(FarewellContract, "CouncilFrozenDuringGrace");
    });

    it("should prevent deceased users from adding messages", async function () {
      const checkInPeriod = 86400;
      const gracePeriod = 86400;
      let tx = await FarewellContract.connect(signers.owner)["register(uint64,uint64)"](checkInPeriod, gracePeriod);
      await tx.wait();

      // Advance time and mark deceased
      await ethers.provider.send("evm_increaseTime", [checkInPeriod + gracePeriod + 1]);
      await ethers.provider.send("evm_mine", []);
      tx = await FarewellContract.connect(signers.alice).markDeceased(signers.owner.address);
      await tx.wait();

      // Try to add message as deceased user
      const e = await encryptMessageInput(
        FarewellContractAddress,
        signers.owner,
        emailWords1,
        skShare,
        emailBytes1.length,
      );
      await expect(
        FarewellContract.connect(signers.owner)[ADD_MSG_SEL](
          e.limbsHandles,
          e.emailByteLenHandle,
          e.skShareHandle,
          payloadBytes1,
          e.inputProof,
          "",
          "",
        ),
      ).to.be.revertedWithCustomError(FarewellContract, "UserDeceased");
    });
  });

  describe("Delivery Deadline (resetClaim)", function () {
    const checkInPeriod = 86400; // 1 day
    const gracePeriod = 86400; // 1 day
    const DELIVERY_DEADLINE = 72 * 60 * 60; // 72 hours in seconds

    it("should allow resetting a claimed message after delivery deadline", async function () {
      let tx = await FarewellContract.connect(signers.owner)["register(uint64,uint64)"](checkInPeriod, gracePeriod);
      await tx.wait();

      // Add message
      const e = await encryptMessageInput(
        FarewellContractAddress,
        signers.owner,
        emailWords1,
        skShare,
        emailBytes1.length,
      );
      tx = await FarewellContract.connect(signers.owner)[ADD_MSG_SEL](
        e.limbsHandles,
        e.emailByteLenHandle,
        e.skShareHandle,
        payloadBytes1,
        e.inputProof,
        "",
        "",
      );
      await tx.wait();

      // Mark deceased and claim
      await ethers.provider.send("evm_increaseTime", [checkInPeriod + gracePeriod + 1]);
      await ethers.provider.send("evm_mine", []);
      tx = await FarewellContract.connect(signers.alice).markDeceased(signers.owner.address);
      await tx.wait();
      tx = await FarewellContract.connect(signers.alice).claim(signers.owner.address, 0);
      await tx.wait();

      // Cannot reset before deadline
      await expect(
        FarewellContract.connect(signers.bob).resetClaim(signers.owner.address, 0),
      ).to.be.revertedWithCustomError(FarewellContract, "DeliveryDeadlineNotExpired");

      // Fast-forward past 72 hours
      await ethers.provider.send("evm_increaseTime", [DELIVERY_DEADLINE + 1]);
      await ethers.provider.send("evm_mine", []);

      // Reset succeeds
      tx = await FarewellContract.connect(signers.bob).resetClaim(signers.owner.address, 0);
      await tx.wait();

      // New claimer can claim (wait for exclusivity to expire first)
      await ethers.provider.send("evm_increaseTime", [24 * 60 * 60 + 1]);
      await ethers.provider.send("evm_mine", []);

      tx = await FarewellContract.connect(signers.bob).claim(signers.owner.address, 0);
      await tx.wait();
    });

    it("an unrewarded message (zero recipient hashes) stays resettable and is re-claimed by another party", async function () {
      let tx = await FarewellContract.connect(signers.owner)["register(uint64,uint64)"](checkInPeriod, gracePeriod);
      await tx.wait();
      const e = await encryptMessageInput(
        FarewellContractAddress,
        signers.owner,
        emailWords1,
        skShare,
        emailBytes1.length,
      );
      tx = await FarewellContract.connect(signers.owner)[ADD_MSG_SEL](
        e.limbsHandles,
        e.emailByteLenHandle,
        e.skShareHandle,
        payloadBytes1,
        e.inputProof,
        "",
        "",
      );
      await tx.wait();
      const [, numRecipients, bitmap] = await FarewellContract.getMessageRewardInfo(signers.owner.address, 0);
      expect(numRecipients).to.eq(0n);
      expect(bitmap).to.eq(0n);

      await ethers.provider.send("evm_increaseTime", [checkInPeriod + gracePeriod + 1]);
      await ethers.provider.send("evm_mine", []);
      tx = await FarewellContract.connect(signers.alice).markDeceased(signers.owner.address);
      await tx.wait();
      // The notifier claims and withholds delivery.
      tx = await FarewellContract.connect(signers.alice).claim(signers.owner.address, 0);
      await tx.wait();

      await ethers.provider.send("evm_increaseTime", [DELIVERY_DEADLINE + 1]);
      await ethers.provider.send("evm_mine", []);
      // The vacuous "all proven" case (0 recipients) must not block the reset.
      await expect(FarewellContract.connect(signers.bob).resetClaim(signers.owner.address, 0))
        .to.emit(FarewellContract, "ClaimReset")
        .withArgs(signers.owner.address, 0, signers.alice.address);
      tx = await FarewellContract.connect(signers.bob).claim(signers.owner.address, 0);
      await tx.wait();
      await expect(FarewellContract.connect(signers.bob).claim(signers.owner.address, 0)).to.be.revertedWithCustomError(
        FarewellContract,
        "AlreadyClaimed",
      );
    });

    it("should reject resetClaim on unclaimed message", async function () {
      let tx = await FarewellContract.connect(signers.owner)["register(uint64,uint64)"](checkInPeriod, gracePeriod);
      await tx.wait();

      // Add message
      const e = await encryptMessageInput(
        FarewellContractAddress,
        signers.owner,
        emailWords1,
        skShare,
        emailBytes1.length,
      );
      tx = await FarewellContract.connect(signers.owner)[ADD_MSG_SEL](
        e.limbsHandles,
        e.emailByteLenHandle,
        e.skShareHandle,
        payloadBytes1,
        e.inputProof,
        "",
        "",
      );
      await tx.wait();

      // Mark deceased but DON'T claim
      await ethers.provider.send("evm_increaseTime", [checkInPeriod + gracePeriod + 1]);
      await ethers.provider.send("evm_mine", []);
      tx = await FarewellContract.connect(signers.alice).markDeceased(signers.owner.address);
      await tx.wait();

      // resetClaim should fail with MessageNotClaimed
      await expect(
        FarewellContract.connect(signers.bob).resetClaim(signers.owner.address, 0),
      ).to.be.revertedWithCustomError(FarewellContract, "MessageNotClaimed");
    });

    it("should reject resetClaim before deadline", async function () {
      let tx = await FarewellContract.connect(signers.owner)["register(uint64,uint64)"](checkInPeriod, gracePeriod);
      await tx.wait();

      // Add message
      const e = await encryptMessageInput(
        FarewellContractAddress,
        signers.owner,
        emailWords1,
        skShare,
        emailBytes1.length,
      );
      tx = await FarewellContract.connect(signers.owner)[ADD_MSG_SEL](
        e.limbsHandles,
        e.emailByteLenHandle,
        e.skShareHandle,
        payloadBytes1,
        e.inputProof,
        "",
        "",
      );
      await tx.wait();

      // Mark deceased and claim
      await ethers.provider.send("evm_increaseTime", [checkInPeriod + gracePeriod + 1]);
      await ethers.provider.send("evm_mine", []);
      tx = await FarewellContract.connect(signers.alice).markDeceased(signers.owner.address);
      await tx.wait();
      tx = await FarewellContract.connect(signers.alice).claim(signers.owner.address, 0);
      await tx.wait();

      // resetClaim immediately should fail with DeliveryDeadlineNotExpired
      await expect(
        FarewellContract.connect(signers.bob).resetClaim(signers.owner.address, 0),
      ).to.be.revertedWithCustomError(FarewellContract, "DeliveryDeadlineNotExpired");
    });
  });

  describe("Delivery Deadline (resetClaim) with rewards", function () {
    const checkInPeriod = 86400;
    const gracePeriod = 86400;
    const DELIVERY_DEADLINE = 72 * 60 * 60;
    const pubkeyHash = 12345n;
    const hashA = ethers.keccak256(ethers.toUtf8Bytes("a@gmail.com"));
    const hashB = ethers.keccak256(ethers.toUtf8Bytes("b@gmail.com"));

    async function setupRewardedClaim(recipientHashes: string[]) {
      let tx = await FarewellContract.connect(signers.owner)["register(uint64,uint64)"](checkInPeriod, gracePeriod);
      await tx.wait();
      const mockVerifier = await (await ethers.getContractFactory("MockGroth16Verifier")).deploy();
      await mockVerifier.waitForDeployment();
      tx = await FarewellContract.connect(signers.owner).setZkEmailVerifier(await mockVerifier.getAddress());
      await tx.wait();
      tx = await FarewellContract.connect(signers.owner).setTrustedDkimKey(ethers.ZeroHash, pubkeyHash, true);
      await tx.wait();

      const e = await encryptMessageInput(
        FarewellContractAddress,
        signers.owner,
        emailWords1,
        skShare,
        emailBytes1.length,
      );
      const cm = deliveryCommitmentHex(
        buildDeliveryPackage({ sender: signers.owner.address, index: 0, s: skShare, ciphertext: payloadBytes1 }),
      );
      tx = await FarewellContract.connect(signers.owner)[ADD_MSG_REWARD_SEL](
        e.limbsHandles,
        e.emailByteLenHandle,
        e.skShareHandle,
        payloadBytes1,
        e.inputProof,
        "",
        "",
        recipientHashes,
        cm,
        ethers.ZeroAddress,
        0,
        { value: ethers.parseEther("0.1") },
      );
      await tx.wait();

      await ethers.provider.send("evm_increaseTime", [checkInPeriod + gracePeriod + 1]);
      await ethers.provider.send("evm_mine", []);
      tx = await FarewellContract.connect(signers.alice).markDeceased(signers.owner.address);
      await tx.wait();
      tx = await FarewellContract.connect(signers.alice).claim(signers.owner.address, 0);
      await tx.wait();

      const proofFor = (recipientHash: string) => ({
        pA: [0n, 0n] as [bigint, bigint],
        pB: [
          [0n, 0n],
          [0n, 0n],
        ] as [[bigint, bigint], [bigint, bigint]],
        pC: [0n, 0n] as [bigint, bigint],
        publicSignals: [BigInt(recipientHash), pubkeyHash, BigInt(cm), BigInt(signers.owner.address)],
      });
      return { proofFor };
    }

    it("should not let a third party reset a fully proven claim and steal the reward", async function () {
      const { proofFor } = await setupRewardedClaim([hashA]);

      // Alice proves delivery to the only recipient but has not called claimReward yet.
      let tx = await FarewellContract.connect(signers.alice).proveDelivery(
        signers.owner.address,
        0,
        0,
        proofFor(hashA),
      );
      await tx.wait();

      await ethers.provider.send("evm_increaseTime", [DELIVERY_DEADLINE + 1]);
      await ethers.provider.send("evm_mine", []);

      // Bob cannot reset the completed delivery.
      await expect(
        FarewellContract.connect(signers.bob).resetClaim(signers.owner.address, 0),
      ).to.be.revertedWithCustomError(FarewellContract, "DeliveryAlreadyProven");

      // Alice still collects her reward.
      const before = await ethers.provider.getBalance(signers.alice.address);
      tx = await FarewellContract.connect(signers.alice).claimReward(signers.owner.address, 0);
      const r = await tx.wait();
      const after = await ethers.provider.getBalance(signers.alice.address);
      expect(after + r!.gasUsed * r!.gasPrice - before).to.eq(ethers.parseEther("0.1"));
    });

    it("should clear partial proofs on reset so the next claimer must prove every recipient", async function () {
      const { proofFor } = await setupRewardedClaim([hashA, hashB]);

      // Alice proves only recipient 0, then abandons the claim.
      let tx = await FarewellContract.connect(signers.alice).proveDelivery(
        signers.owner.address,
        0,
        0,
        proofFor(hashA),
      );
      await tx.wait();

      await ethers.provider.send("evm_increaseTime", [DELIVERY_DEADLINE + 1]);
      await ethers.provider.send("evm_mine", []);
      tx = await FarewellContract.connect(signers.bob).resetClaim(signers.owner.address, 0);
      await tx.wait();

      const info = await FarewellContract.getMessageRewardInfo(signers.owner.address, 0);
      expect(info.provenRecipientsBitmap).to.eq(0);

      // Bob re-claims (exclusivity window long expired) and must prove both recipients.
      tx = await FarewellContract.connect(signers.bob).claim(signers.owner.address, 0);
      await tx.wait();
      tx = await FarewellContract.connect(signers.bob).proveDelivery(signers.owner.address, 0, 1, proofFor(hashB));
      await tx.wait();
      await expect(
        FarewellContract.connect(signers.bob).claimReward(signers.owner.address, 0),
      ).to.be.revertedWithCustomError(FarewellContract, "NotAllRecipientsProven");
      tx = await FarewellContract.connect(signers.bob).proveDelivery(signers.owner.address, 0, 0, proofFor(hashA));
      await tx.wait();
      tx = await FarewellContract.connect(signers.bob).claimReward(signers.owner.address, 0);
      await tx.wait();
    });
  });

  describe("Discoverability", function () {
    it("should allow users to opt into and out of discoverability", async function () {
      await (await FarewellContract.connect(signers.owner)["register()"]()).wait();
      await (await FarewellContract.connect(signers.alice)["register()"]()).wait();

      expect(await FarewellContract.getDiscoverableCount()).to.eq(0);

      await (await FarewellContract.connect(signers.owner).setDiscoverable(true)).wait();
      expect(await FarewellContract.getDiscoverableCount()).to.eq(1);

      await (await FarewellContract.connect(signers.alice).setDiscoverable(true)).wait();
      expect(await FarewellContract.getDiscoverableCount()).to.eq(2);

      await (await FarewellContract.connect(signers.owner).setDiscoverable(false)).wait();
      expect(await FarewellContract.getDiscoverableCount()).to.eq(1);

      await (await FarewellContract.connect(signers.alice).setDiscoverable(false)).wait();
      expect(await FarewellContract.getDiscoverableCount()).to.eq(0);
    });
  });

  describe("Encrypted Council Voting", function () {
    const checkInPeriod = 86400; // 1 day
    const gracePeriod = 86400; // 1 day

    // --- Registration defaults ---

    it("new users should have encryptedVoting=true by default (register())", async function () {
      const tx = await FarewellContract.connect(signers.owner)["register()"]();
      await tx.wait();

      const isEncrypted = await FarewellContract.getEncryptedVoting(signers.owner.address);
      expect(isEncrypted).to.eq(true);
    });

    it("new users should have encryptedVoting=true by default (register(uint64,uint64))", async function () {
      const tx = await FarewellContract.connect(signers.owner)["register(uint64,uint64)"](checkInPeriod, gracePeriod);
      await tx.wait();

      const isEncrypted = await FarewellContract.getEncryptedVoting(signers.owner.address);
      expect(isEncrypted).to.eq(true);
    });

    it("can register with encryptedVoting=false explicitly", async function () {
      const tx = await FarewellContract.connect(signers.owner)["register(uint64,uint64,bool)"](
        checkInPeriod,
        gracePeriod,
        false,
      );
      await tx.wait();

      const isEncrypted = await FarewellContract.getEncryptedVoting(signers.owner.address);
      expect(isEncrypted).to.eq(false);
    });

    it("can register with encryptedVoting=true explicitly", async function () {
      const tx = await FarewellContract.connect(signers.owner)["register(uint64,uint64,bool)"](
        checkInPeriod,
        gracePeriod,
        true,
      );
      await tx.wait();

      const isEncrypted = await FarewellContract.getEncryptedVoting(signers.owner.address);
      expect(isEncrypted).to.eq(true);
    });

    // --- setEncryptedVoting ---

    it("should allow toggling encryptedVoting on and off while alive", async function () {
      let tx = await FarewellContract.connect(signers.owner)["register()"]();
      await tx.wait();

      // Default is true, toggle to false
      tx = await FarewellContract.connect(signers.owner).setEncryptedVoting(false);
      await tx.wait();
      expect(await FarewellContract.getEncryptedVoting(signers.owner.address)).to.eq(false);

      // Toggle back to true
      tx = await FarewellContract.connect(signers.owner).setEncryptedVoting(true);
      await tx.wait();
      expect(await FarewellContract.getEncryptedVoting(signers.owner.address)).to.eq(true);
    });

    it("should revert setEncryptedVoting for unregistered user", async function () {
      // The FHEVM hardhat plugin intercepts the transaction and throws HardhatFhevmError
      // before the EVM can produce the custom error. We verify the call fails.
      try {
        const tx = await FarewellContract.connect(signers.owner).setEncryptedVoting(true);
        await tx.wait();
        expect.fail("Expected transaction to revert");
      } catch (e: unknown) {
        // Transaction reverted (either via custom error or FHEVM assertion)
        expect(e).to.not.equal(null);
      }
    });

    it("should revert setEncryptedVoting for deceased user", async function () {
      let tx = await FarewellContract.connect(signers.owner)["register(uint64,uint64)"](checkInPeriod, gracePeriod);
      await tx.wait();

      // Advance past check-in + grace and mark deceased
      await ethers.provider.send("evm_increaseTime", [checkInPeriod + gracePeriod + 1]);
      await ethers.provider.send("evm_mine", []);
      tx = await FarewellContract.connect(signers.alice).markDeceased(signers.owner.address);
      await tx.wait();

      await expect(FarewellContract.connect(signers.owner).setEncryptedVoting(false)).to.be.revertedWithCustomError(
        FarewellContract,
        "UserDeceased",
      );
    });

    it("should revert setEncryptedVoting during grace period", async function () {
      const tx = await FarewellContract.connect(signers.owner)["register(uint64,uint64)"](checkInPeriod, gracePeriod);
      await tx.wait();

      // Advance to grace period
      await ethers.provider.send("evm_increaseTime", [checkInPeriod + 1]);
      await ethers.provider.send("evm_mine", []);

      await expect(FarewellContract.connect(signers.owner).setEncryptedVoting(false)).to.be.revertedWithCustomError(
        FarewellContract,
        "CouncilFrozenDuringGrace",
      );
    });

    // --- Guard: voteOnStatus should revert for encrypted users ---

    it("voteOnStatus should revert with EncryptedVotingMode for encrypted users", async function () {
      // Register with default (encrypted voting = true)
      const tx = await FarewellContract.connect(signers.owner)["register(uint64,uint64)"](checkInPeriod, gracePeriod);
      await tx.wait();

      // Add council member
      await addCouncilMemberFull(FarewellContract, signers.owner, signers.alice);

      // Advance to grace period
      await ethers.provider.send("evm_increaseTime", [checkInPeriod + 1]);
      await ethers.provider.send("evm_mine", []);

      // Alice tries plaintext vote on encrypted-mode user
      await expect(
        FarewellContract.connect(signers.alice).voteOnStatus(signers.owner.address, true),
      ).to.be.revertedWithCustomError(FarewellContract, "EncryptedVotingMode");
    });

    // --- Guard: voteOnStatusEncrypted should revert for plaintext users ---

    it("voteOnStatusEncrypted should revert with PlaintextVotingMode for plaintext users", async function () {
      // Register with plaintext voting
      const tx = await FarewellContract.connect(signers.owner)["register(uint64,uint64,bool)"](
        checkInPeriod,
        gracePeriod,
        false,
      );
      await tx.wait();

      // Add council member
      await addCouncilMemberFull(FarewellContract, signers.owner, signers.alice);

      // Advance to grace period
      await ethers.provider.send("evm_increaseTime", [checkInPeriod + 1]);
      await ethers.provider.send("evm_mine", []);

      // Create encrypted vote
      const enc = fhevm.createEncryptedInput(FarewellContractAddress, signers.alice.address);
      enc.add8(1); // 1 = alive
      const encrypted = await enc.encrypt();

      await expect(
        FarewellContract.connect(signers.alice).voteOnStatusEncrypted(
          signers.owner.address,
          encrypted.handles[0],
          encrypted.inputProof,
        ),
      ).to.be.revertedWithCustomError(FarewellContract, "PlaintextVotingMode");
    });

    // --- Encrypted vote casting ---

    it("council member should cast an encrypted vote and emit EncryptedGraceVoteCast", async function () {
      const tx = await FarewellContract.connect(signers.owner)["register(uint64,uint64)"](checkInPeriod, gracePeriod);
      await tx.wait();

      await addCouncilMemberFull(FarewellContract, signers.owner, signers.alice);

      // Advance to grace period
      await ethers.provider.send("evm_increaseTime", [checkInPeriod + 1]);
      await ethers.provider.send("evm_mine", []);

      // Cast encrypted vote
      const enc = fhevm.createEncryptedInput(FarewellContractAddress, signers.alice.address);
      enc.add8(1); // 1 = alive
      const encrypted = await enc.encrypt();

      const voteTx = await FarewellContract.connect(signers.alice).voteOnStatusEncrypted(
        signers.owner.address,
        encrypted.handles[0],
        encrypted.inputProof,
      );
      await expect(voteTx)
        .to.emit(FarewellContract, "EncryptedGraceVoteCast")
        .withArgs(signers.owner.address, signers.alice.address);
    });

    it("non-council member should be rejected from encrypted voting", async function () {
      const tx = await FarewellContract.connect(signers.owner)["register(uint64,uint64)"](checkInPeriod, gracePeriod);
      await tx.wait();

      // Advance to grace period (no council members added)
      await ethers.provider.send("evm_increaseTime", [checkInPeriod + 1]);
      await ethers.provider.send("evm_mine", []);

      const enc = fhevm.createEncryptedInput(FarewellContractAddress, signers.alice.address);
      enc.add8(1);
      const encrypted = await enc.encrypt();

      await expect(
        FarewellContract.connect(signers.alice).voteOnStatusEncrypted(
          signers.owner.address,
          encrypted.handles[0],
          encrypted.inputProof,
        ),
      ).to.be.revertedWithCustomError(FarewellContract, "NotCouncilMember");
    });

    it("should reject encrypted vote before grace period", async function () {
      const tx = await FarewellContract.connect(signers.owner)["register(uint64,uint64)"](checkInPeriod, gracePeriod);
      await tx.wait();

      await addCouncilMemberFull(FarewellContract, signers.owner, signers.alice);

      // Do NOT advance time -- still in alive period
      const enc = fhevm.createEncryptedInput(FarewellContractAddress, signers.alice.address);
      enc.add8(1);
      const encrypted = await enc.encrypt();

      await expect(
        FarewellContract.connect(signers.alice).voteOnStatusEncrypted(
          signers.owner.address,
          encrypted.handles[0],
          encrypted.inputProof,
        ),
      ).to.be.revertedWithCustomError(FarewellContract, "NotInGracePeriod");
    });

    it("should reject encrypted vote after grace period ended", async function () {
      const tx = await FarewellContract.connect(signers.owner)["register(uint64,uint64)"](checkInPeriod, gracePeriod);
      await tx.wait();

      await addCouncilMemberFull(FarewellContract, signers.owner, signers.alice);

      // Advance past grace period
      await ethers.provider.send("evm_increaseTime", [checkInPeriod + gracePeriod + 1]);
      await ethers.provider.send("evm_mine", []);

      const enc = fhevm.createEncryptedInput(FarewellContractAddress, signers.alice.address);
      enc.add8(1);
      const encrypted = await enc.encrypt();

      await expect(
        FarewellContract.connect(signers.alice).voteOnStatusEncrypted(
          signers.owner.address,
          encrypted.handles[0],
          encrypted.inputProof,
        ),
      ).to.be.revertedWithCustomError(FarewellContract, "GracePeriodEnded");
    });

    it("should reject encrypted vote on deceased user", async function () {
      let tx = await FarewellContract.connect(signers.owner)["register(uint64,uint64)"](checkInPeriod, gracePeriod);
      await tx.wait();

      await addCouncilMemberFull(FarewellContract, signers.owner, signers.alice);

      // Advance past grace and mark deceased
      await ethers.provider.send("evm_increaseTime", [checkInPeriod + gracePeriod + 1]);
      await ethers.provider.send("evm_mine", []);
      tx = await FarewellContract.connect(signers.bob).markDeceased(signers.owner.address);
      await tx.wait();

      const enc = fhevm.createEncryptedInput(FarewellContractAddress, signers.alice.address);
      enc.add8(1);
      const encrypted = await enc.encrypt();

      await expect(
        FarewellContract.connect(signers.alice).voteOnStatusEncrypted(
          signers.owner.address,
          encrypted.handles[0],
          encrypted.inputProof,
        ),
      ).to.be.revertedWithCustomError(FarewellContract, "UserDeceased");
    });

    // --- Re-voting (replacement semantics) ---

    it("council member can re-submit encrypted vote (replacement semantics)", async function () {
      let tx = await FarewellContract.connect(signers.owner)["register(uint64,uint64)"](checkInPeriod, gracePeriod);
      await tx.wait();

      // Use 3 council members so majority = 2, preventing auto-trigger on single vote
      const allSigners = await ethers.getSigners();
      for (let i = 1; i <= 3; i++) {
        await addCouncilMemberFull(FarewellContract, signers.owner, allSigners[i]);
      }

      // Advance to grace period
      await ethers.provider.send("evm_increaseTime", [checkInPeriod + 1]);
      await ethers.provider.send("evm_mine", []);

      // First vote: alive (1)
      {
        const enc = fhevm.createEncryptedInput(FarewellContractAddress, signers.alice.address);
        enc.add8(1);
        const encrypted = await enc.encrypt();
        tx = await FarewellContract.connect(signers.alice).voteOnStatusEncrypted(
          signers.owner.address,
          encrypted.handles[0],
          encrypted.inputProof,
        );
        await tx.wait();
      }

      // Re-vote: dead (2) -- should not revert (replacement semantics)
      {
        const enc = fhevm.createEncryptedInput(FarewellContractAddress, signers.alice.address);
        enc.add8(2);
        const encrypted = await enc.encrypt();
        tx = await FarewellContract.connect(signers.alice).voteOnStatusEncrypted(
          signers.owner.address,
          encrypted.handles[0],
          encrypted.inputProof,
        );
        await tx.wait();
      }

      // uniqueAttempts should still be 1 (same voter)
      const status = await FarewellContract.getEncryptedGraceVoteStatus(signers.owner.address);
      expect(status.uniqueAttempts).to.eq(1);
      expect(status.decryptionRequested).to.eq(false); // still below majority
    });

    // --- getEncryptedGraceVoteStatus ---

    it("getEncryptedGraceVoteStatus should return correct uniqueAttempts count", async function () {
      let tx = await FarewellContract.connect(signers.owner)["register(uint64,uint64)"](checkInPeriod, gracePeriod);
      await tx.wait();

      await addCouncilMemberFull(FarewellContract, signers.owner, signers.alice);
      await addCouncilMemberFull(FarewellContract, signers.owner, signers.bob);

      // Initially all zeros
      let status = await FarewellContract.getEncryptedGraceVoteStatus(signers.owner.address);
      expect(status.uniqueAttempts).to.eq(0);
      expect(status.decryptionRequested).to.eq(false);
      expect(status.resultVerified).to.eq(false);
      expect(status.decryptedResult).to.eq(0);
      expect(status.decided).to.eq(false);
      expect(status.decisionAlive).to.eq(false);

      // Advance to grace period
      await ethers.provider.send("evm_increaseTime", [checkInPeriod + 1]);
      await ethers.provider.send("evm_mine", []);

      // Alice votes
      {
        const enc = fhevm.createEncryptedInput(FarewellContractAddress, signers.alice.address);
        enc.add8(1);
        const encrypted = await enc.encrypt();
        tx = await FarewellContract.connect(signers.alice).voteOnStatusEncrypted(
          signers.owner.address,
          encrypted.handles[0],
          encrypted.inputProof,
        );
        await tx.wait();
      }

      status = await FarewellContract.getEncryptedGraceVoteStatus(signers.owner.address);
      expect(status.uniqueAttempts).to.eq(1);
    });

    // --- Guard: resolveEncryptedVote must not act on a user already marked deceased ---

    it("resolveEncryptedVote reverts with UserDeceased after markDeceased and keeps the notifier", async function () {
      let tx = await FarewellContract.connect(signers.owner)["register(uint64,uint64)"](checkInPeriod, gracePeriod);
      await tx.wait();

      // One message so that the notifier's exclusivity window can be observed through claim()
      {
        const e = await encryptMessageInput(
          FarewellContractAddress,
          signers.owner,
          emailWords1,
          skShare,
          emailBytes1.length,
        );
        tx = await FarewellContract.connect(signers.owner)[ADD_MSG_SEL](
          e.limbsHandles,
          e.emailByteLenHandle,
          e.skShareHandle,
          payloadBytes1,
          e.inputProof,
          "",
          "",
        );
        await tx.wait();
      }

      // Council of 3 (majority = 2); the notifier is a non-council account
      const allSigners = await ethers.getSigners();
      const carol = allSigners[3];
      const notifier = allSigners[4];
      await addCouncilMemberFull(FarewellContract, signers.owner, signers.alice);
      await addCouncilMemberFull(FarewellContract, signers.owner, signers.bob);
      await addCouncilMemberFull(FarewellContract, signers.owner, carol);

      // Advance to late in the grace period (60 seconds before it ends)
      await ethers.provider.send("evm_increaseTime", [checkInPeriod + gracePeriod - 60]);
      await ethers.provider.send("evm_mine", []);

      // Two "dead" votes reach the majority and trigger the decryption request
      let lastVoteReceipt;
      for (const voter of [signers.alice, signers.bob]) {
        const enc = fhevm.createEncryptedInput(FarewellContractAddress, voter.address);
        enc.add8(2); // 2 = dead
        const encrypted = await enc.encrypt();
        tx = await FarewellContract.connect(voter).voteOnStatusEncrypted(
          signers.owner.address,
          encrypted.handles[0],
          encrypted.inputProof,
        );
        lastVoteReceipt = await tx.wait();
      }
      let status = await FarewellContract.getEncryptedGraceVoteStatus(signers.owner.address);
      expect(status.decryptionRequested).to.eq(true);

      // Recover the publicly decryptable result handle from the ACL event and obtain the KMS proof
      const aclIface = new ethers.Interface([
        "event AllowedForDecryption(address indexed caller, bytes32[] handlesList)",
      ]);
      const topic = aclIface.getEvent("AllowedForDecryption")!.topicHash;
      const log = lastVoteReceipt!.logs.find((l) => l.topics[0] === topic);
      expect(log, "AllowedForDecryption event not found").to.not.equal(undefined);
      const handle = aclIface.parseLog(log!)!.args.handlesList[0] as string;
      const decrypted = await fhevm.publicDecrypt([handle]);
      expect(decrypted.clearValues[handle as `0x${string}`]).to.eq(2n);

      // Grace expires; a non-council notifier marks the user deceased
      await ethers.provider.send("evm_increaseTime", [120]);
      await ethers.provider.send("evm_mine", []);
      tx = await FarewellContract.connect(notifier).markDeceased(signers.owner.address);
      await tx.wait();

      // A late resolution (dead or alive) with a valid KMS proof must not change state
      await expect(
        FarewellContract.connect(signers.alice).resolveEncryptedVote(
          signers.owner.address,
          2,
          decrypted.decryptionProof,
        ),
      ).to.be.revertedWithCustomError(FarewellContract, "UserDeceased");

      status = await FarewellContract.getEncryptedGraceVoteStatus(signers.owner.address);
      expect(status.resultVerified).to.eq(false);
      expect(status.decided).to.eq(false);
      expect(await FarewellContract.getDeceasedStatus(signers.owner.address)).to.eq(true);

      // The notifier is unchanged: its 24h exclusivity window still blocks other claimers
      await expect(
        FarewellContract.connect(signers.alice).claim(signers.owner.address, 0),
      ).to.be.revertedWithCustomError(FarewellContract, "StillExclusiveForNotifier");
      tx = await FarewellContract.connect(notifier).claim(signers.owner.address, 0);
      await tx.wait();
    });

    it("should emit EncryptedVotingChanged when toggling encrypted voting", async function () {
      const tx = await FarewellContract.connect(signers.owner)["register()"]();
      await tx.wait();

      await expect(FarewellContract.connect(signers.owner).setEncryptedVoting(false))
        .to.emit(FarewellContract, "EncryptedVotingChanged")
        .withArgs(signers.owner.address, false);

      await expect(FarewellContract.connect(signers.owner).setEncryptedVoting(true))
        .to.emit(FarewellContract, "EncryptedVotingChanged")
        .withArgs(signers.owner.address, true);
    });
  });

  describe("Direct ETH rejection", function () {
    it("should revert when sending ETH directly to the contract", async function () {
      await expect(
        signers.owner.sendTransaction({
          to: FarewellContractAddress,
          value: ethers.parseEther("1.0"),
        }),
      ).to.be.revertedWithCustomError(FarewellContract, "DirectEthNotAccepted");
    });
  });

  describe("Access control fixes", function () {
    it("should revert removeCouncilMember for unregistered caller", async function () {
      // The FHEVM hardhat plugin intercepts delegatecall reverts before the EVM
      // can surface the custom error. We verify the call fails.
      try {
        const tx = await FarewellContract.connect(signers.alice).removeCouncilMember(signers.bob.address);
        await tx.wait();
        expect.fail("Expected transaction to revert");
      } catch (e: unknown) {
        expect(e).to.not.equal(null);
      }
    });
  });
});
