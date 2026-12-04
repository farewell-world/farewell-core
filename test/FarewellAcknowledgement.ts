import { FhevmType } from "@fhevm/hardhat-plugin";
import { Farewell, Farewell__factory, FarewellExtension, FarewellExtension__factory } from "../types";
import { HardhatEthersSigner } from "@nomicfoundation/hardhat-ethers/signers";
import { expect } from "chai";
import { ethers, fhevm } from "hardhat";
import { buildDeliveryPackage, deliveryCommitmentHex } from "./helpers/deliveryPackage";
import { deriveAck } from "./helpers/ack";

// Recipient acknowledgement (Active delivery mode) and per-message delivery-mode checks.

type FarewellFull = Farewell & FarewellExtension;

const PASSIVE = 0;
const SEMI_PASSIVE = 1;
const ACTIVE = 2;

const ADD_MSG_SEL = "addMessage(bytes32[],bytes32,bytes32,bytes,bytes,string,string)";
const ADD_MSG_REWARD_SEL =
  "addMessageWithReward(bytes32[],bytes32,bytes32,bytes,bytes,string,string,bytes32[],bytes32,address,uint256)";
const EDIT_MSG_SEL =
  "editMessage(uint256,bytes32[],bytes32,bytes32,bytes,bytes,string,string,bytes32[],bytes32,bytes)";

const CHECK_IN = 86400;
const GRACE = 86400;
const DELIVERY_DEADLINE = 72 * 60 * 60;
const REWARD = ethers.parseEther("0.1");
const PUBKEY_HASH = 12345n;

// Key split: s is stored on-chain (FHE), s' is held by the recipient, sk = s XOR s'
const S = 0x0123456789abcdef0011223344556677n;
const S_PRIME = 0xfedcba98765432100f1e2d3c4b5a6978n;
const SK = S ^ S_PRIME;
const ACK = deriveAck(SK);

const EMAIL = "recipient@example.com";
const PAYLOAD = ethers.toUtf8Bytes("ciphertext-placeholder");
const RECIPIENT_HASH = ethers.keccak256(ethers.toUtf8Bytes(EMAIL));

function emailWords(email: string): bigint[] {
  const padded = new Uint8Array(224);
  padded.set(ethers.toUtf8Bytes(email), 0);
  const words: bigint[] = [];
  for (let i = 0; i < padded.length; i += 32) words.push(BigInt(ethers.hexlify(padded.subarray(i, i + 32))));
  return words;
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
      (e) => e.type !== "constructor" && !Farewell__factory.abi.some((c) => "name" in c && "name" in e && c.name === e.name),
    ),
  ];
  return { contract: new ethers.Contract(address, abi, owner) as unknown as FarewellFull, address };
}

describe("Recipient acknowledgement and delivery modes", function () {
  let sender: HardhatEthersSigner; // message owner
  let claimer: HardhatEthersSigner; // claimer of record
  let recipient: HardhatEthersSigner; // holds s'; prepares the encrypted acknowledgement for the claimer
  let other: HardhatEthersSigner; // third party
  let c: FarewellFull;
  let addr: string;

  before(async function () {
    [sender, claimer, recipient, other] = await ethers.getSigners();
  });

  beforeEach(async function () {
    ({ contract: c, address: addr } = await deployFixture());
    const tx = await c.connect(sender)["register(uint64,uint64)"](CHECK_IN, GRACE);
    await tx.wait();
  });

  // ---------------- helpers ----------------

  async function encMessage() {
    const enc = fhevm.createEncryptedInput(addr, sender.address);
    const words = emailWords(EMAIL);
    for (const w of words) enc.add256(w);
    enc.add128(S);
    enc.add32(ethers.toUtf8Bytes(EMAIL).length);
    const e = await enc.encrypt();
    return { limbs: e.handles.slice(0, 7), sk: e.handles[7], len: e.handles[8], proof: e.inputProof };
  }

  async function addPlainMessage(): Promise<number> {
    const e = await encMessage();
    const tx = await c.connect(sender)[ADD_MSG_SEL](e.limbs, e.len, e.sk, PAYLOAD, e.proof, "", "AES-128-GCM");
    await tx.wait();
    return Number(await c.messageCount(sender.address)) - 1;
  }

  async function addRewardedMessage(): Promise<{ index: number; commitment: string }> {
    const e = await encMessage();
    const index = Number(await c.messageCount(sender.address));
    const commitment = deliveryCommitmentHex(
      buildDeliveryPackage({ sender: sender.address, index, s: S, ciphertext: PAYLOAD }),
    );
    const tx = await c
      .connect(sender)
      [ADD_MSG_REWARD_SEL](e.limbs, e.len, e.sk, PAYLOAD, e.proof, "", "AES-128-GCM", [RECIPIENT_HASH], commitment,
        ethers.ZeroAddress, 0, { value: REWARD });
    await tx.wait();
    return { index, commitment };
  }

  async function setMode(index: number, mode: number, ack: bigint = ACK) {
    if (mode === ACTIVE) {
      const enc = fhevm.createEncryptedInput(addr, sender.address);
      enc.add128(ack);
      const e = await enc.encrypt();
      return c.connect(sender).setDeliveryMode(index, mode, e.handles[0], e.inputProof);
    }
    return c.connect(sender).setDeliveryMode(index, mode, ethers.ZeroHash, "0x");
  }

  async function killAndClaim(index: number, by: HardhatEthersSigner = claimer) {
    await ethers.provider.send("evm_increaseTime", [CHECK_IN + GRACE + 1]);
    await ethers.provider.send("evm_mine", []);
    let tx = await c.connect(by).markDeceased(sender.address);
    await tx.wait();
    tx = await c.connect(by).claim(sender.address, index);
    await tx.wait();
  }

  /** Encrypt a guess of `a`, bound to (contract, boundTo). */
  async function encGuess(guess: bigint, boundTo: HardhatEthersSigner) {
    const enc = fhevm.createEncryptedInput(addr, boundTo.address);
    enc.add128(guess);
    const e = await enc.encrypt();
    return { handle: e.handles[0], proof: e.inputProof };
  }

  /**
   * The recipient prepares the guess for `submitter`'s address (no wallet needed: encryption only),
   * `submitter` (the claimer of record by default) submits it, and a third party resolves it.
   */
  async function acknowledge(index: number, guess: bigint, submitter: HardhatEthersSigner = claimer) {
    const g = await encGuess(guess, submitter);
    const tx = await c.connect(submitter).acknowledgeReceipt(sender.address, index, g.handle, g.proof);
    await tx.wait();
    return resolvePending(index);
  }

  async function resolvePending(index: number, resolver: HardhatEthersSigner = other) {
    const st = await c.getDeliveryStatus(sender.address, index);
    expect(st.pending).to.eq(true);
    const dec = await fhevm.publicDecrypt([st.pendingHandle]);
    const matched = Boolean(dec.clearValues[st.pendingHandle as `0x${string}`]);
    const tx = c.connect(resolver).resolveAcknowledgement(sender.address, index, matched, dec.decryptionProof);
    return { tx, matched, proof: dec.decryptionProof };
  }

  function zkProof(commitment: string) {
    return {
      pA: [0n, 0n] as [bigint, bigint],
      pB: [[0n, 0n], [0n, 0n]] as [[bigint, bigint], [bigint, bigint]],
      pC: [0n, 0n] as [bigint, bigint],
      publicSignals: [BigInt(RECIPIENT_HASH), PUBKEY_HASH, BigInt(commitment), BigInt(sender.address)],
    };
  }

  async function configureZkEmail() {
    const v = await (await ethers.getContractFactory("MockGroth16Verifier")).deploy();
    await v.waitForDeployment();
    let tx = await c.connect(sender).setZkEmailVerifier(await v.getAddress());
    await tx.wait();
    tx = await c.connect(sender).setTrustedDkimKey(ethers.ZeroHash, PUBKEY_HASH, true);
    await tx.wait();
  }

  // ---------------- derivation ----------------

  it("derives a deterministically with domain separation (shared test vectors with the site)", function () {
    expect(deriveAck(0x000102030405060708090a0b0c0d0e0fn)).to.eq(0xbf28fd9f9811a29a3e936a0835195f23n);
    expect(deriveAck(0n)).to.eq(0x6b70e32b83c5cb9fda7fefec5fae176en);
    expect(deriveAck(SK)).to.eq(deriveAck(SK));
    expect(deriveAck(SK)).to.not.eq(SK);
  });

  // ---------------- setDeliveryMode ----------------

  describe("setDeliveryMode", function () {
    it("defaults to Passive and stores an Active secret bound to the message", async function () {
      const i = await addPlainMessage();
      let st = await c.getDeliveryStatus(sender.address, i);
      expect(st.mode).to.eq(PASSIVE);
      expect(st.ackSet).to.eq(false);

      await expect(setMode(i, ACTIVE)).to.emit(c, "DeliveryModeSet").withArgs(sender.address, i, ACTIVE);
      st = await c.getDeliveryStatus(sender.address, i);
      expect(st.mode).to.eq(ACTIVE);
      expect(st.ackSet).to.eq(true);
      expect(st.attempts).to.eq(0);

      // Switching back clears the secret
      await (await setMode(i, PASSIVE)).wait();
      st = await c.getDeliveryStatus(sender.address, i);
      expect(st.mode).to.eq(PASSIVE);
      expect(st.ackSet).to.eq(false);
    });

    it("follows the edit rules: only the sender's own messages, alive, not claimed", async function () {
      const i = await addPlainMessage();
      // Another registered account has no message at index i: it cannot set the mode of the sender's message
      await (await c.connect(other)["register(uint64,uint64)"](CHECK_IN, GRACE)).wait();
      await expect(
        c.connect(other).setDeliveryMode(i, PASSIVE, ethers.ZeroHash, "0x"),
      ).to.be.revertedWithCustomError(c, "InvalidIndex");

      await killAndClaim(i);
      await expect(setMode(i, PASSIVE)).to.be.revertedWithCustomError(c, "UserDeceased");
    });

    it("refuses SemiPassive for a rewarded message (no verifier yet, the reward would be stuck)", async function () {
      const { index } = await addRewardedMessage();
      await expect(setMode(index, SEMI_PASSIVE)).to.be.revertedWithCustomError(c, "WrongDeliveryMode");
    });

    it("makes an acknowledgement secret stale after editMessage", async function () {
      const i = await addPlainMessage();
      await (await setMode(i, ACTIVE)).wait();
      const e = await encMessage();
      const tx = await c
        .connect(sender)
        [EDIT_MSG_SEL](i, e.limbs, e.len, e.sk, PAYLOAD, e.proof, "", "AES-128-GCM", [], ethers.ZeroHash, "0x");
      await tx.wait();
      const st = await c.getDeliveryStatus(sender.address, i);
      expect(st.mode).to.eq(ACTIVE);
      expect(st.ackSet).to.eq(false);

      await killAndClaim(i);
      const g = await encGuess(ACK, claimer);
      await expect(
        c.connect(claimer).acknowledgeReceipt(sender.address, i, g.handle, g.proof),
      ).to.be.revertedWithCustomError(c, "AckNotSet");
    });
  });

  // ---------------- acknowledgeReceipt / resolveAcknowledgement ----------------

  describe("acknowledgement", function () {
    it("accepts the correct acknowledgement, prepared by the recipient for the claimer and submitted by the claimer", async function () {
      const i = await addPlainMessage();
      await (await setMode(i, ACTIVE)).wait();
      await killAndClaim(i);

      // The claimer decrypts s (granted at claim) and delivers it; the recipient recovers sk with s'
      const { skShare } = await c.connect(claimer).retrieve(sender.address, i);
      const s = await fhevm.userDecryptEuint(FhevmType.euint128, skShare, addr, claimer);
      expect(s).to.eq(S);
      const a = deriveAck(s ^ S_PRIME);
      expect(a).to.eq(ACK);

      // Recipient: encryption only, bound to (contract, claimer). Claimer: submits.
      const g = await encGuess(a, claimer);
      await expect(c.connect(claimer).acknowledgeReceipt(sender.address, i, g.handle, g.proof))
        .to.emit(c, "AcknowledgementSubmitted")
        .withArgs(sender.address, i, claimer.address, 1);

      const { tx, matched } = await resolvePending(i);
      expect(matched).to.eq(true);
      await expect(tx).to.emit(c, "RecipientAcknowledged").withArgs(sender.address, i, claimer.address);

      const st = await c.getDeliveryStatus(sender.address, i);
      expect(st.acknowledged).to.eq(true);
      expect(st.pending).to.eq(false);
      expect(st.attempts).to.eq(1);
      expect(st.claimer).to.eq(claimer.address);

      const again = await encGuess(ACK, claimer);
      await expect(
        c.connect(claimer).acknowledgeReceipt(sender.address, i, again.handle, again.proof),
      ).to.be.revertedWithCustomError(c, "AlreadyAcknowledged");
    });

    it("lets a recipient that claimed the message itself submit directly", async function () {
      const i = await addPlainMessage();
      await (await setMode(i, ACTIVE)).wait();
      await killAndClaim(i, recipient);
      const { tx } = await acknowledge(i, ACK, recipient);
      await expect(tx).to.emit(c, "RecipientAcknowledged").withArgs(sender.address, i, recipient.address);
    });

    it("refuses submissions from anyone but the claimer of record, so a third party cannot exhaust the attempts", async function () {
      const i = await addPlainMessage();
      await (await setMode(i, ACTIVE)).wait();
      await killAndClaim(i);

      // The recipient's own wallet and a third party are both refused, with inputs bound to themselves
      for (const who of [recipient, other]) {
        for (let k = 0; k < 4; k++) {
          const g = await encGuess(BigInt(k + 1), who);
          await expect(
            c.connect(who).acknowledgeReceipt(sender.address, i, g.handle, g.proof),
          ).to.be.revertedWithCustomError(c, "NotClaimant");
        }
      }
      // An input bound to the recipient cannot be replayed by the claimer either (input proof binding)
      const bound = await encGuess(ACK, recipient);
      await expect(c.connect(claimer).acknowledgeReceipt(sender.address, i, bound.handle, bound.proof)).to.be
        .reverted;

      let st = await c.getDeliveryStatus(sender.address, i);
      expect(st.attempts).to.eq(0);
      expect(st.pending).to.eq(false);

      const { tx } = await acknowledge(i, ACK);
      await expect(tx).to.emit(c, "RecipientAcknowledged");
      st = await c.getDeliveryStatus(sender.address, i);
      expect(st.attempts).to.eq(1);
    });

    it("rejects a wrong acknowledgement, counts the attempt, and still accepts a later correct one", async function () {
      const i = await addPlainMessage();
      await (await setMode(i, ACTIVE)).wait();
      await killAndClaim(i);

      // A guess derived from a wrong s' (e.g. a mistyped passphrase)
      const wrong = deriveAck(S ^ (S_PRIME ^ 1n));
      const r1 = await acknowledge(i, wrong);
      expect(r1.matched).to.eq(false);
      await expect(r1.tx).to.emit(c, "AcknowledgementRejected").withArgs(sender.address, i, 1);
      let st = await c.getDeliveryStatus(sender.address, i);
      expect(st.acknowledged).to.eq(false);
      expect(st.attempts).to.eq(1);

      const r2 = await acknowledge(i, ACK);
      await expect(r2.tx).to.emit(c, "RecipientAcknowledged");
      st = await c.getDeliveryStatus(sender.address, i);
      expect(st.acknowledged).to.eq(true);
      expect(st.attempts).to.eq(2);
    });

    it("enforces the per-claim attempt cap (3) and allows one pending decryption at a time", async function () {
      const i = await addPlainMessage();
      await (await setMode(i, ACTIVE)).wait();
      await killAndClaim(i);

      // One pending at a time
      let g = await encGuess(1n, claimer);
      await (await c.connect(claimer).acknowledgeReceipt(sender.address, i, g.handle, g.proof)).wait();
      g = await encGuess(2n, claimer);
      await expect(
        c.connect(claimer).acknowledgeReceipt(sender.address, i, g.handle, g.proof),
      ).to.be.revertedWithCustomError(c, "AckDecryptionPending");
      await (await (await resolvePending(i)).tx).wait();

      for (const guess of [2n, 3n]) await (await (await acknowledge(i, guess)).tx).wait();
      expect((await c.getDeliveryStatus(sender.address, i)).attempts).to.eq(3);

      // Even the correct value is refused once the cap is reached for this claim
      g = await encGuess(ACK, claimer);
      await expect(
        c.connect(claimer).acknowledgeReceipt(sender.address, i, g.handle, g.proof),
      ).to.be.revertedWithCustomError(c, "AckAttemptsExhausted");
    });

    it("refuses acknowledgements before the message is claimable and claimed", async function () {
      const i = await addPlainMessage();
      await (await setMode(i, ACTIVE)).wait();

      let g = await encGuess(ACK, claimer);
      // Sender alive
      await expect(
        c.connect(claimer).acknowledgeReceipt(sender.address, i, g.handle, g.proof),
      ).to.be.revertedWithCustomError(c, "NotDeliverable");

      // Deceased, but not claimed yet (notifier window running)
      await ethers.provider.send("evm_increaseTime", [CHECK_IN + GRACE + 1]);
      await ethers.provider.send("evm_mine", []);
      await (await c.connect(claimer).markDeceased(sender.address)).wait();
      g = await encGuess(ACK, claimer);
      await expect(
        c.connect(claimer).acknowledgeReceipt(sender.address, i, g.handle, g.proof),
      ).to.be.revertedWithCustomError(c, "MessageNotClaimed");

      // Resolve without a pending guess
      await expect(
        c.connect(other).resolveAcknowledgement(sender.address, i, true, "0x"),
      ).to.be.revertedWithCustomError(c, "DecryptionNotRequested");
    });

    it("rejects a forged resolution (matched=true with the proof of a false result)", async function () {
      const i = await addPlainMessage();
      await (await setMode(i, ACTIVE)).wait();
      await killAndClaim(i);

      const g = await encGuess(7n, claimer);
      await (await c.connect(claimer).acknowledgeReceipt(sender.address, i, g.handle, g.proof)).wait();
      const st = await c.getDeliveryStatus(sender.address, i);
      const dec = await fhevm.publicDecrypt([st.pendingHandle]);
      expect(Boolean(dec.clearValues[st.pendingHandle as `0x${string}`])).to.eq(false);
      await expect(c.connect(claimer).resolveAcknowledgement(sender.address, i, true, dec.decryptionProof)).to.be
        .reverted;
      expect((await c.getDeliveryStatus(sender.address, i)).acknowledged).to.eq(false);
    });
  });

  // ---------------- rewards and resets ----------------

  describe("rewards", function () {
    it("pays the claimer of record on a valid acknowledgement and not before", async function () {
      const { index } = await addRewardedMessage();
      await (await setMode(index, ACTIVE)).wait();
      await killAndClaim(index);

      await expect(c.connect(claimer).claimReward(sender.address, index)).to.be.revertedWithCustomError(
        c,
        "NotAllRecipientsProven",
      );
      // A wrong acknowledgement does not unlock the reward
      await (await (await acknowledge(index, 99n)).tx).wait();
      await expect(c.connect(claimer).claimReward(sender.address, index)).to.be.revertedWithCustomError(
        c,
        "NotAllRecipientsProven",
      );

      await (await (await acknowledge(index, ACK)).tx).wait();
      await expect(c.connect(recipient).claimReward(sender.address, index)).to.be.revertedWithCustomError(
        c,
        "NotClaimant",
      );
      const before = await ethers.provider.getBalance(claimer.address);
      const r = await (await c.connect(claimer).claimReward(sender.address, index)).wait();
      const after = await ethers.provider.getBalance(claimer.address);
      expect(after + r!.gasUsed * r!.gasPrice - before).to.eq(REWARD);
    });

    it("refuses resetClaim while an acknowledgement is pending and once one succeeded", async function () {
      const { index } = await addRewardedMessage();
      await (await setMode(index, ACTIVE)).wait();
      await killAndClaim(index);
      await ethers.provider.send("evm_increaseTime", [DELIVERY_DEADLINE + 1]);
      await ethers.provider.send("evm_mine", []);

      const g = await encGuess(ACK, claimer);
      await (await c.connect(claimer).acknowledgeReceipt(sender.address, index, g.handle, g.proof)).wait();
      await expect(c.connect(other).resetClaim(sender.address, index)).to.be.revertedWithCustomError(
        c,
        "AckDecryptionPending",
      );
      await (await (await resolvePending(index)).tx).wait();
      await expect(c.connect(other).resetClaim(sender.address, index)).to.be.revertedWithCustomError(
        c,
        "DeliveryAlreadyProven",
      );
      await (await c.connect(claimer).claimReward(sender.address, index)).wait();
    });

    it("restarts the attempt counter after a reset and credits the new claimer", async function () {
      const { index } = await addRewardedMessage();
      await (await setMode(index, ACTIVE)).wait();
      await killAndClaim(index);

      // First claimer exhausts its attempts, then the claim is reset after the delivery deadline
      for (const guess of [5n, 6n, 7n]) await (await (await acknowledge(index, guess)).tx).wait();
      let g = await encGuess(ACK, claimer);
      await expect(
        c.connect(claimer).acknowledgeReceipt(sender.address, index, g.handle, g.proof),
      ).to.be.revertedWithCustomError(c, "AckAttemptsExhausted");
      await ethers.provider.send("evm_increaseTime", [DELIVERY_DEADLINE + 1]);
      await ethers.provider.send("evm_mine", []);
      await (await c.connect(other).resetClaim(sender.address, index)).wait();
      let st = await c.getDeliveryStatus(sender.address, index);
      expect(st.attempts).to.eq(0);
      expect(st.claimer).to.eq(ethers.ZeroAddress);

      // The former claimer is no longer the claimer of record
      g = await encGuess(ACK, claimer);
      await expect(
        c.connect(claimer).acknowledgeReceipt(sender.address, index, g.handle, g.proof),
      ).to.be.revertedWithCustomError(c, "MessageNotClaimed");

      // A new claimer starts a fresh counter and is credited
      await (await c.connect(other).claim(sender.address, index)).wait();
      g = await encGuess(ACK, other);
      await expect(c.connect(other).acknowledgeReceipt(sender.address, index, g.handle, g.proof))
        .to.emit(c, "AcknowledgementSubmitted")
        .withArgs(sender.address, index, other.address, 1);
      const { tx } = await resolvePending(index, recipient);
      await expect(tx).to.emit(c, "RecipientAcknowledged").withArgs(sender.address, index, other.address);
      st = await c.getDeliveryStatus(sender.address, index);
      expect(st.attempts).to.eq(1);
      await expect(c.connect(claimer).claimReward(sender.address, index)).to.be.revertedWithCustomError(
        c,
        "NotClaimant",
      );
      await (await c.connect(other).claimReward(sender.address, index)).wait();
    });
  });

  // ---------------- delivery-mode checks ----------------

  describe("delivery-mode checks", function () {
    it("Passive (default): zk.email proof accepted and pays; acknowledgement rejected", async function () {
      await configureZkEmail();
      const { index, commitment } = await addRewardedMessage();
      await killAndClaim(index);

      const g = await encGuess(ACK, claimer);
      await expect(
        c.connect(claimer).acknowledgeReceipt(sender.address, index, g.handle, g.proof),
      ).to.be.revertedWithCustomError(c, "WrongDeliveryMode");

      await expect(c.connect(claimer).proveDelivery(sender.address, index, 0, zkProof(commitment))).to.emit(
        c,
        "DeliveryProven",
      );
      await (await c.connect(claimer).claimReward(sender.address, index)).wait();
    });

    it("Active: zk.email proof rejected; only the acknowledgement pays", async function () {
      await configureZkEmail();
      const { index, commitment } = await addRewardedMessage();
      await (await setMode(index, ACTIVE)).wait();
      await killAndClaim(index);

      await expect(
        c.connect(claimer).proveDelivery(sender.address, index, 0, zkProof(commitment)),
      ).to.be.revertedWithCustomError(c, "WrongDeliveryMode");
      const info = await c.getMessageRewardInfo(sender.address, index);
      expect(info.provenRecipientsBitmap).to.eq(0);
      await expect(c.connect(claimer).claimReward(sender.address, index)).to.be.revertedWithCustomError(
        c,
        "NotAllRecipientsProven",
      );

      await (await (await acknowledge(index, ACK)).tx).wait();
      await (await c.connect(claimer).claimReward(sender.address, index)).wait();
    });

    it("SemiPassive (reserved): neither zk.email nor acknowledgement is accepted, nothing is payable", async function () {
      await configureZkEmail();
      const i = await addPlainMessage();
      await (await setMode(i, SEMI_PASSIVE)).wait();
      await killAndClaim(i);

      await expect(
        c.connect(claimer).proveDelivery(sender.address, i, 0, zkProof(ethers.ZeroHash)),
      ).to.be.revertedWithCustomError(c, "WrongDeliveryMode");
      const g = await encGuess(ACK, claimer);
      await expect(
        c.connect(claimer).acknowledgeReceipt(sender.address, i, g.handle, g.proof),
      ).to.be.revertedWithCustomError(c, "WrongDeliveryMode");
      await expect(c.connect(claimer).claimReward(sender.address, i)).to.be.revertedWithCustomError(
        c,
        "WrongDeliveryMode",
      );
      await expect(c.connect(claimer).claimRewardUnshielded(sender.address, i)).to.be.reverted;
    });
  });
});
