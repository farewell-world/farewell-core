import { FhevmType } from "@fhevm/hardhat-plugin";
import { Farewell, Farewell__factory, FarewellExtension, FarewellExtension__factory } from "../types";
import { HardhatEthersSigner } from "@nomicfoundation/hardhat-ethers/signers";
import { expect } from "chai";
import { BaseWallet, ContractRunner } from "ethers";
import { ethers, fhevm } from "hardhat";
import { buildDeliveryPackage, deliveryCommitmentHex } from "./helpers/deliveryPackage";
import { deriveAck } from "./helpers/ack";

// Recipient acknowledgement (Active delivery mode) and per-message delivery-mode checks.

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
const ADD_MSG_REWARD_SEL =
  "addMessageWithReward(bytes32[],bytes32,bytes32,bytes,bytes,string,string,bytes32[],bytes32,address,uint256)";
const EDIT_MSG_SEL = "editMessage(uint256,bytes32[],bytes32,bytes32,bytes,bytes,string,string,bytes32[],bytes32,bytes)";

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

// SemiPassive: the recipient's receipt key (registered with the sender) and the salt psi
const RECIPIENT_WALLET = new ethers.Wallet(ethers.keccak256(ethers.toUtf8Bytes("farewell-test-recipient-key")));
const RECIPIENT_KEY = RECIPIENT_WALLET.address;
const PSI = 0x5a5a5a5a0123456789abcdef5a5a5a5an;
const ACK_COOLDOWN = 24 * 60 * 60;
const ACK_PENDING_TIMEOUT = 6 * 60 * 60;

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
      (e) =>
        e.type !== "constructor" && !Farewell__factory.abi.some((c) => "name" in c && "name" in e && c.name === e.name),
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
      [
        ADD_MSG_REWARD_SEL
      ](e.limbs, e.len, e.sk, PAYLOAD, e.proof, "", "AES-128-GCM", [RECIPIENT_HASH], commitment, ethers.ZeroAddress, 0, { value: REWARD });
    await tx.wait();
    return { index, commitment };
  }

  /** theta = keccak256(abi.encode(uint256(psi), recipient)) */
  function thetaOf(psi: bigint, who: string): string {
    return ethers.keccak256(ethers.AbiCoder.defaultAbiCoder().encode(["uint256", "address"], [psi, who]));
  }

  /** EIP-712 receipt signed by `key` for (sender, index, theta, claimer) on this chain and contract. */
  async function signReceipt(key: BaseWallet, index: number, forClaimer: string, theta?: string) {
    const commitment = theta ?? (await c.getReceiptCommitment(sender.address, index))[0];
    const { chainId } = await ethers.provider.getNetwork();
    return key.signTypedData(
      { name: "Farewell", version: "1", chainId, verifyingContract: addr },
      {
        Receipt: [
          { name: "owner", type: "address" },
          { name: "messageIndex", type: "uint256" },
          { name: "commitment", type: "bytes32" },
          { name: "claimer", type: "address" },
        ],
      },
      { owner: sender.address, messageIndex: index, commitment, claimer: forClaimer },
    );
  }

  async function encSecret(v: bigint) {
    const enc = fhevm.createEncryptedInput(addr, sender.address);
    enc.add128(v);
    const e = await enc.encrypt();
    return { handle: e.handles[0], proof: e.inputProof };
  }

  /** Active: secret = a. SemiPassive: secret = psi, committed with the recipient's address. */
  async function setMode(index: number, mode: number, secret: bigint = ACK, receiptKey: string = RECIPIENT_KEY) {
    if (mode === ACTIVE) {
      const e = await encSecret(secret);
      return c.connect(sender).setDeliveryMode(index, mode, ethers.ZeroHash, e.handle, e.proof);
    }
    if (mode === SEMI_PASSIVE) {
      const psi = secret === ACK ? PSI : secret;
      const e = await encSecret(psi);
      return c.connect(sender).setDeliveryMode(index, mode, thetaOf(psi, receiptKey), e.handle, e.proof);
    }
    return c.connect(sender).setDeliveryMode(index, mode, ethers.ZeroHash, ethers.ZeroHash, "0x");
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
      pB: [
        [0n, 0n],
        [0n, 0n],
      ] as [[bigint, bigint], [bigint, bigint]],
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
        c.connect(other).setDeliveryMode(i, PASSIVE, ethers.ZeroHash, ethers.ZeroHash, "0x"),
      ).to.be.revertedWithCustomError(c, "InvalidIndex");

      await killAndClaim(i);
      await expect(setMode(i, PASSIVE)).to.be.revertedWithCustomError(c, "UserDeceased");
    });

    it("accepts SemiPassive for a rewarded message and requires a commitment", async function () {
      const { index } = await addRewardedMessage();
      await expect(setMode(index, SEMI_PASSIVE))
        .to.emit(c, "DeliveryModeSet")
        .withArgs(sender.address, index, SEMI_PASSIVE);
      const [commitment] = await c.getReceiptCommitment(sender.address, index);
      expect(commitment).to.eq(thetaOf(PSI, RECIPIENT_KEY));
      const e = await encSecret(PSI);
      await expect(
        c.connect(sender).setDeliveryMode(index, SEMI_PASSIVE, ethers.ZeroHash, e.handle, e.proof),
      ).to.be.revertedWithCustomError(c, "ReceiptNotSet");
    });

    it("makes an acknowledgement secret stale after editMessage", async function () {
      const i = await addPlainMessage();
      await (await setMode(i, ACTIVE)).wait();
      const e = await encMessage();
      const tx = await c.connect(sender).getFunction(EDIT_MSG_SEL)(
        i,
        e.limbs,
        e.len,
        e.sk,
        PAYLOAD,
        e.proof,
        "",
        "AES-128-GCM",
        [],
        ethers.ZeroHash,
        "0x",
      );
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
      expect(st.delivered).to.eq(true);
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
      await expect(c.connect(claimer).acknowledgeReceipt(sender.address, i, bound.handle, bound.proof)).to.be.reverted;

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
      expect(st.delivered).to.eq(false);
      expect(st.attempts).to.eq(1);

      const r2 = await acknowledge(i, ACK);
      await expect(r2.tx).to.emit(c, "RecipientAcknowledged");
      st = await c.getDeliveryStatus(sender.address, i);
      expect(st.delivered).to.eq(true);
      expect(st.attempts).to.eq(2);
    });

    it("enforces the batch of 3 attempts (then a cooldown) and allows one pending decryption at a time", async function () {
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

      // Even the correct value is refused during the cooldown that follows a full batch
      g = await encGuess(ACK, claimer);
      await expect(
        c.connect(claimer).acknowledgeReceipt(sender.address, i, g.handle, g.proof),
      ).to.be.revertedWithCustomError(c, "AckCooldown");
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
      expect((await c.getDeliveryStatus(sender.address, i)).delivered).to.eq(false);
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
      ).to.be.revertedWithCustomError(c, "AckCooldown");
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

    it("SemiPassive: neither zk.email nor acknowledgement is accepted; nothing is payable without a signed receipt", async function () {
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
        "NotAllRecipientsProven",
      );
      await expect(c.connect(claimer).claimRewardUnshielded(sender.address, i)).to.be.reverted;
    });

    it("signed receipts are rejected for Passive and Active messages", async function () {
      const i = await addPlainMessage();
      const j = await addPlainMessage();
      await (await setMode(j, ACTIVE)).wait();
      await killAndClaim(i);
      await (await c.connect(claimer).claim(sender.address, j)).wait();
      for (const k of [i, j]) {
        const sig = await signReceipt(RECIPIENT_WALLET, k, claimer.address);
        await expect(
          c.connect(claimer).proveSignedReceipt(sender.address, k, RECIPIENT_KEY, PSI, sig),
        ).to.be.revertedWithCustomError(c, "WrongDeliveryMode");
      }
    });
  });
  // ---------------- one-transaction registration ----------------

  describe("addMessageWithDelivery (one transaction)", function () {
    function addCallPlain(e: Awaited<ReturnType<typeof encMessage>>) {
      return c.interface.encodeFunctionData(ADD_MSG_SEL, [e.limbs, e.len, e.sk, PAYLOAD, e.proof, "", "AES-128-GCM"]);
    }

    it("adds an Active message and stores its secret in the same transaction", async function () {
      const e = await encMessage();
      const sec = await encSecret(ACK);
      const index = Number(await c.messageCount(sender.address));
      const tx = c
        .connect(sender)
        .addMessageWithDelivery(addCallPlain(e), ACTIVE, ethers.ZeroHash, sec.handle, sec.proof);
      await expect(tx).to.emit(c, "MessageAdded");
      await expect(tx).to.emit(c, "DeliveryModeSet").withArgs(sender.address, index, ACTIVE);
      expect(await c.messageCount(sender.address)).to.eq(index + 1);
      const st = await c.getDeliveryStatus(sender.address, index);
      expect(st.mode).to.eq(ACTIVE);
      expect(st.ackSet).to.eq(true);

      // The full Active flow works on a message added this way
      await killAndClaim(index);
      const { tx: res } = await acknowledge(index, ACK);
      await expect(res).to.emit(c, "RecipientAcknowledged").withArgs(sender.address, index, claimer.address);
    });

    it("adds a SemiPassive message with an ETH reward, forwarding msg.value", async function () {
      const e = await encMessage();
      const index = Number(await c.messageCount(sender.address));
      const commitment = deliveryCommitmentHex(
        buildDeliveryPackage({ sender: sender.address, index, s: S, ciphertext: PAYLOAD }),
      );
      const inner = c.interface.encodeFunctionData(ADD_MSG_REWARD_SEL, [
        e.limbs,
        e.len,
        e.sk,
        PAYLOAD,
        e.proof,
        "",
        "AES-128-GCM",
        [RECIPIENT_HASH],
        commitment,
        ethers.ZeroAddress,
        0,
      ]);
      const sec = await encSecret(PSI);
      const theta = thetaOf(PSI, RECIPIENT_KEY);
      const before = await ethers.provider.getBalance(addr);
      await expect(
        c.connect(sender).addMessageWithDelivery(inner, SEMI_PASSIVE, theta, sec.handle, sec.proof, { value: REWARD }),
      )
        .to.emit(c, "DeliveryModeSet")
        .withArgs(sender.address, index, SEMI_PASSIVE);
      expect((await ethers.provider.getBalance(addr)) - before).to.eq(REWARD);
      const info = await c.getMessageRewardInfo(sender.address, index);
      expect(info[0]).to.eq(REWARD);
      expect((await c.getReceiptCommitment(sender.address, index))[0]).to.eq(theta);
    });

    it("also covers Passive (zeros, empty proof) and keeps setDeliveryMode for existing messages", async function () {
      const e = await encMessage();
      const index = Number(await c.messageCount(sender.address));
      await (
        await c.connect(sender).addMessageWithDelivery(addCallPlain(e), PASSIVE, ethers.ZeroHash, ethers.ZeroHash, "0x")
      ).wait();
      expect((await c.getDeliveryStatus(sender.address, index)).mode).to.eq(PASSIVE);
      await (await setMode(index, ACTIVE)).wait();
      expect((await c.getDeliveryStatus(sender.address, index)).mode).to.eq(ACTIVE);
    });

    it("accepts only the core add functions as the inner call", async function () {
      for (const inner of [
        c.interface.encodeFunctionData("ping"),
        c.interface.encodeFunctionData("revokeMessage", [0]),
        "0x",
        c.interface.encodeFunctionData("addMessageWithDelivery", [
          "0x",
          PASSIVE,
          ethers.ZeroHash,
          ethers.ZeroHash,
          "0x",
        ]),
      ]) {
        await expect(
          c.connect(sender).addMessageWithDelivery(inner, PASSIVE, ethers.ZeroHash, ethers.ZeroHash, "0x"),
        ).to.be.revertedWithCustomError(c, "InvalidAddCall");
      }
    });

    it("bubbles the inner call's revert and stores nothing", async function () {
      const e = await encMessage();
      const inner = c.interface.encodeFunctionData(ADD_MSG_REWARD_SEL, [
        e.limbs,
        e.len,
        e.sk,
        PAYLOAD,
        e.proof,
        "",
        "AES-128-GCM",
        [RECIPIENT_HASH],
        ethers.ZeroHash,
        ethers.ZeroAddress,
        0,
      ]);
      const sec = await encSecret(ACK);
      await expect(
        c.connect(sender).addMessageWithDelivery(inner, ACTIVE, ethers.ZeroHash, sec.handle, sec.proof),
      ).to.be.revertedWithCustomError(c, "MustIncludeReward");
      expect(await c.messageCount(sender.address)).to.eq(0);

      // SemiPassive without a commitment reverts the whole transaction, message included
      const e2 = await encMessage();
      const sec2 = await encSecret(PSI);
      await expect(
        c
          .connect(sender)
          .addMessageWithDelivery(addCallPlain(e2), SEMI_PASSIVE, ethers.ZeroHash, sec2.handle, sec2.proof),
      ).to.be.revertedWithCustomError(c, "ReceiptNotSet");
      expect(await c.messageCount(sender.address)).to.eq(0);
    });
  });

  // ---------------- cooldown, pending timeout, nothing blocks the messages ----------------

  describe("cooldown and pending timeout", function () {
    async function wrongBatch(index: number, start = 10n) {
      for (let k = 0n; k < 3n; k++) await (await (await acknowledge(index, start + k)).tx).wait();
    }

    it("after a batch of 3 attempts, refuses guesses until the cooldown ends, then opens a new batch", async function () {
      const i = await addPlainMessage();
      await (await setMode(i, ACTIVE)).wait();
      await killAndClaim(i);
      await wrongBatch(i);
      const st = await c.getDeliveryStatus(sender.address, i);
      expect(st.attempts).to.eq(3);
      expect(st.cooldownEnd).to.be.gt(0);

      let g = await encGuess(ACK, claimer);
      await expect(
        c.connect(claimer).acknowledgeReceipt(sender.address, i, g.handle, g.proof),
      ).to.be.revertedWithCustomError(c, "AckCooldown");

      await ethers.provider.send("evm_setNextBlockTimestamp", [Number(st.cooldownEnd)]);
      await ethers.provider.send("evm_mine", []);
      g = await encGuess(ACK, claimer);
      await expect(c.connect(claimer).acknowledgeReceipt(sender.address, i, g.handle, g.proof))
        .to.emit(c, "AcknowledgementSubmitted")
        .withArgs(sender.address, i, claimer.address, 1);
      const { tx } = await resolvePending(i);
      await expect(tx).to.emit(c, "RecipientAcknowledged");
    });

    it("the cooldown never blocks a reset or a new claim", async function () {
      const { index } = await addRewardedMessage();
      await (await setMode(index, ACTIVE)).wait();
      await killAndClaim(index);
      // Third attempt just before the delivery deadline: the cooldown runs past the deadline
      await ethers.provider.send("evm_increaseTime", [DELIVERY_DEADLINE - 3600]);
      await ethers.provider.send("evm_mine", []);
      await wrongBatch(index);
      await ethers.provider.send("evm_increaseTime", [3601]);
      await ethers.provider.send("evm_mine", []);
      const now = (await ethers.provider.getBlock("latest"))!.timestamp;
      expect((await c.getDeliveryStatus(sender.address, index)).cooldownEnd).to.be.gt(now);

      await (await c.connect(other).resetClaim(sender.address, index)).wait();
      const st = await c.getDeliveryStatus(sender.address, index);
      expect(st.attempts).to.eq(0);
      expect(st.cooldownEnd).to.eq(0);

      // New claimer, immediately: claim, retrieve, and a fresh batch
      await (await c.connect(other).claim(sender.address, index)).wait();
      const { skShare } = await c.connect(other).retrieve(sender.address, index);
      expect(await fhevm.userDecryptEuint(FhevmType.euint128, skShare, addr, other)).to.eq(S);
      const g = await encGuess(ACK, other);
      await expect(c.connect(other).acknowledgeReceipt(sender.address, index, g.handle, g.proof))
        .to.emit(c, "AcknowledgementSubmitted")
        .withArgs(sender.address, index, other.address, 1);
    });

    it("a pending decryption that is never resolved can be cleared by anyone after the timeout", async function () {
      const i = await addPlainMessage();
      await (await setMode(i, ACTIVE)).wait();
      await killAndClaim(i);
      await expect(c.connect(other).expireAcknowledgement(sender.address, i)).to.be.revertedWithCustomError(
        c,
        "DecryptionNotRequested",
      );
      const g = await encGuess(ACK, claimer);
      await (await c.connect(claimer).acknowledgeReceipt(sender.address, i, g.handle, g.proof)).wait();
      const pendingHandle = (await c.getDeliveryStatus(sender.address, i)).pendingHandle;
      await expect(c.connect(other).expireAcknowledgement(sender.address, i)).to.be.revertedWithCustomError(
        c,
        "AckNotExpired",
      );

      await ethers.provider.send("evm_increaseTime", [ACK_PENDING_TIMEOUT + 1]);
      await ethers.provider.send("evm_mine", []);
      await expect(c.connect(other).expireAcknowledgement(sender.address, i))
        .to.emit(c, "AcknowledgementExpired")
        .withArgs(sender.address, i);
      const st = await c.getDeliveryStatus(sender.address, i);
      expect(st.pending).to.eq(false);
      expect(st.attempts).to.eq(1); // counted as a failed attempt

      // A late resolution is refused, even for a correct guess
      const dec = await fhevm.publicDecrypt([pendingHandle]);
      await expect(
        c.connect(other).resolveAcknowledgement(sender.address, i, true, dec.decryptionProof),
      ).to.be.revertedWithCustomError(c, "DecryptionNotRequested");
      expect((await c.getDeliveryStatus(sender.address, i)).delivered).to.eq(false);

      // The claimer can submit again
      const { tx } = await acknowledge(i, ACK);
      await expect(tx).to.emit(c, "RecipientAcknowledged");
    });

    it("resetClaim blocks on a fresh pending guess and clears a stale one itself", async function () {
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
      await ethers.provider.send("evm_increaseTime", [ACK_PENDING_TIMEOUT + 1]);
      await ethers.provider.send("evm_mine", []);
      await expect(c.connect(other).resetClaim(sender.address, index))
        .to.emit(c, "AcknowledgementExpired")
        .withArgs(sender.address, index);
      await (await c.connect(other).claim(sender.address, index)).wait();
    });

    it("the recipient's decryption never depends on the acknowledgement (pending, cooldown, after reset)", async function () {
      const i = await addPlainMessage();
      await (await setMode(i, ACTIVE)).wait();
      await killAndClaim(i);

      async function decryptsAs(who: HardhatEthersSigner) {
        const r = await c.connect(who).retrieve(sender.address, i);
        const s = await fhevm.userDecryptEuint(FhevmType.euint128, r.skShare, addr, who);
        expect(s).to.eq(S);
        // The recipient recovers sk with s' alone; a is never an input to decryption
        expect(s ^ S_PRIME).to.eq(SK);
      }

      // Never acknowledged
      await decryptsAs(claimer);
      // Two wrong guesses resolved, third pending: attempts exhausted, cooldown running, decryption pending
      await (await (await acknowledge(i, 1n)).tx).wait();
      await (await (await acknowledge(i, 2n)).tx).wait();
      const g = await encGuess(3n, claimer);
      await (await c.connect(claimer).acknowledgeReceipt(sender.address, i, g.handle, g.proof)).wait();
      const st = await c.getDeliveryStatus(sender.address, i);
      expect(st.pending).to.eq(true);
      expect(st.attempts).to.eq(3);
      await decryptsAs(claimer);

      // The KMS never answers: after the deadline the claim is reset anyway and re-claimed
      await ethers.provider.send("evm_increaseTime", [DELIVERY_DEADLINE + 1]);
      await ethers.provider.send("evm_mine", []);
      await (await c.connect(other).resetClaim(sender.address, i)).wait();
      await (await c.connect(recipient).claim(sender.address, i)).wait();
      await decryptsAs(recipient);
    });
  });

  // ---------------- SemiPassive: signed receipts ----------------

  describe("SemiPassive signed receipts", function () {
    async function semiPassiveRewarded(psi: bigint = PSI) {
      const { index } = await addRewardedMessage();
      await (await setMode(index, SEMI_PASSIVE, psi)).wait();
      return index;
    }

    /** The claimer obtains psi: release (anyone), then user-decrypt. */
    async function claimerPsi(index: number, who: HardhatEthersSigner = claimer) {
      await (await c.connect(other).releaseReceiptSalt(sender.address, index)).wait();
      const [, salt] = await c.getReceiptCommitment(sender.address, index);
      return fhevm.userDecryptEuint(FhevmType.euint128, salt, addr, who);
    }

    it("a valid EIP-712 receipt proves delivery and pays the claimer", async function () {
      const i = await semiPassiveRewarded();
      await killAndClaim(i);
      const psi = await claimerPsi(i);
      expect(psi).to.eq(PSI);

      const sig = await signReceipt(RECIPIENT_WALLET, i, claimer.address);
      // The on-chain digest matches the standard EIP-712 encoding
      const { chainId } = await ethers.provider.getNetwork();
      const digest = ethers.TypedDataEncoder.hash(
        { name: "Farewell", version: "1", chainId, verifyingContract: addr },
        {
          Receipt: [
            { name: "owner", type: "address" },
            { name: "messageIndex", type: "uint256" },
            { name: "commitment", type: "bytes32" },
            { name: "claimer", type: "address" },
          ],
        },
        { owner: sender.address, messageIndex: i, commitment: thetaOf(PSI, RECIPIENT_KEY), claimer: claimer.address },
      );
      expect(await c.receiptDigest(sender.address, i, claimer.address)).to.eq(digest);

      await expect(c.connect(claimer).claimReward(sender.address, i)).to.be.revertedWithCustomError(
        c,
        "NotAllRecipientsProven",
      );
      await expect(
        c.connect(other).proveSignedReceipt(sender.address, i, RECIPIENT_KEY, psi, sig),
      ).to.be.revertedWithCustomError(c, "NotClaimant");
      await expect(c.connect(claimer).proveSignedReceipt(sender.address, i, RECIPIENT_KEY, psi, sig))
        .to.emit(c, "ReceiptProven")
        .withArgs(sender.address, i, claimer.address, RECIPIENT_KEY);
      expect((await c.getDeliveryStatus(sender.address, i)).delivered).to.eq(true);
      await expect(
        c.connect(claimer).proveSignedReceipt(sender.address, i, RECIPIENT_KEY, psi, sig),
      ).to.be.revertedWithCustomError(c, "AlreadyProven");

      // Reset is refused once delivered
      await ethers.provider.send("evm_increaseTime", [DELIVERY_DEADLINE + 1]);
      await ethers.provider.send("evm_mine", []);
      await expect(c.connect(other).resetClaim(sender.address, i)).to.be.revertedWithCustomError(
        c,
        "DeliveryAlreadyProven",
      );

      const before = await ethers.provider.getBalance(claimer.address);
      const r = await (await c.connect(claimer).claimReward(sender.address, i)).wait();
      const after = await ethers.provider.getBalance(claimer.address);
      expect(after + r!.gasUsed * r!.gasPrice - before).to.eq(REWARD);
    });

    it("accepts a receipt signed from a wallet (eth_signTypedData_v4)", async function () {
      const idx = await addPlainMessage();
      await (await setMode(idx, SEMI_PASSIVE, PSI, recipient.address)).wait();
      await killAndClaim(idx);
      const commitment = (await c.getReceiptCommitment(sender.address, idx))[0];
      const { chainId } = await ethers.provider.getNetwork();
      const sig = await recipient.signTypedData(
        { name: "Farewell", version: "1", chainId, verifyingContract: addr },
        {
          Receipt: [
            { name: "owner", type: "address" },
            { name: "messageIndex", type: "uint256" },
            { name: "commitment", type: "bytes32" },
            { name: "claimer", type: "address" },
          ],
        },
        { owner: sender.address, messageIndex: idx, commitment, claimer: claimer.address },
      );
      await expect(c.connect(claimer).proveSignedReceipt(sender.address, idx, recipient.address, PSI, sig)).to.emit(
        c,
        "ReceiptProven",
      );
    });

    it("rejects a wrong signer, a wrong psi, a malformed or malleated signature", async function () {
      const i = await semiPassiveRewarded();
      await killAndClaim(i);
      const intruder = ethers.Wallet.createRandom();

      // Signed by someone else, claimed as the committed recipient
      let sig = await signReceipt(intruder, i, claimer.address);
      await expect(
        c.connect(claimer).proveSignedReceipt(sender.address, i, RECIPIENT_KEY, PSI, sig),
      ).to.be.revertedWithCustomError(c, "InvalidReceipt");
      // Signed by someone else, claimed as that someone: theta does not match
      await expect(
        c.connect(claimer).proveSignedReceipt(sender.address, i, intruder.address, PSI, sig),
      ).to.be.revertedWithCustomError(c, "InvalidReceipt");

      sig = await signReceipt(RECIPIENT_WALLET, i, claimer.address);
      await expect(
        c.connect(claimer).proveSignedReceipt(sender.address, i, RECIPIENT_KEY, PSI + 1n, sig),
      ).to.be.revertedWithCustomError(c, "InvalidReceipt");
      await expect(
        c.connect(claimer).proveSignedReceipt(sender.address, i, RECIPIENT_KEY, PSI, sig.slice(0, -2)),
      ).to.be.revertedWithCustomError(c, "InvalidReceipt");

      // High-s twin of a valid signature (EIP-2)
      const parsed = ethers.Signature.from(sig);
      const N = 0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141n;
      const highS = ethers.toBeHex(N - BigInt(parsed.s), 32);
      const twin = ethers.concat([parsed.r, highS, ethers.toBeHex(parsed.v === 27 ? 28 : 27, 1)]);
      await expect(
        c.connect(claimer).proveSignedReceipt(sender.address, i, RECIPIENT_KEY, PSI, twin),
      ).to.be.revertedWithCustomError(c, "InvalidReceipt");

      await (await c.connect(claimer).proveSignedReceipt(sender.address, i, RECIPIENT_KEY, PSI, sig)).wait();
    });

    it("rejects a receipt replayed by another claimer or on another message", async function () {
      // Two messages with the same psi and recipient key, hence the same theta
      const i = await semiPassiveRewarded();
      const j = await semiPassiveRewarded();
      expect((await c.getReceiptCommitment(sender.address, i))[0]).to.eq(
        (await c.getReceiptCommitment(sender.address, j))[0],
      );
      await killAndClaim(i);
      await (await c.connect(claimer).claim(sender.address, j)).wait();

      const sigI = await signReceipt(RECIPIENT_WALLET, i, claimer.address);
      // Another message, same claimer
      await expect(
        c.connect(claimer).proveSignedReceipt(sender.address, j, RECIPIENT_KEY, PSI, sigI),
      ).to.be.revertedWithCustomError(c, "InvalidReceipt");

      // Another claimer after a reset
      await ethers.provider.send("evm_increaseTime", [DELIVERY_DEADLINE + 1]);
      await ethers.provider.send("evm_mine", []);
      await (await c.connect(other).resetClaim(sender.address, i)).wait();
      await (await c.connect(other).claim(sender.address, i)).wait();
      await expect(
        c.connect(other).proveSignedReceipt(sender.address, i, RECIPIENT_KEY, PSI, sigI),
      ).to.be.revertedWithCustomError(c, "InvalidReceipt");
      // The former claimer is no longer the claimer of record
      await expect(
        c.connect(claimer).proveSignedReceipt(sender.address, i, RECIPIENT_KEY, PSI, sigI),
      ).to.be.revertedWithCustomError(c, "NotClaimant");

      // A receipt issued to the new claimer works, and psi is released to the new claimer
      expect(await claimerPsi(i, other)).to.eq(PSI);
      const sigOther = await signReceipt(RECIPIENT_WALLET, i, other.address);
      await expect(c.connect(other).proveSignedReceipt(sender.address, i, RECIPIENT_KEY, PSI, sigOther)).to.emit(
        c,
        "ReceiptProven",
      );
      await (await c.connect(other).claimReward(sender.address, i)).wait();
    });

    it("psi is released only after the claim, to the claimer of record", async function () {
      const i = await semiPassiveRewarded();
      await expect(c.connect(other).releaseReceiptSalt(sender.address, i)).to.be.revertedWithCustomError(
        c,
        "MessageNotClaimed",
      );
      const p = await addPlainMessage();
      await killAndClaim(i);
      await (await c.connect(claimer).claim(sender.address, p)).wait();
      await expect(c.connect(other).releaseReceiptSalt(sender.address, p)).to.be.revertedWithCustomError(
        c,
        "WrongDeliveryMode",
      );
      expect(await claimerPsi(i)).to.eq(PSI);
    });

    it("decryption does not depend on the receipt", async function () {
      const i = await semiPassiveRewarded();
      await killAndClaim(i);
      const { skShare } = await c.connect(claimer).retrieve(sender.address, i);
      expect(await fhevm.userDecryptEuint(FhevmType.euint128, skShare, addr, claimer)).to.eq(S);
    });
  });
});
