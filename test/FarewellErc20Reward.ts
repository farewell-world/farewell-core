import { Farewell, Farewell__factory, FarewellExtension, FarewellExtension__factory } from "../types";
import { HardhatEthersSigner } from "@nomicfoundation/hardhat-ethers/signers";
import { expect } from "chai";
import { ContractRunner, Interface } from "ethers";
import { ethers, fhevm } from "hardhat";
import { buildDeliveryPackage, deliveryCommitmentHex } from "./helpers/deliveryPackage";
import { deriveAck } from "./helpers/ack";

// ERC-20 message rewards end to end, for a Tether-like token (transfer/transferFrom/approve return nothing,
// so only SafeERC20 handles it) and a standard USDC-like token. Both have 6 decimals, as on Sepolia.

// connect() is overridden so that contract.connect(signer) keeps the extension methods
// (typechain's Farewell.connect returns plain Farewell).
type FarewellFull = Omit<Farewell, "connect"> &
  Omit<FarewellExtension, "connect"> & {
    connect(runner?: ContractRunner | null): FarewellFull;
  };

const ACTIVE = 2;
const ERC20_TYPE = 2; // RewardType.Erc20
const ADD_MSG_REWARD_SEL =
  "addMessageWithReward(bytes32[],bytes32,bytes32,bytes,bytes,string,string,bytes32[],bytes32,address,uint256)";
const CONF_SEL =
  "addMessageWithConfidentialReward(bytes32[],bytes32,bytes32,bytes,bytes,string,string,bytes32[],bytes32,address,bytes32,bytes)";
const EDIT_MSG_SEL = "editMessage(uint256,bytes32[],bytes32,bytes32,bytes,bytes,string,string,bytes32[],bytes32,bytes)";

const CHECK_IN = 86400;
const GRACE = 86400;
const DELIVERY_DEADLINE = 72 * 3600;
const S = 0x0123456789abcdef0011223344556677n;
const S_PRIME = 0xfedcba98765432100f1e2d3c4b5a6978n;
const ACK = deriveAck(S ^ S_PRIME);
const EMAIL = "recipient@example.com";
const PAYLOAD = ethers.toUtf8Bytes("ciphertext-placeholder");
const RECIPIENT_HASH = ethers.keccak256(ethers.toUtf8Bytes(EMAIL));

const MINTED = 1_000_000_000n; // 1000 tokens (6 decimals)
const REWARD = 250_000_000n; // 250 tokens

function emailWords(email: string): bigint[] {
  const padded = new Uint8Array(224);
  padded.set(ethers.toUtf8Bytes(email), 0);
  const words: bigint[] = [];
  for (let i = 0; i < padded.length; i += 32) words.push(BigInt(ethers.hexlify(padded.subarray(i, i + 32))));
  return words;
}

const TOKENS = [
  { label: "USDT-like (no return values)", symbol: "USDT", factory: "MockUSDT", args: ["Tether USD (Mock)", "USDT"] },
  { label: "USDC-like (standard ERC-20)", symbol: "USDC", factory: "MockERC20", args: ["USD Coin (Mock)", "USDC", 6] },
];

for (const T of TOKENS) {
  describe(`ERC-20 rewards: ${T.label}`, function () {
    let owner: HardhatEthersSigner;
    let sender: HardhatEthersSigner;
    let claimer: HardhatEthersSigner;
    let other: HardhatEthersSigner;
    let c: FarewellFull;
    let addr: string;
    // eslint-disable-next-line @typescript-eslint/no-explicit-any
    let token: any;
    let tAddr: string;

    before(async function () {
      [owner, sender, claimer, other] = await ethers.getSigners();
    });

    beforeEach(async function () {
      const ext = await (await ethers.getContractFactory("FarewellExtension")).deploy(owner.address);
      const core = await (await ethers.getContractFactory("Farewell")).deploy(owner.address, await ext.getAddress());
      addr = await core.getAddress();
      const abi = [
        ...Farewell__factory.abi,
        ...FarewellExtension__factory.abi.filter(
          (e) =>
            e.type !== "constructor" &&
            !Farewell__factory.abi.some((x) => "name" in x && "name" in e && x.name === e.name),
        ),
      ];
      c = new ethers.Contract(addr, abi, owner) as unknown as FarewellFull;

      token = await (await ethers.getContractFactory(T.factory)).deploy(...T.args);
      tAddr = await token.getAddress();
      expect(await token.decimals()).to.eq(6n);
      expect(await token.symbol()).to.eq(T.symbol);
      await (await c.connect(owner).setAllowedRewardToken(tAddr, true)).wait();
      await (await token.mint(sender.address, MINTED)).wait();
      await (await c.connect(sender)["register(uint64,uint64)"](CHECK_IN, GRACE)).wait();
    });

    // ---------------- helpers ----------------

    async function encMessage() {
      const enc = fhevm.createEncryptedInput(addr, sender.address);
      for (const w of emailWords(EMAIL)) enc.add256(w);
      enc.add128(S);
      enc.add32(ethers.toUtf8Bytes(EMAIL).length);
      const e = await enc.encrypt();
      return { limbs: e.handles.slice(0, 7), sk: e.handles[7], len: e.handles[8], proof: e.inputProof };
    }

    async function rewardArgs(amount: bigint, rewardToken: string = tAddr) {
      const e = await encMessage();
      const index = Number(await c.messageCount(sender.address));
      const commitment = deliveryCommitmentHex(
        buildDeliveryPackage({ sender: sender.address, index, s: S, ciphertext: PAYLOAD }),
      );
      return {
        index,
        args: [
          e.limbs as Uint8Array[],
          e.len,
          e.sk,
          PAYLOAD,
          e.proof,
          "",
          "AES-128-GCM",
          [RECIPIENT_HASH] as string[],
          commitment,
          rewardToken,
          amount,
        ] as const,
      };
    }

    async function addWithReward(amount: bigint = REWARD): Promise<number> {
      await (await token.connect(sender).approve(addr, amount)).wait();
      const { index, args } = await rewardArgs(amount);
      await (await c.connect(sender).getFunction(ADD_MSG_REWARD_SEL)(...args)).wait();
      return index;
    }

    async function encSecret(v: bigint) {
      const enc = fhevm.createEncryptedInput(addr, sender.address);
      enc.add128(v);
      const e = await enc.encrypt();
      return { handle: e.handles[0], proof: e.inputProof };
    }

    async function setActive(index: number) {
      const sec = await encSecret(ACK);
      await (await c.connect(sender).setDeliveryMode(index, ACTIVE, ethers.ZeroHash, sec.handle, sec.proof)).wait();
    }

    async function die() {
      await ethers.provider.send("evm_increaseTime", [CHECK_IN + GRACE + 1]);
      await ethers.provider.send("evm_mine", []);
      await (await c.connect(claimer).markDeceased(sender.address)).wait();
    }

    /** The claimer of record submits the matching acknowledgement and anyone resolves it. */
    async function acknowledge(index: number) {
      const enc = fhevm.createEncryptedInput(addr, claimer.address);
      enc.add128(ACK);
      const g = await enc.encrypt();
      await (await c.connect(claimer).acknowledgeReceipt(sender.address, index, g.handles[0], g.inputProof)).wait();
      const st = await c.getDeliveryStatus(sender.address, index);
      const dec = await fhevm.publicDecrypt([st.pendingHandle]);
      await (await c.connect(other).resolveAcknowledgement(sender.address, index, true, dec.decryptionProof)).wait();
    }

    /** Active mode, death, claim and a matching acknowledgement: the reward becomes payable. */
    async function deliver(index: number) {
      await setActive(index);
      await die();
      await (await c.connect(claimer).claim(sender.address, index)).wait();
      await acknowledge(index);
    }

    // ---------------- adding ----------------

    describe("adding a message with an ERC-20 reward", function () {
      it("pulls the allowance and locks the reward in the core", async function () {
        const i = await addWithReward();
        const info = await c.getMessageRewardInfo(sender.address, i);
        expect(info.rewardType).to.eq(ERC20_TYPE);
        expect(info.rewardToken).to.eq(tAddr);
        expect(info.reward).to.eq(REWARD);
        expect(await token.balanceOf(addr)).to.eq(REWARD);
        expect(await token.balanceOf(sender.address)).to.eq(MINTED - REWARD);
        expect(await token.allowance(sender.address, addr)).to.eq(0n);
      });

      it("reverts without an allowance", async function () {
        const { args } = await rewardArgs(REWARD);
        await expect(c.connect(sender).getFunction(ADD_MSG_REWARD_SEL)(...args)).to.be.reverted;
        expect(await token.balanceOf(addr)).to.eq(0n);
      });

      it("reverts when the balance is insufficient", async function () {
        await (await token.connect(sender).approve(addr, MINTED + 1n)).wait();
        const { args } = await rewardArgs(MINTED + 1n);
        await expect(c.connect(sender).getFunction(ADD_MSG_REWARD_SEL)(...args)).to.be.reverted;
        expect(await token.balanceOf(sender.address)).to.eq(MINTED);
      });

      it("rejects a zero amount and a token that is not whitelisted", async function () {
        await (await token.connect(sender).approve(addr, REWARD)).wait();
        const zero = await rewardArgs(0n);
        await expect(c.connect(sender).getFunction(ADD_MSG_REWARD_SEL)(...zero.args)).to.be.revertedWithCustomError(
          c,
          "MustIncludeReward",
        );
        await (await c.connect(owner).setAllowedRewardToken(tAddr, false)).wait();
        const { args } = await rewardArgs(REWARD);
        await expect(c.connect(sender).getFunction(ADD_MSG_REWARD_SEL)(...args)).to.be.revertedWithCustomError(
          c,
          "TokenNotAllowed",
        );
      });

      it("works through addMessageWithDelivery (one transaction)", async function () {
        await (await token.connect(sender).approve(addr, REWARD)).wait();
        const { index, args } = await rewardArgs(REWARD);
        const inner = (c.interface as Interface).encodeFunctionData(ADD_MSG_REWARD_SEL, args);
        const sec = await encSecret(ACK);
        await expect(c.connect(sender).addMessageWithDelivery(inner, ACTIVE, ethers.ZeroHash, sec.handle, sec.proof))
          .to.emit(c, "DeliveryModeSet")
          .withArgs(sender.address, index, ACTIVE);
        expect(await token.balanceOf(addr)).to.eq(REWARD);
        await die();
        await (await c.connect(claimer).claim(sender.address, index)).wait();
        await acknowledge(index);
        await (await c.connect(claimer).claimReward(sender.address, index)).wait();
        expect(await token.balanceOf(claimer.address)).to.eq(REWARD);
      });
    });

    // ---------------- refunds ----------------

    describe("refunds", function () {
      it("revoking refunds the reward to the sender", async function () {
        const i = await addWithReward();
        await expect(c.connect(sender).revokeMessage(i)).to.emit(c, "MessageRevoked");
        expect(await token.balanceOf(sender.address)).to.eq(MINTED);
        expect(await token.balanceOf(addr)).to.eq(0n);
        expect((await c.getMessageRewardInfo(sender.address, i)).reward).to.eq(0n);
      });

      it("editing refunds the reward and drops it", async function () {
        const i = await addWithReward();
        const e = await encMessage();
        await (
          await c.connect(sender).getFunction(EDIT_MSG_SEL)(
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
          )
        ).wait();
        expect(await token.balanceOf(sender.address)).to.eq(MINTED);
        expect(await token.balanceOf(addr)).to.eq(0n);
        expect((await c.getMessageRewardInfo(sender.address, i)).rewardType).to.eq(0);
      });

      it("refunds only the revoked message when several are funded", async function () {
        const a = await addWithReward(REWARD);
        await addWithReward(REWARD / 5n);
        await (await c.connect(sender).revokeMessage(a)).wait();
        expect(await token.balanceOf(addr)).to.eq(REWARD / 5n);
        expect(await token.balanceOf(sender.address)).to.eq(MINTED - REWARD / 5n);
      });
    });

    // ---------------- payout ----------------

    describe("payout", function () {
      it("nothing is payable before delivery is proven, nor to someone other than the claimer", async function () {
        const i = await addWithReward();
        await setActive(i);
        await die();
        await expect(c.connect(claimer).claimReward(sender.address, i)).to.be.revertedWithCustomError(
          c,
          "MessageNotClaimed",
        );
        await (await c.connect(claimer).claim(sender.address, i)).wait();
        await expect(c.connect(claimer).claimReward(sender.address, i)).to.be.revertedWithCustomError(
          c,
          "NotAllRecipientsProven",
        );
        await acknowledge(i);
        await expect(c.connect(other).claimReward(sender.address, i)).to.be.revertedWithCustomError(c, "NotClaimant");
        expect(await token.balanceOf(addr)).to.eq(REWARD);
      });

      it("claimReward pays the claimer once delivery is proven, and only once", async function () {
        const i = await addWithReward();
        await deliver(i);
        await expect(c.connect(claimer).claimReward(sender.address, i))
          .to.emit(c, "TokenRewardClaimed")
          .withArgs(sender.address, i, claimer.address, tAddr, REWARD);
        expect(await token.balanceOf(claimer.address)).to.eq(REWARD);
        expect(await token.balanceOf(addr)).to.eq(0n);
        await expect(c.connect(claimer).claimReward(sender.address, i)).to.be.revertedWithCustomError(
          c,
          "AlreadyRewardClaimed",
        );
        await expect(c.connect(claimer).claimRewardUnshielded(sender.address, i)).to.be.revertedWithCustomError(
          c,
          "InvalidRewardType",
        );
        expect(await token.balanceOf(claimer.address)).to.eq(REWARD);
      });

      it("after five expired claims the reward is still locked and goes to the claimer who proves delivery", async function () {
        // The contract has no refund address and no cap on rewarded resets: a deceased sender cannot revoke,
        // so the reward stays on offer until some claimer proves delivery.
        const i = await addWithReward();
        await setActive(i);
        await die();
        for (let k = 0; k < 5; k++) {
          await (await c.connect(claimer).claim(sender.address, i)).wait();
          await ethers.provider.send("evm_increaseTime", [DELIVERY_DEADLINE + 1]);
          await ethers.provider.send("evm_mine", []);
          await expect(c.connect(other).resetClaim(sender.address, i)).to.emit(c, "ClaimReset");
        }
        await expect(c.connect(sender).revokeMessage(i)).to.be.revertedWithCustomError(c, "UserDeceased");
        expect(await token.balanceOf(addr)).to.eq(REWARD);
        await (await c.connect(claimer).claim(sender.address, i)).wait();
        await acknowledge(i);
        await (await c.connect(claimer).claimReward(sender.address, i)).wait();
        expect(await token.balanceOf(claimer.address)).to.eq(REWARD);
        expect(await token.balanceOf(sender.address)).to.eq(MINTED - REWARD);
      });
    });
  });
}

// ---------------- reward kind mix-ups ----------------

describe("Reward kind mix-ups (single whitelist for ERC-20 and ERC-7984 tokens)", function () {
  let owner: HardhatEthersSigner;
  let sender: HardhatEthersSigner;
  let c: FarewellFull;
  let addr: string;
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  let usdc: any;
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  let cusdc: any;

  before(async function () {
    [owner, sender] = await ethers.getSigners();
  });

  beforeEach(async function () {
    const ext = await (await ethers.getContractFactory("FarewellExtension")).deploy(owner.address);
    const core = await (await ethers.getContractFactory("Farewell")).deploy(owner.address, await ext.getAddress());
    addr = await core.getAddress();
    const abi = [
      ...Farewell__factory.abi,
      ...FarewellExtension__factory.abi.filter(
        (e) =>
          e.type !== "constructor" &&
          !Farewell__factory.abi.some((x) => "name" in x && "name" in e && x.name === e.name),
      ),
    ];
    c = new ethers.Contract(addr, abi, owner) as unknown as FarewellFull;
    usdc = await (await ethers.getContractFactory("MockERC20")).deploy("USD Coin (Mock)", "USDC", 6);
    cusdc = await (
      await ethers.getContractFactory("MockConfidentialToken")
    ).deploy(await usdc.getAddress(), "Confidential USDC (Mock)", "cUSDC");
    await (await c.connect(owner).setAllowedRewardToken(await usdc.getAddress(), true)).wait();
    await (await c.connect(owner).setAllowedRewardToken(await cusdc.getAddress(), true)).wait();
    await (await usdc.mint(sender.address, MINTED)).wait();
    await (await usdc.connect(sender).approve(await cusdc.getAddress(), MINTED / 2n)).wait();
    await (await cusdc.connect(sender).wrap(sender.address, MINTED / 2n)).wait();
    await (await c.connect(sender)["register(uint64,uint64)"](CHECK_IN, GRACE)).wait();
  });

  async function encMessage() {
    const enc = fhevm.createEncryptedInput(addr, sender.address);
    for (const w of emailWords(EMAIL)) enc.add256(w);
    enc.add128(S);
    enc.add32(ethers.toUtf8Bytes(EMAIL).length);
    const e = await enc.encrypt();
    return { limbs: e.handles.slice(0, 7), sk: e.handles[7], len: e.handles[8], proof: e.inputProof };
  }

  it("a whitelisted ERC-7984 token used as an ERC-20 reward reverts (it has no transferFrom)", async function () {
    const e = await encMessage();
    await expect(
      c.connect(sender).getFunction(ADD_MSG_REWARD_SEL)(
        e.limbs,
        e.len,
        e.sk,
        PAYLOAD,
        e.proof,
        "",
        "AES-128-GCM",
        [RECIPIENT_HASH],
        ethers.ZeroHash,
        await cusdc.getAddress(),
        REWARD,
      ),
    ).to.be.reverted;
    expect(await c.messageCount(sender.address)).to.eq(0n);
  });

  it("a whitelisted ERC-20 used as a confidential reward reverts (it has no confidentialTransferFrom)", async function () {
    const e = await encMessage();
    const enc = fhevm.createEncryptedInput(addr, sender.address);
    enc.add64(REWARD);
    const a = await enc.encrypt();
    await (await usdc.connect(sender).approve(addr, REWARD)).wait();
    await expect(
      c.connect(sender).getFunction(CONF_SEL)(
        e.limbs,
        e.len,
        e.sk,
        PAYLOAD,
        e.proof,
        "",
        "AES-128-GCM",
        [RECIPIENT_HASH],
        ethers.ZeroHash,
        await usdc.getAddress(),
        a.handles[0],
        a.inputProof,
      ),
    ).to.be.reverted;
    expect(await c.messageCount(sender.address)).to.eq(0n);
    expect(await usdc.balanceOf(addr)).to.eq(0n);
  });
});
