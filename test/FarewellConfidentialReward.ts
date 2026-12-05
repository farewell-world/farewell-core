import { FhevmType } from "@fhevm/hardhat-plugin";
import { Farewell, Farewell__factory, FarewellExtension, FarewellExtension__factory } from "../types";
import { HardhatEthersSigner } from "@nomicfoundation/hardhat-ethers/signers";
import { expect } from "chai";
import { ContractRunner, Interface } from "ethers";
import { ethers, fhevm } from "hardhat";
import { buildDeliveryPackage, deliveryCommitmentHex } from "./helpers/deliveryPackage";
import { deriveAck } from "./helpers/ack";

// Confidential (ERC-7984) message rewards, against OpenZeppelin's ERC7984ERC20Wrapper reference
// implementation (the contract behind Zama's cUSDT/cUSDC mocks on Sepolia).

// connect() is overridden so that contract.connect(signer) keeps the extension methods
// (typechain's Farewell.connect returns plain Farewell).
type FarewellFull = Omit<Farewell, "connect"> &
  Omit<FarewellExtension, "connect"> & {
    connect(runner?: ContractRunner | null): FarewellFull;
  };

const ACTIVE = 2;
const CONF_SEL =
  "addMessageWithConfidentialReward(bytes32[],bytes32,bytes32,bytes,bytes,string,string,bytes32[],bytes32,address,bytes32,bytes)";
const ADD_MSG_REWARD_SEL =
  "addMessageWithReward(bytes32[],bytes32,bytes32,bytes,bytes,string,string,bytes32[],bytes32,address,uint256)";
const EDIT_MSG_SEL = "editMessage(uint256,bytes32[],bytes32,bytes32,bytes,bytes,string,string,bytes32[],bytes32,bytes)";

const CHECK_IN = 86400;
const GRACE = 86400;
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

const WRAPPERS = [
  { symbol: "cUSDT", name: "Confidential USDT (Mock)", underlyingSymbol: "USDT", underlyingName: "Tether USD (Mock)" },
  { symbol: "cUSDC", name: "Confidential USDC (Mock)", underlyingSymbol: "USDC", underlyingName: "USD Coin (Mock)" },
];

for (const W of WRAPPERS) {
  describe(`Confidential (ERC-7984) rewards: ${W.symbol}`, function () {
    let owner: HardhatEthersSigner;
    let sender: HardhatEthersSigner;
    let claimer: HardhatEthersSigner;
    let other: HardhatEthersSigner;
    let c: FarewellFull;
    let addr: string;
    // eslint-disable-next-line @typescript-eslint/no-explicit-any
    let underlying: any; // underlying MockERC20
    // eslint-disable-next-line @typescript-eslint/no-explicit-any
    let ctoken: any; // ERC7984ERC20Wrapper
    let cAddr: string;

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

      underlying = await (await ethers.getContractFactory("MockERC20")).deploy(W.underlyingName, W.underlyingSymbol, 6);
      ctoken = await (
        await ethers.getContractFactory("MockConfidentialToken")
      ).deploy(await underlying.getAddress(), W.name, W.symbol);
      cAddr = await ctoken.getAddress();
      await (await c.connect(owner).setAllowedRewardToken(cAddr, true)).wait();

      // Shield: mint the underlying, approve the wrapper, wrap
      await (await underlying.mint(sender.address, MINTED)).wait();
      await (await underlying.connect(sender).approve(cAddr, MINTED)).wait();
      await (await ctoken.connect(sender).wrap(sender.address, MINTED)).wait();

      await (await c.connect(sender)["register(uint64,uint64)"](CHECK_IN, GRACE)).wait();
    });

    // ---------------- helpers ----------------

    async function setOperator(who: HardhatEthersSigner = sender) {
      const until = (await ethers.provider.getBlock("latest"))!.timestamp + 3600;
      await (await ctoken.connect(who).setOperator(addr, until)).wait();
    }

    async function cBalance(who: HardhatEthersSigner): Promise<bigint> {
      const h = await ctoken.confidentialBalanceOf(who.address);
      if (h === ethers.ZeroHash) return 0n;
      return fhevm.userDecryptEuint(FhevmType.euint64, h, cAddr, who);
    }

    async function encMessage() {
      const enc = fhevm.createEncryptedInput(addr, sender.address);
      for (const w of emailWords(EMAIL)) enc.add256(w);
      enc.add128(S);
      enc.add32(ethers.toUtf8Bytes(EMAIL).length);
      const e = await enc.encrypt();
      return { limbs: e.handles.slice(0, 7), sk: e.handles[7], len: e.handles[8], proof: e.inputProof };
    }

    /** The reward amount is a separate input, bound to (core, sender). */
    async function encAmount(amount: bigint) {
      const enc = fhevm.createEncryptedInput(addr, sender.address);
      enc.add64(amount);
      const e = await enc.encrypt();
      return { handle: e.handles[0], proof: e.inputProof };
    }

    async function confidentialArgs(amount: bigint, token: string = cAddr) {
      const e = await encMessage();
      const a = await encAmount(amount);
      const index = Number(await c.messageCount(sender.address));
      const commitment = deliveryCommitmentHex(
        buildDeliveryPackage({ sender: sender.address, index, s: S, ciphertext: PAYLOAD }),
      );
      return {
        index,
        args: [
          e.limbs,
          e.len,
          e.sk,
          PAYLOAD,
          e.proof,
          "",
          "AES-128-GCM",
          [RECIPIENT_HASH],
          commitment,
          token,
          a.handle,
          a.proof,
        ] as const,
      };
    }

    async function addConfidential(amount: bigint): Promise<number> {
      const { index, args } = await confidentialArgs(amount);
      await (await c.connect(sender).getFunction(CONF_SEL)(...args)).wait();
      return index;
    }

    async function lockedReward(index: number, who: HardhatEthersSigner = sender): Promise<bigint> {
      const h = await c.getEncryptedReward(sender.address, index);
      return fhevm.userDecryptEuint(FhevmType.euint64, h, addr, who);
    }

    async function encSecret(v: bigint) {
      const enc = fhevm.createEncryptedInput(addr, sender.address);
      enc.add128(v);
      const e = await enc.encrypt();
      return { handle: e.handles[0], proof: e.inputProof };
    }

    /** Active mode, death, claim and a matching acknowledgement: the reward becomes payable. */
    async function deliver(index: number) {
      const sec = await encSecret(ACK);
      await (await c.connect(sender).setDeliveryMode(index, ACTIVE, ethers.ZeroHash, sec.handle, sec.proof)).wait();
      await ethers.provider.send("evm_increaseTime", [CHECK_IN + GRACE + 1]);
      await ethers.provider.send("evm_mine", []);
      await (await c.connect(claimer).markDeceased(sender.address)).wait();
      await (await c.connect(claimer).claim(sender.address, index)).wait();
      const enc = fhevm.createEncryptedInput(addr, claimer.address);
      enc.add128(ACK);
      const g = await enc.encrypt();
      await (await c.connect(claimer).acknowledgeReceipt(sender.address, index, g.handles[0], g.inputProof)).wait();
      const st = await c.getDeliveryStatus(sender.address, index);
      const dec = await fhevm.publicDecrypt([st.pendingHandle]);
      await (await c.connect(other).resolveAcknowledgement(sender.address, index, true, dec.decryptionProof)).wait();
    }

    // ---------------- adding ----------------

    describe("adding a message with a confidential reward", function () {
      it("pulls the reward from the sender (operator set) and locks the transferred amount", async function () {
        await setOperator();
        const i = await addConfidential(REWARD);
        const info = await c.getMessageRewardInfo(sender.address, i);
        expect(info.rewardType).to.eq(3); // ConfidentialErc20
        expect(info.rewardToken).to.eq(cAddr);
        expect(info.reward).to.eq(0);
        expect(await lockedReward(i)).to.eq(REWARD);
        expect(await cBalance(sender)).to.eq(MINTED - REWARD);
      });

      it("reverts when the core is not an operator of the sender (ERC7984UnauthorizedSpender)", async function () {
        const { args } = await confidentialArgs(REWARD);
        await expect(c.connect(sender).getFunction(CONF_SEL)(...args)).to.be.revertedWithCustomError(
          ctoken,
          "ERC7984UnauthorizedSpender",
        );
      });

      it("reverts once the operator approval has expired", async function () {
        await setOperator();
        await ethers.provider.send("evm_increaseTime", [3601]);
        await ethers.provider.send("evm_mine", []);
        const { args } = await confidentialArgs(REWARD);
        await expect(c.connect(sender).getFunction(CONF_SEL)(...args)).to.be.revertedWithCustomError(
          ctoken,
          "ERC7984UnauthorizedSpender",
        );
      });

      it("locks zero (no revert) when the balance is insufficient", async function () {
        await setOperator();
        const i = await addConfidential(MINTED + 1n);
        expect(await lockedReward(i)).to.eq(0n);
        expect(await cBalance(sender)).to.eq(MINTED);
      });

      it("rejects a token that is not whitelisted", async function () {
        await (await c.connect(owner).setAllowedRewardToken(cAddr, false)).wait();
        await setOperator();
        const { args } = await confidentialArgs(REWARD);
        await expect(c.connect(sender).getFunction(CONF_SEL)(...args)).to.be.revertedWithCustomError(
          c,
          "TokenNotAllowed",
        );
      });

      it("works through addMessageWithDelivery (one transaction)", async function () {
        await setOperator();
        const { index, args } = await confidentialArgs(REWARD);
        const inner = (c.interface as Interface).encodeFunctionData(CONF_SEL, args);
        const sec = await encSecret(ACK);
        await expect(c.connect(sender).addMessageWithDelivery(inner, ACTIVE, ethers.ZeroHash, sec.handle, sec.proof))
          .to.emit(c, "DeliveryModeSet")
          .withArgs(sender.address, index, ACTIVE);
        expect(await lockedReward(index)).to.eq(REWARD);
        expect(await cBalance(sender)).to.eq(MINTED - REWARD);
      });
    });

    // ---------------- refunds ----------------

    describe("refunds", function () {
      it("revoking refunds the locked amount to the sender", async function () {
        await setOperator();
        const i = await addConfidential(REWARD);
        await (await c.connect(sender).revokeMessage(i)).wait();
        expect(await cBalance(sender)).to.eq(MINTED);
        expect(await c.getEncryptedReward(sender.address, i)).to.eq(ethers.ZeroHash);
      });

      it("editing refunds the locked amount and drops the reward", async function () {
        await setOperator();
        const i = await addConfidential(REWARD);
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
        expect(await cBalance(sender)).to.eq(MINTED);
        expect((await c.getMessageRewardInfo(sender.address, i)).rewardType).to.eq(0);
      });

      it("an insufficient-balance message refunds zero", async function () {
        await setOperator();
        const i = await addConfidential(MINTED + 1n);
        await (await c.connect(sender).revokeMessage(i)).wait();
        expect(await cBalance(sender)).to.eq(MINTED);
      });
    });

    // ---------------- payout ----------------

    describe("payout", function () {
      it("the claimer can decrypt the reward on offer after claim()", async function () {
        await setOperator();
        const i = await addConfidential(REWARD);
        await ethers.provider.send("evm_increaseTime", [CHECK_IN + GRACE + 1]);
        await ethers.provider.send("evm_mine", []);
        await (await c.connect(claimer).markDeceased(sender.address)).wait();
        const h = await c.getEncryptedReward(sender.address, i);
        await expect(fhevm.userDecryptEuint(FhevmType.euint64, h, addr, claimer)).to.be.rejected;
        await (await c.connect(claimer).claim(sender.address, i)).wait();
        expect(await lockedReward(i, claimer)).to.eq(REWARD);
      });

      it("claimReward transfers the confidential reward once delivery is proven", async function () {
        await setOperator();
        const i = await addConfidential(REWARD);
        await deliver(i);
        await expect(c.connect(claimer).claimReward(sender.address, i))
          .to.emit(c, "ConfidentialRewardClaimed")
          .withArgs(sender.address, i, claimer.address, cAddr, true);
        expect(await cBalance(claimer)).to.eq(REWARD);
        await expect(c.connect(claimer).claimReward(sender.address, i)).to.be.revertedWithCustomError(
          c,
          "AlreadyRewardClaimed",
        );
        await expect(c.connect(claimer).claimRewardUnshielded(sender.address, i)).to.be.revertedWithCustomError(
          c,
          "AlreadyRewardClaimed",
        );
      });

      it("nothing is payable before delivery is proven", async function () {
        await setOperator();
        const i = await addConfidential(REWARD);
        await ethers.provider.send("evm_increaseTime", [CHECK_IN + GRACE + 1]);
        await ethers.provider.send("evm_mine", []);
        await (await c.connect(claimer).markDeceased(sender.address)).wait();
        await (await c.connect(claimer).claim(sender.address, i)).wait();
        await expect(c.connect(claimer).claimReward(sender.address, i)).to.be.revertedWithCustomError(
          c,
          "NotAllRecipientsProven",
        );
      });

      it("an insufficient-balance message pays zero to the claimer", async function () {
        await setOperator();
        const i = await addConfidential(MINTED + 1n);
        await deliver(i);
        await (await c.connect(claimer).claimReward(sender.address, i)).wait();
        expect(await cBalance(claimer)).to.eq(0n);
      });

      it("claimRewardUnshielded unwraps to the claimer; finalizeUnwrap releases the underlying ERC-20", async function () {
        await setOperator();
        const i = await addConfidential(REWARD);
        await deliver(i);
        const tx = await c.connect(claimer).claimRewardUnshielded(sender.address, i);
        const rc = await tx.wait();
        await expect(tx)
          .to.emit(c, "ConfidentialRewardClaimed")
          .withArgs(sender.address, i, claimer.address, cAddr, false);
        const ev = rc!.logs
          .map((l: { topics: readonly string[]; data: string }) => {
            try {
              return ctoken.interface.parseLog(l);
            } catch {
              return null;
            }
          })
          .find((p: { name: string } | null) => p?.name === "UnwrapRequested");
        const requestId: string = ev.args.unwrapRequestId ?? ev.args[1];
        expect(await ctoken.unwrapRequester(requestId)).to.eq(claimer.address);

        // Anyone can finalize with the public decryption of the burnt amount
        const dec = await fhevm.publicDecrypt([requestId]);
        const clear = dec.clearValues[requestId as `0x${string}`] as bigint;
        expect(clear).to.eq(REWARD);
        await (await ctoken.connect(other).finalizeUnwrap(requestId, clear, dec.decryptionProof)).wait();
        expect(await underlying.balanceOf(claimer.address)).to.eq(REWARD);
        expect(await cBalance(claimer)).to.eq(0n);
        await expect(c.connect(claimer).claimReward(sender.address, i)).to.be.revertedWithCustomError(
          c,
          "AlreadyRewardClaimed",
        );
      });

      it("claimRewardUnshielded is only for confidential rewards", async function () {
        const e = await encMessage();
        const commitment = deliveryCommitmentHex(
          buildDeliveryPackage({ sender: sender.address, index: 0, s: S, ciphertext: PAYLOAD }),
        );
        await (
          await c
            .connect(sender)
            [
              ADD_MSG_REWARD_SEL
            ](e.limbs, e.len, e.sk, PAYLOAD, e.proof, "", "AES-128-GCM", [RECIPIENT_HASH], commitment, ethers.ZeroAddress, 0, { value: ethers.parseEther("0.01") })
        ).wait();
        await deliver(0);
        await expect(c.connect(claimer).claimRewardUnshielded(sender.address, 0)).to.be.revertedWithCustomError(
          c,
          "InvalidRewardType",
        );
        await (await c.connect(claimer).claimReward(sender.address, 0)).wait();
      });
    });
  });
}
