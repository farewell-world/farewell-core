/**
 * Read-only check of a Farewell deployment's reward-token and zk.email configuration. Sends no transaction.
 *
 *   FAREWELL_ADDRESS=0x... npx hardhat run --network sepolia scripts/check-reward-tokens.ts
 *
 * Optional: EXPECT_VERIFIER=0x... (expected zkEmailVerifier).
 *
 * The core keeps a single whitelist (allowedRewardTokens) for both reward kinds; the kind is chosen by the
 * function the sender calls (addMessageWithReward for ERC-20, addMessageWithConfidentialReward for ERC-7984).
 * This script checks that each whitelisted token really is of the kind it is meant for:
 *   - ERC-20 (Mock USDT, USDC): symbol, 6 decimals, and NOT an ERC-7984 token.
 *   - ERC-7984 wrappers (cUSDTMock, cUSDCMock): supportsInterface(IERC7984), underlying() equal to the expected
 *     ERC-20, and the implementation (behind the EIP-1967 proxy, if any) has every function the core calls.
 *     (Zama's Sepolia wrappers do not report the interface id of the vendored IERC7984ERC20Wrapper 0.5.x, so
 *     the wrapper functions are checked by selector.)
 * It also checks that the DKIM keys of scripts/dkim-registry.json are trusted. Exits with code 1 on any mismatch.
 */
import { artifacts, ethers } from "hardhat";
import fs from "node:fs";
import path from "node:path";

const FAREWELL_ADDRESS = process.env.FAREWELL_ADDRESS || "0x2e54f11aA462750bF0fAAe78eeB986b838B44ffF";
const EXPECT_VERIFIER = process.env.EXPECT_VERIFIER;

const ERC20_TOKENS = [
  { label: "Mock USDT", address: "0x007C007357Abbf034C0Dc3d913fa1e853CF02635", decimals: 6n },
  { label: "USDC (Circle Sepolia)", address: "0x1c7D4B196Cb0C7B01d743Fbc6116a902379C7238", decimals: 6n },
];
const CONFIDENTIAL_TOKENS = [
  {
    label: "cUSDTMock",
    address: "0x4E7B06D78965594eB5EF5414c357ca21E1554491",
    underlying: "0xa7dA08FafDC9097Cc0E7D4f113A61e31d7e8e9b0",
  },
  {
    label: "cUSDCMock",
    address: "0x7c5BF43B851c1dff1a4feE8dB225b87f2C223639",
    underlying: "0x9b5Cd13b8eFbB58Dc25A05CF411D8056058aDFfF",
  },
];

/** ERC-165 interface id: XOR of the selectors declared by the interface itself (not the inherited IERC165). */
async function interfaceId(name: string): Promise<string> {
  const { abi } = await artifacts.readArtifact(name);
  const iface = new ethers.Interface(abi);
  let id = 0n;
  iface.forEachFunction((f) => {
    if (f.name !== "supportsInterface") id ^= BigInt(f.selector);
  });
  return ethers.toBeHex(id, 4);
}

const EIP1967_IMPL_SLOT = "0x360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc";

/** Runtime code of the token, or of its implementation when it is an EIP-1967 proxy. */
async function implementationCode(token: string): Promise<string> {
  const raw = await ethers.provider.getStorage(token, EIP1967_IMPL_SLOT);
  const impl = BigInt(raw) === 0n ? token : ethers.getAddress("0x" + raw.slice(26));
  return ethers.provider.getCode(impl);
}

let failures = 0;
function check(ok: boolean, msg: string) {
  console.log(`  ${ok ? "ok  " : "FAIL"} ${msg}`);
  if (!ok) failures++;
}

async function tryCall<T>(f: () => Promise<T>): Promise<T | undefined> {
  try {
    return await f();
  } catch {
    return undefined;
  }
}

async function main() {
  const p = ethers.provider;
  const { chainId } = await p.getNetwork();
  const core = new ethers.Contract(
    FAREWELL_ADDRESS,
    [
      "function allowedRewardTokens(address) view returns (bool)",
      "function zkEmailVerifier() view returns (address)",
      "function trustedDkimKeys(bytes32,uint256) view returns (bool)",
      "function extension() view returns (address)",
      "function owner() view returns (address)",
    ],
    p,
  );
  const tokenAbi = [
    "function symbol() view returns (string)",
    "function decimals() view returns (uint8)",
    "function supportsInterface(bytes4) view returns (bool)",
    "function underlying() view returns (address)",
  ];
  const ID_7984 = await interfaceId("IERC7984");
  const CORE_CALLS = [
    "confidentialTransfer(address,bytes32)",
    "confidentialTransferFrom(address,address,bytes32)",
    "unwrap(address,address,bytes32)",
    "finalizeUnwrap(bytes32,uint64,bytes)",
  ];

  console.log(`Farewell ${FAREWELL_ADDRESS} on chain ${chainId}`);
  console.log(`  owner ${await core.owner()}, extension ${await core.extension()}`);
  console.log(`  IERC7984 interface id ${ID_7984}`);

  console.log("ERC-20 reward tokens (addMessageWithReward)");
  for (const t of ERC20_TOKENS) {
    const c = new ethers.Contract(t.address, tokenAbi, p);
    const symbol = await tryCall(() => c.symbol());
    const decimals = await tryCall(() => c.decimals());
    const is7984 = await tryCall(() => c.supportsInterface(ID_7984));
    console.log(`  ${t.label} ${t.address}: symbol ${symbol}, decimals ${decimals}`);
    check(symbol !== undefined && decimals === t.decimals, `${t.label} is an ERC-20 with ${t.decimals} decimals`);
    check(is7984 !== true, `${t.label} is not an ERC-7984 token`);
    check(await core.allowedRewardTokens(t.address), `${t.label} is whitelisted`);
  }

  console.log("ERC-7984 confidential reward tokens (addMessageWithConfidentialReward)");
  for (const t of CONFIDENTIAL_TOKENS) {
    const c = new ethers.Contract(t.address, tokenAbi, p);
    const symbol = await tryCall(() => c.symbol());
    const decimals = await tryCall(() => c.decimals());
    const underlying = await tryCall(() => c.underlying());
    console.log(`  ${t.label} ${t.address}: symbol ${symbol}, decimals ${decimals}, underlying ${underlying}`);
    check((await tryCall(() => c.supportsInterface(ID_7984))) === true, `${t.label} supports IERC7984`);
    const code = (await implementationCode(t.address)).toLowerCase();
    for (const sig of CORE_CALLS) {
      check(code.includes("63" + ethers.id(sig).slice(2, 10)), `${t.label} implements ${sig}`);
    }
    check(
      typeof underlying === "string" && underlying.toLowerCase() === t.underlying.toLowerCase(),
      `${t.label} underlying is ${t.underlying}`,
    );
    check(await core.allowedRewardTokens(t.address), `${t.label} is whitelisted`);
  }

  console.log("zk.email");
  const verifier: string = await core.zkEmailVerifier();
  console.log(`  verifier ${verifier}`);
  if (EXPECT_VERIFIER)
    check(verifier.toLowerCase() === EXPECT_VERIFIER.toLowerCase(), `verifier is ${EXPECT_VERIFIER}`);
  else check(verifier !== ethers.ZeroAddress, "verifier is set");
  const registry: { domain: string; selector: string; pubkeyHashDecimal: string }[] = JSON.parse(
    fs.readFileSync(path.join(__dirname, "dkim-registry.json"), "utf-8"),
  );
  for (const e of registry) {
    check(
      await core.trustedDkimKeys(ethers.ZeroHash, BigInt(e.pubkeyHashDecimal)),
      `DKIM key ${e.domain}/${e.selector} trusted`,
    );
  }

  console.log(failures === 0 ? "All checks passed." : `${failures} check(s) FAILED.`);
  if (failures > 0) process.exitCode = 1;
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
