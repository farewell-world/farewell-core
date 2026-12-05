import { DeployFunction } from "hardhat-deploy/types";
import { HardhatRuntimeEnvironment } from "hardhat/types";

/**
 * Deploy the two-contract Farewell design:
 *   1. FarewellExtension(initialOwner): council, voting, rewards, zk.email proofs,
 *      discoverability and admin functions.
 *   2. Farewell(initialOwner, extension): core contract (registration, liveness,
 *      messages, claims). Unknown selectors are forwarded to the extension through
 *      the core's fallback (delegatecall), so clients call everything on the core
 *      address with the merged ABI.
 *
 * Both contracts are constructor-based (no proxy). hardhat-deploy records both
 * deployments (address, ABI, transaction hash, receipt) under deployments/<network>/.
 *
 * On a live network with an existing Farewell record the script does nothing, so
 * `hardhat deploy --network sepolia` cannot silently replace the deployment the site
 * points at. Set FAREWELL_REDEPLOY=1 to deploy a new pair anyway.
 */
const func: DeployFunction = async function (hre: HardhatRuntimeEnvironment) {
  const { deployments, getNamedAccounts, network, ethers } = hre;
  const { deploy, getOrNull, log } = deployments;
  const { deployer } = await getNamedAccounts();

  if (network.live && process.env.FAREWELL_REDEPLOY !== "1") {
    const existing = await getOrNull("Farewell");
    if (existing) {
      log(
        `Farewell already deployed on ${network.name} at ${existing.address}; set FAREWELL_REDEPLOY=1 to replace it.`,
      );
      return;
    }
  }

  log(`Deployer: ${deployer} (${ethers.formatEther(await ethers.provider.getBalance(deployer))} ETH)`);

  const extension = await deploy("FarewellExtension", {
    from: deployer,
    args: [deployer],
    log: true,
  });

  await deploy("Farewell", {
    from: deployer,
    args: [deployer, extension.address],
    log: true,
  });
};

export default func;
func.id = "deploy_Farewell";
func.tags = ["Farewell"];
