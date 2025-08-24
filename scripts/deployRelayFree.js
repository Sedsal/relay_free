const hre = require("hardhat");
require("dotenv").config();

async function main() {
  const [deployer] = await hre.ethers.getSigners();
  console.log(`Deployer: ${deployer.address}`);
  console.log(`Network: ${hre.network.name}`);

  // 1) Deploy MockVerifier
  const MockVerifier = await hre.ethers.getContractFactory("MockVerifier");
  const mock = await MockVerifier.deploy();
  await mock.waitForDeployment();
  const mockAddr = await mock.getAddress();
  console.log(`MockVerifier deployed at: ${mockAddr}`);

  // 2) Deploy RelayFree
  const treasury = process.env.TREASURY_ADDRESS || deployer.address;
  const minProp = BigInt(process.env.MIN_PROP_DEPOSIT_WEI || "10000000000000000");
  const minBuild = BigInt(process.env.MIN_BUILD_DEPOSIT_WEI || "10000000000000000");
  const delaySec = BigInt(process.env.WITHDRAWAL_DELAY_SECS || "3600");

  const RelayFree = await hre.ethers.getContractFactory("RelayFree");
  const relay = await RelayFree.deploy(
    mockAddr,
    treasury,
    minProp,
    minBuild,
    delaySec
  );
  await relay.waitForDeployment();
  const relayAddr = await relay.getAddress();
  console.log(`RelayFree deployed at: ${relayAddr}`);

  // Save for later (optional)
  const fs = require("fs");
  fs.writeFileSync(
    "deployments.json",
    JSON.stringify(
      {
        network: hre.network.name,
        verifier: mockAddr,
        relayfree: relayAddr,
        treasury,
        minProp: minProp.toString(),
        minBuild: minBuild.toString(),
        withdrawalDelay: delaySec.toString(),
      },
      null,
      2
    )
  );

  console.log("\nNext steps:");
  console.log(`- (Sepolia) Verify: npx hardhat verify --network sepolia ${mockAddr}`);
  console.log(`- (Sepolia) Verify: npx hardhat verify --network sepolia ${relayAddr} ${mockAddr} ${treasury} ${minProp} ${minBuild} ${delaySec}`);
}

main().catch((e) => {
  console.error(e);
  process.exit(1);
});
