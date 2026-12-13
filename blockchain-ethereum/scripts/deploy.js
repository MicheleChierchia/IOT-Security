const fs = require("fs");
const path = require("path");
const hre = require("hardhat");
require("dotenv").config({ path: path.resolve(__dirname, "../../.env") });

async function main() {
  const [admin, oracle, auditor, defaultTee] = await hre.ethers.getSigners();
  const teeSignerAddress = process.env.TEE_SIGNER_ADDRESS || defaultTee.address;

  const ColdChainAudit = await hre.ethers.getContractFactory("ColdChainAudit");
  const contract = await ColdChainAudit.connect(admin).deploy(
    admin.address,
    oracle.address,
    auditor.address,
    teeSignerAddress
  );
  await contract.waitForDeployment();

  const contractAddress = await contract.getAddress();
  console.log(`ColdChainAudit deployed at: ${contractAddress}`);

  const demoMode = String(process.env.DEMO_MODE_THRESHOLDS || "false").toLowerCase() === "true";
  const minTempC_x100 = demoMode ? 1800 : 200;
  const maxTempC_x100 = demoMode ? 2600 : 800;
  const maxGForce_x100 = 220;

  const batchId = "BATCH-2026-BIO-098";
  const tx = await contract
    .connect(admin)
    .registerBatch(batchId, "Milano-Hub-01", minTempC_x100, maxTempC_x100, maxGForce_x100);
  await tx.wait();
  console.log(
    `Registered ${batchId} (demoMode=${demoMode}, temp=[${minTempC_x100}, ${maxTempC_x100}], g=${maxGForce_x100})`
  );

  const artifact = await hre.artifacts.readArtifact("ColdChainAudit");
  const outDir = path.resolve(__dirname, "../deployments");
  fs.mkdirSync(outDir, { recursive: true });
  const outFile = path.join(outDir, "ColdChainAudit.json");

  fs.writeFileSync(
    outFile,
    JSON.stringify(
      {
        address: contractAddress,
        chainId: Number((await hre.ethers.provider.getNetwork()).chainId),
        admin: admin.address,
        oracle: oracle.address,
        auditor: auditor.address,
        teeSignerAddress,
        abi: artifact.abi,
      },
      null,
      2
    ) + "\n",
    "utf-8"
  );
  console.log(`Saved deployment artifact to ${outFile}`);
}

main().catch((error) => {
  console.error(error);
  process.exitCode = 1;
});
