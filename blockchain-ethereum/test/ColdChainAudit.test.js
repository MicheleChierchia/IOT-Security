const { expect } = require("chai");
const { ethers } = require("hardhat");

describe("ColdChainAudit", function () {
  const BATCH_ID = "BATCH-2026-BIO-098";
  const ORIGIN = "Milano-Hub-01";
  const MIN_TEMP_X100 = 200;
  const MAX_TEMP_X100 = 800;
  const MAX_GFORCE_X100 = 220;

  async function deployFixture() {
    const [admin, oracle, auditor, teeSigner, attacker] = await ethers.getSigners();
    const ColdChainAudit = await ethers.getContractFactory("ColdChainAudit");
    const contract = await ColdChainAudit.deploy(
      admin.address,
      oracle.address,
      auditor.address,
      teeSigner.address
    );
    await contract.waitForDeployment();
    await contract
      .connect(admin)
      .registerBatch(BATCH_ID, ORIGIN, MIN_TEMP_X100, MAX_TEMP_X100, MAX_GFORCE_X100);
    return { contract, admin, oracle, auditor, teeSigner, attacker };
  }

  async function signAttestation(
    signer,
    contractAddress,
    batchId,
    batchSeq,
    incidentType,
    telemetryHash,
    signersCount,
    timestamp
  ) {
    const network = await ethers.provider.getNetwork();
    const encoded = ethers.AbiCoder.defaultAbiCoder().encode(
      ["string", "uint256", "uint8", "bytes32", "uint8", "uint256", "uint256", "address"],
      [
        batchId,
        batchSeq,
        incidentType,
        telemetryHash,
        signersCount,
        timestamp,
        network.chainId,
        contractAddress,
      ]
    );
    const digest = ethers.keccak256(encoded);
    return signer.signMessage(ethers.getBytes(digest));
  }

  it("Test 1 (Access Control): accounts without ORACLE_ROLE are rejected", async function () {
    const { contract, teeSigner, attacker } = await deployFixture();
    const telemetryHash = ethers.keccak256(ethers.toUtf8Bytes("telemetry-1"));
    const timestamp = 1797152430;
    const sig = await signAttestation(
      teeSigner,
      await contract.getAddress(),
      BATCH_ID,
      1,
      0,
      telemetryHash,
      3,
      timestamp
    );

    await expect(
      contract
        .connect(attacker)
        .commitVerifiedIncident(BATCH_ID, 1, 0, telemetryHash, 3, timestamp, sig)
    ).to.be.revertedWithCustomError(contract, "AccessControlUnauthorizedAccount");
  });

  it("Test 2 (TEE Signature Verification): wrong signer or tampered params fail", async function () {
    const { contract, oracle, teeSigner, attacker } = await deployFixture();
    const contractAddress = await contract.getAddress();
    const telemetryHash = ethers.keccak256(ethers.toUtf8Bytes("telemetry-2"));
    const timestamp = 1797152430;

    const badSignerSig = await signAttestation(
      attacker,
      contractAddress,
      BATCH_ID,
      1,
      0,
      telemetryHash,
      3,
      timestamp
    );
    await expect(
      contract
        .connect(oracle)
        .commitVerifiedIncident(BATCH_ID, 1, 0, telemetryHash, 3, timestamp, badSignerSig)
    ).to.be.revertedWith("Firma attestazione TEE non valida");

    const validSig = await signAttestation(
      teeSigner,
      contractAddress,
      BATCH_ID,
      1,
      0,
      telemetryHash,
      3,
      timestamp
    );
    await expect(
      contract
        .connect(oracle)
        .commitVerifiedIncident(BATCH_ID, 1, 0, telemetryHash, 3, timestamp + 1, validSig)
    ).to.be.revertedWith("Firma attestazione TEE non valida");
  });

  it("Test 3 (Quorum Rejection): consensusSignersCount = 2 fails", async function () {
    const { contract, oracle, teeSigner } = await deployFixture();
    const telemetryHash = ethers.keccak256(ethers.toUtf8Bytes("telemetry-3"));
    const timestamp = 1797152430;
    const sig = await signAttestation(
      teeSigner,
      await contract.getAddress(),
      BATCH_ID,
      1,
      0,
      telemetryHash,
      2,
      timestamp
    );

    await expect(
      contract
        .connect(oracle)
        .commitVerifiedIncident(BATCH_ID, 1, 0, telemetryHash, 2, timestamp, sig)
    ).to.be.revertedWith("Quorum insufficiente: richiesti >= 3 nodi");
  });

  it("Test 4 (Replay and Monotonic Sequence): duplicate hash and non-monotonic batchSeq fail", async function () {
    const { contract, oracle, teeSigner } = await deployFixture();
    const contractAddress = await contract.getAddress();
    const telemetryHash1 = ethers.keccak256(ethers.toUtf8Bytes("telemetry-4a"));
    const telemetryHash2 = ethers.keccak256(ethers.toUtf8Bytes("telemetry-4b"));
    const timestamp = 1797152430;

    const sig1 = await signAttestation(
      teeSigner,
      contractAddress,
      BATCH_ID,
      2,
      0,
      telemetryHash1,
      3,
      timestamp
    );
    await contract
      .connect(oracle)
      .commitVerifiedIncident(BATCH_ID, 2, 0, telemetryHash1, 3, timestamp, sig1);

    const replaySig = await signAttestation(
      teeSigner,
      contractAddress,
      BATCH_ID,
      3,
      0,
      telemetryHash1,
      3,
      timestamp + 10
    );
    await expect(
      contract
        .connect(oracle)
        .commitVerifiedIncident(BATCH_ID, 3, 0, telemetryHash1, 3, timestamp + 10, replaySig)
    ).to.be.revertedWith("Replay attack rilevato su hash");

    const nonMonotonicSig = await signAttestation(
      teeSigner,
      contractAddress,
      BATCH_ID,
      2,
      0,
      telemetryHash2,
      3,
      timestamp + 20
    );
    await expect(
      contract
        .connect(oracle)
        .commitVerifiedIncident(BATCH_ID, 2, 0, telemetryHash2, 3, timestamp + 20, nonMonotonicSig)
    ).to.be.revertedWith("Sequenza lotto non monotona");
  });

  it("Test 5 (Multi-Incident and COMPROMISED State): records sequential incidents", async function () {
    const { contract, oracle, teeSigner } = await deployFixture();
    const contractAddress = await contract.getAddress();
    const hash1 = ethers.keccak256(ethers.toUtf8Bytes("telemetry-5a"));
    const hash2 = ethers.keccak256(ethers.toUtf8Bytes("telemetry-5b"));

    const sig1 = await signAttestation(teeSigner, contractAddress, BATCH_ID, 1, 0, hash1, 3, 1797152430);
    await expect(
      contract.connect(oracle).commitVerifiedIncident(BATCH_ID, 1, 0, hash1, 3, 1797152430, sig1)
    ).to.emit(contract, "BatchCompromised");

    const sig2 = await signAttestation(teeSigner, contractAddress, BATCH_ID, 2, 1, hash2, 4, 1797152460);
    await contract.connect(oracle).commitVerifiedIncident(BATCH_ID, 2, 1, hash2, 4, 1797152460, sig2);

    const batch = await contract.getBatch(BATCH_ID);
    expect(batch.status).to.equal(1); // COMPROMISED
    expect(batch.incidentCount).to.equal(2n);
    const history = await contract.getBatchIncidentHistory(BATCH_ID);
    expect(history.length).to.equal(2);
  });

  it("Test 6 (FRIA Audit Integrity and Terminal States): forbids COMPROMISED->COMPLETED and post-terminal transitions", async function () {
    const { contract, oracle, auditor, teeSigner } = await deployFixture();
    const contractAddress = await contract.getAddress();
    const hash1 = ethers.keccak256(ethers.toUtf8Bytes("telemetry-6"));
    const sig1 = await signAttestation(teeSigner, contractAddress, BATCH_ID, 1, 0, hash1, 3, 1797152430);
    await contract.connect(oracle).commitVerifiedIncident(BATCH_ID, 1, 0, hash1, 3, 1797152430, sig1);

    await expect(
      contract.connect(auditor).resolveOrAuditBatch(BATCH_ID, 2) // COMPLETED
    ).to.be.revertedWith("Un lotto compromesso puo' transitare solo a AUDITED");

    await contract.connect(auditor).resolveOrAuditBatch(BATCH_ID, 3); // AUDITED
    const batch = await contract.getBatch(BATCH_ID);
    expect(batch.status).to.equal(3);

    await expect(
      contract.connect(auditor).resolveOrAuditBatch(BATCH_ID, 2) // AUDITED -> COMPLETED
    ).to.be.revertedWith("Lotto gia' chiuso o revisionato");
  });
});
