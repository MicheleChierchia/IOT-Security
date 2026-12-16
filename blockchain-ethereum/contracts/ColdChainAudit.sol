// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

import "@openzeppelin/contracts/access/AccessControl.sol";
import "@openzeppelin/contracts/utils/cryptography/ECDSA.sol";
import "@openzeppelin/contracts/utils/cryptography/MessageHashUtils.sol";

contract ColdChainAudit is AccessControl {
    using ECDSA for bytes32;
    using MessageHashUtils for bytes32;

    bytes32 public constant ORACLE_ROLE = keccak256("ORACLE_ROLE");
    bytes32 public constant AUDITOR_ROLE = keccak256("AUDITOR_ROLE");

    enum BatchStatus {
        ACTIVE,
        COMPROMISED,
        COMPLETED,
        AUDITED
    }

    enum IncidentType {
        TEMP_EXCURSION,
        SHOCK_TAMPER,
        SENSOR_TAMPER
    }

    struct ShipmentBatch {
        string batchId;
        string originLocation;
        int16 minTempC_x100;
        int16 maxTempC_x100;
        uint16 maxGForce_x100;
        BatchStatus status;
        uint256 createdAt;
        uint256 incidentCount;
    }

    struct VerifiedIncident {
        bytes32 incidentId;
        string batchId;
        uint256 batchSeq;
        IncidentType incidentType;
        bytes32 telemetryHash;
        uint8 consensusSignersCount;
        uint256 timestamp;
        address reporterOracle;
        address verifiedTeeSigner;
    }

    address public teeSignerAddress;

    mapping(string => ShipmentBatch) private batches;
    mapping(string => uint256) private lastBatchSeq;
    mapping(bytes32 => VerifiedIncident) private incidents;
    mapping(bytes32 => bool) private processedTelemetryHashes;
    mapping(string => bytes32[]) private batchIncidentHistory;

    event TeeSignerUpdated(address indexed previousSigner, address indexed newSigner);

    event BatchRegistered(
        string indexed batchId,
        int16 minTempC_x100,
        int16 maxTempC_x100,
        uint16 maxGForce_x100,
        uint256 timestamp
    );

    event IncidentCommitted(
        bytes32 indexed incidentId,
        string indexed batchId,
        uint256 batchSeq,
        IncidentType indexed incidentType,
        bytes32 telemetryHash,
        uint8 signersCount,
        uint256 timestamp
    );

    event BatchCompromised(
        string indexed batchId,
        bytes32 indexed reasonIncidentId,
        uint256 timestamp
    );

    event BatchStatusUpdated(
        string indexed batchId,
        BatchStatus previousStatus,
        BatchStatus newStatus,
        uint256 timestamp
    );

    constructor(
        address defaultAdmin,
        address initialOracle,
        address initialAuditor,
        address initialTeeSigner
    ) {
        require(defaultAdmin != address(0), "Admin non valido");
        require(initialOracle != address(0), "Oracle non valido");
        require(initialAuditor != address(0), "Auditor non valido");
        require(initialTeeSigner != address(0), "TEE signer non valido");

        _grantRole(DEFAULT_ADMIN_ROLE, defaultAdmin);
        _grantRole(ORACLE_ROLE, initialOracle);
        _grantRole(AUDITOR_ROLE, initialAuditor);
        teeSignerAddress = initialTeeSigner;
    }

    function updateTeeSigner(address newTeeSigner) external onlyRole(DEFAULT_ADMIN_ROLE) {
        require(newTeeSigner != address(0), "TEE signer non valido");
        address previous = teeSignerAddress;
        teeSignerAddress = newTeeSigner;
        emit TeeSignerUpdated(previous, newTeeSigner);
    }

    function registerBatch(
        string calldata batchId,
        string calldata originLocation,
        int16 minTempC_x100,
        int16 maxTempC_x100,
        uint16 maxGForce_x100
    ) external onlyRole(DEFAULT_ADMIN_ROLE) {
        require(bytes(batchId).length > 0, "ID lotto vuoto");
        require(batches[batchId].createdAt == 0, "Lotto gia' registrato");
        require(minTempC_x100 < maxTempC_x100, "Soglie termiche incoerenti");

        batches[batchId] = ShipmentBatch({
            batchId: batchId,
            originLocation: originLocation,
            minTempC_x100: minTempC_x100,
            maxTempC_x100: maxTempC_x100,
            maxGForce_x100: maxGForce_x100,
            status: BatchStatus.ACTIVE,
            createdAt: block.timestamp,
            incidentCount: 0
        });

        emit BatchRegistered(batchId, minTempC_x100, maxTempC_x100, maxGForce_x100, block.timestamp);
    }

    function commitVerifiedIncident(
        string calldata batchId,
        uint256 batchSeq,
        IncidentType incidentType,
        bytes32 telemetryHash,
        uint8 consensusSignersCount,
        uint256 timestamp,
        bytes calldata teeSignature
    ) external onlyRole(ORACLE_ROLE) {
        ShipmentBatch storage batch = batches[batchId];
        require(batch.createdAt > 0, "Lotto inesistente");
        require(
            batch.status == BatchStatus.ACTIVE || batch.status == BatchStatus.COMPROMISED,
            "Lotto gia' chiuso o revisionato"
        );
        require(consensusSignersCount >= 3, "Quorum insufficiente: richiesti >= 3 nodi");
        require(telemetryHash != bytes32(0), "Hash telemetria nullo");
        require(timestamp > 0, "Timestamp non valido");
        require(batchSeq > lastBatchSeq[batchId], "Sequenza lotto non monotona");
        require(!processedTelemetryHashes[telemetryHash], "Replay attack rilevato su hash");

        bytes32 attestationDigest = keccak256(
            abi.encode(
                batchId,
                batchSeq,
                uint8(incidentType),
                telemetryHash,
                consensusSignersCount,
                timestamp,
                block.chainid,
                address(this)
            )
        );

        address recoveredSigner = attestationDigest.toEthSignedMessageHash().recover(teeSignature);
        require(recoveredSigner == teeSignerAddress, "Firma attestazione TEE non valida");

        bytes32 incidentId = keccak256(
            abi.encode(batchId, batchSeq, telemetryHash, timestamp, recoveredSigner)
        );
        require(incidents[incidentId].timestamp == 0, "Incidente duplicato");

        processedTelemetryHashes[telemetryHash] = true;
        lastBatchSeq[batchId] = batchSeq;

        incidents[incidentId] = VerifiedIncident({
            incidentId: incidentId,
            batchId: batchId,
            batchSeq: batchSeq,
            incidentType: incidentType,
            telemetryHash: telemetryHash,
            consensusSignersCount: consensusSignersCount,
            timestamp: timestamp,
            reporterOracle: msg.sender,
            verifiedTeeSigner: recoveredSigner
        });

        batch.incidentCount += 1;
        batchIncidentHistory[batchId].push(incidentId);

        emit IncidentCommitted(
            incidentId,
            batchId,
            batchSeq,
            incidentType,
            telemetryHash,
            consensusSignersCount,
            timestamp
        );

        if (batch.status == BatchStatus.ACTIVE) {
            batch.status = BatchStatus.COMPROMISED;
            emit BatchCompromised(batchId, incidentId, block.timestamp);
        }
    }

    function resolveOrAuditBatch(
        string calldata batchId,
        BatchStatus newStatus
    ) external onlyRole(AUDITOR_ROLE) {
        ShipmentBatch storage batch = batches[batchId];
        require(batch.createdAt > 0, "Lotto inesistente");

        BatchStatus oldStatus = batch.status;
        require(
            oldStatus == BatchStatus.ACTIVE || oldStatus == BatchStatus.COMPROMISED,
            "Lotto gia' chiuso o revisionato"
        );
        require(
            newStatus == BatchStatus.COMPLETED || newStatus == BatchStatus.AUDITED,
            "Stato di chiusura non valido"
        );

        if (oldStatus == BatchStatus.COMPROMISED) {
            require(
                newStatus == BatchStatus.AUDITED,
                "Un lotto compromesso puo' transitare solo a AUDITED"
            );
        }

        batch.status = newStatus;
        emit BatchStatusUpdated(batchId, oldStatus, newStatus, block.timestamp);
    }

    function getBatch(string calldata batchId) external view returns (ShipmentBatch memory) {
        require(batches[batchId].createdAt > 0, "Lotto inesistente");
        return batches[batchId];
    }

    function getLastBatchSeq(string calldata batchId) external view returns (uint256) {
        require(batches[batchId].createdAt > 0, "Lotto inesistente");
        return lastBatchSeq[batchId];
    }

    function getBatchIncidentHistory(string calldata batchId) external view returns (bytes32[] memory) {
        require(batches[batchId].createdAt > 0, "Lotto inesistente");
        return batchIncidentHistory[batchId];
    }

    function getIncident(bytes32 incidentId) external view returns (VerifiedIncident memory) {
        require(incidents[incidentId].timestamp > 0, "Incidente inesistente");
        return incidents[incidentId];
    }
}
