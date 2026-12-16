import hashlib
import json
import logging
import os
import ssl
import time
from pathlib import Path
from typing import Any

import paho.mqtt.client as mqtt
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from dotenv import load_dotenv
from eth_abi import encode as abi_encode
from eth_account import Account
from eth_account.messages import encode_defunct
from web3 import Web3

from offchain_storage import OffchainStorage

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] tee_enclave_sim: %(message)s",
)
logger = logging.getLogger("tee_enclave_sim")

INCIDENT_TYPE_MAP = {
    "TEMP_EXCURSION": 0,
    "SHOCK_TAMPER": 1,
    "SENSOR_TAMPER": 2,
}

DEFAULT_ABI_PATHS = (
    Path(__file__).resolve().parent.parent / "blockchain-ethereum" / "deployments" / "ColdChainAudit.json",
    Path(__file__).resolve().parent.parent
    / "blockchain-ethereum"
    / "artifacts"
    / "contracts"
    / "ColdChainAudit.sol"
    / "ColdChainAudit.json",
)


def canonical_json_bytes(obj: dict[str, Any]) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":")).encode("utf-8")


def normalize_0x(hex_str: str) -> str:
    return hex_str if hex_str.startswith("0x") else f"0x{hex_str}"


def load_contract_abi(abi_path: str | Path | None = None) -> list[dict[str, Any]]:
    candidates = [Path(abi_path)] if abi_path else list(DEFAULT_ABI_PATHS)
    for candidate in candidates:
        if candidate.exists():
            data = json.loads(candidate.read_text(encoding="utf-8"))
            if "abi" in data:
                return data["abi"]
    raise FileNotFoundError("ColdChainAudit ABI non trovato in deployments/ o artifacts/")


def load_node_pubkeys_from_credentials(cred_dir: str | Path | None = None) -> dict[str, str]:
    base = Path(cred_dir) if cred_dir else Path(__file__).resolve().parent.parent / "distributed-nodes" / "credentials"
    pubkeys: dict[str, str] = {}
    if not base.exists():
        return pubkeys
    for vc_file in sorted(base.glob("node-*.vc.json")):
        try:
            vc = json.loads(vc_file.read_text(encoding="utf-8"))
            subj = vc.get("credentialSubject", {})
            node_id = subj.get("id")
            pub_hex = subj.get("publicKeyHex")
            if node_id and pub_hex:
                pubkeys[str(node_id)] = str(pub_hex)
        except Exception as exc:
            logger.warning("Impossibile leggere VC %s: %s", vc_file, exc)
    return pubkeys


def verify_secp256k1_der_signature(payload: dict[str, Any], sig_hex: str, pubkey_hex: str) -> bool:
    clean_pub = pubkey_hex.removeprefix("0x")
    clean_sig = sig_hex.removeprefix("0x")
    pub_bytes = bytes.fromhex(clean_pub)
    sig_bytes = bytes.fromhex(clean_sig)
    unsigned = {k: v for k, v in payload.items() if k != "signature_ecdsa"}
    pub_key = ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256K1(), pub_bytes)
    try:
        pub_key.verify(sig_bytes, canonical_json_bytes(unsigned), ec.ECDSA(hashes.SHA256()))
        return True
    except InvalidSignature:
        return False


class TeeEnclaveSim:
    """Simulated TEE enclave validating Quorum Certificate Bundles and signing EIP-191 attestations."""

    def __init__(
        self,
        *,
        storage: OffchainStorage | None = None,
        tee_private_key: str | None = None,
        rpc_url: str | None = None,
        contract_address: str | None = None,
        chain_id: int | None = None,
        abi_path: str | Path | None = None,
        node_pubkeys: dict[str, str] | None = None,
        max_time_skew_sec: int = 30,
        mqtt_client: mqtt.Client | None = None,
        attestation_topic: str | None = None,
    ) -> None:
        self.storage = storage or OffchainStorage()
        priv = tee_private_key or os.getenv("TEE_PRIVATE_KEY", "")
        if not priv:
            raise ValueError("TEE_PRIVATE_KEY mancante")
        self.tee_private_key = normalize_0x(priv)
        self.tee_account = Account.from_key(self.tee_private_key)

        self.rpc_url = rpc_url or os.getenv("ETH_RPC_URL", "http://127.0.0.1:8545")
        addr = contract_address or os.getenv("CONTRACT_ADDRESS", "")
        if not addr:
            raise ValueError("CONTRACT_ADDRESS mancante")
        self.contract_address = Web3.to_checksum_address(addr)
        self.chain_id = int(chain_id if chain_id is not None else os.getenv("ETH_CHAIN_ID", "31337"))

        self.w3 = Web3(Web3.HTTPProvider(self.rpc_url))
        abi = load_contract_abi(abi_path)
        self.contract = self.w3.eth.contract(address=self.contract_address, abi=abi)

        self.node_pubkeys = node_pubkeys if node_pubkeys is not None else load_node_pubkeys_from_credentials()
        self.max_time_skew_sec = max_time_skew_sec
        self.mqtt_client = mqtt_client
        self.attestation_topic = attestation_topic or os.getenv(
            "MQTT_TOPIC_INTERNAL_TEE", "iot-security/internal/tee_attestation"
        )

    def _validate_commit_votes(self, commit_votes: list[dict[str, Any]]) -> list[dict[str, Any]]:
        seen_nodes: set[str] = set()
        valid_votes: list[dict[str, Any]] = []
        for vote in commit_votes:
            node_id = str(vote.get("node_id", ""))
            sig_hex = str(vote.get("signature_ecdsa", ""))
            if not node_id or not sig_hex or node_id in seen_nodes:
                continue
            try:
                bytes.fromhex(sig_hex.removeprefix("0x"))
            except ValueError:
                continue

            # Verify full ECDSA signature if full commit payload fields and pubkey are present.
            if ("msg_type" in vote or "proposal_digest" in vote) and node_id in self.node_pubkeys:
                if not verify_secp256k1_der_signature(vote, sig_hex, self.node_pubkeys[node_id]):
                    raise ValueError(f"Firma commit_vote non valida per {node_id}")

            seen_nodes.add(node_id)
            valid_votes.append(vote)
        return valid_votes

    def _validate_witness_frame(
        self,
        witness: dict[str, Any] | None,
        incident_type: str,
        proposal_ts: int,
    ) -> tuple[str | None, int | None]:
        if witness is None:
            return None, None
        node_id = str(witness.get("node_id", ""))
        if node_id != "node-0":
            raise ValueError("hardware_witness_frame deve provenire da node-0")
        seq = witness.get("seq")
        if not isinstance(seq, int) or isinstance(seq, bool):
            raise ValueError("witness_seq non valido")
        witness_ts = int(witness.get("timestamp", 0))
        if abs(witness_ts - proposal_ts) > self.max_time_skew_sec:
            raise ValueError("hardware_witness_frame fuori finestra temporale")

        flags = witness.get("local_flags", {})
        if incident_type == "TEMP_EXCURSION" and not flags.get("temp_excursion", False):
            raise ValueError("hardware_witness_frame incoerente per TEMP_EXCURSION")
        if incident_type == "SHOCK_TAMPER" and not flags.get("shock_detected", False):
            raise ValueError("hardware_witness_frame incoerente per SHOCK_TAMPER")

        sig_hex = str(witness.get("signature_ecdsa", ""))
        if not sig_hex:
            raise ValueError("signature_ecdsa mancante su hardware_witness_frame")
        if node_id in self.node_pubkeys:
            if not verify_secp256k1_der_signature(witness, sig_hex, self.node_pubkeys[node_id]):
                raise ValueError("Firma hardware_witness_frame non valida")

        return node_id, seq

    def _query_onchain_last_seq(self, batch_id: str) -> int:
        return int(self.contract.functions.getLastBatchSeq(batch_id).call())

    def process_quorum_bundle(self, bundle: dict[str, Any]) -> dict[str, Any]:
        proposal = bundle.get("proposal_payload")
        if not isinstance(proposal, dict):
            raise ValueError("proposal_payload mancante")

        batch_id = str(proposal.get("batch_id", ""))
        incident_round_id = str(bundle.get("incident_round_id") or proposal.get("incident_round_id") or "")
        incident_type = str(proposal.get("incident_type", ""))
        proposal_ts = int(proposal.get("timestamp", 0))

        if not batch_id or not incident_round_id:
            raise ValueError("batch_id o incident_round_id mancanti")
        if proposal.get("incident_round_id") and proposal["incident_round_id"] != incident_round_id:
            raise ValueError("incident_round_id incoerente tra bundle e proposal_payload")
        if incident_type not in INCIDENT_TYPE_MAP:
            raise ValueError(f"incident_type non supportato: {incident_type}")
        if proposal_ts <= 0:
            raise ValueError("timestamp proposal_payload non valido")

        valid_votes = self._validate_commit_votes(bundle.get("commit_votes") or [])
        witness_node_id, witness_seq = self._validate_witness_frame(
            bundle.get("hardware_witness_frame"), incident_type, proposal_ts
        )

        has_witness = witness_node_id is not None and witness_seq is not None
        consensus_signers_count = len(valid_votes) + (1 if has_witness else 0)
        if not (len(valid_votes) >= 3 or (len(valid_votes) >= 2 and has_witness)):
            raise ValueError("Quorum insufficiente: richiesti 3 commit_votes o >=2 + witness")

        onchain_last_seq = self._query_onchain_last_seq(batch_id)
        canonical_payload_bytes = canonical_json_bytes(proposal)
        canonical_payload_json = canonical_payload_bytes.decode("utf-8")
        quorum_signatures_json = json.dumps(
            {
                "commit_votes": valid_votes,
                "hardware_witness_frame": bundle.get("hardware_witness_frame"),
            },
            sort_keys=True,
            separators=(",", ":"),
        )
        return self._commit_to_sqlite_and_publish(
            batch_id=batch_id,
            incident_round_id=incident_round_id,
            incident_type=incident_type,
            proposal_ts=proposal_ts,
            consensus_signers_count=consensus_signers_count,
            canonical_payload_bytes=canonical_payload_bytes,
            canonical_payload_json=canonical_payload_json,
            quorum_signatures_json=quorum_signatures_json,
            witness_node_id=witness_node_id,
            witness_seq=witness_seq,
            onchain_last_seq=onchain_last_seq,
        )

    def process_tamper_alert(self, alert: dict[str, Any]) -> dict[str, Any]:
        """Directly attest and store a PEP-verified local tamper ALERT (bypassing PBFT consensus)."""
        batch_id = str(alert.get("batch_id", ""))
        node_id = str(alert.get("node_id", ""))
        alert_ts = int(alert.get("timestamp", 0))
        if not batch_id or not node_id or alert_ts <= 0:
            raise ValueError("Alert tamper incompleto (batch_id/node_id/timestamp)")

        bucket = alert_ts // 30
        incident_round_id = hashlib.sha256(
            f"{batch_id}||SENSOR_TAMPER||{node_id}||{bucket}".encode("utf-8")
        ).hexdigest()
        seq_val = alert.get("seq")
        witness_seq = int(seq_val) if isinstance(seq_val, int) and not isinstance(seq_val, bool) else None

        onchain_last_seq = self._query_onchain_last_seq(batch_id)
        canonical_payload_bytes = canonical_json_bytes(alert)
        canonical_payload_json = canonical_payload_bytes.decode("utf-8")
        quorum_signatures_json = json.dumps(
            {
                "tamper_bypass": f"tamper-{node_id}",
                "consensus_signers_count": 3,
                "alert": alert,
            },
            sort_keys=True,
            separators=(",", ":"),
        )
        return self._commit_to_sqlite_and_publish(
            batch_id=batch_id,
            incident_round_id=incident_round_id,
            incident_type="SENSOR_TAMPER",
            proposal_ts=alert_ts,
            consensus_signers_count=3,
            canonical_payload_bytes=canonical_payload_bytes,
            canonical_payload_json=canonical_payload_json,
            quorum_signatures_json=quorum_signatures_json,
            witness_node_id=node_id,
            witness_seq=witness_seq,
            onchain_last_seq=onchain_last_seq,
        )

    def _commit_to_sqlite_and_publish(
        self,
        *,
        batch_id: str,
        incident_round_id: str,
        incident_type: str,
        proposal_ts: int,
        consensus_signers_count: int,
        canonical_payload_bytes: bytes,
        canonical_payload_json: str,
        quorum_signatures_json: str,
        witness_node_id: str | None,
        witness_seq: int | None,
        onchain_last_seq: int,
    ) -> dict[str, Any]:
        incident_type_code = INCIDENT_TYPE_MAP[incident_type]

        with self.storage.begin_immediate() as conn:
            sqlite_last_seq = self.storage.get_last_batch_seq(batch_id, conn=conn)
            batch_seq = max(sqlite_last_seq, onchain_last_seq) + 1

            salt = os.urandom(32)
            telemetry_hash_bytes = hashlib.sha256(canonical_payload_bytes + salt).digest()
            telemetry_hash_hex = "0x" + telemetry_hash_bytes.hex()

            attestation_digest = Web3.keccak(
                abi_encode(
                    ["string", "uint256", "uint8", "bytes32", "uint8", "uint256", "uint256", "address"],
                    [
                        batch_id,
                        batch_seq,
                        incident_type_code,
                        telemetry_hash_bytes,
                        consensus_signers_count,
                        proposal_ts,
                        self.chain_id,
                        self.contract_address,
                    ],
                )
            )
            signed = Account.sign_message(
                encode_defunct(primitive=attestation_digest),
                private_key=self.tee_private_key,
            )
            tee_signature_hex = normalize_0x(signed.signature.hex())

            incident_id = "0x" + Web3.keccak(
                abi_encode(
                    ["string", "uint256", "bytes32", "uint256", "address"],
                    [
                        batch_id,
                        batch_seq,
                        telemetry_hash_bytes,
                        proposal_ts,
                        self.tee_account.address,
                    ],
                )
            ).hex()

            self.storage.insert_pending_incident(
                incident_id=incident_id,
                incident_round_id=incident_round_id,
                batch_id=batch_id,
                batch_seq=batch_seq,
                incident_type=incident_type,
                canonical_payload_json=canonical_payload_json,
                salt_hex=salt.hex(),
                telemetry_hash=telemetry_hash_hex,
                quorum_signatures_json=quorum_signatures_json,
                tee_signature_hex=tee_signature_hex,
                witness_node_id=witness_node_id,
                witness_seq=witness_seq,
                created_at=int(time.time()),
                conn=conn,
            )

        attestation_msg = {
            "batch_id": batch_id,
            "batch_seq": batch_seq,
            "consensus_signers_count": consensus_signers_count,
            "incident_id": incident_id,
            "incident_round_id": incident_round_id,
            "incident_type": incident_type,
            "tee_signature_hex": tee_signature_hex,
            "telemetry_hash": telemetry_hash_hex,
            "timestamp": proposal_ts,
        }
        if self.mqtt_client is not None:
            self.mqtt_client.publish(
                self.attestation_topic,
                json.dumps(attestation_msg, sort_keys=True, separators=(",", ":")),
                qos=1,
            )

        logger.info(
            "Attestazione TEE salvata PENDING: batch=%s seq=%d round=%s",
            batch_id,
            batch_seq,
            incident_round_id,
        )
        return attestation_msg


def _build_mqtt_client(enclave: TeeEnclaveSim) -> mqtt.Client:
    client = mqtt.Client(mqtt.CallbackAPIVersion.VERSION2, client_id="tee-enclave-sim")
    user = os.getenv("MQTT_USER_TEE", "tee_enclave")
    password = os.getenv("MQTT_PASS_TEE", "")
    if user:
        client.username_pw_set(user, password)
    if str(os.getenv("MQTT_TLS_ENABLED", "true")).lower() == "true":
        ca_path = os.getenv("MQTT_CA_CERT_PATH", "./distributed-nodes/certs/ca.crt")
        client.tls_set(ca_certs=ca_path, tls_version=ssl.PROTOCOL_TLS_CLIENT)

    quorum_topic = os.getenv("MQTT_TOPIC_INTERNAL_QUORUM", "iot-security/internal/quorum_bundle")
    alerts_topic = os.getenv("MQTT_TOPIC_VERIFIED_ALERTS", "iot-security/verified/alerts")

    def on_connect(c: mqtt.Client, _userdata: Any, _flags: Any, rc: Any, _props: Any = None) -> None:
        if rc == 0:
            c.subscribe(quorum_topic, qos=1)
            c.subscribe(alerts_topic, qos=1)
            logger.info("Connesso a MQTT, sottoscritto a %s e %s", quorum_topic, alerts_topic)
        else:
            logger.error("Errore connessione MQTT: rc=%s", rc)

    def on_message(_c: mqtt.Client, _userdata: Any, msg: mqtt.MQTTMessage) -> None:
        try:
            payload = json.loads(msg.payload.decode("utf-8"))
            if msg.topic == alerts_topic:
                enclave.process_tamper_alert(payload)
            else:
                enclave.process_quorum_bundle(payload)
        except Exception as exc:
            logger.error("Messaggio scartato (%s): %s", msg.topic, exc)

    client.on_connect = on_connect
    client.on_message = on_message
    enclave.mqtt_client = client
    return client


def main() -> None:
    load_dotenv()
    enclave = TeeEnclaveSim()
    client = _build_mqtt_client(enclave)
    host = os.getenv("MQTT_BROKER_LOCAL_HOST") or os.getenv("MQTT_BROKER_HOST", "127.0.0.1")
    port = int(os.getenv("MQTT_BROKER_PORT", "8883"))
    client.connect(host, port, keepalive=60)
    client.loop_forever()


if __name__ == "__main__":
    main()
