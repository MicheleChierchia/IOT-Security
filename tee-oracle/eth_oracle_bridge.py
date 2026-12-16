import json
import logging
import os
import ssl
import time
from pathlib import Path
from typing import Any

import paho.mqtt.client as mqtt
from dotenv import load_dotenv
from eth_account import Account
from web3 import Web3
from web3.exceptions import ContractLogicError, TransactionNotFound, Web3Exception, Web3RPCError

from offchain_storage import OffchainStorage
from tee_enclave_sim import INCIDENT_TYPE_MAP, load_contract_abi, normalize_0x

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] eth_oracle_bridge: %(message)s",
)
logger = logging.getLogger("eth_oracle_bridge")


class EthOracleBridge:
    """FIFO per-batch Ethereum Oracle bridge committing TEE-attested PENDING incidents on-chain."""

    def __init__(
        self,
        *,
        storage: OffchainStorage | None = None,
        oracle_private_key: str | None = None,
        rpc_url: str | None = None,
        contract_address: str | None = None,
        chain_id: int | None = None,
        abi_path: str | Path | None = None,
        mqtt_client: mqtt.Client | None = None,
        breach_topic: str | None = None,
        max_retries: int = 4,
        base_backoff_sec: float = 0.5,
        tx_timeout_sec: int = 60,
    ) -> None:
        self.storage = storage or OffchainStorage()
        priv = oracle_private_key or os.getenv("ORACLE_PRIVATE_KEY", "")
        if not priv:
            raise ValueError("ORACLE_PRIVATE_KEY mancante")
        self.oracle_private_key = normalize_0x(priv)
        self.oracle_account = Account.from_key(self.oracle_private_key)

        self.rpc_url = rpc_url or os.getenv("ETH_RPC_URL", "http://127.0.0.1:8545")
        addr = contract_address or os.getenv("CONTRACT_ADDRESS", "")
        if not addr:
            raise ValueError("CONTRACT_ADDRESS mancante")
        self.contract_address = Web3.to_checksum_address(addr)
        self.chain_id = int(chain_id if chain_id is not None else os.getenv("ETH_CHAIN_ID", "31337"))

        self.w3 = Web3(Web3.HTTPProvider(self.rpc_url))
        abi = load_contract_abi(abi_path)
        self.contract = self.w3.eth.contract(address=self.contract_address, abi=abi)

        self.mqtt_client = mqtt_client
        self.breach_topic = breach_topic or os.getenv(
            "MQTT_TOPIC_NOTIFICATIONS_BREACH", "iot-security/notifications/breach"
        )
        self.max_retries = max_retries
        self.base_backoff_sec = base_backoff_sec
        self.tx_timeout_sec = tx_timeout_sec

    def _submit_single_record(self, record: dict[str, Any]) -> str:
        payload = json.loads(record["canonical_payload_json"])
        proposal_ts = int(payload["timestamp"])
        incident_type_code = INCIDENT_TYPE_MAP[record["incident_type"]]
        quorum_data = json.loads(record["quorum_signatures_json"])
        if "consensus_signers_count" in quorum_data:
            signers_count = int(quorum_data["consensus_signers_count"])
        else:
            signers_count = len(quorum_data.get("commit_votes", [])) + (
                1 if quorum_data.get("hardware_witness_frame") is not None else 0
            )

        telemetry_hash_bytes = bytes.fromhex(record["telemetry_hash"].removeprefix("0x"))
        tee_sig_bytes = bytes.fromhex(record["tee_signature_hex"].removeprefix("0x"))

        tx_fn = self.contract.functions.commitVerifiedIncident(
            record["batch_id"],
            int(record["batch_seq"]),
            incident_type_code,
            telemetry_hash_bytes,
            signers_count,
            proposal_ts,
            tee_sig_bytes,
        )

        nonce = self.w3.eth.get_transaction_count(self.oracle_account.address, "pending")
        tx_params = tx_fn.build_transaction(
            {
                "from": self.oracle_account.address,
                "nonce": nonce,
                "chainId": self.chain_id,
                "gas": 500_000,
                "gasPrice": self.w3.eth.gas_price,
            }
        )
        signed_tx = self.w3.eth.account.sign_transaction(tx_params, self.oracle_private_key)
        raw_tx = getattr(signed_tx, "raw_transaction", None) or signed_tx.rawTransaction
        tx_hash = self.w3.eth.send_raw_transaction(raw_tx)
        receipt = self.w3.eth.wait_for_transaction_receipt(tx_hash, timeout=self.tx_timeout_sec)

        tx_hash_hex = normalize_0x(tx_hash.hex())
        if int(receipt["status"]) != 1:
            self.storage.mark_failed(record["incident_id"], tx_hash_hex)
            logger.warning(
                "Transazione revertita su chain: incident=%s tx=%s",
                record["incident_id"],
                tx_hash_hex,
            )
            return "FAILED"

        self.storage.mark_confirmed(record["incident_id"], tx_hash_hex)
        if self.mqtt_client is not None:
            breach_event = {
                "batch_id": record["batch_id"],
                "incident_id": record["incident_id"],
                "status": "COMPROMISED",
                "timestamp": int(time.time()),
                "tx_hash": tx_hash_hex,
            }
            self.mqtt_client.publish(
                self.breach_topic,
                json.dumps(breach_event, sort_keys=True, separators=(",", ":")),
                qos=1,
            )

        logger.info(
            "Incidente confermato on-chain: batch=%s seq=%d tx=%s",
            record["batch_id"],
            record["batch_seq"],
            tx_hash_hex,
        )
        return "CONFIRMED"

    @staticmethod
    def _is_deterministic_revert(exc: Exception) -> bool:
        if isinstance(exc, ContractLogicError):
            return True
        if isinstance(exc, Web3RPCError):
            msg = str(exc).lower()
            return "revert" in msg or "vm exception" in msg or "execution reverted" in msg
        return False

    def _process_record_with_retry(self, record: dict[str, Any]) -> str:
        for attempt in range(self.max_retries + 1):
            try:
                return self._submit_single_record(record)
            except (ContractLogicError, Web3RPCError, Web3Exception, TransactionNotFound, OSError, ConnectionError, TimeoutError) as exc:
                if self._is_deterministic_revert(exc):
                    self.storage.mark_failed(record["incident_id"])
                    logger.warning(
                        "Revert deterministico smart contract per incident=%s: %s",
                        record["incident_id"],
                        exc,
                    )
                    return "FAILED"
                if attempt >= self.max_retries:
                    logger.error(
                        "Errore RPC persistente per incident=%s dopo %d tentativi: %s",
                        record["incident_id"],
                        self.max_retries + 1,
                        exc,
                    )
                    raise
                delay = self.base_backoff_sec * (2**attempt)
                logger.warning("Errore RPC transitorio (%s), retry tra %.2fs", exc, delay)
                time.sleep(delay)
        return "FAILED"

    def process_pending_once(self) -> dict[str, int]:
        """Process all PENDING records in strict FIFO batch_seq order per batch_id."""
        stats = {"confirmed": 0, "failed": 0}
        for batch_id in self.storage.get_pending_batches():
            pending_records = self.storage.get_pending_incidents_for_batch(batch_id)
            for record in pending_records:
                outcome = self._process_record_with_retry(record)
                if outcome == "CONFIRMED":
                    stats["confirmed"] += 1
                else:
                    stats["failed"] += 1
        return stats


def _build_mqtt_client(bridge: EthOracleBridge) -> mqtt.Client:
    client = mqtt.Client(mqtt.CallbackAPIVersion.VERSION2, client_id="eth-oracle-bridge")
    user = os.getenv("MQTT_USER_ORACLE", "eth_oracle")
    password = os.getenv("MQTT_PASS_ORACLE", "")
    if user:
        client.username_pw_set(user, password)
    if str(os.getenv("MQTT_TLS_ENABLED", "true")).lower() == "true":
        ca_path = os.getenv("MQTT_CA_CERT_PATH", "./distributed-nodes/certs/ca.crt")
        client.tls_set(ca_certs=ca_path, tls_version=ssl.PROTOCOL_TLS_CLIENT)

    tee_topic = os.getenv("MQTT_TOPIC_INTERNAL_TEE", "iot-security/internal/tee_attestation")

    def on_connect(c: mqtt.Client, _userdata: Any, _flags: Any, rc: Any, _props: Any = None) -> None:
        if rc == 0:
            c.subscribe(tee_topic, qos=1)
            logger.info("Connesso a MQTT, sottoscritto a %s", tee_topic)
        else:
            logger.error("Errore connessione MQTT: rc=%s", rc)

    def on_message(_c: mqtt.Client, _userdata: Any, _msg: mqtt.MQTTMessage) -> None:
        try:
            bridge.process_pending_once()
        except Exception as exc:
            logger.error("Errore elaborazione coda PENDING: %s", exc)

    client.on_connect = on_connect
    client.on_message = on_message
    bridge.mqtt_client = client
    return client


def main() -> None:
    load_dotenv()
    bridge = EthOracleBridge()
    client = _build_mqtt_client(bridge)
    host = os.getenv("MQTT_BROKER_LOCAL_HOST") or os.getenv("MQTT_BROKER_HOST", "127.0.0.1")
    port = int(os.getenv("MQTT_BROKER_PORT", "8883"))
    client.connect(host, port, keepalive=60)
    client.loop_start()
    try:
        while True:
            bridge.process_pending_once()
            time.sleep(2.0)
    except KeyboardInterrupt:
        client.loop_stop()
        client.disconnect()


if __name__ == "__main__":
    main()
