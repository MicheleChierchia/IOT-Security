import hashlib
import json
import os
import sqlite3
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from eth_account import Account
from web3 import Web3

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT / "tee-oracle"))

from eth_oracle_bridge import EthOracleBridge  # noqa: E402
from offchain_storage import OffchainStorage  # noqa: E402
from tee_enclave_sim import TeeEnclaveSim, canonical_json_bytes  # noqa: E402

# Hardhat local dev accounts (#0..#3, same as .env.example)
ADMIN_KEY = "0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80"
ORACLE_KEY = "0x59c6995e998f97a5a0044966f0945389dc9e86dae88c7a8412f4603b6b78690d"
AUDITOR_KEY = "0x5de4111afa1a4b94908f83103eb1f1706367c2e68ca870fc3fb9a804cdab365a"
TEE_KEY = "0x7c852118294e51e653712a81e05800f419141751be58f605c371e15141b007a6"

RPC_PORT = 18545
RPC_URL = f"http://127.0.0.1:{RPC_PORT}"
CHAIN_ID = 31337
BATCH_ID = "BATCH-2026-BIO-098"


def _sign_der(payload: dict, priv_key: ec.EllipticCurvePrivateKey) -> str:
    unsigned = {k: v for k, v in payload.items() if k != "signature_ecdsa"}
    sig_bytes = priv_key.sign(canonical_json_bytes(unsigned), ec.ECDSA(hashes.SHA256()))
    return sig_bytes.hex()


class Phase2IntegrationTest(unittest.TestCase):
    hardhat_proc: subprocess.Popen | None = None
    w3: Web3
    contract_address: str
    abi: list
    node0_key: ec.EllipticCurvePrivateKey
    node0_pub_hex: str

    @classmethod
    def setUpClass(cls) -> None:
        cls.hardhat_proc = subprocess.Popen(
            ["npx", "hardhat", "node", "--port", str(RPC_PORT)],
            cwd=str(REPO_ROOT / "blockchain-ethereum"),
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )

        cls.w3 = Web3(Web3.HTTPProvider(RPC_URL))
        deadline = time.time() + 20.0
        while time.time() < deadline:
            if cls.w3.is_connected():
                break
            time.sleep(0.25)
        if not cls.w3.is_connected():
            raise RuntimeError("Hardhat node non raggiungibile su 18545")

        artifact_path = (
            REPO_ROOT
            / "blockchain-ethereum"
            / "artifacts"
            / "contracts"
            / "ColdChainAudit.sol"
            / "ColdChainAudit.json"
        )
        artifact = json.loads(artifact_path.read_text(encoding="utf-8"))
        cls.abi = artifact["abi"]
        bytecode = artifact["bytecode"]

        admin = Account.from_key(ADMIN_KEY)
        oracle = Account.from_key(ORACLE_KEY)
        auditor = Account.from_key(AUDITOR_KEY)
        tee = Account.from_key(TEE_KEY)

        factory = cls.w3.eth.contract(abi=cls.abi, bytecode=bytecode)
        tx = factory.constructor(
            admin.address, oracle.address, auditor.address, tee.address
        ).build_transaction(
            {
                "from": admin.address,
                "nonce": cls.w3.eth.get_transaction_count(admin.address),
                "chainId": CHAIN_ID,
                "gas": 3_000_000,
                "gasPrice": cls.w3.eth.gas_price,
            }
        )
        signed = cls.w3.eth.account.sign_transaction(tx, ADMIN_KEY)
        raw_tx = getattr(signed, "raw_transaction", None) or signed.rawTransaction
        receipt = cls.w3.eth.wait_for_transaction_receipt(cls.w3.eth.send_raw_transaction(raw_tx))
        assert receipt["status"] == 1
        cls.contract_address = receipt["contractAddress"]

        contract = cls.w3.eth.contract(address=cls.contract_address, abi=cls.abi)
        reg_tx = contract.functions.registerBatch(
            BATCH_ID, "Milano-Hub-01", 200, 800, 220
        ).build_transaction(
            {
                "from": admin.address,
                "nonce": cls.w3.eth.get_transaction_count(admin.address),
                "chainId": CHAIN_ID,
                "gas": 500_000,
                "gasPrice": cls.w3.eth.gas_price,
            }
        )
        signed_reg = cls.w3.eth.account.sign_transaction(reg_tx, ADMIN_KEY)
        raw_reg = getattr(signed_reg, "raw_transaction", None) or signed_reg.rawTransaction
        reg_receipt = cls.w3.eth.wait_for_transaction_receipt(cls.w3.eth.send_raw_transaction(raw_reg))
        assert reg_receipt["status"] == 1

        cls.node0_key = ec.generate_private_key(ec.SECP256K1())
        pub_bytes = cls.node0_key.public_key().public_bytes(
            encoding=__import__("cryptography.hazmat.primitives.serialization").hazmat.primitives.serialization.Encoding.X962,
            format=__import__("cryptography.hazmat.primitives.serialization").hazmat.primitives.serialization.PublicFormat.UncompressedPoint,
        )
        cls.node0_pub_hex = pub_bytes.hex()

    @classmethod
    def tearDownClass(cls) -> None:
        if cls.hardhat_proc is not None:
            cls.hardhat_proc.terminate()
            cls.hardhat_proc.wait(timeout=5)

    def test_end_to_end_tee_sqlite_and_oracle_commit(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = os.path.join(tmpdir, "audit_store.db")
            storage = OffchainStorage(db_path)
            enclave = TeeEnclaveSim(
                storage=storage,
                tee_private_key=TEE_KEY,
                rpc_url=RPC_URL,
                contract_address=self.contract_address,
                chain_id=CHAIN_ID,
                node_pubkeys={"node-0": self.node0_pub_hex},
            )
            bridge = EthOracleBridge(
                storage=storage,
                oracle_private_key=ORACLE_KEY,
                rpc_url=RPC_URL,
                contract_address=self.contract_address,
                chain_id=CHAIN_ID,
            )

            ts = 1797152430
            bucket = ts // 30
            round_temp = hashlib.sha256(f"{BATCH_ID}|TEMP_EXCURSION|{bucket}".encode()).hexdigest()

            witness_temp = {
                "device_id": "ESP32-NODE-0-A4B7F1",
                "local_flags": {"sensor_tamper": False, "shock_detected": True, "temp_excursion": True},
                "metrics": {"temp_dht_x100": 1140, "temp_therm_x100": 1155},
                "msg_type": "TELEMETRY",
                "node_id": "node-0",
                "seq": 1410,
                "timestamp": ts,
            }
            witness_temp["signature_ecdsa"] = _sign_der(witness_temp, self.node0_key)

            bundle_1 = {
                "incident_round_id": round_temp,
                "proposal_payload": {
                    "batch_id": BATCH_ID,
                    "incident_round_id": round_temp,
                    "incident_type": "TEMP_EXCURSION",
                    "primary_node_id": "node-1",
                    "proposed_g_mag_mg": 995,
                    "proposed_temp_x100": 1150,
                    "timestamp": ts,
                    "view": 0,
                },
                "commit_votes": [
                    {"node_id": "node-1", "seq": 452, "signature_ecdsa": "3045022100aabbccdd"},
                    {"node_id": "node-2", "seq": 422, "signature_ecdsa": "3045022100eeff0011"},
                ],
                "hardware_witness_frame": witness_temp,
            }

            att1 = enclave.process_quorum_bundle(bundle_1)
            self.assertEqual(att1["batch_seq"], 1)
            self.assertEqual(att1["consensus_signers_count"], 3)
            self.assertEqual(len(bytes.fromhex(att1["tee_signature_hex"].removeprefix("0x"))), 65)

            row1 = storage.get_incident(att1["incident_id"])
            self.assertIsNotNone(row1)
            assert row1 is not None
            self.assertEqual(row1["tx_status"], "PENDING")
            expected_hash = (
                "0x"
                + hashlib.sha256(
                    row1["canonical_payload_json"].encode("utf-8") + bytes.fromhex(row1["salt_hex"])
                ).hexdigest()
            )
            self.assertEqual(row1["telemetry_hash"], expected_hash)

            # Duplicate round or duplicate (witness_node_id, witness_seq, incident_type) must fail atomically.
            with self.assertRaises(sqlite3.IntegrityError):
                enclave.process_quorum_bundle(bundle_1)

            round_dup_witness = hashlib.sha256(f"{BATCH_ID}|TEMP_EXCURSION|{bucket + 1}".encode()).hexdigest()
            bundle_dup_witness = {
                **bundle_1,
                "incident_round_id": round_dup_witness,
                "proposal_payload": {**bundle_1["proposal_payload"], "incident_round_id": round_dup_witness},
            }
            with self.assertRaises(sqlite3.IntegrityError):
                enclave.process_quorum_bundle(bundle_dup_witness)

            # Simultaneous SHOCK_TAMPER with same witness_seq=1410 must succeed.
            round_shock = hashlib.sha256(f"{BATCH_ID}|SHOCK_TAMPER|{bucket}".encode()).hexdigest()
            bundle_shock = {
                "incident_round_id": round_shock,
                "proposal_payload": {
                    "batch_id": BATCH_ID,
                    "incident_round_id": round_shock,
                    "incident_type": "SHOCK_TAMPER",
                    "primary_node_id": "node-1",
                    "proposed_g_mag_mg": 2650,
                    "proposed_temp_x100": 1150,
                    "timestamp": ts + 1,
                    "view": 0,
                },
                "commit_votes": bundle_1["commit_votes"],
                "hardware_witness_frame": witness_temp,
            }
            att2 = enclave.process_quorum_bundle(bundle_shock)
            self.assertEqual(att2["batch_seq"], 2)

            # FIFO Oracle bridge commit on local Hardhat node.
            stats = bridge.process_pending_once()
            self.assertEqual(stats, {"confirmed": 2, "failed": 0})

            row1_after = storage.get_incident(att1["incident_id"])
            row2_after = storage.get_incident(att2["incident_id"])
            assert row1_after is not None and row2_after is not None
            self.assertEqual(row1_after["tx_status"], "CONFIRMED")
            self.assertEqual(row2_after["tx_status"], "CONFIRMED")
            self.assertTrue(row1_after["tx_hash"].startswith("0x"))
            self.assertTrue(row2_after["tx_hash"].startswith("0x"))

            contract = self.w3.eth.contract(address=self.contract_address, abi=self.abi)
            self.assertEqual(contract.functions.getLastBatchSeq(BATCH_ID).call(), 2)
            batch_info = contract.functions.getBatch(BATCH_ID).call()
            self.assertEqual(batch_info[5], 1)  # BatchStatus.COMPROMISED
            self.assertEqual(batch_info[7], 2)  # incidentCount == 2

            # GDPR Art. 17 crypto-shredding
            self.assertTrue(storage.crypto_shred(att1["incident_id"]))
            shredded = storage.get_incident(att1["incident_id"])
            assert shredded is not None
            self.assertIsNone(shredded["salt_hex"])
            self.assertIsNone(shredded["canonical_payload_json"])
            self.assertEqual(shredded["telemetry_hash"], att1["telemetry_hash"])

    def test_deterministic_revert_marks_failed_and_advances_fifo(self) -> None:
        batch_id = "BATCH-REVERT-FIFO-01"
        admin = Account.from_key(ADMIN_KEY)
        contract = self.w3.eth.contract(address=self.contract_address, abi=self.abi)
        reg_tx = contract.functions.registerBatch(batch_id, "Roma-Hub-02", 200, 800, 220).build_transaction(
            {
                "from": admin.address,
                "nonce": self.w3.eth.get_transaction_count(admin.address),
                "chainId": CHAIN_ID,
                "gas": 500_000,
                "gasPrice": self.w3.eth.gas_price,
            }
        )
        signed_reg = self.w3.eth.account.sign_transaction(reg_tx, ADMIN_KEY)
        raw_reg = getattr(signed_reg, "raw_transaction", None) or signed_reg.rawTransaction
        self.w3.eth.wait_for_transaction_receipt(self.w3.eth.send_raw_transaction(raw_reg))

        with tempfile.TemporaryDirectory() as tmpdir:
            storage = OffchainStorage(os.path.join(tmpdir, "audit_store.db"))
            bad_enclave = TeeEnclaveSim(
                storage=storage,
                tee_private_key=ORACLE_KEY,  # Wrong TEE signer -> deterministic revert on-chain
                rpc_url=RPC_URL,
                contract_address=self.contract_address,
                chain_id=CHAIN_ID,
                node_pubkeys={"node-0": self.node0_pub_hex},
            )
            good_enclave = TeeEnclaveSim(
                storage=storage,
                tee_private_key=TEE_KEY,
                rpc_url=RPC_URL,
                contract_address=self.contract_address,
                chain_id=CHAIN_ID,
                node_pubkeys={"node-0": self.node0_pub_hex},
            )
            bridge = EthOracleBridge(
                storage=storage,
                oracle_private_key=ORACLE_KEY,
                rpc_url=RPC_URL,
                contract_address=self.contract_address,
                chain_id=CHAIN_ID,
            )

            ts = 1797153000
            bad_round = hashlib.sha256(f"{batch_id}|TEMP_EXCURSION|{ts // 30}".encode()).hexdigest()
            good_round = hashlib.sha256(f"{batch_id}|TEMP_EXCURSION|{(ts + 30) // 30}".encode()).hexdigest()
            votes = [
                {"node_id": "node-1", "seq": 10, "signature_ecdsa": "3045022100aabbccdd"},
                {"node_id": "node-2", "seq": 11, "signature_ecdsa": "3045022100eeff0011"},
                {"node_id": "node-3", "seq": 12, "signature_ecdsa": "304502210011223344"},
            ]

            att_bad = bad_enclave.process_quorum_bundle(
                {
                    "incident_round_id": bad_round,
                    "proposal_payload": {
                        "batch_id": batch_id,
                        "incident_round_id": bad_round,
                        "incident_type": "TEMP_EXCURSION",
                        "timestamp": ts,
                    },
                    "commit_votes": votes,
                }
            )
            att_good = good_enclave.process_quorum_bundle(
                {
                    "incident_round_id": good_round,
                    "proposal_payload": {
                        "batch_id": batch_id,
                        "incident_round_id": good_round,
                        "incident_type": "TEMP_EXCURSION",
                        "timestamp": ts + 30,
                    },
                    "commit_votes": votes,
                }
            )
            self.assertEqual(att_bad["batch_seq"], 1)
            self.assertEqual(att_good["batch_seq"], 2)

            stats = bridge.process_pending_once()
            self.assertEqual(stats, {"confirmed": 1, "failed": 1})

            row_bad = storage.get_incident(att_bad["incident_id"])
            row_good = storage.get_incident(att_good["incident_id"])
            assert row_bad is not None and row_good is not None
            self.assertEqual(row_bad["tx_status"], "FAILED")
            self.assertEqual(row_good["tx_status"], "CONFIRMED")
            self.assertEqual(contract.functions.getLastBatchSeq(batch_id).call(), 2)


if __name__ == "__main__":
    unittest.main()
