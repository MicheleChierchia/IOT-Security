"""FastAPI local Web Dashboard backend with MQTTS, Web3.py (Hardhat), Fuzzy Risk, and WebSocket."""

from __future__ import annotations

import asyncio
import json
import logging
import os
import ssl
import sys
import threading
import time
from collections import deque
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any

import paho.mqtt.client as mqtt
from dotenv import load_dotenv
from fastapi import FastAPI, HTTPException, WebSocket, WebSocketDisconnect
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field
from web3 import Web3

REPO_ROOT = Path(__file__).resolve().parent.parent
DIST_DIR = REPO_ROOT / "distributed-nodes"
GOV_DIR = REPO_ROOT / "docs-governance"
DASH_DIR = Path(__file__).resolve().parent

for p in (str(DIST_DIR), str(GOV_DIR), str(DASH_DIR)):
    if p not in sys.path:
        sys.path.insert(0, p)

if (REPO_ROOT / ".env").exists():
    load_dotenv(REPO_ROOT / ".env")

from control_client import ControlClient
from failure_detector import FailureDetector, PeerStatus
from fuzzy_risk_engine import FuzzyRiskEngine, classify_signal_reliability

logging.basicConfig(
    level=os.getenv("LOG_LEVEL", "INFO").upper(),
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
)
logger = logging.getLogger("dashboard_web")

BATCH_STATUS_NAMES: dict[int, str] = {
    0: "ACTIVE",
    1: "COMPROMISED",
    2: "COMPLETED",
    3: "AUDITED",
}
BATCH_STATUS_CODES: dict[str, int] = {v: k for k, v in BATCH_STATUS_NAMES.items()}
INCIDENT_TYPE_NAMES: dict[int, str] = {
    0: "TEMP_EXCURSION",
    1: "SHOCK_TAMPER",
    2: "SENSOR_TAMPER",
}

MINIMAL_ABI: list[dict[str, Any]] = [
    {
        "inputs": [{"internalType": "string", "name": "batchId", "type": "string"}],
        "name": "getBatch",
        "outputs": [
            {
                "components": [
                    {"internalType": "string", "name": "batchId", "type": "string"},
                    {"internalType": "int16", "name": "minTempC_x100", "type": "int16"},
                    {"internalType": "int16", "name": "maxTempC_x100", "type": "int16"},
                    {"internalType": "uint16", "name": "maxGForce_x100", "type": "uint16"},
                    {"internalType": "uint8", "name": "status", "type": "uint8"},
                    {"internalType": "uint32", "name": "incidentCount", "type": "uint32"},
                    {"internalType": "uint256", "name": "createdAt", "type": "uint256"},
                ],
                "internalType": "struct ColdChainAudit.ShipmentBatch",
                "name": "",
                "type": "tuple",
            }
        ],
        "stateMutability": "view",
        "type": "function",
    },
    {
        "inputs": [{"internalType": "string", "name": "batchId", "type": "string"}],
        "name": "getLastBatchSeq",
        "outputs": [{"internalType": "uint32", "name": "", "type": "uint32"}],
        "stateMutability": "view",
        "type": "function",
    },
    {
        "inputs": [{"internalType": "string", "name": "batchId", "type": "string"}],
        "name": "getBatchIncidentHistory",
        "outputs": [{"internalType": "bytes32[]", "name": "", "type": "bytes32[]"}],
        "stateMutability": "view",
        "type": "function",
    },
    {
        "inputs": [{"internalType": "bytes32", "name": "incidentId", "type": "bytes32"}],
        "name": "getIncident",
        "outputs": [
            {
                "components": [
                    {"internalType": "bytes32", "name": "incidentId", "type": "bytes32"},
                    {"internalType": "string", "name": "batchId", "type": "string"},
                    {"internalType": "uint32", "name": "batchSeq", "type": "uint32"},
                    {"internalType": "string", "name": "incidentType", "type": "string"},
                    {"internalType": "bytes32", "name": "telemetryHash", "type": "bytes32"},
                    {"internalType": "uint8", "name": "consensusSignersCount", "type": "uint8"},
                    {"internalType": "uint256", "name": "timestamp", "type": "uint256"},
                    {"internalType": "address", "name": "reporterOracle", "type": "address"},
                    {"internalType": "address", "name": "verifiedTeeSigner", "type": "address"},
                ],
                "internalType": "struct ColdChainAudit.VerifiedIncident",
                "name": "",
                "type": "tuple",
            }
        ],
        "stateMutability": "view",
        "type": "function",
    },
    {
        "inputs": [
            {"internalType": "string", "name": "batchId", "type": "string"},
            {"internalType": "uint8", "name": "newStatus", "type": "uint8"},
        ],
        "name": "resolveOrAuditBatch",
        "outputs": [],
        "stateMutability": "nonpayable",
        "type": "function",
    },
    {
        "anonymous": False,
        "inputs": [
            {"indexed": True, "internalType": "bytes32", "name": "incidentId", "type": "bytes32"},
            {"indexed": True, "internalType": "string", "name": "batchId", "type": "string"},
            {"indexed": False, "internalType": "uint32", "name": "batchSeq", "type": "uint32"},
            {"indexed": False, "internalType": "string", "name": "incidentType", "type": "string"},
            {"indexed": False, "internalType": "bytes32", "name": "telemetryHash", "type": "bytes32"},
            {"indexed": False, "internalType": "uint8", "name": "consensusSignersCount", "type": "uint8"},
            {"indexed": False, "internalType": "uint256", "name": "timestamp", "type": "uint256"},
        ],
        "name": "IncidentCommitted",
        "type": "event",
    },
]


class ByzantineControlRequest(BaseModel):
    byzantine_count: int = Field(ge=0, le=3)
    fault_profile: str = "BYZANTINE_FALSE_ALARM"
    normal_mode: str = "FOLLOW_REAL"
    injected_temp: float = 15.5
    duration_seconds: int = Field(default=300, ge=5, le=3600)


class AssetCriticalityRequest(BaseModel):
    asset_criticality: str = Field(pattern="^(Bassa|Media|Alta)$")


class FriaAuditRequest(BaseModel):
    batch_id: str = "BATCH-2026-BIO-098"
    new_status: str = Field(default="AUDITED", pattern="^(AUDITED|COMPLETED)$")


class DashboardState:
    """Thread-safe shared state for MQTT telemetry, Failure Detector, Fuzzy Risk, and Hardhat."""

    def __init__(self) -> None:
        self.lock = threading.Lock()
        self.batch_id = os.getenv("BATCH_ID", "BATCH-2026-BIO-098")
        self.demo_ignore_temp = os.getenv("DEMO_IGNORE_TEMP_EXCURSION", "true").strip().lower() in {
            "1", "true", "yes", "on"
        }
        self.asset_criticality = "Alta"
        self.byzantine_count = 0
        self.fault_profile = "BYZANTINE_FALSE_ALARM"
        self.normal_mode = "FOLLOW_REAL"

        self.failure_detector = FailureDetector()
        self.fuzzy_engine = FuzzyRiskEngine()
        self.control_client = ControlClient(repo_root=REPO_ROOT)

        self.nodes: dict[str, dict[str, Any]] = {
            nid: {
                "node_id": nid,
                "device_id": "-",
                "seq": 0,
                "temp_dht_c": None,
                "temp_ntc_c": None,
                "delta_temp_c": None,
                "g_mag_g": None,
                "sensor_tamper": False,
                "shock_detected": False,
                "temp_excursion": False,
                "local_warning": False,
                "timestamp": None,
            }
            for nid in ("node-0", "node-1", "node-2", "node-3")
        }
        self.events: deque[dict[str, Any]] = deque(maxlen=60)
        self.mqtt_connected = False
        self.sig_or_equivocation_error = False

        self.eth_rpc_url = os.getenv("ETH_RPC_URL", "http://127.0.0.1:8545")
        self.contract_address = os.getenv("CONTRACT_ADDRESS", "")
        self.auditor_private_key = os.getenv("AUDITOR_PRIVATE_KEY", "")
        self.chain_id = int(os.getenv("ETH_CHAIN_ID", "31337"))
        self._abi = self._load_abi()

        self._mqtt_client: mqtt.Client | None = None

    def _load_abi(self) -> list[dict[str, Any]]:
        artifact = REPO_ROOT / "blockchain-ethereum" / "artifacts" / "contracts" / "ColdChainAudit.sol" / "ColdChainAudit.json"
        if artifact.exists():
            try:
                return json.loads(artifact.read_text(encoding="utf-8"))["abi"]
            except (KeyError, json.JSONDecodeError):
                pass
        return MINIMAL_ABI

    def _push_event(self, category: str, message: str, detail: dict[str, Any] | None = None) -> None:
        self.events.appendleft(
            {
                "time": time.strftime("%H:%M:%S"),
                "category": category,
                "message": message,
                "detail": detail or {},
            }
        )

    def start_mqtt(self) -> None:
        broker_host = os.getenv("MQTT_BROKER_LOCAL_HOST", "127.0.0.1")
        broker_port = int(os.getenv("MQTT_BROKER_PORT", "8883"))
        ca_rel = os.getenv("MQTT_CA_CERT_PATH", "./distributed-nodes/certs/ca.crt")
        ca_path = Path(ca_rel)
        ca_cert = str(ca_path if ca_path.is_absolute() else (REPO_ROOT / ca_path).resolve())
        user = os.getenv("MQTT_USER_MONITOR", "cli_monitor")
        password = os.getenv("MQTT_PASS_MONITOR", "")

        client = mqtt.Client(mqtt.CallbackAPIVersion.VERSION2, client_id="web_dashboard_monitor")
        client.username_pw_set(user, password)
        if Path(ca_cert).exists():
            client.tls_set(ca_certs=ca_cert, tls_version=ssl.PROTOCOL_TLS_CLIENT)

        def on_connect(c: mqtt.Client, _u: object, _f: mqtt.ConnectFlags, rc: mqtt.ReasonCode, _p: object = None) -> None:
            with self.lock:
                self.mqtt_connected = not rc.is_failure
            if not rc.is_failure:
                c.subscribe("iot-security/verified/#", qos=1)
                c.subscribe("iot-security/consensus", qos=1)
                c.subscribe("iot-security/notifications/breach", qos=1)
                c.subscribe("iot-security/control/nodes", qos=1)
                logger.info("Dashboard MQTT monitor connected to %s:%d", broker_host, broker_port)

        def on_disconnect(_c: mqtt.Client, _u: object, _f: object, _rc: object, _p: object = None) -> None:
            with self.lock:
                self.mqtt_connected = False

        def on_message(_c: mqtt.Client, _u: object, msg: mqtt.MQTTMessage) -> None:
            try:
                data = json.loads(msg.payload.decode("utf-8"))
            except (UnicodeDecodeError, json.JSONDecodeError):
                return
            self._handle_mqtt_message(msg.topic, data)

        client.on_connect = on_connect
        client.on_disconnect = on_disconnect
        client.on_message = on_message
        self._mqtt_client = client
        try:
            client.connect_async(broker_host, broker_port, keepalive=30)
            client.loop_start()
        except Exception as exc:
            logger.warning("MQTT monitor connect_async failed: %s", exc)

    def stop_mqtt(self) -> None:
        if self._mqtt_client is not None:
            self._mqtt_client.loop_stop()
            self._mqtt_client.disconnect()

    def _handle_mqtt_message(self, topic: str, data: dict[str, Any]) -> None:
        with self.lock:
            if topic == "iot-security/verified/telemetry":
                nid = str(data.get("node_id", ""))
                if nid in self.nodes:
                    self.failure_detector.record_heartbeat(nid)
                    m = data.get("metrics", {})
                    f = data.get("local_flags", {})
                    delta_c = round(int(m.get("delta_temp_x100", 0)) / 100.0, 2)
                    self.nodes[nid].update(
                        {
                            "device_id": data.get("device_id", "-"),
                            "seq": data.get("seq", 0),
                            "temp_dht_c": round(int(m.get("temp_dht_x100", 0)) / 100.0, 2),
                            "temp_ntc_c": round(int(m.get("temp_therm_x100", 0)) / 100.0, 2),
                            "delta_temp_c": delta_c,
                            "g_mag_g": round(int(m.get("g_mag_mg", 1000)) / 1000.0, 2),
                            "sensor_tamper": bool(f.get("sensor_tamper", False)),
                            "shock_detected": bool(f.get("shock_detected", False)),
                            "temp_excursion": bool(f.get("temp_excursion", False)),
                            "local_warning": delta_c > 4.0 and not bool(f.get("sensor_tamper", False)),
                            "timestamp": data.get("timestamp"),
                        }
                    )
            elif topic == "iot-security/verified/alerts":
                self._push_event(
                    "ALERT",
                    f"{data.get('node_id')} {data.get('alert_reason', 'ALERT')} (seq={data.get('seq')})",
                    data,
                )
            elif topic == "iot-security/consensus":
                mtype = str(data.get("msg_type", "PBFT"))
                nid = str(data.get("node_id", "?"))
                rid = str(data.get("incident_round_id", ""))[:10]
                self._push_event("PBFT", f"{mtype} from {nid} view={data.get('view')} round={rid}", data)
            elif topic == "iot-security/notifications/breach":
                self._push_event(
                    "BREACH",
                    f"On-chain COMPROMISED batch={data.get('batch_id')} tx={str(data.get('tx_hash', ''))[:14]}...",
                    data,
                )
            elif topic == "iot-security/control/nodes":
                self._push_event("CONTROL", f"Command {data.get('command')} sent", data)

    def read_blockchain_snapshot(self) -> dict[str, Any]:
        """Read batch status, lastBatchSeq, indexed events, and incidents from Hardhat RPC."""
        if not self.contract_address:
            return {"connected": False, "error": "CONTRACT_ADDRESS not set"}
        try:
            w3 = Web3(Web3.HTTPProvider(self.eth_rpc_url, request_kwargs={"timeout": 2}))
            if not w3.is_connected():
                return {"connected": False, "error": f"RPC unreachable ({self.eth_rpc_url})"}
            contract = w3.eth.contract(
                address=Web3.to_checksum_address(self.contract_address),
                abi=self._abi,
            )
            batch_row = contract.functions.getBatch(self.batch_id).call()
            status_code = int(batch_row[5])
            incident_count = int(batch_row[7])
            last_seq = int(contract.functions.getLastBatchSeq(self.batch_id).call())
            incident_ids = contract.functions.getBatchIncidentHistory(self.batch_id).call()

            incidents: list[dict[str, Any]] = []
            for inc_id in incident_ids[-10:]:
                inc = contract.functions.getIncident(inc_id).call()
                incidents.append(
                    {
                        "incident_id": Web3.to_hex(inc[0]),
                        "batch_id": inc[1],
                        "batch_seq": int(inc[2]),
                        "incident_type": INCIDENT_TYPE_NAMES.get(int(inc[3]), str(inc[3])),
                        "telemetry_hash": Web3.to_hex(inc[4]),
                        "consensus_signers_count": int(inc[5]),
                        "timestamp": int(inc[6]),
                        "reporter_oracle": inc[7],
                        "verified_tee_signer": inc[8],
                    }
                )

            # Filter indexed IncidentCommitted events by keccak256(batchId).
            batch_topic = Web3.keccak(text=self.batch_id).hex()
            event_sig = Web3.keccak(
                text="IncidentCommitted(bytes32,string,uint32,string,bytes32,uint8,uint256)"
            ).hex()
            logs = w3.eth.get_logs(
                {
                    "address": Web3.to_checksum_address(self.contract_address),
                    "fromBlock": 0,
                    "toBlock": "latest",
                    "topics": [event_sig, None, batch_topic],
                }
            )

            return {
                "connected": True,
                "chain_id": w3.eth.chain_id,
                "contract_address": self.contract_address,
                "batch_id": self.batch_id,
                "status": BATCH_STATUS_NAMES.get(status_code, str(status_code)),
                "last_batch_seq": last_seq,
                "incident_count": incident_count,
                "indexed_events_count": len(logs),
                "incidents": incidents,
            }
        except Exception as exc:
            return {"connected": False, "error": str(exc)}

    def execute_fria_audit(self, batch_id: str, new_status: str) -> dict[str, Any]:
        """Invoke resolveOrAuditBatch() on ColdChainAudit.sol using AUDITOR_PRIVATE_KEY."""
        if not self.contract_address or not self.auditor_private_key:
            raise RuntimeError("CONTRACT_ADDRESS or AUDITOR_PRIVATE_KEY not configured")
        w3 = Web3(Web3.HTTPProvider(self.eth_rpc_url, request_kwargs={"timeout": 5}))
        if not w3.is_connected():
            raise RuntimeError(f"Hardhat RPC unreachable at {self.eth_rpc_url}")
        acct = w3.eth.account.from_key(self.auditor_private_key)
        contract = w3.eth.contract(
            address=Web3.to_checksum_address(self.contract_address),
            abi=self._abi,
        )
        status_int = BATCH_STATUS_CODES[new_status]
        tx = contract.functions.resolveOrAuditBatch(batch_id, status_int).build_transaction(
            {
                "from": acct.address,
                "nonce": w3.eth.get_transaction_count(acct.address),
                "chainId": self.chain_id,
                "gas": 300000,
                "gasPrice": w3.eth.gas_price,
            }
        )
        signed = acct.sign_transaction(tx)
        tx_hash = w3.eth.send_raw_transaction(signed.raw_transaction)
        receipt = w3.eth.wait_for_transaction_receipt(tx_hash, timeout=15)
        if receipt.status != 1:
            raise RuntimeError("Transaction reverted on-chain")
        tx_hex = Web3.to_hex(tx_hash)
        with self.lock:
            self._push_event("FRIA", f"resolveOrAuditBatch({batch_id}, {new_status}) tx={tx_hex[:14]}...")
        return {"tx_hash": tx_hex, "batch_id": batch_id, "new_status": new_status}

    def snapshot(self) -> dict[str, Any]:
        with self.lock:
            statuses = self.failure_detector.evaluate()
            dead_count = sum(1 for s in statuses.values() if s == PeerStatus.DEAD)
            suspected_count = sum(1 for s in statuses.values() if s == PeerStatus.SUSPECTED)

            node_list = []
            any_tamper = False
            any_warning = False
            max_g = 1.0
            rep_temp = 4.2
            for nid in ("node-0", "node-1", "node-2", "node-3"):
                entry = dict(self.nodes[nid])
                entry["liveness"] = statuses[nid].value
                node_list.append(entry)
                if entry["sensor_tamper"]:
                    any_tamper = True
                if entry["local_warning"]:
                    any_warning = True
                if entry["g_mag_g"] is not None and entry["g_mag_g"] > max_g:
                    max_g = float(entry["g_mag_g"])
                if nid == "node-0" and entry["temp_ntc_c"] is not None:
                    rep_temp = float(entry["temp_ntc_c"])

            reliability = classify_signal_reliability(
                dead_count=dead_count,
                suspected_count=suspected_count,
                local_warning=any_warning,
                sensor_tamper=any_tamper,
                sig_or_equivocation_error=self.sig_or_equivocation_error,
                dissenting_count=self.byzantine_count,
            )
            fuzzy = self.fuzzy_engine.evaluate(
                temp_c=rep_temp,
                g_mag=max_g,
                asset_criticality=self.asset_criticality,
                signal_reliability=reliability,
                ignore_temp_for_demo=self.demo_ignore_temp,
            )

            return {
                "timestamp": int(time.time()),
                "mqtt_connected": self.mqtt_connected,
                "fault_control_enabled": self.control_client.enabled,
                "byzantine_count": self.byzantine_count,
                "fault_profile": self.fault_profile,
                "normal_mode": self.normal_mode,
                "quorum_capacity_ok": self.failure_detector.has_quorum_capacity(),
                "nodes": node_list,
                "fuzzy": {
                    "risk_index": fuzzy.risk_index,
                    "risk_class": fuzzy.risk_class,
                    "recommendation": fuzzy.recommendation,
                    "physical_exposure": fuzzy.physical_exposure,
                    "sev_temp": fuzzy.sev_temp,
                    "sev_shock": fuzzy.sev_shock,
                    "asset_criticality": fuzzy.asset_criticality,
                    "signal_reliability": fuzzy.signal_reliability,
                },
                "events": list(self.events),
            }


state = DashboardState()


@asynccontextmanager
async def lifespan(_app: FastAPI):
    state.start_mqtt()
    yield
    state.stop_mqtt()


app = FastAPI(title="IOT-Security Cold-Chain Dashboard", lifespan=lifespan)
app.mount("/static", StaticFiles(directory=str(DASH_DIR / "static")), name="static")


@app.get("/")
def index() -> FileResponse:
    return FileResponse(DASH_DIR / "static" / "index.html")


@app.get("/api/state")
def get_state() -> dict[str, Any]:
    snap = state.snapshot()
    snap["blockchain"] = state.read_blockchain_snapshot()
    return snap


@app.post("/api/control/byzantine")
def set_byzantine(req: ByzantineControlRequest) -> dict[str, Any]:
    try:
        cmd = state.control_client.set_byzantine_count(
            byzantine_count=req.byzantine_count,
            fault_profile=req.fault_profile,
            normal_mode=req.normal_mode,
            injected_temp=req.injected_temp,
            duration_seconds=req.duration_seconds,
        )
    except PermissionError as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from exc
    except Exception as exc:
        raise HTTPException(status_code=500, detail=str(exc)) from exc

    with state.lock:
        state.byzantine_count = req.byzantine_count
        state.fault_profile = req.fault_profile
        state.normal_mode = req.normal_mode
    return {"status": "ok", "command": cmd}


@app.post("/api/control/reset-tamper")
def reset_tamper() -> dict[str, Any]:
    try:
        cmd = state.control_client.reset_tamper("node-0")
    except PermissionError as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from exc
    except Exception as exc:
        raise HTTPException(status_code=500, detail=str(exc)) from exc
    return {"status": "ok", "command": cmd}


@app.post("/api/config/asset-criticality")
def set_asset_criticality(req: AssetCriticalityRequest) -> dict[str, Any]:
    with state.lock:
        state.asset_criticality = req.asset_criticality
    return {"status": "ok", "asset_criticality": req.asset_criticality}


@app.post("/api/fria/audit")
def fria_audit(req: FriaAuditRequest) -> dict[str, Any]:
    try:
        return state.execute_fria_audit(req.batch_id, req.new_status)
    except Exception as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@app.websocket("/ws")
async def ws_stream(websocket: WebSocket) -> None:
    await websocket.accept()
    try:
        while True:
            snap = state.snapshot()
            snap["blockchain"] = await asyncio.to_thread(state.read_blockchain_snapshot)
            await websocket.send_json(snap)
            await asyncio.sleep(1.0)
    except WebSocketDisconnect:
        return
