"""Virtual edge validator node (node-1..node-3) with HIL FOLLOW_REAL, fault injection, and PBFT."""

from __future__ import annotations

import json
import logging
import os
import random
import signal
import ssl
import sys
import threading
import time
from pathlib import Path
from typing import Any

import paho.mqtt.client as mqtt
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec
from dotenv import load_dotenv

BASE_DIR = Path(__file__).resolve().parent
if str(BASE_DIR) not in sys.path:
    sys.path.insert(0, str(BASE_DIR))

from access_control_xacml import (
    PolicyDecisionPoint,
    PolicyEnforcementPoint,
    canonical_json_bytes,
    sign_payload_ecdsa,
)
from consensus_bft import PBFTConsensus, compute_incident_round_id, compute_proposal_digest
from failure_detector import HEARTBEAT_INTERVAL_SEC, FailureDetector
from verifiable_credentials import load_vc

logging.basicConfig(
    level=os.getenv("LOG_LEVEL", "INFO").upper(),
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
)
logger = logging.getLogger("node_agent")


def _env_bool(name: str, default: bool) -> bool:
    raw = os.getenv(name)
    if raw is None:
        return default
    return raw.strip().lower() in {"1", "true", "yes", "on"}


class VirtualNodeAgent:
    """Containerized virtual edge node participating in MQTTS telemetry and PBFT consensus."""

    def __init__(self) -> None:
        self.node_id = os.getenv("NODE_ID", "node-1")
        self.creds_dir = Path(os.getenv("CREDENTIALS_DIR", str(BASE_DIR / "credentials")))
        vc = load_vc(self.creds_dir / f"{self.node_id}.vc.json")
        subj = vc["credentialSubject"]
        self.device_id = str(subj["hardwareDeviceId"])
        self.batch_id = os.getenv("BATCH_ID", str(subj["authorizedBatches"][0]))

        key_path = self.creds_dir / f"{self.node_id}_private.pem"
        priv = serialization.load_pem_private_key(key_path.read_bytes(), password=None)
        if not isinstance(priv, ec.EllipticCurvePrivateKey):
            raise TypeError(f"Expected EC private key in {key_path}")
        self.private_key = priv

        self.demo_ignore_temp_excursion = _env_bool("DEMO_IGNORE_TEMP_EXCURSION", True)
        self.enable_fault_control = _env_bool("ENABLE_FAULT_CONTROL", True)

        self.mode = os.getenv("NODE_MODE", "FOLLOW_REAL")
        self.fault_profile: str | None = None
        self.fault_params: dict[str, Any] = {}
        self.fault_until_mono: float | None = None

        self._seq_lock = threading.Lock()
        self._seq_step = 100
        state_dir_env = os.getenv("NODE_STATE_DIR", "")
        self._seq_file: Path | None = Path(state_dir_env) / f"{self.node_id}.seq" if state_dir_env else None
        self._seq = self._load_and_advance_seq_checkpoint()

        self.failure_detector = FailureDetector()
        self.consensus_pdp = PolicyDecisionPoint(credentials_dir=self.creds_dir, enforce_replay=False)
        self.consensus_pep = PolicyEnforcementPoint(self.consensus_pdp)
        self.bft = PBFTConsensus(
            node_id=self.node_id,
            private_key=self.private_key,
            failure_detector=self.failure_detector,
            next_seq_fn=self._next_seq,
            demo_ignore_temp_excursion=self.demo_ignore_temp_excursion,
        )

        # FOLLOW_REAL tracking state from node-0.
        self._state_lock = threading.Lock()
        self._last_nominal_temp_x100: int = 420
        self._tracked_temp_x100: int = 420
        self._tracked_g_mag_mg: int = 1000
        self._tracked_shock_until_mono: float = 0.0
        self._last_node0_ts: float = 0.0
        self._tampered_nodes: set[str] = set()

        self.broker_host = os.getenv("MQTT_BROKER_HOST", "mosquitto")
        self.broker_port = int(os.getenv("MQTT_BROKER_PORT", "8883"))
        self.ca_cert = os.getenv("MQTT_CA_CERT_PATH", str(BASE_DIR / "certs" / "ca.crt"))
        idx = self.node_id.replace("node-", "")
        self.mqtt_user = os.getenv("MQTT_USER", os.getenv(f"MQTT_USER_NODE{idx}", self.node_id))
        self.mqtt_pass = os.getenv("MQTT_PASS", os.getenv(f"MQTT_PASS_NODE{idx}", ""))

        self.client = mqtt.Client(mqtt.CallbackAPIVersion.VERSION2, client_id=f"{self.node_id}_agent")
        self.client.username_pw_set(self.mqtt_user, self.mqtt_pass)
        self.client.tls_set(ca_certs=self.ca_cert, tls_version=ssl.PROTOCOL_TLS_CLIENT)
        self.client.on_connect = self._on_connect
        self.client.on_message = self._on_message
        self._stop_event = threading.Event()

    def _load_and_advance_seq_checkpoint(self) -> int:
        if self._seq_file is None:
            return 0
        self._seq_file.parent.mkdir(parents=True, exist_ok=True)
        base = 0
        if self._seq_file.exists():
            try:
                base = int(self._seq_file.read_text(encoding="utf-8").strip())
            except ValueError:
                base = 0
        self._seq_file.write_text(str(base + self._seq_step), encoding="utf-8")
        return base

    def _next_seq(self) -> int:
        with self._seq_lock:
            self._seq += 1
            if self._seq_file is not None and (self._seq % self._seq_step == 0):
                self._seq_file.write_text(str(self._seq + self._seq_step), encoding="utf-8")
            return self._seq

    def _on_connect(
        self,
        client: mqtt.Client,
        _userdata: object,
        _flags: mqtt.ConnectFlags,
        reason_code: mqtt.ReasonCode,
        _properties: object = None,
    ) -> None:
        if reason_code.is_failure:
            logger.error("%s MQTT connect failed: %s", self.node_id, reason_code)
            return
        client.subscribe("iot-security/verified/telemetry", qos=1)
        client.subscribe("iot-security/consensus", qos=1)
        client.subscribe("iot-security/control/nodes", qos=1)
        logger.info("%s connected to %s:%d (mode=%s demo_ignore_temp=%s)",
                    self.node_id, self.broker_host, self.broker_port, self.mode, self.demo_ignore_temp_excursion)

    def _publish_json(self, topic: str, payload: dict[str, Any]) -> None:
        raw = canonical_json_bytes(payload, exclude_signature=False)
        self.client.publish(topic, payload=raw, qos=1)

    def _handle_control_message(self, data: dict[str, Any]) -> None:
        if not self.enable_fault_control:
            return
        cmd = data.get("command")
        if cmd == "SET_BYZANTINE_COUNT":
            count = max(0, min(3, int(data.get("byzantine_count", 0))))
            fault_order = ("node-3", "node-2", "node-1")
            faulty_nodes = set(fault_order[:count])
            if self.node_id in faulty_nodes:
                self.mode = "FAULT_INJECTION"
                self.fault_profile = str(data.get("fault_profile", "BYZANTINE_FALSE_ALARM"))
                self.fault_params = dict(data.get("params") or {})
                dur = float(self.fault_params.get("duration_seconds", 300))
                self.fault_until_mono = time.monotonic() + dur
                logger.warning(
                    "%s SET_BYZANTINE_COUNT=%d -> FAULT_INJECTION profile=%s dur=%.1fs",
                    self.node_id,
                    count,
                    self.fault_profile,
                    dur,
                )
            else:
                self.mode = str(data.get("normal_mode", "FOLLOW_REAL"))
                self.fault_profile = None
                self.fault_params = {}
                self.fault_until_mono = None
                logger.info("%s SET_BYZANTINE_COUNT=%d -> normal mode=%s", self.node_id, count, self.mode)
            return

        if data.get("target_node") != self.node_id:
            return
        if cmd != "SET_MODE":
            return
        new_mode = str(data.get("mode", "FOLLOW_REAL"))
        self.mode = new_mode
        if new_mode == "FAULT_INJECTION":
            self.fault_profile = data.get("fault_profile")
            self.fault_params = dict(data.get("params") or {})
            dur = float(self.fault_params.get("duration_seconds", 30))
            self.fault_until_mono = time.monotonic() + dur
            logger.warning("%s entered FAULT_INJECTION profile=%s dur=%.1fs", self.node_id, self.fault_profile, dur)
        else:
            self.fault_profile = None
            self.fault_params = {}
            self.fault_until_mono = None
            logger.info("%s switched mode -> %s", self.node_id, self.mode)

    def _handle_verified_telemetry(self, frame: dict[str, Any]) -> None:
        sender = frame.get("node_id")
        flags = frame.get("local_flags", {})
        if isinstance(sender, str):
            self.failure_detector.record_heartbeat(sender)
            if bool(flags.get("sensor_tamper", False)):
                self._tampered_nodes.add(sender)
            else:
                self._tampered_nodes.discard(sender)
        if sender != "node-0":
            return

        with self._state_lock:
            self.bft.update_hardware_witness(frame)
            metrics = frame.get("metrics", {})
            flags = frame.get("local_flags", {})
            delta_x100 = int(metrics.get("delta_temp_x100", 0))
            tamper = bool(flags.get("sensor_tamper", False))

            # Defensive freeze rule: ignore spoofed/tampered node-0 temperature.
            if delta_x100 > 400 or tamper:
                self._tracked_temp_x100 = self._last_nominal_temp_x100
                logger.warning("%s: node-0 tamper/delta>4C detected, freezing thermal tracking", self.node_id)
            else:
                ntc_x100 = int(metrics.get("temp_therm_x100", self._last_nominal_temp_x100))
                self._last_nominal_temp_x100 = ntc_x100
                self._tracked_temp_x100 = ntc_x100

            g_mag = int(metrics.get("g_mag_mg", 1000))
            if g_mag > 1800 or flags.get("shock_detected") is True:
                jitter = random.randint(-100, 100)
                self._tracked_g_mag_mg = max(1850, g_mag + jitter)
                self._tracked_shock_until_mono = time.monotonic() + 2.0
            self._last_node0_ts = time.monotonic()

    def _emit_consensus_outputs(self, msgs: list[dict[str, Any]], bundle: dict[str, Any] | None) -> None:
        for out_msg in msgs:
            to_send = dict(out_msg)
            if self.mode == "FAULT_INJECTION" and self.fault_profile == "INVALID_SIGNATURE":
                to_send["signature_ecdsa"] = "30450221" + ("00" * 64)
            self._publish_json("iot-security/consensus", to_send)
            # Support BYZANTINE_EQUIVOCATION fault profile on PREPARE.
            if (
                self.mode == "FAULT_INJECTION"
                and self.fault_profile == "BYZANTINE_EQUIVOCATION"
                and out_msg.get("msg_type") == "PBFT_PREPARE"
            ):
                conflicting = dict(out_msg)
                conflicting["proposal_digest"] = "f" * 64
                conflicting["seq"] = self._next_seq()
                conflicting = sign_payload_ecdsa(conflicting, self.private_key)
                self._publish_json("iot-security/consensus", conflicting)
                logger.warning("%s: injected BYZANTINE_EQUIVOCATION conflicting PREPARE", self.node_id)

        if bundle is not None and self.mode != "FAULT_INJECTION":
            primary_id = bundle["proposal_payload"].get("primary_node_id")
            if primary_id == self.node_id:
                self._publish_json("iot-security/internal/quorum_bundle", bundle)

    def _on_message(self, _client: mqtt.Client, _userdata: object, msg: mqtt.MQTTMessage) -> None:
        if msg.topic == "iot-security/control/nodes":
            try:
                data = json.loads(msg.payload.decode("utf-8"))
                self._handle_control_message(data)
            except (UnicodeDecodeError, json.JSONDecodeError):
                return
            return

        if msg.topic == "iot-security/verified/telemetry":
            try:
                frame = json.loads(msg.payload.decode("utf-8"))
            except (UnicodeDecodeError, json.JSONDecodeError):
                return
            self._handle_verified_telemetry(frame)
            return

        if msg.topic == "iot-security/consensus":
            if self.mode == "FAULT_INJECTION" and self.fault_profile == "CRASH_SILENT":
                return
            decision, parsed = self.consensus_pep.intercept(msg.topic, msg.payload)
            if not decision.permit or parsed is None:
                return
            sender = parsed.get("node_id")
            if isinstance(sender, str):
                self.failure_detector.record_heartbeat(sender)
            if sender == self.node_id or (isinstance(sender, str) and sender in self._tampered_nodes):
                return
            if self.mode == "FAULT_INJECTION" and self.fault_profile == "BYZANTINE_FALSE_ALARM":
                # Byzantine false-alarm node refuses to attest honest proposals.
                return
            with self._state_lock:
                out_msgs, bundle = self.bft.handle_consensus_message(parsed)
            self._emit_consensus_outputs(out_msgs, bundle)

    def _sample_local_metrics(self) -> tuple[int, int, bool, bool]:
        """Return (temp_x100, g_mag_mg, shock_detected, temp_excursion)."""
        now_mono = time.monotonic()
        if self.mode == "FAULT_INJECTION" and self.fault_until_mono is not None and now_mono > self.fault_until_mono:
            logger.info("%s: FAULT_INJECTION expired, reverting to FOLLOW_REAL", self.node_id)
            self.mode = "FOLLOW_REAL"
            self.fault_profile = None
            self.fault_params = {}
            self.fault_until_mono = None

        if self.mode == "SYNTHETIC_NOMINAL":
            temp_x100 = int(round((4.2 + random.gauss(0.0, 0.15)) * 100))
            g_mag_mg = random.randint(960, 1040)
            temp_exc = (not self.demo_ignore_temp_excursion) and (temp_x100 < 200 or temp_x100 > 800)
            return temp_x100, g_mag_mg, False, temp_exc

        if self.mode == "FAULT_INJECTION" and self.fault_profile == "BYZANTINE_FALSE_ALARM":
            inj_c = float(self.fault_params.get("injected_temp", 15.5))
            return int(round(inj_c * 100)), 1000, False, True

        # FOLLOW_REAL (with 50-150 ms emulation jitter already naturally absorbed or slight sleep).
        with self._state_lock:
            base_temp = self._tracked_temp_x100
            if now_mono <= self._tracked_shock_until_mono:
                g_mag_mg = self._tracked_g_mag_mg
            else:
                g_mag_mg = random.randint(960, 1040)

        temp_x100 = base_temp + int(round(random.gauss(0.0, 0.15) * 100))
        shock = g_mag_mg > 1800
        temp_exc = (not self.demo_ignore_temp_excursion) and (temp_x100 < 200 or temp_x100 > 800)
        return temp_x100, g_mag_mg, shock, temp_exc

    def _tick(self) -> None:
        if self.mode == "FAULT_INJECTION" and self.fault_profile == "CRASH_SILENT":
            if self.fault_until_mono is not None and time.monotonic() <= self.fault_until_mono:
                return
            self.mode = "FOLLOW_REAL"
            self.fault_profile = None
            self.fault_until_mono = None

        temp_x100, g_mag_mg, shock, temp_exc = self._sample_local_metrics()
        now_ts = int(time.time())
        now_mono = time.monotonic()

        with self._state_lock:
            self.bft.update_local_reading(temp_x100, g_mag_mg, now_mono=now_mono)

        telemetry = {
            "batch_id": self.batch_id,
            "device_id": self.device_id,
            "local_flags": {
                "sensor_tamper": False,
                "shock_detected": shock,
                "temp_excursion": temp_exc,
            },
            "metrics": {
                "delta_temp_x100": 0,
                "g_mag_mg": g_mag_mg,
                "temp_dht_x100": temp_x100,
                "temp_therm_x100": temp_x100,
            },
            "msg_type": "TELEMETRY",
            "node_id": self.node_id,
            "seq": self._next_seq(),
            "timestamp": now_ts,
        }
        signed = sign_payload_ecdsa(telemetry, self.private_key)
        if self.mode == "FAULT_INJECTION" and self.fault_profile == "INVALID_SIGNATURE":
            signed["signature_ecdsa"] = "30450221" + ("00" * 64)
        self._publish_json("iot-security/ingress/telemetry", signed)

        incident_type: str | None = None
        if shock:
            incident_type = "SHOCK_TAMPER"
        elif temp_exc:
            incident_type = "TEMP_EXCURSION"

        if incident_type is not None:
            with self._state_lock:
                out_msgs = self.bft.maybe_propose_incident(
                    batch_id=self.batch_id,
                    incident_type=incident_type,
                    g_mag_mg=g_mag_mg,
                    temp_x100=temp_x100,
                    now_ts=now_ts,
                    now_mono=now_mono,
                )
            self._emit_consensus_outputs(out_msgs, None)

        if (
            self.mode == "FAULT_INJECTION"
            and self.fault_profile == "BYZANTINE_FALSE_ALARM"
            and incident_type == "TEMP_EXCURSION"
        ):
            # Also force proposal when testing BYZANTINE_FALSE_ALARM even if not primary.
            round_id = compute_incident_round_id(self.batch_id, "TEMP_EXCURSION", now_ts)
            if round_id not in self.bft.rounds:
                proposal = {
                    "batch_id": self.batch_id,
                    "incident_round_id": round_id,
                    "incident_type": "TEMP_EXCURSION",
                    "primary_node_id": self.node_id,
                    "proposed_g_mag_mg": g_mag_mg,
                    "proposed_temp_x100": temp_x100,
                    "timestamp": now_ts,
                    "view": self.bft.view,
                }
                pre = sign_payload_ecdsa(
                    {
                        "incident_round_id": round_id,
                        "msg_type": "PBFT_PRE_PREPARE",
                        "node_id": self.node_id,
                        "proposal_payload": proposal,
                        "seq": self._next_seq(),
                        "timestamp": now_ts,
                        "view": self.bft.view,
                    },
                    self.private_key,
                )
                self._publish_json("iot-security/consensus", pre)

    def run(self) -> None:
        def _stop(_sig: int, _frame: object) -> None:
            self._stop_event.set()
            self.client.disconnect()

        signal.signal(signal.SIGINT, _stop)
        signal.signal(signal.SIGTERM, _stop)

        self.client.connect(self.broker_host, self.broker_port, keepalive=30)
        self.client.loop_start()
        try:
            while not self._stop_event.is_set():
                self._tick()
                self._stop_event.wait(HEARTBEAT_INTERVAL_SEC)
        finally:
            self.client.loop_stop()


def main() -> None:
    repo_root = BASE_DIR.parent
    env_file = repo_root / ".env"
    if env_file.exists():
        load_dotenv(env_file)
    VirtualNodeAgent().run()


if __name__ == "__main__":
    main()
