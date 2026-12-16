"""Authenticated MQTTS control client for fault injection (0..3 Byzantine nodes) and tamper reset."""

from __future__ import annotations

import json
import logging
import os
import ssl
import time
from pathlib import Path
from typing import Any

import paho.mqtt.publish as publish

logger = logging.getLogger(__name__)

VALID_FAULT_PROFILES: frozenset[str] = frozenset(
    {
        "BYZANTINE_FALSE_ALARM",
        "BYZANTINE_EQUIVOCATION",
        "CRASH_SILENT",
        "INVALID_SIGNATURE",
    }
)
VALID_NORMAL_MODES: frozenset[str] = frozenset({"FOLLOW_REAL", "SYNTHETIC_NOMINAL"})


class ControlClient:
    """Publishes authenticated control commands on iot-security/control/nodes."""

    def __init__(self, repo_root: Path | None = None) -> None:
        self.repo_root = repo_root or Path(__file__).resolve().parent.parent
        self.broker_host = os.getenv("MQTT_BROKER_LOCAL_HOST", "127.0.0.1")
        self.broker_port = int(os.getenv("MQTT_BROKER_PORT", "8883"))
        ca_rel = os.getenv("MQTT_CA_CERT_PATH", "./distributed-nodes/certs/ca.crt")
        ca_path = Path(ca_rel)
        self.ca_cert = str(ca_path if ca_path.is_absolute() else (self.repo_root / ca_path).resolve())
        self.control_topic = os.getenv("MQTT_TOPIC_CONTROL", "iot-security/control/nodes")
        self.username = os.getenv("MQTT_USER_ATTACKER", "attack_launcher")
        self.password = os.getenv("MQTT_PASS_ATTACKER", "")
        self.enabled = os.getenv("ENABLE_FAULT_CONTROL", "true").strip().lower() in {"1", "true", "yes", "on"}

    def _publish(self, payload: dict[str, Any]) -> dict[str, Any]:
        if not self.enabled:
            raise PermissionError("Fault control is disabled (ENABLE_FAULT_CONTROL=false)")
        body = json.dumps(payload, sort_keys=True, separators=(",", ":"))
        publish.single(
            topic=self.control_topic,
            payload=body,
            qos=1,
            hostname=self.broker_host,
            port=self.broker_port,
            auth={"username": self.username, "password": self.password},
            tls={"ca_certs": self.ca_cert, "tls_version": ssl.PROTOCOL_TLS_CLIENT},
        )
        logger.info("Published control command on %s: %s", self.control_topic, body)
        return payload

    def set_byzantine_count(
        self,
        byzantine_count: int,
        fault_profile: str = "BYZANTINE_FALSE_ALARM",
        normal_mode: str = "FOLLOW_REAL",
        injected_temp: float = 15.5,
        duration_seconds: int = 300,
    ) -> dict[str, Any]:
        """Configure how many of node-1..node-3 are faulty/Byzantine (0..3)."""
        if byzantine_count < 0 or byzantine_count > 3:
            raise ValueError("byzantine_count must be between 0 and 3")
        if fault_profile not in VALID_FAULT_PROFILES:
            raise ValueError(f"Unsupported fault_profile: {fault_profile}")
        if normal_mode not in VALID_NORMAL_MODES:
            raise ValueError(f"Unsupported normal_mode: {normal_mode}")

        cmd = {
            "byzantine_count": int(byzantine_count),
            "command": "SET_BYZANTINE_COUNT",
            "fault_profile": fault_profile,
            "normal_mode": normal_mode,
            "params": {
                "duration_seconds": int(duration_seconds),
                "injected_temp": float(injected_temp),
            },
            "timestamp": int(time.time()),
        }
        return self._publish(cmd)

    def reset_tamper(self, target_node: str = "node-0") -> dict[str, Any]:
        """Send authorized RESET_TAMPER command to target_node."""
        cmd = {
            "command": "RESET_TAMPER",
            "target_node": target_node,
            "timestamp": int(time.time()),
        }
        return self._publish(cmd)
