"""MQTTS Policy Enforcement Point (PEP/PDP) bridge subscribing to ingress/#."""

from __future__ import annotations

import logging
import os
import signal
import ssl
import sys
from pathlib import Path

import paho.mqtt.client as mqtt
from dotenv import load_dotenv

BASE_DIR = Path(__file__).resolve().parent.parent
if str(BASE_DIR) not in sys.path:
    sys.path.insert(0, str(BASE_DIR))

from access_control_xacml import PolicyDecisionPoint, PolicyEnforcementPoint, SeqStateStore

logging.basicConfig(
    level=os.getenv("LOG_LEVEL", "INFO").upper(),
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
)
logger = logging.getLogger("broker_bridge")

TOPIC_FORWARD_MAP: dict[str, str] = {
    "iot-security/ingress/telemetry": "iot-security/verified/telemetry",
    "iot-security/ingress/alerts": "iot-security/verified/alerts",
}


class BrokerBridge:
    """Subscribes to ingress/#, enforces XACML PDP rules, and forwards verified frames."""

    def __init__(self) -> None:
        creds_dir = Path(os.getenv("CREDENTIALS_DIR", str(BASE_DIR / "credentials")))
        db_path = Path(os.getenv("PEP_STATE_DB", str(Path(__file__).resolve().parent / "pep_state.db")))
        seq_store = SeqStateStore(db_path)
        pdp = PolicyDecisionPoint(credentials_dir=creds_dir, seq_store=seq_store, enforce_replay=True)
        self.pep = PolicyEnforcementPoint(pdp)

        self.broker_host = os.getenv("MQTT_BROKER_HOST", "mosquitto")
        self.broker_port = int(os.getenv("MQTT_BROKER_PORT", "8883"))
        self.ca_cert = os.getenv("MQTT_CA_CERT_PATH", str(BASE_DIR / "certs" / "ca.crt"))
        self.username = os.getenv("MQTT_USER_PEP_PDP", "pep_pdp")
        self.password = os.getenv("MQTT_PASS_PEP_PDP", "")

        self.client = mqtt.Client(mqtt.CallbackAPIVersion.VERSION2, client_id="pep_pdp_bridge")
        self.client.username_pw_set(self.username, self.password)
        self.client.tls_set(ca_certs=self.ca_cert, tls_version=ssl.PROTOCOL_TLS_CLIENT)
        self.client.on_connect = self._on_connect
        self.client.on_message = self._on_message
        self._running = True

    def _on_connect(
        self,
        client: mqtt.Client,
        _userdata: object,
        _flags: mqtt.ConnectFlags,
        reason_code: mqtt.ReasonCode,
        _properties: object = None,
    ) -> None:
        if reason_code.is_failure:
            logger.error("MQTT connection failed: %s", reason_code)
            return
        client.subscribe("iot-security/ingress/#", qos=1)
        logger.info("PEP/PDP bridge connected to %s:%d and subscribed to ingress/#", self.broker_host, self.broker_port)

    def _on_message(self, client: mqtt.Client, _userdata: object, msg: mqtt.MQTTMessage) -> None:
        decision, parsed = self.pep.intercept(msg.topic, msg.payload)
        if not decision.permit or parsed is None:
            return
        target_topic = TOPIC_FORWARD_MAP.get(msg.topic)
        if target_topic is None:
            logger.warning("No forward mapping for permitted topic %s", msg.topic)
            return
        client.publish(target_topic, payload=msg.payload, qos=1)
        logger.debug("Forwarded %s -> %s (node=%s seq=%s)", msg.topic, target_topic, decision.node_id, parsed.get("seq"))

    def run(self) -> None:
        def _stop(_sig: int, _frame: object) -> None:
            self._running = False
            self.client.disconnect()

        signal.signal(signal.SIGINT, _stop)
        signal.signal(signal.SIGTERM, _stop)
        self.client.connect(self.broker_host, self.broker_port, keepalive=30)
        self.client.loop_forever()


def main() -> None:
    repo_root = BASE_DIR.parent
    env_file = repo_root / ".env"
    if env_file.exists():
        load_dotenv(env_file)
    BrokerBridge().run()


if __name__ == "__main__":
    main()
