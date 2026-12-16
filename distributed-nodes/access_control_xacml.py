"""XACML-style PEP/PDP access control with W3C Verifiable Credentials and SQLite anti-replay."""

from __future__ import annotations

import copy
import json
import logging
import os
import sqlite3
import time
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec

from verifiable_credentials import (
    load_issuer_public_key,
    load_vc,
    verify_vc_es256k,
    verify_vc_expiration,
)

logger = logging.getLogger(__name__)

ALLOWED_DEVICE_ROLES: frozenset[str] = frozenset({"PHYSICAL_EDGE", "VIRTUAL_EDGE"})
DEFAULT_FRESHNESS_WINDOW_SEC: int = 15

TOPIC_MSG_TYPE_MAP: dict[str, frozenset[str]] = {
    "iot-security/ingress/telemetry": frozenset({"TELEMETRY", "HEARTBEAT"}),
    "iot-security/verified/telemetry": frozenset({"TELEMETRY", "HEARTBEAT"}),
    "iot-security/ingress/alerts": frozenset({"ALERT"}),
    "iot-security/verified/alerts": frozenset({"ALERT"}),
    "iot-security/consensus": frozenset(
        {"PBFT_PRE_PREPARE", "PBFT_PREPARE", "PBFT_COMMIT", "PBFT_VIEW_CHANGE"}
    ),
}

DEVICE_ID_REQUIRED_TYPES: frozenset[str] = frozenset({"TELEMETRY", "ALERT", "HEARTBEAT"})
BATCH_ID_REQUIRED_TYPES: frozenset[str] = frozenset({"TELEMETRY", "ALERT", "PBFT_PRE_PREPARE"})


def canonical_json_bytes(payload: dict[str, Any], exclude_signature: bool = True) -> bytes:
    """Serialize a dict as compact canonical JSON with recursively sorted keys."""
    doc = copy.deepcopy(payload)
    if exclude_signature:
        doc.pop("signature_ecdsa", None)
    return json.dumps(doc, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def public_key_from_uncompressed_hex(public_key_hex: str) -> ec.EllipticCurvePublicKey:
    """Load a secp256k1 public key from uncompressed hex (0x04... or 04...)."""
    cleaned = public_key_hex.strip().lower()
    if cleaned.startswith("0x"):
        cleaned = cleaned[2:]
    raw = bytes.fromhex(cleaned)
    return ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256K1(), raw)


def verify_node_ecdsa_signature(payload: dict[str, Any], public_key_hex: str) -> bool:
    """Verify ASN.1 DER hex ECDSA secp256k1 signature over canonical payload bytes."""
    sig_hex = payload.get("signature_ecdsa")
    if not isinstance(sig_hex, str) or not sig_hex:
        return False
    try:
        der_sig = bytes.fromhex(sig_hex.removeprefix("0x"))
        pub_key = public_key_from_uncompressed_hex(public_key_hex)
        canonical_bytes = canonical_json_bytes(payload, exclude_signature=True)
        pub_key.verify(der_sig, canonical_bytes, ec.ECDSA(hashes.SHA256()))
        return True
    except (ValueError, InvalidSignature):
        return False


def sign_payload_ecdsa(payload: dict[str, Any], private_key: ec.EllipticCurvePrivateKey) -> dict[str, Any]:
    """Sign canonical JSON bytes (without signature_ecdsa) and attach DER hex signature."""
    signed = copy.deepcopy(payload)
    signed.pop("signature_ecdsa", None)
    canonical_bytes = canonical_json_bytes(signed, exclude_signature=True)
    der_sig = private_key.sign(canonical_bytes, ec.ECDSA(hashes.SHA256()))
    signed["signature_ecdsa"] = der_sig.hex()
    return signed


class SeqStateStore:
    """SQLite-backed monotonic sequence store keyed by (node_id, msg_type)."""

    def __init__(self, db_path: str | Path) -> None:
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._init_schema()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(str(self.db_path), isolation_level=None, timeout=10.0)
        conn.execute("PRAGMA journal_mode=WAL;")
        return conn

    def _init_schema(self) -> None:
        with self._connect() as conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS seq_state (
                    node_id TEXT NOT NULL,
                    msg_type TEXT NOT NULL,
                    last_seq INTEGER NOT NULL,
                    PRIMARY KEY (node_id, msg_type)
                )
                """
            )

    def get_last_seq(self, node_id: str, msg_type: str) -> int:
        with self._connect() as conn:
            row = conn.execute(
                "SELECT last_seq FROM seq_state WHERE node_id = ? AND msg_type = ?",
                (node_id, msg_type),
            ).fetchone()
            return int(row[0]) if row is not None else -1

    def check_and_advance(self, node_id: str, msg_type: str, seq: int) -> bool:
        """Atomically verify seq > last_seq and persist the new last_seq."""
        conn = self._connect()
        try:
            conn.execute("BEGIN IMMEDIATE")
            row = conn.execute(
                "SELECT last_seq FROM seq_state WHERE node_id = ? AND msg_type = ?",
                (node_id, msg_type),
            ).fetchone()
            last_seq = int(row[0]) if row is not None else -1
            if seq <= last_seq:
                conn.execute("ROLLBACK")
                return False
            conn.execute(
                """
                INSERT INTO seq_state (node_id, msg_type, last_seq)
                VALUES (?, ?, ?)
                ON CONFLICT(node_id, msg_type) DO UPDATE SET last_seq = excluded.last_seq
                """,
                (node_id, msg_type, seq),
            )
            conn.execute("COMMIT")
            return True
        except Exception:
            conn.execute("ROLLBACK")
            raise
        finally:
            conn.close()


@dataclass(frozen=True)
class AccessDecision:
    """Result of an XACML PDP evaluation."""

    permit: bool
    reason: str
    node_id: str | None = None
    msg_type: str | None = None


class PolicyDecisionPoint:
    """XACML PDP validating W3C VCs, firmware whitelist, freshness, ECDSA, and anti-replay."""

    def __init__(
        self,
        credentials_dir: str | Path,
        firmware_whitelist: set[str] | None = None,
        seq_store: SeqStateStore | None = None,
        freshness_window_sec: int = DEFAULT_FRESHNESS_WINDOW_SEC,
        enforce_replay: bool = True,
    ) -> None:
        self.credentials_dir = Path(credentials_dir)
        self.freshness_window_sec = freshness_window_sec
        self.enforce_replay = enforce_replay
        self.seq_store = seq_store

        if firmware_whitelist is not None:
            self.firmware_whitelist = {h.strip().lower() for h in firmware_whitelist if h.strip()}
        else:
            raw_wl = os.getenv("FIRMWARE_WHITELIST", "")
            self.firmware_whitelist = {h.strip().lower() for h in raw_wl.split(",") if h.strip()}

        issuer_pub_path = self.credentials_dir / "issuer_public.pem"
        self.issuer_public_key = load_issuer_public_key(issuer_pub_path)
        self.vcs: dict[str, dict[str, Any]] = {}
        self.reload_credentials()

    def reload_credentials(self) -> None:
        """Load all *.vc.json documents from credentials_dir indexed by nodeId."""
        loaded: dict[str, dict[str, Any]] = {}
        for vc_file in sorted(self.credentials_dir.glob("*.vc.json")):
            vc = load_vc(vc_file)
            subj = vc.get("credentialSubject", {})
            node_id = subj.get("nodeId")
            if isinstance(node_id, str) and node_id:
                loaded[node_id] = vc
        self.vcs = loaded

    def _validate_vc(self, vc: dict[str, Any], now_dt: datetime) -> tuple[bool, str]:
        if not verify_vc_es256k(vc, self.issuer_public_key):
            return False, "invalid_vc_issuer_signature"
        if not verify_vc_expiration(vc, now=now_dt):
            return False, "vc_expired"
        subj = vc.get("credentialSubject")
        if not isinstance(subj, dict):
            return False, "missing_credential_subject"
        role = subj.get("deviceRole")
        if role not in ALLOWED_DEVICE_ROLES:
            return False, f"unauthorized_device_role:{role}"
        fw_hash = str(subj.get("authorizedFirmwareHash", "")).strip().lower()
        if self.firmware_whitelist and fw_hash not in self.firmware_whitelist:
            return False, "firmware_not_whitelisted"
        return True, "ok"

    def evaluate(
        self,
        topic: str,
        payload: dict[str, Any],
        now_ts: float | None = None,
    ) -> AccessDecision:
        """Evaluate all XACML v2.5 rules on an incoming message."""
        if not isinstance(payload, dict):
            return AccessDecision(False, "payload_not_dict")

        msg_type = payload.get("msg_type")
        node_id = payload.get("node_id")
        if not isinstance(msg_type, str) or not isinstance(node_id, str):
            return AccessDecision(False, "missing_msg_type_or_node_id")

        allowed_types = TOPIC_MSG_TYPE_MAP.get(topic)
        if allowed_types is not None and msg_type not in allowed_types:
            return AccessDecision(False, f"topic_msg_type_mismatch:{topic}:{msg_type}", node_id, msg_type)

        vc = self.vcs.get(node_id)
        if vc is None:
            return AccessDecision(False, f"unknown_node_vc:{node_id}", node_id, msg_type)

        ref_ts = float(time.time() if now_ts is None else now_ts)
        now_dt = datetime.fromtimestamp(ref_ts, tz=timezone.utc)
        vc_ok, vc_reason = self._validate_vc(vc, now_dt)
        if not vc_ok:
            return AccessDecision(False, vc_reason, node_id, msg_type)

        subj = vc["credentialSubject"]
        if subj.get("nodeId") != node_id:
            return AccessDecision(False, "node_id_vc_mismatch", node_id, msg_type)

        device_id = payload.get("device_id")
        expected_dev = subj.get("hardwareDeviceId")
        if msg_type in DEVICE_ID_REQUIRED_TYPES:
            if not isinstance(device_id, str) or device_id != expected_dev:
                return AccessDecision(False, "device_id_mismatch", node_id, msg_type)
        elif device_id is not None and device_id != expected_dev:
            return AccessDecision(False, "device_id_mismatch", node_id, msg_type)

        batch_id = payload.get("batch_id")
        if batch_id is None and isinstance(payload.get("proposal_payload"), dict):
            batch_id = payload["proposal_payload"].get("batch_id")
        auth_batches = subj.get("authorizedBatches", [])
        if msg_type in BATCH_ID_REQUIRED_TYPES:
            if not isinstance(batch_id, str) or batch_id not in auth_batches:
                return AccessDecision(False, "batch_not_authorized", node_id, msg_type)
        elif batch_id is not None and batch_id not in auth_batches:
            return AccessDecision(False, "batch_not_authorized", node_id, msg_type)

        ts_val = payload.get("timestamp")
        if not isinstance(ts_val, (int, float)):
            return AccessDecision(False, "missing_timestamp", node_id, msg_type)
        if abs(ref_ts - float(ts_val)) > self.freshness_window_sec:
            return AccessDecision(False, "timestamp_stale", node_id, msg_type)

        pub_hex = str(subj.get("publicKeyHex", ""))
        if not verify_node_ecdsa_signature(payload, pub_hex):
            return AccessDecision(False, "invalid_node_ecdsa_signature", node_id, msg_type)

        seq_val = payload.get("seq")
        if not isinstance(seq_val, int) or isinstance(seq_val, bool) or seq_val < 0:
            return AccessDecision(False, "invalid_seq", node_id, msg_type)

        if self.enforce_replay and self.seq_store is not None:
            if not self.seq_store.check_and_advance(node_id, msg_type, seq_val):
                return AccessDecision(False, "replay_or_non_monotonic_seq", node_id, msg_type)

        return AccessDecision(True, "PERMIT", node_id, msg_type)


class PolicyEnforcementPoint:
    """PEP wrapper around PolicyDecisionPoint for broker and validator message gates."""

    def __init__(self, pdp: PolicyDecisionPoint) -> None:
        self.pdp = pdp

    def intercept(
        self,
        topic: str,
        raw_payload: bytes | str | dict[str, Any],
        now_ts: float | None = None,
    ) -> tuple[AccessDecision, dict[str, Any] | None]:
        """Parse JSON if needed and enforce PDP decision."""
        if isinstance(raw_payload, dict):
            payload = raw_payload
        else:
            try:
                text = raw_payload.decode("utf-8") if isinstance(raw_payload, (bytes, bytearray)) else raw_payload
                payload = json.loads(text)
            except (UnicodeDecodeError, json.JSONDecodeError):
                return AccessDecision(False, "invalid_json"), None

        decision = self.pdp.evaluate(topic=topic, payload=payload, now_ts=now_ts)
        if not decision.permit:
            logger.warning(
                "PEP DENY topic=%s node=%s msg_type=%s reason=%s",
                topic,
                decision.node_id,
                decision.msg_type,
                decision.reason,
            )
            return decision, None
        return decision, payload
