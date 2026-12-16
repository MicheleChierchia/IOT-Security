"""W3C Verifiable Credentials signing, loading, and verification (ES256K on canonical JSON)."""

from __future__ import annotations

import base64
import copy
import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import (
    decode_dss_signature,
    encode_dss_signature,
)


def _b64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _b64url_decode(data: str) -> bytes:
    padding = "=" * (-len(data) % 4)
    return base64.urlsafe_b64decode(data + padding)


def canonicalize_vc(vc: dict[str, Any]) -> bytes:
    """Return compact canonical JSON bytes without the 'proof' field."""
    doc = copy.deepcopy(vc)
    doc.pop("proof", None)
    return json.dumps(doc, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def sign_vc_es256k(
    vc: dict[str, Any],
    issuer_private_key: ec.EllipticCurvePrivateKey,
    verification_method: str,
    created: str,
) -> dict[str, Any]:
    """Attach a detached ES256K JWS proof over canonical JSON without 'proof'."""
    header_b64 = _b64url_encode(b'{"alg":"ES256K"}')
    payload_b64 = _b64url_encode(canonicalize_vc(vc))
    signing_input = f"{header_b64}.{payload_b64}".encode("ascii")

    der_sig = issuer_private_key.sign(signing_input, ec.ECDSA(hashes.SHA256()))
    r, s = decode_dss_signature(der_sig)
    raw_sig = r.to_bytes(32, "big") + s.to_bytes(32, "big")
    sig_b64 = _b64url_encode(raw_sig)

    signed = copy.deepcopy(vc)
    signed["proof"] = {
        "type": "EcdsaSecp256k1Signature2019",
        "created": created,
        "proofPurpose": "assertionMethod",
        "verificationMethod": verification_method,
        "jws": f"{header_b64}..{sig_b64}",
    }
    return signed


def verify_vc_es256k(
    vc: dict[str, Any],
    issuer_public_key: ec.EllipticCurvePublicKey,
) -> bool:
    """Verify the detached ES256K JWS proof of a Verifiable Credential."""
    proof = vc.get("proof")
    if not isinstance(proof, dict):
        return False
    jws = proof.get("jws", "")
    parts = jws.split(".")
    if len(parts) != 3 or parts[1] != "":
        return False

    header_b64, _, sig_b64 = parts
    try:
        header = json.loads(_b64url_decode(header_b64).decode("utf-8"))
        if header.get("alg") != "ES256K":
            return False
        raw_sig = _b64url_decode(sig_b64)
        if len(raw_sig) != 64:
            return False
        r = int.from_bytes(raw_sig[:32], "big")
        s = int.from_bytes(raw_sig[32:], "big")
        der_sig = encode_dss_signature(r, s)
    except (ValueError, KeyError, UnicodeDecodeError):
        return False

    payload_b64 = _b64url_encode(canonicalize_vc(vc))
    signing_input = f"{header_b64}.{payload_b64}".encode("ascii")

    try:
        issuer_public_key.verify(der_sig, signing_input, ec.ECDSA(hashes.SHA256()))
        return True
    except InvalidSignature:
        return False


def load_vc(vc_path: str | Path) -> dict[str, Any]:
    """Load a Verifiable Credential JSON document from disk."""
    with Path(vc_path).open("r", encoding="utf-8") as fh:
        data = json.load(fh)
    if not isinstance(data, dict):
        raise ValueError(f"Invalid VC JSON object in {vc_path}")
    return data


def load_issuer_public_key(pem_path: str | Path) -> ec.EllipticCurvePublicKey:
    """Load the secp256k1 issuer public key from a PEM file."""
    key = serialization.load_pem_public_key(Path(pem_path).read_bytes())
    if not isinstance(key, ec.EllipticCurvePublicKey):
        raise TypeError(f"Expected EllipticCurvePublicKey in {pem_path}")
    return key


def parse_iso8601_utc(ts_str: str) -> datetime:
    """Parse an ISO-8601 UTC timestamp (supporting trailing 'Z')."""
    normalized = ts_str.replace("Z", "+00:00") if ts_str.endswith("Z") else ts_str
    dt = datetime.fromisoformat(normalized)
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def verify_vc_expiration(vc: dict[str, Any], now: datetime | None = None) -> bool:
    """Check that current UTC time is <= credential expirationDate."""
    exp_raw = vc.get("expirationDate")
    if not isinstance(exp_raw, str) or not exp_raw:
        return False
    ref = now or datetime.now(timezone.utc)
    try:
        return ref <= parse_iso8601_utc(exp_raw)
    except ValueError:
        return False
