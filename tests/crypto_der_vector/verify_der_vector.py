"""Cross-platform ECDSA secp256k1 ASN.1 DER test vector generator and verifier."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import (
    decode_dss_signature,
    encode_dss_signature,
)

SECP256K1_N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
VECTOR_PATH = Path(__file__).resolve().parent / "vector.json"


def canonical_json_bytes(payload: dict) -> bytes:
    """Serialize payload as compact canonical JSON matching ESP32 snprintf output."""
    doc = {k: v for k, v in payload.items() if k != "signature_ecdsa"}
    return json.dumps(doc, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def main() -> None:
    data = json.loads(VECTOR_PATH.read_text(encoding="utf-8"))
    priv_int = int(data["test_private_key_hex"], 16)
    priv_key = ec.derive_private_key(priv_int, ec.SECP256K1())
    pub_key = priv_key.public_key()

    pub_hex = pub_key.public_bytes(
        encoding=serialization.Encoding.X962,
        format=serialization.PublicFormat.UncompressedPoint,
    ).hex()
    assert pub_hex == data["test_public_key_uncompressed_hex"], "Public key mismatch"

    canonical_bytes = canonical_json_bytes(data["payload"])
    digest_hex = hashlib.sha256(canonical_bytes).hexdigest()

    # Sign using cryptography (ASN.1 DER)
    der_sig = priv_key.sign(canonical_bytes, ec.ECDSA(hashes.SHA256()))
    assert der_sig[0] == 0x30, "Expected ASN.1 SEQUENCE tag 0x30"
    pub_key.verify(der_sig, canonical_bytes, ec.ECDSA(hashes.SHA256()))

    # Verify both low-S and high-S DER variants (mbedTLS may emit high-S)
    r, s = decode_dss_signature(der_sig)
    s_alt = SECP256K1_N - s
    der_sig_alt = encode_dss_signature(r, s_alt)
    pub_key.verify(der_sig_alt, canonical_bytes, ec.ECDSA(hashes.SHA256()))

    print(f"[OK] Canonical JSON ({len(canonical_bytes)} bytes): {canonical_bytes.decode('utf-8')}")
    print(f"[OK] SHA-256 digest: {digest_hex}")
    print(f"[OK] ASN.1 DER sig (primary): {der_sig.hex()}")
    print(f"[OK] ASN.1 DER sig (alt-S):   {der_sig_alt.hex()}")
    print("[OK] Both low-S and high-S ASN.1 DER signatures verified with cryptography")


if __name__ == "__main__":
    main()
