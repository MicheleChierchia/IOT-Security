"""Generate test W3C Verifiable Credentials for node-0..node-3."""

from __future__ import annotations

import json
import os
import sys
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec

SCRIPT_DIR = Path(__file__).resolve().parent
REPO_ROOT = SCRIPT_DIR.parent.parent
sys.path.insert(0, str(SCRIPT_DIR))

from verifiable_credentials import sign_vc_es256k, verify_vc_es256k


def _load_env_file(path: Path) -> dict[str, str]:
    env: dict[str, str] = {}
    if not path.exists():
        return env
    for raw_line in path.read_text(encoding="utf-8").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, val = line.split("=", 1)
        env[key.strip()] = val.strip()
    return env


def _load_or_create_issuer_key(env: dict[str, str]) -> ec.EllipticCurvePrivateKey:
    priv_hex = os.environ.get("VC_ISSUER_PRIVATE_KEY_HEX") or env.get("VC_ISSUER_PRIVATE_KEY_HEX", "")
    issuer_pem = SCRIPT_DIR / "issuer_private.pem"
    if priv_hex:
        clean_hex = priv_hex.removeprefix("0x")
        return ec.derive_private_key(int(clean_hex, 16), ec.SECP256K1())
    if issuer_pem.exists():
        return serialization.load_pem_private_key(issuer_pem.read_bytes(), password=None)
    key = ec.generate_private_key(ec.SECP256K1())
    issuer_pem.write_bytes(
        key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption(),
        )
    )
    return key


def _public_key_uncompressed_hex(pub: ec.EllipticCurvePublicKey) -> str:
    return pub.public_bytes(
        encoding=serialization.Encoding.X962,
        format=serialization.PublicFormat.UncompressedPoint,
    ).hex()


def main() -> None:
    env_path = REPO_ROOT / ".env"
    if not env_path.exists():
        env_path = REPO_ROOT / ".env.example"
    env = _load_env_file(env_path)

    issuer_key = _load_or_create_issuer_key(env)
    issuer_pub = issuer_key.public_key()
    (SCRIPT_DIR / "issuer_public.pem").write_bytes(
        issuer_pub.public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        )
    )

    fw_whitelist = env.get(
        "FIRMWARE_WHITELIST",
        "0xa6f84931a296d11b339486c91a7e284094beff57c0e86b24520a7b594b2ab8d1",
    )
    authorized_fw = fw_whitelist.split(",")[0].strip()

    now = datetime.now(timezone.utc)
    issuance_iso = now.strftime("%Y-%m-%dT%H:%M:%SZ")
    expiration_iso = (now + timedelta(days=365)).strftime("%Y-%m-%dT%H:%M:%SZ")

    nodes_spec = [
        {
            "node_id": "node-0",
            "device_id": env.get("ESP32_DEVICE_ID", "ESP32-NODE-0-A4B7F1"),
            "role": "PHYSICAL_EDGE",
            "model": "ESP32-WROOM-32D",
            "public_key_hex": env.get("ESP32_PUBLIC_KEY_HEX", ""),
        },
        {
            "node_id": "node-1",
            "device_id": "SIM-NODE-1-B8C2E0",
            "role": "VIRTUAL_EDGE",
            "model": "PYTHON-EDGE-SIM",
            "public_key_hex": "",
        },
        {
            "node_id": "node-2",
            "device_id": "SIM-NODE-2-C9D3F1",
            "role": "VIRTUAL_EDGE",
            "model": "PYTHON-EDGE-SIM",
            "public_key_hex": "",
        },
        {
            "node_id": "node-3",
            "device_id": "SIM-NODE-3-D0E4A2",
            "role": "VIRTUAL_EDGE",
            "model": "PYTHON-EDGE-SIM",
            "public_key_hex": "",
        },
    ]

    for spec in nodes_spec:
        node_id = spec["node_id"]
        pub_hex = spec["public_key_hex"]
        if not pub_hex:
            node_key_path = SCRIPT_DIR / f"{node_id}_private.pem"
            if node_key_path.exists():
                node_priv = serialization.load_pem_private_key(
                    node_key_path.read_bytes(), password=None
                )
            else:
                node_priv = ec.generate_private_key(ec.SECP256K1())
                node_key_path.write_bytes(
                    node_priv.private_bytes(
                        encoding=serialization.Encoding.PEM,
                        format=serialization.PrivateFormat.PKCS8,
                        encryption_algorithm=serialization.NoEncryption(),
                    )
                )
            pub_hex = _public_key_uncompressed_hex(node_priv.public_key())

        vc = {
            "@context": [
                "https://www.w3.org/2018/credentials/v1",
                "https://schema.iot-security.org/coldchain/v1",
            ],
            "id": f"urn:uuid:{uuid.uuid4()}",
            "type": ["VerifiableCredential", "IoTEdgeNodeCredential"],
            "issuer": "did:iot-security:authority:pki-root",
            "issuanceDate": issuance_iso,
            "expirationDate": expiration_iso,
            "credentialSubject": {
                "id": f"did:iot-security:device:{node_id}",
                "nodeId": node_id,
                "hardwareDeviceId": spec["device_id"],
                "deviceRole": spec["role"],
                "hardwareModel": spec["model"],
                "authorizedFirmwareHash": authorized_fw,
                "authorizedBatches": ["BATCH-2026-BIO-098", "BATCH-2026-BIO-099"],
                "publicKeyHex": pub_hex,
            },
        }

        signed_vc = sign_vc_es256k(
            vc=vc,
            issuer_private_key=issuer_key,
            verification_method="did:iot-security:authority:pki-root#key-1",
            created=issuance_iso,
        )
        if not verify_vc_es256k(signed_vc, issuer_pub):
            raise RuntimeError(f"VC self-verification failed for {node_id}")

        out_file = SCRIPT_DIR / f"{node_id}.vc.json"
        out_file.write_text(json.dumps(signed_vc, indent=2) + "\n", encoding="utf-8")
        print(f"[OK] Generated and verified {out_file.name}")


if __name__ == "__main__":
    main()
