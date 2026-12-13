# IOT-Security: Cold-Chain Monitoring & Anti-Tampering System

Distributed cold-chain monitoring and anti-tampering architecture built on ESP32 (ESP-IDF v5.2+), MQTTS with ABAC/W3C Verifiable Credentials, Hybrid Quorum BFT consensus, simulated TEE/Oracle, and Ethereum (`ColdChainAudit.sol`).

## Repository Structure

```
.
├── .env.example
├── .gitignore
├── README.md
├── documentation.md
├── firmware-esp32/          # ESP-IDF v5.2+ native C/C++17 firmware
├── distributed-nodes/       # TLS certs, VC credentials, Mosquitto, NTP, BFT & ABAC
├── tee-oracle/              # Simulated TEE enclave, SQLite audit store, Oracle bridge
├── blockchain-ethereum/     # Hardhat project & ColdChainAudit.sol
├── dashboard-cli/           # CLI monitor and fault-injection harness
├── docs-governance/         # DPIA/FRIA and Mamdani fuzzy risk engine
└── tests/crypto_der_vector/ # Cross-platform ECDSA secp256k1 ASN.1 DER test vector
```

## Phase 1 Quickstart

1. Copy `.env.example` to `.env` and adjust `MQTT_BROKER_LAN_IP` / `LOCAL_NTP_SERVER` if needed:
   ```bash
   cp .env.example .env
   ```

2. Generate TLS certificates (CA, server, clients with LAN IP SAN):
   ```bash
   ./distributed-nodes/certs/generate_tls_certs.sh
   ```

3. Generate Mosquitto password file from `.env`:
   ```bash
   ./distributed-nodes/gateway_broker/generate_mosquitto_passwd.sh
   ```

4. Create a Python virtual environment, install dependencies, and generate W3C Verifiable Credentials (`node-0`..`node-3`):
   ```bash
   python3 -m venv .venv
   source .venv/bin/activate
   pip install -r distributed-nodes/requirements.txt
   python3 distributed-nodes/credentials/generate_credentials.py
   ```

5. Install Hardhat dependencies and run smart contract tests (6/6):
   ```bash
   cd blockchain-ethereum
   npm install
   npx hardhat test
   ```

6. Verify cross-platform ECDSA secp256k1 ASN.1 DER test vector:
   ```bash
   python3 tests/crypto_der_vector/verify_der_vector.py
   ```
