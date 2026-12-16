#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/../.." && pwd)"

if [[ -f "${REPO_ROOT}/.env" ]]; then
    set -a
    # shellcheck disable=SC1091
    source "${REPO_ROOT}/.env"
    set +a
elif [[ -f "${REPO_ROOT}/.env.example" ]]; then
    echo "[WARN] .env not found, using .env.example defaults"
    set -a
    # shellcheck disable=SC1091
    source "${REPO_ROOT}/.env.example"
    set +a
fi

BROKER_HOST="${MQTT_BROKER_HOST:-mosquitto}"
BROKER_LAN_IP="${MQTT_BROKER_LAN_IP:-192.168.1.100}"
DAYS_CA=3650
DAYS_CERT=825

echo "[INFO] Generating TLS certificates in ${SCRIPT_DIR}"
echo "[INFO] SANs: DNS:${BROKER_HOST}, DNS:localhost, IP:127.0.0.1, IP:${BROKER_LAN_IP}"

# 1. Root CA
openssl genrsa -out "${SCRIPT_DIR}/ca.key" 2048
openssl req -x509 -new -nodes \
    -key "${SCRIPT_DIR}/ca.key" \
    -sha256 -days "${DAYS_CA}" \
    -subj "/C=IT/O=IOT-Security/CN=IOT-Security-Root-CA" \
    -out "${SCRIPT_DIR}/ca.crt"

# 2. Server Certificate with SAN (DNS + LAN IP)
cat > "${SCRIPT_DIR}/server.cnf" <<EOF
[req]
default_bits = 2048
prompt = no
default_md = sha256
req_extensions = req_ext
distinguished_name = dn

[dn]
C = IT
O = IOT-Security
CN = ${BROKER_HOST}

[req_ext]
subjectAltName = @alt_names
extendedKeyUsage = serverAuth

[alt_names]
DNS.1 = ${BROKER_HOST}
DNS.2 = localhost
IP.1 = 127.0.0.1
IP.2 = ${BROKER_LAN_IP}
EOF

openssl genrsa -out "${SCRIPT_DIR}/server.key" 2048
openssl req -new -key "${SCRIPT_DIR}/server.key" \
    -out "${SCRIPT_DIR}/server.csr" \
    -config "${SCRIPT_DIR}/server.cnf"
openssl x509 -req -in "${SCRIPT_DIR}/server.csr" \
    -CA "${SCRIPT_DIR}/ca.crt" -CAkey "${SCRIPT_DIR}/ca.key" -CAcreateserial \
    -out "${SCRIPT_DIR}/server.crt" -days "${DAYS_CERT}" -sha256 \
    -extensions req_ext -extfile "${SCRIPT_DIR}/server.cnf"

# 3. Client Certificate (optional mTLS)
cat > "${SCRIPT_DIR}/client.cnf" <<EOF
[req]
default_bits = 2048
prompt = no
default_md = sha256
req_extensions = req_ext
distinguished_name = dn

[dn]
C = IT
O = IOT-Security
CN = iot-security-client

[req_ext]
extendedKeyUsage = clientAuth
EOF

openssl genrsa -out "${SCRIPT_DIR}/client.key" 2048
openssl req -new -key "${SCRIPT_DIR}/client.key" \
    -out "${SCRIPT_DIR}/client.csr" \
    -config "${SCRIPT_DIR}/client.cnf"
openssl x509 -req -in "${SCRIPT_DIR}/client.csr" \
    -CA "${SCRIPT_DIR}/ca.crt" -CAkey "${SCRIPT_DIR}/ca.key" -CAcreateserial \
    -out "${SCRIPT_DIR}/client.crt" -days "${DAYS_CERT}" -sha256 \
    -extensions req_ext -extfile "${SCRIPT_DIR}/client.cnf"

chmod 600 "${SCRIPT_DIR}/ca.key" "${SCRIPT_DIR}/client.key"
chmod 644 "${SCRIPT_DIR}/ca.crt" "${SCRIPT_DIR}/server.crt" "${SCRIPT_DIR}/server.key" "${SCRIPT_DIR}/client.crt"

echo "[OK] Generated ca.crt, server.crt, client.crt"
