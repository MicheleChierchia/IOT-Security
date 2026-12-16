#!/usr/bin/env bash
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
DIST_DIR="${REPO_ROOT}/distributed-nodes"
ETH_DIR="${REPO_ROOT}/blockchain-ethereum"
ENV_FILE="${REPO_ROOT}/.env"

PYTHON_BIN="${REPO_ROOT}/.venv/bin/python"
if [[ ! -x "${PYTHON_BIN}" ]]; then
    PYTHON_BIN="python3"
fi
UVICORN_BIN="${REPO_ROOT}/.venv/bin/uvicorn"

PID_DIR="/tmp/iot-security-pids"
mkdir -p "${PID_DIR}"

usage() {
    cat <<'EOF'
Usage: ./run_stack.sh [OPTION]
  (default)   Start Docker stack, Hardhat node + deploy, TEE, Oracle, Web Dashboard (8080), and MQTT monitor
  --regen     Force regeneration of TLS certs, passwd.conf, and VCs, reset volumes, and start all services
  --logs      Start all services and follow Docker container logs
  --down      Stop Web Dashboard, Oracle, TEE, Hardhat node, and Docker Compose stack
  -h, --help  Show this help
EOF
}

ACTION="monitor"
REGEN=false

for arg in "$@"; do
    case "${arg}" in
        --regen) REGEN=true ;;
        --logs) ACTION="logs" ;;
        --down) ACTION="down" ;;
        -h|--help) usage; exit 0 ;;
        *) echo "[ERROR] Unknown option: ${arg}" >&2; usage; exit 1 ;;
    esac
done

stop_pid() {
    local name="$1"
    local pidfile="${PID_DIR}/${name}.pid"
    if [[ -f "${pidfile}" ]]; then
        local pid
        pid="$(cat "${pidfile}")"
        if [[ -n "${pid}" ]] && kill -0 "${pid}" 2>/dev/null; then
            kill "${pid}" 2>/dev/null || true
            sleep 0.3
            kill -9 "${pid}" 2>/dev/null || true
        fi
        rm -f "${pidfile}"
    fi
}

is_running() {
    local name="$1"
    local pidfile="${PID_DIR}/${name}.pid"
    [[ -f "${pidfile}" ]] && kill -0 "$(cat "${pidfile}")" 2>/dev/null
}

stop_all_local() {
    stop_pid dashboard
    stop_pid oracle
    stop_pid tee
    stop_pid hardhat
    pkill -f '[u]vicorn dashboard-web.app:app' 2>/dev/null || true
    pkill -f '[t]ee_enclave_sim.py' 2>/dev/null || true
    pkill -f '[e]th_oracle_bridge.py' 2>/dev/null || true
    pkill -f '[h]ardhat node' 2>/dev/null || true
}

if [[ "${ACTION}" == "down" ]]; then
    echo "[INFO] Stopping local services (Dashboard, Oracle, TEE, Hardhat)..."
    stop_all_local
    echo "[INFO] Stopping distributed-nodes Docker stack..."
    (cd "${DIST_DIR}" && docker compose down)
    exit 0
fi

if [[ ! -f "${ENV_FILE}" ]]; then
    if [[ -f "${REPO_ROOT}/.env.example" ]]; then
        echo "[WARN] .env not found, copying .env.example to .env"
        cp "${REPO_ROOT}/.env.example" "${ENV_FILE}"
    else
        echo "[ERROR] Missing .env and .env.example in ${REPO_ROOT}" >&2
        exit 1
    fi
fi

set -a
# shellcheck disable=SC1090
source "${ENV_FILE}"
set +a

if [[ "${REGEN}" == true ]] || [[ ! -f "${DIST_DIR}/certs/ca.crt" ]] || [[ ! -f "${DIST_DIR}/certs/server.key" ]]; then
    echo "[INFO] Generating TLS certificates..."
    "${DIST_DIR}/certs/generate_tls_certs.sh"
fi

if [[ "${REGEN}" == true ]] || [[ ! -s "${DIST_DIR}/gateway_broker/passwd.conf" ]]; then
    echo "[INFO] Generating Mosquitto passwd.conf..."
    "${DIST_DIR}/gateway_broker/generate_mosquitto_passwd.sh"
fi

if [[ "${REGEN}" == true ]] || [[ ! -f "${DIST_DIR}/credentials/node-1.vc.json" ]]; then
    echo "[INFO] Generating Verifiable Credentials..."
    "${PYTHON_BIN}" "${DIST_DIR}/credentials/generate_credentials.py"
fi

echo "[INFO] Starting Docker Compose stack..."
if [[ "${REGEN}" == true ]]; then
    stop_pid oracle
    stop_pid tee
    stop_pid hardhat
    stop_pid dashboard
    (cd "${DIST_DIR}" && docker compose down -v && docker compose up -d --build --force-recreate)
else
    (cd "${DIST_DIR}" && docker compose up -d --build)
fi

echo "[INFO] Waiting for Mosquitto broker..."
for _ in $(seq 1 15); do
    if docker ps --filter "name=iot-security-mosquitto" --filter "status=running" --format "{{.Names}}" | grep -q "iot-security-mosquitto"; then
        break
    fi
    sleep 1
done

# Start Hardhat local node if port 8545 is not already listening.
if ! "${PYTHON_BIN}" -c "import socket; s=socket.create_connection(('127.0.0.1', 8545), 1); s.close()" 2>/dev/null; then
    echo "[INFO] Starting Hardhat local node (127.0.0.1:8545)..."
    (cd "${ETH_DIR}" && setsid npx hardhat node > "${PID_DIR}/hardhat.log" 2>&1 < /dev/null & echo $! > "${PID_DIR}/hardhat.pid")
    for _ in $(seq 1 20); do
        if "${PYTHON_BIN}" -c "import socket; s=socket.create_connection(('127.0.0.1', 8545), 1); s.close()" 2>/dev/null; then
            break
        fi
        sleep 0.5
    done
fi

echo "[INFO] Deploying ColdChainAudit.sol to localhost..."
(cd "${ETH_DIR}" && npx hardhat run scripts/deploy.js --network localhost)

if ! is_running tee && ! pgrep -f '[t]ee_enclave_sim.py' >/dev/null 2>&1; then
    echo "[INFO] Starting TEE Enclave simulator..."
    (cd "${REPO_ROOT}" && setsid "${PYTHON_BIN}" tee-oracle/tee_enclave_sim.py > "${PID_DIR}/tee.log" 2>&1 < /dev/null & echo $! > "${PID_DIR}/tee.pid")
fi

if ! is_running oracle && ! pgrep -f '[e]th_oracle_bridge.py' >/dev/null 2>&1; then
    echo "[INFO] Starting Ethereum Oracle bridge..."
    (cd "${REPO_ROOT}" && setsid "${PYTHON_BIN}" tee-oracle/eth_oracle_bridge.py > "${PID_DIR}/oracle.log" 2>&1 < /dev/null & echo $! > "${PID_DIR}/oracle.pid")
fi

if ! is_running dashboard && ! pgrep -f '[u]vicorn dashboard-web.app:app' >/dev/null 2>&1; then
    echo "[INFO] Starting Web Dashboard on http://127.0.0.1:8080 ..."
    (cd "${REPO_ROOT}" && setsid "${UVICORN_BIN}" dashboard-web.app:app --host 127.0.0.1 --port 8080 > "${PID_DIR}/dashboard.log" 2>&1 < /dev/null & echo $! > "${PID_DIR}/dashboard.pid")
fi

(cd "${DIST_DIR}" && docker compose ps)
echo "[OK] Web Dashboard: http://127.0.0.1:8080 (logs in ${PID_DIR}/)"

if [[ "${ACTION}" == "logs" ]]; then
    echo "[INFO] Following Docker logs (Ctrl+C to exit; services stay running, use --down to stop)..."
    cd "${DIST_DIR}"
    exec docker compose logs -f
fi

echo "[INFO] Live MQTTS monitor (Ctrl+C to exit; services stay running, use --down to stop)..."
exec docker exec iot-security-mosquitto mosquitto_sub \
    -h localhost -p 8883 \
    --cafile /mosquitto/certs/ca.crt \
    -u "${MQTT_USER_MONITOR:-cli_monitor}" \
    -P "${MQTT_PASS_MONITOR:-}" \
    -t "iot-security/verified/#" \
    -t "iot-security/consensus" \
    -t "iot-security/control/nodes" \
    -t "iot-security/notifications/breach" \
    -v
