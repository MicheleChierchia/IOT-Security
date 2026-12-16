#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/../.." && pwd)"
OUT_FILE="${SCRIPT_DIR}/passwd.conf"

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
else
    echo "[ERROR] Neither .env nor .env.example found in ${REPO_ROOT}" >&2
    exit 1
fi

USERS=(
    "${MQTT_USER_NODE0}:${MQTT_PASS_NODE0}"
    "${MQTT_USER_NODE1}:${MQTT_PASS_NODE1}"
    "${MQTT_USER_NODE2}:${MQTT_PASS_NODE2}"
    "${MQTT_USER_NODE3}:${MQTT_PASS_NODE3}"
    "${MQTT_USER_PEP_PDP}:${MQTT_PASS_PEP_PDP}"
    "${MQTT_USER_TEE}:${MQTT_PASS_TEE}"
    "${MQTT_USER_ORACLE}:${MQTT_PASS_ORACLE}"
    "${MQTT_USER_MONITOR}:${MQTT_PASS_MONITOR}"
    "${MQTT_USER_ATTACKER}:${MQTT_PASS_ATTACKER}"
)

: > "${OUT_FILE}"

if command -v mosquitto_passwd >/dev/null 2>&1; then
    for entry in "${USERS[@]}"; do
        user="${entry%%:*}"
        pass="${entry#*:}"
        mosquitto_passwd -b "${OUT_FILE}" "${user}" "${pass}"
    done
elif command -v docker >/dev/null 2>&1; then
    echo "[INFO] mosquitto_passwd not found locally; using eclipse-mosquitto:2 container"
    for entry in "${USERS[@]}"; do
        user="${entry%%:*}"
        pass="${entry#*:}"
        docker run --rm -v "${SCRIPT_DIR}:/work" eclipse-mosquitto:2 \
            mosquitto_passwd -b /work/passwd.conf "${user}" "${pass}"
    done
else
    echo "[ERROR] Neither mosquitto_passwd nor docker is available" >&2
    exit 1
fi

chmod 644 "${OUT_FILE}"
echo "[OK] Generated ${OUT_FILE} with ${#USERS[@]} users"
