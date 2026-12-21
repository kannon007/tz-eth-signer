#!/usr/bin/env bash
# Manage a real QEMU ARMv8 + OP-TEE OS 4.11.0 (CFG_RPMB_FS=y, CFG_REE_FS=n,
# CFG_TA_VERSION_DB_RPMB=y) instance running `tz-signer-ta` and `tz-signer-http`
# (with optional native `rustls` mTLS and local `/dev/tee0` `tz-admin-cli` exec).
#
# Subcommands:
#   start       Start (or replace) the QEMU container and wait for /upcheck 200 OK.
#   reboot      Cold-reboot QEMU (destroys container -> wipes guest RAM + REE FS
#               /var/lib/tee & /data/tee) while preserving the isolated host RPMB
#               volume (${RPMB_DIR}/rpmb_state.bin), then wait for /upcheck 200 OK.
#   stop        Stop and remove the QEMU container.
#   status      Print container status, /upcheck health, and host RPMB header info.
#   exec-guest  Run a command inside the live QEMU ARMv8 guest over container-local
#               loopback SSH (127.0.0.1:2222, never exposed to host network), forwarding
#               any `TZ_*` environment variables and stdin cleanly.
#
# Environment variables (all optional):
#   CONTAINER_NAME    Docker container name (default: arm-tz-signer-qemu)
#   IMAGE_NAME        Docker image name (default: arm-tz-eth-signer-optee:latest)
#   HTTP_PORT         Host TCP port mapped to guest :9000 (default: 9000)
#   MAX_BATCH_SIZE    Group Commit max batch size: 1..64 (default: 64)
#   ENABLE_ADMIN_HTTP Set to 0 to disable HTTP admin routes (default: 1)
#   ENABLE_METRICS    Set to 1 to expose read-only /metrics & /api/v1/tz/stats (default: 0)
#   TLS_DIR           Host dir containing server.crt, server.key, ca.crt (and client.crt/client.key
#                     for mTLS /upcheck). When set, enables strict native rustls mTLS inside QEMU.
#   ARM_TZ_CACHE_DIR  Base cache dir (default: ${XDG_CACHE_HOME:-${HOME}/.cache}/arm-tz-optee)
#   ARTIFACTS_DIR     Host dir containing bin/{tz-signer-http,tz-admin-cli} & ta/*.ta
#                     (default: ${ARM_TZ_CACHE_DIR}/out)
#   RPMB_DIR          Isolated host dir storing rpmb_state.bin
#                     (default: ${ARM_TZ_CACHE_DIR}/rpmb_hw)
#   LOG_DIR           Host dir for secure_world.log
#                     (default: ${ARM_TZ_CACHE_DIR}/logs)
#   RESET_RPMB        Set to 1 on `start` to wipe rpmb_state.bin for a fresh partition
#   WAIT_MODE         Readiness probe: auto|http|ssh (default: auto; uses http when
#                     tz-signer-http exists, else ssh for Stage-3 direct /dev/tee0 TA bring-up)
#   WAIT_TIMEOUT      Seconds to wait for readiness (default: 180)
set -euo pipefail

CMD="${1:-start}"
shift || true

CACHE_DIR="${ARM_TZ_CACHE_DIR:-${XDG_CACHE_HOME:-${HOME}/.cache}/arm-tz-optee}"
CONTAINER_NAME="${CONTAINER_NAME:-arm-tz-signer-qemu}"
IMAGE_NAME="${IMAGE_NAME:-arm-tz-eth-signer-optee:latest}"
HTTP_PORT="${HTTP_PORT:-9000}"
MAX_BATCH_SIZE="${MAX_BATCH_SIZE:-64}"
ENABLE_ADMIN_HTTP="${ENABLE_ADMIN_HTTP:-1}"
ENABLE_METRICS="${ENABLE_METRICS:-1}"
WITNESS_CACHE_DIR="${WITNESS_CACHE_DIR:-/tmp/tz-witness-cache}"
COALESCE_MS="${COALESCE_MS:-0}"
TLS_DIR="${TLS_DIR:-}"
ARTIFACTS_DIR="${ARTIFACTS_DIR:-${CACHE_DIR}/out-v4}"
RPMB_DIR="${RPMB_DIR:-${CACHE_DIR}/rpmb_hw_v4}"
LOG_DIR="${LOG_DIR:-${CACHE_DIR}/logs_v4}"
SSH_KEY_FILE="${CACHE_DIR}/qemu_dev_ssh"
RESET_RPMB="${RESET_RPMB:-0}"
WAIT_MODE="${WAIT_MODE:-auto}"
WAIT_TIMEOUT="${WAIT_TIMEOUT:-180}"

print_rpmb_header() {
    python3 -B - "${RPMB_DIR}/rpmb_state.bin" <<'PY'
import os, struct, sys
p = sys.argv[1]
if not os.path.isfile(p):
    print(f"rpmb_state.bin: not initialized ({p})")
    sys.exit(0)
with open(p, "rb") as f:
    data = f.read(52)
if len(data) < 20:
    print(f"rpmb_state.bin: truncated header ({len(data)} bytes) at {p}", file=sys.stderr)
    sys.exit(1)
magic, ver, wr_cnt, key_set, dsize = struct.unpack("<IIIII", data[:20])
print(f"rpmb_state.bin: magic={magic:#x} version={ver} key_set={key_set} write_counter={wr_cnt} data_size={dsize} path={p}")
PY
}

ensure_ephemeral_ssh_key() {
    mkdir -p "${CACHE_DIR}" "${ARTIFACTS_DIR}"
    if [ ! -f "${SSH_KEY_FILE}" ] || [ ! -f "${SSH_KEY_FILE}.pub" ]; then
        rm -f "${SSH_KEY_FILE}" "${SSH_KEY_FILE}.pub"
        ssh-keygen -t ed25519 -N "" -f "${SSH_KEY_FILE}" -C "qemu-local-dev" >/dev/null
        chmod 0600 "${SSH_KEY_FILE}"
        chmod 0644 "${SSH_KEY_FILE}.pub"
    fi
    cp -f "${SSH_KEY_FILE}.pub" "${ARTIFACTS_DIR}/qemu_dev_ssh.pub"
    chmod 0644 "${ARTIFACTS_DIR}/qemu_dev_ssh.pub"
}

wait_upcheck() {
    local deadline=$(( $(date +%s) + WAIT_TIMEOUT ))
    while [ "$(date +%s)" -lt "${deadline}" ]; do
        if [ -n "${TLS_DIR}" ]; then
            if python3 - "${HTTP_PORT}" "${TLS_DIR}" <<'PY' 2>/dev/null
import os, ssl, sys, urllib.request
port, tls_dir = sys.argv[1], sys.argv[2]
ctx = ssl.create_default_context(cafile=os.path.join(tls_dir, "ca.crt"))
cli_crt = os.path.join(tls_dir, "client.crt")
cli_key = os.path.join(tls_dir, "client.key")
if os.path.isfile(cli_crt) and os.path.isfile(cli_key):
    ctx.load_cert_chain(certfile=cli_crt, keyfile=cli_key)
opener = urllib.request.build_opener(
    urllib.request.ProxyHandler({}),
    urllib.request.HTTPSHandler(context=ctx),
)
r = opener.open(f"https://127.0.0.1:{port}/upcheck", timeout=3)
body = r.read().strip()
sys.exit(0 if r.status == 200 and body == b"OK" else 1)
PY
            then
                return 0
            fi
        else
            if python3 -B - "${HTTP_PORT}" <<'PY' 2>/dev/null
import sys, urllib.request
port = int(sys.argv[1])
opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
with opener.open(f"http://127.0.0.1:{port}/upcheck", timeout=2) as r:
    body = r.read().strip()
    sys.exit(0 if r.status == 200 and body == b"OK" else 1)
PY
            then
                return 0
            fi
        fi
        sleep 1
    done
    echo "ERROR: timed out after ${WAIT_TIMEOUT}s waiting for /upcheck on port ${HTTP_PORT}" >&2
    echo "--- Secure World log tail ---" >&2
    tail -n 30 "${LOG_DIR}/secure_world.log" 2>/dev/null >&2 || true
    echo "--- Guest tz-signer-http.log ---" >&2
    cat "${ARTIFACTS_DIR}/tz-signer-http.log" 2>/dev/null >&2 || true
    return 1
}

wait_ssh() {
    local deadline=$(( $(date +%s) + WAIT_TIMEOUT ))
    while [ "$(date +%s)" -lt "${deadline}" ]; do
        if docker exec "${CONTAINER_NAME}" \
            ssh -i /opt/teaclave/qemu_dev_ssh \
                -o StrictHostKeyChecking=no \
                -o UserKnownHostsFile=/dev/null \
                -o BatchMode=yes \
                -o LogLevel=ERROR \
                -o ConnectTimeout=3 \
                -p 2222 \
                root@127.0.0.1 \
                'test -c /dev/tee0 && mountpoint -q /mnt/rpmb_hw && test -f /lib/optee_armtz/7a519e32-1220-49f0-a831-012209abcdef.ta' >/dev/null 2>&1
        then
            return 0
        fi
        sleep 1
    done
    echo "ERROR: timed out after ${WAIT_TIMEOUT}s waiting for QEMU guest SSH + /dev/tee0 + RPMB" >&2
    echo "--- Secure World log tail ---" >&2
    tail -n 30 "${LOG_DIR}/secure_world.log" 2>/dev/null >&2 || true
    return 1
}

launch_container() {
    local effective_wait="${WAIT_MODE}"
    if [ "${effective_wait}" = "auto" ]; then
        if [ -x "${ARTIFACTS_DIR}/bin/tz-signer-http" ]; then
            effective_wait="http"
        else
            effective_wait="ssh"
        fi
    fi
    if [ "${effective_wait}" = "http" ] && [ ! -x "${ARTIFACTS_DIR}/bin/tz-signer-http" ]; then
        echo "ERROR: ${ARTIFACTS_DIR}/bin/tz-signer-http not found; run optee/scripts/run_build_in_docker.sh first (or set WAIT_MODE=ssh for TA-only bring-up)" >&2
        exit 1
    fi
    if [ ! -f "${ARTIFACTS_DIR}/ta/7a519e32-1220-49f0-a831-012209abcdef.ta" ]; then
        echo "ERROR: signed TA not found in ${ARTIFACTS_DIR}/ta/; run optee/scripts/run_build_in_docker.sh first" >&2
        exit 1
    fi
    mkdir -p "${RPMB_DIR}" "${LOG_DIR}"
    ensure_ephemeral_ssh_key
    # Phase-0 QEMU virtio-9p (security_model=none) UID mapping: guest tee-supplicant
    # runs as non-root uid `tee`, while host creates ${RPMB_DIR} under invoking user's UID;
    # directory mode 0777 lets guest `tee` create `rpmb_state.bin` (which itself is 0644).
    chmod 0777 "${RPMB_DIR}" 2>/dev/null || true

    {
        printf 'WITNESS_CACHE_DIR=%s\n' "${WITNESS_CACHE_DIR}"
        printf 'COALESCE_MS=%s\n' "${COALESCE_MS}"
        printf 'ENABLE_ADMIN_HTTP=%s\n' "${ENABLE_ADMIN_HTTP}"
        printf 'ENABLE_METRICS=%s\n' "${ENABLE_METRICS}"
        if [ -n "${TLS_DIR}" ]; then
            mkdir -p "${ARTIFACTS_DIR}/tls"
            install -m 0644 "${TLS_DIR}/server.crt" "${ARTIFACTS_DIR}/tls/server.crt"
            install -m 0600 "${TLS_DIR}/server.key" "${ARTIFACTS_DIR}/tls/server.key"
            printf 'TLS_CERT=/mnt/host/tls/server.crt\n'
            printf 'TLS_KEY=/mnt/host/tls/server.key\n'
            if [ -f "${TLS_DIR}/ca.crt" ]; then
                install -m 0644 "${TLS_DIR}/ca.crt" "${ARTIFACTS_DIR}/tls/ca.crt"
                printf 'TLS_CLIENT_CA=/mnt/host/tls/ca.crt\n'
            fi
            printf 'ALLOW_INSECURE_REMOTE_HTTP=0\n'
        else
            rm -rf "${ARTIFACTS_DIR}/tls"
            printf 'ALLOW_INSECURE_REMOTE_HTTP=1\n'
        fi
    } > "${ARTIFACTS_DIR}/tz_signer.env"
    rm -f "${ARTIFACTS_DIR}/tz-signer-http.log" "${LOG_DIR}/secure_world.log"

    docker rm -f "${CONTAINER_NAME}" >/dev/null 2>&1 || true
    # Keep the container addressable after readiness. The explicit stop/reboot
    # branches remove it, while --rm caused the QEMU guest to disappear before
    # the direct /dev/tee0 harness could execute its next phase.
    docker run -d \
        --name "${CONTAINER_NAME}" \
        -p "127.0.0.1:${HTTP_PORT}:9000" \
        -v "${ARTIFACTS_DIR}:/opt/teaclave/shared" \
        -v "${RPMB_DIR}:/opt/teaclave/rpmb_hw" \
        -v "${LOG_DIR}:/logs" \
        -v "${SSH_KEY_FILE}:/opt/teaclave/qemu_dev_ssh:ro" \
        -e "QEMU_HOST_SHARE_DIR=/opt/teaclave/shared" \
        -e "QEMU_RPMB_DIR=/opt/teaclave/rpmb_hw" \
        -e "SECURE_WORLD_LOG=/logs/secure_world.log" \
        -e "SIGNER_HTTP_PORT=9000" \
        --entrypoint /opt/teaclave/bin/start_qemuv8_rpmb \
        "${IMAGE_NAME}" >/dev/null

    if [ "${effective_wait}" = "http" ]; then
        wait_upcheck
        local scheme="http"
        if [ -n "${TLS_DIR}" ]; then
            scheme="https"
        fi
        echo "[OK] QEMU ARMv8 OP-TEE signer ready at ${scheme}://127.0.0.1:${HTTP_PORT} (container=${CONTAINER_NAME}, max_batch_size=${MAX_BATCH_SIZE}, admin_http=${ENABLE_ADMIN_HTTP}, tls=$( [ -n "${TLS_DIR}" ] && echo 1 || echo 0 ))"
    else
        wait_ssh
        echo "[OK] QEMU ARMv8 OP-TEE TA-only guest ready via exec-guest SSH + /dev/tee0 (container=${CONTAINER_NAME})"
    fi
    print_rpmb_header
}

exec_guest() {
    if [ "$#" -lt 1 ]; then
        echo "Usage: $0 exec-guest <command> [args...]" >&2
        exit 2
    fi
    local docker_env_args=()
    while IFS='=' read -r k _; do
        case "${k}" in
            TZ_*) docker_env_args+=(-e "${k}") ;;
        esac
    done < <(env)

    # CR2-08: POSIX single-quote escaping compatible with BusyBox ash (avoids bash-only `%q`).
    local remote_cmd=""
    local arg escaped
    for arg in "$@"; do
        escaped=${arg//\'/\'\\\'\'}
        remote_cmd+="'${escaped}' "
    done

    docker exec -i "${docker_env_args[@]}" "${CONTAINER_NAME}" \
        ssh -i /opt/teaclave/qemu_dev_ssh \
            -o StrictHostKeyChecking=no \
            -o UserKnownHostsFile=/dev/null \
            -o BatchMode=yes \
            -o LogLevel=ERROR \
            -o ConnectTimeout=10 \
            -o SendEnv="TZ_*" \
            -p 2222 \
            root@127.0.0.1 \
            "${remote_cmd}"
}

case "${CMD}" in
    start)
        if [ "${RESET_RPMB}" = "1" ]; then
            rm -rf "${RPMB_DIR}"
            mkdir -p "${RPMB_DIR}"
        fi
        launch_container
        ;;
    reboot)
        echo "[REBOOT] Destroying QEMU container ${CONTAINER_NAME} (wipes guest RAM + REE FS /var/lib/tee & /data/tee) while preserving ${RPMB_DIR}/rpmb_state.bin..."
        docker rm -f "${CONTAINER_NAME}" >/dev/null 2>&1 || true
        print_rpmb_header
        launch_container
        ;;
    stop)
        docker rm -f "${CONTAINER_NAME}" >/dev/null 2>&1 || true
        echo "[OK] Stopped ${CONTAINER_NAME}"
        ;;
    status)
        docker ps --filter "name=^/${CONTAINER_NAME}$" --format 'container={{.Names}} status={{.Status}} ports={{.Ports}}'
        print_rpmb_header
        ;;
    exec-guest)
        exec_guest "$@"
        ;;
    *)
        echo "Usage: $0 {start|reboot|stop|status|exec-guest}" >&2
        exit 2
        ;;
esac
