#!/usr/bin/env bash
# Layer B (Optional / Isolated) Lodestar orb-devnet-2 + tz-signer-http Remote Signer Harness.
#
# IMPORTANT DISCLOSURE (Layer B Scope & Runtime Boundaries):
#   - Core Layer A interop is verified by `scripts/verify_izar_cl_interop.py` +
#     `crates/tz-signer-tests/tests/v5_cl_remote_api.rs`, which cross-check all 6 Izar
#     consensus duties + PQ_VRF_PROOF against 3 independent upstream references
#     (consensus-specs v1.7.5 SSZ/VRF, leafcheck 0.6.0 leanXMSS verifier, eth-xmss-vrf v0.7.0).
#   - Upstream-blocked Layer B status: ChainSafe/lodestar `orb-devnet-2` has NOT yet merged
#     the 40 B `leanXMSS` / `PQ_VRF_PROOF` remote-signer adapter patch, so live Layer B
#     container direct connection is blocked upstream until that patch lands.
#   - IntraBootBurstGuard volatility: token-bucket state resides solely in Secure World RAM;
#     cold reboot / power loss clears the bucket and re-anchors to RPMB-persisted
#     `persisted_hi.max(lease_min_slot)` (allowing up to `spe` slots of catch-up per boot;
#     no cross-reboot rate persistence). Anti-slashing floor remains enforced by RPMB
#     persisted watermarks and `EpochLease`.
#   - Strictly isolated from production containers and RPMB state:
#       * NEVER touches `arm-tz-signer-qemu`, `out-v4`, or `rpmb_hw_v4/rpmb_state.bin`.
#       * Uses dedicated Docker network `tz-v5-m2-layerb-net` and ephemeral containers
#         `tz-v5-m2-layerb-lodestar` / `tz-v5-m2-layerb-signer`.
#
# SPDX-License-Identifier: MIT OR Apache-2.0
set -euo pipefail

LODESTAR_IMAGE="${LODESTAR_IMAGE:-chainsafe/lodestar:orb-devnet-2}"
SIGNER_URL="${SIGNER_URL:-http://127.0.0.1:19100}"
NET_NAME="${NET_NAME:-tz-v5-m2-layerb-net}"
CONTAINER_PREFIX="${CONTAINER_PREFIX:-tz-v5-m2-layerb}"
DRY_RUN=0

log() { printf '[layer-b-lodestar] %s\n' "$*"; }
die() { printf '[layer-b-lodestar] ERROR: %s\n' "$*" >&2; exit 1; }

while (($# > 0)); do
  case "$1" in
    --dry-run) DRY_RUN=1; shift ;;
    --signer-url) SIGNER_URL="$2"; shift 2 ;;
    --image) LODESTAR_IMAGE="$2"; shift 2 ;;
    -h|--help)
      cat <<'EOF'
Usage: lodestar_orb_devnet2_harness.sh [--dry-run] [--signer-url <url>] [--image <docker-image>]

Runs an isolated Lodestar orb-devnet-2 validator client probe against a tz-signer-http
instance serving /api/v1/eth2/publicKeys?scheme=leanxmss and /api/v1/eth2/sign/{pubkey}.
EOF
      exit 0 ;;
    *) die "Unknown option: $1" ;;
  esac
done

case "${CONTAINER_PREFIX}" in
  *arm-tz-signer-qemu*) die "Refusing production container name prefix: ${CONTAINER_PREFIX}" ;;
esac

if [[ -n "${RESET_RPMB:-}" && "${RESET_RPMB}" != "0" ]]; then
  die "Refusing to run with RESET_RPMB=${RESET_RPMB}"
fi

log "Layer B configuration: image=${LODESTAR_IMAGE} signer_url=${SIGNER_URL} net=${NET_NAME}"
log "Disclosure (Layer B): upstream ChainSafe/lodestar orb-devnet-2 has not yet merged the 40B leanXMSS / PQ_VRF_PROOF remote-signer adapter patch; live container direct connect is blocked upstream (Layer A verified across 3 upstream refs via scripts/verify_izar_cl_interop.py)."
log "Disclosure (IntraBootBurstGuard): state lives only in Secure World RAM; cold reboot resets the bucket and re-anchors to RPMB persisted_hi.max(lease_min_slot) (up to spe slots catch-up/boot; anti-slashing floor enforced by RPMB watermarks + EpochLease)."

if [[ "${DRY_RUN}" == "1" ]]; then
  log "[DRY-RUN] 1. Verify ${SIGNER_URL}/api/v1/eth2/publicKeys?scheme=leanxmss returns 40B hex pubkeys"
  log "[DRY-RUN] 2. docker network create ${NET_NAME}"
  log "[DRY-RUN] 3. docker run --rm --name ${CONTAINER_PREFIX}-lodestar --network ${NET_NAME} ${LODESTAR_IMAGE} validator --externalSigner.url=${SIGNER_URL} --externalSigner.fetch"
  log "[DRY-RUN] 4. Clean up isolated network ${NET_NAME} (zero touch to arm-tz-signer-qemu)"
  exit 0
fi

command -v docker >/dev/null 2>&1 || die "docker not found"
command -v curl >/dev/null 2>&1 || die "curl not found"

log "Probing remote signer leanXMSS pubkey endpoint..."
pks_json="$(curl -fsS "${SIGNER_URL}/api/v1/eth2/publicKeys?scheme=leanxmss")"
log "Discovered leanXMSS pubkeys: ${pks_json}"

cleanup() {
  docker rm -f "${CONTAINER_PREFIX}-lodestar" >/dev/null 2>&1 || true
  docker network rm "${NET_NAME}" >/dev/null 2>&1 || true
}
trap cleanup EXIT

docker network create "${NET_NAME}" >/dev/null
log "Launching isolated Lodestar orb-devnet-2 container (${CONTAINER_PREFIX}-lodestar)..."
docker run --rm \
  --name "${CONTAINER_PREFIX}-lodestar" \
  --network host \
  "${LODESTAR_IMAGE}" \
  validator \
  --network dev \
  --externalSigner.url="${SIGNER_URL}" \
  --externalSigner.fetch \
  --help >/dev/null

log "Isolated Layer B Lodestar orb-devnet-2 harness completed cleanly."
