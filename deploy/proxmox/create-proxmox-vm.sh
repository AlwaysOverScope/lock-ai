#!/usr/bin/env bash
# create-proxmox-vm.sh
#
# Creates a hardened Proxmox VE KVM VM template configured with nested
# virtualization (--cpu host) so both Firecracker/QEMU MicroVMs and Bubblewrap
# locked shells run natively inside the lock-ai host VM.
#
# Usage:
#   ./create-proxmox-vm.sh [options]
#
# Environment variables (all optional; CLI flags take precedence):
#   VMID             Proxmox VM ID (default: 9100)
#   VM_NAME          VM/Template name (default: lock-ai-host)
#   STORAGE          Target Proxmox disk storage (default: local-lvm)
#   SNIPPET_STORAGE  Proxmox storage with snippets enabled (default: local)
#   BRIDGE           Network bridge for host management/API (default: vmbr0)
#   VLAN_TAG         Optional VLAN tag for BRIDGE (default: empty)
#   CORES            vCPU cores (default: 4)
#   MEMORY           RAM in MiB (default: 8192)
#   DISK_SIZE        Root disk size (default: 32G)
#   CLOUD_IMAGE_URL  Ubuntu 24.04 cloud image URL
#   CLOUD_INIT_FILE  Path to cloud-init.yaml (default: sibling cloud-init.yaml)
#   SSH_PUBKEY_FILE  Optional SSH public key file for operator access
#   CONVERT_TEMPLATE Convert VM to Proxmox template when finished (default: 1)

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

VMID="${VMID:-9100}"
VM_NAME="${VM_NAME:-lock-ai-host}"
STORAGE="${STORAGE:-local-lvm}"
SNIPPET_STORAGE="${SNIPPET_STORAGE:-local}"
BRIDGE="${BRIDGE:-vmbr0}"
VLAN_TAG="${VLAN_TAG:-}"
CORES="${CORES:-4}"
MEMORY="${MEMORY:-8192}"
DISK_SIZE="${DISK_SIZE:-32G}"
CLOUD_IMAGE_URL="${CLOUD_IMAGE_URL:-https://cloud-images.ubuntu.com/noble/current/noble-server-cloudimg-amd64.img}"
CLOUD_IMAGE_SHA256="${CLOUD_IMAGE_SHA256:-}"
CLOUD_IMAGE_SHA256_URL="${CLOUD_IMAGE_SHA256_URL:-}"
CLOUD_INIT_FILE="${CLOUD_INIT_FILE:-${SCRIPT_DIR}/cloud-init.yaml}"
SSH_PUBKEY_FILE="${SSH_PUBKEY_FILE:-}"
CONVERT_TEMPLATE="${CONVERT_TEMPLATE:-1}"
CI_USER="${CI_USER:-operator}"
IPCONFIG0="${IPCONFIG0:-ip=dhcp}"

usage() {
  cat <<EOF
Usage: $(basename "$0") [OPTIONS]

Create a Proxmox VE KVM VM template ready to host lock-ai (Bubblewrap + MicroVMs).

Options:
  --vmid ID               Proxmox VM ID (default: ${VMID})
  --name NAME             VM name (default: ${VM_NAME})
  --storage STORAGE       Proxmox disk storage (default: ${STORAGE})
  --snippets STORAGE      Proxmox snippet storage (default: ${SNIPPET_STORAGE})
  --bridge BRIDGE         Network bridge (default: ${BRIDGE})
  --vlan TAG              Optional VLAN tag on network interface
  --cores N               vCPU cores (default: ${CORES})
  --memory MB             RAM in MiB (default: ${MEMORY})
  --disk SIZE             Root disk size, e.g. 32G (default: ${DISK_SIZE})
  --cloud-init PATH       Path to cloud-init.yaml (default: ${CLOUD_INIT_FILE})
  --image-sha256 HASH     Expected SHA-256 checksum for cloud image (optional; otherwise verifies SHA256SUMS)
  --ssh-key PATH          SSH public key file to inject via cloud-init
  --ipconfig SPEC         Proxmox ipconfig0 value (default: ${IPCONFIG0})
  --no-template           Leave as runnable VM instead of converting to template
  -h, --help              Show this help message
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --vmid) VMID="$2"; shift 2 ;;
    --name) VM_NAME="$2"; shift 2 ;;
    --storage) STORAGE="$2"; shift 2 ;;
    --snippets) SNIPPET_STORAGE="$2"; shift 2 ;;
    --bridge) BRIDGE="$2"; shift 2 ;;
    --vlan) VLAN_TAG="$2"; shift 2 ;;
    --cores) CORES="$2"; shift 2 ;;
    --memory) MEMORY="$2"; shift 2 ;;
    --disk) DISK_SIZE="$2"; shift 2 ;;
    --cloud-init) CLOUD_INIT_FILE="$2"; shift 2 ;;
    --image-sha256) CLOUD_IMAGE_SHA256="$2"; shift 2 ;;
    --ssh-key) SSH_PUBKEY_FILE="$2"; shift 2 ;;
    --ipconfig) IPCONFIG0="$2"; shift 2 ;;
    --no-template) CONVERT_TEMPLATE=0; shift ;;
    -h|--help) usage; exit 0 ;;
    *) echo "Unknown option: $1" >&2; usage; exit 1 ;;
  esac
done

log() {
  printf '[create-proxmox-vm] %s\n' "$*"
}

die() {
  printf '[create-proxmox-vm] ERROR: %s\n' "$*" >&2
  exit 1
}

# 1. Verify Proxmox host prerequisites
command -v qm >/dev/null 2>&1 || die "'qm' command not found. Run this script on a Proxmox VE node."
command -v pvesm >/dev/null 2>&1 || die "'pvesm' command not found."
command -v sha256sum >/dev/null 2>&1 || die "'sha256sum' command not found."
[[ -f "${CLOUD_INIT_FILE}" ]] || die "cloud-init file not found: ${CLOUD_INIT_FILE}"

if qm status "${VMID}" >/dev/null 2>&1; then
  die "VMID ${VMID} already exists. Destroy it first or choose another --vmid."
fi

# 2. Check nested KVM virtualization on the Proxmox host (required for Firecracker/QEMU MicroVMs)
NESTED_OK=0
if [[ -r /sys/module/kvm_intel/parameters/nested ]]; then
  val="$(cat /sys/module/kvm_intel/parameters/nested)"
  [[ "${val}" == "Y" || "${val}" == "1" ]] && NESTED_OK=1
elif [[ -r /sys/module/kvm_amd/parameters/nested ]]; then
  val="$(cat /sys/module/kvm_amd/parameters/nested)"
  [[ "${val}" == "Y" || "${val}" == "1" ]] && NESTED_OK=1
fi

if [[ "${NESTED_OK}" -ne 1 ]]; then
  log "WARNING: Nested KVM does not appear enabled on this Proxmox host."
  log "  Bubblewrap locked shells will still work, but Firecracker/QEMU MicroVMs need nested KVM."
  log "  Enable on Intel: echo 'options kvm-intel nested=Y' > /etc/modprobe.d/kvm-intel.conf"
  log "  Enable on AMD:   echo 'options kvm-amd nested=1'   > /etc/modprobe.d/kvm-amd.conf"
fi

# 3. Install cloud-init snippet into Proxmox snippet directory
SNIPPET_DIR="/var/lib/vz/snippets"
if [[ "${SNIPPET_STORAGE}" != "local" ]]; then
  STORAGE_PATH="$(pvesm path "${SNIPPET_STORAGE}:snippets/probe" 2>/dev/null | xargs dirname || true)"
  if [[ -n "${STORAGE_PATH}" ]]; then
    SNIPPET_DIR="${STORAGE_PATH}"
  fi
fi

mkdir -p "${SNIPPET_DIR}"
SNIPPET_NAME="lockai-${VMID}-cloud-init.yaml"
cp "${CLOUD_INIT_FILE}" "${SNIPPET_DIR}/${SNIPPET_NAME}"
chmod 0644 "${SNIPPET_DIR}/${SNIPPET_NAME}"
log "Installed cloud-init snippet at ${SNIPPET_DIR}/${SNIPPET_NAME}"

# Ensure snippet storage supports 'snippets' content type
if ! pvesm status --storage "${SNIPPET_STORAGE}" >/dev/null 2>&1; then
  die "Snippet storage '${SNIPPET_STORAGE}' not found."
fi

# 4. Download and verify cloud image SHA-256 using a private 0700 cache & staging dir
CACHE_DIR="/var/cache/lockai-images"
if [[ -L "${CACHE_DIR}" ]]; then
  die "Refusing to use symlinked cache directory: ${CACHE_DIR}"
fi
install -d -m 0700 "${CACHE_DIR}"
chmod 0700 "${CACHE_DIR}"
STAGING_DIR="$(mktemp -d "${CACHE_DIR}/.staging.XXXXXX")"
chmod 0700 "${STAGING_DIR}"
cleanup_staging() {
  rm -rf "${STAGING_DIR}"
}
trap cleanup_staging EXIT

IMAGE_NAME="$(basename "${CLOUD_IMAGE_URL}")"
IMAGE_FILE="${CACHE_DIR}/${IMAGE_NAME}"

EXPECTED_IMG_SHA256="${CLOUD_IMAGE_SHA256}"
if [[ -z "${EXPECTED_IMG_SHA256}" ]]; then
  SHA_URL="${CLOUD_IMAGE_SHA256_URL:-${CLOUD_IMAGE_URL%/*}/SHA256SUMS}"
  log "Fetching cloud image checksums from ${SHA_URL}..."
  SUMS_FILE="${STAGING_DIR}/SHA256SUMS"
  curl -fL --retry 3 -o "${SUMS_FILE}" "${SHA_URL}" || die "Failed to fetch SHA256SUMS (pass --image-sha256 or CLOUD_IMAGE_SHA256 to pin explicitly)."
  EXPECTED_IMG_SHA256="$(awk -v img="${IMAGE_NAME}" '$2 == img || $2 == "*"img {print $1; exit}' "${SUMS_FILE}")"
fi
[[ "${EXPECTED_IMG_SHA256}" =~ ^[0-9a-fA-F]{64}$ ]] || die "Missing or invalid SHA-256 checksum for ${IMAGE_NAME} (set --image-sha256 or CLOUD_IMAGE_SHA256)."

if [[ ! -f "${IMAGE_FILE}" ]]; then
  log "Downloading cloud image: ${CLOUD_IMAGE_URL}"
  STAGED_IMG="${STAGING_DIR}/${IMAGE_NAME}"
  curl -fL --retry 3 --progress-bar -o "${STAGED_IMG}" "${CLOUD_IMAGE_URL}"
  log "Verifying SHA-256 checksum for downloaded image..."
  printf '%s  %s\n' "${EXPECTED_IMG_SHA256}" "${STAGED_IMG}" | sha256sum -c - || die "SHA-256 verification failed for ${STAGED_IMG}"
  chmod 0600 "${STAGED_IMG}"
  mv "${STAGED_IMG}" "${IMAGE_FILE}"
else
  log "Using cached cloud image: ${IMAGE_FILE}"
  log "Verifying SHA-256 checksum for ${IMAGE_FILE}..."
  printf '%s  %s\n' "${EXPECTED_IMG_SHA256}" "${IMAGE_FILE}" | sha256sum -c - || die "SHA-256 verification failed for ${IMAGE_FILE}"
fi

# 5. Create KVM VM with --cpu host for nested virtualization + virtio devices
NET_ARG="virtio,bridge=${BRIDGE},firewall=1"
if [[ -n "${VLAN_TAG}" ]]; then
  NET_ARG="${NET_ARG},tag=${VLAN_TAG}"
fi

log "Creating VM ${VMID} (${VM_NAME}): cores=${CORES}, memory=${MEMORY}MiB, cpu=host"
qm create "${VMID}" \
  --name "${VM_NAME}" \
  --ostype l26 \
  --machine q35 \
  --cpu host \
  --cores "${CORES}" \
  --sockets 1 \
  --memory "${MEMORY}" \
  --balloon 0 \
  --scsihw virtio-scsi-single \
  --net0 "${NET_ARG}" \
  --serial0 socket \
  --vga serial0 \
  --agent enabled=1,fstrim_cloned_disks=1 \
  --rng0 source=/dev/urandom \
  --onboot 1

# 6. Import and attach root disk
log "Importing disk image into storage '${STORAGE}'..."
qm importdisk "${VMID}" "${IMAGE_FILE}" "${STORAGE}" --format qcow2 >/dev/null

# Handle both LVM/ZFS (vm-<id>-disk-0) and directory (vm-<id>-disk-0.qcow2) naming
IMPORTED_VOL="$(qm config "${VMID}" | awk '/^unused0:/ {print $2; exit}')"
[[ -n "${IMPORTED_VOL}" ]] || die "Failed to locate imported disk volume in VM config."

qm set "${VMID}" \
  --scsi0 "${IMPORTED_VOL},discard=on,iothread=1,ssd=1" \
  --boot order=scsi0

log "Resizing root disk to ${DISK_SIZE}..."
qm resize "${VMID}" scsi0 "${DISK_SIZE}"

# 7. Attach Cloud-Init drive and custom user-data
qm set "${VMID}" \
  --ide2 "${STORAGE}:cloudinit" \
  --ciuser "${CI_USER}" \
  --ipconfig0 "${IPCONFIG0}" \
  --cicustom "user=${SNIPPET_STORAGE}:snippets/${SNIPPET_NAME}"

if [[ -n "${SSH_PUBKEY_FILE}" ]]; then
  [[ -f "${SSH_PUBKEY_FILE}" ]] || die "SSH public key file not found: ${SSH_PUBKEY_FILE}"
  qm set "${VMID}" --sshkeys "${SSH_PUBKEY_FILE}"
fi

# Add human-readable description
qm set "${VMID}" --description "lock-ai hardened AI sandbox host (Bubblewrap + Firecracker/QEMU MicroVMs). Nested KVM enabled (--cpu host)."

# 8. Optionally convert to Proxmox template
if [[ "${CONVERT_TEMPLATE}" -eq 1 ]]; then
  log "Converting VM ${VMID} into a Proxmox template..."
  qm template "${VMID}"
  log "Template ${VMID} (${VM_NAME}) ready!"
  log "Clone a production host with:"
  log "  qm clone ${VMID} 201 --name lockai-prod-01 --full"
  log "  qm start 201"
else
  log "VM ${VMID} (${VM_NAME}) created and ready to start:"
  log "  qm start ${VMID}"
  log "  qm terminal ${VMID}"
fi
