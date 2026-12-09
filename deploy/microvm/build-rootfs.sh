#!/usr/bin/env bash
# build-rootfs.sh
#
# Builds a minimal (~40MB) Alpine Linux ext4 rootfs image for lock-ai
# Firecracker and QEMU MicroVMs.
#
# Security properties of the resulting guest image:
#   - Static 'lockctl' binary installed at /usr/local/bin/lockctl
#   - Rust 'locksh-guestd' PID 1 & AF_VSOCK PTY exec daemon at /usr/local/bin/locksh-guestd
#   - Rust 'locksh-shim' pre-exec kernel enforcer (caps/seccomp/Landlock) at /usr/local/bin/locksh-shim
#   - Minimal guest init configuring virtio-vsock broker endpoint (vsock://2:7701) and exec port (7702)
#   - Dedicated non-root 'agent' user (UID 1000 / GID 1000)
#   - ZERO networking tools, DHCP clients, DNS resolvers, or network daemons
#   - Built using 'mkfs.ext4 -d' so no loop mounts are required
#
# Usage:
#   ./build-rootfs.sh [options]
#
# Example:
#   ./build-rootfs.sh --lockctl ./bin/lockctl --guestd ./bin/locksh-guestd --shim ./bin/locksh-shim --output ./lockai-rootfs.ext4

set -euo pipefail

ALPINE_VERSION="${ALPINE_VERSION:-3.20.3}"
ALPINE_ARCH="${ALPINE_ARCH:-x86_64}"
ALPINE_SHA256="${ALPINE_SHA256:-}"
IMAGE_SIZE_MB="${IMAGE_SIZE_MB:-48}"
OUTPUT_IMAGE="${OUTPUT_IMAGE:-./lockai-rootfs.ext4}"
LOCKCTL_BIN="${LOCKCTL_BIN:-}"
LOCKSH_GUESTD_BIN="${LOCKSH_GUESTD_BIN:-}"
LOCKSH_SHIM_BIN="${LOCKSH_SHIM_BIN:-}"
VSOCK_PORT="${VSOCK_PORT:-7701}"
GUEST_EXEC_PORT="${GUEST_EXEC_PORT:-7702}"
AGENT_UID="${AGENT_UID:-1000}"
AGENT_GID="${AGENT_GID:-1000}"

usage() {
  cat <<EOF
Usage: $(basename "$0") [OPTIONS]

Build a minimal Alpine Linux ext4 rootfs image (~40-48MB) for Firecracker/QEMU MicroVMs.

Options:
  --lockctl PATH          Path to statically-linked Linux lockctl binary (default: ./bin/lockctl)
  --guestd PATH           Path to Linux locksh-guestd binary (default: ./bin/locksh-guestd)
  --shim PATH             Path to Linux locksh-shim binary (default: ./bin/locksh-shim)
  --output PATH           Output ext4 image path (default: ${OUTPUT_IMAGE})
  --size-mb N             Ext4 image size in MiB (default: ${IMAGE_SIZE_MB})
  --alpine-version VER    Alpine minirootfs version (default: ${ALPINE_VERSION})
  --alpine-sha256 HASH    Expected SHA-256 checksum for Alpine minirootfs tarball (optional; otherwise verifies official .sha256)
  --arch ARCH             Target architecture: x86_64 or aarch64 (default: ${ALPINE_ARCH})
  --vsock-port PORT       Host broker virtio-vsock port (default: ${VSOCK_PORT})
  --guest-exec-port PORT  Guest exec daemon AF_VSOCK port (default: ${GUEST_EXEC_PORT})
  -h, --help              Show this help message
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --lockctl) LOCKCTL_BIN="$2"; shift 2 ;;
    --guestd) LOCKSH_GUESTD_BIN="$2"; shift 2 ;;
    --shim) LOCKSH_SHIM_BIN="$2"; shift 2 ;;
    --output) OUTPUT_IMAGE="$2"; shift 2 ;;
    --size-mb) IMAGE_SIZE_MB="$2"; shift 2 ;;
    --alpine-version) ALPINE_VERSION="$2"; shift 2 ;;
    --alpine-sha256) ALPINE_SHA256="$2"; shift 2 ;;
    --arch) ALPINE_ARCH="$2"; shift 2 ;;
    --vsock-port) VSOCK_PORT="$2"; shift 2 ;;
    --guest-exec-port) GUEST_EXEC_PORT="$2"; shift 2 ;;
    -h|--help) usage; exit 0 ;;
    *) echo "Unknown option: $1" >&2; usage; exit 1 ;;
  esac
done

log() {
  printf '[build-rootfs] %s\n' "$*"
}

die() {
  printf '[build-rootfs] ERROR: %s\n' "$*" >&2
  exit 1
}

# Check required host utilities
for cmd in curl tar mkfs.ext4 truncate sha256sum; do
  command -v "${cmd}" >/dev/null 2>&1 || die "Required command '${cmd}' not found."
done

# Locate or compile static lockctl binary
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/../.." && pwd)"

if [[ -z "${LOCKCTL_BIN}" ]]; then
  if [[ -x "${REPO_ROOT}/bin/lockctl" ]]; then
    LOCKCTL_BIN="${REPO_ROOT}/bin/lockctl"
  elif command -v go >/dev/null 2>&1 && [[ -d "${REPO_ROOT}/cmd/lockctl" ]]; then
    LOCKCTL_BIN="$(mktemp /tmp/lockctl-static.XXXXXX)"
    GOARCH="amd64"
    [[ "${ALPINE_ARCH}" == "aarch64" ]] && GOARCH="arm64"
    log "Building static Linux lockctl binary (GOARCH=${GOARCH})..."
    (cd "${REPO_ROOT}" && CGO_ENABLED=0 GOOS=linux GOARCH="${GOARCH}" go build -trimpath -ldflags="-s -w" -o "${LOCKCTL_BIN}" ./cmd/lockctl)
    CLEANUP_LOCKCTL=1
  else
    die "Pass --lockctl /path/to/static-lockctl (or build ./cmd/lockctl with Go installed)."
  fi
fi

[[ -f "${LOCKCTL_BIN}" ]] || die "lockctl binary not found: ${LOCKCTL_BIN}"

# Locate or build Rust locksh-guestd binary
if [[ -z "${LOCKSH_GUESTD_BIN}" ]]; then
  if [[ -x "${REPO_ROOT}/bin/locksh-guestd" ]]; then
    LOCKSH_GUESTD_BIN="${REPO_ROOT}/bin/locksh-guestd"
  elif command -v cargo >/dev/null 2>&1 && [[ -d "${REPO_ROOT}/rust/locksh-guestd" ]]; then
    log "Building Rust locksh-guestd binary..."
    (cd "${REPO_ROOT}/rust/locksh-guestd" && RUSTFLAGS="-C target-feature=+crt-static" cargo build --release)
    LOCKSH_GUESTD_BIN="${REPO_ROOT}/rust/locksh-guestd/target/release/locksh-guestd"
  else
    die "Pass --guestd /path/to/locksh-guestd (or build ./rust/locksh-guestd into ./bin/locksh-guestd)."
  fi
fi
[[ -f "${LOCKSH_GUESTD_BIN}" ]] || die "locksh-guestd binary not found: ${LOCKSH_GUESTD_BIN}"

# Locate or build Rust locksh-shim binary
if [[ -z "${LOCKSH_SHIM_BIN}" ]]; then
  if [[ -x "${REPO_ROOT}/bin/locksh-shim" ]]; then
    LOCKSH_SHIM_BIN="${REPO_ROOT}/bin/locksh-shim"
  elif command -v cargo >/dev/null 2>&1 && [[ -d "${REPO_ROOT}/rust/locksh-shim" ]]; then
    log "Building Rust locksh-shim binary..."
    (cd "${REPO_ROOT}/rust/locksh-shim" && RUSTFLAGS="-C target-feature=+crt-static" cargo build --release)
    LOCKSH_SHIM_BIN="${REPO_ROOT}/rust/locksh-shim/target/release/locksh-shim"
  else
    die "Pass --shim /path/to/locksh-shim (or build ./rust/locksh-shim into ./bin/locksh-shim)."
  fi
fi
[[ -f "${LOCKSH_SHIM_BIN}" ]] || die "locksh-shim binary not found: ${LOCKSH_SHIM_BIN}"

# Verify guest binaries are statically linked if 'file' is available
if command -v file >/dev/null 2>&1; then
  for bin_path in "${LOCKCTL_BIN}" "${LOCKSH_GUESTD_BIN}" "${LOCKSH_SHIM_BIN}"; do
    if file "${bin_path}" | grep -q "dynamically linked"; then
      log "WARNING: ${bin_path} appears dynamically linked; Alpine (musl) MicroVMs require static binaries (CGO_ENABLED=0 or musl target)."
    fi
  done
fi

WORK_DIR="$(mktemp -d /tmp/lockai-rootfs.XXXXXX)"
ROOTFS_DIR="${WORK_DIR}/rootfs"
mkdir -p "${ROOTFS_DIR}"

cleanup() {
  rm -rf "${WORK_DIR}"
  if [[ "${CLEANUP_LOCKCTL:-0}" -eq 1 ]]; then
    rm -f "${LOCKCTL_BIN}"
  fi
}
trap cleanup EXIT

# 1. Fetch and verify Alpine minirootfs SHA-256
ALPINE_BRANCH="v${ALPINE_VERSION%.*}"
TARBALL_NAME="alpine-minirootfs-${ALPINE_VERSION}-${ALPINE_ARCH}.tar.gz"
TARBALL_URL="https://dl-cdn.alpinelinux.org/alpine/${ALPINE_BRANCH}/releases/${ALPINE_ARCH}/${TARBALL_NAME}"

log "Downloading ${TARBALL_URL}..."
curl -fL --retry 3 -o "${WORK_DIR}/${TARBALL_NAME}" "${TARBALL_URL}"

EXPECTED_SHA256="${ALPINE_SHA256}"
if [[ -z "${EXPECTED_SHA256}" ]]; then
  log "Downloading official checksum ${TARBALL_URL}.sha256..."
  curl -fL --retry 3 -o "${WORK_DIR}/${TARBALL_NAME}.sha256" "${TARBALL_URL}.sha256"
  EXPECTED_SHA256="$(awk '{print $1; exit}' "${WORK_DIR}/${TARBALL_NAME}.sha256")"
fi
[[ "${EXPECTED_SHA256}" =~ ^[0-9a-fA-F]{64}$ ]] || die "Invalid or missing SHA-256 checksum for ${TARBALL_NAME} (set --alpine-sha256 or ALPINE_SHA256)."
log "Verifying SHA-256 checksum for ${TARBALL_NAME}..."
printf '%s  %s\n' "${EXPECTED_SHA256}" "${WORK_DIR}/${TARBALL_NAME}" | sha256sum -c - || die "SHA-256 verification failed for ${TARBALL_NAME}"

log "Extracting Alpine minirootfs..."
tar -xzf "${WORK_DIR}/${TARBALL_NAME}" -C "${ROOTFS_DIR}"

# 2. Strip all networking utilities, daemons, and DNS configuration
log "Removing networking tools, daemons, and network configs..."
NET_BINS=(
  bin/ping bin/ping6 bin/netstat
  sbin/ifconfig sbin/route sbin/udhcpc sbin/ip sbin/arp sbin/tunctl
  usr/bin/wget usr/bin/nc usr/bin/nslookup usr/bin/telnet usr/bin/ftpget usr/bin/ftpput
  usr/bin/traceroute usr/bin/traceroute6 usr/bin/tftp usr/bin/whois
  usr/sbin/httpd usr/sbin/inetd usr/sbin/ntpd usr/sbin/telnetd usr/sbin/udhcpd
)
for rel in "${NET_BINS[@]}"; do
  rm -f "${ROOTFS_DIR}/${rel}"
done

rm -rf "${ROOTFS_DIR}/etc/network" \
       "${ROOTFS_DIR}/etc/resolv.conf" \
       "${ROOTFS_DIR}/etc/udhcpc" \
       "${ROOTFS_DIR}/etc/apk/repositories"

printf 'lockai-microvm\n' > "${ROOTFS_DIR}/etc/hostname"
cat > "${ROOTFS_DIR}/etc/hosts" <<'EOF'
127.0.0.1 localhost lockai-microvm
EOF

# 3. Install guest binaries (lockctl, locksh-guestd, locksh-shim)
install -d -m 0755 "${ROOTFS_DIR}/usr/local/bin"
install -m 0755 "${LOCKCTL_BIN}" "${ROOTFS_DIR}/usr/local/bin/lockctl"
install -m 0755 "${LOCKSH_GUESTD_BIN}" "${ROOTFS_DIR}/usr/local/bin/locksh-guestd"
install -m 0755 "${LOCKSH_SHIM_BIN}" "${ROOTFS_DIR}/usr/local/bin/locksh-shim"

# 4. Provision non-root 'agent' user & workspace mountpoint
if ! grep -q '^agent:' "${ROOTFS_DIR}/etc/group"; then
  printf 'agent:x:%s:\n' "${AGENT_GID}" >> "${ROOTFS_DIR}/etc/group"
fi
if ! grep -q '^agent:' "${ROOTFS_DIR}/etc/passwd"; then
  printf 'agent:x:%s:%s:lock-ai sandbox agent:/home/agent:/bin/sh\n' "${AGENT_UID}" "${AGENT_GID}" >> "${ROOTFS_DIR}/etc/passwd"
fi
if ! grep -q '^agent:' "${ROOTFS_DIR}/etc/shadow"; then
  printf 'agent:!:19700:0:99999:7:::\n' >> "${ROOTFS_DIR}/etc/shadow"
fi

install -d -m 0755 "${ROOTFS_DIR}/home/agent" "${ROOTFS_DIR}/workspace" "${ROOTFS_DIR}/proc" "${ROOTFS_DIR}/sys" "${ROOTFS_DIR}/dev" "${ROOTFS_DIR}/tmp" "${ROOTFS_DIR}/run"
chmod 1777 "${ROOTFS_DIR}/tmp"

# Pre-populate agent profile with broker endpoint and clean prompt
cat > "${ROOTFS_DIR}/home/agent/.profile" <<EOF
export HOME=/home/agent
export PATH=/usr/local/bin:/usr/bin:/bin
export LOCKAI_BROKER=vsock://2:${VSOCK_PORT}
export PS1='[lockai-vm \W]\$ '
EOF

# 5. Write minimal vsock-aware guest init (/sbin/init)
#    Mounts virtual filesystems, mounts workspace block device (/dev/vdb) if attached,
#    exports broker metadata, and execs locksh-guestd as PID 1 listening on AF_VSOCK.
cat > "${ROOTFS_DIR}/sbin/init" <<EOF
#!/bin/sh
set -eu

export PATH=/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin

# Mount kernel pseudo-filesystems with nosuid/nodev/noexec/hidepid=2 hardening
mount -t proc -o nosuid,nodev,noexec,hidepid=2 proc /proc 2>/dev/null || mount -t proc -o nosuid,nodev,noexec proc /proc 2>/dev/null || true
mount -t sysfs -o nosuid,nodev,noexec sysfs /sys 2>/dev/null || true
mount -t devtmpfs -o nosuid,noexec devtmpfs /dev 2>/dev/null || true
mkdir -p /dev/pts /dev/shm /tmp /run /workspace
mount -t devpts -o nosuid,noexec devpts /dev/pts 2>/dev/null || true
mount -t tmpfs -o nosuid,nodev,noexec,mode=1777,size=64M tmpfs /tmp 2>/dev/null || true
mount -t tmpfs -o nosuid,nodev,noexec,mode=0755,size=16M tmpfs /run 2>/dev/null || true

hostname lockai-microvm 2>/dev/null || true

# Parse optional kernel cmdline overrides (lockai.sandbox_id=... lockai.broker=... lockai.guest_exec_port=...)
SANDBOX_ID="microvm"
SESSION_ID="primary"
AGENT_NAME="agent"
VSOCK_PORT="${VSOCK_PORT}"
BROKER_ENDPOINT=""
GUEST_EXEC_PORT="${GUEST_EXEC_PORT}"

for tok in \$(cat /proc/cmdline 2>/dev/null); do
  case "\$tok" in
    lockai.sandbox_id=*)      SANDBOX_ID="\${tok#lockai.sandbox_id=}" ;;
    lockai.sandbox=*)         SANDBOX_ID="\${tok#lockai.sandbox=}" ;;
    lockai.session=*)         SESSION_ID="\${tok#lockai.session=}" ;;
    lockai.agent=*)           AGENT_NAME="\${tok#lockai.agent=}" ;;
    lockai.broker=*)          BROKER_ENDPOINT="\${tok#lockai.broker=}" ;;
    lockai.vsock_port=*)      VSOCK_PORT="\${tok#lockai.vsock_port=}" ;;
    lockai.guest_exec_port=*) GUEST_EXEC_PORT="\${tok#lockai.guest_exec_port=}" ;;
  esac
done

if [ -z "\${BROKER_ENDPOINT}" ]; then
  BROKER_ENDPOINT="vsock://2:\${VSOCK_PORT}"
fi

# Mount secondary virtio block device (/dev/vdb) as the ephemeral/CoW workspace if attached
if [ -b /dev/vdb ]; then
  mount -o rw,nosuid,nodev /dev/vdb /workspace 2>/dev/null || true
  chown ${AGENT_UID}:${AGENT_GID} /workspace 2>/dev/null || true
fi

export LOCKAI_BROKER="\${BROKER_ENDPOINT}"
export LOCKAI_SANDBOX_ID="\${SANDBOX_ID}"
export LOCKAI_SESSION_ID="\${SESSION_ID}"
export LOCKAI_AGENT_NAME="\${AGENT_NAME}"

echo "[lockai-guest] booted sandbox=\${SANDBOX_ID} session=\${SESSION_ID} broker=\${LOCKAI_BROKER} guestd_port=\${GUEST_EXEC_PORT}"
echo "[lockai-guest] direct network disabled; use 'lockctl' for brokered host access."

cd /workspace

# Hand over PID 1 directly to locksh-guestd (AF_VSOCK PTY exec daemon + zombie reaper)
exec /usr/local/bin/locksh-guestd \
  --pid1 \
  --port "\${GUEST_EXEC_PORT}" \
  --shim /usr/local/bin/locksh-shim \
  --require-shim \
  --uid "${AGENT_UID}" \
  --gid "${AGENT_GID}"
EOF
chmod 0755 "${ROOTFS_DIR}/sbin/init"

# Fix ownership of /home/agent and /workspace when running as root; otherwise mke2fs sets root ownership
if [[ "$(id -u)" -eq 0 ]]; then
  chown -R "${AGENT_UID}:${AGENT_GID}" "${ROOTFS_DIR}/home/agent" "${ROOTFS_DIR}/workspace"
fi

# 6. Create ext4 image cleanly without loop mounts
mkdir -p "$(dirname "${OUTPUT_IMAGE}")"
rm -f "${OUTPUT_IMAGE}"
truncate -s "${IMAGE_SIZE_MB}M" "${OUTPUT_IMAGE}"

log "Formatting ${OUTPUT_IMAGE} (${IMAGE_SIZE_MB} MiB ext4)..."
mkfs.ext4 -q -F -L lockai-root -d "${ROOTFS_DIR}" "${OUTPUT_IMAGE}"

FINAL_SIZE="$(du -h "${OUTPUT_IMAGE}" | awk '{print $1}')"
log "Done! Built minimal MicroVM rootfs: ${OUTPUT_IMAGE} (${FINAL_SIZE})"
log "Verify guest layout with: debugfs -R 'ls -l /usr/local/bin' ${OUTPUT_IMAGE}"
