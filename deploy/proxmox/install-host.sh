#!/usr/bin/env bash
#
# One-command host installer for lock-ai on Proxmox VE KVM VMs, Debian/Ubuntu
# bare-metal hosts, and Linux/LXC containers.
#
# Installs:
#   - lockai, lockctl, locksh-shim, locksh-guestd -> <prefix> (default: /usr/local/bin, 0755)
#   - Dedicated unprivileged 'lockai' system user/group (+ 'kvm' group if present)
#   - /etc/lockai (0750), /var/lib/lockai (0700), /run/lockai (0700)
#   - Policy templates from configs/ without clobbering existing operator files
#   - Random 256-bit LOCKAI_API_TOKEN in /etc/lockai/env (0600) if absent
#   - Hardened systemd unit /etc/systemd/system/lockai.service (unless --no-systemd)
#
# Usage:
#   sudo ./deploy/proxmox/install-host.sh
#   sudo ./deploy/proxmox/install-host.sh --build
#   sudo ./deploy/proxmox/install-host.sh --bin-dir ./bin --prefix /usr/local/bin
#   sudo ./deploy/proxmox/install-host.sh --no-systemd

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/../.." && pwd)"

BIN_DIR="${REPO_ROOT}/bin"
PREFIX="/usr/local/bin"
DO_BUILD=0
NO_SYSTEMD=0

LOCKAI_USER="lockai"
LOCKAI_GROUP="lockai"
ETC_DIR="/etc/lockai"
STATE_DIR="/var/lib/lockai"
RUN_DIR="/run/lockai"
ENV_FILE="${ETC_DIR}/env"
SERVICE_SRC="${SCRIPT_DIR}/lockai.service"
SERVICE_DST="/etc/systemd/system/lockai.service"

BINARIES=(lockai lockctl locksh-shim locksh-guestd)

usage() {
  cat <<'EOF'
Usage: sudo ./deploy/proxmox/install-host.sh [OPTIONS]

Options:
  --bin-dir <dir>    Directory containing built binaries (default: ./bin)
  --build            Build Go and Rust binaries from source via 'make build' first
  --prefix <dir>     Destination binary directory (default: /usr/local/bin)
  --no-systemd       Skip installing lockai.service and reloading systemd
  -h, --help         Show this help message

Examples:
  sudo ./deploy/proxmox/install-host.sh --bin-dir ./bin
  sudo ./deploy/proxmox/install-host.sh --build --prefix /usr/local/bin
  sudo ./deploy/proxmox/install-host.sh --no-systemd
EOF
}

log() {
  printf '[lockai-install] %s\n' "$*"
}

warn() {
  printf '[lockai-install] WARNING: %s\n' "$*" >&2
}

die() {
  printf '[lockai-install] ERROR: %s\n' "$*" >&2
  exit 1
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --bin-dir)
      [[ $# -ge 2 ]] || die "missing value for --bin-dir"
      BIN_DIR="$2"
      shift 2
      ;;
    --bin-dir=*)
      BIN_DIR="${1#--bin-dir=}"
      shift
      ;;
    --prefix)
      [[ $# -ge 2 ]] || die "missing value for --prefix"
      PREFIX="$2"
      shift 2
      ;;
    --prefix=*)
      PREFIX="${1#--prefix=}"
      shift
      ;;
    --build)
      DO_BUILD=1
      shift
      ;;
    --no-systemd)
      NO_SYSTEMD=1
      shift
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      die "unknown option: $1 (use --help)"
      ;;
  esac
done

if [[ "${EUID}" -ne 0 ]]; then
  die "this installer must be run as root (try: sudo $0 $*)"
fi

generate_token_hex() {
  if command -v openssl >/dev/null 2>&1; then
    openssl rand -hex 32
    return 0
  fi
  if command -v python3 >/dev/null 2>&1; then
    python3 -c 'import secrets; print(secrets.token_hex(32))'
    return 0
  fi
  od -An -tx1 -N32 /dev/urandom | tr -d ' \n'
  printf '\n'
}

copy_if_missing() {
  local src="$1"
  local dst="$2"
  local mode="$3"
  local owner="$4"
  local group="$5"

  if [[ ! -f "${src}" ]]; then
    warn "template not found, skipping: ${src}"
    return 0
  fi
  if [[ -e "${dst}" ]]; then
    log "preserving existing file: ${dst}"
    return 0
  fi
  install -o "${owner}" -g "${group}" -m "${mode}" "${src}" "${dst}"
  log "installed config: ${dst} (${mode})"
}

# 1. Optional build from source
if [[ "${DO_BUILD}" -eq 1 ]]; then
  log "building lock-ai Go and Rust binaries from ${REPO_ROOT}..."
  if [[ -n "${SUDO_USER:-}" && "${SUDO_USER}" != "root" ]]; then
    # Build as invoking user when run via sudo so user-installed go/cargo toolchains are found.
    su - "${SUDO_USER}" -c "cd $(printf '%q' "${REPO_ROOT}") && make build"
  else
    (cd "${REPO_ROOT}" && make build)
  fi
  BIN_DIR="${REPO_ROOT}/bin"
fi

# 2. Verify all required binaries exist before mutating host state
for bin in "${BINARIES[@]}"; do
  if [[ ! -f "${BIN_DIR}/${bin}" ]]; then
    die "required binary not found: ${BIN_DIR}/${bin} (run 'make build' or pass --build / --bin-dir)"
  fi
done

# 3. Create dedicated unprivileged system user and group
if ! getent group "${LOCKAI_GROUP}" >/dev/null 2>&1; then
  log "creating system group '${LOCKAI_GROUP}'"
  groupadd --system "${LOCKAI_GROUP}"
else
  log "system group '${LOCKAI_GROUP}' already exists"
fi

if ! id -u "${LOCKAI_USER}" >/dev/null 2>&1; then
  log "creating system user '${LOCKAI_USER}'"
  NOLOGIN_SHELL="/usr/sbin/nologin"
  if [[ ! -x "${NOLOGIN_SHELL}" ]]; then
    NOLOGIN_SHELL="/sbin/nologin"
  fi
  useradd \
    --system \
    --gid "${LOCKAI_GROUP}" \
    --home-dir "${STATE_DIR}" \
    --no-create-home \
    --shell "${NOLOGIN_SHELL}" \
    --comment "lock-ai host supervisor and capability broker" \
    "${LOCKAI_USER}"
else
  log "system user '${LOCKAI_USER}' already exists"
fi

if getent group kvm >/dev/null 2>&1; then
  if id -nG "${LOCKAI_USER}" | tr ' ' '\n' | grep -qx "kvm"; then
    log "user '${LOCKAI_USER}' is already in 'kvm' group"
  else
    log "adding '${LOCKAI_USER}' to 'kvm' group for MicroVM access"
    usermod -aG kvm "${LOCKAI_USER}"
  fi
else
  log "no 'kvm' group detected (LXC or non-KVM host); Bubblewrap driver remains available"
fi

# 4. Install binaries with 0755 permissions
install -d -m 0755 "${PREFIX}"
for bin in "${BINARIES[@]}"; do
  install -o root -g root -m 0755 "${BIN_DIR}/${bin}" "${PREFIX}/${bin}"
  log "installed ${PREFIX}/${bin} (0755)"
done

# 5. Create locked-down configuration, state, and runtime directories
install -d -o root -g "${LOCKAI_GROUP}" -m 0750 "${ETC_DIR}"
install -d -o "${LOCKAI_USER}" -g "${LOCKAI_GROUP}" -m 0700 "${STATE_DIR}"
install -d -o "${LOCKAI_USER}" -g "${LOCKAI_GROUP}" -m 0700 \
  "${STATE_DIR}/workspaces" \
  "${STATE_DIR}/exports" \
  "${STATE_DIR}/images"
install -d -o "${LOCKAI_USER}" -g "${LOCKAI_GROUP}" -m 0700 "${RUN_DIR}"
log "configured directories: ${ETC_DIR} (0750), ${STATE_DIR} (0700), ${RUN_DIR} (0700)"

# 6. Install policy templates without clobbering existing operator files
copy_if_missing "${REPO_ROOT}/configs/default-policy.yaml" "${ETC_DIR}/default-policy.yaml" 0640 root "${LOCKAI_GROUP}"
copy_if_missing "${REPO_ROOT}/configs/dev-project-policy.yaml" "${ETC_DIR}/dev-project-policy.yaml" 0640 root "${LOCKAI_GROUP}"
copy_if_missing "${REPO_ROOT}/configs/default-policy.yaml" "${ETC_DIR}/policy.yaml" 0640 root "${LOCKAI_GROUP}"

# 7. Provision a 256-bit LOCKAI_API_TOKEN in /etc/lockai/env (0600) if not already present
TOKEN_CREATED=0
if [[ ! -f "${ENV_FILE}" ]]; then
  NEW_TOKEN="$(generate_token_hex)"
  umask 0177
  cat >"${ENV_FILE}" <<EOF
# lock-ai host daemon environment (loaded by systemd before privilege drop)
# Keep this file mode 0600. Secrets here stay strictly on the host and never enter sandboxes.
LOCKAI_API_TOKEN=${NEW_TOKEN}
EOF
  chown root:"${LOCKAI_GROUP}" "${ENV_FILE}"
  chmod 0600 "${ENV_FILE}"
  TOKEN_CREATED=1
  log "generated 256-bit LOCKAI_API_TOKEN in ${ENV_FILE} (0600)"
else
  chmod 0600 "${ENV_FILE}"
  chown root:"${LOCKAI_GROUP}" "${ENV_FILE}"
  if ! grep -Eq '^[[:space:]]*LOCKAI_API_TOKEN=.+' "${ENV_FILE}"; then
    NEW_TOKEN="$(generate_token_hex)"
    printf '\nLOCKAI_API_TOKEN=%s\n' "${NEW_TOKEN}" >>"${ENV_FILE}"
    TOKEN_CREATED=1
    log "appended 256-bit LOCKAI_API_TOKEN to existing ${ENV_FILE} (0600)"
  else
    log "preserving existing LOCKAI_API_TOKEN in ${ENV_FILE}"
  fi
fi

# 8. Install hardened systemd unit unless --no-systemd was specified
SYSTEMD_INSTALLED=0
if [[ "${NO_SYSTEMD}" -eq 1 ]]; then
  log "skipping systemd unit installation (--no-systemd)"
elif [[ ! -f "${SERVICE_SRC}" ]]; then
  warn "systemd unit not found at ${SERVICE_SRC}; skipping"
elif ! command -v systemctl >/dev/null 2>&1 || [[ ! -d /run/systemd/system ]]; then
  warn "systemd does not appear active on this host; copying unit file without daemon-reload"
  install -d -m 0755 /etc/systemd/system
  sed "s|/usr/local/bin|${PREFIX}|g" "${SERVICE_SRC}" >"${SERVICE_DST}"
  chown root:root "${SERVICE_DST}"
  chmod 0644 "${SERVICE_DST}"
  SYSTEMD_INSTALLED=1
else
  install -d -m 0755 /etc/systemd/system
  sed "s|/usr/local/bin|${PREFIX}|g" "${SERVICE_SRC}" >"${SERVICE_DST}"
  chown root:root "${SERVICE_DST}"
  chmod 0644 "${SERVICE_DST}"
  systemctl daemon-reload
  SYSTEMD_INSTALLED=1
  log "installed ${SERVICE_DST} and reloaded systemd"
fi

# 9. Quick host dependency notice
if ! command -v bwrap >/dev/null 2>&1; then
  warn "'bwrap' (bubblewrap) was not found in PATH. Install it with: apt-get install -y bubblewrap"
fi

cat <<EOF

========================================================================
lock-ai host installation complete!
========================================================================
Binaries:   ${PREFIX}/{lockai,lockctl,locksh-shim,locksh-guestd}
Config dir: ${ETC_DIR} (policy.yaml, default-policy.yaml, dev-project-policy.yaml)
Env file:   ${ENV_FILE} (mode 0600, LOCKAI_API_TOKEN configured)
State dir:  ${STATE_DIR} (mode 0700, owned by ${LOCKAI_USER}:${LOCKAI_GROUP})
Run dir:    ${RUN_DIR} (mode 0700, owned by ${LOCKAI_USER}:${LOCKAI_GROUP})

Next steps:
  1. Run preflight diagnostics (checks bwrap, locksh-shim, Landlock, KVM/vsock):
       ${PREFIX}/lockai doctor

  2. Review/customize the active baseline policy:
       sudo editor ${ETC_DIR}/policy.yaml
       # Or switch to the dev team template:
       # sudo cp ${ETC_DIR}/dev-project-policy.yaml ${ETC_DIR}/policy.yaml
EOF

if [[ "${SYSTEMD_INSTALLED}" -eq 1 ]]; then
  cat <<EOF

  3. Enable and start the hardened systemd daemon:
       sudo systemctl enable --now lockai.service
       sudo systemctl status lockai.service
       sudo journalctl -u lockai.service -f
EOF
else
  cat <<EOF

  3. Start the daemon manually (systemd installation was skipped):
       sudo set -a && . ${ENV_FILE} && set +a
       sudo -u ${LOCKAI_USER} ${PREFIX}/lockai daemon \\
         --listen 127.0.0.1:7700 \\
         --state-dir ${STATE_DIR} \\
         --policy ${ETC_DIR}/policy.yaml
EOF
fi

cat <<EOF

  4. Authenticate CLI/API calls using the generated Bearer token:
       export LOCKAI_API_TOKEN="\$(sudo grep '^LOCKAI_API_TOKEN=' ${ENV_FILE} | cut -d= -f2-)"
       ${PREFIX}/lockai health

  5. For remote workstations, access the Web Prompt Console over an SSH tunnel:
       ssh -L 7700:127.0.0.1:7700 <user>@<proxmox-host>
       # Open http://127.0.0.1:7700/ and paste LOCKAI_API_TOKEN when prompted.
========================================================================
EOF

if [[ "${TOKEN_CREATED}" -eq 1 ]]; then
  log "NOTE: A new LOCKAI_API_TOKEN was written to ${ENV_FILE}; keep it secret."
fi
