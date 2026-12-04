# Deploying `lock-ai` on Proxmox VE & Generic Hypervisors

`lock-ai` supports two primary Linux isolation tiers:
- **Bubblewrap (`bwrap`) locked shells**: fast (<20ms) unprivileged namespace isolation; runs on any modern Linux VM, LXC, or bare-metal host.
- **Firecracker / QEMU MicroVMs**: hardware-enforced KVM guest kernel boundary with zero guest NICs and virtio-vsock broker transport; requires `/dev/kvm` (nested virtualization on VMs, or bare metal).

This guide covers deploying `lock-ai` cleanly on **Proxmox VE** (recommended KVM VM template + optional LXC) as well as **ESXi, libvirt, and bare-metal Linux**.

---

## Option A (Recommended): Proxmox VE KVM VM with Nested Virtualization

Running `lock-ai` inside a dedicated KVM VM with `--cpu host` gives you:
1. Full **Firecracker & QEMU MicroVM** support via nested KVM (`/dev/kvm` + `/dev/vhost-vsock`).
2. Full **Bubblewrap** support with zero host-kernel sharing against your Proxmox hypervisor.
3. Reproducible template cloning via Cloud-Init and automated `nftables` host egress hardening.

### Step 1: Verify / Enable Nested KVM on the Proxmox Host

SSH into your Proxmox VE node and check whether nested virtualization is active:

```bash
# Intel CPUs
cat /sys/module/kvm_intel/parameters/nested

# AMD CPUs
cat /sys/module/kvm_amd/parameters/nested
```

Expected output is `Y` or `1`. If it prints `N` or `0`, enable it persistently:

```bash
# Intel
echo "options kvm-intel nested=Y" > /etc/modprobe.d/kvm-intel.conf
modprobe -r kvm_intel && modprobe kvm_intel

# AMD
echo "options kvm-amd nested=1" > /etc/modprobe.d/kvm-amd.conf
modprobe -r kvm_amd && modprobe kvm_amd
```

*(Note: Stop any running VMs before reloading `kvm_intel`/`kvm_amd`, or reboot the Proxmox node during a maintenance window.)*

### Step 2: Ensure Proxmox Snippet Storage is Enabled

Cloud-init custom user-data uses Proxmox's `snippets` content type (typically on `local`):

```bash
pvesm set local --content backup,iso,vztmpl,snippets
```

### Step 3: Create the Hardened `lock-ai` VM Template

Copy [`deploy/proxmox/create-proxmox-vm.sh`](../deploy/proxmox/create-proxmox-vm.sh) and [`deploy/proxmox/cloud-init.yaml`](../deploy/proxmox/cloud-init.yaml) to your Proxmox node and run:

```bash
chmod +x create-proxmox-vm.sh

./create-proxmox-vm.sh \
  --vmid 9100 \
  --name lock-ai-host \
  --storage local-lvm \
  --snippets local \
  --bridge vmbr0 \
  --cores 4 \
  --memory 8192 \
  --disk 32G \
  --ssh-key ~/.ssh/id_ed25519.pub
```

This script automatically:
- Downloads the Ubuntu 24.04 cloud image (cached in `/var/tmp/lockai-images`).
- Configures `--machine q35`, `--cpu host` (nested KVM), `virtio-scsi-single`, `qemu-guest-agent`, and `/dev/urandom` RNG.
- Installs `cloud-init.yaml` into `/var/lib/vz/snippets/` and attaches it via `--cicustom`.
- Converts VM `9100` into a clean Proxmox template.

### Step 4: Clone and Start a Production Host VM

```bash
qm clone 9100 201 --name lockai-prod-01 --full
qm set 201 --ipconfig0 ip=10.20.0.50/24,gw=10.20.0.1
qm start 201
```

Wait ~60 seconds for cloud-init to install `bubblewrap`, `qemu-kvm`, `nftables`, create the `lockai` system user, apply kernel sysctls, and register `lockai.service`. Verify nested KVM inside the guest VM:

```bash
ssh operator@10.20.0.50 'ls -l /dev/kvm /dev/vhost-vsock && bwrap --version'
```

### Step 5: Deploy `lockai`, `lockctl`, and Policy Files

From your build machine (with Go 1.24+):

```bash
# Build host daemon and statically linked guest CLI
GOOS=linux GOARCH=amd64 go build -trimpath -ldflags="-s -w" -o bin/lockai ./cmd/lockai
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -ldflags="-s -w" -o bin/lockctl ./cmd/lockctl

# Copy binaries and baseline policy to the Proxmox VM
scp bin/lockai bin/lockctl operator@10.20.0.50:/tmp/
scp configs/default-policy.yaml configs/dev-project-policy.yaml operator@10.20.0.50:/tmp/
```

On the `lock-ai` VM:

```bash
sudo install -m 0755 /tmp/lockai /usr/local/bin/lockai
sudo install -m 0755 /tmp/lockctl /usr/local/bin/lockctl
sudo install -o lockai -g lockai -m 0640 /tmp/dev-project-policy.yaml /etc/lockai/policy.yaml

# Optional: configure host-side secrets for broker secret masking (never enters sandboxes!)
sudo tee /etc/lockai/lockai.env >/dev/null <<'EOF'
# GITHUB_TOKEN=ghp_replace_with_scoped_read_only_token
EOF
sudo chown root:lockai /etc/lockai/lockai.env
sudo chmod 0640 /etc/lockai/lockai.env

# Start the hardened systemd daemon
sudo systemctl start lockai.service
sudo systemctl status lockai.service
```

### Step 6 (Optional): Enable Firecracker MicroVMs

Inside the `lock-ai` VM, install Firecracker and build the minimal ~40MB Alpine rootfs:

```bash
# 1. Install official Firecracker & Jailer binaries
sudo /usr/local/sbin/install-firecracker.sh v1.10.1

# 2. Build the networkless Alpine ext4 rootfs with static lockctl
./deploy/microvm/build-rootfs.sh \
  --lockctl /usr/local/bin/lockctl \
  --output /var/lib/lockai/images/lockai-rootfs.ext4

# 3. Place a Firecracker-compatible vmlinux kernel at /var/lib/lockai/images/vmlinux
#    and set paths in /etc/lockai/lockai.env:
#    LOCKAI_KERNEL_PATH=/var/lib/lockai/images/vmlinux
#    LOCKAI_ROOTFS_PATH=/var/lib/lockai/images/lockai-rootfs.ext4
sudo chown -R lockai:lockai /var/lib/lockai/images
sudo systemctl restart lockai.service
```

### Step 7: Secure Operator Access to `127.0.0.1:7700`

By default, `lockai.service` binds strictly to `127.0.0.1:7700` and `nftables` drops inbound port `7700`. Access the API safely from your workstation via SSH port forwarding (or WireGuard/Tailscale):

```bash
ssh -N -L 7700:127.0.0.1:7700 operator@10.20.0.50
```

Then verify locally:

```bash
curl -s http://127.0.0.1:7700/api/health
```

---

## Option B: Proxmox VE LXC Container (Bubblewrap-Only Lightweight Mode)

If you do not need Firecracker/QEMU MicroVMs and want minimal RAM footprint, you can run `lock-ai` with the **Bubblewrap (`bwrap`)** driver inside a Proxmox LXC container.

> **Security Tradeoff**: LXC containers share the Proxmox host Linux kernel. For untrusted third-party code or high-risk autonomous agents, prefer **Option A (KVM VM + MicroVMs)** so an agent cannot target the Proxmox host kernel.

### Creating an Unprivileged LXC Container for `bwrap`

```bash
pct create 202 local:vztmpl/ubuntu-24.04-standard_24.04-2_amd64.tar.zst \
  --hostname lockai-lxc \
  --cores 4 \
  --memory 4096 \
  --rootfs local-lvm:20 \
  --net0 name=eth0,bridge=vmbr0,ip=dhcp,firewall=1 \
  --unprivileged 1 \
  --features nesting=1
```

Important LXC notes:
1. `features: nesting=1` is required so Bubblewrap can create nested user and mount namespaces inside the container.
2. On Ubuntu 24.04 inside LXC, ensure AppArmor does not block unprivileged user namespaces (`bwrap --ro-bind / / true` is the quickest sanity check).
3. Install `bubblewrap`, `git`, `nftables`, create the `lockai` user, install [`deploy/proxmox/lockai.service`](../deploy/proxmox/lockai.service) (removing `DeviceAllow=/dev/kvm rw` and `SupplementaryGroups=kvm`), and start `lockai`.
4. **Do NOT use privileged LXC (`--unprivileged 0`)** unless strictly necessary—unprivileged LXC maps container UID 0 to an unprivileged host UID range, substantially reducing container-escape blast radius.

---

## Option C: Generic Hypervisors (VMware ESXi, libvirt/KVM, Bare-Metal Linux)

`lock-ai` has zero Proxmox-specific runtime dependencies—only standard Linux primitives (`bubblewrap`, `/dev/kvm`, `/dev/vhost-vsock`, `nftables`, `systemd`).

### VMware ESXi / Workstation
1. Edit VM settings → CPU → enable **Expose hardware assisted virtualization to the guest OS** (sets `vhv.enable = "TRUE"` in the `.vmx`).
2. Boot Ubuntu 24.04 or Debian 12, apply [`deploy/proxmox/cloud-init.yaml`](../deploy/proxmox/cloud-init.yaml) or install `bubblewrap qemu-kvm nftables` manually.
3. Deploy [`deploy/proxmox/lockai.service`](../deploy/proxmox/lockai.service).

### libvirt / virt-manager / QEMU
In the host VM's domain XML, pass through host CPU virtualization extensions:

```xml
<cpu mode='host-passthrough' check='none' migratable='on'/>
```

Verify `/dev/kvm` and `/dev/vhost-vsock` exist inside the guest, then install binaries and `lockai.service`.

### Bare-Metal Linux Server
1. Ensure `/dev/kvm` and `vhost_vsock` (`sudo modprobe vhost_vsock`) are available.
2. Create system user `lockai` in group `kvm`:
   ```bash
   sudo useradd --system --home-dir /var/lib/lockai --shell /usr/sbin/nologin -G kvm lockai
   sudo install -d -o lockai -g lockai -m 0750 /var/lib/lockai /run/lockai /etc/lockai
   ```
3. Install `lockai`, static `lockctl`, `/etc/lockai/policy.yaml`, and [`deploy/proxmox/lockai.service`](../deploy/proxmox/lockai.service).
4. Enable `nftables` egress lockdown (adapted from `cloud-init.yaml`) and start `systemctl enable --now lockai.service`.

---

## Post-Deployment Verification Checklist

```bash
# 1. Daemon healthy and listening on localhost only
systemctl is-active lockai.service
ss -tlnp | grep 7700

# 2. Policy loaded cleanly
curl -sf http://127.0.0.1:7700/api/health

# 3. Verify sandbox isolation (zero direct internet)
#    Inside a test sandbox session:
#    - ping / curl external IP must fail (network namespace isolated / no NIC)
#    - ls ~/.ssh or cat /etc/shadow must fail (denied by policy & mount namespace)
#    - lockctl caps must respond in <5ms via broker socket
```
