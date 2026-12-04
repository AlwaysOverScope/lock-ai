# lock-ai — MicroVM + Locked Multi-Agent Sandbox Shell

**`lock-ai`** is a least-privilege **MicroVM + Locked Shell** platform designed for running **multiple collaborating AI agent sessions** inside a shared project sandbox — combining the decoupled host Supervisor & Policy Prover of **NVIDIA OpenShell**, the OS-level kernel confinement of **Anthropic `sandbox-runtime` (`srt`)**, and **Firecracker/QEMU MicroVM** isolation for Proxmox and any hypervisor.

## Why `lock-ai`?

- **Multi-Agent Shared Sandboxes (Not Isolated Silos):** Spawn multiple interactive agent sessions (`coder`, `reviewer`, `planner`, shell) inside the **same** locked sandbox sharing `/workspace` and an internal pub/sub bus (`lockctl bus`), while keeping all of them behind one strict zero-trust perimeter.
- **Interactive Prompt Windows:** Attach live via CLI (`lockai attach <sandbox>/<session>`) or open the built-in **Web Multi-Session Prompt Console** (`http://127.0.0.1:7700`) to communicate with multiple sessions side by side in real time.
- **Zero External Access by Default + Fast, Low-Token Broker:** Sandboxes have **no internet** (`--unshare-net` + Rust `locksh-shim` seccomp-bpf blocking `AF_INET`/`AF_INET6` sockets, or TAP-less Firecracker/QEMU with `virtio-vsock` only). External access flows through a host-side **Broker** via:
  1. **`lockctl` over framed UDS / `AF_VSOCK`** (~1–3ms roundtrip, **0 system-prompt schema tokens**, works with any agent/LLM/CLI).
  2. **Host-side Credential-Masking Egress Proxy** (injects real tokens on allowlisted domains and redacts echoed secrets so raw credentials never enter the sandbox).
  3. **Optional Thin 3-Tool Meta-MCP Adapter (`lockctl mcp`)** exposing only `list_capabilities`, `call_capability`, and `request_access` (~200 tokens vs 10,000+ tokens for mounting N MCP servers). See [docs/EXTERNAL_ACCESS.md](docs/EXTERNAL_ACCESS.md).
- **Startup + On-the-Fly Live Policies with Formal Risk Prover:** Load YAML/JSON policies at startup and modify grants live without restarting agents. A static **Policy Prover** analyzes every policy diff and blocks critical escalations unless explicitly overridden.
- **Generic Agent Request System & External-Repo Plugin SPI:** Agents can request temporary permissions (`lockctl req permission`) or new capabilities/features (`lockctl req feature`, `lockctl req tool`). External repositories plug in via HTTP webhooks, Unix sockets, or exec plugins to handle requests and hot-register custom tools at runtime. See [docs/PLUGINS_AND_REQUESTS.md](docs/PLUGINS_AND_REQUESTS.md).
- **Fast Startup, Ephemeral-at-Boundary Workspaces:** Bubblewrap + Rust `locksh-shim` boots in **~10ms**; Firecracker snapshots warm-boot in ~125ms. Workspaces persist across collaborating sessions and support instant `checkpoint`/`restore`/`reset`, while host/external persistence happens **only** through explicit policy-gated tools (`lockctl git push`, `lockctl export`, `lockctl emit`).

## Architecture Overview

| Component | Language | Role |
|---|---|---|
| `cmd/lockai` + `pkg/control` | Go (stdlib-only) | Host daemon, CLI, REST/SSE API, embedded Web Multi-Session Prompt Console |
| `cmd/lockctl` | Go (static binary) | Tiny in-sandbox gateway client & optional 3-tool Meta-MCP stdio bridge |
| `rust/locksh-shim` | Rust (zero-dep, 345 KB) | Pre-`execve` kernel hardener: `PR_SET_NO_NEW_PRIVS`, `PR_SET_DUMPABLE=0`, `capset` drop, Landlock LSM, `seccomp-bpf` (x32 kill, 39 `EPERM` + `clone3` `ENOSYS`, strict `AF_UNIX`/`AF_VSOCK` allowlist) |
| `rust/locksh-guestd` | Rust (zero-dep, 447 KB) | MicroVM PID 1 zombie reaper & `AF_VSOCK` (`:7702`) guest PTY exec daemon for Firecracker & QEMU |
| `pkg/policy` + `pkg/requests` | Go | Live least-privilege policy engine, Risk Prover, audit log, agent request queue & External-Repo Plugin SPI |
| `pkg/broker` | Go | Trusted host Supervisor: `web.fetch`, `git.*`, `export.artifact`, `emit.response`, secret vault & egress proxy |
| `pkg/runtime` + `pkg/session` | Go | `bwrap` + `firecracker` + `qemu` drivers, CoW/checkpoint workspaces, pure-Go Linux PTY & internal bus |

## Quickstart

### 1. Build Go & Rust Binaries

```bash
make build
```

This builds `bin/lockai`, `bin/lockctl` (static), and `bin/locksh-shim` (Rust release binary).

### 2. Run the Live End-to-End Verification Demo

```bash
./bin/lockai demo
```

This proves in one command:
1. Locked sandbox boots in milliseconds with Rust `locksh-shim` + Bubblewrap.
2. Direct `AF_INET` networking from inside the sandbox is blocked at the kernel level.
3. Two concurrent agent sessions (`coder` & `reviewer`) collaborate via shared `/workspace` and internal `lockctl bus`.
4. `lockctl web fetch` is denied by default, requested by the agent (`lockctl req permission`), approved live on the fly, and then succeeds with host secret injection & response secret redaction.
5. An external-repo plugin tool is hot-registered and invoked via `lockctl tool call`.
6. Explicit `lockctl export` and `lockctl emit` persist results before the ephemeral workspace resets cleanly without touching the host seed project.

### 3. Start the Daemon & Multi-Session Prompt Console

```bash
./bin/lockai daemon --listen 127.0.0.1:7700 --policy configs/dev-project-policy.yaml
# Open http://127.0.0.1:7700 in your browser for side-by-side interactive prompt windows!
```

Or use the CLI:

```bash
# Create a sandbox seeded from your project (host directory is never mutated directly)
./bin/lockai sandbox create --name myproj --seed /path/to/repo --policy configs/dev-project-policy.yaml

# Spawn multiple agent sessions in the SAME sandbox
./bin/lockai session spawn --sandbox myproj --name coder --role coder -- /bin/sh
./bin/lockai session spawn --sandbox myproj --name reviewer --role reviewer -- /bin/sh

# Attach an interactive terminal prompt window (Ctrl-] to detach)
./bin/lockai attach myproj/coder

# Or launch an entire collaborating multi-agent team in one command!
./bin/lockai up configs/project-team.yaml

# Inspect modified files inside the ephemeral workspace before exporting or pushing
./bin/lockai diff dev-team

# Grant external domain access live on the fly (expires in 10 minutes)
./bin/lockai policy allow-domain --ttl 600 --methods GET myproj docs.rs

# Run the standalone external-repo plugin example (from another repo/service)
python3 deploy/examples/external-plugin-demo.py --register-and-serve
```

## Proxmox VE & MicroVM Deployment

- Proxmox automated KVM template & nested virtualization setup: [`deploy/proxmox/create-proxmox-vm.sh`](deploy/proxmox/create-proxmox-vm.sh)
- Cloud-init & hardened systemd service: [`deploy/proxmox/cloud-init.yaml`](deploy/proxmox/cloud-init.yaml), [`deploy/proxmox/lockai.service`](deploy/proxmox/lockai.service)
- Minimal ~48 MB Alpine MicroVM rootfs builder: [`deploy/microvm/build-rootfs.sh`](deploy/microvm/build-rootfs.sh)
- Full deployment guide: [`docs/PROXMOX_DEPLOY.md`](docs/PROXMOX_DEPLOY.md)

## Documentation

- [Architecture Blueprint](docs/ARCHITECTURE.md)
- [Fast External Access: Broker vs MCP Analysis](docs/EXTERNAL_ACCESS.md)
- [External-Repo Plugin SPI & Agent Request Pipeline](docs/PLUGINS_AND_REQUESTS.md)
- [Proxmox VE & Hypervisor Hosting Guide](docs/PROXMOX_DEPLOY.md)
- [Benchmarks & Performance Measurements](docs/BENCHMARKS.md)
