# `lock-ai` Architecture Blueprint

`lock-ai` is a zero-trust, multi-agent sandbox runtime and host-mediated capability broker designed for running untrusted or semi-trusted AI coding agents safely on Linux workstations, bare-metal servers, and Proxmox VE hosts.

## 1. Architectural Synthesis

`lock-ai` combines four isolation and control-plane layers into a compact, zero-dependency Go + Rust binary suite (~12.2 MiB total; see [BENCHMARKS.md](BENCHMARKS.md)):

| Layer | Implementation | Responsibility in `lock-ai` |
|---|---|---|
| **Decoupled Control Plane** | `lockai` (Go 1.24, zero deps) | Policy engine & static prover, live TTL grants, cryptographic session tokens, credential-masking proxy, external plugin router, audit log, Web UI, and HTTP/SSE control API live strictly on the trusted host. |
| **OS-Level Confinement + Pre-Exec Kernel Hardening** | Bubblewrap (`bwrap`) + `rust/locksh-shim` (350 KB) | Unprivileged Linux namespaces (`--unshare-net`, PID, IPC, UTS, mount) layered with `PR_SET_NO_NEW_PRIVS`, `PR_SET_DUMPABLE=0`, full `capset` drop, Landlock LSM, x32-blocking 39-syscall + `clone3` `ENOSYS` seccomp-bpf, strict `AF_UNIX`/`AF_VSOCK` socket allowlist, and `setrlimit` guardrails (~31 ms median cold start). |
| **Hardware MicroVM Boundary** | Firecracker / QEMU KVM + `rust/locksh-guestd` (447 KB) | Dedicated guest Linux kernel per sandbox, minimal Alpine ext4 rootfs, **zero virtual NICs**, `AF_VSOCK` broker (`vsock://2:5200`), and `rust/locksh-guestd` MicroVM PID 1 zombie reaper + `AF_VSOCK` `:7702` PTY exec daemon driven by Go `GuestPTYSession` & `StreamDriver` (`session.StreamTransport`). |
| **Multi-Agent Shared Pods** | `pkg/session` + `lockctl` + Meta-MCP | Multiple role-specialized interactive PTY sessions (`planner`, `coder`, `reviewer`) share one ephemeral workspace with per-session policy overrides, an intra-sandbox message bus (`bus.*`), and a 3-tool Meta-MCP adapter (~194 tokens vs ~12,500 tokens). |

## 2. System Topology

```mermaid
flowchart TB
    subgraph Operator["Operator / External Systems (Trusted Host Side)"]
        CLI["lockai CLI / Web Prompt Console / API"]
        ExtRepo["External Repo Plugins<br/>(HTTP / UDS / Exec)"]
        Vault["Host Secrets<br/>(Env / Vault — Never Enters Sandbox)"]
    end

    subgraph HostDaemon["Trusted Host Daemon: lockai (127.0.0.1:7700)"]
        API["Hardened Control API<br/>(Host/CSRF/Bearer/SSE Cookie + plugins.json)"]
        Prover["Policy Engine &amp; Static Prover<br/>(Base YAML + Role Overrides + TTL Grants)"]
        Broker["Authenticated Capability Broker<br/>(256-bit LOCKAI_SESSION_TOKEN + Pinned SandboxID)"]
        NetGuard["SafeDialContext + Secret-Masking Proxy<br/>(Anti-SSRF / Anti-DNS-Rebinding)"]
        Bus["Intra-Sandbox Agent Bus<br/>(bus.publish / bus.poll)"]
        Audit["Append-Only Audit Log (audit.jsonl)"]
    end

    subgraph Sandbox["Untrusted Multi-Agent Sandbox (Zero Direct Internet)"]
        WS["Symlink-Proof CoW Workspace<br/>(/workspace — Persistent During Work)"]
        Shim["rust/locksh-shim (350 KB)<br/>(NO_NEW_PRIVS, DUMPABLE=0, capset, Landlock, seccomp-bpf, setrlimit)"]
        Guestd["rust/locksh-guestd (447 KB, MicroVM PID 1)<br/>(AF_VSOCK :7702 PTY Exec &amp; Zombie Reaper)"]
        subgraph Sessions["Concurrent Interactive PTY Windows"]
            S1["planner (RO workspace, web.fetch)"]
            S2["coder (RW workspace, git.push, export)"]
            S3["reviewer (RO workspace, emit.response)"]
        end
        Lockctl["lockctl CLI &amp; Meta-MCP<br/>(4-byte Framed RPC over UDS or AF_VSOCK)"]
    end

    Internet["Allowlisted External APIs &amp; Git Remotes"]

    CLI --> API
    API --> Prover
    Guestd -. "MicroVM PTY stream" .-> Shim
    Shim --> S1
    Shim --> S2
    Shim --> S3
    S1 --- WS
    S2 --- WS
    S3 --- WS
    S1 --> Lockctl
    S2 --> Lockctl
    S3 --> Lockctl

    Lockctl -- "4-byte framed RPC<br/>unix:// or vsock://2:5200" --> Broker
    Lockctl -- "Intra-pod messaging" --> Bus
    Broker --> Prover
    Prover --> Audit
    Broker --> NetGuard
    Vault -. "Injected on allowlisted hosts only" .-> NetGuard
    NetGuard -- "HTTPS (Validated Public IPs Only)" --> Internet
    Broker -- "SPI /invoke &amp; /request" --> ExtRepo
    ExtRepo -. "Hot-register tools / Approve requests" .-> API
```

## 3. Runtime Drivers & Rust Kernel Components (`pkg/runtime`, `rust/`)

`lock-ai` abstracts isolation behind a uniform `Driver` interface (`bwrap`, `firecracker`, `qemu`):

### 3.1 `rust/locksh-shim` (~350 KB Stripped PIE ELF64)

Zero-dependency Rust pre-exec enforcer (`rust/locksh-shim`) that applies kernel hardening in-process and immediately `execve`s into the untrusted agent command (zero wrapper daemon, zero GC, zero runtime threads):

1. **Privilege & Dumpability Lock**: Always sets `PR_SET_NO_NEW_PRIVS` and `PR_SET_DUMPABLE=0` (prevents `ptrace` attachment and `/proc/pid/mem` secret scraping).
2. **Full Capability Drop (`--drop-caps`)**: Clears ambient, bounding, effective, permitted, and inheritable Linux capability sets via `prctl` + `capset`.
3. **Landlock LSM (`--landlock` / `--strict-landlock`)**: Enforces kernel filesystem allowlists (`--ro`, `--ro-if-exists`, `--rw`) with ABI detection.
4. **Resource Guardrails (`setrlimit`)**: Enforces `RLIMIT_FSIZE`, `RLIMIT_DATA`, `RLIMIT_NPROC`, `RLIMIT_CPU`, `RLIMIT_NOFILE`, and `RLIMIT_AS` against fork bombs and disk/memory exhaustion.
5. **Seccomp-BPF Filter (`--seccomp`, `--deny-net`)**:
   - Strict `AUDIT_ARCH` validation (`SECCOMP_RET_KILL_PROCESS` on foreign/compat ABI) plus x86_64 **x32 ABI blocking** (`nr & 0x4000_0000 != 0` -> `SECCOMP_RET_KILL_PROCESS`).
   - Denies **39 high-risk host-tamper / escape syscalls** with `EPERM` (`ptrace`, `bpf`, `io_uring_*`, `unshare`, `setns`, `mount`/`umount2`/`pivot_root`, new mount API `fsopen`/`fsmount`/`move_mount`/etc., `kexec_*`, kernel modules, keyrings, `userfaultfd`, `perf_event_open`, `open_by_handle_at`, `process_vm_*`, `chroot`, `personality`, etc.).
   - Returns **`ENOSYS` for `clone3`** so glibc `pthread_create` cleanly falls back to `clone` without enabling namespace flags.
   - With `--deny-net`, installs a strict `socket()` / `socketpair()` address-family allowlist permitting **only `AF_UNIX` (1) and `AF_VSOCK` (40)** for host-broker IPC, rejecting `AF_INET`, `AF_INET6`, `AF_NETLINK`, `AF_PACKET`, etc. with `EPERM`.

### 3.2 Bubblewrap (`bwrap`) — Fast Default Driver (~31 ms Median Cold Start)

- Unshares network, PID, IPC, UTS, and mount namespaces (`--unshare-net` guarantees zero host/internet routes), mounts system directories read-only, bind-mounts only the per-sandbox broker socket, `lockctl`, and `locksh-shim`, and executes every agent session through `locksh-shim`.

### 3.3 MicroVM Drivers (`firecracker`, `qemu`) & `rust/locksh-guestd` (~447 KB Stripped PIE ELF64)

- **Hardware Isolation**: Dedicated guest Linux kernel + minimal Alpine ext4 rootfs (`deploy/microvm/build-rootfs.sh`) over `/dev/kvm`, **zero virtual NICs** (no TAP, bridge, or SLIRP), workspace attached as `virtio-blk`, and broker RPC over `AF_VSOCK` (`vsock://2:5200`).
- **`rust/locksh-guestd`**: Runs inside the MicroVM as **PID 1** (`--pid1`: mounts virtual filesystems, reaps orphaned zombies, handles clean poweroff) and listens on **`AF_VSOCK` port `7702`** (or `--listen-unix` for tests) as a framed interactive PTY exec daemon, spawning each session inside a guest PTY wrapped with `locksh-shim`.
- **Go `GuestPTYSession` & `StreamDriver` (`pkg/runtime/guestd_client.go`, `pkg/session/manager.go`)**: Bridges `locksh-guestd`'s 4-byte length-prefixed JSON PTY stream (`stdin`, `stdout`, `resize`, `signal`, `exit`, `error`, capped at 4 MiB) into `session.StreamTransport`, giving Firecracker/QEMU sessions the exact same 256 KiB scrollback ring buffer, resize, signal, and multi-client SSE streaming lifecycle as local Bubblewrap sessions.

## 4. Workspace Lifecycle: Persistent During Work, Ephemeral at Boundary

```mermaid
stateDiagram-v2
    [*] --> Seeded: "Create sandbox from SeedDir (symlink-proof os.OpenRoot clone)"
    Seeded --> ActiveWork: "Attach concurrent PTY sessions (planner, coder, reviewer)"
    ActiveWork --> Checkpointed: "Checkpoint workspace snapshot"
    Checkpointed --> ActiveWork: "Continue or Restore snapshot"
    ActiveWork --> ExplicitPersist: "Audited broker primitives only"
    ExplicitPersist --> ActiveWork: "lockctl git push / export / emit"
    ActiveWork --> Seeded: "Reset workspace to clean seed"
    ActiveWork --> [*]: "Destroy sandbox (ephemeral state wiped)"
```

- **Symlink-Proof Isolation (`os.OpenRoot`)**: All workspace seeding, checkpointing, restores, workspace diffs (`pkg/runtime/workspace.go`), artifact exports, and `.git/HEAD` reads (`pkg/broker/builtins.go`) use Go 1.24's `os.OpenRoot` so malicious symlinks inside an untrusted `/workspace` can never escape onto the host filesystem.
- **Ephemeral at Boundary**: The host repository is never mounted read-write. Data exits the sandbox strictly via audited broker capabilities (`git.push`, `export.artifact`, `emit.response`).

## 5. Multi-Agent Pods, Bus & Ultra-Low-Token Meta-MCP

- **Per-Session Role Overrides**: `session_overrides[role]` enforces least privilege per agent inside the same sandbox—for example, `planner` (RO workspace + allowlisted `web.fetch`), `coder` (RW workspace + feature-branch `git.push`, no `web.fetch`), and `reviewer` (RO workspace + `git.diff` + `emit.response`).
- **Intra-Sandbox Bus (`bus.*`)**: Agents coordinate via `lockctl bus pub|poll|list` scoped strictly to their `sandbox_id` (~0.37 ms roundtrip).
- **Meta-MCP (`lockctl mcp`, `pkg/broker/mcp_adapter.go`)**: Exposes just **3 meta-tools** (`list_capabilities`, `call_capability`, `request_access`) in **776 bytes (~194 tokens)**, cutting initial MCP context overhead by **>98%** compared to mounting 5–10 raw MCP servers.

## 6. Defense-in-Depth Security Invariants

1. **Cryptographic Session Auth & Pinned Identity (`pkg/broker/broker.go`)**:
   - Every spawned session receives a unique **256-bit `LOCKAI_SESSION_TOKEN`** verified in constant time against the broker's session token table to prevent intra-sandbox role/session spoofing (e.g., a `coder` impersonating a `planner`).
   - Each per-sandbox broker listener pins `PinnedSandboxID`, unconditionally overwriting any guest-supplied `sandbox_id` on every RPC envelope.
2. **Anti-SSRF & Anti-DNS-Rebinding Egress (`SafeDialContext`, `pkg/broker/netguard.go`)**:
   - Resolves DNS hostnames once, rejects cloud metadata/link-local (`169.254.0.0/16`, `fe80::/10`), unspecified (`0.0.0.0/8`, `::`), multicast, broadcast, loopback, RFC1918, CGNAT (`100.64.0.0/10`), and IPv6 ULA (`fc00::/7`) targets on all DNS lookups, and dials the validated literal IP directly to eliminate TOCTOU DNS-rebinding windows.
3. **Hardened Host `git.*` Execution (`pkg/broker/builtins.go`)**:
   - Invokes host `git` with `-c core.hooksPath=/dev/null` (neutralizing malicious `.git/hooks`), scrubbed environment, `os.OpenRoot` `.git/HEAD` inspection, strict remote/refspec validation (blocking `file://` remotes and wildcard pushes), and policy branch rules (`denied_branches` always override `allowed_branches`).
4. **Secret-Masking Egress Proxy (`pkg/broker/proxy.go`, `pkg/broker/secrets.go`)**:
   - Real credentials stay exclusively in host daemon memory; sandboxes only receive inert placeholders substituted onto outbound headers for explicitly allowlisted domains.
5. **Control Plane & Plugin Hardening (`pkg/control/server.go`, `pkg/requests/plugin.go`)**:
   - Validates `Host` headers against DNS rebinding, blocks cross-site/cross-origin mutations (`Sec-Fetch-Site`, `Origin`, non-JSON simple form content types), enforces constant-time `LOCKAI_API_TOKEN` Bearer auth on `/api/*`, and issues `HttpOnly; SameSite=Strict` cookies via `POST /api/auth/session` for browser `EventSource` SSE streams.
   - Persists registered external plugins atomically in `<StateDir>/plugins.json` (`0600`), redacts `auth_token` to `"[REDACTED]"` in API/UI views, disables HTTP redirects on plugin dispatch, scrubs `PluginKindExec` environments, and defaults `AllowDynamicRegister` to `false`.
6. **Bounded Framing & Fail-Closed Policy**:
   - RPC frames use a 4-byte big-endian length prefix capped at 16 MiB (`pkg/protocol`), guestd PTY frames are capped at 4 MiB, and policy parsing rejects unknown fields (`DisallowUnknownFields`) while defaulting to `deny`.

## 7. Related Documentation

- [BENCHMARKS.md](BENCHMARKS.md) — Measured Go micro-benchmarks, Meta-MCP token footprint, real `bwrap` + `locksh-shim` cold-start latency, and binary sizes.
- [SDK_GUIDE.md](SDK_GUIDE.md) — Copy-paste developer guide (Python, TypeScript, Go, Shell) for integrating external-repo plugins and request handlers.
- [PLUGINS_AND_REQUESTS.md](PLUGINS_AND_REQUESTS.md) — Detailed plugin SPI specification and agent request lifecycle.
- [PROXMOX_DEPLOY.md](PROXMOX_DEPLOY.md) — Proxmox VE host, KVM MicroVM, and systemd deployment guide.
- [EXTERNAL_ACCESS.md](EXTERNAL_ACCESS.md) — Policy-gated external web, Git, and secret-masking proxy reference.
