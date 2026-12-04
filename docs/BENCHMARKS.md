# lock-ai Performance & Footprint Benchmarks

All measurements below were collected directly on real hardware running the actual Go control plane, framed Unix domain socket RPC transport, policy engine, Meta-MCP adapter, Bubblewrap namespace runtime, and Rust `locksh-shim` seccomp-bpf + capability-drop exec shim.

---

## Test Environment

| Component | Specification |
| --- | --- |
| **CPU** | AMD Ryzen 9 9950X 16-Core Processor (16 cores / 32 threads, `x86_64`, AMD-V) |
| **Memory** | 31,639,368 kB (~30.17 GiB) |
| **Kernel / OS** | `Linux 5.15.153.1-microsoft-standard-WSL2 #1 SMP x86_64 GNU/Linux` |
| **Go Toolchain** | `go1.24.5 linux/amd64` (zero external dependencies) |
| **Rust Toolchain** | `rustc 1.90.0 (1159e78c4 2025-09-14)` |
| **Sandbox Runtime** | `bubblewrap 0.6.1` + Rust `locksh-shim` |

---

## Go Micro & End-to-End Benchmarks

Command executed:

```bash
go test -bench=. -benchmem -benchtime=500ms ./pkg/protocol/... ./pkg/policy/... ./pkg/broker/...
```

### 1. Framed Protocol & Transport (`pkg/protocol`)

| Benchmark | Iterations | ns/op | µs/op | Throughput | B/op | allocs/op | What It Measures |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | --- |
| `BenchmarkFrameEncodeDecode-32` | 186,153 | 3,367 ns/op | 3.37 µs/op | 101.29 MB/s | 3,395 B/op | 21 | 4-byte length-prefixed JSON `Envelope` marshal + unmarshal roundtrip |
| `BenchmarkUnixSocketPingRoundtrip-32` | 22,363 | 36,381 ns/op | 36.38 µs/op | — | 6,420 B/op | 57 | Live Unix socket `Dial` + framed `MsgPing` write/read + server reply |

### 2. Least-Privilege Policy Engine & Static Prover (`pkg/policy`)

| Benchmark | Iterations | ns/op | µs/op | Ops/sec (1-thread) | B/op | allocs/op | What It Measures |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | --- |
| `BenchmarkCheckDomainAllow-32` | 362,467 | 1,596 ns/op | 1.60 µs/op | ~626,566/s | 1,137 B/op | 29 | Wildcard domain check (`*.docs.rs`), deny-list scan, override lookup, secret cross-check |
| `BenchmarkCheckCapability-32` | 787,708 | 707.3 ns/op | 0.71 µs/op | ~1,413,827/s | 550 B/op | 10 | Role override (`coder` -> `git.push`) + active TTL live grant (`plugin.ci_status`) |
| `BenchmarkProveChange-32` | 99,744 | 5,844 ns/op | 5.84 µs/op | ~171,116/s | 2,732 B/op | 72 | Full static Policy Prover security diff analysis (`ProveChange`) |

### 3. Authenticated Broker, Multi-Agent Bus & Meta-MCP (`pkg/broker`)

| Benchmark | Iterations | ns/op | µs/op | B/op | allocs/op | What It Measures |
| --- | ---: | ---: | ---: | ---: | ---: | --- |
| `BenchmarkBrokerPingOverUnixSocket-32` | 3,502 | 175,810 ns/op | 175.8 µs/op | 7,461 B/op | 71 | End-to-end `Broker.ServeUnix` RPC over Unix socket with constant-time `SessionToken` auth |
| `BenchmarkBrokerBusPublishPoll-32` | 1,448 | 372,730 ns/op | 372.7 µs/op | 18,639 B/op | 168 | Full multi-agent handoff (`planner` `MsgBusPublish` + `coder` `MsgBusPoll`, 2 auth RPCs) |
| `BenchmarkMetaMCPToolsListSize-32` | 69,194 | 9,020 ns/op | 9.02 µs/op | 8,818 B/op | 118 | `MCPAdapter.HandleRequest("tools/list")` JSON-RPC 2.0 response generation |

> **Note:** `BenchmarkBrokerBusPublishPoll` performs **two** full authenticated Unix domain socket connections per iteration (one for `planner` publishing to `session.Bus` and one for `coder` polling), achieving **~0.37 ms** end-to-end inter-agent message delivery inside a network-isolated sandbox.

---

## Meta-MCP Context Token Footprint

Instead of mounting N separate MCP servers directly into an agent's context window, `lockctl mcp` (`pkg/broker/mcp_adapter.go`) exposes **3 compact meta-tools** (`list_capabilities`, `call_capability`, `request_access`) that dynamically discover and dispatch host-mediated capabilities and plugins.

Measured directly via `BenchmarkMetaMCPToolsListSize`:

| MCP Architecture | Exposed Tools in Initial Context | JSON Payload Size | Estimated Context Tokens (`bytes / 4`) | Context Overhead Reduction |
| --- | ---: | ---: | ---: | ---: |
| **lock-ai Meta-MCP (`lockctl mcp`)** | **3 meta-tools** | **776 bytes** | **~194 tokens** | **Baseline** |
| Typical 5-server MCP setup (~10 tools/server) | ~50 tools | ~50,000 bytes | ~12,500 tokens | **98.45% reduction** |
| Large 10-server MCP setup (~10 tools/server) | ~100 tools | ~100,000 bytes | ~25,000 tokens | **99.22% reduction** |

Raw benchmark log output:

```text
Meta-MCP tools/list JSON size: 776 bytes (~194 tokens at 4 B/token) vs typical 5-server MCP (~12500 tokens) => 98.45% context token reduction
```

---

## Real Sandbox Cold-Start Latency (`bwrap` + `locksh-shim`)

Measured across 5 consecutive cold executions of Bubblewrap namespace creation (`--unshare-net --unshare-pid --unshare-ipc --unshare-uts --cap-drop ALL --new-session --clearenv`) + minimal read-only OS mounts + `/workspace` bind mount + Rust `locksh-shim --drop-caps --seccomp --deny-net -- /bin/true`:

| Run | Exit Code | Wall-Clock Latency (ms) | Wall-Clock Latency (ns) |
| ---: | ---: | ---: | ---: |
| Run 1 (coldest) | `0` | 49.19 ms | 49,193,394 ns |
| Run 2 | `0` | 31.63 ms | 31,629,848 ns |
| Run 3 | `0` | 30.82 ms | 30,822,190 ns |
| Run 4 | `0` | 29.15 ms | 29,148,057 ns |
| Run 5 | `0` | 26.71 ms | 26,706,832 ns |
| **Summary** | **5/5 OK** | **Min 26.71 ms / Median 30.82 ms / Mean 33.50 ms / Max 49.19 ms** | — |

Full kernel-hardened sandbox startup (network namespace stripped, PID/IPC/UTS unshared, all Linux capabilities dropped, seccomp-bpf syscall + `AF_UNIX`/`AF_VSOCK` socket filter installed by `locksh-shim`) completes in **~31 ms median (~33.5 ms mean)** — fast enough for ephemeral per-task agent workspaces without long-lived daemon warm pools.

---

## Binary Footprint

Measured from stripped release artifacts in `bin/`:

| Binary | Size (Bytes) | Human Size | Format | Role |
| --- | ---: | ---: | --- | --- |
| `bin/lockai` | 8,048,824 | 7.68 MiB (7.7M) | Static ELF64 (stripped, Go 1.24, 0 deps) | Host control plane daemon, policy engine, broker, HTTP/Web UI & CLI |
| `bin/lockctl` | 3,928,248 | 3.75 MiB (3.8M) | Static ELF64 (stripped, Go 1.24, 0 deps) | In-sandbox CLI & ultra-low-token Meta-MCP server |
| `bin/locksh-guestd` | 457,464 | 446.7 KiB (447K) | PIE ELF64 (stripped, Rust) | MicroVM `AF_VSOCK` guest daemon (Firecracker / QEMU) |
| `bin/locksh-shim` | 358,224 | 349.8 KiB (350K) | PIE ELF64 (stripped, Rust) | In-sandbox cap-drop + seccomp-bpf + Landlock exec shim |
| **Total Suite** | **12,792,760** | **12.20 MiB** | — | Complete host + sandbox + MicroVM binary suite |

---

## Reproducing All Benchmarks

### 1. Run Go Benchmarks

```bash
go test -bench=. -benchmem -benchtime=500ms ./pkg/protocol/... ./pkg/policy/... ./pkg/broker/...
```

To inspect only benchmarks with verbose Meta-MCP token output (skipping unit tests):

```bash
go test -v -run=^$ -bench=. -benchmem -benchtime=500ms ./pkg/protocol/... ./pkg/policy/... ./pkg/broker/...
```

### 2. Measure Sandbox Cold-Start Latency (`bwrap` + `locksh-shim`)

Ensure binaries are built (`make build`), then run:

```bash
WS=$(mktemp -d)
trap 'rm -rf "$WS"' EXIT
for i in 1 2 3 4 5; do
  t0=$(date +%s%N)
  bwrap \
    --unshare-net --unshare-pid --unshare-ipc --unshare-uts \
    --cap-drop ALL --die-with-parent --new-session --clearenv \
    --ro-bind /usr /usr \
    --ro-bind /bin /bin \
    --ro-bind /lib /lib \
    --ro-bind /lib64 /lib64 \
    --dev /dev --proc /proc --tmpfs /tmp \
    --tmpfs /usr/local/bin \
    --ro-bind "$(pwd)/bin/locksh-shim" /usr/local/bin/locksh-shim \
    --remount-ro /usr/local/bin \
    --bind "$WS" /workspace \
    --chdir /workspace \
    -- /usr/local/bin/locksh-shim --drop-caps --seccomp --deny-net -- /bin/true
  rc=$?
  t1=$(date +%s%N)
  ms=$(awk "BEGIN {printf \"%.2f\", ($t1 - $t0) / 1000000}")
  echo "run $i: exit=$rc elapsed=${ms} ms ($((t1 - t0)) ns)"
done
```

### 3. Check Binary Sizes

```bash
stat -c "%n %s" bin/lockai bin/lockctl bin/locksh-shim bin/locksh-guestd
ls -lh bin/lockai bin/lockctl bin/locksh-shim bin/locksh-guestd
```
