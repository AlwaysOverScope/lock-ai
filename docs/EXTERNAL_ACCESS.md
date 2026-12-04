# External Access Architecture: Fast, Universal, and Token-Efficient

> **Design Question**: *"External access should be fast and usable between any agent. It could be MCP, but it might be token-hungry or not fast — what is the right architecture?"*

This document provides the engineering analysis behind `lock-ai`'s **3-Tier Hybrid External Access Architecture**, explaining why raw MCP alone hurts latency and context budgets, and how `lock-ai` achieves sub-3ms roundtrips, **zero mandatory system-prompt token overhead**, universal agent compatibility, and optional MCP support.

---

## 1. Why Standard MCP Alone Breaks Down in Multi-Agent Sandboxes

The Model Context Protocol (MCP) is an excellent interoperability standard, but using N standalone MCP servers as the primary external-access layer inside sandboxed multi-agent environments creates four structural problems:

1. **Severe Context Token Tax ("Tool Schema Bloat")**:
   - A typical developer setup (GitHub + Jira + Slack + Postgres + Docs + CI = 5–8 MCP servers, 40–90 tools) injects **3,000 to 15,000+ tokens of JSON tool schemas** into *every single LLM request*.
   - Over a 100-turn multi-agent workflow (planner + coder + reviewer), 10,000 schema tokens per turn burns **1,000,000+ input tokens** just repeating tool definitions—degrading reasoning accuracy ("lost in the middle") and inflating cost and TTFT (time-to-first-token).
2. **Process & Startup Latency**:
   - Standard `stdio` MCP servers spawn a separate Node/Python/Go subprocess per agent session. Cold-starting 5 MCP servers per sandbox session adds hundreds of milliseconds to seconds of startup overhead and duplicates memory across agents sharing the same sandbox.
3. **Credential Placement Hazard**:
   - Running MCP servers *inside* the sandbox requires placing API tokens inside the sandbox environment—violating zero-trust confinement. Running them on the host requires tunneling stdio/SSE across the sandbox boundary anyway.
4. **Uneven Agent Compatibility**:
   - Not every agent runtime speaks MCP (e.g., lightweight bash loops, custom Python agents, CI runners, local open-weight models without native MCP clients). By contrast, **every coding agent can execute a CLI command**.

---

## 2. Comparative Engineering Analysis

| Dimension | 1. Raw Direct Internet | 2. Standard N-Server MCP | 3. Host Credential-Masking HTTP Proxy | 4. `lock-ai` Hybrid Architecture (Recommended & Implemented) |
|---|---|---|---|---|
| **Roundtrip Latency** | ~10–50ms (TCP+TLS from guest) | ~50–300ms+ (stdio/SSE framing + per-session process spawn) | ~2–5ms local proxy hop + upstream | **~1–3ms local broker hop** (framed JSON over UDS / `AF_VSOCK`, persistent host daemon) |
| **Context Token Overhead / Turn** | 0 tokens | **3,000–15,000+ tokens** (all tool JSON schemas every turn) | 0 tokens | **0 tokens** via `lockctl` CLI; **~180 tokens** if using optional 2-tool Meta-MCP adapter |
| **Agent Compatibility** | Universal (any binary) | MCP-capable clients only | HTTP/SDK clients only (needs `HTTP_PROXY` awareness) | **Universal**: works with any LLM/agent via `lockctl` CLI, HTTP SDKs via proxy, AND MCP-only agents via `lockctl mcp` |
| **Security & Credential Masking** | **None** — raw secrets inside sandbox; unrestricted SSRF & exfiltration | Weak if in-sandbox; complex auth bridging if host-side | **Strong** for HTTP APIs (host injects headers per allowlisted domain) | **Strongest**: zero direct internet, kernel/MicroVM isolation, host-side Policy Prover, per-domain secret masking, typed audit logs |
| **Multi-Agent Sharing** | No shared coordination or rate-limiting | Poor — each session typically spawns duplicate stdio servers | Good — shared host proxy, but no semantic capabilities | **Native**: one host broker serves all sandboxes/sessions with shared connection pools, per-role overrides, and hot-registered external plugins |
| **Semantic Operations** (`git.push`, `repo.ci_status`, `req.submit`) | DIY scripts with raw creds | Supported (high token cost) | Not supported (raw HTTP only) | **First-class** capabilities & external-repo SPI |

---

## 3. The `lock-ai` 3-Tier Hybrid Architecture

Rather than forcing every workload through one bloated protocol, `lock-ai` separates **transport**, **policy enforcement**, and **agent ergonomics** into three tiers that all converge on a single trusted host broker:

```mermaid
flowchart LR
    subgraph Sandbox["Isolated Sandbox (Zero Direct Internet)"]
        AnyAgent["Any Agent / Shell / Script<br/>(Claude Code, Codex, Aider, Custom)"]
        SDK["Existing HTTP SDKs / Tools<br/>(Go, Python, Rust clients)"]
        MCPAgent["MCP-Only Agent"]

        Lockctl["Tier 1: lockctl CLI<br/>(0 schema tokens)"]
        MetaMCP["Tier 3: lockctl mcp<br/>(2-tool Meta-MCP, ~180 tokens)"]
    end

    subgraph Host["Trusted Host Daemon: lockai"]
        Broker["Shared Host Broker<br/>(UDS / Virtio-vsock, ~1-3ms)"]
        Proxy["Tier 2: Secret-Masking<br/>Egress Proxy"]
        Prover["Policy Prover + Rate Limiter + Audit"]
        Plugins["External Repo Plugins<br/>(HTTP / UDS / Exec)"]
    end

    ExtAPI["Allowlisted Upstream APIs"]

    AnyAgent --> Lockctl
    MCPAgent --> MetaMCP
    MetaMCP --> Broker
    Lockctl -- "Framed JSON<br/>unix:// or vsock://2:5200" --> Broker
    SDK -- "Placeholder secret<br/>LOCKAI_SECRET_*" --> Proxy
    Broker --> Prover
    Proxy --> Prover
    Prover --> Plugins
    Prover -- "Real secret injected on host" --> ExtAPI
```

### Tier 1 (Primary): `lockctl` CLI over Framed UDS / Virtio-vsock

- **Zero Context Bloat**: No giant JSON schemas in the system prompt. Agents simply know `lockctl` exists (a single line in instructions) and discover permitted capabilities lazily via `lockctl caps` only when needed.
- **~1–3ms Local Roundtrip**: `lockctl` dials a Unix domain socket (Bubblewrap) or `AF_VSOCK` (`vsock://2:5200` in Firecracker/QEMU) and exchanges a single 4-byte length-prefixed JSON `Envelope` / `Response` (`pkg/protocol/transport.go`). No TLS handshake, no DNS lookup, no subprocess boot on the host.
- **Universal Across All Agents**: Whether an agent is Claude Code, OpenAI Codex, Aider, OpenHands, a local Llama/Qwen loop, or a plain shell script, invoking `lockctl web fetch`, `lockctl call repo.ci_status`, or `lockctl git push` works out of the box.
- **Compact Discovery**: `lockctl caps` returns minimal `CapabilityDescriptor` entries (`name`, `category`, `description`, `args_hint`, `allowed`) filtered strictly to the calling session's role—typically <20 tokens per capability, fetched only once on demand.

```bash
# Discover only capabilities permitted for this session role (~0 prompt tokens until called)
lockctl caps

# Fetch allowlisted docs through host broker (GET only, body-capped, audited)
lockctl web fetch https://pkg.go.dev/net/http

# Invoke a custom tool served by an external repository plugin
lockctl call repo.ci_status --args '{"branch":"feat/parser"}'

# Request a missing permission or new tool dynamically
lockctl req permission --target docs.rs --ttl 1800 --reason "Need serde API docs" --wait
```

### Tier 2 (Secondary): Host-Side Credential-Masking Egress Proxy

Some workflows legitimately run standard HTTP libraries or SDKs inside the sandbox (e.g., querying `https://api.github.com` during an integration check) that expect an HTTP endpoint and an `Authorization` header.

- The sandbox receives **only an inert placeholder** (e.g., `GITHUB_TOKEN=LOCKAI_SECRET_GITHUB_TOKEN`).
- Outbound requests traverse the host-side egress proxy over UDS/vsock.
- The host Policy Prover verifies:
  1. Target domain is allowlisted (e.g., `api.github.com`) and not denied (`169.254.169.254`, `localhost`, RFC1918).
  2. HTTP method (`GET`) and payload size (`max_body_bytes: 5242880`) comply with policy.
  3. The secret rule's `allowed_domains` explicitly permits injecting `GITHUB_TOKEN` to `api.github.com`.
- Only then does the host substitute the placeholder with the real `Authorization: Bearer <token>` header—and scrubs any accidental echo of the secret from response headers/logs.
- Even if a prompt-injected agent runs `env` or attempts to send `LOCKAI_SECRET_GITHUB_TOKEN` to `https://attacker.example`, the real token is **never exposed** and the non-allowlisted domain is **hard-blocked**.

### Tier 3 (Optional Compatibility): Thin 2-Tool Meta-MCP Adapter (`lockctl mcp`)

For agents or IDEs that *only* speak MCP and cannot execute shell commands, `lock-ai` avoids N-server schema bloat by exposing a **2-Tool Meta-MCP Adapter** (`lockctl mcp` over stdio):

1. `list_capabilities(category?)` — queries `MsgCapabilityList` on the host broker and returns compact capability summaries permitted for the current session.
2. `call_capability(capability, args)` — dispatches `MsgCapabilityCall` through the host broker (built-ins + all hot-registered external plugins).

#### Token Economy Comparison (100-Turn Multi-Agent Session)

| Integration Mode | Fixed System Prompt Overhead | 100-Turn Cumulative Input Tokens | Scaling to 50 External Tools |
|---|---:|---:|---|
| Standard N-Server MCP (50 tools) | ~12,000 tokens | **~1,200,000 tokens** | Linear blowup (+240 tokens/tool/turn) |
| `lock-ai` 2-Tool Meta-MCP (`lockctl mcp`) | **~180 tokens** | **~18,000 tokens** (98.5% reduction) | Constant O(1) prompt overhead |
| `lock-ai` Primary CLI (`lockctl`) | **0 tokens** | **0 fixed tokens** | Constant O(1) prompt overhead |

---

## 4. Summary Recommendation

- **Default to Tier 1 (`lockctl`)** for all shell-capable coding agents: fastest (~1–3ms), zero schema tokens, zero credential exposure, works identically in Bubblewrap and Firecracker MicroVMs.
- **Enable Tier 2 (Secret-Masking Proxy)** selectively for read-only APIs/registries when existing SDKs need HTTP access without holding real secrets.
- **Attach Tier 3 (`lockctl mcp`)** only for MCP-only clients—giving them full access to every built-in and external-repo capability for ~180 tokens total instead of 10,000+.
