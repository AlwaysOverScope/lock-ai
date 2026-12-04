# External Repo Plugins & Agent Request SPI

`lock-ai` is designed to stay small, auditable, and dependency-minimal—while allowing **separate repositories** (internal DevOps services, Jira/GitHub bridges, database gateways, CI runners, or autonomous tool-builders) to plug into the host broker at runtime without entering the sandbox or recompiling `lock-ai`.

All wire schemas in this specification match [`pkg/requests/types.go`](../pkg/requests/types.go) and [`pkg/protocol/types.go`](../pkg/protocol/types.go).

---

## 1. Security Model: Trusted Host-Side Providers

- External plugins always execute on the **trusted host side** (or an authenticated internal network reachable only by the host `lockai` daemon)—**never inside an untrusted sandbox**.
- Sandboxed agents cannot dial plugin endpoints directly; every call flows through `lockctl` → `lockai` Broker → Policy Prover → External Plugin.
- Every plugin tool invocation is gated by the active `Policy` (`capabilities.allow`, `capabilities.deny`, `capabilities.require_approval`, `session_overrides`, and `max_concurrent`) and recorded in the append-only audit log.
- Plugin secrets (API keys, DB credentials, GitHub App keys) remain strictly inside the external plugin process.

---

## 2. Supported Provider Transports (`PluginKind`)

A `PluginManifest` selects one of three transports via `"kind"`:

| `kind` | `endpoint` Format | Best For | Mechanics |
|---|---|---|---|
| **`http`** | `http://127.0.0.1:7810` or `https://...` | Separate microservices / partner repos (Go, Python, Rust, Node) | Host sends `POST <endpoint>/invoke` and `POST <endpoint>/request` (with optional `Authorization: Bearer <auth_token>`). |
| **`unix`** | `/run/my-plugin/plugin.sock` (or `unix:///...`) | Local co-hosted host services with zero TCP exposure | Same HTTP/JSON endpoints (`/invoke`, `/request`) transported over a Unix domain socket with filesystem ACLs. |
| **`exec`** | `/usr/local/lib/lockai-plugins/my-tool` | One-shot scripts/CLIs in another repo (no daemon required) | Host spawns `<endpoint> [args...]`, passing request JSON on `stdin` and reading response JSON from `stdout`. |

---

## 3. Plugin Manifest Schema & Hot Registration

Register (or update) a plugin dynamically at runtime via the host control API, or load a manifest file such as [`configs/plugin-example.json`](../configs/plugin-example.json):

```http
POST http://127.0.0.1:7700/api/plugins
Content-Type: application/json
```

### `PluginManifest` JSON Schema

```json
{
  "id": "external-repo-tools",
  "name": "External Repo DevOps & Request Bridge",
  "version": "1.0.0",
  "kind": "http",
  "endpoint": "http://127.0.0.1:7810",
  "auth_token": "",
  "timeout_ms": 15000,
  "enabled": true,
  "handles_requests": [
    "feature",
    "tool",
    "permission"
  ],
  "tools": [
    {
      "name": "repo.issue_create",
      "category": "plugin",
      "description": "Create an issue in the external engineering repository.",
      "args_hint": "{\"title\":\"string\",\"body\":\"string\",\"labels\":[\"agent-request\"]}",
      "metadata": {
        "source_repo": "external-devops-tools"
      }
    },
    {
      "name": "repo.ci_status",
      "category": "plugin",
      "description": "Fetch CI workflow run status for a branch or commit SHA.",
      "args_hint": "{\"branch\":\"feat/example\",\"sha\":\"optional\"}"
    }
  ]
}
```

| Field | Type | Required | Description |
|---|---|---|---|
| `id` | string | Yes | Unique plugin ID (exposed as `provider` in `CapabilityDescriptor` and `handler` in request results). |
| `name` | string | Yes | Human-readable plugin name. |
| `version` | string | No | Semver version string for auditing and hot-reload tracking. |
| `kind` | `"http" \| "unix" \| "exec"` | Yes | Provider transport kind (`PluginKind`). |
| `endpoint` | string | Yes | HTTP base URL, Unix socket path, or executable path. |
| `args` | string[] | No | Extra CLI arguments passed when `kind` is `"exec"`. |
| `auth_token` | string | No | Optional Bearer token sent in `Authorization: Bearer <token>` on `http`/`unix` calls. |
| `handles_requests` | string[] | No | Subset of `["permission", "feature", "tool"]` this plugin subscribes to. |
| `tools` | `PluginToolDef[]` | No | Tools exposed to sandboxes (`name`, `category`, `description`, `args_hint`, `metadata`). |
| `timeout_ms` | integer | No | Per-call timeout in milliseconds (default: `15000`). |
| `enabled` | boolean | Yes | Whether the plugin is active. |

Hot-registering a plugin makes its tools immediately discoverable via `lockctl caps` (for sessions whose policy permits them) **without restarting any active sandbox or agent session**.

---

## 4. Tool Invocation Contract (`POST /invoke`)

When an agent executes `lockctl call repo.ci_status --args '{"branch":"feat/parser"}'` and the Policy Prover approves the capability, the broker invokes the owning plugin.

### Request (`PluginInvokeRequest`: `lockai` → Plugin)

```json
{
  "tool": "repo.ci_status",
  "sandbox_id": "sbx-dev-01",
  "session_id": "sess-coder-02",
  "agent_name": "coder",
  "args": {
    "branch": "feat/parser"
  },
  "metadata": {
    "role": "coder"
  }
}
```

### Response (`PluginInvokeResponse`: Plugin → `lockai`)

**Success (`HTTP 200`)**:

```json
{
  "ok": true,
  "result": {
    "branch": "feat/parser",
    "status": "passing",
    "run_url": "https://ci.internal/runs/4821",
    "checks": 14
  },
  "metadata": {
    "handled_by": "external-repo-tools"
  }
}
```

**Error (`HTTP 200` with `ok: false`, or `4xx`/`5xx`)**:

```json
{
  "ok": false,
  "error": "branch 'feat/nonexistent' not found"
}
```

---

## 5. Agent Request Contract (`POST /request`)

When an agent inside a sandbox needs a missing permission, tool, or platform feature, it submits a structured request via `lockctl req` (`MsgRequestSubmit` in `pkg/protocol/types.go`):

```bash
# Request temporary read-only access to a documentation domain
lockctl req permission \
  --title "Allow docs.rs" \
  --target "docs.rs" \
  --scope session \
  --ttl 1800 \
  --justification "Need tokio crate docs to fix async stream trait bounds" \
  --wait

# Request a brand-new capability from an external repo
lockctl req feature \
  --title "Add SQLite schema diff capability" \
  --target "db.schema_diff" \
  --justification "Need read-only diff against staging schema without exposing DB creds" \
  --spec '{"inputs":["migration_sql"],"read_only":true}'
```

The host daemon dispatches a `PluginRequestEvent` to every enabled plugin whose `handles_requests` includes `request.kind`:

### Request (`PluginRequestEvent`: `lockai` → Plugin)

```json
{
  "event": "agent.request",
  "request": {
    "id": "req_7c1d9a2e",
    "sandbox_id": "sbx-dev-01",
    "session_id": "sess-planner-01",
    "agent_name": "planner",
    "kind": "permission",
    "title": "Allow docs.rs",
    "justification": "Need tokio crate docs to fix async stream trait bounds",
    "target": "docs.rs",
    "scope": "session",
    "ttl_seconds": 1800,
    "spec": null,
    "metadata": {
      "role": "planner"
    },
    "status": "pending",
    "created_at": "2026-11-29T03:52:10Z",
    "updated_at": "2026-11-29T03:52:10Z"
  }
}
```

### Response (`PluginRequestDecision`: Plugin → `lockai`)

A plugin responds with an `action`:

| `action` | Effect in `lockai` |
|---|---|
| `"approve"` | Approves the request; for `permission` requests, asks the Policy Prover to apply a live TTL-bounded `TempGrant` (using `ttl_seconds`). |
| `"deny"` | Marks the request denied and wakes any waiting agent with `note`. |
| `"fulfill"` | Marks the request fulfilled (e.g., ticket filed or tool provisioned). If `register_plugin` is included, `lockai` immediately hot-registers that `PluginManifest`! |
| `"defer"` or `""` | Records the plugin's `note`/`metadata` (e.g., logged to external backlog) and leaves final approval to a human operator. |

**Example 1 — Auto-approving a curated docs domain (`permission`)**:

```json
{
  "action": "approve",
  "note": "Auto-approved GET-only access to curated documentation domain docs.rs.",
  "ttl_seconds": 1800,
  "metadata": {
    "handler": "external-plugin-demo",
    "approved_domain": "docs.rs"
  }
}
```

**Example 2 — Fulfilling a `tool` request by hot-registering a plugin inline**:

```json
{
  "action": "fulfill",
  "note": "Provisioned read-only schema diff service and registered tool db.schema_diff.",
  "register_plugin": {
    "id": "schema-diff-plugin",
    "name": "Read-Only Schema Diff Plugin",
    "version": "1.0.0",
    "kind": "http",
    "endpoint": "http://127.0.0.1:7820",
    "enabled": true,
    "tools": [
      {
        "name": "db.schema_diff",
        "category": "plugin",
        "description": "Diff proposed SQL migration against staging schema (read-only).",
        "args_hint": "{\"migration_sql\":\"string\"}"
      }
    ]
  }
}
```

> **Defense-in-Depth**: Even when a plugin returns `"action": "approve"`, the host Policy Prover still enforces hard deny rules (`deny_domains`, `denied_branches`, critical risk rules). A plugin can never bypass hard host-level denials.

---

## 6. Autonomous Capability-Growth Pipeline (Cross-Repository Pattern)

Because `feature` and `tool` requests carry structured `spec` payloads and plugins can be hot-registered either via `POST /api/plugins` or directly inside `PluginRequestDecision.register_plugin`, a **separate repository** can build a closed-loop capability-growth pipeline:

```mermaid
sequenceDiagram
    participant Agent as "Sandboxed Agent (Zero Internet)"
    participant LockAI as "Host lockai Daemon (127.0.0.1:7700)"
    participant ExtRepo as "External Tooling Repo / Plugin (:7810)"
    participant Ops as "Human Reviewer / CI Gate"

    Agent->>LockAI: "lockctl req feature --target db.schema_diff --spec '{...}'"
    LockAI->>ExtRepo: "POST /request (event=agent.request, kind=feature)"
    ExtRepo->>ExtRepo: "Append to feature_backlog.jsonl / Open PR"
    ExtRepo-->>LockAI: "action=defer (logged for external repo triage)"

    Note over ExtRepo,Ops: "External repo builds, unit-tests, and reviews<br/>the new read-only capability handler"
    Ops->>ExtRepo: "Approve &amp; deploy updated plugin service"
    ExtRepo->>LockAI: "POST /api/plugins (hot-register db.schema_diff)"
    LockAI-->>ExtRepo: "200 OK (capability live immediately)"

    Agent->>LockAI: "lockctl caps"
    LockAI-->>Agent: "Lists db.schema_diff (0 sandbox restarts)"
    Agent->>LockAI: "lockctl call db.schema_diff --args '{...}'"
    LockAI->>ExtRepo: "POST /invoke (tool=db.schema_diff)"
    ExtRepo-->>LockAI: "ok=true, structured schema diff result"
    LockAI-->>Agent: "Result returned in ~2ms"
```

### Try It Locally in 30 Seconds

A complete zero-dependency reference implementation is included in [`deploy/examples/external-plugin-demo.py`](../deploy/examples/external-plugin-demo.py):

```bash
# Start the external plugin server and hot-register with lock-ai at http://127.0.0.1:7700/api/plugins
./deploy/examples/external-plugin-demo.py --register-and-serve --auto-approve-docs

# Or register a static manifest file directly:
curl -X POST http://127.0.0.1:7700/api/plugins \
  -H 'Content-Type: application/json' \
  -d @configs/plugin-example.json
```

All incoming `feature` and `tool` requests are durably appended to `feature_backlog.jsonl`, while safe read-only docs `permission` requests (`docs.rs`, `pkg.go.dev`, `docs.python.org`, `developer.mozilla.org`, `man7.org`) can be auto-approved with a bounded TTL or deferred to human operators (`--no-auto-approve-docs`).
