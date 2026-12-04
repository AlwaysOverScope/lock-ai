# External-Repo Plugin & Request SDK Guide

`lock-ai` lets **any external repository**—written in Python, Node.js/TypeScript, Go, or a simple shell/CLI script—attach host-mediated tools and automated request handlers to running sandboxes **without ever granting sandboxes direct internet access or host credentials**.

Agents inside a sandbox discover and invoke your tools via `lockctl tool list` / `lockctl tool call <name> <json>` (or Meta-MCP `lockctl mcp`) and submit live escalation or backlog requests via `lockctl req <permission|tool|feature>`.

---

## Architecture at a Glance

| Endpoint / Transport | Direction | Purpose |
|---|---|---|
| `POST /api/plugins` | External repo -> `lockai` daemon | Hot-register or update a `PluginManifest` (requires `Authorization: Bearer $LOCKAI_API_TOKEN` when configured). Persisted atomically to `<state-dir>/plugins.json` (`0600`). |
| `GET /api/plugins` / `DELETE /api/plugins/{id}` | External repo -> `lockai` daemon | Inspect registered plugins (`auth_token` is redacted to `"[REDACTED]"`) or unregister by ID. |
| `POST /invoke` | `lockai` daemon -> External plugin | Execute a registered custom tool (`PluginInvokeRequest` -> `PluginInvokeResponse`). |
| `POST /request` | `lockai` daemon -> External plugin | Deliver an agent request event (`PluginRequestEvent` -> `PluginRequestDecision`) for `permission`, `tool`, or `feature`. |

Supported plugin `kind` transports:
- `"http"` — Webhook/REST service (`endpoint: "http://127.0.0.1:7810"` or `https://...`)
- `"unix"` — Local Unix domain socket HTTP sidecar (`endpoint: "/run/my-plugin/plugin.sock"`)
- `"exec"` — External CLI binary or script (`endpoint: "/usr/local/bin/my-plugin"`, JSON on stdin -> JSON on stdout)

> For the full schema reference and end-to-end walkthrough, see [PLUGINS_AND_REQUESTS.md](PLUGINS_AND_REQUESTS.md) and the runnable zero-dependency demo in [deploy/examples/external-plugin-demo.py](../deploy/examples/external-plugin-demo.py).

---

## 1. Registering Custom Host-Mediated Tools

Register a plugin over HTTP against the host `lockai` control plane (default `http://127.0.0.1:7700`). Always include `Content-Type: application/json` and, when `LOCKAI_API_TOKEN` is set on the daemon, `Authorization: Bearer <token>`:

```bash
export LOCKAI_URL="http://127.0.0.1:7700"
export LOCKAI_API_TOKEN="<host-daemon-token>"

curl -sS -X POST "${LOCKAI_URL}/api/plugins" \
  -H "Authorization: Bearer ${LOCKAI_API_TOKEN}" \
  -H "Content-Type: application/json" \
  -d '{
    "id": "acme-devops-bridge",
    "name": "Acme DevOps & Backlog Bridge",
    "version": "1.0.0",
    "kind": "http",
    "endpoint": "http://127.0.0.1:7810",
    "auth_token": "plugin-shared-secret-change-me",
    "timeout_ms": 15000,
    "enabled": true,
    "handles_requests": ["permission", "tool", "feature"],
    "tools": [
      {
        "name": "acme.ci_status",
        "category": "plugin",
        "description": "Fetch CI status for a branch or commit SHA.",
        "args_hint": "{\"branch\":\"feat/example\"}"
      }
    ]
  }'
```

**Notes:**
- Tool names are automatically indexed under both `<name>` and `plugin.<name>` (e.g., `acme.ci_status` and `plugin.acme.ci_status`).
- A sandbox's policy must allow the tool (e.g., `capabilities.allow: ["plugin.acme.*"]` or a live `TempGrant`) before an agent can invoke it.
- To load manifests automatically at daemon startup instead of hot-registering, drop `*.json` files into a directory and pass `lockai daemon --plugin-dir /etc/lockai/plugins`.

---

## 2. Handling `POST /invoke` and `POST /request`

### Wire Contracts (`pkg/requests/types.go`)

**`POST /invoke` request (`PluginInvokeRequest`):**
```json
{
  "tool": "acme.ci_status",
  "sandbox_id": "sb-8f3c1a2b",
  "session_id": "sess-coder-1",
  "agent_name": "coder",
  "args": { "branch": "feat/parser" },
  "metadata": { "role": "coder" }
}
```

**`POST /invoke` response (`PluginInvokeResponse`):**
```json
{
  "ok": true,
  "result": { "branch": "feat/parser", "status": "passed" },
  "metadata": { "provider": "acme-devops-bridge" }
}
```
On failure, return `"ok": false` with a clear `"error"` string (HTTP 200 or 4xx).

**`POST /request` event (`PluginRequestEvent`):**
Triggered when an agent runs:
```bash
lockctl req permission --target docs.rs --ttl 1800 --reason "Need crate docs" --wait
lockctl req tool --target acme.deploy_preview --reason "Need preview URL tool"
lockctl req feature --title "Support Rust nightly toolchain" --reason "Needed by workspace"
```

Payload sent by `lockai`:
```json
{
  "event": "agent.request",
  "request": {
    "id": "req-4a91f0c2",
    "sandbox_id": "sb-8f3c1a2b",
    "session_id": "sess-planner-1",
    "agent_name": "planner",
    "kind": "permission",
    "title": "Request permission: docs.rs",
    "justification": "Need crate docs",
    "target": "docs.rs",
    "scope": "sandbox",
    "ttl_seconds": 1800,
    "status": "pending"
  }
}
```

**`POST /request` response (`PluginRequestDecision`):**
```json
{
  "action": "approve",
  "note": "Auto-approved read-only docs domain",
  "ttl_seconds": 1800,
  "metadata": { "policy_rule": "curated-docs" }
}
```
Valid `action` values:
- `"approve"` — approves the request (for `permission` requests, injects a live TTL `TempGrant` into the sandbox policy engine immediately).
- `"deny"` — rejects the request with `note`.
- `"fulfill"` — marks a `tool` or `feature` request fulfilled (e.g., ticket created or tool provisioned).
- `"defer"` (or `""`) — records observation `metadata`/`note` and leaves the final decision in the host queue for a human operator.

---

## 3. Copy-Paste Starter Implementations

### Python 3 (Zero External Dependencies)

```python
#!/usr/bin/env python3
import hmac
import json
import os
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

LOCKAI_URL = os.environ.get("LOCKAI_URL", "http://127.0.0.1:7700")
LOCKAI_API_TOKEN = os.environ.get("LOCKAI_API_TOKEN", "")
PLUGIN_TOKEN = os.environ.get("PLUGIN_AUTH_TOKEN", "dev-plugin-secret")
SAFE_DOCS = {"docs.rs", "pkg.go.dev", "docs.python.org"}

MANIFEST = {
    "id": "py-repo-plugin",
    "name": "Python Repo Plugin",
    "version": "1.0.0",
    "kind": "http",
    "endpoint": "http://127.0.0.1:7811",
    "auth_token": PLUGIN_TOKEN,
    "timeout_ms": 10000,
    "enabled": True,
    "handles_requests": ["permission", "tool", "feature"],
    "tools": [
        {
            "name": "acme.ci_status",
            "category": "plugin",
            "description": "Return CI status for a git branch.",
            "args_hint": '{"branch":"feat/example"}',
        }
    ],
}


def register():
    headers = {"Content-Type": "application/json"}
    if LOCKAI_API_TOKEN:
        headers["Authorization"] = f"Bearer {LOCKAI_API_TOKEN}"
    req = urllib.request.Request(
        f"{LOCKAI_URL.rstrip('/')}/api/plugins",
        data=json.dumps(MANIFEST).encode(),
        headers=headers,
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=10) as resp:
        print("Registered:", resp.status, resp.read().decode())


class Handler(BaseHTTPRequestHandler):
    def _reply(self, status, payload):
        raw = json.dumps(payload).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def do_POST(self):
        auth = self.headers.get("Authorization", "")
        if PLUGIN_TOKEN and not hmac.compare_digest(auth, f"Bearer {PLUGIN_TOKEN}"):
            return self._reply(401, {"ok": False, "error": "unauthorized"})

        length = int(self.headers.get("Content-Length", "0"))
        body = json.loads(self.rfile.read(length) or b"{}")

        if self.path == "/invoke":
            if body.get("tool") == "acme.ci_status":
                branch = (body.get("args") or {}).get("branch", "main")
                return self._reply(200, {"ok": True, "result": {"branch": branch, "state": "passing"}})
            return self._reply(404, {"ok": False, "error": f"unknown tool: {body.get('tool')}"})

        if self.path == "/request":
            req = body.get("request", {})
            kind, target = req.get("kind"), req.get("target", "")
            if kind == "permission" and target in SAFE_DOCS:
                return self._reply(200, {"action": "approve", "ttl_seconds": 1800, "note": "Curated docs allowlist"})
            return self._reply(200, {"action": "defer", "note": f"Queued {kind} request for human review"})

        return self._reply(404, {"ok": False, "error": "not found"})


if __name__ == "__main__":
    register()
    ThreadingHTTPServer(("127.0.0.1", 7811), Handler).serve_forever()
```

---

### Node.js / TypeScript (Node 20+, Zero Dependencies)

```ts
import http from "node:http";
import crypto from "node:crypto";

const LOCKAI_URL = process.env.LOCKAI_URL ?? "http://127.0.0.1:7700";
const LOCKAI_API_TOKEN = process.env.LOCKAI_API_TOKEN ?? "";
const PLUGIN_TOKEN = process.env.PLUGIN_AUTH_TOKEN ?? "dev-plugin-secret";
const PORT = 7812;

const manifest = {
  id: "ts-repo-plugin",
  name: "TypeScript Repo Plugin",
  version: "1.0.0",
  kind: "http",
  endpoint: `http://127.0.0.1:${PORT}`,
  auth_token: PLUGIN_TOKEN,
  timeout_ms: 10000,
  enabled: true,
  handles_requests: ["permission", "tool", "feature"],
  tools: [
    {
      name: "acme.issue_create",
      category: "plugin",
      description: "Create a tracking issue in this repository.",
      args_hint: '{"title":"string","body":"string"}',
    },
  ],
};

function tokenMatches(header: string | undefined): boolean {
  if (!PLUGIN_TOKEN) return true;
  const expected = Buffer.from(`Bearer ${PLUGIN_TOKEN}`);
  const actual = Buffer.from(header ?? "");
  return expected.length === actual.length && crypto.timingSafeEqual(expected, actual);
}

async function readJson(req: http.IncomingMessage): Promise<any> {
  const chunks: Buffer[] = [];
  for await (const chunk of req) chunks.push(chunk as Buffer);
  return JSON.parse(Buffer.concat(chunks).toString("utf8") || "{}");
}

const server = http.createServer(async (req, res) => {
  const send = (code: number, obj: unknown) => {
    const raw = JSON.stringify(obj);
    res.writeHead(code, { "Content-Type": "application/json", "Content-Length": Buffer.byteLength(raw) });
    res.end(raw);
  };

  if (req.method !== "POST") return send(405, { ok: false, error: "method not allowed" });
  if (!tokenMatches(req.headers.authorization)) return send(401, { ok: false, error: "unauthorized" });

  const body = await readJson(req);

  if (req.url === "/invoke") {
    if (body.tool === "acme.issue_create") {
      const title = String(body.args?.title ?? "").trim();
      if (!title) return send(400, { ok: false, error: "args.title is required" });
      return send(200, {
        ok: true,
        result: { issue_id: `ACME-${Date.now()}`, title, sandbox_id: body.sandbox_id },
      });
    }
    return send(404, { ok: false, error: `unknown tool ${body.tool}` });
  }

  if (req.url === "/request") {
    const agentReq = body.request ?? {};
    if (agentReq.kind === "feature") {
      return send(200, {
        action: "fulfill",
        note: `Filed feature backlog item for "${agentReq.title}"`,
        metadata: { tracker: "ts-repo-plugin" },
      });
    }
    return send(200, { action: "defer", note: "Deferred to operator" });
  }

  return send(404, { ok: false, error: "not found" });
});

server.listen(PORT, "127.0.0.1", async () => {
  const headers: Record<string, string> = { "Content-Type": "application/json" };
  if (LOCKAI_API_TOKEN) headers["Authorization"] = `Bearer ${LOCKAI_API_TOKEN}`;
  const resp = await fetch(`${LOCKAI_URL.replace(/\/$/, "")}/api/plugins`, {
    method: "POST",
    headers,
    body: JSON.stringify(manifest),
  });
  console.log("Registered plugin:", resp.status, await resp.text());
});
```

---

### Go (Standard Library Only)

```go
package main

import (
	"bytes"
	"crypto/subtle"
	"encoding/json"
	"log"
	"net/http"
	"os"
	"strings"
)

func main() {
	lockaiURL := strings.TrimRight(envOr("LOCKAI_URL", "http://127.0.0.1:7700"), "/")
	apiToken := os.Getenv("LOCKAI_API_TOKEN")
	pluginToken := envOr("PLUGIN_AUTH_TOKEN", "dev-plugin-secret")

	mux := http.NewServeMux()
	mux.HandleFunc("POST /invoke", authWrap(pluginToken, func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Tool      string          `json:"tool"`
			SandboxID string          `json:"sandbox_id"`
			Args      json.RawMessage `json:"args"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": err.Error()})
			return
		}
		if req.Tool != "acme.ping_service" {
			writeJSON(w, http.StatusNotFound, map[string]any{"ok": false, "error": "unknown tool"})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"ok":     true,
			"result": map[string]any{"status": "healthy", "sandbox_id": req.SandboxID},
		})
	}))

	mux.HandleFunc("POST /request", authWrap(pluginToken, func(w http.ResponseWriter, r *http.Request) {
		var ev struct {
			Event   string `json:"event"`
			Request struct {
				ID     string `json:"id"`
				Kind   string `json:"kind"`
				Target string `json:"target"`
			} `json:"request"`
		}
		if err := json.NewDecoder(r.Body).Decode(&ev); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"action": "defer", "note": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"action": "defer",
			"note":   "Observed by go-repo-plugin; awaiting operator decision",
		})
	}))

	manifest := map[string]any{
		"id": "go-repo-plugin", "name": "Go Repo Plugin", "version": "1.0.0",
		"kind": "http", "endpoint": "http://127.0.0.1:7813", "auth_token": pluginToken,
		"timeout_ms": 10000, "enabled": true,
		"handles_requests": []string{"permission", "tool", "feature"},
		"tools": []map[string]any{
			{"name": "acme.ping_service", "category": "plugin", "description": "Check internal service health."},
		},
	}
	go registerPlugin(lockaiURL, apiToken, manifest)
	log.Fatal(http.ListenAndServe("127.0.0.1:7813", mux))
}

func registerPlugin(lockaiURL, apiToken string, manifest any) {
	b, _ := json.Marshal(manifest)
	req, _ := http.NewRequest(http.MethodPost, lockaiURL+"/api/plugins", bytes.NewReader(b))
	req.Header.Set("Content-Type", "application/json")
	if apiToken != "" {
		req.Header.Set("Authorization", "Bearer "+apiToken)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		log.Printf("register failed: %v", err)
		return
	}
	defer resp.Body.Close()
	log.Printf("registered plugin: HTTP %d", resp.StatusCode)
}

func authWrap(secret string, next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if secret != "" {
			want := "Bearer " + secret
			if subtle.ConstantTimeCompare([]byte(r.Header.Get("Authorization")), []byte(want)) != 1 {
				writeJSON(w, http.StatusUnauthorized, map[string]any{"ok": false, "error": "unauthorized"})
				return
			}
		}
		next(w, r)
	}
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func envOr(k, d string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return d
}
```

---

### Shell / CLI (`kind: "exec"`)

For lightweight integrations that do not need a background HTTP server, register a local executable or script with `"kind": "exec"`. The daemon passes the JSON payload on **stdin**, sets minimal context environment variables, and reads the JSON response from **stdout**:

- On tool invoke: `LOCKAI_EVENT=invoke`, `LOCKAI_PLUGIN_ID=<id>`, `LOCKAI_TOOL=<tool>`
- On agent request: `LOCKAI_EVENT=request`, `LOCKAI_PLUGIN_ID=<id>`, `LOCKAI_REQUEST_KIND=<kind>`

```bash
#!/usr/bin/env bash
# Save as /usr/local/lib/lockai-plugins/acme-exec-plugin.sh (chmod +x)
set -euo pipefail
payload="$(cat)"

if [[ "${LOCKAI_EVENT:-}" == "invoke" ]]; then
  case "${LOCKAI_TOOL:-}" in
    acme.utc_now)
      printf '{"ok":true,"result":{"utc":"%s"}}\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)"
      ;;
    *)
      printf '{"ok":false,"error":"unknown tool"}\n'
      ;;
  esac
  exit 0
fi

if [[ "${LOCKAI_EVENT:-}" == "request" ]]; then
  printf '{"action":"defer","note":"Logged by acme-exec-plugin"}\n'
  exit 0
fi
```

Register the `exec` plugin via `POST /api/plugins` (or a file in `--plugin-dir`):

```json
{
  "id": "acme-exec-plugin",
  "name": "Acme Shell Tool",
  "kind": "exec",
  "endpoint": "/usr/local/lib/lockai-plugins/acme-exec-plugin.sh",
  "timeout_ms": 5000,
  "enabled": true,
  "handles_requests": ["feature"],
  "tools": [
    {
      "name": "acme.utc_now",
      "category": "plugin",
      "description": "Return the host UTC timestamp."
    }
  ]
}
```

---

## 4. Security Model & Hardening Guarantees

External-repo plugins run on the **host side** of the sandbox boundary, so `lock-ai` enforces strict guardrails to prevent privilege escalation, secret leakage, and SSRF/redirect abuse:

1. **`AllowDynamicRegister: false` by default** (`pkg/requests/types.go`, `pkg/requests/plugin.go`):
   - A plugin responding to `POST /request` can include a `register_plugin` manifest only if the operator explicitly set `"allow_dynamic_register": true` on that plugin.
   - Even when enabled, dynamic registration **forbids `PluginKindExec`** (no arbitrary host command registration), **forces `AllowDynamicRegister: false`** on newly registered plugins (prevents transitive escalation), and **never overwrites** an existing plugin ID or tool name.
2. **Scrubbed environment for `PluginKindExec`** (`minimalExecEnv` in `pkg/requests/plugin.go`):
   - Executed binaries receive **only** `PATH`, `HOME` (if set), and the three `LOCKAI_*` dispatch variables (`LOCKAI_EVENT`, `LOCKAI_PLUGIN_ID`, plus `LOCKAI_TOOL` or `LOCKAI_REQUEST_KIND`).
   - Host daemon secrets (`LOCKAI_API_TOKEN`, vault tokens, cloud credentials) are **never** inherited by `exec` plugins.
   - Output is hard-bounded: **4 MiB** max stdout, **64 KiB** max stderr, and strict per-plugin context timeouts (`timeout_ms`, default 15s).
3. **Redacted `AuthToken` & `0600` persistence** (`RedactedClone()` in `pkg/requests/types.go`, `pkg/control/orchestrator.go`):
   - All `GET /api/plugins`, `GET /api/plugins/{id}`, and Web UI responses replace non-empty `auth_token` fields with `"[REDACTED]"`.
   - Registered plugins are atomically persisted to `<state-dir>/plugins.json` with strict `0600` permissions so credentials survive daemon restarts without becoming world-readable.
4. **Non-redirecting, bounded HTTP client** (`newPluginHTTPClient` in `pkg/requests/plugin.go`):
   - Outbound calls to `http` and `unix` plugins configure `CheckRedirect` to return `http.ErrUseLastResponse`, preventing `Authorization: Bearer <auth_token>` from ever being leaked across HTTP 3xx redirects.
   - Responses are capped at **4 MiB** (`io.LimitReader`) with explicit dial, TLS handshake, and response-header timeouts.
5. **Authenticated, CSRF-hardened Control Plane** (`pkg/control/server.go`):
   - `POST /api/plugins` enforces `Host` header allowlisting (anti-DNS-rebinding), rejects `Sec-Fetch-Site: cross-site`, blocks cross-origin `Origin` headers and non-JSON simple form content types, and verifies `Authorization: Bearer $LOCKAI_API_TOKEN` in constant time whenever `LOCKAI_API_TOKEN` is configured.
