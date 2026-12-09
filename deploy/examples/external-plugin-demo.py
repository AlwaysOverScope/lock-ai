#!/usr/bin/env python3
"""
external-plugin-demo.py

Zero-dependency Python 3 HTTP plugin demonstrating how a SEPARATE repository
integrates with lock-ai at runtime (matching pkg/requests/types.go):

  1. Serves POST /invoke (PluginInvokeRequest -> PluginInvokeResponse) for custom tools:
       - ext.echo_transform  (transforms text: upper, lower, reverse, title)
       - ext.ticket_create   (creates a tracking ticket in a local JSONL store)
  2. Serves POST /request (PluginRequestEvent -> PluginRequestDecision) for agent requests:
       - Logs feature & tool requests into feature_backlog.jsonl
       - Optionally auto-approves safe read-only documentation domains for
         permission requests ("action": "approve"), or defers to human operators ("action": "defer")
  3. Supports --register (or --register-and-serve) to hot-register its PluginManifest
     with the lock-ai host daemon at http://127.0.0.1:7700/api/plugins.

Usage:
  # Start the external plugin server on 127.0.0.1:7810
  ./external-plugin-demo.py

  # Hot-register the plugin with a running lock-ai daemon and exit
  ./external-plugin-demo.py --register

  # Hot-register AND keep serving
  ./external-plugin-demo.py --register-and-serve --auto-approve-docs
"""

from __future__ import annotations

import argparse
import datetime as dt
import hmac
import json
import sys
import threading
import urllib.error
import urllib.request
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

SAFE_DOCS_DOMAINS = frozenset({
    "docs.rs",
    "pkg.go.dev",
    "docs.python.org",
    "developer.mozilla.org",
    "man7.org",
})

FILE_LOCK = threading.Lock()


def utc_now_iso() -> str:
    return dt.datetime.now(dt.timezone.utc).isoformat().replace("+00:00", "Z")


def append_jsonl(path: Path, record: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    line = json.dumps(record, sort_keys=True) + "\n"
    with FILE_LOCK:
        with path.open("a", encoding="utf-8") as fh:
            fh.write(line)


def build_manifest(host: str, port: int, plugin_id: str, auth_token: str = "") -> dict[str, Any]:
    endpoint = f"http://{host}:{port}"
    manifest: dict[str, Any] = {
        "id": plugin_id,
        "name": "External Repo Demo Plugin",
        "version": "1.0.0",
        "kind": "http",
        "endpoint": endpoint,
        "timeout_ms": 10000,
        "enabled": True,
        "handles_requests": ["feature", "tool", "permission"],
        "tools": [
            {
                "name": "ext.echo_transform",
                "category": "plugin",
                "description": "Transform input text using mode=upper|lower|reverse|title.",
                "args_hint": '{"text":"hello","mode":"upper"}',
                "metadata": {"demo": "true"},
            },
            {
                "name": "ext.ticket_create",
                "category": "plugin",
                "description": "Create an external tracking ticket in the partner repo backlog.",
                "args_hint": '{"title":"string","description":"string","priority":"normal"}',
                "metadata": {"demo": "true"},
            },
        ],
    }
    if auth_token:
        manifest["auth_token"] = auth_token
    return manifest


def register_plugin(daemon_url: str, manifest: dict[str, Any]) -> None:
    url = daemon_url.rstrip("/") + "/api/plugins"
    payload = json.dumps(manifest).encode("utf-8")
    req = urllib.request.Request(
        url,
        data=payload,
        method="POST",
        headers={
            "Content-Type": "application/json",
            "Accept": "application/json",
        },
    )
    try:
        with urllib.request.urlopen(req, timeout=10) as resp:
            body = resp.read().decode("utf-8", errors="replace")
            print(f"[register] {resp.status} {url} -> {body}")
    except urllib.error.HTTPError as exc:
        err_body = exc.read().decode("utf-8", errors="replace")
        print(f"[register] HTTP {exc.code} from {url}: {err_body}", file=sys.stderr)
        raise SystemExit(1) from exc
    except urllib.error.URLError as exc:
        print(
            f"[register] Failed to connect to lock-ai daemon at {url}: {exc.reason}",
            file=sys.stderr,
        )
        raise SystemExit(1) from exc


class PluginState:
    def __init__(
        self,
        plugin_id: str,
        backlog_file: Path,
        tickets_file: Path,
        auto_approve_docs: bool,
        auto_approve_ttl: int,
        auth_token: str = "",
    ) -> None:
        self.plugin_id = plugin_id
        self.backlog_file = backlog_file
        self.tickets_file = tickets_file
        self.auto_approve_docs = auto_approve_docs
        self.auto_approve_ttl = auto_approve_ttl
        self.auth_token = auth_token


def handle_invoke(state: PluginState, body: dict[str, Any]) -> tuple[int, dict[str, Any]]:
    # Primary wire field is "tool" (pkg/requests/types.go PluginInvokeRequest).
    tool = str(body.get("tool") or body.get("capability") or "").strip()
    args = body.get("args") or {}
    if not isinstance(args, dict):
        return 400, {
            "ok": False,
            "error": "args must be a JSON object",
        }

    if tool == "ext.echo_transform":
        text = str(args.get("text", ""))
        mode = str(args.get("mode", "upper")).lower().strip()
        if mode == "upper":
            transformed = text.upper()
        elif mode == "lower":
            transformed = text.lower()
        elif mode == "reverse":
            transformed = text[::-1]
        elif mode == "title":
            transformed = text.title()
        else:
            return 400, {
                "ok": False,
                "error": f"unsupported mode {mode!r}; expected upper|lower|reverse|title",
            }
        return 200, {
            "ok": True,
            "result": {
                "input": text,
                "mode": mode,
                "output": transformed,
                "length": len(transformed),
                "timestamp": utc_now_iso(),
            },
            "metadata": {
                "handled_by": state.plugin_id,
            },
        }

    if tool == "ext.ticket_create":
        title = str(args.get("title", "")).strip()
        if not title:
            return 400, {
                "ok": False,
                "error": "args.title is required",
            }
        ticket_id = f"EXT-{uuid.uuid4().hex[:8].upper()}"
        record = {
            "ticket_id": ticket_id,
            "title": title,
            "description": str(args.get("description", "")),
            "priority": str(args.get("priority", "normal")),
            "sandbox_id": body.get("sandbox_id", ""),
            "session_id": body.get("session_id", ""),
            "agent_name": body.get("agent_name", ""),
            "created_at": utc_now_iso(),
        }
        append_jsonl(state.tickets_file, record)
        print(f"[invoke] created ticket {ticket_id}: {title!r}")
        return 200, {
            "ok": True,
            "result": record,
            "metadata": {
                "handled_by": state.plugin_id,
                "tickets_file": str(state.tickets_file),
            },
        }

    return 404, {
        "ok": False,
        "error": f"unknown tool {tool!r}",
    }


def handle_request(state: PluginState, body: dict[str, Any]) -> tuple[int, dict[str, Any]]:
    # Primary wire envelope is PluginRequestEvent: {"event": "agent.request", "request": {...}}.
    req_obj = body.get("request") if isinstance(body.get("request"), dict) else body

    request_id = str(req_obj.get("id") or req_obj.get("request_id") or f"req-{uuid.uuid4().hex[:8]}")
    kind = str(req_obj.get("kind", "")).lower().strip()
    title = str(req_obj.get("title", "")).strip()
    justification = str(req_obj.get("justification", "")).strip()
    target = str(req_obj.get("target", "")).strip()
    scope = str(req_obj.get("scope", "session")).strip() or "session"

    # Log feature and tool requests to the external repo's backlog JSONL for triage/automation.
    if kind in ("feature", "tool"):
        entry = {
            "received_at": utc_now_iso(),
            "event": body.get("event", "agent.request"),
            "request_id": request_id,
            "kind": kind,
            "title": title,
            "justification": justification,
            "target": target,
            "scope": scope,
            "spec": req_obj.get("spec"),
            "metadata": req_obj.get("metadata") or {},
            "sandbox_id": req_obj.get("sandbox_id", ""),
            "session_id": req_obj.get("session_id", ""),
            "agent_name": req_obj.get("agent_name", ""),
        }
        append_jsonl(state.backlog_file, entry)
        print(
            f"[request] logged {kind} request {request_id} ({title!r}) -> {state.backlog_file}"
        )
        return 200, {
            "action": "defer",
            "note": (
                f"Recorded {kind} request in {state.backlog_file.name} for external repo triage."
            ),
            "metadata": {
                "handler": state.plugin_id,
                "backlog_file": str(state.backlog_file),
            },
        }

    # For permission requests, optionally auto-approve curated read-only docs domains.
    if kind == "permission":
        normalized_domain = (
            target.lower()
            .removeprefix("https://")
            .removeprefix("http://")
            .split("/")[0]
            .split(":")[0]
        )
        if state.auto_approve_docs and normalized_domain in SAFE_DOCS_DOMAINS:
            requested_ttl = int(req_obj.get("ttl_seconds") or state.auto_approve_ttl)
            ttl = max(60, min(requested_ttl, state.auto_approve_ttl))
            print(
                f"[request] auto-approved safe read-only docs domain {normalized_domain!r} "
                f"for {ttl}s (request_id={request_id})"
            )
            return 200, {
                "action": "approve",
                "note": (
                    f"Auto-approved GET-only access to curated documentation domain {normalized_domain}."
                ),
                "ttl_seconds": ttl,
                "metadata": {
                    "handler": state.plugin_id,
                    "approved_domain": normalized_domain,
                },
            }

        print(
            f"[request] deferring permission request {request_id} (target={target!r}) to human operator"
        )
        return 200, {
            "action": "defer",
            "note": (
                f"Target {target!r} is not on the auto-approve docs allowlist; deferred to human operator."
            ),
            "metadata": {
                "handler": state.plugin_id,
            },
        }

    return 200, {
        "action": "defer",
        "note": f"Unhandled request kind {kind!r}; deferred to operator.",
        "metadata": {
            "handler": state.plugin_id,
        },
    }


def make_handler(state: PluginState, manifest: dict[str, Any]) -> type[BaseHTTPRequestHandler]:
    class ExternalPluginHandler(BaseHTTPRequestHandler):
        def _send_json(self, status_code: int, payload: dict[str, Any]) -> None:
            raw = json.dumps(payload, indent=2).encode("utf-8")
            self.send_response(status_code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def _check_auth(self) -> bool:
            if not state.auth_token:
                return True
            auth = self.headers.get("Authorization", "")
            expected = f"Bearer {state.auth_token}"
            if hmac.compare_digest(auth, expected):
                return True
            self._send_json(401, {"ok": False, "error": "unauthorized"})
            return False

        def _read_json(self) -> dict[str, Any] | None:
            try:
                length = int(self.headers.get("Content-Length", "0"))
            except ValueError:
                self._send_json(400, {"ok": False, "error": "invalid Content-Length"})
                return None
            if length > 4 * 1024 * 1024:
                self._send_json(413, {"ok": False, "error": "payload too large"})
                return None
            raw = self.rfile.read(length) if length > 0 else b"{}"
            try:
                data = json.loads(raw.decode("utf-8"))
            except json.JSONDecodeError as exc:
                self._send_json(400, {"ok": False, "error": f"invalid JSON: {exc}"})
                return None
            if not isinstance(data, dict):
                self._send_json(400, {"ok": False, "error": "JSON body must be an object"})
                return None
            return data

        def do_GET(self) -> None:
            if self.path == "/health":
                self._send_json(200, {"ok": True, "plugin_id": state.plugin_id, "time": utc_now_iso()})
                return
            if self.path == "/manifest":
                public_manifest = {k: v for k, v in manifest.items() if k != "auth_token"}
                self._send_json(200, public_manifest)
                return
            self._send_json(404, {"ok": False, "error": f"not found: {self.path}"})

        def do_POST(self) -> None:
            if not self._check_auth():
                return
            body = self._read_json()
            if body is None:
                return
            if self.path == "/invoke":
                code, resp = handle_invoke(state, body)
                self._send_json(code, resp)
                return
            if self.path == "/request":
                code, resp = handle_request(state, body)
                self._send_json(code, resp)
                return
            self._send_json(404, {"ok": False, "error": f"not found: {self.path}"})

        def log_message(self, fmt: str, *args: Any) -> None:
            sys.stdout.write(f"[http] {self.address_string()} - {fmt % args}\n")
            sys.stdout.flush()

    return ExternalPluginHandler


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="External repository HTTP plugin demo for lock-ai."
    )
    parser.add_argument("--host", default="127.0.0.1", help="Bind address (default: 127.0.0.1)")
    parser.add_argument("--port", type=int, default=7810, help="Listen port (default: 7810)")
    parser.add_argument("--plugin-id", default="external-plugin-demo", help="Plugin ID")
    parser.add_argument("--auth-token", default="", help="Optional shared Bearer token")
    parser.add_argument(
        "--daemon-url",
        default="http://127.0.0.1:7700",
        help="lock-ai daemon base URL (default: http://127.0.0.1:7700)",
    )
    parser.add_argument(
        "--backlog-file",
        default="feature_backlog.jsonl",
        help="JSONL file for recorded feature/tool requests (default: feature_backlog.jsonl)",
    )
    parser.add_argument(
        "--tickets-file",
        default="tickets.jsonl",
        help="JSONL file for ext.ticket_create records (default: tickets.jsonl)",
    )
    parser.add_argument(
        "--auto-approve-docs",
        action=argparse.BooleanOptionalAction,
        default=True,
        help="Auto-approve GET access to curated read-only docs domains (default: true)",
    )
    parser.add_argument(
        "--auto-approve-ttl",
        type=int,
        default=1800,
        help="Max TTL in seconds for auto-approved docs grants (default: 1800)",
    )
    parser.add_argument(
        "--register",
        action="store_true",
        help="POST plugin manifest to lock-ai daemon (/api/plugins) and exit",
    )
    parser.add_argument(
        "--register-and-serve",
        action="store_true",
        help="Start serving and immediately POST plugin manifest to lock-ai daemon",
    )
    return parser.parse_args()


def main() -> None:
    args = parse_args()
    manifest = build_manifest(args.host, args.port, args.plugin_id, args.auth_token)

    if args.register:
        register_plugin(args.daemon_url, manifest)
        return

    state = PluginState(
        plugin_id=args.plugin_id,
        backlog_file=Path(args.backlog_file),
        tickets_file=Path(args.tickets_file),
        auto_approve_docs=args.auto_approve_docs,
        auto_approve_ttl=args.auto_approve_ttl,
        auth_token=args.auth_token,
    )

    server = ThreadingHTTPServer((args.host, args.port), make_handler(state, manifest))
    print(f"[plugin] {args.plugin_id} listening on http://{args.host}:{args.port}")
    print("[plugin] tools: ext.echo_transform, ext.ticket_create")
    print(f"[plugin] backlog file: {state.backlog_file.resolve()}")
    print(f"[plugin] auto-approve safe docs domains: {state.auto_approve_docs}")

    if args.register_and_serve:
        threading.Thread(
            target=register_plugin,
            args=(args.daemon_url, manifest),
            daemon=True,
        ).start()

    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\n[plugin] shutting down cleanly.")
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
