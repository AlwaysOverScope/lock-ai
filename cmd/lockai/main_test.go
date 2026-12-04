package main

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/lock-ai/lock-ai/pkg/policy"
)

func TestRunDownManifestAndSandboxID(t *testing.T) {
	var deleted []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodDelete && strings.HasPrefix(r.URL.Path, "/api/sandboxes/") {
			id := strings.TrimPrefix(r.URL.Path, "/api/sandboxes/")
			deleted = append(deleted, id)
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"ok":true}`))
			return
		}
		http.Error(w, "unexpected route", http.StatusNotFound)
	}))
	defer srv.Close()

	tmp := t.TempDir()

	yamlPath := filepath.Join(tmp, "team.yaml")
	if err := os.WriteFile(yamlPath, []byte("sandbox:\n  name: yaml-team\n  driver: auto\n"), 0o644); err != nil {
		t.Fatalf("write yaml: %v", err)
	}
	jsonPath := filepath.Join(tmp, "team.json")
	if err := os.WriteFile(jsonPath, []byte(`{"sandbox":{"name":"json-team","driver":"auto"}}`), 0o644); err != nil {
		t.Fatalf("write json: %v", err)
	}

	ctx := context.Background()

	if err := runDown(ctx, []string{"--addr", srv.URL, yamlPath}); err != nil {
		t.Fatalf("runDown yaml: %v", err)
	}
	if err := runDown(ctx, []string{"--addr", srv.URL, jsonPath}); err != nil {
		t.Fatalf("runDown json: %v", err)
	}
	if err := runDown(ctx, []string{"--addr", srv.URL, "direct-sb-42"}); err != nil {
		t.Fatalf("runDown sandbox-id: %v", err)
	}

	want := []string{"yaml-team", "json-team", "direct-sb-42"}
	if len(deleted) != len(want) {
		t.Fatalf("deleted = %v, want %v", deleted, want)
	}
	for i := range want {
		if deleted[i] != want[i] {
			t.Fatalf("deleted[%d] = %q, want %q", i, deleted[i], want[i])
		}
	}
}

func TestCollectDoctorReport(t *testing.T) {
	r := collectDoctorReport(context.Background())
	for _, drv := range []string{"bwrap", "firecracker", "qemu"} {
		if _, ok := r.Drivers[drv]; !ok {
			t.Fatalf("missing driver %q in doctor report", drv)
		}
	}
	for _, dev := range []string{"/dev/kvm", "/dev/vsock"} {
		if _, ok := r.Devices[dev]; !ok {
			t.Fatalf("missing device %q in doctor report", dev)
		}
	}
	for _, bin := range []string{"lockctl", "git"} {
		if _, ok := r.Binaries[bin]; !ok {
			t.Fatalf("missing binary %q in doctor report", bin)
		}
	}
}

func TestRunMetricsPrometheusAndJSON(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/metrics" {
			http.NotFound(w, r)
			return
		}
		if r.URL.Query().Get("format") == "json" {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"uptime_seconds":12.5,"sandboxes_active":2,"sessions_running":3,"sessions_total":4}`))
			return
		}
		w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
		_, _ = w.Write([]byte("# TYPE lockai_sandboxes_active gauge\nlockai_sandboxes_active 2\n"))
	}))
	defer srv.Close()

	ctx := context.Background()
	if err := runMetrics(ctx, []string{"--addr", srv.URL}); err != nil {
		t.Fatalf("runMetrics prometheus: %v", err)
	}
	if err := runMetrics(ctx, []string{"--addr", srv.URL, "--json"}); err != nil {
		t.Fatalf("runMetrics json: %v", err)
	}
}

func TestFormatWatchEventAndRequestAlert(t *testing.T) {
	ts := time.Date(2026, 11, 29, 9, 24, 14, 0, time.UTC)

	allowLine := formatWatchEvent(policy.AuditEvent{
		Timestamp: ts,
		SandboxID: "demo-sb",
		Actor:     "coder",
		Action:    "session.spawn",
		Target:    "coder",
		Decision:  policy.AuditDecisionAllow,
	})
	if !strings.Contains(allowLine, "2026-11-29T09:24:14Z") || !strings.Contains(allowLine, "[ALLOW") || !strings.Contains(allowLine, "sandbox=demo-sb") {
		t.Fatalf("unexpected allow watch format:\n%s", allowLine)
	}
	if strings.Contains(allowLine, "REQUEST ALERT") {
		t.Fatalf("non-request event should not include REQUEST ALERT:\n%s", allowLine)
	}

	reqLine := formatWatchEvent(policy.AuditEvent{
		Timestamp: ts,
		SandboxID: "demo-sb",
		SessionID: "sess-1",
		Actor:     "coder",
		Action:    "request.submit.permission",
		Target:    "crates.io",
		Decision:  policy.AuditDecisionRequest,
		Reason:    "Allow crates.io",
		Metadata: map[string]string{
			"request_id": "req-abc123",
		},
	})
	for _, want := range []string{
		"REQUEST ALERT",
		`target="crates.io"`,
		`reason="Allow crates.io"`,
		"lockai requests approve demo-sb req-abc123",
	} {
		if !strings.Contains(reqLine, want) {
			t.Fatalf("request watch format missing %q:\n%s", want, reqLine)
		}
	}
}

func TestRunWatchSSE(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/audit/stream" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "text/event-stream")
		fmt.Fprint(w, "event: init\ndata: {\"events\":[{\"sandbox_id\":\"sb-1\",\"action\":\"sandbox.create\",\"decision\":\"allow\"},{\"sandbox_id\":\"sb-2\",\"action\":\"request.submit.permission\",\"target\":\"api.github.com\",\"decision\":\"request\",\"reason\":\"need api\",\"metadata\":{\"request_id\":\"req-1\"}}]}\n\n")
	}))
	defer srv.Close()

	if err := runWatch(context.Background(), []string{"--addr", srv.URL, "--sandbox", "sb-2"}); err != nil {
		t.Fatalf("runWatch: %v", err)
	}
}
