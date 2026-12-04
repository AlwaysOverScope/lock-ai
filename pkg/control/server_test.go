package control

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/lock-ai/lock-ai/pkg/policy"
	"github.com/lock-ai/lock-ai/pkg/protocol"
	"github.com/lock-ai/lock-ai/pkg/requests"
	"github.com/lock-ai/lock-ai/pkg/runtime"
	"github.com/lock-ai/lock-ai/pkg/session"
)

func TestControlPlaneEndToEnd(t *testing.T) {
	bw := runtime.NewBwrapDriver()
	if ok, reason := bw.Available(); !ok {
		t.Skipf("bwrap driver unavailable in this environment: %s", reason)
	}

	tmpDir := t.TempDir()
	stateDir := filepath.Join(tmpDir, "state")
	seedDir := filepath.Join(tmpDir, "seed")
	if err := os.MkdirAll(seedDir, 0o755); err != nil {
		t.Fatalf("mkdir seed: %v", err)
	}
	if err := os.WriteFile(filepath.Join(seedDir, "seed.txt"), []byte("clean-seed-v1\n"), 0o644); err != nil {
		t.Fatalf("write seed.txt: %v", err)
	}

	orch, err := NewOrchestrator(DaemonConfig{
		StateDir:      stateDir,
		DefaultDriver: runtime.DriverBwrap,
		EnableProxy:   true,
	})
	if err != nil {
		t.Fatalf("NewOrchestrator: %v", err)
	}
	defer func() {
		if closeErr := orch.Close(); closeErr != nil {
			t.Errorf("orch.Close: %v", closeErr)
		}
	}()

	srv := NewServer(orch)
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	client := NewClient(ts.URL)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	// 1. Embedded Web UI served at GET /
	resp, err := http.Get(ts.URL + "/")
	if err != nil {
		t.Fatalf("GET /: %v", err)
	}
	uiBody, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET / status = %d, want 200", resp.StatusCode)
	}
	if !strings.Contains(resp.Header.Get("Content-Type"), "text/html") {
		t.Fatalf("GET / content-type = %q, want text/html", resp.Header.Get("Content-Type"))
	}
	if !strings.Contains(string(uiBody), "Lock-AI Control Console") {
		t.Fatalf("GET / body missing console title")
	}

	// 2. Health endpoint
	health, err := client.Health(ctx)
	if err != nil {
		t.Fatalf("Health: %v", err)
	}
	if !health.OK {
		t.Fatalf("expected health.OK = true")
	}
	if !health.Drivers["bwrap"].Available {
		t.Fatalf("expected bwrap driver available in health response: %+v", health.Drivers)
	}

	// 3. Create live bwrap sandbox with seed directory
	sbView, err := client.CreateSandbox(ctx, CreateSandboxRequest{
		Name:    "e2e-box",
		Driver:  runtime.DriverBwrap,
		SeedDir: seedDir,
	})
	if err != nil {
		t.Fatalf("CreateSandbox: %v", err)
	}
	sbID := sbView.ID
	if sbView.Driver != runtime.DriverBwrap {
		t.Fatalf("sandbox driver = %q, want bwrap", sbView.Driver)
	}

	list, err := client.ListSandboxes(ctx)
	if err != nil || len(list) != 1 || list[0].ID != sbID {
		t.Fatalf("ListSandboxes = (%+v, %v), want 1 sandbox %q", list, err, sbID)
	}

	// 4. Spawn TWO concurrent sessions (agent-a and agent-b) sharing the SAME sandbox
	sessA, err := client.SpawnSession(ctx, sbID, SpawnSessionRequest{
		Name: "agent-a",
		Role: "coder",
		Cmd:  []string{"/bin/sh"},
		Cols: 100,
		Rows: 30,
	})
	if err != nil {
		t.Fatalf("SpawnSession agent-a: %v", err)
	}
	sessB, err := client.SpawnSession(ctx, sbID, SpawnSessionRequest{
		Name: "agent-b",
		Role: "reviewer",
		Cmd:  []string{"/bin/sh"},
		Cols: 100,
		Rows: 30,
	})
	if err != nil {
		t.Fatalf("SpawnSession agent-b: %v", err)
	}

	sessions, err := client.ListSessions(ctx, sbID)
	if err != nil || len(sessions) != 2 {
		t.Fatalf("ListSessions = (%d, %v), want 2", len(sessions), err)
	}

	if err := client.ResizeSession(ctx, sbID, sessA.ID, 120, 36); err != nil {
		t.Fatalf("ResizeSession: %v", err)
	}

	// 5. Subscribe to BOTH SSE streams concurrently and exchange interactive input/output
	var (
		muA, muB   sync.Mutex
		bufA, bufB bytes.Buffer
		gotA       = make(chan struct{}, 1)
		gotB       = make(chan struct{}, 1)
	)

	streamCtxA, cancelStreamA := context.WithCancel(ctx)
	defer cancelStreamA()
	streamErrA := make(chan error, 1)
	go func() {
		streamErrA <- client.StreamSession(streamCtxA, sbID, sessA.ID, func(chunk []byte) {
			muA.Lock()
			bufA.Write(chunk)
			matched := strings.Contains(bufA.String(), "AGENT_A_READY_OK")
			muA.Unlock()
			if matched {
				select {
				case gotA <- struct{}{}:
				default:
				}
			}
		})
	}()

	streamCtxB, cancelStreamB := context.WithCancel(ctx)
	defer cancelStreamB()
	streamErrB := make(chan error, 1)
	go func() {
		streamErrB <- client.StreamSession(streamCtxB, sbID, sessB.ID, func(chunk []byte) {
			muB.Lock()
			bufB.Write(chunk)
			matched := strings.Contains(bufB.String(), "SHARED_FROM_A_42")
			muB.Unlock()
			if matched {
				select {
				case gotB <- struct{}{}:
				default:
				}
			}
		})
	}()

	// Give SSE connections a brief moment to attach before sending shell commands.
	time.Sleep(100 * time.Millisecond)

	// agent-a writes a file into shared /workspace and prints a marker.
	if err := client.SendInput(ctx, sbID, "agent-a", []byte("echo SHARED_FROM_A_42 > /workspace/collab.txt && echo AGENT_A_READY_OK\n")); err != nil {
		t.Fatalf("SendInput agent-a: %v", err)
	}

	select {
	case <-gotA:
	case <-time.After(8 * time.Second):
		muA.Lock()
		out := bufA.String()
		muA.Unlock()
		t.Fatalf("timed out waiting for agent-a SSE output; got %q", out)
	}

	// agent-b reads the shared file written by agent-a inside the SAME sandbox.
	if err := client.SendInput(ctx, sbID, "agent-b", []byte("cat /workspace/collab.txt\n")); err != nil {
		t.Fatalf("SendInput agent-b: %v", err)
	}

	select {
	case <-gotB:
	case <-time.After(8 * time.Second):
		muB.Lock()
		out := bufB.String()
		muB.Unlock()
		t.Fatalf("timed out waiting for agent-b SSE output; got %q", out)
	}

	cancelStreamA()
	cancelStreamB()
	<-streamErrA
	<-streamErrB

	// 6. Live on-the-fly Policy Grant & Revoke + Static Prover verification
	sb, ok := orch.GetSandbox(sbID)
	if !ok {
		t.Fatalf("GetSandbox(%q) failed", sbID)
	}
	if dec := sb.Policy.CheckDomain(sbID, sessA.ID, "coder", "docs.rs", "GET"); dec.Allowed {
		t.Fatalf("expected docs.rs denied by default least-privilege policy")
	}

	grant, err := client.AddGrant(ctx, sbID, AddGrantRequest{
		Kind:       policy.GrantKindDomain,
		Target:     "docs.rs",
		Methods:    []string{"GET"},
		TTLSeconds: 600,
		Reason:     "lookup rust docs",
	})
	if err != nil {
		t.Fatalf("AddGrant: %v", err)
	}
	if grant.ID == "" {
		t.Fatalf("expected non-empty grant ID")
	}

	polView, err := client.GetPolicy(ctx, sbID)
	if err != nil {
		t.Fatalf("GetPolicy: %v", err)
	}
	if len(polView.Grants) != 1 || polView.Grants[0].ID != grant.ID {
		t.Fatalf("expected 1 active grant %q, got %+v", grant.ID, polView.Grants)
	}
	if dec := sb.Policy.CheckDomain(sbID, sessA.ID, "coder", "docs.rs", "GET"); !dec.Allowed {
		t.Fatalf("expected docs.rs allowed after live grant, got: %+v", dec)
	}

	if err := client.RevokeGrant(ctx, sbID, grant.ID); err != nil {
		t.Fatalf("RevokeGrant: %v", err)
	}
	if dec := sb.Policy.CheckDomain(sbID, sessA.ID, "coder", "docs.rs", "GET"); dec.Allowed {
		t.Fatalf("expected docs.rs denied immediately after RevokeGrant")
	}

	// Verify static prover blocks critical policy update (DirectInternet=true) with 409 Conflict + ProofReport.
	badPol := polView.Policy.Clone()
	badPol.Network.DirectInternet = true
	_, err = client.UpdatePolicy(ctx, sbID, UpdatePolicyRequest{
		Policy:        &badPol,
		Actor:         "test",
		ForceCritical: false,
	})
	var apiErr *APIError
	if !errors.As(err, &apiErr) || apiErr.StatusCode != http.StatusConflict || apiErr.Report == nil || !apiErr.Report.HasCritical() {
		t.Fatalf("expected 409 Conflict with critical ProofReport, got err=%v", err)
	}

	// Verify safe policy update succeeds and bumps version.
	goodPol := polView.Policy.Clone()
	goodPol.Network.AllowDomains = append(goodPol.Network.AllowDomains, policy.DomainRule{
		Domain:  "pkg.go.dev",
		Methods: []string{"GET"},
	})
	updResp, err := client.UpdatePolicy(ctx, sbID, UpdatePolicyRequest{
		Policy: &goodPol,
		Actor:  "test",
	})
	if err != nil {
		t.Fatalf("safe UpdatePolicy failed: %v", err)
	}
	if updResp.Version <= polView.Version {
		t.Fatalf("expected policy version bump, got %d <= %d", updResp.Version, polView.Version)
	}

	// 7. Agent Request approval applies live grant
	ar, err := sb.Requests.Submit(ctx, sbID, sessA.ID, "agent-a", protocol.AgentRequestPayload{
		Kind:          protocol.RequestKindPermission,
		Title:         "Allow crates.io",
		Justification: "fetch crate metadata",
		Target:        "crates.io",
		Scope:         "sandbox",
		TTLSeconds:    300,
	})
	if err != nil {
		t.Fatalf("Submit agent request: %v", err)
	}
	reqs, err := client.ListRequests(ctx, sbID, requests.StatusPending)
	if err != nil || len(reqs) != 1 || reqs[0].ID != ar.ID {
		t.Fatalf("ListRequests(pending) = (%+v, %v), want %q", reqs, err, ar.ID)
	}
	approved, err := client.ApproveRequest(ctx, sbID, ar.ID, RequestDecisionRequest{
		Actor: "operator",
		Note:  "approved in e2e test",
	})
	if err != nil || approved.Status != requests.StatusApproved {
		t.Fatalf("ApproveRequest = (%+v, %v), want approved", approved, err)
	}
	if dec := sb.Policy.CheckDomain(sbID, sessA.ID, "coder", "crates.io", "GET"); !dec.Allowed {
		t.Fatalf("expected crates.io allowed after approving permission request")
	}

	// 8. Plugin hot-registration & removal
	plug, err := client.RegisterPlugin(ctx, requests.PluginManifest{
		ID:              "ext-tracker",
		Name:            "External Issue Tracker",
		Kind:            requests.PluginKindHTTP,
		Endpoint:        "http://127.0.0.1:19999",
		HandlesRequests: []protocol.AgentRequestKind{protocol.RequestKindFeature},
		Tools: []requests.PluginToolDef{
			{Name: "plugin.issue_create", Description: "Create issue"},
		},
		Enabled: true,
	})
	if err != nil || plug.ID != "ext-tracker" {
		t.Fatalf("RegisterPlugin = (%+v, %v)", plug, err)
	}
	plugs, err := client.ListPlugins(ctx)
	if err != nil || len(plugs) != 1 || plugs[0].ID != "ext-tracker" {
		t.Fatalf("ListPlugins = (%+v, %v)", plugs, err)
	}
	if err := client.UnregisterPlugin(ctx, "ext-tracker"); err != nil {
		t.Fatalf("UnregisterPlugin: %v", err)
	}
	plugs, err = client.ListPlugins(ctx)
	if err != nil || len(plugs) != 0 {
		t.Fatalf("ListPlugins after unregister = (%+v, %v), want empty", plugs, err)
	}

	// 9. Internal agent bus & audit log
	if _, err := client.PublishBus(ctx, sbID, "review", "operator", "chat", "please review collab.txt", nil); err != nil {
		t.Fatalf("PublishBus: %v", err)
	}
	busResp, err := client.BusMessages(ctx, sbID, "review", 0, 50)
	if err != nil || len(busResp.Messages) != 1 || busResp.Messages[0].Body != "please review collab.txt" {
		t.Fatalf("BusMessages = (%+v, %v)", busResp, err)
	}
	auditEvents, err := client.AuditRecent(ctx, 100)
	if err != nil || len(auditEvents) == 0 {
		t.Fatalf("AuditRecent = (%d, %v), want >0 events", len(auditEvents), err)
	}

	// 10. Checkpoint -> mutate -> Restore -> Reset
	ckptName, err := client.CheckpointSandbox(ctx, sbID, "after-collab")
	if err != nil || ckptName != "after-collab" {
		t.Fatalf("CheckpointSandbox = (%q, %v)", ckptName, err)
	}

	// Mutate workspace directly on host path and verify Restore brings back collab.txt.
	collabHostPath := filepath.Join(sbView.WorkspaceDir, "collab.txt")
	if err := os.Remove(collabHostPath); err != nil {
		t.Fatalf("remove collab.txt: %v", err)
	}
	if err := client.RestoreSandbox(ctx, sbID, "after-collab"); err != nil {
		t.Fatalf("RestoreSandbox: %v", err)
	}
	restoredBytes, err := os.ReadFile(collabHostPath)
	if err != nil || !strings.Contains(string(restoredBytes), "SHARED_FROM_A_42") {
		t.Fatalf("collab.txt after restore = (%q, %v)", string(restoredBytes), err)
	}

	// Reset stops active sessions and restores clean seed (collab.txt gone, seed.txt intact).
	if err := client.ResetSandbox(ctx, sbID); err != nil {
		t.Fatalf("ResetSandbox: %v", err)
	}
	if _, err := os.Stat(collabHostPath); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expected collab.txt removed after ResetSandbox, err=%v", err)
	}
	seedAfterReset, err := os.ReadFile(filepath.Join(sbView.WorkspaceDir, "seed.txt"))
	if err != nil || strings.TrimSpace(string(seedAfterReset)) != "clean-seed-v1" {
		t.Fatalf("seed.txt after reset = (%q, %v)", string(seedAfterReset), err)
	}

	// Verify seedDir on host was never modified.
	if _, err := os.Stat(filepath.Join(seedDir, "collab.txt")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("host seedDir was unexpectedly modified")
	}

	// 11. Destroy sandbox cleanly
	if err := client.DestroySandbox(ctx, sbID); err != nil {
		t.Fatalf("DestroySandbox: %v", err)
	}
	listAfter, err := client.ListSandboxes(ctx)
	if err != nil || len(listAfter) != 0 {
		t.Fatalf("ListSandboxes after destroy = (%+v, %v), want 0", listAfter, err)
	}
}

func TestSessionStreamExitAndAuditSSE(t *testing.T) {
	bw := runtime.NewBwrapDriver()
	if ok, reason := bw.Available(); !ok {
		t.Skipf("bwrap driver unavailable: %s", reason)
	}

	orch, err := NewOrchestrator(DaemonConfig{
		StateDir:      filepath.Join(t.TempDir(), "state"),
		DefaultDriver: runtime.DriverBwrap,
	})
	if err != nil {
		t.Fatalf("NewOrchestrator: %v", err)
	}
	defer orch.Close()

	ts := httptest.NewServer(NewServer(orch).Handler())
	defer ts.Close()

	client := NewClient(ts.URL)
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	// Start live SSE audit stream before creating sandbox.
	auditCtx, cancelAudit := context.WithCancel(ctx)
	defer cancelAudit()
	gotAudit := make(chan policy.AuditEvent, 8)
	auditErrCh := make(chan error, 1)
	go func() {
		auditErrCh <- client.StreamAudit(auditCtx, func(ev policy.AuditEvent) {
			if ev.Action == "sandbox.create" {
				select {
				case gotAudit <- ev:
				default:
				}
			}
		})
	}()
	time.Sleep(50 * time.Millisecond)

	// Create sandbox with a YAML policy string and an initial short-lived session.
	sb, err := client.CreateSandbox(ctx, CreateSandboxRequest{
		Name:      "oneshot-box",
		Driver:    runtime.DriverBwrap,
		PolicyRaw: "version: v1\nname: yaml-pol\ndefault_action: deny\n",
		Sessions: []SpawnSessionRequest{
			{
				Name: "quick",
				Role: "worker",
				Cmd:  []string{"/bin/sh", "-c", "sleep 0.1; echo ONESHOT_DONE"},
			},
		},
	})
	if err != nil {
		t.Fatalf("CreateSandbox: %v", err)
	}

	// StreamSession should receive ONESHOT_DONE and return nil cleanly on status=exited.
	var out bytes.Buffer
	if err := client.StreamSession(ctx, sb.ID, "quick", func(chunk []byte) {
		out.Write(chunk)
	}); err != nil {
		t.Fatalf("StreamSession returned unexpected error: %v", err)
	}
	if !strings.Contains(out.String(), "ONESHOT_DONE") {
		t.Fatalf("expected ONESHOT_DONE in stream output, got %q", out.String())
	}

	select {
	case ev := <-gotAudit:
		if ev.SandboxID != sb.ID {
			t.Fatalf("audit event sandbox_id = %q, want %q", ev.SandboxID, sb.ID)
		}
	case <-time.After(5 * time.Second):
		t.Fatalf("timed out waiting for live sandbox.create event on /api/audit/stream")
	}

	cancelAudit()
	<-auditErrCh
}

func TestSandboxDiffEndpoint(t *testing.T) {
	bw := runtime.NewBwrapDriver()
	if ok, reason := bw.Available(); !ok {
		t.Skipf("bwrap driver unavailable: %s", reason)
	}

	tmpDir := t.TempDir()
	seedDir := filepath.Join(tmpDir, "seed")
	if err := os.MkdirAll(seedDir, 0o755); err != nil {
		t.Fatalf("mkdir seed: %v", err)
	}
	if err := os.WriteFile(filepath.Join(seedDir, "README.md"), []byte("original-seed\n"), 0o644); err != nil {
		t.Fatalf("write README.md: %v", err)
	}
	if err := os.WriteFile(filepath.Join(seedDir, "remove-me.txt"), []byte("to-be-deleted\n"), 0o644); err != nil {
		t.Fatalf("write remove-me.txt: %v", err)
	}

	orch, err := NewOrchestrator(DaemonConfig{
		StateDir:      filepath.Join(tmpDir, "state"),
		DefaultDriver: runtime.DriverBwrap,
	})
	if err != nil {
		t.Fatalf("NewOrchestrator: %v", err)
	}
	defer orch.Close()

	ts := httptest.NewServer(NewServer(orch).Handler())
	defer ts.Close()

	client := NewClient(ts.URL)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	// Unknown sandbox should return 404.
	_, err = client.DiffSandbox(ctx, "does-not-exist")
	var apiErr *APIError
	if !errors.As(err, &apiErr) || apiErr.StatusCode != http.StatusNotFound {
		t.Fatalf("expected 404 for unknown sandbox diff, got err=%v", err)
	}

	sb, err := client.CreateSandbox(ctx, CreateSandboxRequest{
		Name:    "diff-box",
		Driver:  runtime.DriverBwrap,
		SeedDir: seedDir,
	})
	if err != nil {
		t.Fatalf("CreateSandbox: %v", err)
	}

	// Clean workspace right after creation must have 0 changes.
	initialDiff, err := client.DiffSandbox(ctx, sb.ID)
	if err != nil {
		t.Fatalf("initial DiffSandbox: %v", err)
	}
	if len(initialDiff) != 0 {
		t.Fatalf("expected 0 initial diff changes, got %+v", initialDiff)
	}

	// Spawn a session inside the sandbox that adds, modifies, and deletes files in /workspace.
	sess, err := client.SpawnSession(ctx, sb.ID, SpawnSessionRequest{
		Name: "editor",
		Role: "coder",
		Cmd: []string{
			"/bin/sh", "-c",
			"echo modified-in-sandbox > /workspace/README.md && echo brand-new > /workspace/added.txt && rm -f /workspace/remove-me.txt",
		},
	})
	if err != nil {
		t.Fatalf("SpawnSession: %v", err)
	}
	liveSess, ok := orch.GetSession(sb.ID, sess.ID)
	if !ok {
		t.Fatalf("GetSession failed")
	}
	select {
	case <-liveSess.Done():
	case <-time.After(10 * time.Second):
		t.Fatal("timed out waiting for editor session to complete")
	}

	changes, err := client.DiffSandbox(ctx, sb.ID)
	if err != nil {
		t.Fatalf("DiffSandbox after edits: %v", err)
	}
	got := make(map[string]string, len(changes))
	for _, ch := range changes {
		got[ch.Path] = ch.Status
	}
	if got["README.md"] != "modified" || got["added.txt"] != "added" || got["remove-me.txt"] != "deleted" {
		t.Fatalf("unexpected diff changes: %+v (raw: %+v)", got, changes)
	}

	// Verify host seed directory remained completely untouched.
	hostReadme, err := os.ReadFile(filepath.Join(seedDir, "README.md"))
	if err != nil || string(hostReadme) != "original-seed\n" {
		t.Fatalf("host seed README.md was mutated: %q (err=%v)", string(hostReadme), err)
	}
	if _, err := os.Stat(filepath.Join(seedDir, "added.txt")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("host seed unexpectedly contains added.txt")
	}
	if _, err := os.Stat(filepath.Join(seedDir, "remove-me.txt")); err != nil {
		t.Fatalf("host seed remove-me.txt was unexpectedly removed: %v", err)
	}
}

func TestSessionTimeoutEnforcement(t *testing.T) {
	bw := runtime.NewBwrapDriver()
	if ok, reason := bw.Available(); !ok {
		t.Skipf("bwrap driver unavailable: %s", reason)
	}

	orch, err := NewOrchestrator(DaemonConfig{
		StateDir:      filepath.Join(t.TempDir(), "state"),
		DefaultDriver: runtime.DriverBwrap,
	})
	if err != nil {
		t.Fatalf("NewOrchestrator: %v", err)
	}
	defer orch.Close()

	ts := httptest.NewServer(NewServer(orch).Handler())
	defer ts.Close()

	client := NewClient(ts.URL)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	pol := policy.DefaultPolicy()
	pol.Resources.SessionTimeoutSec = 1

	sb, err := client.CreateSandbox(ctx, CreateSandboxRequest{
		Name:   "timeout-box",
		Driver: runtime.DriverBwrap,
		Policy: &pol,
	})
	if err != nil {
		t.Fatalf("CreateSandbox: %v", err)
	}

	start := time.Now()
	sessInfo, err := client.SpawnSession(ctx, sb.ID, SpawnSessionRequest{
		Name: "sleeper",
		Role: "worker",
		Cmd:  []string{"/bin/sh", "-c", "sleep 60"},
	})
	if err != nil {
		t.Fatalf("SpawnSession: %v", err)
	}

	liveSess, ok := orch.GetSession(sb.ID, sessInfo.ID)
	if !ok {
		t.Fatalf("GetSession failed")
	}

	select {
	case <-liveSess.Done():
	case <-time.After(6 * time.Second):
		t.Fatalf("expected idle session to be terminated by SessionTimeoutSec=1s, still running after %s", time.Since(start))
	}

	if info := liveSess.Info(); info.Status != session.StatusExited {
		t.Fatalf("expected session status exited after timeout, got %+v", info)
	}

	// Verify timeout audit event was recorded.
	events, err := client.AuditRecent(ctx, 50)
	if err != nil {
		t.Fatalf("AuditRecent: %v", err)
	}
	foundTimeout := false
	for _, ev := range events {
		if ev.SandboxID == sb.ID && ev.SessionID == sessInfo.ID && ev.Action == "session.timeout" {
			foundTimeout = true
			break
		}
	}
	if !foundTimeout {
		t.Fatalf("expected session.timeout audit event for sandbox %q session %q", sb.ID, sessInfo.ID)
	}
}

func TestMetricsEndpointPrometheusAndJSON(t *testing.T) {
	bw := runtime.NewBwrapDriver()
	if ok, reason := bw.Available(); !ok {
		t.Skipf("bwrap driver unavailable: %s", reason)
	}

	orch, err := NewOrchestrator(DaemonConfig{
		StateDir:      filepath.Join(t.TempDir(), "state"),
		DefaultDriver: runtime.DriverBwrap,
	})
	if err != nil {
		t.Fatalf("NewOrchestrator: %v", err)
	}
	defer orch.Close()

	ts := httptest.NewServer(NewServer(orch).Handler())
	defer ts.Close()

	client := NewClient(ts.URL)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	// Create sandbox and spawn a live session.
	sbView, err := client.CreateSandbox(ctx, CreateSandboxRequest{
		Name:   "metrics-box",
		Driver: runtime.DriverBwrap,
	})
	if err != nil {
		t.Fatalf("CreateSandbox: %v", err)
	}

	sessInfo, err := client.SpawnSession(ctx, sbView.ID, SpawnSessionRequest{
		Name: "worker",
		Role: "coder",
		Cmd:  []string{"/bin/sh", "-c", "sleep 30"},
	})
	if err != nil {
		t.Fatalf("SpawnSession: %v", err)
	}

	// Trigger deny, policy_update, and request audit events.
	sb, ok := orch.GetSandbox(sbView.ID)
	if !ok {
		t.Fatalf("GetSandbox(%q) failed", sbView.ID)
	}
	if dec := sb.Policy.CheckDomain(sbView.ID, sessInfo.ID, "coder", "blocked.example.com", "GET"); dec.Allowed {
		t.Fatalf("expected blocked.example.com to be denied")
	}
	if _, err := client.AddGrant(ctx, sbView.ID, AddGrantRequest{
		Kind:       policy.GrantKindDomain,
		Target:     "docs.example.com",
		Methods:    []string{"GET"},
		TTLSeconds: 300,
		Reason:     "metrics test grant",
	}); err != nil {
		t.Fatalf("AddGrant: %v", err)
	}
	if _, err := sb.Requests.Submit(ctx, sbView.ID, sessInfo.ID, "worker", protocol.AgentRequestPayload{
		Kind:          protocol.RequestKindPermission,
		Title:         "Allow api.example.com",
		Target:        "api.example.com",
		Justification: "metrics test request",
	}); err != nil {
		t.Fatalf("Submit request: %v", err)
	}

	// 1. Verify raw GET /api/metrics returns valid Prometheus text exposition format.
	resp, err := http.Get(ts.URL + "/api/metrics")
	if err != nil {
		t.Fatalf("GET /api/metrics: %v", err)
	}
	bodyBytes, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET /api/metrics status = %d, want 200 (body=%s)", resp.StatusCode, string(bodyBytes))
	}
	if ct := resp.Header.Get("Content-Type"); !strings.Contains(ct, "text/plain") || !strings.Contains(ct, "version=0.0.4") {
		t.Fatalf("GET /api/metrics Content-Type = %q, want Prometheus text/plain; version=0.0.4", ct)
	}
	prom := string(bodyBytes)
	for _, want := range []string{
		"# HELP lockai_uptime_seconds",
		"# TYPE lockai_uptime_seconds gauge",
		"lockai_uptime_seconds ",
		"# HELP lockai_sandboxes_active",
		"lockai_sandboxes_active 1\n",
		"lockai_sessions_running 1\n",
		"lockai_sessions_total 1\n",
		"lockai_plugins_registered 0\n",
		`lockai_requests_total{status="pending"} 1` + "\n",
		`lockai_requests_total{status="approved"} 0` + "\n",
		`lockai_requests_total{status="denied"} 0` + "\n",
		`lockai_requests_total{status="fulfilled"} 0` + "\n",
		"# TYPE lockai_audit_events_total counter",
		`lockai_audit_events_total{decision="allow"} `,
		`lockai_audit_events_total{decision="deny"} `,
		`lockai_audit_events_total{decision="policy_update"} `,
		`lockai_audit_events_total{decision="request"} `,
	} {
		if !strings.Contains(prom, want) {
			t.Fatalf("Prometheus output missing %q:\n%s", want, prom)
		}
	}

	// Verify Client.MetricsPrometheus returns Prometheus text cleanly.
	promClient, err := client.MetricsPrometheus(ctx)
	if err != nil {
		t.Fatalf("Client.MetricsPrometheus: %v", err)
	}
	if !strings.Contains(promClient, "lockai_sandboxes_active 1\n") {
		t.Fatalf("Client.MetricsPrometheus missing expected gauge:\n%s", promClient)
	}

	// 2. Verify GET /api/metrics?format=json via Client.Metrics(ctx).
	snap, err := client.Metrics(ctx)
	if err != nil {
		t.Fatalf("Client.Metrics: %v", err)
	}
	if snap.UptimeSeconds < 0 {
		t.Fatalf("UptimeSeconds = %f, want >= 0", snap.UptimeSeconds)
	}
	if snap.SandboxesActive != 1 {
		t.Fatalf("SandboxesActive = %d, want 1", snap.SandboxesActive)
	}
	if snap.SessionsRunning != 1 || snap.SessionsTotal != 1 {
		t.Fatalf("Sessions running/total = %d/%d, want 1/1", snap.SessionsRunning, snap.SessionsTotal)
	}
	if snap.RequestsPending != 1 {
		t.Fatalf("RequestsPending = %d, want 1", snap.RequestsPending)
	}
	if snap.AuditAllows < 2 || snap.AuditDenies < 1 || snap.AuditPolicyUpdates < 1 || snap.AuditRequests < 1 {
		t.Fatalf("unexpected audit counters in MetricsSnapshot: %+v", snap)
	}

	// 3. Verify Accept: application/json header also returns JSON MetricsSnapshot.
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, ts.URL+"/api/metrics", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Accept", "application/json")
	jsonResp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("GET /api/metrics (Accept: application/json): %v", err)
	}
	defer jsonResp.Body.Close()
	if jsonResp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want 200", jsonResp.StatusCode)
	}
	if ct := jsonResp.Header.Get("Content-Type"); !strings.Contains(ct, "application/json") {
		t.Fatalf("Content-Type = %q, want application/json", ct)
	}
	var decoded MetricsSnapshot
	if err := json.NewDecoder(jsonResp.Body).Decode(&decoded); err != nil {
		t.Fatalf("decode JSON metrics: %v", err)
	}
	if decoded.SandboxesActive != 1 || decoded.SessionsRunning != 1 {
		t.Fatalf("decoded JSON metrics mismatch: %+v", decoded)
	}
}

func TestMetricsEndpointAuth(t *testing.T) {
	const token = "super-secret-metrics-token"
	_, _, ts := newTestControlServer(t, token)
	ctx := context.Background()

	// Unauthenticated Prometheus & JSON requests must be rejected with 401.
	for _, path := range []string{"/api/metrics", "/api/metrics?format=json"} {
		resp, err := http.Get(ts.URL + path)
		if err != nil {
			t.Fatalf("GET %s: %v", path, err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusUnauthorized {
			t.Fatalf("unauthenticated GET %s status = %d, want 401", path, resp.StatusCode)
		}
		if resp.Header.Get("WWW-Authenticate") != "Bearer" {
			t.Fatalf("expected WWW-Authenticate: Bearer on 401 for %s", path)
		}
	}

	// Wrong token via Client must fail with 401.
	badClient := NewClient(ts.URL)
	badClient.APIToken = "wrong-token"
	var apiErr *APIError
	if _, err := badClient.Metrics(ctx); !errors.As(err, &apiErr) || apiErr.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 from Client.Metrics with wrong token, got %v", err)
	}
	apiErr = nil
	if _, err := badClient.MetricsPrometheus(ctx); !errors.As(err, &apiErr) || apiErr.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 from Client.MetricsPrometheus with wrong token, got %v", err)
	}

	// Valid Bearer token must succeed for both JSON and Prometheus formats.
	goodClient := NewClient(ts.URL)
	goodClient.APIToken = token
	snap, err := goodClient.Metrics(ctx)
	if err != nil {
		t.Fatalf("authenticated Client.Metrics failed: %v", err)
	}
	if snap.SandboxesActive != 0 {
		t.Fatalf("SandboxesActive = %d, want 0", snap.SandboxesActive)
	}
	prom, err := goodClient.MetricsPrometheus(ctx)
	if err != nil {
		t.Fatalf("authenticated Client.MetricsPrometheus failed: %v", err)
	}
	if !strings.Contains(prom, "lockai_sandboxes_active 0\n") {
		t.Fatalf("unexpected Prometheus output:\n%s", prom)
	}
}
