package control_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/lock-ai/lock-ai/pkg/control"
	"github.com/lock-ai/lock-ai/pkg/policy"
	"github.com/lock-ai/lock-ai/pkg/protocol"
	"github.com/lock-ai/lock-ai/pkg/runtime"
	"github.com/lock-ai/lock-ai/pkg/session"
)

func startCompiledGuestd(t *testing.T) (string, func()) {
	t.Helper()
	root := repoRoot(t)
	guestdBin := filepath.Join(root, "bin", "locksh-guestd")
	shimBin := filepath.Join(root, "bin", "locksh-shim")
	if _, err := os.Stat(guestdBin); err != nil {
		t.Skipf("compiled locksh-guestd binary missing at %s: %v", guestdBin, err)
	}
	if _, err := os.Stat(shimBin); err != nil {
		t.Skipf("compiled locksh-shim binary missing at %s: %v", shimBin, err)
	}

	// Keep Unix socket path short to stay well under Linux's 108-byte sun_path limit.
	sockDir, err := os.MkdirTemp("", "lockai-gd-*")
	if err != nil {
		t.Fatalf("create temp dir for guestd socket: %v", err)
	}
	sockPath := filepath.Join(sockDir, "g.sock")

	var stderr bytes.Buffer
	cmd := exec.Command(guestdBin, "--listen-unix", sockPath, "--shim", shimBin)
	cmd.Stderr = &stderr
	if err := cmd.Start(); err != nil {
		_ = os.RemoveAll(sockDir)
		t.Fatalf("start locksh-guestd: %v", err)
	}

	cleanup := func() {
		if cmd.Process != nil {
			_ = cmd.Process.Signal(syscall.SIGTERM)
			done := make(chan error, 1)
			go func() { done <- cmd.Wait() }()
			select {
			case <-done:
			case <-time.After(3 * time.Second):
				_ = cmd.Process.Kill()
				<-done
			}
		}
		_ = os.RemoveAll(sockDir)
	}

	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if _, err := os.Stat(sockPath); err == nil {
			return sockPath, cleanup
		}
		time.Sleep(20 * time.Millisecond)
	}
	cleanup()
	t.Fatalf("timed out waiting for locksh-guestd socket %s (stderr: %s)", sockPath, stderr.String())
	return "", nil
}

// unixGuestdDriver implements both runtime.Driver and runtime.StreamDriver backed by
// a live compiled Rust locksh-guestd + locksh-shim daemon listening on a Unix socket.
type unixGuestdDriver struct {
	kind       runtime.DriverKind
	guestdSock string

	mu         sync.Mutex
	workspaces map[string]*runtime.WorkspaceManager
}

var (
	_ runtime.Driver       = (*unixGuestdDriver)(nil)
	_ runtime.StreamDriver = (*unixGuestdDriver)(nil)
)

func newUnixGuestdDriver(kind runtime.DriverKind, guestdSock string) *unixGuestdDriver {
	return &unixGuestdDriver{
		kind:       kind,
		guestdSock: guestdSock,
		workspaces: make(map[string]*runtime.WorkspaceManager),
	}
}

func (d *unixGuestdDriver) Kind() runtime.DriverKind { return d.kind }

func (d *unixGuestdDriver) Available() (bool, string) {
	return true, "unix guestd stream driver ready"
}

func (d *unixGuestdDriver) Create(_ context.Context, spec runtime.SandboxSpec) (*runtime.SandboxInfo, error) {
	wm := runtime.NewWorkspaceManager(spec.StateDir, spec.ID)
	if err := wm.Init(); err != nil {
		return nil, err
	}
	if spec.SeedDir != "" {
		if err := wm.SeedFrom(spec.SeedDir); err != nil {
			return nil, err
		}
	}
	d.mu.Lock()
	d.workspaces[spec.ID] = wm
	d.mu.Unlock()

	return &runtime.SandboxInfo{
		ID:             spec.ID,
		Name:           spec.Name,
		Driver:         d.kind,
		Status:         runtime.StatusRunning,
		WorkspaceDir:   wm.WorkspaceDir,
		BrokerEndpoint: "unix://" + spec.BrokerSocket,
		CreatedAt:      time.Now().UTC(),
		BootDurationMs: 1,
		VsockCID:       spec.VsockCID,
	}, nil
}

func (d *unixGuestdDriver) PrepareCommand(_ context.Context, _ *runtime.SandboxInfo, _ runtime.SandboxSpec, _ runtime.CommandSpec) (*exec.Cmd, error) {
	return nil, errors.New("PrepareCommand must not be called on a StreamDriver")
}

func (d *unixGuestdDriver) OpenSessionStream(ctx context.Context, info *runtime.SandboxInfo, spec runtime.SandboxSpec, cmd runtime.CommandSpec, cols, rows uint16) (*runtime.GuestPTYSession, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	conn, err := net.DialTimeout("unix", d.guestdSock, 5*time.Second)
	if err != nil {
		return nil, fmt.Errorf("dial locksh-guestd %s: %w", d.guestdSock, err)
	}

	cmdArgs := cmd.Args
	if len(cmdArgs) == 0 {
		cmdArgs = []string{"/bin/sh"}
	}
	workDir := cmd.WorkDir
	if workDir == "" {
		workDir = info.WorkspaceDir
	}
	brokerAddr := "unix://" + spec.BrokerSocket
	if d.kind == runtime.DriverFirecracker {
		brokerAddr = "unix://" + runtime.FirecrackerBrokerSocketPath(spec.StateDir, info.ID)
	}

	envMap := map[string]string{
		"HOME":              info.WorkspaceDir,
		"TERM":              "xterm-256color",
		"LOCKAI_SANDBOX_ID": info.ID,
		"LOCKAI_SESSION_ID": cmd.SessionID,
		"LOCKAI_AGENT_NAME": cmd.AgentName,
		"LOCKAI_BROKER":     brokerAddr,
	}
	if cmd.Role != "" {
		envMap["LOCKAI_ROLE"] = cmd.Role
	}
	if cmd.SessionToken != "" {
		envMap["LOCKAI_SESSION_TOKEN"] = cmd.SessionToken
	}
	for k, v := range spec.ExtraEnv {
		envMap[k] = v
	}
	for k, v := range cmd.Env {
		envMap[k] = v
	}

	sess, err := runtime.StartGuestExec(conn, runtime.GuestExecRequest{
		Cmd:         cmdArgs,
		Cwd:         workDir,
		Env:         envMap,
		Cols:        cols,
		Rows:        rows,
		UseShim:     true,
		UseLandlock: spec.UseLandlock,
	})
	if err != nil {
		_ = conn.Close()
		return nil, err
	}
	return sess, nil
}

func (d *unixGuestdDriver) Checkpoint(_ context.Context, info *runtime.SandboxInfo, name string) (string, error) {
	d.mu.Lock()
	wm := d.workspaces[info.ID]
	d.mu.Unlock()
	if wm == nil {
		return "", errors.New("workspace not found")
	}
	return wm.Checkpoint(name)
}

func (d *unixGuestdDriver) Restore(_ context.Context, info *runtime.SandboxInfo, name string) error {
	d.mu.Lock()
	wm := d.workspaces[info.ID]
	d.mu.Unlock()
	if wm == nil {
		return errors.New("workspace not found")
	}
	return wm.Restore(name)
}

func (d *unixGuestdDriver) Reset(_ context.Context, info *runtime.SandboxInfo, spec runtime.SandboxSpec) error {
	d.mu.Lock()
	wm := d.workspaces[info.ID]
	d.mu.Unlock()
	if wm == nil {
		return errors.New("workspace not found")
	}
	return wm.Reset(spec.SeedDir)
}

func (d *unixGuestdDriver) Destroy(_ context.Context, info *runtime.SandboxInfo) error {
	d.mu.Lock()
	wm := d.workspaces[info.ID]
	delete(d.workspaces, info.ID)
	d.mu.Unlock()
	if info != nil {
		info.Status = runtime.StatusStopped
	}
	if wm != nil {
		return wm.Destroy()
	}
	return nil
}

func TestStreamDriverEndToEndControlPlane(t *testing.T) {
	guestdSock, cleanupGuestd := startCompiledGuestd(t)
	defer cleanupGuestd()

	// Use a short stateDir so Firecracker's "<stateDir>/<id>/vsock.sock_7701" fits inside sun_path.
	stateDir, err := os.MkdirTemp("", "lockai-st-*")
	if err != nil {
		t.Fatalf("create temp stateDir: %v", err)
	}
	defer os.RemoveAll(stateDir)

	drv := newUnixGuestdDriver(runtime.DriverFirecracker, guestdSock)

	orch, err := control.NewOrchestrator(control.DaemonConfig{
		StateDir:      stateDir,
		DefaultDriver: runtime.DriverFirecracker,
		DefaultPolicy: policy.DefaultPolicy(),
		DriverFactory: func(_ runtime.DriverKind) (runtime.Driver, error) {
			return drv, nil
		},
	})
	if err != nil {
		t.Fatalf("NewOrchestrator: %v", err)
	}
	defer orch.Close()

	srv := control.NewServer(orch)
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	client := control.NewClient(ts.URL)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	// 1. POST /api/sandboxes
	sb, err := client.CreateSandbox(ctx, control.CreateSandboxRequest{
		Name:   "vm-e2e",
		Driver: runtime.DriverFirecracker,
	})
	if err != nil {
		t.Fatalf("CreateSandbox: %v", err)
	}
	if sb.Driver != runtime.DriverFirecracker {
		t.Fatalf("expected driver firecracker, got %q", sb.Driver)
	}
	if sb.VsockCID < 3 {
		t.Fatalf("expected allocated VsockCID >= 3, got %d", sb.VsockCID)
	}

	// Verify the Firecracker host vsock broker Unix socket listener was automatically created.
	fcBrokerSock := runtime.FirecrackerBrokerSocketPath(stateDir, sb.ID)
	if _, err := os.Stat(fcBrokerSock); err != nil {
		t.Fatalf("expected Firecracker broker socket at %s: %v", fcBrokerSock, err)
	}

	// 2. POST /api/sandboxes/{id}/sessions
	sessInfo, err := client.SpawnSession(ctx, sb.ID, control.SpawnSessionRequest{
		Name: "vm-agent",
		Role: "coder",
		Cmd:  []string{"/bin/sh"},
		Cols: 80,
		Rows: 24,
	})
	if err != nil {
		t.Fatalf("SpawnSession: %v", err)
	}
	if sessInfo.Status != session.StatusRunning {
		t.Fatalf("expected running session, got %q", sessInfo.Status)
	}

	// 3. GET /api/sandboxes/{id}/sessions/{sess}/stream (live SSE stream)
	streamCtx, cancelStream := context.WithCancel(ctx)
	defer cancelStream()

	var (
		outMu  sync.Mutex
		outBuf strings.Builder
	)
	streamDone := make(chan error, 1)
	go func() {
		streamDone <- client.StreamSession(streamCtx, sb.ID, sessInfo.ID, func(chunk []byte) {
			outMu.Lock()
			outBuf.Write(chunk)
			outMu.Unlock()
		})
	}()

	waitForOutput := func(substr string) string {
		t.Helper()
		deadline := time.Now().Add(10 * time.Second)
		for time.Now().Before(deadline) {
			outMu.Lock()
			cur := outBuf.String()
			outMu.Unlock()
			if strings.Contains(cur, substr) {
				return cur
			}
			time.Sleep(25 * time.Millisecond)
		}
		outMu.Lock()
		cur := outBuf.String()
		outMu.Unlock()
		t.Fatalf("timed out waiting for SSE output containing %q; captured:\n%s", substr, cur)
		return ""
	}

	// Give the SSE subscription a moment to attach.
	time.Sleep(100 * time.Millisecond)

	// 4. POST .../input: verify shell execution, clean guest env, and write session token to workspace.
	// Use split printf markers so PTY input echo never prematurely satisfies waitForOutput.
	cmd1 := "printf 'STREAM_HELLO|%s|%s\\n' \"$LOCKAI_SANDBOX_ID\" \"$LOCKAI_ROLE\"; printf '%s' \"$LOCKAI_SESSION_TOKEN\" > tok.txt; printf '%s%s\\n' 'TOK_' 'SAVED'\n"
	if err := client.SendInput(ctx, sb.ID, sessInfo.ID, []byte(cmd1)); err != nil {
		t.Fatalf("SendInput(cmd1): %v", err)
	}
	got := waitForOutput("TOK_SAVED")
	wantHello := fmt.Sprintf("STREAM_HELLO|%s|coder", sb.ID)
	if !strings.Contains(got, wantHello) {
		t.Fatalf("expected SSE output to contain %q, got:\n%s", wantHello, got)
	}

	// 5. Verify locksh-shim --deny-net is enforcing seccomp inside locksh-guestd!
	if _, err := exec.LookPath("python3"); err == nil {
		cmdNet := `python3 -c "import socket; socket.socket(socket.AF_INET, socket.SOCK_STREAM)" 2>&1 || printf '%s%s\n' 'SHIM_NET_' 'BLOCKED'` + "\n"
		if err := client.SendInput(ctx, sb.ID, sessInfo.ID, []byte(cmdNet)); err != nil {
			t.Fatalf("SendInput(cmdNet): %v", err)
		}
		gotNet := waitForOutput("SHIM_NET_BLOCKED")
		if !strings.Contains(gotNet, "PermissionError") {
			t.Fatalf("expected PermissionError from AF_INET under locksh-shim, got:\n%s", gotNet)
		}
	}

	// 6. POST .../resize: verify TIOCSWINSZ propagates live through HTTP -> Orchestrator -> GuestPTYSession -> locksh-guestd.
	if err := client.ResizeSession(ctx, sb.ID, sessInfo.ID, 132, 40); err != nil {
		t.Fatalf("ResizeSession(132, 40): %v", err)
	}
	time.Sleep(80 * time.Millisecond)
	if err := client.SendInput(ctx, sb.ID, sessInfo.ID, []byte("printf 'SIZE:%s\\n' \"$(stty size)\"\n")); err != nil {
		t.Fatalf("SendInput(stty size): %v", err)
	}
	waitForOutput("SIZE:40 132")

	// 7. Verify the minted session token authenticates over Firecracker's host vsock broker socket (<stateDir>/<id>/vsock.sock_7701)!
	tokBytes, err := os.ReadFile(filepath.Join(sb.WorkspaceDir, "tok.txt"))
	if err != nil {
		t.Fatalf("read saved session token from workspace: %v", err)
	}
	sessionTok := strings.TrimSpace(string(tokBytes))
	if sessionTok == "" {
		t.Fatal("expected non-empty LOCKAI_SESSION_TOKEN in guest environment")
	}

	busReqPayload, _ := json.Marshal(protocol.BusPublishPayload{
		Channel: "vm-status",
		Kind:    "info",
		Body:    "hello from firecracker vsock broker",
	})
	resp, err := protocol.Call(fcBrokerSock, protocol.Envelope{
		ID:           "fc-broker-1",
		Type:         protocol.MsgBusPublish,
		SandboxID:    "spoofed-sandbox-should-be-pinned",
		SessionID:    "spoofed-session-should-be-rebound",
		SessionToken: sessionTok,
		Payload:      busReqPayload,
	}, 5*time.Second)
	if err != nil {
		t.Fatalf("protocol.Call over Firecracker broker socket %s: %v", fcBrokerSock, err)
	}
	if !resp.OK {
		t.Fatalf("expected Firecracker broker RPC to succeed, got error: %s", resp.Error)
	}

	busPoll, err := client.BusMessages(ctx, sb.ID, "vm-status", 0, 10)
	if err != nil {
		t.Fatalf("BusMessages: %v", err)
	}
	if len(busPoll.Messages) != 1 || busPoll.Messages[0].Body != "hello from firecracker vsock broker" {
		t.Fatalf("unexpected bus messages: %+v", busPoll.Messages)
	}
	if busPoll.Messages[0].From != "vm-agent" {
		t.Fatalf("expected broker to bind canonical sender 'vm-agent', got %q", busPoll.Messages[0].From)
	}

	// 8. DELETE /api/sandboxes/{id}/sessions/{sess}: stop live guest session cleanly!
	if err := client.StopSession(ctx, sb.ID, sessInfo.ID); err != nil {
		t.Fatalf("StopSession: %v", err)
	}

	select {
	case sErr := <-streamDone:
		if sErr != nil {
			t.Fatalf("StreamSession returned unexpected error after StopSession: %v", sErr)
		}
	case <-time.After(5 * time.Second):
		cancelStream()
		t.Fatal("timed out waiting for SSE StreamSession to finish after StopSession")
	}

	sessions, err := client.ListSessions(ctx, sb.ID)
	if err != nil {
		t.Fatalf("ListSessions: %v", err)
	}
	if len(sessions) != 1 || sessions[0].Status != session.StatusExited {
		t.Fatalf("expected stopped session status=exited, got %+v", sessions)
	}

	// Verify session token was revoked immediately upon StopSession.
	respAfterStop, err := protocol.Call(fcBrokerSock, protocol.Envelope{
		ID:           "fc-broker-after-stop",
		Type:         protocol.MsgBusPublish,
		SandboxID:    sb.ID,
		SessionToken: sessionTok,
		Payload:      busReqPayload,
	}, 5*time.Second)
	if err != nil {
		t.Fatalf("protocol.Call after stop: %v", err)
	}
	if respAfterStop.OK {
		t.Fatal("expected broker RPC with revoked session token to be rejected")
	}

	// 9. DELETE /api/sandboxes/{id}: destroy sandbox and verify Firecracker broker socket is cleaned up.
	if err := client.DestroySandbox(ctx, sb.ID); err != nil {
		t.Fatalf("DestroySandbox: %v", err)
	}
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if _, err := os.Stat(fcBrokerSock); os.IsNotExist(err) {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	if _, err := os.Stat(fcBrokerSock); !os.IsNotExist(err) {
		t.Fatalf("expected Firecracker broker socket %s to be removed on DestroySandbox", fcBrokerSock)
	}
}

func TestStreamDriverSessionTimeoutAndCleanup(t *testing.T) {
	guestdSock, cleanupGuestd := startCompiledGuestd(t)
	defer cleanupGuestd()

	stateDir, err := os.MkdirTemp("", "lockai-to-*")
	if err != nil {
		t.Fatalf("create temp stateDir: %v", err)
	}
	defer os.RemoveAll(stateDir)

	pol := policy.DefaultPolicy()
	pol.Resources.SessionTimeoutSec = 1

	drv := newUnixGuestdDriver(runtime.DriverQemu, guestdSock)
	orch, err := control.NewOrchestrator(control.DaemonConfig{
		StateDir:      stateDir,
		DefaultDriver: runtime.DriverQemu,
		DefaultPolicy: pol,
		DriverFactory: func(_ runtime.DriverKind) (runtime.Driver, error) {
			return drv, nil
		},
	})
	if err != nil {
		t.Fatalf("NewOrchestrator: %v", err)
	}
	defer orch.Close()

	srv := control.NewServer(orch)
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	client := control.NewClient(ts.URL)
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	sb, err := client.CreateSandbox(ctx, control.CreateSandboxRequest{
		Name:   "vm-timeout",
		Driver: runtime.DriverQemu,
	})
	if err != nil {
		t.Fatalf("CreateSandbox: %v", err)
	}

	sessInfo, err := client.SpawnSession(ctx, sb.ID, control.SpawnSessionRequest{
		Name: "sleeper",
		Cmd:  []string{"/bin/sleep", "30"},
	})
	if err != nil {
		t.Fatalf("SpawnSession: %v", err)
	}

	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		list, err := client.ListSessions(ctx, sb.ID)
		if err != nil {
			t.Fatalf("ListSessions: %v", err)
		}
		if len(list) == 1 && list[0].ID == sessInfo.ID && list[0].Status == session.StatusExited {
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatal("timed out waiting for SessionTimeoutSec watcher to terminate StreamDriver session")
}
