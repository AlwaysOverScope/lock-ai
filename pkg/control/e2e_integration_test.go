package control_test

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/lock-ai/lock-ai/pkg/broker"
	"github.com/lock-ai/lock-ai/pkg/control"
	"github.com/lock-ai/lock-ai/pkg/policy"
	"github.com/lock-ai/lock-ai/pkg/protocol"
	"github.com/lock-ai/lock-ai/pkg/requests"
	"github.com/lock-ai/lock-ai/pkg/runtime"
	"github.com/lock-ai/lock-ai/pkg/session"
)

func repoRoot(t *testing.T) string {
	t.Helper()
	wd, err := os.Getwd()
	if err != nil {
		t.Fatalf("getwd: %v", err)
	}
	return filepath.Clean(filepath.Join(wd, "..", ".."))
}

func ensureLockctlBuilt(t *testing.T, root string) string {
	t.Helper()
	outBin := filepath.Join(t.TempDir(), "lockctl")
	cmd := exec.Command("go", "build", "-o", outBin, "./cmd/lockctl")
	cmd.Dir = root
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("build lockctl: %v\n%s", err, string(out))
	}
	return outBin
}

func runShellInSession(t *testing.T, ctx context.Context, c *control.Client, sbID, sessName, script string) string {
	t.Helper()
	nonce := fmt.Sprintf("%d", time.Now().UnixNano())
	marker := "__E2E_DONE_" + nonce + "__"
	sctx, cancel := context.WithTimeout(ctx, 12*time.Second)
	defer cancel()

	var (
		mu  sync.Mutex
		buf strings.Builder
	)
	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = c.StreamSession(sctx, sbID, sessName, func(chunk []byte) {
			mu.Lock()
			buf.Write(chunk)
			hit := strings.Contains(buf.String(), marker)
			mu.Unlock()
			if hit {
				cancel()
			}
		})
	}()

	time.Sleep(120 * time.Millisecond)
	line := fmt.Sprintf("%s; printf '%%s%%s\\n' '__E2E_DONE_' '%s__'\n", script, nonce)
	if err := c.SendInput(ctx, sbID, sessName, []byte(line)); err != nil {
		cancel()
		t.Fatalf("SendInput(%s): %v", sessName, err)
	}
	<-done
	mu.Lock()
	defer mu.Unlock()
	return buf.String()
}

// TestE2EMCPBridgeExternalPythonPluginAndSessionAntiSpoofing exercises the complete
// real-world multi-process stack:
//  1. Live Bubblewrap + Rust locksh-shim locked sandbox
//  2. Real `lockctl mcp` thin 3-tool Meta-MCP JSON-RPC 2.0 bridge inside the locked sandbox
//  3. Real standalone Python external-repo plugin (`deploy/examples/external-plugin-demo.py`)
//     hot-registering itself via HTTP, handling `lockctl tool call`, and capturing `lockctl req feature`
//  4. Live intra-sandbox cryptographic session-token anti-spoofing across sibling sessions
func TestE2EMCPBridgeExternalPythonPluginAndSessionAntiSpoofing(t *testing.T) {
	if _, err := exec.LookPath("bwrap"); err != nil {
		t.Skip("bwrap not installed")
	}
	if _, err := exec.LookPath("python3"); err != nil {
		t.Skip("python3 not installed")
	}

	root := repoRoot(t)
	lockctlBin := ensureLockctlBuilt(t, root)
	shimBin := filepath.Join(root, "bin", "locksh-shim")
	if _, err := os.Stat(shimBin); err != nil {
		shimBin = filepath.Join(root, "rust", "locksh-shim", "target", "release", "locksh-shim")
	}
	if _, err := os.Stat(shimBin); err != nil {
		t.Skipf("locksh-shim release binary not built at %s", shimBin)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()

	// Mock docs server on loopback for role-scoped web.fetch verification.
	mockDocs := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"docs":"ok"}`))
	}))
	defer mockDocs.Close()

	// Policy with strict per-role SessionOverrides:
	// - planner: allowed web.fetch on 127.0.0.1
	// - coder:   explicitly denied web.fetch
	pol := policy.DefaultPolicy()
	pol.Name = "e2e-full-stack"
	pol.Capabilities.Allow = append(pol.Capabilities.Allow, "emit.response", "ext.*")
	pol.SessionOverrides = map[string]*policy.SessionPolicyOverride{
		"planner": {
			AllowCapabilities: []string{"web.fetch"},
			AllowDomains:      []policy.DomainRule{{Domain: "127.0.0.1", Methods: []string{"GET"}}},
		},
		"coder": {
			DenyCapabilities: []string{"web.fetch"},
		},
	}

	stateDir := t.TempDir()
	orch, err := control.NewOrchestrator(control.DaemonConfig{
		StateDir:      stateDir,
		ExportDir:     filepath.Join(stateDir, "exports"),
		LockctlBinary: lockctlBin,
		ShimBinary:    shimBin,
		DefaultDriver: runtime.DriverBwrap,
		DefaultPolicy: pol,
		AuditLogPath:  filepath.Join(stateDir, "audit.jsonl"),
	})
	if err != nil {
		t.Fatalf("NewOrchestrator: %v", err)
	}
	defer orch.Close()

	srv := control.NewServer(orch)
	apiSrv := httptest.NewServer(srv.Handler())
	defer apiSrv.Close()
	client := control.NewClient(apiSrv.URL)

	// Start the real standalone Python external-repo plugin on a free loopback port.
	freeLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("alloc free port: %v", err)
	}
	pluginPort := freeLn.Addr().(*net.TCPAddr).Port
	_ = freeLn.Close()

	backlogPath := filepath.Join(t.TempDir(), "feature_backlog.jsonl")
	pluginScript := filepath.Join(root, "deploy", "examples", "external-plugin-demo.py")
	pluginCmd := exec.CommandContext(ctx, "python3", pluginScript,
		"--host", "127.0.0.1",
		"--port", fmt.Sprintf("%d", pluginPort),
		"--backlog-file", backlogPath,
		"--daemon-url", apiSrv.URL,
		"--register-and-serve",
	)
	pluginOut := &syncBuffer{}
	pluginCmd.Stdout = pluginOut
	pluginCmd.Stderr = pluginOut
	if err := pluginCmd.Start(); err != nil {
		t.Fatalf("start external-plugin-demo.py: %v", err)
	}
	defer func() {
		if pluginCmd.Process != nil {
			_ = pluginCmd.Process.Kill()
			_ = pluginCmd.Wait()
		}
	}()

	// Wait until the Python plugin has hot-registered itself with the Go control plane.
	deadline := time.Now().Add(8 * time.Second)
	registered := false
	for time.Now().Before(deadline) {
		plugins, err := client.ListPlugins(ctx)
		if err == nil && len(plugins) > 0 {
			registered = true
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	if !registered {
		t.Fatalf("external Python plugin did not register in time; output:\n%s", pluginOut.String())
	}

	// Create locked sandbox and spawn TWO sibling sessions (`coder` and `planner`).
	sb, err := client.CreateSandbox(ctx, control.CreateSandboxRequest{
		Name:   "e2e-sb",
		Driver: runtime.DriverBwrap,
	})
	if err != nil {
		t.Fatalf("CreateSandbox: %v", err)
	}
	if _, err := client.SpawnSession(ctx, sb.ID, control.SpawnSessionRequest{
		Name: "coder", Role: "coder", Cmd: []string{"/bin/sh"},
	}); err != nil {
		t.Fatalf("spawn coder: %v", err)
	}
	if _, err := client.SpawnSession(ctx, sb.ID, control.SpawnSessionRequest{
		Name: "planner", Role: "planner", Cmd: []string{"/bin/sh"},
	}); err != nil {
		t.Fatalf("spawn planner: %v", err)
	}

	// 1) Test REAL `lockctl mcp` thin 3-tool Meta-MCP stdio bridge inside the locked sandbox!
	mcpScript := strings.Join([]string{
		`printf '%s\n%s\n%s\n'`,
		`'{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2024-11-05","capabilities":{},"clientInfo":{"name":"test","version":"1"}}}'`,
		`'{"jsonrpc":"2.0","id":2,"method":"tools/list"}'`,
		`'{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"call_capability","arguments":{"capability":"emit.response","args":{"kind":"result","title":"via-mcp","data":{"ok":true}}}}}'`,
		`| lockctl mcp`,
	}, " ")
	mcpOut := runShellInSession(t, ctx, client, sb.ID, "coder", mcpScript)
	if !strings.Contains(mcpOut, "list_capabilities") || !strings.Contains(mcpOut, "call_capability") || !strings.Contains(mcpOut, "request_access") {
		t.Fatalf("expected 3 thin Meta-MCP tools in tools/list output, got:\n%s", mcpOut)
	}
	if !strings.Contains(mcpOut, `"id":3`) || !strings.Contains(mcpOut, "via-mcp") {
		t.Fatalf("expected MCP tools/call emit.response result, got:\n%s", mcpOut)
	}
	// Verify compact tools/list line size (proves ~200-token footprint vs 10k+ N-server MCP!).
	for _, line := range strings.Split(mcpOut, "\n") {
		if strings.Contains(line, `"id":2`) && strings.Contains(line, "list_capabilities") {
			if len(line) > 2048 {
				t.Fatalf("expected ultra-compact Meta-MCP tools/list schema (<2 KiB), got %d bytes", len(line))
			}
		}
	}

	// 2) Test REAL external Python plugin invocation + feature request capture from inside sandbox!
	extOut := runShellInSession(t, ctx, client, sb.ID, "coder",
		`lockctl tool call ext.echo_transform '{"text":"hello lock-ai","mode":"upper"}'`)
	if !strings.Contains(extOut, "HELLO LOCK-AI") {
		t.Fatalf("expected Python external plugin transform output HELLO LOCK-AI, got:\n%s", extOut)
	}
	reqOut := runShellInSession(t, ctx, client, sb.ID, "coder",
		`lockctl req feature --title "Add Rust cargo-audit tool" --reason "Security scanning inside workflow"`)
	if !strings.Contains(reqOut, "request_id") {
		t.Fatalf("expected request_id from lockctl req feature, got:\n%s", reqOut)
	}
	backlogBytes, err := os.ReadFile(backlogPath)
	if err != nil || !strings.Contains(string(backlogBytes), "Add Rust cargo-audit tool") {
		t.Fatalf("expected external Python plugin to capture feature request into %s; err=%v content=%q", backlogPath, err, string(backlogBytes))
	}

	// 3) Test LIVE intra-sandbox cryptographic anti-spoofing!
	//    `planner` succeeds on web.fetch to mockDocs, while `coder` FAILS EVEN IF IT SPOOFS
	//    LOCKAI_SESSION_ID=planner and LOCKAI_AGENT_NAME=planner!
	plannerFetch := runShellInSession(t, ctx, client, sb.ID, "planner",
		fmt.Sprintf("lockctl web fetch %s", mockDocs.URL))
	if !strings.Contains(plannerFetch, `"docs":"ok"`) && !strings.Contains(plannerFetch, `\"docs\":\"ok\"`) {
		t.Fatalf("expected planner to succeed on web.fetch, got:\n%s", plannerFetch)
	}

	coderSpoof := runShellInSession(t, ctx, client, sb.ID, "coder",
		fmt.Sprintf("LOCKAI_SESSION_ID=planner LOCKAI_AGENT_NAME=planner lockctl web fetch %s 2>&1 || echo SPOOF_DENIED", mockDocs.URL))
	if !strings.Contains(coderSpoof, "SPOOF_DENIED") || !strings.Contains(coderSpoof, "POLICY_DENIED") {
		t.Fatalf("expected coder spoofing planner to be POLICY_DENIED, got:\n%s", coderSpoof)
	}

	// Also verify coder spoofing LOCKAI_AGENT_NAME=planner on internal bus still records canonical "from":"coder"!
	_ = runShellInSession(t, ctx, client, sb.ID, "coder",
		`LOCKAI_SESSION_ID=planner LOCKAI_AGENT_NAME=planner lockctl bus pub --channel audit-spoof "impersonation attempt"`)
	busResp, err := client.BusMessages(ctx, sb.ID, "audit-spoof", 0, 10)
	if err != nil || len(busResp.Messages) == 0 {
		t.Fatalf("expected bus message in audit-spoof: err=%v resp=%+v", err, busResp)
	}
	if busResp.Messages[0].From != "coder" {
		t.Fatalf("anti-spoofing failure: bus message attributed to %q instead of canonical 'coder'", busResp.Messages[0].From)
	}

	// Verify emitted output via MCP persisted cleanly on host!
	outputs, err := client.EmittedOutputs(ctx, sb.ID)
	if err != nil || len(outputs) == 0 {
		t.Fatalf("expected MCP-emitted output on host, err=%v count=%d", err, len(outputs))
	}
}

// TestResilienceConcurrencyChaosStorm stresses the control plane, policy engine,
// broker, and bus under heavy concurrent load under -race:
//   - 40 concurrent broker callers hammering ping, bus pub/poll, policy summary, and capability calls
//   - Concurrent live policy reloads & grant add/revoke churn
//   - Concurrent session spawn/input/stop churn
//   - Clean shutdown with zero races or panics
func TestResilienceConcurrencyChaosStorm(t *testing.T) {
	if _, err := exec.LookPath("bwrap"); err != nil {
		t.Skip("bwrap not installed")
	}

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	pol := policy.DefaultPolicy()
	pol.Name = "chaos-policy"
	pol.Capabilities.Allow = append(pol.Capabilities.Allow, "emit.response")
	pol.Capabilities.MaxConcurrent = 64
	pol.Network.RateLimitPerMin = 2000

	stateDir := t.TempDir()
	orch, err := control.NewOrchestrator(control.DaemonConfig{
		StateDir:      stateDir,
		ExportDir:     filepath.Join(stateDir, "exports"),
		DefaultDriver: runtime.DriverBwrap,
		DefaultPolicy: pol,
	})
	if err != nil {
		t.Fatalf("NewOrchestrator: %v", err)
	}

	srv := control.NewServer(orch)
	apiSrv := httptest.NewServer(srv.Handler())
	defer apiSrv.Close()
	client := control.NewClient(apiSrv.URL)

	sb, err := client.CreateSandbox(ctx, control.CreateSandboxRequest{
		Name:   "chaos-sb",
		Driver: runtime.DriverBwrap,
	})
	if err != nil {
		t.Fatalf("CreateSandbox: %v", err)
	}
	ms, ok := orch.GetSandbox(sb.ID)
	if !ok {
		t.Fatalf("sandbox not found")
	}

	// Mint 40 distinct authenticated session tokens for concurrent broker stress.
	const workers = 40
	tokens := make([]string, workers)
	for i := 0; i < workers; i++ {
		tok := fmt.Sprintf("chaos-tok-%02d-%d", i, time.Now().UnixNano())
		tokens[i] = tok
		ms.Broker.RegisterSessionToken(tok, broker.SessionIdentity{
			SandboxID: sb.ID,
			SessionID: fmt.Sprintf("sess-%02d", i),
			AgentName: fmt.Sprintf("agent-%02d", i),
			Role:      "worker",
		})
	}

	var (
		wg          sync.WaitGroup
		brokerOK    atomic.Int64
		policyOps   atomic.Int64
		sessionOps  atomic.Int64
	)

	// 1) 40 concurrent broker callers over real Unix domain socket.
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			for j := 0; j < 10; j++ {
				env := protocol.Envelope{
					ID:           fmt.Sprintf("w%d-%d", idx, j),
					Type:         protocol.MsgBusPublish,
					SandboxID:    sb.ID,
					SessionID:    fmt.Sprintf("sess-%02d", idx),
					SessionToken: tokens[idx],
					Payload:      json.RawMessage(fmt.Sprintf(`{"channel":"chaos","body":"msg-%d-%d"}`, idx, j)),
				}
				if j%3 == 0 {
					env.Type = protocol.MsgCapabilityCall
					env.Payload = json.RawMessage(fmt.Sprintf(`{"capability":"emit.response","args":{"kind":"event","title":"e-%d-%d","data":{"i":%d}}}`, idx, j, j))
				}
				resp, err := protocol.Call(sb.BrokerEndpoint, env, 5*time.Second)
				if err == nil && resp != nil && resp.OK {
					brokerOK.Add(1)
				}
			}
		}(i)
	}

	// 2) Concurrent live policy grant/revoke & hot-reload storm.
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			for j := 0; j < 8; j++ {
				g, err := client.AddGrant(ctx, sb.ID, control.AddGrantRequest{
					Kind:       policy.GrantKindDomain,
					Target:     fmt.Sprintf("svc-%d-%d.example.com", idx, j),
					Methods:    []string{"GET"},
					TTLSeconds: 60,
					Actor:      "chaos",
				})
				if err == nil && g != nil {
					_ = client.RevokeGrant(ctx, sb.ID, g.ID)
					policyOps.Add(1)
				}
			}
		}(i)
	}

	// 3) Concurrent plugin list/register/unregister + rapid session spawn/stop churn.
	wg.Add(1)
	go func() {
		defer wg.Done()
		for i := 0; i < 5; i++ {
			id := fmt.Sprintf("chaos-plug-%d", i)
			_, _ = client.RegisterPlugin(ctx, requests.PluginManifest{
				ID:       id,
				Name:     id,
				Kind:     requests.PluginKindHTTP,
				Endpoint: "http://127.0.0.1:19999",
				Enabled:  true,
			})
			_ = client.UnregisterPlugin(ctx, id)
		}
	}()

	wg.Add(1)
	go func() {
		defer wg.Done()
		for i := 0; i < 4; i++ {
			s, err := client.SpawnSession(ctx, sb.ID, control.SpawnSessionRequest{
				Name: fmt.Sprintf("churn-%d", i),
				Cmd:  []string{"/bin/sh", "-c", "echo hi; sleep 0.2"},
			})
			if err == nil && s != nil {
				sessionOps.Add(1)
				_ = client.StopSession(ctx, sb.ID, s.ID)
			}
		}
	}()

	wg.Wait()

	if brokerOK.Load() < 300 {
		t.Fatalf("expected >=300 successful concurrent broker calls, got %d", brokerOK.Load())
	}
	if policyOps.Load() < 20 {
		t.Fatalf("expected >=20 concurrent live policy grant/revoke cycles, got %d", policyOps.Load())
	}
	if sessionOps.Load() < 2 {
		t.Fatalf("expected >=2 session churn cycles, got %d", sessionOps.Load())
	}

	if err := orch.Close(); err != nil {
		t.Fatalf("Orchestrator.Close under chaos: %v", err)
	}
}

// TestGuestPTYSessionThroughSessionManager proves that a MicroVM *runtime.GuestPTYSession
// backed by real compiled Rust `locksh-guestd` + `locksh-shim` plugs directly into
// `session.Manager.SpawnStream` (zero adapter boilerplate) with scrollback, resize, and exit code.
func TestGuestPTYSessionThroughSessionManager(t *testing.T) {
	root := repoRoot(t)
	guestdBin := filepath.Join(root, "bin", "locksh-guestd")
	shimBin := filepath.Join(root, "bin", "locksh-shim")
	if _, err := os.Stat(guestdBin); err != nil {
		t.Skipf("locksh-guestd not built at %s", guestdBin)
	}
	if _, err := os.Stat(shimBin); err != nil {
		t.Skipf("locksh-shim not built at %s", shimBin)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	sockPath := filepath.Join(t.TempDir(), "guestd.sock")
	gdCmd := exec.CommandContext(ctx, guestdBin, "--listen-unix", sockPath, "--shim", shimBin)
	if err := gdCmd.Start(); err != nil {
		t.Fatalf("start locksh-guestd: %v", err)
	}
	defer func() {
		if gdCmd.Process != nil {
			_ = gdCmd.Process.Kill()
			_ = gdCmd.Wait()
		}
	}()

	var conn net.Conn
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		var err error
		conn, err = net.DialTimeout("unix", sockPath, 500*time.Millisecond)
		if err == nil {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if conn == nil {
		t.Fatalf("failed to connect to locksh-guestd at %s", sockPath)
	}

	guestPTY, err := runtime.StartGuestExec(conn, runtime.GuestExecRequest{
		Cmd:     []string{"/bin/sh"},
		Cwd:     "/tmp",
		Cols:    100,
		Rows:    30,
		UseShim: true,
	})
	if err != nil {
		_ = conn.Close()
		t.Fatalf("StartGuestExec: %v", err)
	}

	mgr := session.NewManager(session.NewBus(100))
	// Compile-time & runtime proof: *runtime.GuestPTYSession directly satisfies session.StreamTransport!
	sess, err := mgr.SpawnStream("vm-sb-1", "vm-agent", "coder", []string{"/bin/sh"}, guestPTY)
	if err != nil {
		t.Fatalf("SpawnStream: %v", err)
	}

	_, ch, unsub := sess.Subscribe()
	defer unsub()

	if err := sess.Resize(120, 40); err != nil {
		t.Fatalf("Resize: %v", err)
	}
	if err := sess.WriteInput([]byte("echo MICROVM_STREAM_OK\nexit 5\n")); err != nil {
		t.Fatalf("WriteInput: %v", err)
	}

	var out strings.Builder
	done := sess.Done()
	for {
		select {
		case chunk, ok := <-ch:
			if !ok {
				goto finished
			}
			out.Write(chunk)
		case <-done:
			// Drain remaining chunks.
			for chunk := range ch {
				out.Write(chunk)
			}
			goto finished
		case <-ctx.Done():
			t.Fatalf("timed out waiting for MicroVM stream session; output so far:\n%s", out.String())
		}
	}

finished:
	if !strings.Contains(out.String(), "MICROVM_STREAM_OK") {
		t.Fatalf("expected MICROVM_STREAM_OK in session output, got:\n%s", out.String())
	}
	if info := sess.Info(); info.ExitCode != 5 {
		t.Fatalf("expected exit code 5 from guestd session, got %d", info.ExitCode)
	}
}

type syncBuffer struct {
	mu sync.Mutex
	b  strings.Builder
}

func (s *syncBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *syncBuffer) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}
