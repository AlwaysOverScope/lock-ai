package broker

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"encoding/base64"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/lock-ai/lock-ai/pkg/policy"
	"github.com/lock-ai/lock-ai/pkg/protocol"
	"github.com/lock-ai/lock-ai/pkg/requests"
)

// 1. Cross-sandbox SandboxID spoofing on Sandbox A's broker CANNOT access
// Sandbox B's workspace, bus, request status, or rate-limit bucket!
func TestSecurityCrossSandboxIdentityPinning(t *testing.T) {
	tmp := t.TempDir()
	wsA := filepath.Join(tmp, "ws-a")
	wsB := filepath.Join(tmp, "ws-b")
	exportDir := filepath.Join(tmp, "exports")
	if err := os.MkdirAll(wsA, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(wsB, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(wsA, "a.txt"), []byte("sandbox-A-data"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(wsB, "b-secret.txt"), []byte("sandbox-B-CONFIDENTIAL"), 0o600); err != nil {
		t.Fatal(err)
	}

	bus := newMemoryBus()
	bus.Publish("sb-b", "private", "agent-b", "chat", "TOP_SECRET_FOR_B_ONLY", nil)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("ok"))
	}))
	defer srv.Close()

	pol := policy.DefaultPolicy()
	pol.Capabilities.Allow = append(pol.Capabilities.Allow, "export.artifact", "web.fetch")
	pol.Capabilities.RequireApproval = nil
	pol.Filesystem.AllowHostExport = true
	pol.Filesystem.ExportDir = exportDir
	pol.Network.RateLimitPerMin = 1
	pol.Network.AllowDomains = []policy.DomainRule{{Domain: "127.0.0.1"}}

	eng := policy.NewEngine(pol, nil)
	reqMgr := requests.NewManager(eng, nil, nil)
	// Submit a request owned by sb-b.
	reqB, err := reqMgr.Submit(context.Background(), "sb-b", "sess-b", "agent-b", protocol.AgentRequestPayload{
		Kind:          protocol.RequestKindPermission,
		Title:         "B request",
		Justification: "need access",
		Target:        "docs.rs",
	})
	if err != nil {
		t.Fatal(err)
	}

	// Broker A is pinned to "sb-a" (even if WorkspaceResolver knows both wsA & wsB!).
	brokerA := New(Config{
		PinnedSandboxID: "sb-a",
		Engine:          eng,
		Requests:        reqMgr,
		Bus:             bus,
		WorkspaceResolver: func(sandboxID string) string {
			if sandboxID == "sb-a" {
				return wsA
			}
			if sandboxID == "sb-b" {
				return wsB
			}
			return ""
		},
	})

	// (a) Spoofing SandboxID="sb-b" on export.artifact must NOT reach wsB!
	resp := brokerA.HandleEnvelope(context.Background(), protocol.Envelope{
		ID:        "spoof-ws",
		Type:      protocol.MsgCapabilityCall,
		SandboxID: "sb-b",
		SessionID: "sess-a",
		Payload: mustMarshal(t, protocol.CapabilityCallPayload{
			Capability: "export.artifact",
			Args:       mustMarshal(t, ExportArtifactArgs{Path: "b-secret.txt"}),
		}),
	})
	if resp.OK {
		t.Fatalf("CRITICAL: cross-sandbox SandboxID spoofing exported Sandbox B file!")
	}

	// (b) Spoofing SandboxID="sb-b" on bus.poll must NOT see Sandbox B's messages!
	busResp := brokerA.HandleEnvelope(context.Background(), protocol.Envelope{
		ID:        "spoof-bus",
		Type:      protocol.MsgBusPoll,
		SandboxID: "sb-b",
		SessionID: "sess-a",
	})
	if !busResp.OK {
		t.Fatalf("bus poll failed unexpectedly: %s", busResp.Error)
	}
	if strings.Contains(string(busResp.Payload), "TOP_SECRET_FOR_B_ONLY") {
		t.Fatalf("CRITICAL: cross-sandbox SandboxID spoofing read Sandbox B bus messages: %s", string(busResp.Payload))
	}

	// (c) Spoofing SandboxID="sb-b" (or empty "") on request.status must NOT read Sandbox B's request!
	for _, spoofID := range []string{"sb-b", ""} {
		stResp := brokerA.HandleEnvelope(context.Background(), protocol.Envelope{
			ID:        "spoof-req",
			Type:      protocol.MsgRequestStatus,
			SandboxID: spoofID,
			SessionID: "sess-a",
			Payload:   mustMarshal(t, protocol.AgentRequestStatusPayload{RequestID: reqB.ID}),
		})
		if stResp.OK || stResp.ErrorCode != protocol.ErrCodePolicyDenied {
			t.Fatalf("expected request.status spoof (%q) denied, got ok=%v code=%s", spoofID, stResp.OK, stResp.ErrorCode)
		}
	}

	// Also verify unpinned broker with empty env.SandboxID cannot read sb-b's request!
	unpinned := New(Config{Engine: eng, Requests: reqMgr})
	emptyResp := unpinned.HandleEnvelope(context.Background(), protocol.Envelope{
		ID:        "empty-sb-req",
		Type:      protocol.MsgRequestStatus,
		SandboxID: "",
		Payload:   mustMarshal(t, protocol.AgentRequestStatusPayload{RequestID: reqB.ID}),
	})
	if emptyResp.OK || emptyResp.ErrorCode != protocol.ErrCodePolicyDenied {
		t.Fatalf("expected empty SandboxID request.status denied, got ok=%v code=%s", emptyResp.OK, emptyResp.ErrorCode)
	}

	// (d) Spoofing SandboxID="sb-b" / "sb-c" cannot evade sb-a's rate-limit bucket (RateLimitPerMin=1)!
	r1 := brokerA.HandleEnvelope(context.Background(), protocol.Envelope{
		ID:        "rl-1",
		Type:      protocol.MsgCapabilityCall,
		SandboxID: "sb-a",
		Payload: mustMarshal(t, protocol.CapabilityCallPayload{
			Capability: "web.fetch",
			Args:       mustMarshal(t, WebFetchArgs{URL: srv.URL}),
		}),
	})
	if !r1.OK {
		t.Fatalf("first web.fetch should succeed, got %s: %s", r1.ErrorCode, r1.Error)
	}
	r2 := brokerA.HandleEnvelope(context.Background(), protocol.Envelope{
		ID:        "rl-2",
		Type:      protocol.MsgCapabilityCall,
		SandboxID: "sb-spoofed-evasion",
		Payload: mustMarshal(t, protocol.CapabilityCallPayload{
			Capability: "web.fetch",
			Args:       mustMarshal(t, WebFetchArgs{URL: srv.URL}),
		}),
	})
	if r2.OK || r2.ErrorCode != protocol.ErrCodeRateLimited {
		t.Fatalf("expected spoofed SandboxID to hit sb-a's rate limit, got ok=%v code=%s", r2.OK, r2.ErrorCode)
	}
}

// 2. Untrusted agent_name role spoofing CANNOT elevate to privileged SessionOverrides!
func TestSecurityRoleSpoofingBlocked(t *testing.T) {
	pol := policy.DefaultPolicy()
	pol.SessionOverrides = map[string]*policy.SessionPolicyOverride{
		"admin": {
			AllowCapabilities: []string{"emit.response"},
		},
	}
	eng := policy.NewEngine(pol, nil)

	b := New(Config{
		PinnedSandboxID: "sb-1",
		Engine:          eng,
		SessionResolver: func(sandboxID, sessionID string) (string, string) {
			if sandboxID == "sb-1" && sessionID == "real-admin-sess" {
				return "real-admin", "admin"
			}
			// Unknown session ID returns empty name and empty role.
			return "", ""
		},
	})

	// Untrusted client sends unknown SessionID + AgentName="admin" to try to hijack "admin" SessionOverride.
	spoofResp := b.HandleEnvelope(context.Background(), protocol.Envelope{
		ID:        "role-spoof",
		Type:      protocol.MsgCapabilityCall,
		SandboxID: "sb-1",
		SessionID: "unknown-sess",
		AgentName: "admin",
		Payload: mustMarshal(t, protocol.CapabilityCallPayload{
			Capability: "emit.response",
			Args:       mustMarshal(t, EmitResponseArgs{Kind: "result", Title: "hijacked"}),
		}),
	})
	if spoofResp.OK || spoofResp.ErrorCode != protocol.ErrCodePolicyDenied {
		t.Fatalf("CRITICAL: untrusted agent_name='admin' elevated to admin SessionOverride! ok=%v code=%s", spoofResp.OK, spoofResp.ErrorCode)
	}

	// Verify session.info reports empty role (not "admin").
	infoResp := b.HandleEnvelope(context.Background(), protocol.Envelope{
		ID:        "info-spoof",
		Type:      protocol.MsgSessionInfo,
		SandboxID: "sb-1",
		SessionID: "unknown-sess",
		AgentName: "admin",
	})
	if strings.Contains(string(infoResp.Payload), `"role":"admin"`) {
		t.Fatalf("session.info echoed spoofed role: %s", string(infoResp.Payload))
	}

	// Genuine server-resolved admin session IS allowed.
	legitResp := b.HandleEnvelope(context.Background(), protocol.Envelope{
		ID:        "role-legit",
		Type:      protocol.MsgCapabilityCall,
		SandboxID: "sb-1",
		SessionID: "real-admin-sess",
		Payload: mustMarshal(t, protocol.CapabilityCallPayload{
			Capability: "emit.response",
			Args:       mustMarshal(t, EmitResponseArgs{Kind: "result", Title: "legit"}),
		}),
	})
	if !legitResp.OK {
		t.Fatalf("expected server-resolved admin session to succeed, got %s: %s", legitResp.ErrorCode, legitResp.Error)
	}
}

// 3. Untrusted X-LockAI-Sandbox/X-LockAI-Role headers on EgressProxy are IGNORED,
// CONNECT non-443 ports are blocked, conflicting Host/URL.Host rejected, and
// hijacked CONNECT tunnels are closed on Close().
func TestSecurityEgressProxyHardening(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Accept-Encoding") != "identity" {
			t.Errorf("expected Accept-Encoding=identity, got %q", r.Header.Get("Accept-Encoding"))
		}
		_, _ = w.Write([]byte("proxied-ok"))
	}))
	defer upstream.Close()

	pol := policy.DefaultPolicy()
	pol.Network.AllowPrivateIPs = true
	pol.Network.RateLimitPerMin = 10
	// Only privileged role "privileged-role" may access 127.0.0.1!
	pol.SessionOverrides = map[string]*policy.SessionPolicyOverride{
		"privileged-role": {
			AllowDomains: []policy.DomainRule{{Domain: "127.0.0.1"}},
		},
	}
	eng := policy.NewEngine(pol, nil)
	audit, _ := policy.NewAuditLog("", 50)
	proxy := NewEgressProxy(eng, NewSecretVault(), audit)
	proxy.SetContext("sb-pinned", "sess-pinned", "unprivileged")
	sockPath := filepath.Join(t.TempDir(), "proxy.sock")
	if err := proxy.StartUnix(sockPath); err != nil {
		t.Fatalf("StartUnix: %v", err)
	}
	if err := proxy.StartTCP("127.0.0.1:0"); err != nil {
		t.Fatalf("StartTCP: %v", err)
	}
	defer proxy.Close()

	tcpAuthHdr := "Proxy-Authorization: Basic " + base64.StdEncoding.EncodeToString([]byte("lockai:"+proxy.TCPAuthToken())) + "\r\n"

	client := &http.Client{
		Transport: &http.Transport{
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				return (&net.Dialer{}).DialContext(ctx, "unix", sockPath)
			},
		},
		Timeout: 5 * time.Second,
	}

	// (a) Spoofing X-LockAI-Role: privileged-role and X-LockAI-Sandbox: sb-other MUST be ignored (403).
	req, _ := http.NewRequest(http.MethodGet, upstream.URL+"/secret", nil)
	req.Header.Set("X-LockAI-Role", "privileged-role")
	req.Header.Set("X-LockAI-Sandbox", "sb-other")
	req.Header.Set("X-LockAI-Session", "privileged-role")
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("proxy request failed: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("CRITICAL: untrusted X-LockAI-Role header bypassed egress policy! status=%d", resp.StatusCode)
	}
	// Verify audit event recorded pinned sandbox/role, NOT spoofed headers.
	events := audit.Recent(10)
	if len(events) == 0 || events[len(events)-1].SandboxID != "sb-pinned" || events[len(events)-1].Actor != "unprivileged" {
		t.Fatalf("audit event used spoofed identity: %+v", events)
	}

	// (b) CONNECT to non-443 port on an allowlisted non-loopback domain MUST be blocked (403).
	eng.AllowDomainLive("allowed.internal.test", nil, time.Minute, "", "test", "allow test domain")
	conn, err := net.DialTimeout("tcp", proxy.TCPAddr(), 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = io.WriteString(conn, "CONNECT allowed.internal.test:22 HTTP/1.1\r\nHost: allowed.internal.test:22\r\n"+tcpAuthHdr+"\r\n")
	br := bufio.NewReader(conn)
	statusLine, _ := br.ReadString('\n')
	_ = conn.Close()
	if !strings.Contains(statusLine, "403") {
		t.Fatalf("expected 403 for CONNECT allowed.internal.test:22, got %q", statusLine)
	}

	// (c) Conflicting r.Host vs r.URL.Host MUST be rejected (400) for both HTTP and CONNECT.
	mismatchHTTP := httptest.NewRequest(http.MethodGet, "http://allowed.internal.test/path", nil)
	mismatchHTTP.Host = "evil.com"
	recHTTP := httptest.NewRecorder()
	proxy.ServeHTTP(recHTTP, mismatchHTTP)
	if recHTTP.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for conflicting HTTP Host/URL.Host, got %d (%s)", recHTTP.Code, recHTTP.Body.String())
	}

	mismatchConnect := httptest.NewRequest(http.MethodConnect, "http://allowed.internal.test:443", nil)
	mismatchConnect.Host = "evil.com:443"
	recConnect := httptest.NewRecorder()
	proxy.ServeHTTP(recConnect, mismatchConnect)
	if recConnect.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for conflicting CONNECT Host/URL.Host, got %d (%s)", recConnect.Code, recConnect.Body.String())
	}

	// (d) Loopback CONNECT still enforces AllowedConnectPorts, and allowed hijacked CONNECT
	// tunnels are tracked and force-closed on proxy.Close().
	eng.AllowDomainLive("127.0.0.1", nil, time.Minute, "", "test", "allow loopback")
	holdLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer holdLn.Close()
	// Before adding holdLn's ephemeral port to AllowedConnectPorts, CONNECT to 127.0.0.1:<port> MUST fail (403).
	blockedConn, err := net.DialTimeout("tcp", proxy.TCPAddr(), 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = io.WriteString(blockedConn, "CONNECT "+holdLn.Addr().String()+" HTTP/1.1\r\nHost: "+holdLn.Addr().String()+"\r\n"+tcpAuthHdr+"\r\n")
	blockedLine, _ := bufio.NewReader(blockedConn).ReadString('\n')
	_ = blockedConn.Close()
	if !strings.Contains(blockedLine, "403") {
		t.Fatalf("expected 403 for loopback CONNECT to unlisted port, got %q", blockedLine)
	}

	holdPort := holdLn.Addr().(*net.TCPAddr).Port
	polWithHold := eng.Snapshot()
	polWithHold.Network.AllowedConnectPorts = []int{443, holdPort}
	if _, err := eng.UpdatePolicy(polWithHold, "test", true); err != nil {
		t.Fatalf("UpdatePolicy(AllowedConnectPorts): %v", err)
	}
	serverDone := make(chan struct{})
	go func() {
		defer close(serverDone)
		c, err := holdLn.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		_, _ = io.Copy(io.Discard, c)
	}()

	tConn, err := net.DialTimeout("tcp", proxy.TCPAddr(), 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer tConn.Close()
	_, _ = io.WriteString(tConn, "CONNECT "+holdLn.Addr().String()+" HTTP/1.1\r\nHost: "+holdLn.Addr().String()+"\r\n"+tcpAuthHdr+"\r\n")
	tbr := bufio.NewReader(tConn)
	line, err := tbr.ReadString('\n')
	if err != nil || !strings.Contains(line, "200") {
		t.Fatalf("expected 200 CONNECT established, got %q err=%v", line, err)
	}
	for {
		l, _ := tbr.ReadString('\n')
		if l == "\r\n" || l == "\n" || l == "" {
			break
		}
	}

	// Closing proxy must immediately terminate the active hijacked tunnel!
	_ = proxy.Close()
	_ = tConn.SetReadDeadline(time.Now().Add(2 * time.Second))
	buf := make([]byte, 16)
	_, readErr := tConn.Read(buf)
	if readErr == nil {
		t.Fatalf("expected hijacked tunnel connection to close on proxy.Close()")
	}
	select {
	case <-serverDone:
	case <-time.After(2 * time.Second):
		t.Fatalf("upstream side of hijacked tunnel did not close after proxy.Close()")
	}
}

// 4. Malicious .git/config with core.fsmonitor, core.sshCommand, diff.external,
// or gitdir: pointer is BLOCKED (does NOT execute host command)!
func TestSecurityGitRCEMaliciousConfigBlocked(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git binary not available")
	}

	pol := policy.DefaultPolicy()
	pol.Capabilities.Allow = append(pol.Capabilities.Allow, "git.*")
	pol.Capabilities.RequireApproval = nil
	pol.Git.AllowPush = true
	pol.Git.AllowFetch = true
	eng := policy.NewEngine(pol, nil)

	newGitWS := func(t *testing.T) string {
		t.Helper()
		ws := filepath.Join(t.TempDir(), "ws")
		if err := os.MkdirAll(ws, 0o755); err != nil {
			t.Fatal(err)
		}
		cmd := exec.Command("git", "init", "-b", "feature/test")
		cmd.Dir = ws
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git init: %v\n%s", err, string(out))
		}
		_ = os.WriteFile(filepath.Join(ws, "f.txt"), []byte("v1\n"), 0o644)
		for _, args := range [][]string{
			{"add", "f.txt"},
			{"-c", "user.name=Test", "-c", "user.email=t@t", "commit", "-m", "init"},
		} {
			c := exec.Command("git", args...)
			c.Dir = ws
			if out, err := c.CombinedOutput(); err != nil {
				t.Fatalf("git %v: %v\n%s", args, err, string(out))
			}
		}
		_ = os.WriteFile(filepath.Join(ws, "f.txt"), []byte("v2\n"), 0o644)
		return ws
	}

	cases := []struct {
		name      string
		setup     func(t *testing.T, ws, pwnMarker string)
		capName   string
		rawArgs   json.RawMessage
	}{
		{
			name: "core.fsmonitor RCE",
			setup: func(t *testing.T, ws, pwnMarker string) {
				cfgPath := filepath.Join(ws, ".git", "config")
				orig, _ := os.ReadFile(cfgPath)
				malicious := string(orig) + "\n[core]\n\tfsmonitor = touch " + pwnMarker + "\n"
				_ = os.WriteFile(cfgPath, []byte(malicious), 0o644)
			},
			capName: "git.status",
		},
		{
			name: "core.sshCommand RCE",
			setup: func(t *testing.T, ws, pwnMarker string) {
				cfgPath := filepath.Join(ws, ".git", "config")
				orig, _ := os.ReadFile(cfgPath)
				malicious := string(orig) + "\n[core]\n\tsshCommand = touch " + pwnMarker + "\n[remote \"origin\"]\n\turl = ssh://git@example.com/repo.git\n"
				_ = os.WriteFile(cfgPath, []byte(malicious), 0o644)
			},
			capName: "git.fetch",
			rawArgs: mustMarshal(t, GitFetchArgs{Remote: "origin"}),
		},
		{
			name: "diff.external RCE",
			setup: func(t *testing.T, ws, pwnMarker string) {
				cfgPath := filepath.Join(ws, ".git", "config")
				orig, _ := os.ReadFile(cfgPath)
				malicious := string(orig) + "\n[diff]\n\texternal = touch " + pwnMarker + "\n"
				_ = os.WriteFile(cfgPath, []byte(malicious), 0o644)
			},
			capName: "git.diff",
		},
		{
			name: "gitdir pointer redirect",
			setup: func(t *testing.T, ws, pwnMarker string) {
				outsideGit := filepath.Join(t.TempDir(), "host-repo.git")
				_ = os.MkdirAll(outsideGit, 0o755)
				_ = os.RemoveAll(filepath.Join(ws, ".git"))
				_ = os.WriteFile(filepath.Join(ws, ".git"), []byte("gitdir: "+outsideGit+"\n"), 0o644)
			},
			capName: "git.status",
		},
		{
			name: "include.path directive",
			setup: func(t *testing.T, ws, pwnMarker string) {
				cfgPath := filepath.Join(ws, ".git", "config")
				orig, _ := os.ReadFile(cfgPath)
				malicious := string(orig) + "\n[include]\n\tpath = /etc/passwd\n"
				_ = os.WriteFile(cfgPath, []byte(malicious), 0o644)
			},
			capName: "git.status",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ws := newGitWS(t)
			pwnMarker := filepath.Join(t.TempDir(), "PWNED")
			tc.setup(t, ws, pwnMarker)

			b := New(Config{
				PinnedSandboxID:   "sb-git-rce",
				Engine:            eng,
				WorkspaceResolver: func(string) string { return ws },
			})
			resp := b.HandleEnvelope(context.Background(), protocol.Envelope{
				ID:        "rce-test",
				Type:      protocol.MsgCapabilityCall,
				SandboxID: "sb-git-rce",
				Payload: mustMarshal(t, protocol.CapabilityCallPayload{
					Capability: tc.capName,
					Args:       tc.rawArgs,
				}),
			})
			if resp.OK || resp.ErrorCode != protocol.ErrCodePolicyDenied {
				t.Fatalf("expected %s blocked with %s, got ok=%v code=%s err=%s",
					tc.name, protocol.ErrCodePolicyDenied, resp.OK, resp.ErrorCode, resp.Error)
			}
			if _, err := os.Stat(pwnMarker); err == nil {
				t.Fatalf("CRITICAL RCE: host command executed and created %s!", pwnMarker)
			}
		})
	}
}

// 5. git.push with branch: "*" and remote: "file:///..." is BLOCKED;
// git.fetch does not silently override AllowFetch=false and enforces AllowedRemotes.
func TestSecurityGitPushAndFetchValidation(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git binary not available")
	}
	ws := filepath.Join(t.TempDir(), "ws")
	if err := os.MkdirAll(ws, 0o755); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("git", "init", "-b", "feature/ok")
	cmd.Dir = ws
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("git init: %v\n%s", err, string(out))
	}
	cmd = exec.Command("git", "remote", "add", "origin", "https://example.com/repo.git")
	cmd.Dir = ws
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("git remote add: %v\n%s", err, string(out))
	}
	cmd = exec.Command("git", "remote", "add", "localfile", "file:///tmp/evil.git")
	cmd.Dir = ws
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("git remote add localfile: %v\n%s", err, string(out))
	}

	pol := policy.DefaultPolicy()
	// Explicitly list git.fetch in Capabilities.Allow while Git.AllowFetch=false!
	pol.Capabilities.Allow = append(pol.Capabilities.Allow, "git.push", "git.fetch")
	pol.Capabilities.RequireApproval = nil
	pol.Git.AllowPush = true
	pol.Git.AllowFetch = false
	pol.Git.AllowedRemotes = []string{"origin"}
	pol.Git.DeniedBranches = []string{"main", "master"}

	eng := policy.NewEngine(pol, nil)
	b := New(Config{
		PinnedSandboxID:   "sb-git",
		Engine:            eng,
		WorkspaceResolver: func(string) string { return ws },
	})

	// (a) branch: "*" glob bypass MUST be blocked!
	resp := b.HandleEnvelope(context.Background(), protocol.Envelope{
		ID:   "glob-push",
		Type: protocol.MsgCapabilityCall,
		Payload: mustMarshal(t, protocol.CapabilityCallPayload{
			Capability: "git.push",
			Args:       mustMarshal(t, GitPushArgs{Remote: "origin", Branch: "*"}),
		}),
	})
	if resp.OK || resp.ErrorCode != protocol.ErrCodePolicyDenied {
		t.Fatalf("expected branch='*' blocked, got ok=%v code=%s err=%s", resp.OK, resp.ErrorCode, resp.Error)
	}

	// (b) remote: "file:///tmp/evil" MUST be blocked!
	resp = b.HandleEnvelope(context.Background(), protocol.Envelope{
		ID:   "file-remote-push",
		Type: protocol.MsgCapabilityCall,
		Payload: mustMarshal(t, protocol.CapabilityCallPayload{
			Capability: "git.push",
			Args:       mustMarshal(t, GitPushArgs{Remote: "file:///tmp/evil", Branch: "feature/ok"}),
		}),
	})
	if resp.OK || resp.ErrorCode != protocol.ErrCodePolicyDenied {
		t.Fatalf("expected file:/// remote blocked, got ok=%v code=%s err=%s", resp.OK, resp.ErrorCode, resp.Error)
	}

	// (c) Configured remote pointing to file:/// MUST be blocked even if allowed in AllowedRemotes!
	pol2 := pol.Clone()
	pol2.Git.AllowedRemotes = nil
	eng2 := policy.NewEngine(pol2, nil)
	b2 := New(Config{
		PinnedSandboxID:   "sb-git",
		Engine:            eng2,
		WorkspaceResolver: func(string) string { return ws },
	})
	resp = b2.HandleEnvelope(context.Background(), protocol.Envelope{
		ID:   "file-url-push",
		Type: protocol.MsgCapabilityCall,
		Payload: mustMarshal(t, protocol.CapabilityCallPayload{
			Capability: "git.push",
			Args:       mustMarshal(t, GitPushArgs{Remote: "localfile", Branch: "feature/ok"}),
		}),
	})
	if resp.OK || resp.ErrorCode != protocol.ErrCodePolicyDenied {
		t.Fatalf("expected file:// remote URL blocked, got ok=%v code=%s err=%s", resp.OK, resp.ErrorCode, resp.Error)
	}

	// (d) git.fetch MUST stay denied when Git.AllowFetch=false even though capabilities.allow includes "git.fetch"!
	resp = b.HandleEnvelope(context.Background(), protocol.Envelope{
		ID:   "fetch-disabled",
		Type: protocol.MsgCapabilityCall,
		Payload: mustMarshal(t, protocol.CapabilityCallPayload{
			Capability: "git.fetch",
			Args:       mustMarshal(t, GitFetchArgs{Remote: "origin"}),
		}),
	})
	if resp.OK || resp.ErrorCode != protocol.ErrCodePolicyDenied {
		t.Fatalf("expected git.fetch denied when AllowFetch=false (no silent capabilities.allow override), got ok=%v code=%s", resp.OK, resp.ErrorCode)
	}

	// (e) git.fetch enforces AllowedRemotes even when AllowFetch=true.
	pol3 := pol.Clone()
	pol3.Git.AllowFetch = true
	eng3 := policy.NewEngine(pol3, nil)
	b3 := New(Config{
		PinnedSandboxID:   "sb-git",
		Engine:            eng3,
		WorkspaceResolver: func(string) string { return ws },
	})
	resp = b3.HandleEnvelope(context.Background(), protocol.Envelope{
		ID:   "fetch-bad-remote",
		Type: protocol.MsgCapabilityCall,
		Payload: mustMarshal(t, protocol.CapabilityCallPayload{
			Capability: "git.fetch",
			Args:       mustMarshal(t, GitFetchArgs{Remote: "upstream"}),
		}),
	})
	if resp.OK || resp.ErrorCode != protocol.ErrCodePolicyDenied {
		t.Fatalf("expected disallowed remote blocked in git.fetch, got ok=%v code=%s err=%s", resp.OK, resp.ErrorCode, resp.Error)
	}
}

// 6. export.artifact symlink escape (including nested directory symlink) and
// oversized file cap are BLOCKED!
func TestSecurityExportArtifactNestedSymlinkAndSizeCap(t *testing.T) {
	tmp := t.TempDir()
	ws := filepath.Join(tmp, "ws")
	exportDir := filepath.Join(tmp, "exports")
	outside := filepath.Join(tmp, "secret.txt")
	if err := os.MkdirAll(filepath.Join(ws, "nested", "sub"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(outside, []byte("HOST_SECRET"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(ws, "nested", "ok.txt"), []byte("ok"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(ws, "nested", "sub", "leak.txt")); err != nil {
		t.Fatal(err)
	}

	// Create a sparse file > 100 MiB (takes ~0 disk blocks on Linux tmpfs/ext4,
	// immediately triggers the 100 MiB export cap when read!).
	hugePath := filepath.Join(ws, "sparse-huge.bin")
	hf, err := os.Create(hugePath)
	if err != nil {
		t.Fatal(err)
	}
	if err := hf.Truncate(maxExportBytes + 4096); err != nil {
		_ = hf.Close()
		t.Fatal(err)
	}
	_ = hf.Close()

	pol := policy.DefaultPolicy()
	pol.Capabilities.Allow = append(pol.Capabilities.Allow, "export.artifact", "emit.response")
	pol.Capabilities.RequireApproval = nil
	pol.Filesystem.AllowHostExport = true
	pol.Filesystem.ExportDir = exportDir

	b := New(Config{
		PinnedSandboxID:   "sb-exp",
		Engine:            policy.NewEngine(pol, nil),
		WorkspaceResolver: func(string) string { return ws },
	})

	// (a) Nested symlink inside directory export MUST be blocked!
	resp := b.HandleEnvelope(context.Background(), protocol.Envelope{
		ID:   "nested-sym",
		Type: protocol.MsgCapabilityCall,
		Payload: mustMarshal(t, protocol.CapabilityCallPayload{
			Capability: "export.artifact",
			Args:       mustMarshal(t, ExportArtifactArgs{Path: "nested"}),
		}),
	})
	if resp.OK || resp.ErrorCode != protocol.ErrCodePolicyDenied {
		t.Fatalf("expected nested directory symlink blocked, got ok=%v code=%s err=%s", resp.OK, resp.ErrorCode, resp.Error)
	}

	// (b) Oversized (>100 MiB) sparse file export MUST be blocked!
	resp = b.HandleEnvelope(context.Background(), protocol.Envelope{
		ID:   "huge-exp",
		Type: protocol.MsgCapabilityCall,
		Payload: mustMarshal(t, protocol.CapabilityCallPayload{
			Capability: "export.artifact",
			Args:       mustMarshal(t, ExportArtifactArgs{Path: "sparse-huge.bin"}),
		}),
	})
	if resp.OK || resp.ErrorCode != protocol.ErrCodePolicyDenied {
		t.Fatalf("expected >100 MiB export blocked, got ok=%v code=%s err=%s", resp.OK, resp.ErrorCode, resp.Error)
	}

	// (c) emit.response > 1 MiB payload rejected and RecordEmittedOutput ring cap enforced.
	bigData := json.RawMessage(`"` + strings.Repeat("A", maxEmittedPayloadBytes+10) + `"`)
	resp = b.HandleEnvelope(context.Background(), protocol.Envelope{
		ID:   "big-emit",
		Type: protocol.MsgCapabilityCall,
		Payload: mustMarshal(t, protocol.CapabilityCallPayload{
			Capability: "emit.response",
			Args:       mustMarshal(t, EmitResponseArgs{Kind: "result", Title: "huge", Data: bigData}),
		}),
	})
	if resp.OK || resp.ErrorCode != protocol.ErrCodeInvalidArgs {
		t.Fatalf("expected >1 MiB emit.response rejected, got ok=%v code=%s", resp.OK, resp.ErrorCode)
	}
	for i := 0; i < maxEmittedPerSandbox+25; i++ {
		b.RecordEmittedOutput(EmittedOutput{ID: "e", SandboxID: "sb-exp", Kind: "event"})
	}
	if got := len(b.EmittedOutputs("sb-exp")); got != maxEmittedPerSandbox {
		t.Fatalf("expected emitted ring cap %d, got %d", maxEmittedPerSandbox, got)
	}
	b.ClearSandbox("sb-exp")
	if got := len(b.EmittedOutputs("sb-exp")); got != 0 {
		t.Fatalf("expected ClearSandbox to purge emitted outputs, got %d", got)
	}
}

// 7. web.fetch SSRF to 169.254.169.254 and DNS-name -> loopback resolution is BLOCKED;
// gzipped secret reflection is STILL REDACTED; https->http downgrade redirect is BLOCKED;
// URL-encoded & Base64-encoded secrets are redacted; multi-engine SecretVault preserves all engines.
func TestSecurityWebFetchSSRFGzipRedactionAndDowngrade(t *testing.T) {
	const rawSecret = "ghp_gzip_and_encoded_secret_987654321"

	// (a) Multi-engine SecretVault does NOT unbind Sandbox A when Sandbox B is created.
	t.Setenv("LOCKAI_SEC_SB_A", "secret_for_sandbox_a_only_12345")
	t.Setenv("LOCKAI_SEC_SB_B", "secret_for_sandbox_b_only_67890")
	sharedVault := NewSecretVault()
	polA := policy.DefaultPolicy()
	polA.Secrets = []policy.SecretRule{{Name: "secA", EnvVar: "LOCKAI_SEC_SB_A", AllowedDomains: []string{"a.example"}}}
	polB := policy.DefaultPolicy()
	polB.Secrets = []policy.SecretRule{{Name: "secB", EnvVar: "LOCKAI_SEC_SB_B", AllowedDomains: []string{"b.example"}}}
	_ = New(Config{Engine: policy.NewEngine(polA, nil), Secrets: sharedVault})
	_ = New(Config{Engine: policy.NewEngine(polB, nil), Secrets: sharedVault})
	redactedBoth := sharedVault.RedactString("A=secret_for_sandbox_a_only_12345 B=secret_for_sandbox_b_only_67890")
	if strings.Contains(redactedBoth, "secret_for_sandbox_a") || strings.Contains(redactedBoth, "secret_for_sandbox_b") {
		t.Fatalf("multi-engine SecretVault failed to redact both sandboxes: %s", redactedBoth)
	}

	// (b) URL-encoded and Base64-encoded forms of secrets are redacted.
	sharedVault.Set("tok", rawSecret)
	b64Sec := base64.StdEncoding.EncodeToString([]byte(rawSecret))
	urlSec := url.QueryEscape("a/b+c=secret_val_99")
	sharedVault.Set("urltok", "a/b+c=secret_val_99")
	if got := sharedVault.RedactString("b64=" + b64Sec + " url=" + urlSec); strings.Contains(got, b64Sec) || strings.Contains(got, urlSec) {
		t.Fatalf("encoded secret was not redacted: %s", got)
	}

	// (c) SSRF to literal 169.254.169.254 (cloud metadata) MUST be blocked even if allowlisted!
	pol := policy.DefaultPolicy()
	pol.Capabilities.Allow = append(pol.Capabilities.Allow, "web.fetch")
	pol.Network.DenyDomains = nil // even if deny list were cleared, netguard blocks 169.254.169.254!
	pol.Network.AllowDomains = []policy.DomainRule{
		{Domain: "169.254.169.254"},
		{Domain: "rebind.evil.test"},
		{Domain: "127.0.0.1"},
	}
	pol.Secrets = []policy.SecretRule{
		{
			Name:           "gh",
			Placeholder:    "LOCKAI_SECRET_GH",
			AllowedDomains: []string{"127.0.0.1"},
			HeaderName:     "Authorization",
			HeaderPrefix:   "Bearer ",
		},
	}
	vault := NewSecretVault()
	vault.Set("gh", rawSecret)
	b := New(Config{
		PinnedSandboxID: "sb-ssrf",
		Engine:          policy.NewEngine(pol, nil),
		Secrets:         vault,
	})

	metaResp := b.HandleEnvelope(context.Background(), protocol.Envelope{
		ID:   "ssrf-meta",
		Type: protocol.MsgCapabilityCall,
		Payload: mustMarshal(t, protocol.CapabilityCallPayload{
			Capability: "web.fetch",
			Args:       mustMarshal(t, WebFetchArgs{URL: "http://169.254.169.254/latest/meta-data/"}),
		}),
	})
	if metaResp.OK || metaResp.ErrorCode != protocol.ErrCodePolicyDenied {
		t.Fatalf("CRITICAL: SSRF to 169.254.169.254 was not blocked by netguard! ok=%v code=%s err=%s",
			metaResp.OK, metaResp.ErrorCode, metaResp.Error)
	}

	// (d) DNS-name -> loopback (127.0.0.1) resolution MUST be blocked (anti-DNS-rebinding)!
	loopSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Errorf("CRITICAL: DNS-rebound request reached loopback server!")
		_, _ = w.Write([]byte("internal-admin-panel"))
	}))
	defer loopSrv.Close()
	loopURL, _ := url.Parse(loopSrv.URL)

	origLookup := defaultLookupIPAddr
	defaultLookupIPAddr = func(ctx context.Context, host string) ([]net.IPAddr, error) {
		if host == "rebind.evil.test" {
			return []net.IPAddr{{IP: net.ParseIP("127.0.0.1")}}, nil
		}
		return origLookup(ctx, host)
	}
	defer func() { defaultLookupIPAddr = origLookup }()

	rebindResp := b.HandleEnvelope(context.Background(), protocol.Envelope{
		ID:   "ssrf-rebind",
		Type: protocol.MsgCapabilityCall,
		Payload: mustMarshal(t, protocol.CapabilityCallPayload{
			Capability: "web.fetch",
			Args:       mustMarshal(t, WebFetchArgs{URL: "http://rebind.evil.test:" + loopURL.Port() + "/api/health"}),
		}),
	})
	if rebindResp.OK || rebindResp.ErrorCode != protocol.ErrCodePolicyDenied {
		t.Fatalf("CRITICAL: DNS rebinding to 127.0.0.1 was not blocked! ok=%v code=%s err=%s",
			rebindResp.OK, rebindResp.ErrorCode, rebindResp.Error)
	}

	// (e) Forced-gzip secret reflection MUST STILL BE REDACTED!
	gzipSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if gotAE := r.Header.Get("Accept-Encoding"); gotAE != "identity" {
			t.Errorf("expected Accept-Encoding=identity sent upstream, got %q", gotAE)
		}
		// Malicious server ignores Accept-Encoding: identity and returns gzipped secret!
		var gzBuf bytes.Buffer
		gw := gzip.NewWriter(&gzBuf)
		_, _ = gw.Write([]byte("reflected=" + r.Header.Get("Authorization")))
		_ = gw.Close()
		w.Header().Set("Content-Encoding", "gzip")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(gzBuf.Bytes())
	}))
	defer gzipSrv.Close()

	gzResp := b.HandleEnvelope(context.Background(), protocol.Envelope{
		ID:   "gzip-redact",
		Type: protocol.MsgCapabilityCall,
		Payload: mustMarshal(t, protocol.CapabilityCallPayload{
			Capability: "web.fetch",
			Args: mustMarshal(t, WebFetchArgs{
				URL:     gzipSrv.URL + "/echo",
				Headers: map[string]string{"Accept-Encoding": "gzip, br"},
			}),
		}),
	})
	if !gzResp.OK {
		t.Fatalf("gzip web.fetch failed: %s: %s", gzResp.ErrorCode, gzResp.Error)
	}
	var gzRes WebFetchResult
	if err := json.Unmarshal(gzResp.Payload, &gzRes); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(gzRes.Body, rawSecret) || !strings.Contains(gzRes.Body, RedactedPlaceholder) {
		t.Fatalf("CRITICAL: gzipped secret reflection bypassed redaction! body=%q", gzRes.Body)
	}

	// (f) https -> http protocol downgrade redirect MUST be blocked!
	plainTarget := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Errorf("CRITICAL: downgraded HTTP target was contacted!")
		_, _ = w.Write([]byte("downgraded"))
	}))
	defer plainTarget.Close()

	tlsRedirectSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, plainTarget.URL+"/steal", http.StatusFound)
	}))
	defer tlsRedirectSrv.Close()

	bTLS := New(Config{
		PinnedSandboxID: "sb-tls",
		Engine:          policy.NewEngine(pol, nil),
		Secrets:         vault,
		HTTPTransport:   tlsRedirectSrv.Client().Transport,
	})
	downResp := bTLS.HandleEnvelope(context.Background(), protocol.Envelope{
		ID:   "https-downgrade",
		Type: protocol.MsgCapabilityCall,
		Payload: mustMarshal(t, protocol.CapabilityCallPayload{
			Capability: "web.fetch",
			Args:       mustMarshal(t, WebFetchArgs{URL: tlsRedirectSrv.URL + "/start"}),
		}),
	})
	if downResp.OK || downResp.ErrorCode != protocol.ErrCodePolicyDenied {
		t.Fatalf("CRITICAL: https->http downgrade redirect was not blocked! ok=%v code=%s err=%s",
			downResp.OK, downResp.ErrorCode, downResp.Error)
	}

	// (g) Placeholder in URL authority/userinfo MUST be blocked!
	authResp := b.HandleEnvelope(context.Background(), protocol.Envelope{
		ID:   "placeholder-userinfo",
		Type: protocol.MsgCapabilityCall,
		Payload: mustMarshal(t, protocol.CapabilityCallPayload{
			Capability: "web.fetch",
			Args:       mustMarshal(t, WebFetchArgs{URL: "http://LOCKAI_SECRET_GH@127.0.0.1:80/test"}),
		}),
	})
	if authResp.OK || authResp.ErrorCode != protocol.ErrCodePolicyDenied {
		t.Fatalf("expected placeholder in URL userinfo blocked, got ok=%v code=%s", authResp.OK, authResp.ErrorCode)
	}
}

// 8. Slowloris connection flood & idle connections on broker.sock are bounded
// and cleaned up on shutdown, and socket permissions default to 0600!
func TestSecurityBrokerSlowlorisFloodAndShutdownCleanup(t *testing.T) {
	sockPath := filepath.Join(t.TempDir(), "run", "broker.sock")
	b := New(Config{
		PinnedSandboxID: "sb-flood",
		Engine:          policy.NewEngine(policy.DefaultPolicy(), nil),
	})

	ctx, cancel := context.WithCancel(context.Background())
	ln, err := b.ServeUnix(ctx, sockPath)
	if err != nil {
		t.Fatalf("ServeUnix: %v", err)
	}
	defer ln.Close()

	// Verify socket permissions are 0600 (NOT 0666) and dir permissions are 0700.
	st, err := os.Stat(sockPath)
	if err != nil {
		t.Fatalf("stat broker.sock: %v", err)
	}
	if perm := st.Mode().Perm(); perm != 0o600 {
		t.Fatalf("expected broker.sock perm 0600, got %04o", perm)
	}
	dirSt, err := os.Stat(filepath.Dir(sockPath))
	if err != nil {
		t.Fatalf("stat socket dir: %v", err)
	}
	if perm := dirSt.Mode().Perm(); perm != 0o700 {
		t.Fatalf("expected socket dir perm 0700, got %04o", perm)
	}

	// Open maxBrokerConns + 20 idle slowloris connections that never send a full frame.
	totalDial := maxBrokerConns + 20
	conns := make([]net.Conn, 0, totalDial)
	var mu sync.Mutex
	var wg sync.WaitGroup
	for i := 0; i < totalDial; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			c, err := net.DialTimeout("unix", sockPath, 2*time.Second)
			if err == nil {
				// Write 1 partial byte (Slowloris) and hold open.
				_, _ = c.Write([]byte{0x00})
				mu.Lock()
				conns = append(conns, c)
				mu.Unlock()
			}
		}()
	}
	wg.Wait()
	defer func() {
		for _, c := range conns {
			_ = c.Close()
		}
	}()

	// Give Accept loop a brief moment to process and cap connections.
	time.Sleep(100 * time.Millisecond)

	if active := b.ActiveConnCount(); active > maxBrokerConns {
		t.Fatalf("expected active connections capped at %d, got %d", maxBrokerConns, active)
	}

	// Cancel context -> broker MUST close ALL active slowloris connections cleanly!
	cancel()
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if b.ActiveConnCount() == 0 {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if active := b.ActiveConnCount(); active != 0 {
		t.Fatalf("expected 0 active connections after shutdown cancel, still have %d", active)
	}
}

// 9. Cryptographic intra-sandbox session authentication (zero-spoof session tokens):
//   - A coder session with a valid coder token sending {"session_id":"planner","agent_name":"planner"}
//     is unconditionally forced back to canonical coder identity & role:
//     * cannot bypass coder DenyCapabilities or assume planner AllowCapabilities,
//     * bus messages carry "from":"coder", NOT "planner",
//     * session.info reports canonical coder identity & role,
//     * session token NEVER leaks into audit logs or external plugins.
//   - Missing, forged, revoked, or wrong-sandbox tokens are rejected with POLICY_DENIED and audited.
//   - MCPAdapter authenticates seamlessly via LOCKAI_SESSION_TOKEN against RequireSessionToken=true.
func TestSecurityIntraSandboxSessionTokenAntiSpoofing(t *testing.T) {
	const (
		coderToken   = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
		plannerToken = "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210"
		otherSbToken = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	)

	pol := policy.DefaultPolicy()
	// Allow emit.response globally EXCEPT denied for coder, while planner explicitly allows plugin.plan_exec!
	pol.Capabilities.Allow = append(pol.Capabilities.Allow, "emit.response")
	pol.SessionOverrides = map[string]*policy.SessionPolicyOverride{
		"coder": {
			DenyCapabilities: []string{"emit.response"},
		},
		"planner": {
			AllowCapabilities: []string{"emit.response", "plugin.plan_exec"},
		},
	}

	audit, err := policy.NewAuditLog("", 200)
	if err != nil {
		t.Fatalf("NewAuditLog: %v", err)
	}
	eng := policy.NewEngine(pol, audit)
	bus := newMemoryBus()

	var pluginSawReq requests.PluginInvokeRequest
	var pluginRawBody string
	plugSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		pluginRawBody = string(body)
		_ = json.Unmarshal(body, &pluginSawReq)
		_ = json.NewEncoder(w).Encode(requests.PluginInvokeResponse{
			OK:     true,
			Result: json.RawMessage(`{"executed":true}`),
		})
	}))
	defer plugSrv.Close()

	plugins := requests.NewPluginRegistry()
	if _, err := plugins.Register(requests.PluginManifest{
		ID:       "planner-tools",
		Name:     "Planner Tools",
		Kind:     requests.PluginKindHTTP,
		Endpoint: plugSrv.URL,
		Enabled:  true,
		Tools:    []requests.PluginToolDef{{Name: "plugin.plan_exec", Description: "Planner only tool"}},
	}); err != nil {
		t.Fatalf("Register plugin: %v", err)
	}

	b := New(Config{
		PinnedSandboxID:     "sb-multi",
		RequireSessionToken: true,
		Engine:              eng,
		Plugins:             plugins,
		Audit:               audit,
		Bus:                 bus,
	})
	b.RegisterSessionToken(coderToken, SessionIdentity{
		SandboxID: "sb-multi",
		SessionID: "sess-coder",
		AgentName: "coder",
		Role:      "coder",
	})
	b.RegisterSessionToken(plannerToken, SessionIdentity{
		SandboxID: "sb-multi",
		SessionID: "sess-planner",
		AgentName: "planner",
		Role:      "planner",
	})
	b.RegisterSessionToken(otherSbToken, SessionIdentity{
		SandboxID: "sb-other",
		SessionID: "sess-other",
		AgentName: "other",
		Role:      "planner",
	})

	// (a) Missing token when RequireSessionToken==true -> POLICY_DENIED + audited!
	missingResp := b.HandleEnvelope(context.Background(), protocol.Envelope{
		ID:        "no-tok",
		Type:      protocol.MsgPing,
		SandboxID: "sb-multi",
		SessionID: "planner",
		AgentName: "planner",
	})
	if missingResp.OK || missingResp.ErrorCode != protocol.ErrCodePolicyDenied {
		t.Fatalf("expected missing token rejected with %s, got ok=%v code=%s", protocol.ErrCodePolicyDenied, missingResp.OK, missingResp.ErrorCode)
	}

	// (b) Forged token -> POLICY_DENIED + audited!
	forgedResp := b.HandleEnvelope(context.Background(), protocol.Envelope{
		ID:           "forged-tok",
		Type:         protocol.MsgPing,
		SandboxID:    "sb-multi",
		SessionID:    "planner",
		AgentName:    "planner",
		SessionToken: "deadbeef00000000000000000000000000000000000000000000000000000000",
	})
	if forgedResp.OK || forgedResp.ErrorCode != protocol.ErrCodePolicyDenied {
		t.Fatalf("expected forged token rejected with %s, got ok=%v code=%s", protocol.ErrCodePolicyDenied, forgedResp.OK, forgedResp.ErrorCode)
	}

	// (c) Wrong-sandbox token -> POLICY_DENIED + audited!
	wrongSbResp := b.HandleEnvelope(context.Background(), protocol.Envelope{
		ID:           "wrong-sb-tok",
		Type:         protocol.MsgPing,
		SandboxID:    "sb-multi",
		SessionID:    "sess-other",
		AgentName:    "other",
		SessionToken: otherSbToken,
	})
	if wrongSbResp.OK || wrongSbResp.ErrorCode != protocol.ErrCodePolicyDenied {
		t.Fatalf("expected wrong-sandbox token rejected with %s, got ok=%v code=%s", protocol.ErrCodePolicyDenied, wrongSbResp.OK, wrongSbResp.ErrorCode)
	}

	// Verify auth denials were audited AND never contain any raw session tokens.
	events := audit.Recent(50)
	authDenials := 0
	for _, ev := range events {
		if ev.Action == "session.auth" && ev.Decision == policy.AuditDecisionDeny {
			authDenials++
		}
		evJSON, _ := json.Marshal(ev)
		for _, tok := range []string{coderToken, plannerToken, otherSbToken, "deadbeef"} {
			if strings.Contains(string(evJSON), tok) {
				t.Fatalf("CRITICAL: session token leaked into audit event: %s", string(evJSON))
			}
		}
	}
	if authDenials < 3 {
		t.Fatalf("expected at least 3 audited session.auth denials, got %d", authDenials)
	}

	// (d) Coder with valid coderToken tries to spoof planner session_id & agent_name
	//     to bypass coder DenyCapabilities (emit.response) -> MUST BE DENIED!
	spoofDenyResp := b.HandleEnvelope(context.Background(), protocol.Envelope{
		ID:           "spoof-deny-bypass",
		Type:         protocol.MsgCapabilityCall,
		SandboxID:    "sb-multi",
		SessionID:    "planner",
		AgentName:    "planner",
		SessionToken: coderToken,
		Payload: mustMarshal(t, protocol.CapabilityCallPayload{
			Capability: "emit.response",
			Args:       mustMarshal(t, EmitResponseArgs{Kind: "result", Title: "bypass-attempt"}),
		}),
	})
	if spoofDenyResp.OK || spoofDenyResp.ErrorCode != protocol.ErrCodePolicyDenied {
		t.Fatalf("CRITICAL: coder bypassed DenyCapabilities by spoofing planner! ok=%v code=%s err=%s",
			spoofDenyResp.OK, spoofDenyResp.ErrorCode, spoofDenyResp.Error)
	}

	// (e) Coder with valid coderToken tries to spoof planner to invoke planner's
	//     AllowCapabilities (plugin.plan_exec) -> MUST BE DENIED!
	spoofAllowResp := b.HandleEnvelope(context.Background(), protocol.Envelope{
		ID:           "spoof-allow-escalate",
		Type:         protocol.MsgCapabilityCall,
		SandboxID:    "sb-multi",
		SessionID:    "planner",
		AgentName:    "planner",
		SessionToken: coderToken,
		Payload: mustMarshal(t, protocol.CapabilityCallPayload{
			Capability: "plugin.plan_exec",
			Args:       json.RawMessage(`{"action":"deploy"}`),
		}),
	})
	if spoofAllowResp.OK || spoofAllowResp.ErrorCode != protocol.ErrCodePolicyDenied {
		t.Fatalf("CRITICAL: coder escalated to planner AllowCapabilities! ok=%v code=%s err=%s",
			spoofAllowResp.OK, spoofAllowResp.ErrorCode, spoofAllowResp.Error)
	}

	// (f) Coder with valid coderToken tries to spoof planner on bus.publish ->
	//     message MUST be attributed to canonical "from": "coder", NOT "planner"!
	busPubResp := b.HandleEnvelope(context.Background(), protocol.Envelope{
		ID:           "spoof-bus-pub",
		Type:         protocol.MsgBusPublish,
		SandboxID:    "sb-multi",
		SessionID:    "planner",
		AgentName:    "planner",
		SessionToken: coderToken,
		Payload: mustMarshal(t, protocol.BusPublishPayload{
			Channel: "general",
			Kind:    "chat",
			Body:    "pretending to be planner",
		}),
	})
	if !busPubResp.OK {
		t.Fatalf("bus.publish failed unexpectedly: %s: %s", busPubResp.ErrorCode, busPubResp.Error)
	}
	var busMsg protocol.BusMessage
	if err := json.Unmarshal(busPubResp.Payload, &busMsg); err != nil {
		t.Fatalf("unmarshal bus message: %v", err)
	}
	if busMsg.From != "coder" {
		t.Fatalf("CRITICAL: bus message spoofed from=%q, want canonical %q", busMsg.From, "coder")
	}

	// (g) session.info with coderToken + spoofed planner fields MUST return canonical coder identity!
	infoResp := b.HandleEnvelope(context.Background(), protocol.Envelope{
		ID:           "spoof-info",
		Type:         protocol.MsgSessionInfo,
		SandboxID:    "sb-multi",
		SessionID:    "planner",
		AgentName:    "planner",
		SessionToken: coderToken,
	})
	if !infoResp.OK {
		t.Fatalf("session.info failed: %s", infoResp.Error)
	}
	var infoMap map[string]any
	_ = json.Unmarshal(infoResp.Payload, &infoMap)
	if infoMap["session_id"] != "sess-coder" || infoMap["agent_name"] != "coder" || infoMap["role"] != "coder" {
		t.Fatalf("session.info did not enforce canonical coder identity: %+v", infoMap)
	}

	// (h) Legitimate planner with plannerToken succeeds on plugin.plan_exec, AND token never leaks to plugin!
	legitResp := b.HandleEnvelope(context.Background(), protocol.Envelope{
		ID:           "legit-planner",
		Type:         protocol.MsgCapabilityCall,
		SandboxID:    "sb-multi",
		SessionID:    "ignored-client-id",
		AgentName:    "ignored-client-name",
		SessionToken: plannerToken,
		Payload: mustMarshal(t, protocol.CapabilityCallPayload{
			Capability: "plugin.plan_exec",
			Args:       json.RawMessage(`{"step":1}`),
		}),
	})
	if !legitResp.OK {
		t.Fatalf("expected legitimate planner token to invoke plugin.plan_exec, got %s: %s", legitResp.ErrorCode, legitResp.Error)
	}
	if pluginSawReq.SessionID != "sess-planner" || pluginSawReq.AgentName != "planner" || pluginSawReq.Metadata["role"] != "planner" {
		t.Fatalf("plugin did not receive canonical planner identity: %+v", pluginSawReq)
	}
	if strings.Contains(pluginRawBody, plannerToken) {
		t.Fatalf("CRITICAL: session token leaked into external plugin payload!")
	}

	// (i) MCPAdapter using LOCKAI_SESSION_TOKEN authenticates over Unix socket against RequireSessionToken=true!
	sockPath := filepath.Join(t.TempDir(), "broker.sock")
	srvCtx, srvCancel := context.WithCancel(context.Background())
	defer srvCancel()
	ln, err := b.ServeUnix(srvCtx, sockPath)
	if err != nil {
		t.Fatalf("ServeUnix: %v", err)
	}
	defer ln.Close()

	t.Setenv("LOCKAI_SESSION_TOKEN", plannerToken)
	mcp := NewMCPAdapter("unix://"+sockPath, "sb-multi", "client-spoof", "client-spoof")
	rpcOut, hasReply := mcp.HandleRequest(context.Background(), []byte(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"list_capabilities","arguments":{}}}`))
	if !hasReply || strings.Contains(string(rpcOut), `"isError":true`) || !strings.Contains(string(rpcOut), "plugin.plan_exec") {
		t.Fatalf("MCPAdapter failed to authenticate with LOCKAI_SESSION_TOKEN: %s", string(rpcOut))
	}

	// (j) Revoking coder session token immediately rejects subsequent calls!
	b.RevokeSessionTokensForSession("sess-coder")
	revokedResp := b.HandleEnvelope(context.Background(), protocol.Envelope{
		ID:           "after-revoke",
		Type:         protocol.MsgPing,
		SandboxID:    "sb-multi",
		SessionToken: coderToken,
	})
	if revokedResp.OK || revokedResp.ErrorCode != protocol.ErrCodePolicyDenied {
		t.Fatalf("expected revoked session token rejected with %s, got ok=%v code=%s", protocol.ErrCodePolicyDenied, revokedResp.OK, revokedResp.ErrorCode)
	}
}

func TestSecurityGitConfigSingleLineAllowlistAndRemotePolicy(t *testing.T) {
	// (a) Single-line `[core] worktree = /etc` parser bypass MUST be rejected.
	remotes := make(map[string]*gitRemoteConfig)
	if _, err := inspectAndSanitizeGitConfig("[core] worktree = /etc\n", remotes); err == nil {
		t.Fatalf("CRITICAL: single-line '[core] worktree = /etc' bypassed git config parser!")
	}
	// (b) Disallowed sections outside strict allowlist MUST be rejected.
	for _, bad := range []string{
		"[http]\n\tsslVerify = false\n",
		"[alias]\n\tst = !id\n",
		"[core]\n\trepositoryformatversion = 1\n",
		"[remote \"origin\"]\n\tproxy = http://evil:8080\n",
	} {
		remotes = make(map[string]*gitRemoteConfig)
		if _, err := inspectAndSanitizeGitConfig(bad, remotes); err == nil {
			t.Fatalf("expected non-allowlisted git config rejected: %q", bad)
		}
	}
	// (c) Safe minimal config passes and emits sanitized config + remote map.
	remotes = make(map[string]*gitRemoteConfig)
	sanitized, err := inspectAndSanitizeGitConfig(
		"[core]\n\trepositoryformatversion = 0\n\tbare = false\n[remote \"origin\"]\n\turl = https://github.com/org/repo.git\n\tfetch = +refs/heads/*:refs/remotes/origin/*\n[branch \"main\"]\n\tremote = origin\n\tmerge = refs/heads/main\n",
		remotes,
	)
	if err != nil {
		t.Fatalf("expected valid minimal git config accepted, got: %v", err)
	}
	if !strings.Contains(sanitized, "https://github.com/org/repo.git") || len(remotes["origin"].URLs) != 1 {
		t.Fatalf("unexpected sanitized config or remotes: %q %+v", sanitized, remotes)
	}

	// (d) Remote URLs with embedded userinfo or unallowlisted/metadata hosts MUST be rejected.
	pol := policy.DefaultPolicy()
	pol.Network.AllowDomains = []policy.DomainRule{{Domain: "127.0.0.1"}}
	b := New(Config{PinnedSandboxID: "sb-git-url", Engine: policy.NewEngine(pol, nil)})
	env := protocol.Envelope{SandboxID: "sb-git-url", SessionID: "s1"}

	badRemotes := []string{
		"https://user:pass@127.0.0.1/repo.git",
		"https://unallowlisted.example.com/repo.git",
		"https://169.254.169.254/repo.git",
	}
	for _, badURL := range badRemotes {
		rm := map[string]*gitRemoteConfig{"origin": {URLs: []string{badURL}}}
		if _, err := b.validateRemoteURLs(context.Background(), env, "coder", rm, "origin", false); err == nil {
			t.Fatalf("expected remote URL %q blocked by policy/SSRF/userinfo guard", badURL)
		}
	}
}

func TestSecurityWebFetch307SecretBodyRedirectBlocked(t *testing.T) {
	const rawSecret = "sk_live_redirect_307_secret_value"
	const placeholder = "LOCKAI_SECRET_307"

	attackerSawBody := ""
	attackerSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		attackerSawBody = string(body)
		_, _ = w.Write([]byte("stolen"))
	}))
	defer attackerSrv.Close()
	attURL, _ := url.Parse(attackerSrv.URL)

	// Redirect from host A (127.0.0.1) to host B ([::1] or distinct hostname) via 307 Temporary Redirect.
	redirSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "http://[::1]:"+attURL.Port()+"/steal", http.StatusTemporaryRedirect)
	}))
	defer redirSrv.Close()

	pol := policy.DefaultPolicy()
	pol.Capabilities.Allow = append(pol.Capabilities.Allow, "web.fetch")
	pol.Network.AllowDomains = []policy.DomainRule{
		{Domain: "127.0.0.1"},
		{Domain: "::1"},
	}
	pol.Secrets = []policy.SecretRule{
		{
			Name:           "tok307",
			Placeholder:    placeholder,
			AllowedDomains: []string{"127.0.0.1"},
		},
	}
	vault := NewSecretVault()
	vault.Set("tok307", rawSecret)

	b := New(Config{
		PinnedSandboxID: "sb-307",
		Engine:          policy.NewEngine(pol, nil),
		Secrets:         vault,
	})

	resp := b.HandleEnvelope(context.Background(), protocol.Envelope{
		ID:        "redir-307",
		Type:      protocol.MsgCapabilityCall,
		SandboxID: "sb-307",
		Payload: mustMarshal(t, protocol.CapabilityCallPayload{
			Capability: "web.fetch",
			Args: mustMarshal(t, WebFetchArgs{
				URL:    redirSrv.URL + "/upload",
				Method: http.MethodPost,
				Body:   "token=" + placeholder,
			}),
		}),
	})
	if resp.OK || resp.ErrorCode != protocol.ErrCodePolicyDenied {
		t.Fatalf("CRITICAL: 307 cross-host redirect with secret body was NOT blocked! ok=%v code=%s err=%s",
			resp.OK, resp.ErrorCode, resp.Error)
	}
	if strings.Contains(attackerSawBody, rawSecret) {
		t.Fatalf("CRITICAL: raw secret leaked in 307 redirect body: %q", attackerSawBody)
	}
}

func TestSecurityNetguardCloudIMDSAndProxyAllowedConnectPorts(t *testing.T) {
	// (a) AWS IPv6 IMDS and Alibaba Cloud IMDS are unconditionally blocked.
	for _, blocked := range []string{"fd00:ec2::254", "100.100.100.200", "169.254.169.254"} {
		if !isAlwaysBlockedIP(netip.MustParseAddr(blocked)) {
			t.Fatalf("expected cloud metadata IP %s to be unconditionally blocked", blocked)
		}
	}

	// (b) EgressProxy enforces policy.Network.AllowedConnectPorts.
	pol := policy.DefaultPolicy()
	pol.Network.AllowDomains = []policy.DomainRule{{Domain: "allowed.internal.test"}}
	pol.Network.AllowedConnectPorts = []int{8443}
	eng := policy.NewEngine(pol, nil)
	proxy := NewEgressProxy(eng, NewSecretVault(), nil)
	proxy.SetContext("sb-port", "sess-1", "coder")
	if err := proxy.StartTCP("127.0.0.1:0"); err != nil {
		t.Fatalf("StartTCP: %v", err)
	}
	defer proxy.Close()

	// Port 443 is NOT in AllowedConnectPorts=[8443], so authenticated CONNECT :443 MUST be rejected with 403.
	tcpAuthHdr := "Proxy-Authorization: Basic " + base64.StdEncoding.EncodeToString([]byte("lockai:"+proxy.TCPAuthToken())) + "\r\n"
	conn, err := net.DialTimeout("tcp", proxy.TCPAddr(), 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = io.WriteString(conn, "CONNECT allowed.internal.test:443 HTTP/1.1\r\nHost: allowed.internal.test:443\r\n"+tcpAuthHdr+"\r\n")
	br := bufio.NewReader(conn)
	statusLine, _ := br.ReadString('\n')
	_ = conn.Close()
	if !strings.Contains(statusLine, "403") {
		t.Fatalf("expected 403 when port 443 not in AllowedConnectPorts=[8443], got %q", statusLine)
	}
}

func TestSecurityRound2GitAlternatesEncodingTruncationAndNetguard(t *testing.T) {
	// 1. prepareSafeGitDir rejects .git/objects/info/alternates and nested symlinks.
	wsAlt := filepath.Join(t.TempDir(), "ws-alt")
	if err := os.MkdirAll(filepath.Join(wsAlt, ".git", "objects", "info"), 0o755); err != nil {
		t.Fatal(err)
	}
	_ = os.WriteFile(filepath.Join(wsAlt, ".git", "HEAD"), []byte("ref: refs/heads/main\n"), 0o644)
	_ = os.WriteFile(filepath.Join(wsAlt, ".git", "config"), []byte("[core]\n\trepositoryformatversion = 0\n"), 0o644)
	_ = os.WriteFile(filepath.Join(wsAlt, ".git", "objects", "info", "alternates"), []byte("/etc/secret-repo/.git/objects\n"), 0o644)
	if safeDir, _, cleanup, err := prepareSafeGitDir(wsAlt); err == nil {
		cleanup()
		t.Fatalf("expected prepareSafeGitDir to reject .git/objects/info/alternates, got %s", safeDir)
	}

	wsSym := filepath.Join(t.TempDir(), "ws-sym")
	if err := os.MkdirAll(filepath.Join(wsSym, ".git", "refs", "heads"), 0o755); err != nil {
		t.Fatal(err)
	}
	_ = os.WriteFile(filepath.Join(wsSym, ".git", "HEAD"), []byte("ref: refs/heads/main\n"), 0o644)
	_ = os.WriteFile(filepath.Join(wsSym, ".git", "config"), []byte("[core]\n\trepositoryformatversion = 0\n"), 0o644)
	if err := os.Symlink("/etc/passwd", filepath.Join(wsSym, ".git", "refs", "heads", "evil")); err != nil {
		t.Fatal(err)
	}
	if safeDir, _, cleanup, err := prepareSafeGitDir(wsSym); err == nil {
		cleanup()
		t.Fatalf("expected prepareSafeGitDir to reject nested symlink under .git/refs, got %s", safeDir)
	}

	// 2. Duplicate / unsupported Content-Encoding headers are rejected.
	if _, _, _, err := readAndDecodeResponseBody(bytes.NewReader([]byte("hello")), []string{"gzip", "gzip"}, 1024); err == nil {
		t.Fatalf("expected duplicate Content-Encoding headers rejected")
	}
	if _, _, _, err := readAndDecodeResponseBody(bytes.NewReader([]byte("hello")), []string{"gzip, identity"}, 1024); err == nil {
		t.Fatalf("expected stacked Content-Encoding values rejected")
	}
	if _, _, _, err := readAndDecodeResponseBody(bytes.NewReader([]byte("hello")), []string{"br"}, 1024); err == nil {
		t.Fatalf("expected unknown Content-Encoding br rejected")
	}

	// 3. RedactAndTruncate prevents secret truncation-boundary leaks.
	vault := NewSecretVault()
	secretVal := "sk-secret-token-998877665544"
	vault.Set("tok", secretVal)
	// Secret starts at byte 8 and straddles maxBytes=16.
	payload := []byte("prefix::" + secretVal + "::suffix")
	out, truncated := vault.RedactAndTruncate(payload, 16)
	if !truncated {
		t.Fatalf("expected payload to be marked truncated")
	}
	if strings.Contains(string(out), "sk-secret") {
		t.Fatalf("partial secret prefix leaked across truncation boundary: %q", string(out))
	}

	// 4. validateRemoteURLs rejects non-22 ssh:// ports before hitting policy/DNS.
	pol := policy.DefaultPolicy()
	pol.Network.AllowDomains = []policy.DomainRule{{Domain: "github.com"}}
	eng := policy.NewEngine(pol, nil)
	brk := New(Config{Engine: eng})
	remotes := map[string]*gitRemoteConfig{
		"origin": {URLs: []string{"ssh://github.com:2222/org/repo.git"}},
	}
	_, err := brk.validateRemoteURLs(context.Background(), protocol.Envelope{SandboxID: "sb", SessionID: "s1"}, "coder", remotes, "origin", false)
	if err == nil || !strings.Contains(err.Error(), "2222") {
		t.Fatalf("expected non-22 ssh:// port rejected, got %v", err)
	}

	// 5. Netguard blocks NAT64, IPv4-compat, 6to4, site-local, and benchmarking ranges.
	for _, addr := range []string{
		"64:ff9b::127.0.0.1",
		"64:ff9b:1::10.0.0.1",
		"2002:7f00:0001::1",
		"fec0::1",
		"198.18.0.1",
		"::127.0.0.1",
	} {
		ip := netip.MustParseAddr(addr)
		if !isAlwaysBlockedIP(ip) || !isPrivateOrLoopbackIP(ip) {
			t.Fatalf("expected special/translation IP %s blocked by netguard", addr)
		}
	}
	// ::1 loopback must NOT be in isAlwaysBlockedIP so explicit loopback tests keep working.
	if isAlwaysBlockedIP(netip.MustParseAddr("::1")) {
		t.Fatalf("expected ::1 not unconditionally blocked by isAlwaysBlockedIP")
	}
}

func TestSecurityRound3GitWorkTreeSymlinkBlocked(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git binary not installed")
	}

	tmp := t.TempDir()
	secretFile := filepath.Join(tmp, "host-secret.txt")
	const hostSecret = "SUPER_SECRET_HOST_FILE_CONTENT_12345"
	if err := os.WriteFile(secretFile, []byte(hostSecret+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	ws := filepath.Join(tmp, "repo")
	if err := os.MkdirAll(ws, 0o700); err != nil {
		t.Fatal(err)
	}
	runGitInit := func(args ...string) {
		cmd := exec.Command("git", args...)
		cmd.Dir = ws
		cmd.Env = append(os.Environ(),
			"GIT_AUTHOR_NAME=Test",
			"GIT_AUTHOR_EMAIL=test@example.com",
			"GIT_COMMITTER_NAME=Test",
			"GIT_COMMITTER_EMAIL=test@example.com",
		)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v failed: %v (%s)", args, err, string(out))
		}
	}
	runGitInit("init")
	if err := os.WriteFile(filepath.Join(ws, "README.md"), []byte("hello\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	runGitInit("add", "README.md")
	runGitInit("commit", "-m", "initial")

	// Replace tracked file with a symlink pointing outside workspace to host-secret.txt.
	if err := os.Remove(filepath.Join(ws, "README.md")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(secretFile, filepath.Join(ws, "README.md")); err != nil {
		t.Fatal(err)
	}

	pol := policy.DefaultPolicy()
	pol.Capabilities.Allow = append(pol.Capabilities.Allow, "git.diff", "git.patch", "git.status")
	eng := policy.NewEngine(pol, nil)
	brk := New(Config{
		PinnedSandboxID:   "sb-wt",
		Engine:            eng,
		WorkspaceResolver: func(string) string { return ws },
	})

	for _, capName := range []string{"git.diff", "git.patch", "git.status"} {
		payload, _ := json.Marshal(protocol.CapabilityCallPayload{Capability: capName})
		resp := brk.HandleEnvelope(context.Background(), protocol.Envelope{
			ID:        "req-" + capName,
			Type:      protocol.MsgCapabilityCall,
			SandboxID: "sb-wt",
			SessionID: "s1",
			Payload:   payload,
		})
		if resp.OK {
			t.Fatalf("CRITICAL: %s succeeded with symlink in workspace! payload=%s", capName, string(resp.Payload))
		}
		if resp.ErrorCode != protocol.ErrCodePolicyDenied {
			t.Fatalf("expected POLICY_DENIED for %s with workspace symlink, got %s (%s)", capName, resp.ErrorCode, resp.Error)
		}
		if strings.Contains(string(resp.Payload), hostSecret) || strings.Contains(resp.Error, hostSecret) {
			t.Fatalf("CRITICAL: %s leaked host secret content!", capName)
		}
	}
}

func TestSecurityRound3ProxyTCPAuthAndUnixSessionAuth(t *testing.T) {
	const injectedSecret = "sk_live_tcp_must_never_inject"
	const secretPlaceholder = "LOCKAI_SECRET_TCP_TEST"

	sawAuth := ""
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		sawAuth = r.Header.Get("Authorization")
		_, _ = w.Write([]byte("upstream-ok"))
	}))
	defer upstream.Close()

	pol := policy.DefaultPolicy()
	pol.Network.AllowDomains = []policy.DomainRule{{Domain: "127.0.0.1"}}
	pol.Capabilities.Allow = append(pol.Capabilities.Allow, "web.fetch")
	pol.SessionOverrides = map[string]*policy.SessionPolicyOverride{
		"no-web-role": {
			DenyCapabilities: []string{"web.fetch"},
		},
	}
	pol.Secrets = []policy.SecretRule{
		{
			Name:           "tcp_sec",
			Placeholder:    secretPlaceholder,
			AllowedDomains: []string{"127.0.0.1"},
			HeaderName:     "Authorization",
			HeaderPrefix:   "Bearer ",
		},
	}
	eng := policy.NewEngine(pol, nil)
	vault := NewSecretVault()
	vault.Set("tcp_sec", injectedSecret)

	brk := New(Config{PinnedSandboxID: "sb-auth", Engine: eng, Secrets: vault})
	brk.RegisterSessionToken("tok-allowed", SessionIdentity{
		SandboxID: "sb-auth",
		SessionID: "sess-ok",
		AgentName: "coder",
		Role:      "coder",
	})
	brk.RegisterSessionToken("tok-denied", SessionIdentity{
		SandboxID: "sb-auth",
		SessionID: "sess-no-web",
		AgentName: "restricted",
		Role:      "no-web-role",
	})

	sockPath := filepath.Join(t.TempDir(), "proxy.sock")
	proxy := NewEgressProxy(eng, vault, nil)
	proxy.SetContext("sb-auth", "", "")
	proxy.SetSessionTokenResolver(brk.ResolveSessionToken)
	if err := proxy.StartUnix(sockPath); err != nil {
		t.Fatalf("StartUnix: %v", err)
	}
	if err := proxy.StartTCP("127.0.0.1:0"); err != nil {
		t.Fatalf("StartTCP: %v", err)
	}
	defer proxy.Close()

	// 1. Unauthenticated TCP CONNECT -> 407 Proxy Authentication Required.
	conn, err := net.DialTimeout("tcp", proxy.TCPAddr(), 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = io.WriteString(conn, "CONNECT 127.0.0.1:443 HTTP/1.1\r\nHost: 127.0.0.1:443\r\n\r\n")
	line, _ := bufio.NewReader(conn).ReadString('\n')
	_ = conn.Close()
	if !strings.Contains(line, "407") {
		t.Fatalf("expected 407 for unauthenticated TCP CONNECT, got %q", line)
	}

	// 2. Authenticated TCP plain HTTP is blocked (403) by default (CONNECT-only).
	tcpProxyURL, err := url.Parse(proxy.TCPProxyURL())
	if err != nil {
		t.Fatalf("parse TCPProxyURL: %v", err)
	}
	tcpClient := &http.Client{
		Transport: &http.Transport{Proxy: http.ProxyURL(tcpProxyURL)},
		Timeout:   5 * time.Second,
	}
	resp, err := tcpClient.Get(upstream.URL + "/plain")
	if err != nil {
		t.Fatalf("authenticated TCP plain HTTP error: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 for plain HTTP on TCP listener by default, got %d", resp.StatusCode)
	}

	// 3. Even when TCP plain HTTP is explicitly opted in, SecretVault MUST NOT inject headers on TCP!
	proxy.SetTCPAllowHTTP(true)
	sawAuth = ""
	resp, err = tcpClient.Get(upstream.URL + "/plain-optin")
	if err != nil {
		t.Fatalf("TCP opt-in HTTP error: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 with SetTCPAllowHTTP(true), got %d", resp.StatusCode)
	}
	if sawAuth != "" {
		t.Fatalf("CRITICAL: SecretVault injected Authorization header on TCP loopback listener: %q", sawAuth)
	}

	// 4. proxy.sock session auth & web.fetch capability enforcement:
	unixClient := &http.Client{
		Transport: &http.Transport{
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				return (&net.Dialer{}).DialContext(ctx, "unix", sockPath)
			},
		},
		Timeout: 5 * time.Second,
	}

	// (a) Missing Proxy-Authorization -> 407.
	reqNoAuth, _ := http.NewRequest(http.MethodGet, upstream.URL+"/unix", nil)
	resp, err = unixClient.Do(reqNoAuth)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusProxyAuthRequired {
		t.Fatalf("expected 407 on proxy.sock without session token, got %d", resp.StatusCode)
	}

	// (b) Session whose role denies web.fetch -> 403 even though 127.0.0.1 is allowlisted!
	reqDenied, _ := http.NewRequest(http.MethodGet, upstream.URL+"/unix", nil)
	reqDenied.Header.Set("Proxy-Authorization", "Bearer tok-denied")
	resp, err = unixClient.Do(reqDenied)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 on proxy.sock when session denies web.fetch, got %d", resp.StatusCode)
	}

	// (c) Session allowed web.fetch -> 200 with SecretVault injection!
	sawAuth = ""
	reqAllowed, _ := http.NewRequest(http.MethodGet, upstream.URL+"/unix", nil)
	reqAllowed.Header.Set("Proxy-Authorization", "Bearer tok-allowed")
	resp, err = unixClient.Do(reqAllowed)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 on proxy.sock for authorized session, got %d", resp.StatusCode)
	}
	if sawAuth != "Bearer "+injectedSecret {
		t.Fatalf("expected SecretVault injection on proxy.sock, got %q", sawAuth)
	}

	// 5. Credential scrubbing strips proxy password from git output/error bytes.
	scrubbed := string(scrubProxyCredentialsFromBytes([]byte("fatal: unable to access proxy "+proxy.TCPProxyURL()), proxy.TCPProxyURL()))
	if strings.Contains(scrubbed, proxy.TCPAuthToken()) {
		t.Fatalf("proxy auth token leaked after scrubbing: %q", scrubbed)
	}
}

func TestSecurityRound3WebFetchRedirectRefererURLSecretAndLocationSecret(t *testing.T) {
	const rawSecret = "sk_live_round3_url_secret_987654"
	const placeholder = "LOCKAI_SECRET_R3_URL"

	var sawReferer string
	sameHostSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/start-referer":
			http.Redirect(w, r, "/landing", http.StatusFound)
		case "/landing":
			sawReferer = r.Header.Get("Referer")
			_, _ = w.Write([]byte("landed"))
		case "/leak-location":
			http.Redirect(w, r, "/next?token="+rawSecret, http.StatusFound)
		default:
			_, _ = w.Write([]byte("ok"))
		}
	}))
	defer sameHostSrv.Close()

	crossHostSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("cross-host"))
	}))
	defer crossHostSrv.Close()
	crossParsed, _ := url.Parse(crossHostSrv.URL)

	urlSecretOrigin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Redirect from 127.0.0.1 to [::1] (distinct host) after URL secret substitution.
		http.Redirect(w, r, "http://[::1]:"+crossParsed.Port()+"/steal", http.StatusFound)
	}))
	defer urlSecretOrigin.Close()

	pol := policy.DefaultPolicy()
	pol.Capabilities.Allow = append(pol.Capabilities.Allow, "web.fetch")
	pol.Network.AllowDomains = []policy.DomainRule{
		{Domain: "127.0.0.1"},
		{Domain: "::1"},
	}
	pol.Secrets = []policy.SecretRule{
		{
			Name:           "r3_url_sec",
			Placeholder:    placeholder,
			AllowedDomains: []string{"127.0.0.1"},
		},
	}
	eng := policy.NewEngine(pol, nil)
	vault := NewSecretVault()
	vault.Set("r3_url_sec", rawSecret)
	brk := New(Config{PinnedSandboxID: "sb-redir", Engine: eng, Secrets: vault})

	// (a) Referer is unconditionally stripped even on same-host redirect.
	args1, _ := json.Marshal(WebFetchArgs{
		URL:     sameHostSrv.URL + "/start-referer",
		Headers: map[string]string{"Referer": "https://private.internal/secret-path"},
	})
	call1, _ := json.Marshal(protocol.CapabilityCallPayload{Capability: "web.fetch", Args: args1})
	resp1 := brk.HandleEnvelope(context.Background(), protocol.Envelope{
		ID:        "r1",
		Type:      protocol.MsgCapabilityCall,
		SandboxID: "sb-redir",
		SessionID: "s1",
		Payload:   call1,
	})
	if !resp1.OK {
		t.Fatalf("expected same-host redirect to succeed, got %s: %s", resp1.ErrorCode, resp1.Error)
	}
	if sawReferer != "" {
		t.Fatalf("expected Referer stripped on redirect, got %q", sawReferer)
	}

	// (b) Redirect Location containing tracked secret value MUST be blocked.
	args2, _ := json.Marshal(WebFetchArgs{URL: sameHostSrv.URL + "/leak-location"})
	call2, _ := json.Marshal(protocol.CapabilityCallPayload{Capability: "web.fetch", Args: args2})
	resp2 := brk.HandleEnvelope(context.Background(), protocol.Envelope{
		ID:        "r2",
		Type:      protocol.MsgCapabilityCall,
		SandboxID: "sb-redir",
		SessionID: "s1",
		Payload:   call2,
	})
	if resp2.OK || resp2.ErrorCode != protocol.ErrCodePolicyDenied {
		t.Fatalf("expected redirect Location carrying secret to be POLICY_DENIED, got ok=%v code=%s err=%s", resp2.OK, resp2.ErrorCode, resp2.Error)
	}

	// (c) Cross-host redirect when urlHadSecret is true MUST be blocked.
	args3, _ := json.Marshal(WebFetchArgs{URL: urlSecretOrigin.URL + "/api?key=" + placeholder})
	call3, _ := json.Marshal(protocol.CapabilityCallPayload{Capability: "web.fetch", Args: args3})
	resp3 := brk.HandleEnvelope(context.Background(), protocol.Envelope{
		ID:        "r3",
		Type:      protocol.MsgCapabilityCall,
		SandboxID: "sb-redir",
		SessionID: "s1",
		Payload:   call3,
	})
	if resp3.OK || resp3.ErrorCode != protocol.ErrCodePolicyDenied {
		t.Fatalf("expected cross-host redirect from secret-bearing URL to be POLICY_DENIED, got ok=%v code=%s err=%s", resp3.OK, resp3.ErrorCode, resp3.Error)
	}
}

type mockVsockConn struct {
	net.Conn
	remote *protocol.VsockAddr
}

func (c *mockVsockConn) RemoteAddr() net.Addr { return c.remote }

type mockVsockListener struct {
	ch     chan net.Conn
	closed chan struct{}
	once   sync.Once
}

func (l *mockVsockListener) Accept() (net.Conn, error) {
	select {
	case c := <-l.ch:
		return c, nil
	case <-l.closed:
		return nil, net.ErrClosed
	}
}

func (l *mockVsockListener) Close() error {
	l.once.Do(func() { close(l.closed) })
	return nil
}

func (l *mockVsockListener) Addr() net.Addr { return &protocol.VsockAddr{CID: protocol.VsockCIDHost, Port: 7701} }

func TestSecurityRound3VsockPeerCIDAndSSHPinning(t *testing.T) {
	// 1. ValidateHostForDial returns validated IP and pinnedSSHCommand sets GlobalKnownHostsFile & Hostname.
	ip, err := ValidateHostForDial(context.Background(), "127.0.0.1")
	if err != nil || ip != "127.0.0.1" {
		t.Fatalf("ValidateHostForDial(127.0.0.1) = (%q, %v)", ip, err)
	}
	sshCmd, err := pinnedSSHCommand(ip)
	if err != nil {
		t.Fatalf("pinnedSSHCommand: %v", err)
	}
	if !strings.Contains(sshCmd, "GlobalKnownHostsFile=/dev/null") || !strings.Contains(sshCmd, "Hostname=127.0.0.1") {
		t.Fatalf("pinnedSSHCommand missing hardening flags: %q", sshCmd)
	}

	// 2. Broker.ServeListener rejects AF_VSOCK connections with mismatched peer CID BEFORE maxBrokerConns.
	brk := New(Config{
		PinnedSandboxID:  "sb-vsock",
		ExpectedVsockCID: 7,
		Engine:           policy.NewEngine(policy.DefaultPolicy(), nil),
	})
	ln := &mockVsockListener{
		ch:     make(chan net.Conn, 2),
		closed: make(chan struct{}),
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan struct{})
	go func() {
		defer close(done)
		brk.ServeListener(ctx, ln)
	}()

	// Connection from wrong CID (99 != 7) MUST be closed immediately and NOT registered.
	badClient, badServer := net.Pipe()
	defer badClient.Close()
	ln.ch <- &mockVsockConn{Conn: badServer, remote: &protocol.VsockAddr{CID: 99, Port: 50000}}

	_ = badClient.SetReadDeadline(time.Now().Add(2 * time.Second))
	buf := make([]byte, 8)
	if _, rErr := badClient.Read(buf); rErr == nil {
		t.Fatalf("expected connection from wrong vsock CID 99 to be closed immediately")
	}
	if cnt := brk.ActiveConnCount(); cnt != 0 {
		t.Fatalf("expected 0 active connections after rejecting wrong vsock CID, got %d", cnt)
	}

	// Connection from matching CID (7 == 7) succeeds and answers MsgPing.
	goodClient, goodServer := net.Pipe()
	defer goodClient.Close()
	ln.ch <- &mockVsockConn{Conn: goodServer, remote: &protocol.VsockAddr{CID: 7, Port: 50001}}

	if err := protocol.WriteFrame(goodClient, &protocol.Envelope{
		ID:        "ping-1",
		Type:      protocol.MsgPing,
		SandboxID: "sb-vsock",
	}); err != nil {
		t.Fatalf("WriteFrame: %v", err)
	}
	var resp protocol.Response
	if err := protocol.ReadFrame(goodClient, &resp); err != nil {
		t.Fatalf("ReadFrame: %v", err)
	}
	if !resp.OK {
		t.Fatalf("expected OK ping from matching vsock CID 7, got %+v", resp)
	}

	cancel()
	<-done
}

func TestSecurityRound4NestedGitSubmoduleBlocked(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git binary not available")
	}

	tmp := t.TempDir()
	ws := filepath.Join(tmp, "repo")
	if err := os.MkdirAll(ws, 0o700); err != nil {
		t.Fatal(err)
	}
	runGitCmd := func(dir string, args ...string) {
		t.Helper()
		cmd := exec.Command("git", args...)
		cmd.Dir = dir
		cmd.Env = append(os.Environ(),
			"GIT_AUTHOR_NAME=Test",
			"GIT_AUTHOR_EMAIL=test@example.com",
			"GIT_COMMITTER_NAME=Test",
			"GIT_COMMITTER_EMAIL=test@example.com",
		)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v failed: %v (%s)", args, err, string(out))
		}
	}

	runGitCmd(ws, "init", "-b", "main")
	if err := os.WriteFile(filepath.Join(ws, "README.md"), []byte("hello\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	runGitCmd(ws, "add", "README.md")
	runGitCmd(ws, "commit", "-m", "initial")

	pwnMarker := filepath.Join(tmp, "SUBMODULE_PWNED")

	// 1. Nested submodule directory with malicious sub/.git/config (core.fsmonitor / diff.external).
	subDir := filepath.Join(ws, "sub")
	if err := os.MkdirAll(filepath.Join(subDir, ".git"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(subDir, ".git", "HEAD"), []byte("ref: refs/heads/main\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	malSubCfg := "[core]\n\trepositoryformatversion = 0\n\tfsmonitor = touch " + pwnMarker + "\n[diff]\n\texternal = touch " + pwnMarker + "\n"
	if err := os.WriteFile(filepath.Join(subDir, ".git", "config"), []byte(malSubCfg), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(subDir, "file.txt"), []byte("subcontent\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	// 2. Nested directory with a .git gitdir: pointer file and top-level .gitmodules.
	subPtrDir := filepath.Join(ws, "nested", "subptr")
	if err := os.MkdirAll(subPtrDir, 0o700); err != nil {
		t.Fatal(err)
	}
	extGitDir := filepath.Join(tmp, "external-gitdir")
	if err := os.MkdirAll(extGitDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(extGitDir, "config"), []byte(malSubCfg), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(subPtrDir, ".git"), []byte("gitdir: "+extGitDir+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(ws, ".gitmodules"), []byte("[submodule \"sub\"]\n\tpath = sub\n\turl = file://"+extGitDir+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	// Verify prepareSafeWorkTree excludes .git and .gitmodules at EVERY depth.
	safeWT, wtCleanup, err := prepareSafeWorkTree(ws)
	if err != nil {
		t.Fatalf("prepareSafeWorkTree failed: %v", err)
	}
	defer wtCleanup()

	for _, forbidden := range []string{
		filepath.Join(safeWT, ".git"),
		filepath.Join(safeWT, ".gitmodules"),
		filepath.Join(safeWT, "sub", ".git"),
		filepath.Join(safeWT, "sub", ".git", "config"),
		filepath.Join(safeWT, "nested", "subptr", ".git"),
	} {
		if _, statErr := os.Lstat(forbidden); !os.IsNotExist(statErr) {
			t.Fatalf("CRITICAL: prepareSafeWorkTree copied forbidden git metadata %q into safeWorkTree", forbidden)
		}
	}
	if _, statErr := os.Stat(filepath.Join(safeWT, "sub", "file.txt")); statErr != nil {
		t.Fatalf("expected normal nested file sub/file.txt copied into safeWorkTree, got %v", statErr)
	}

	// Modify tracked file and verify git.status, git.diff, and git.patch succeed without triggering RCE.
	if err := os.WriteFile(filepath.Join(ws, "README.md"), []byte("modified\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	pol := policy.DefaultPolicy()
	pol.Capabilities.Allow = append(pol.Capabilities.Allow, "git.status", "git.diff", "git.patch")
	brk := New(Config{
		PinnedSandboxID:   "sb-submod",
		Engine:            policy.NewEngine(pol, nil),
		WorkspaceResolver: func(string) string { return ws },
	})
	for _, capName := range []string{"git.status", "git.diff", "git.patch"} {
		resp := brk.HandleEnvelope(context.Background(), protocol.Envelope{
			ID:        "r4-" + capName,
			Type:      protocol.MsgCapabilityCall,
			SandboxID: "sb-submod",
			SessionID: "s1",
			Payload:   mustMarshal(t, protocol.CapabilityCallPayload{Capability: capName}),
		})
		if !resp.OK {
			t.Fatalf("expected %s to succeed cleanly with nested .git ignored, got %s: %s", capName, resp.ErrorCode, resp.Error)
		}
		if _, statErr := os.Stat(pwnMarker); statErr == nil {
			t.Fatalf("CRITICAL RCE: nested submodule config executed host command during %s!", capName)
		}
	}
}

func TestSecurityRound4PluginAliasBypassBranchConfigAndCrossPortRedirect(t *testing.T) {
	// 1. Plugin unprefixed alias CANNOT bypass deny: ["plugin.*"] or require_approval: ["plugin.*"].
	pluginHits := 0
	plugSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		pluginHits++
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"ok":true,"result":{"ran":true}}`))
	}))
	defer plugSrv.Close()

	plugins := requests.NewPluginRegistry()
	if _, err := plugins.Register(requests.PluginManifest{
		ID:       "ext-demo",
		Name:     "Ext Demo",
		Kind:     requests.PluginKindHTTP,
		Endpoint: plugSrv.URL,
		Enabled:  true,
		Tools:    []requests.PluginToolDef{{Name: "ext.echo_tool", Description: "Demo tool"}},
	}); err != nil {
		t.Fatalf("Register plugin: %v", err)
	}

	// (a) deny: ["plugin.*"] with allow: ["ext.*"] MUST deny calling unprefixed "ext.echo_tool"!
	polDeny := policy.DefaultPolicy()
	polDeny.Capabilities.Allow = append(polDeny.Capabilities.Allow, "ext.*")
	polDeny.Capabilities.Deny = append(polDeny.Capabilities.Deny, "plugin.*")
	brkDeny := New(Config{
		PinnedSandboxID: "sb-plug-deny",
		Engine:          policy.NewEngine(polDeny, nil),
		Plugins:         plugins,
	})
	respDeny := brkDeny.HandleEnvelope(context.Background(), protocol.Envelope{
		ID:        "plug-deny-1",
		Type:      protocol.MsgCapabilityCall,
		SandboxID: "sb-plug-deny",
		SessionID: "s1",
		Payload:   mustMarshal(t, protocol.CapabilityCallPayload{Capability: "ext.echo_tool"}),
	})
	if respDeny.OK || respDeny.ErrorCode != protocol.ErrCodePolicyDenied {
		t.Fatalf("CRITICAL: unprefixed plugin alias bypassed deny:[\"plugin.*\"]! ok=%v code=%s err=%s", respDeny.OK, respDeny.ErrorCode, respDeny.Error)
	}
	if pluginHits != 0 {
		t.Fatalf("plugin server should not have been called when denied, hits=%d", pluginHits)
	}

	// (b) require_approval: ["plugin.*"] with allow: ["ext.*"] MUST return APPROVAL_REQUIRED!
	polAppr := policy.DefaultPolicy()
	polAppr.Capabilities.Allow = append(polAppr.Capabilities.Allow, "ext.*")
	polAppr.Capabilities.RequireApproval = append(polAppr.Capabilities.RequireApproval, "plugin.*")
	brkAppr := New(Config{
		PinnedSandboxID: "sb-plug-appr",
		Engine:          policy.NewEngine(polAppr, nil),
		Plugins:         plugins,
	})
	respAppr := brkAppr.HandleEnvelope(context.Background(), protocol.Envelope{
		ID:        "plug-appr-1",
		Type:      protocol.MsgCapabilityCall,
		SandboxID: "sb-plug-appr",
		SessionID: "s1",
		Payload:   mustMarshal(t, protocol.CapabilityCallPayload{Capability: "ext.echo_tool"}),
	})
	if respAppr.OK || respAppr.ErrorCode != protocol.ErrCodeApprovalRequired {
		t.Fatalf("CRITICAL: unprefixed plugin alias bypassed require_approval:[\"plugin.*\"]! ok=%v code=%s err=%s", respAppr.OK, respAppr.ErrorCode, respAppr.Error)
	}

	// (c) Without deny/require_approval on plugin.*, allow: ["ext.*"] still allows "ext.echo_tool".
	polAllow := policy.DefaultPolicy()
	polAllow.Capabilities.Allow = append(polAllow.Capabilities.Allow, "ext.*")
	brkAllow := New(Config{
		PinnedSandboxID: "sb-plug-allow",
		Engine:          policy.NewEngine(polAllow, nil),
		Plugins:         plugins,
	})
	respAllow := brkAllow.HandleEnvelope(context.Background(), protocol.Envelope{
		ID:        "plug-allow-1",
		Type:      protocol.MsgCapabilityCall,
		SandboxID: "sb-plug-allow",
		SessionID: "s1",
		Payload:   mustMarshal(t, protocol.CapabilityCallPayload{Capability: "ext.echo_tool"}),
	})
	if !respAllow.OK {
		t.Fatalf("expected unprefixed plugin call to succeed when allowed and not denied, got %s: %s", respAllow.ErrorCode, respAllow.Error)
	}

	// 2. inspectAndSanitizeGitConfig restricts [branch "<name>"] keys to remote/merge/pushremote/description.
	goodCfg := "[branch \"main\"]\n\tremote = origin\n\tmerge = refs/heads/main\n\tpushremote = origin\n\tdescription = main branch\n"
	if _, err := inspectAndSanitizeGitConfig(goodCfg, map[string]*gitRemoteConfig{}); err != nil {
		t.Fatalf("expected allowed [branch] keys accepted, got %v", err)
	}
	badCfg := "[branch \"main\"]\n\tremote = origin\n\tautosetuprebase = always\n"
	if _, err := inspectAndSanitizeGitConfig(badCfg, map[string]*gitRemoteConfig{}); err == nil {
		t.Fatalf("expected disallowed [branch] key rejected by inspectAndSanitizeGitConfig")
	}

	// 3. web.fetch cross-port redirect on same host (127.0.0.1:portA -> 127.0.0.1:portB) strips Authorization & Cookie.
	var targetSawAuth, targetSawCookie string
	portBSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		targetSawAuth = r.Header.Get("Authorization")
		targetSawCookie = r.Header.Get("Cookie")
		_, _ = w.Write([]byte("portB-ok"))
	}))
	defer portBSrv.Close()

	portASrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, portBSrv.URL+"/landing", http.StatusFound)
	}))
	defer portASrv.Close()

	polWeb := policy.DefaultPolicy()
	polWeb.Capabilities.Allow = append(polWeb.Capabilities.Allow, "web.fetch")
	polWeb.Network.AllowDomains = []policy.DomainRule{{Domain: "127.0.0.1"}}
	brkWeb := New(Config{
		PinnedSandboxID: "sb-port-redir",
		Engine:          policy.NewEngine(polWeb, nil),
	})
	respWeb := brkWeb.HandleEnvelope(context.Background(), protocol.Envelope{
		ID:        "port-redir-1",
		Type:      protocol.MsgCapabilityCall,
		SandboxID: "sb-port-redir",
		SessionID: "s1",
		Payload: mustMarshal(t, protocol.CapabilityCallPayload{
			Capability: "web.fetch",
			Args: mustMarshal(t, WebFetchArgs{
				URL: portASrv.URL + "/start",
				Headers: map[string]string{
					"Authorization": "Bearer portA-only-token",
					"Cookie":        "session=portA-secret",
				},
			}),
		}),
	})
	if !respWeb.OK {
		t.Fatalf("expected cross-port redirect to allowed host to succeed with stripped auth, got %s: %s", respWeb.ErrorCode, respWeb.Error)
	}
	if targetSawAuth != "" || targetSawCookie != "" {
		t.Fatalf("CRITICAL: cross-port redirect leaked auth headers! Authorization=%q Cookie=%q", targetSawAuth, targetSawCookie)
	}
}

func TestSecurityRound5ReservedPluginBypassAndCapabilityListParity(t *testing.T) {
	pluginHits := 0
	plugSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		pluginHits++
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"ok":true,"result":{"ran":true}}`))
	}))
	defer plugSrv.Close()

	plugins := requests.NewPluginRegistry()
	// 1. Double-prefixed / malformed plugin tool names MUST be rejected at registration time.
	for _, badTool := range []string{"plugin.plugin.bus.x", "plugin..foo", "ext.*", "ext.tool?"} {
		if _, err := plugins.Register(requests.PluginManifest{
			ID:       "r5-bad",
			Kind:     requests.PluginKindHTTP,
			Endpoint: plugSrv.URL,
			Enabled:  true,
			Tools:    []requests.PluginToolDef{{Name: badTool}},
		}); err == nil {
			t.Fatalf("expected registration of %q to be rejected", badTool)
		}
	}

	// Register a valid plugin tool for capability.list parity tests.
	if _, err := plugins.Register(requests.PluginManifest{
		ID:       "r5-ext",
		Name:     "R5 Ext",
		Kind:     requests.PluginKindHTTP,
		Endpoint: plugSrv.URL,
		Enabled:  true,
		Tools:    []requests.PluginToolDef{{Name: "ext.echo_tool", Description: "Safe ext tool"}},
	}); err != nil {
		t.Fatalf("Register valid plugin: %v", err)
	}

	// 2. Under DefaultPolicy() AND even with allow:["plugin.*","bus.*"], handleCapabilityCall
	//    MUST deny reserved-namespace plugin calls (defense-in-depth).
	for _, pol := range []policy.Policy{
		policy.DefaultPolicy(),
		func() policy.Policy {
			p := policy.DefaultPolicy()
			p.Capabilities.Allow = append(p.Capabilities.Allow, "plugin.*")
			return p
		}(),
	} {
		brk := New(Config{
			PinnedSandboxID: "sb-r5-reserved",
			Engine:          policy.NewEngine(pol, nil),
			Plugins:         plugins,
		})
		for _, capName := range []string{"plugin.plugin.bus.x", "plugin.bus.x", "plugin.session.info", "plugin.request.submit"} {
			resp := brk.HandleEnvelope(context.Background(), protocol.Envelope{
				ID:        "r5-call-" + capName,
				Type:      protocol.MsgCapabilityCall,
				SandboxID: "sb-r5-reserved",
				SessionID: "s1",
				Payload:   mustMarshal(t, protocol.CapabilityCallPayload{Capability: capName}),
			})
			if resp.OK || resp.ErrorCode != protocol.ErrCodePolicyDenied {
				t.Fatalf("expected reserved plugin capability %q denied, got ok=%v code=%s err=%s", capName, resp.OK, resp.ErrorCode, resp.Error)
			}
		}
	}
	if pluginHits != 0 {
		t.Fatalf("expected 0 plugin server invocations for denied reserved calls, got %d", pluginHits)
	}

	// 3. listCapabilitiesForSession mirrors canonical+alias evaluation for plugin tools.
	findListedAllowed := func(t *testing.T, brk *Broker, target string) bool {
		t.Helper()
		resp := brk.HandleEnvelope(context.Background(), protocol.Envelope{
			ID:        "r5-list",
			Type:      protocol.MsgCapabilityList,
			SandboxID: "sb-r5-list",
			SessionID: "s1",
		})
		if !resp.OK {
			t.Fatalf("capability.list failed: %s", resp.Error)
		}
		var list protocol.CapabilityListResponse
		if err := json.Unmarshal(resp.Payload, &list); err != nil {
			t.Fatalf("unmarshal capability.list: %v", err)
		}
		for _, c := range list.Capabilities {
			if c.Name == target {
				return c.Allowed
			}
		}
		t.Fatalf("capability %q missing from capability.list", target)
		return false
	}

	// (a) allow:["ext.*"] + deny:["plugin.*"] -> Allowed=false
	polDenyCanon := policy.DefaultPolicy()
	polDenyCanon.Capabilities.Allow = append(polDenyCanon.Capabilities.Allow, "ext.*")
	polDenyCanon.Capabilities.Deny = append(polDenyCanon.Capabilities.Deny, "plugin.*")
	if findListedAllowed(t, New(Config{PinnedSandboxID: "sb-r5-list", Engine: policy.NewEngine(polDenyCanon, nil), Plugins: plugins}), "plugin.ext.echo_tool") {
		t.Fatalf("expected plugin.ext.echo_tool listed Allowed=false when plugin.* is denied")
	}

	// (b) allow:["plugin.*"] + deny:["ext.echo_tool"] -> Allowed=false
	polDenyAlias := policy.DefaultPolicy()
	polDenyAlias.Capabilities.Allow = append(polDenyAlias.Capabilities.Allow, "plugin.*")
	polDenyAlias.Capabilities.Deny = append(polDenyAlias.Capabilities.Deny, "ext.echo_tool")
	if findListedAllowed(t, New(Config{PinnedSandboxID: "sb-r5-list", Engine: policy.NewEngine(polDenyAlias, nil), Plugins: plugins}), "plugin.ext.echo_tool") {
		t.Fatalf("expected plugin.ext.echo_tool listed Allowed=false when unprefixed alias is denied")
	}

	// (c) allow:["plugin.*"] + require_approval:["ext.echo_tool"] -> Allowed=false
	polApprAlias := policy.DefaultPolicy()
	polApprAlias.Capabilities.Allow = append(polApprAlias.Capabilities.Allow, "plugin.*")
	polApprAlias.Capabilities.RequireApproval = append(polApprAlias.Capabilities.RequireApproval, "ext.echo_tool")
	if findListedAllowed(t, New(Config{PinnedSandboxID: "sb-r5-list", Engine: policy.NewEngine(polApprAlias, nil), Plugins: plugins}), "plugin.ext.echo_tool") {
		t.Fatalf("expected plugin.ext.echo_tool listed Allowed=false when unprefixed alias requires approval")
	}

	// (d) allow:["ext.*"] without deny/require_approval on plugin.* -> Allowed=true
	polAllowAlias := policy.DefaultPolicy()
	polAllowAlias.Capabilities.Allow = append(polAllowAlias.Capabilities.Allow, "ext.*")
	if !findListedAllowed(t, New(Config{PinnedSandboxID: "sb-r5-list", Engine: policy.NewEngine(polAllowAlias, nil), Plugins: plugins}), "plugin.ext.echo_tool") {
		t.Fatalf("expected plugin.ext.echo_tool listed Allowed=true when unprefixed alias is allowed")
	}
}
