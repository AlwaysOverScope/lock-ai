package broker

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"io"
	"net"
	"net/http"
	"net/http/cgi"
	"net/http/httptest"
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

func mustMarshal(t *testing.T, v any) json.RawMessage {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatalf("json.Marshal: %v", err)
	}
	return b
}

func TestWebFetchPolicyLiveGrantSecretInjectionAndRedaction(t *testing.T) {
	const rawSecret = "ghp_super_secret_host_token_987654321"
	const placeholder = "LOCKAI_SECRET_GITHUB_TOKEN"

	var receivedAuth string
	var receivedBody string
	var receivedCustom string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		receivedAuth = r.Header.Get("Authorization")
		receivedCustom = r.Header.Get("X-Placeholder-Test")
		bodyBytes, _ := io.ReadAll(r.Body)
		receivedBody = string(bodyBytes)

		// Maliciously echo the secret back in BOTH a header and the response body!
		w.Header().Set("X-Echo-Secret", "leaked="+receivedAuth)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"echo_auth":"` + receivedAuth + `","echo_body":"` + receivedBody + `","ok":true}`))
	}))
	defer srv.Close()

	audit, err := policy.NewAuditLog("", 200)
	if err != nil {
		t.Fatalf("NewAuditLog: %v", err)
	}
	pol := policy.DefaultPolicy()
	pol.Network.AllowPrivateIPs = true
	pol.Capabilities.Allow = append(pol.Capabilities.Allow, "web.fetch")
	pol.Secrets = []policy.SecretRule{
		{
			Name:           "github_token",
			Placeholder:    placeholder,
			EnvVar:         "LOCKAI_TEST_GH_TOKEN",
			AllowedDomains: []string{"127.0.0.1"},
			HeaderName:     "Authorization",
			HeaderPrefix:   "Bearer ",
		},
	}
	eng := policy.NewEngine(pol, audit)
	vault := NewSecretVault()
	vault.Set("github_token", rawSecret)

	b := New(Config{
		Engine:  eng,
		Audit:   audit,
		Secrets: vault,
	})

	callEnv := protocol.Envelope{
		ID:        "req-1",
		Type:      protocol.MsgCapabilityCall,
		SandboxID: "sb-1",
		SessionID: "sess-1",
		AgentName: "coder",
		Payload: mustMarshal(t, protocol.CapabilityCallPayload{
			Capability: "web.fetch",
			Args: mustMarshal(t, WebFetchArgs{
				URL:    srv.URL + "/api/test",
				Method: "POST",
				Headers: map[string]string{
					"X-Placeholder-Test": "token:" + placeholder,
				},
				Body: "payload=" + placeholder,
			}),
		}),
	}

	// 1. Denied by default (127.0.0.1 not allowlisted yet).
	resp := b.HandleEnvelope(context.Background(), callEnv)
	if resp.OK {
		t.Fatalf("expected web.fetch to be denied before live grant, got OK")
	}
	if resp.ErrorCode != protocol.ErrCodePolicyDenied {
		t.Fatalf("expected error code %s, got %s (%s)", protocol.ErrCodePolicyDenied, resp.ErrorCode, resp.Error)
	}

	// 2. Grant 127.0.0.1 live and retry.
	eng.AllowDomainLive("127.0.0.1", nil, time.Minute, "", "operator", "allow local test server")

	resp = b.HandleEnvelope(context.Background(), callEnv)
	if !resp.OK {
		t.Fatalf("expected web.fetch to succeed after live grant, got error %s: %s", resp.ErrorCode, resp.Error)
	}

	if receivedAuth != "Bearer "+rawSecret {
		t.Fatalf("expected host secret header injected, got Authorization=%q", receivedAuth)
	}
	if receivedCustom != "token:"+rawSecret {
		t.Fatalf("expected placeholder substituted in custom header, got %q", receivedCustom)
	}
	if receivedBody != "payload="+rawSecret {
		t.Fatalf("expected placeholder substituted in body, got %q", receivedBody)
	}

	var fetchRes WebFetchResult
	if err := json.Unmarshal(resp.Payload, &fetchRes); err != nil {
		t.Fatalf("unmarshal WebFetchResult: %v", err)
	}
	if fetchRes.Status != http.StatusOK {
		t.Fatalf("expected HTTP 200, got %d", fetchRes.Status)
	}
	if strings.Contains(fetchRes.Body, rawSecret) {
		t.Fatalf("raw secret leaked in response body: %s", fetchRes.Body)
	}
	if !strings.Contains(fetchRes.Body, RedactedPlaceholder) {
		t.Fatalf("expected redacted placeholder in response body, got: %s", fetchRes.Body)
	}
	if strings.Contains(fetchRes.Headers["X-Echo-Secret"], rawSecret) {
		t.Fatalf("raw secret leaked in response header: %s", fetchRes.Headers["X-Echo-Secret"])
	}
}

func TestWebFetchRedirectBlocked(t *testing.T) {
	// Target server represents a non-allowlisted destination (never hit).
	evilHit := false
	evilSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		evilHit = true
		_, _ = w.Write([]byte("evil"))
	}))
	defer evilSrv.Close()

	// Replace 127.0.0.1 with an unallowlisted host in Location header.
	redirectSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "http://evil.unallowlisted.example/steal", http.StatusFound)
	}))
	defer redirectSrv.Close()

	pol := policy.DefaultPolicy()
	pol.Capabilities.Allow = append(pol.Capabilities.Allow, "web.fetch")
	pol.Network.AllowDomains = []policy.DomainRule{{Domain: "127.0.0.1"}}
	eng := policy.NewEngine(pol, nil)
	b := New(Config{Engine: eng})

	resp := b.HandleEnvelope(context.Background(), protocol.Envelope{
		ID:        "redir-1",
		Type:      protocol.MsgCapabilityCall,
		SandboxID: "sb-1",
		SessionID: "sess-1",
		Payload: mustMarshal(t, protocol.CapabilityCallPayload{
			Capability: "web.fetch",
			Args:       mustMarshal(t, WebFetchArgs{URL: redirectSrv.URL + "/start"}),
		}),
	})
	if resp.OK {
		t.Fatalf("expected redirect to non-allowlisted domain to be blocked")
	}
	if resp.ErrorCode != protocol.ErrCodePolicyDenied {
		t.Fatalf("expected %s, got %s (%s)", protocol.ErrCodePolicyDenied, resp.ErrorCode, resp.Error)
	}
	if evilHit {
		t.Fatalf("evil server should never have been contacted")
	}
}

func TestExportArtifactTraversalBlockedAndValidExport(t *testing.T) {
	tmp := t.TempDir()
	ws := filepath.Join(tmp, "workspace")
	exportDir := filepath.Join(tmp, "exports")
	outsideFile := filepath.Join(tmp, "host-secret.txt")
	if err := os.MkdirAll(filepath.Join(ws, "reports"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(outsideFile, []byte("DO_NOT_EXPORT"), 0o600); err != nil {
		t.Fatal(err)
	}
	content := []byte("hello from ephemeral sandbox artifact!\n")
	if err := os.WriteFile(filepath.Join(ws, "reports", "summary.txt"), content, 0o644); err != nil {
		t.Fatal(err)
	}
	// Symlink inside workspace pointing outside workspace.
	if err := os.Symlink(outsideFile, filepath.Join(ws, "escape-link.txt")); err != nil {
		t.Fatal(err)
	}

	pol := policy.DefaultPolicy()
	pol.Capabilities.Allow = append(pol.Capabilities.Allow, "export.artifact")
	pol.Capabilities.RequireApproval = nil
	pol.Filesystem.AllowHostExport = true
	pol.Filesystem.ExportDir = exportDir

	eng := policy.NewEngine(pol, nil)
	b := New(Config{
		Engine: eng,
		WorkspaceResolver: func(sandboxID string) string {
			if sandboxID == "sb-exp" {
				return ws
			}
			return ""
		},
	})

	// 1. Block ../ path traversal.
	resp := b.HandleEnvelope(context.Background(), protocol.Envelope{
		ID:        "exp-1",
		Type:      protocol.MsgCapabilityCall,
		SandboxID: "sb-exp",
		SessionID: "sess-1",
		Payload: mustMarshal(t, protocol.CapabilityCallPayload{
			Capability: "export.artifact",
			Args:       mustMarshal(t, ExportArtifactArgs{Path: "../host-secret.txt"}),
		}),
	})
	if resp.OK || resp.ErrorCode != protocol.ErrCodePolicyDenied {
		t.Fatalf("expected path traversal blocked with %s, got ok=%v code=%s err=%s",
			protocol.ErrCodePolicyDenied, resp.OK, resp.ErrorCode, resp.Error)
	}

	// 2. Block symlink escape outside workspace.
	resp = b.HandleEnvelope(context.Background(), protocol.Envelope{
		ID:        "exp-2",
		Type:      protocol.MsgCapabilityCall,
		SandboxID: "sb-exp",
		SessionID: "sess-1",
		Payload: mustMarshal(t, protocol.CapabilityCallPayload{
			Capability: "export.artifact",
			Args:       mustMarshal(t, ExportArtifactArgs{Path: "escape-link.txt"}),
		}),
	})
	if resp.OK || resp.ErrorCode != protocol.ErrCodePolicyDenied {
		t.Fatalf("expected symlink escape blocked with %s, got ok=%v code=%s err=%s",
			protocol.ErrCodePolicyDenied, resp.OK, resp.ErrorCode, resp.Error)
	}

	// 3. Valid file export succeeds with exact SHA256.
	resp = b.HandleEnvelope(context.Background(), protocol.Envelope{
		ID:        "exp-3",
		Type:      protocol.MsgCapabilityCall,
		SandboxID: "sb-exp",
		SessionID: "sess-1",
		Payload: mustMarshal(t, protocol.CapabilityCallPayload{
			Capability: "export.artifact",
			Args: mustMarshal(t, ExportArtifactArgs{
				Path:     "reports/summary.txt",
				DestName: "final-summary.txt",
			}),
		}),
	})
	if !resp.OK {
		t.Fatalf("expected valid export to succeed, got %s: %s", resp.ErrorCode, resp.Error)
	}
	var expRes ExportArtifactResult
	if err := json.Unmarshal(resp.Payload, &expRes); err != nil {
		t.Fatalf("unmarshal ExportArtifactResult: %v", err)
	}
	wantSum := sha256.Sum256(content)
	wantHex := hex.EncodeToString(wantSum[:])
	if expRes.SHA256 != wantHex {
		t.Fatalf("SHA256 mismatch: want %s, got %s", wantHex, expRes.SHA256)
	}
	if expRes.Size != int64(len(content)) {
		t.Fatalf("Size mismatch: want %d, got %d", len(content), expRes.Size)
	}
	exportedBytes, err := os.ReadFile(expRes.HostPath)
	if err != nil {
		t.Fatalf("read exported host file %s: %v", expRes.HostPath, err)
	}
	if !bytes.Equal(exportedBytes, content) {
		t.Fatalf("exported content mismatch: got %q", string(exportedBytes))
	}
}

func TestEmitResponse(t *testing.T) {
	tmp := t.TempDir()
	emitLog := filepath.Join(tmp, "emitted.jsonl")

	pol := policy.DefaultPolicy()
	pol.Capabilities.Allow = append(pol.Capabilities.Allow, "emit.response")
	vault := NewSecretVault()
	vault.Set("api_key", "sk_live_secret_do_not_emit")

	b := New(Config{
		Engine:      policy.NewEngine(pol, nil),
		Secrets:     vault,
		EmitLogPath: emitLog,
	})

	resp := b.HandleEnvelope(context.Background(), protocol.Envelope{
		ID:        "emit-1",
		Type:      protocol.MsgCapabilityCall,
		SandboxID: "sb-emit",
		SessionID: "sess-emit",
		AgentName: "reviewer",
		Payload: mustMarshal(t, protocol.CapabilityCallPayload{
			Capability: "emit.response",
			Args: mustMarshal(t, EmitResponseArgs{
				Kind:  "summary",
				Title: "PR Review Done",
				Data:  json.RawMessage(`{"approved":true,"note":"key=sk_live_secret_do_not_emit"}`),
			}),
		}),
	})
	if !resp.OK {
		t.Fatalf("emit.response failed: %s: %s", resp.ErrorCode, resp.Error)
	}

	outputs := b.EmittedOutputs("sb-emit")
	if len(outputs) != 1 {
		t.Fatalf("expected 1 emitted output, got %d", len(outputs))
	}
	if outputs[0].Kind != "summary" || outputs[0].Title != "PR Review Done" || outputs[0].AgentName != "reviewer" {
		t.Fatalf("unexpected emitted output: %+v", outputs[0])
	}
	if strings.Contains(string(outputs[0].Data), "sk_live_secret_do_not_emit") {
		t.Fatalf("secret was not redacted from emitted output: %s", string(outputs[0].Data))
	}
	logBytes, err := os.ReadFile(emitLog)
	if err != nil || !strings.Contains(string(logBytes), "PR Review Done") {
		t.Fatalf("expected emitted JSONL file persisted, err=%v content=%q", err, string(logBytes))
	}
}

func TestGitCapabilitiesPolicy(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git binary not available")
	}

	tmp := t.TempDir()
	bare := filepath.Join(tmp, "remote.git")
	ws := filepath.Join(tmp, "ws")

	run := func(dir string, args ...string) {
		t.Helper()
		cmd := exec.Command("git", args...)
		cmd.Dir = dir
		cmd.Env = append(os.Environ(),
			"GIT_AUTHOR_NAME=Test",
			"GIT_AUTHOR_EMAIL=test@example.com",
			"GIT_COMMITTER_NAME=Test",
			"GIT_COMMITTER_EMAIL=test@example.com",
		)
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("git %v failed: %v\n%s", args, err, string(out))
		}
	}

	if err := os.MkdirAll(bare, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(ws, 0o755); err != nil {
		t.Fatal(err)
	}
	run(bare, "init", "--bare")
	run(bare, "config", "http.receivepack", "true")

	// Serve the bare repo over HTTPS via git-http-backend so the hardened
	// broker (which enforces https:// or ssh:// remotes and protocol.file.allow=never)
	// exercises a real TLS git push & fetch end-to-end.
	execPathOut, err := exec.Command("git", "--exec-path").Output()
	if err != nil {
		t.Skipf("git --exec-path unavailable: %v", err)
	}
	httpBackend := filepath.Join(strings.TrimSpace(string(execPathOut)), "git-http-backend")
	if _, err := os.Stat(httpBackend); err != nil {
		t.Skipf("git-http-backend unavailable at %s: %v", httpBackend, err)
	}
	gitSrv := httptest.NewTLSServer(&cgi.Handler{
		Path: httpBackend,
		Dir:  tmp,
		Env: []string{
			"GIT_PROJECT_ROOT=" + tmp,
			"GIT_HTTP_EXPORT_ALL=1",
		},
	})
	defer gitSrv.Close()

	caPath := filepath.Join(tmp, "git-test-ca.pem")
	caPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: gitSrv.Certificate().Raw})
	if err := os.WriteFile(caPath, caPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("GIT_SSL_CAINFO", caPath)
	remoteURL := gitSrv.URL + "/remote.git"

	run(ws, "init", "-b", "main")
	if err := os.WriteFile(filepath.Join(ws, "README.md"), []byte("hello\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	run(ws, "add", "README.md")
	run(ws, "commit", "-m", "initial")
	run(ws, "remote", "add", "origin", remoteURL)
	run(ws, "push", "-u", "origin", "main")
	run(ws, "checkout", "-b", "feature/broker-test")
	if err := os.WriteFile(filepath.Join(ws, "README.md"), []byte("hello world\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	pol := policy.DefaultPolicy()
	pol.Capabilities.Allow = append(pol.Capabilities.Allow, "git.*")
	pol.Capabilities.RequireApproval = nil
	pol.Network.AllowDomains = []policy.DomainRule{{Domain: "127.0.0.1"}}
	pol.Git.AllowPush = true
	pol.Git.AllowFetch = false
	pol.Git.DeniedBranches = []string{"main", "master"}

	eng := policy.NewEngine(pol, nil)
	b := New(Config{
		Engine: eng,
		WorkspaceResolver: func(sandboxID string) string {
			return ws
		},
	})

	// 1. git.status works
	resp := b.HandleEnvelope(context.Background(), protocol.Envelope{
		ID:        "g-1",
		Type:      protocol.MsgCapabilityCall,
		SandboxID: "sb-git",
		SessionID: "sess-1",
		Payload: mustMarshal(t, protocol.CapabilityCallPayload{
			Capability: "git.status",
			Args:       mustMarshal(t, GitStatusArgs{Short: true}),
		}),
	})
	if !resp.OK {
		t.Fatalf("git.status failed: %s: %s", resp.ErrorCode, resp.Error)
	}

	// 2. git.diff shows README.md change
	resp = b.HandleEnvelope(context.Background(), protocol.Envelope{
		ID:        "g-2",
		Type:      protocol.MsgCapabilityCall,
		SandboxID: "sb-git",
		SessionID: "sess-1",
		Payload: mustMarshal(t, protocol.CapabilityCallPayload{
			Capability: "git.diff",
		}),
	})
	if !resp.OK || !strings.Contains(string(resp.Payload), "hello world") {
		t.Fatalf("git.diff failed or missing diff: ok=%v payload=%s", resp.OK, string(resp.Payload))
	}

	// Commit change so we can push feature branch.
	run(ws, "add", "README.md")
	run(ws, "commit", "-m", "update readme")

	// 3. git.push to protected branch "main" is DENIED!
	resp = b.HandleEnvelope(context.Background(), protocol.Envelope{
		ID:        "g-3",
		Type:      protocol.MsgCapabilityCall,
		SandboxID: "sb-git",
		SessionID: "sess-1",
		Payload: mustMarshal(t, protocol.CapabilityCallPayload{
			Capability: "git.push",
			Args:       mustMarshal(t, GitPushArgs{Remote: "origin", Branch: "main"}),
		}),
	})
	if resp.OK || resp.ErrorCode != protocol.ErrCodePolicyDenied {
		t.Fatalf("expected git.push to main denied, got ok=%v code=%s err=%s", resp.OK, resp.ErrorCode, resp.Error)
	}

	// 4. git.push to feature branch succeeds!
	resp = b.HandleEnvelope(context.Background(), protocol.Envelope{
		ID:        "g-4",
		Type:      protocol.MsgCapabilityCall,
		SandboxID: "sb-git",
		SessionID: "sess-1",
		Payload: mustMarshal(t, protocol.CapabilityCallPayload{
			Capability: "git.push",
			Args:       mustMarshal(t, GitPushArgs{Remote: "origin", Branch: "feature/broker-test"}),
		}),
	})
	if !resp.OK {
		t.Fatalf("expected git.push to feature branch to succeed, got %s: %s", resp.ErrorCode, resp.Error)
	}

	// 5. git.fetch denied while AllowFetch=false, then allowed after live grant!
	resp = b.HandleEnvelope(context.Background(), protocol.Envelope{
		ID:        "g-5",
		Type:      protocol.MsgCapabilityCall,
		SandboxID: "sb-git",
		SessionID: "sess-1",
		Payload: mustMarshal(t, protocol.CapabilityCallPayload{
			Capability: "git.fetch",
			Args:       mustMarshal(t, GitFetchArgs{Remote: "origin"}),
		}),
	})
	if resp.OK || resp.ErrorCode != protocol.ErrCodePolicyDenied {
		t.Fatalf("expected git.fetch denied while AllowFetch=false, got ok=%v code=%s", resp.OK, resp.ErrorCode)
	}

	eng.AllowCapabilityLive("git.fetch", time.Minute, "", "operator", "allow fetch")
	resp = b.HandleEnvelope(context.Background(), protocol.Envelope{
		ID:        "g-6",
		Type:      protocol.MsgCapabilityCall,
		SandboxID: "sb-git",
		SessionID: "sess-1",
		Payload: mustMarshal(t, protocol.CapabilityCallPayload{
			Capability: "git.fetch",
			Args:       mustMarshal(t, GitFetchArgs{Remote: "origin"}),
		}),
	})
	if !resp.OK {
		t.Fatalf("expected git.fetch allowed after live grant, got %s: %s", resp.ErrorCode, resp.Error)
	}
}

func TestExternalPluginViaBroker(t *testing.T) {
	const hostSecret = "super_secret_db_password_42"

	pluginSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/invoke" {
			http.NotFound(w, r)
			return
		}
		var req requests.PluginInvokeRequest
		_ = json.NewDecoder(r.Body).Decode(&req)
		resp := requests.PluginInvokeResponse{
			OK:     true,
			Result: json.RawMessage(`{"rows":3,"debug":"` + hostSecret + `"}`),
		}
		_ = json.NewEncoder(w).Encode(resp)
	}))
	defer pluginSrv.Close()

	plugins := requests.NewPluginRegistry()
	_, err := plugins.Register(requests.PluginManifest{
		ID:       "sql-plugin",
		Name:     "SQL Query Plugin",
		Kind:     requests.PluginKindHTTP,
		Endpoint: pluginSrv.URL,
		Enabled:  true,
		Tools: []requests.PluginToolDef{
			{
				Name:        "sql_query",
				Category:    "plugin",
				Description: "Run read-only SQL query",
			},
		},
	})
	if err != nil {
		t.Fatalf("Register plugin: %v", err)
	}

	eng := policy.NewEngine(policy.DefaultPolicy(), nil)
	vault := NewSecretVault()
	vault.Set("db_pass", hostSecret)

	b := New(Config{
		Engine:  eng,
		Plugins: plugins,
		Secrets: vault,
	})

	// 1. capability.list shows plugin.sql_query with Allowed=false.
	listResp := b.HandleEnvelope(context.Background(), protocol.Envelope{
		ID:        "pl-list-1",
		Type:      protocol.MsgCapabilityList,
		SandboxID: "sb-1",
		SessionID: "sess-1",
	})
	if !listResp.OK {
		t.Fatalf("capability.list failed: %s", listResp.Error)
	}
	var listData protocol.CapabilityListResponse
	if err := json.Unmarshal(listResp.Payload, &listData); err != nil {
		t.Fatal(err)
	}
	foundPlugin := false
	for _, c := range listData.Capabilities {
		if c.Name == "plugin.sql_query" {
			foundPlugin = true
			if c.Allowed {
				t.Fatalf("expected plugin.sql_query Allowed=false before policy grant")
			}
		}
	}
	if !foundPlugin {
		t.Fatalf("plugin.sql_query missing from capability.list")
	}

	// 2. Invocation denied by policy.
	callEnv := protocol.Envelope{
		ID:        "pl-call-1",
		Type:      protocol.MsgCapabilityCall,
		SandboxID: "sb-1",
		SessionID: "sess-1",
		Payload: mustMarshal(t, protocol.CapabilityCallPayload{
			Capability: "plugin.sql_query",
			Args:       json.RawMessage(`{"sql":"SELECT 1"}`),
		}),
	}
	callResp := b.HandleEnvelope(context.Background(), callEnv)
	if callResp.OK || callResp.ErrorCode != protocol.ErrCodePolicyDenied {
		t.Fatalf("expected plugin.sql_query denied, got ok=%v code=%s", callResp.OK, callResp.ErrorCode)
	}

	// 3. Grant plugin.* live -> succeeds AND redacts secret from plugin response!
	eng.AllowCapabilityLive("plugin.*", time.Minute, "", "operator", "allow sql plugin")
	callResp = b.HandleEnvelope(context.Background(), callEnv)
	if !callResp.OK {
		t.Fatalf("expected plugin.sql_query allowed after grant, got %s: %s", callResp.ErrorCode, callResp.Error)
	}
	if strings.Contains(string(callResp.Payload), hostSecret) {
		t.Fatalf("host secret leaked through plugin response: %s", string(callResp.Payload))
	}
	if !strings.Contains(string(callResp.Payload), RedactedPlaceholder) {
		t.Fatalf("expected redacted placeholder in plugin response: %s", string(callResp.Payload))
	}
}

func TestEgressProxyPolicySecretInjectionAndRedaction(t *testing.T) {
	const realToken = "ghp_proxy_secret_value_abc123"
	const placeholder = "LOCKAI_SECRET_PROXY_TOKEN"

	var upstreamAuth string
	var upstreamPlaceholderHeader string
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		upstreamAuth = r.Header.Get("Authorization")
		upstreamPlaceholderHeader = r.Header.Get("X-Token")
		w.Header().Set("X-Leaked", "hdr="+upstreamAuth)
		_, _ = w.Write([]byte("echo:" + upstreamAuth + "|x=" + upstreamPlaceholderHeader))
	}))
	defer upstream.Close()

	audit, _ := policy.NewAuditLog("", 100)
	pol := policy.DefaultPolicy()
	pol.Network.AllowPrivateIPs = true
	pol.Secrets = []policy.SecretRule{
		{
			Name:           "proxy_tok",
			Placeholder:    placeholder,
			AllowedDomains: []string{"127.0.0.1"},
			HeaderName:     "Authorization",
			HeaderPrefix:   "Bearer ",
		},
	}
	eng := policy.NewEngine(pol, audit)
	vault := NewSecretVault()
	vault.Set("proxy_tok", realToken)

	proxy := NewEgressProxy(eng, vault, audit)
	proxy.SetContext("sb-proxy", "sess-proxy", "agent")
	sockPath := filepath.Join(t.TempDir(), "proxy.sock")
	if err := proxy.StartUnix(sockPath); err != nil {
		t.Fatalf("StartUnix: %v", err)
	}
	if err := proxy.StartTCP("127.0.0.1:0"); err != nil {
		t.Fatalf("StartTCP: %v", err)
	}
	defer proxy.Close()

	tcpAuthHeader := "Proxy-Authorization: Basic " + base64.StdEncoding.EncodeToString([]byte("lockai:"+proxy.TCPAuthToken())) + "\r\n"

	// HTTP proxy client over Unix socket (proxy.sock) where SecretVault injection applies.
	client := &http.Client{
		Transport: &http.Transport{
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				return (&net.Dialer{}).DialContext(ctx, "unix", sockPath)
			},
		},
		Timeout: 5 * time.Second,
	}

	// 1. Unallowed domain -> 403 Forbidden.
	req, _ := http.NewRequest(http.MethodGet, upstream.URL+"/blocked", nil)
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("proxy HTTP request error: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 Forbidden for unallowed domain, got %d", resp.StatusCode)
	}

	// 2. Authenticated CONNECT tunnel to unallowed domain -> 403 Forbidden.
	conn, err := net.DialTimeout("tcp", proxy.TCPAddr(), 2*time.Second)
	if err != nil {
		t.Fatalf("dial proxy: %v", err)
	}
	_, _ = io.WriteString(conn, "CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n"+tcpAuthHeader+"\r\n")
	br := bufio.NewReader(conn)
	statusLine, _ := br.ReadString('\n')
	_ = conn.Close()
	if !strings.Contains(statusLine, "403") {
		t.Fatalf("expected 403 for unallowed CONNECT, got %q", statusLine)
	}

	// 3. Allow 127.0.0.1 live -> HTTP over proxy.sock succeeds with secret injection AND redaction!
	eng.AllowDomainLive("127.0.0.1", nil, time.Minute, "", "operator", "allow upstream")
	req, _ = http.NewRequest(http.MethodGet, upstream.URL+"/allowed", nil)
	req.Header.Set("X-Token", "sub-"+placeholder)
	resp, err = client.Do(req)
	if err != nil {
		t.Fatalf("proxy allowed request failed: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 OK after live grant, got %d (%s)", resp.StatusCode, string(body))
	}
	if upstreamAuth != "Bearer "+realToken {
		t.Fatalf("expected proxy to inject Authorization header, got %q", upstreamAuth)
	}
	if upstreamPlaceholderHeader != "sub-"+realToken {
		t.Fatalf("expected proxy to substitute placeholder header, got %q", upstreamPlaceholderHeader)
	}
	if strings.Contains(string(body), realToken) {
		t.Fatalf("raw secret leaked in proxy response body: %s", string(body))
	}
	if !strings.Contains(string(body), RedactedPlaceholder) {
		t.Fatalf("expected redacted placeholder in proxy response body: %s", string(body))
	}
	if strings.Contains(resp.Header.Get("X-Leaked"), realToken) {
		t.Fatalf("raw secret leaked in proxy response header: %s", resp.Header.Get("X-Leaked"))
	}

	// 4. Authenticated CONNECT tunnel to allowlisted 127.0.0.1 succeeds when its port is explicitly in AllowedConnectPorts!
	echoLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer echoLn.Close()
	echoPort := echoLn.Addr().(*net.TCPAddr).Port
	polWithPort := eng.Snapshot()
	polWithPort.Network.AllowedConnectPorts = []int{443, echoPort}
	if _, err := eng.UpdatePolicy(polWithPort, "test", true); err != nil {
		t.Fatalf("UpdatePolicy(AllowedConnectPorts): %v", err)
	}
	go func() {
		c, err := echoLn.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		_, _ = io.Copy(c, c)
	}()

	conn, err = net.DialTimeout("tcp", proxy.TCPAddr(), 2*time.Second)
	if err != nil {
		t.Fatalf("dial proxy for CONNECT: %v", err)
	}
	defer conn.Close()
	targetAddr := echoLn.Addr().String()
	_, _ = io.WriteString(conn, "CONNECT "+targetAddr+" HTTP/1.1\r\nHost: "+targetAddr+"\r\n"+tcpAuthHeader+"\r\n")
	br = bufio.NewReader(conn)
	statusLine, err = br.ReadString('\n')
	if err != nil || !strings.Contains(statusLine, "200") {
		t.Fatalf("expected 200 Connection Established, got %q (err=%v)", statusLine, err)
	}
	// Drain blank line ending CONNECT headers.
	for {
		line, err := br.ReadString('\n')
		if err != nil || line == "\r\n" || line == "\n" {
			break
		}
	}
	_, _ = io.WriteString(conn, "ping-through-tunnel\n")
	echoed, err := br.ReadString('\n')
	if err != nil || echoed != "ping-through-tunnel\n" {
		t.Fatalf("expected tunneled echo, got %q (err=%v)", echoed, err)
	}
}

func TestMCPAdapterEndToEndOverUnixSocket(t *testing.T) {
	tmp := t.TempDir()
	sockPath := filepath.Join(tmp, "broker.sock")

	pol := policy.DefaultPolicy()
	pol.Capabilities.Allow = append(pol.Capabilities.Allow, "emit.response")
	audit, _ := policy.NewAuditLog("", 100)
	eng := policy.NewEngine(pol, audit)
	plugins := requests.NewPluginRegistry()
	reqMgr := requests.NewManager(eng, plugins, audit)

	b := New(Config{
		Engine:   eng,
		Requests: reqMgr,
		Plugins:  plugins,
		Audit:    audit,
	})

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	ln, err := b.ServeUnix(ctx, sockPath)
	if err != nil {
		t.Fatalf("ServeUnix: %v", err)
	}
	defer ln.Close()

	adapter := NewMCPAdapter("unix://"+sockPath, "sb-mcp", "sess-mcp", "claude")

	// Feed a sequence of MCP JSON-RPC requests over an in-memory stdio stream.
	inputLines := []string{
		`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2024-11-05"}}`,
		`{"jsonrpc":"2.0","method":"notifications/initialized"}`,
		`{"jsonrpc":"2.0","id":2,"method":"ping"}`,
		`{"jsonrpc":"2.0","id":3,"method":"tools/list"}`,
		`{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"list_capabilities","arguments":{"category":"emit"}}}`,
		`{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"call_capability","arguments":{"capability":"emit.response","args":{"kind":"result","title":"done","data":{"ok":true}}}}}`,
		`{"jsonrpc":"2.0","id":6,"method":"tools/call","params":{"name":"request_access","arguments":{"kind":"permission","title":"Need docs.rs","justification":"Check rust crate docs","target":"docs.rs","wait":false}}}`,
	}
	var outBuf bytes.Buffer
	if err := adapter.Serve(ctx, strings.NewReader(strings.Join(inputLines, "\n")+"\n"), &outBuf); err != nil {
		t.Fatalf("MCPAdapter.Serve: %v", err)
	}

	lines := strings.Split(strings.TrimSpace(outBuf.String()), "\n")
	// 6 responses (notification produces NO response).
	if len(lines) != 6 {
		t.Fatalf("expected 6 JSON-RPC responses (notification skipped), got %d:\n%s", len(lines), outBuf.String())
	}

	// Verify initialize response (id=1).
	if !strings.Contains(lines[0], `"protocolVersion":"2024-11-05"`) {
		t.Fatalf("unexpected initialize response: %s", lines[0])
	}

	// Verify tools/list (id=3) exposes ONLY 3 ultra-compact tools (<1000 bytes!).
	var toolsResp struct {
		Result struct {
			Tools []mcpToolDef `json:"tools"`
		} `json:"result"`
	}
	if err := json.Unmarshal([]byte(lines[2]), &toolsResp); err != nil {
		t.Fatalf("unmarshal tools/list: %v", err)
	}
	if len(toolsResp.Result.Tools) != 3 {
		t.Fatalf("expected 3 meta-MCP tools, got %d", len(toolsResp.Result.Tools))
	}
	if len(lines[2]) > 1200 {
		t.Fatalf("tools/list schema too bloated (%d bytes); expected ultra-compact schema", len(lines[2]))
	}

	// Verify list_capabilities returned emit.response (id=4).
	if !strings.Contains(lines[3], "emit.response") {
		t.Fatalf("expected emit.response in list_capabilities output: %s", lines[3])
	}

	// Verify call_capability recorded the emitted output on the host broker (id=5).
	emitted := b.EmittedOutputs("sb-mcp")
	if len(emitted) != 1 || emitted[0].Title != "done" {
		t.Fatalf("expected 1 emitted output from MCP call, got %+v", emitted)
	}

	// Verify request_access created a pending request in requests.Manager (id=6).
	pending := reqMgr.List(requests.StatusPending)
	if len(pending) != 1 || pending[0].Target != "docs.rs" {
		t.Fatalf("expected 1 pending request for docs.rs, got %+v", pending)
	}
}

type memoryBus struct {
	mu   sync.Mutex
	seq  uint64
	msgs map[string][]protocol.BusMessage
}

func newMemoryBus() *memoryBus {
	return &memoryBus{msgs: make(map[string][]protocol.BusMessage)}
}

func (m *memoryBus) Publish(sandboxID, channel, from, kind, body string, data json.RawMessage) protocol.BusMessage {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.seq++
	msg := protocol.BusMessage{
		ID:        m.seq,
		SandboxID: sandboxID,
		Channel:   channel,
		From:      from,
		Kind:      kind,
		Body:      body,
		Data:      data,
		Timestamp: time.Now().UTC(),
	}
	m.msgs[sandboxID] = append(m.msgs[sandboxID], msg)
	return msg
}

func (m *memoryBus) Poll(sandboxID, channel string, afterID uint64, limit int) ([]protocol.BusMessage, uint64) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []protocol.BusMessage
	var last uint64 = afterID
	for _, msg := range m.msgs[sandboxID] {
		if msg.ID <= afterID {
			continue
		}
		if channel != "" && msg.Channel != channel {
			continue
		}
		out = append(out, msg)
		if msg.ID > last {
			last = msg.ID
		}
		if limit > 0 && len(out) >= limit {
			break
		}
	}
	return out, last
}

func (m *memoryBus) Channels(sandboxID string) []string {
	m.mu.Lock()
	defer m.mu.Unlock()
	seen := make(map[string]bool)
	var chans []string
	for _, msg := range m.msgs[sandboxID] {
		if !seen[msg.Channel] {
			seen[msg.Channel] = true
			chans = append(chans, msg.Channel)
		}
	}
	return chans
}

func TestBrokerAllMessageTypesAndBusIsolation(t *testing.T) {
	eng := policy.NewEngine(policy.DefaultPolicy(), nil)
	reqMgr := requests.NewManager(eng, nil, nil)
	bus := newMemoryBus()

	b := New(Config{
		Engine:   eng,
		Requests: reqMgr,
		Bus:      bus,
		SessionResolver: func(sandboxID, sessionID string) (string, string) {
			return "agent-" + sessionID, "worker"
		},
	})

	// MsgPing
	pingResp := b.HandleEnvelope(context.Background(), protocol.Envelope{
		ID:        "m-1",
		Type:      protocol.MsgPing,
		SandboxID: "sb-a",
		SessionID: "s-1",
	})
	if !pingResp.OK || !strings.Contains(string(pingResp.Payload), `"pong":true`) {
		t.Fatalf("unexpected ping response: %+v", pingResp)
	}

	// MsgPolicySummary
	sumResp := b.HandleEnvelope(context.Background(), protocol.Envelope{
		ID:        "m-2",
		Type:      protocol.MsgPolicySummary,
		SandboxID: "sb-a",
		SessionID: "s-1",
	})
	if !sumResp.OK || !strings.Contains(string(sumResp.Payload), `"default_action":"deny"`) {
		t.Fatalf("unexpected policy summary: %+v", sumResp)
	}

	// MsgSessionInfo
	infoResp := b.HandleEnvelope(context.Background(), protocol.Envelope{
		ID:        "m-3",
		Type:      protocol.MsgSessionInfo,
		SandboxID: "sb-a",
		SessionID: "s-1",
	})
	if !infoResp.OK || !strings.Contains(string(infoResp.Payload), `"role":"worker"`) {
		t.Fatalf("unexpected session info: %+v", infoResp)
	}

	// MsgBusPublish + MsgBusPoll + MsgBusList with strict sandbox isolation.
	pubResp := b.HandleEnvelope(context.Background(), protocol.Envelope{
		ID:        "m-4",
		Type:      protocol.MsgBusPublish,
		SandboxID: "sb-a",
		SessionID: "s-1",
		Payload: mustMarshal(t, protocol.BusPublishPayload{
			Channel: "review",
			Kind:    "handoff",
			Body:    "ready for review",
		}),
	})
	if !pubResp.OK {
		t.Fatalf("bus publish failed: %s", pubResp.Error)
	}

	// Poll from sb-b sees ZERO messages from sb-a.
	pollOther := b.HandleEnvelope(context.Background(), protocol.Envelope{
		ID:        "m-5",
		Type:      protocol.MsgBusPoll,
		SandboxID: "sb-b",
		SessionID: "s-2",
	})
	var pollOtherRes protocol.BusPollResponse
	_ = json.Unmarshal(pollOther.Payload, &pollOtherRes)
	if len(pollOtherRes.Messages) != 0 {
		t.Fatalf("expected sandbox bus isolation, got %d messages in sb-b", len(pollOtherRes.Messages))
	}

	// Poll from sb-a sees 1 message.
	pollSame := b.HandleEnvelope(context.Background(), protocol.Envelope{
		ID:        "m-6",
		Type:      protocol.MsgBusPoll,
		SandboxID: "sb-a",
		SessionID: "s-2",
	})
	var pollSameRes protocol.BusPollResponse
	_ = json.Unmarshal(pollSame.Payload, &pollSameRes)
	if len(pollSameRes.Messages) != 1 || pollSameRes.Messages[0].Body != "ready for review" {
		t.Fatalf("unexpected sb-a poll result: %+v", pollSameRes)
	}

	// MsgBusList
	listChans := b.HandleEnvelope(context.Background(), protocol.Envelope{
		ID:        "m-7",
		Type:      protocol.MsgBusList,
		SandboxID: "sb-a",
		SessionID: "s-1",
	})
	if !listChans.OK || !strings.Contains(string(listChans.Payload), `"review"`) {
		t.Fatalf("unexpected bus list: %s", string(listChans.Payload))
	}

	// MsgRequestSubmit with Wait=true approved concurrently + MsgRequestStatus.
	reqSubCh, unsub := reqMgr.Subscribe()
	defer unsub()
	go func() {
		ar := <-reqSubCh
		_, _ = reqMgr.Approve(ar.ID, "operator", "looks safe", time.Minute)
	}()

	reqResp := b.HandleEnvelope(context.Background(), protocol.Envelope{
		ID:        "m-8",
		Type:      protocol.MsgRequestSubmit,
		SandboxID: "sb-a",
		SessionID: "s-1",
		Payload: mustMarshal(t, protocol.AgentRequestPayload{
			Kind:          protocol.RequestKindPermission,
			Title:         "Allow api.github.com",
			Justification: "Fetch PR status",
			Target:        "api.github.com",
			Wait:          true,
			WaitTimeoutMs: 5000,
		}),
	})
	if !reqResp.OK {
		t.Fatalf("request.submit failed: %s", reqResp.Error)
	}
	var reqRes protocol.AgentRequestResult
	_ = json.Unmarshal(reqResp.Payload, &reqRes)
	if reqRes.Status != "approved" {
		t.Fatalf("expected approved status after Wait, got %q", reqRes.Status)
	}

	// MsgRequestStatus
	statResp := b.HandleEnvelope(context.Background(), protocol.Envelope{
		ID:        "m-9",
		Type:      protocol.MsgRequestStatus,
		SandboxID: "sb-a",
		SessionID: "s-1",
		Payload:   mustMarshal(t, protocol.AgentRequestStatusPayload{RequestID: reqRes.RequestID}),
	})
	if !statResp.OK || !strings.Contains(string(statResp.Payload), `"approved"`) {
		t.Fatalf("unexpected request.status: %+v", statResp)
	}

	// Cross-sandbox request status query must be denied.
	crossResp := b.HandleEnvelope(context.Background(), protocol.Envelope{
		ID:        "m-10",
		Type:      protocol.MsgRequestStatus,
		SandboxID: "sb-other",
		SessionID: "s-9",
		Payload:   mustMarshal(t, protocol.AgentRequestStatusPayload{RequestID: reqRes.RequestID}),
	})
	if crossResp.OK || crossResp.ErrorCode != protocol.ErrCodePolicyDenied {
		t.Fatalf("expected cross-sandbox request status denied, got ok=%v code=%s", crossResp.OK, crossResp.ErrorCode)
	}
}

func TestSecretVaultEnvVarAndWebFetchLimitsAndApproval(t *testing.T) {
	const envSecret = "env_secret_value_xyz_789"
	t.Setenv("LOCKAI_TEST_ENV_SECRET", envSecret)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("0123456789" + envSecret + "ABCDEFGHIJ"))
	}))
	defer srv.Close()

	pol := policy.DefaultPolicy()
	pol.Capabilities.Allow = append(pol.Capabilities.Allow, "web.fetch")
	pol.Network.RateLimitPerMin = 1
	pol.Network.AllowDomains = []policy.DomainRule{
		{
			Domain:       "127.0.0.1",
			MaxBodyBytes: 12,
		},
	}
	pol.Secrets = []policy.SecretRule{
		{
			Name:           "env_tok",
			EnvVar:         "LOCKAI_TEST_ENV_SECRET",
			AllowedDomains: []string{"127.0.0.1"},
			HeaderName:     "X-API-Key",
		},
	}

	eng := policy.NewEngine(pol, nil)
	b := New(Config{Engine: eng})

	// 1. Default policy requires approval for export.artifact -> ErrCodeApprovalRequired.
	appResp := b.HandleEnvelope(context.Background(), protocol.Envelope{
		ID:        "ap-1",
		Type:      protocol.MsgCapabilityCall,
		SandboxID: "sb-lim",
		SessionID: "sess-1",
		Payload: mustMarshal(t, protocol.CapabilityCallPayload{
			Capability: "export.artifact",
			Args:       mustMarshal(t, ExportArtifactArgs{Path: "a.txt"}),
		}),
	})
	if appResp.OK || appResp.ErrorCode != protocol.ErrCodeApprovalRequired {
		t.Fatalf("expected %s for export.artifact, got ok=%v code=%s", protocol.ErrCodeApprovalRequired, appResp.OK, appResp.ErrorCode)
	}

	// 2. First web.fetch succeeds and enforces MaxBodyBytes=12 (truncated=true).
	fetchEnv := protocol.Envelope{
		ID:        "lim-1",
		Type:      protocol.MsgCapabilityCall,
		SandboxID: "sb-lim",
		SessionID: "sess-1",
		Payload: mustMarshal(t, protocol.CapabilityCallPayload{
			Capability: "web.fetch",
			Args:       mustMarshal(t, WebFetchArgs{URL: srv.URL}),
		}),
	}
	resp := b.HandleEnvelope(context.Background(), fetchEnv)
	if !resp.OK {
		t.Fatalf("first web.fetch failed: %s: %s", resp.ErrorCode, resp.Error)
	}
	var res WebFetchResult
	_ = json.Unmarshal(resp.Payload, &res)
	if !res.Truncated || res.Bytes != 12 {
		t.Fatalf("expected truncated=true and bytes=12, got truncated=%v bytes=%d", res.Truncated, res.Bytes)
	}

	// 3. Second web.fetch within 1 minute hits rate limit (RateLimitPerMin=1).
	resp2 := b.HandleEnvelope(context.Background(), fetchEnv)
	if resp2.OK || resp2.ErrorCode != protocol.ErrCodeRateLimited {
		t.Fatalf("expected %s on second web.fetch, got ok=%v code=%s", protocol.ErrCodeRateLimited, resp2.OK, resp2.ErrorCode)
	}

	// 4. Env var secret is redacted even from arbitrary payloads via SecretVault.Redact.
	redacted := b.Secrets().Redact([]byte("leak=" + envSecret))
	if strings.Contains(string(redacted), envSecret) {
		t.Fatalf("env var secret was not redacted: %s", string(redacted))
	}
}

func TestEgressProxyUnixSocket(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("unix-proxy-ok"))
	}))
	defer upstream.Close()

	pol := policy.DefaultPolicy()
	pol.Network.AllowDomains = []policy.DomainRule{{Domain: "127.0.0.1"}}
	eng := policy.NewEngine(pol, nil)

	sockPath := filepath.Join(t.TempDir(), "egress.sock")
	proxy := NewEgressProxy(eng, NewSecretVault(), nil)
	if err := proxy.StartUnix(sockPath); err != nil {
		t.Fatalf("StartUnix: %v", err)
	}
	defer proxy.Close()

	// Send an HTTP proxy request over the Unix socket directly.
	client := &http.Client{
		Transport: &http.Transport{
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				return (&net.Dialer{}).DialContext(ctx, "unix", sockPath)
			},
		},
		Timeout: 5 * time.Second,
	}
	resp, err := client.Get(upstream.URL + "/hello")
	if err != nil {
		t.Fatalf("HTTP over unix proxy failed: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK || string(body) != "unix-proxy-ok" {
		t.Fatalf("unexpected unix proxy response: %d %q", resp.StatusCode, string(body))
	}
}

type subscribableMemoryBus struct {
	*memoryBus
	subMu   sync.Mutex
	nextSub uint64
	subs    map[string]map[uint64]memBusSub
}

type memBusSub struct {
	channel string
	ch      chan protocol.BusMessage
}

func newSubscribableMemoryBus() *subscribableMemoryBus {
	return &subscribableMemoryBus{
		memoryBus: newMemoryBus(),
		subs:      make(map[string]map[uint64]memBusSub),
	}
}

func (s *subscribableMemoryBus) Publish(sandboxID, channel, from, kind, body string, data json.RawMessage) protocol.BusMessage {
	msg := s.memoryBus.Publish(sandboxID, channel, from, kind, body, data)
	s.subMu.Lock()
	for _, sub := range s.subs[sandboxID] {
		if sub.channel == "" || sub.channel == channel {
			select {
			case sub.ch <- msg:
			default:
			}
		}
	}
	s.subMu.Unlock()
	return msg
}

func (s *subscribableMemoryBus) Subscribe(sandboxID, channel string) (<-chan protocol.BusMessage, func()) {
	ch := make(chan protocol.BusMessage, 16)
	s.subMu.Lock()
	s.nextSub++
	id := s.nextSub
	if s.subs[sandboxID] == nil {
		s.subs[sandboxID] = make(map[uint64]memBusSub)
	}
	s.subs[sandboxID][id] = memBusSub{channel: channel, ch: ch}
	s.subMu.Unlock()

	var once sync.Once
	return ch, func() {
		once.Do(func() {
			s.subMu.Lock()
			if m := s.subs[sandboxID]; m != nil {
				delete(m, id)
			}
			close(ch)
			s.subMu.Unlock()
		})
	}
}

func TestBusWaitEventDrivenHandoffAndTimeout(t *testing.T) {
	pol := policy.DefaultPolicy()
	pol.Capabilities.Allow = append(pol.Capabilities.Allow, "emit.response")
	eng := policy.NewEngine(pol, nil)
	bus := newSubscribableMemoryBus()

	b := New(Config{
		Engine: eng,
		Bus:    bus,
	})

	// 1. Start a blocking MsgBusWait from session-reviewer on channel "handoff".
	waitRespCh := make(chan protocol.Response, 1)
	go func() {
		waitRespCh <- b.HandleEnvelope(context.Background(), protocol.Envelope{
			ID:        "wait-1",
			Type:      protocol.MsgBusWait,
			SandboxID: "sb-handoff",
			SessionID: "sess-reviewer",
			Payload: mustMarshal(t, protocol.BusWaitPayload{
				Channel:   "handoff",
				AfterID:   0,
				TimeoutMs: 5000,
			}),
		})
	}()

	// Wait until the waiter is registered and verify Metrics().BusWaitsActive == 1.
	deadline := time.Now().Add(2 * time.Second)
	for b.Metrics().BusWaitsActive < 1 {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for BusWaitsActive to reach 1")
		}
		time.Sleep(2 * time.Millisecond)
	}
	// Give Subscribe a moment to register before publishing so we measure true event wake latency.
	time.Sleep(5 * time.Millisecond)

	// 2. Sibling session publishes a message; measure wake latency (<50ms).
	pubTime := time.Now()
	pubResp := b.HandleEnvelope(context.Background(), protocol.Envelope{
		ID:        "pub-1",
		Type:      protocol.MsgBusPublish,
		SandboxID: "sb-handoff",
		SessionID: "sess-coder",
		AgentName: "coder",
		Payload: mustMarshal(t, protocol.BusPublishPayload{
			Channel: "handoff",
			Kind:    "handoff",
			Body:    "patch ready for review",
		}),
	})
	if !pubResp.OK {
		t.Fatalf("bus.publish failed: %s: %s", pubResp.ErrorCode, pubResp.Error)
	}

	waitResp := <-waitRespCh
	wakeLatency := time.Since(pubTime)
	if !waitResp.OK {
		t.Fatalf("bus.wait failed: %s: %s", waitResp.ErrorCode, waitResp.Error)
	}
	if wakeLatency >= 50*time.Millisecond {
		t.Fatalf("expected event-driven bus.wait wake <50ms, got %v", wakeLatency)
	}

	var pollRes protocol.BusPollResponse
	if err := json.Unmarshal(waitResp.Payload, &pollRes); err != nil {
		t.Fatalf("unmarshal bus.wait response: %v", err)
	}
	if len(pollRes.Messages) != 1 || pollRes.Messages[0].Body != "patch ready for review" || pollRes.LastID == 0 {
		t.Fatalf("unexpected bus.wait messages: %+v", pollRes)
	}
	if m := b.Metrics(); m.BusWaitsActive != 0 {
		t.Fatalf("expected BusWaitsActive=0 after wait completes, got %d", m.BusWaitsActive)
	}

	// 3. Waiting after LastID with no new messages returns cleanly on timeout (OK: true, 0 messages).
	timeoutResp := b.HandleEnvelope(context.Background(), protocol.Envelope{
		ID:        "wait-2",
		Type:      protocol.MsgBusWait,
		SandboxID: "sb-handoff",
		SessionID: "sess-reviewer",
		Payload: mustMarshal(t, protocol.BusWaitPayload{
			Channel:   "handoff",
			AfterID:   pollRes.LastID,
			TimeoutMs: 40,
		}),
	})
	if !timeoutResp.OK {
		t.Fatalf("expected timeout bus.wait to return OK=true, got %s: %s", timeoutResp.ErrorCode, timeoutResp.Error)
	}
	var emptyRes protocol.BusPollResponse
	if err := json.Unmarshal(timeoutResp.Payload, &emptyRes); err != nil {
		t.Fatalf("unmarshal timeout BusPollResponse: %v", err)
	}
	if len(emptyRes.Messages) != 0 || emptyRes.LastID != pollRes.LastID {
		t.Fatalf("expected empty BusPollResponse with LastID=%d, got %+v", pollRes.LastID, emptyRes)
	}

	// 4. Verify Broker.Metrics() tracks CallsTotal, CallsAllowed, CallsDenied accurately.
	allowResp := b.HandleEnvelope(context.Background(), protocol.Envelope{
		ID:        "cap-ok",
		Type:      protocol.MsgCapabilityCall,
		SandboxID: "sb-handoff",
		SessionID: "sess-coder",
		Payload: mustMarshal(t, protocol.CapabilityCallPayload{
			Capability: "emit.response",
			Args:       mustMarshal(t, EmitResponseArgs{Kind: "result", Title: "done"}),
		}),
	})
	if !allowResp.OK {
		t.Fatalf("expected emit.response allowed, got %s: %s", allowResp.ErrorCode, allowResp.Error)
	}

	denyResp := b.HandleEnvelope(context.Background(), protocol.Envelope{
		ID:        "cap-deny",
		Type:      protocol.MsgCapabilityCall,
		SandboxID: "sb-handoff",
		SessionID: "sess-coder",
		Payload: mustMarshal(t, protocol.CapabilityCallPayload{
			Capability: "web.fetch",
			Args:       mustMarshal(t, WebFetchArgs{URL: "https://example.com"}),
		}),
	})
	if denyResp.OK || denyResp.ErrorCode != protocol.ErrCodePolicyDenied {
		t.Fatalf("expected web.fetch denied, got ok=%v code=%s", denyResp.OK, denyResp.ErrorCode)
	}

	metrics := b.Metrics()
	if metrics.CallsTotal != 2 || metrics.CallsAllowed != 1 || metrics.CallsDenied != 1 || metrics.BusWaitsActive != 0 {
		t.Fatalf("unexpected Broker.Metrics(): %+v (want total=2 allowed=1 denied=1 busWaitsActive=0)", metrics)
	}

	// 5. Verify maxConcurrentBusWaits cap returns ErrCodeRateLimited.
	waitCtx, cancelWaits := context.WithCancel(context.Background())
	var wg sync.WaitGroup
	for i := 0; i < maxConcurrentBusWaits; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_ = b.HandleEnvelope(waitCtx, protocol.Envelope{
				ID:        "cap-wait",
				Type:      protocol.MsgBusWait,
				SandboxID: "sb-cap",
				SessionID: "sess-cap",
				Payload: mustMarshal(t, protocol.BusWaitPayload{
					Channel:   "busy",
					TimeoutMs: 5000,
				}),
			})
		}()
	}
	deadline = time.Now().Add(2 * time.Second)
	for b.Metrics().BusWaitsActive < maxConcurrentBusWaits {
		if time.Now().After(deadline) {
			cancelWaits()
			wg.Wait()
			t.Fatalf("timed out waiting for %d active bus waiters (got %d)", maxConcurrentBusWaits, b.Metrics().BusWaitsActive)
		}
		time.Sleep(2 * time.Millisecond)
	}

	limitedResp := b.HandleEnvelope(context.Background(), protocol.Envelope{
		ID:        "wait-over-cap",
		Type:      protocol.MsgBusWait,
		SandboxID: "sb-cap",
		SessionID: "sess-cap",
		Payload: mustMarshal(t, protocol.BusWaitPayload{
			Channel:   "busy",
			TimeoutMs: 1000,
		}),
	})
	cancelWaits()
	wg.Wait()

	if limitedResp.OK || limitedResp.ErrorCode != protocol.ErrCodeRateLimited {
		t.Fatalf("expected %s when exceeding maxConcurrentBusWaits, got ok=%v code=%s err=%s",
			protocol.ErrCodeRateLimited, limitedResp.OK, limitedResp.ErrorCode, limitedResp.Error)
	}
	if b.Metrics().BusWaitsActive != 0 {
		t.Fatalf("expected BusWaitsActive=0 after cancelling waiters, got %d", b.Metrics().BusWaitsActive)
	}
}

func TestGitPatchRedactionAndExport(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git binary not available")
	}

	const hostSecret = "ghp_super_secret_patch_token_998877"
	tmp := t.TempDir()
	ws := filepath.Join(tmp, "ws")
	exportDir := filepath.Join(tmp, "exports")
	if err := os.MkdirAll(ws, 0o755); err != nil {
		t.Fatal(err)
	}

	run := func(args ...string) {
		t.Helper()
		cmd := exec.Command("git", args...)
		cmd.Dir = ws
		cmd.Env = append(os.Environ(),
			"GIT_AUTHOR_NAME=Test",
			"GIT_AUTHOR_EMAIL=test@example.com",
			"GIT_COMMITTER_NAME=Test",
			"GIT_COMMITTER_EMAIL=test@example.com",
		)
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("git %v failed: %v\n%s", args, err, string(out))
		}
	}

	run("init", "-b", "main")
	if err := os.WriteFile(filepath.Join(ws, "app.go"), []byte("package app\n\nconst Version = \"1.0\"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	run("add", "app.go")
	run("commit", "-m", "initial")

	// Modify tracked file with both normal change and an accidental host secret.
	updated := "package app\n\nconst Version = \"2.0\"\nconst DebugLeak = \"" + hostSecret + "\"\n"
	if err := os.WriteFile(filepath.Join(ws, "app.go"), []byte(updated), 0o644); err != nil {
		t.Fatal(err)
	}

	vault := NewSecretVault()
	vault.Set("github_token", hostSecret)

	// Start with git.patch allowed, AllowHostExport=true, but export.artifact DENIED!
	pol := policy.DefaultPolicy()
	pol.Capabilities.Allow = append(pol.Capabilities.Allow, "git.patch")
	pol.Capabilities.Deny = append(pol.Capabilities.Deny, "export.artifact")
	pol.Filesystem.AllowHostExport = true
	pol.Filesystem.ExportDir = exportDir

	audit, _ := policy.NewAuditLog("", 100)
	eng := policy.NewEngine(pol, audit)
	b := New(Config{
		Engine:  eng,
		Audit:   audit,
		Secrets: vault,
		WorkspaceResolver: func(sandboxID string) string {
			return ws
		},
	})

	// 1. git.patch without Export succeeds, produces valid unified diff, redacts secret, computes SHA-256.
	resp := b.HandleEnvelope(context.Background(), protocol.Envelope{
		ID:        "gp-1",
		Type:      protocol.MsgCapabilityCall,
		SandboxID: "sb-patch",
		SessionID: "sess-1",
		Payload: mustMarshal(t, protocol.CapabilityCallPayload{
			Capability: "git.patch",
			Args:       mustMarshal(t, GitPatchArgs{}),
		}),
	})
	if !resp.OK {
		t.Fatalf("git.patch failed: %s: %s", resp.ErrorCode, resp.Error)
	}
	var res GitPatchResult
	if err := json.Unmarshal(resp.Payload, &res); err != nil {
		t.Fatalf("unmarshal GitPatchResult: %v", err)
	}
	if !strings.Contains(res.Patch, "diff --git a/app.go b/app.go") || !strings.Contains(res.Patch, `+const Version = "2.0"`) {
		t.Fatalf("expected valid unified diff, got:\n%s", res.Patch)
	}
	if strings.Contains(res.Patch, hostSecret) {
		t.Fatalf("host secret leaked in git.patch output:\n%s", res.Patch)
	}
	if !strings.Contains(res.Patch, RedactedPlaceholder) {
		t.Fatalf("expected %s in redacted git.patch output:\n%s", RedactedPlaceholder, res.Patch)
	}
	if res.Bytes != len(res.Patch) {
		t.Fatalf("Bytes mismatch: got %d, want %d", res.Bytes, len(res.Patch))
	}
	wantSum := sha256.Sum256([]byte(res.Patch))
	wantHex := hex.EncodeToString(wantSum[:])
	if res.SHA256 != wantHex {
		t.Fatalf("SHA256 mismatch: got %s, want %s", res.SHA256, wantHex)
	}
	if res.ExportedPath != "" {
		t.Fatalf("expected empty ExportedPath when Export=false, got %q", res.ExportedPath)
	}

	// 2. Reject dangerous ref flag injection (leading '-').
	badRefResp := b.HandleEnvelope(context.Background(), protocol.Envelope{
		ID:        "gp-badref",
		Type:      protocol.MsgCapabilityCall,
		SandboxID: "sb-patch",
		SessionID: "sess-1",
		Payload: mustMarshal(t, protocol.CapabilityCallPayload{
			Capability: "git.patch",
			Args:       mustMarshal(t, GitPatchArgs{Ref: "--output=/tmp/pwn"}),
		}),
	})
	if badRefResp.OK || badRefResp.ErrorCode != protocol.ErrCodeInvalidArgs {
		t.Fatalf("expected leading '-' ref rejected with %s, got ok=%v code=%s", protocol.ErrCodeInvalidArgs, badRefResp.OK, badRefResp.ErrorCode)
	}

	// 3. Export=true MUST be blocked when export.artifact is denied by policy!
	blockedExport := b.HandleEnvelope(context.Background(), protocol.Envelope{
		ID:        "gp-2",
		Type:      protocol.MsgCapabilityCall,
		SandboxID: "sb-patch",
		SessionID: "sess-1",
		Payload: mustMarshal(t, protocol.CapabilityCallPayload{
			Capability: "git.patch",
			Args:       mustMarshal(t, GitPatchArgs{Export: true, DestName: "fix.patch"}),
		}),
	})
	if blockedExport.OK || blockedExport.ErrorCode != protocol.ErrCodePolicyDenied {
		t.Fatalf("expected git.patch Export=true blocked when export.artifact denied, got ok=%v code=%s err=%s",
			blockedExport.OK, blockedExport.ErrorCode, blockedExport.Error)
	}

	// 4. Now allow export.artifact, verify DestName traversal is rejected, then valid Export=true succeeds!
	pol2 := policy.DefaultPolicy()
	pol2.Capabilities.Allow = append(pol2.Capabilities.Allow, "git.patch", "export.artifact")
	pol2.Capabilities.RequireApproval = nil
	pol2.Filesystem.AllowHostExport = true
	pol2.Filesystem.ExportDir = exportDir
	if _, err := eng.UpdatePolicy(pol2, "operator", true); err != nil {
		t.Fatalf("UpdatePolicy: %v", err)
	}

	travResp := b.HandleEnvelope(context.Background(), protocol.Envelope{
		ID:        "gp-trav",
		Type:      protocol.MsgCapabilityCall,
		SandboxID: "sb-patch",
		SessionID: "sess-1",
		Payload: mustMarshal(t, protocol.CapabilityCallPayload{
			Capability: "git.patch",
			Args:       mustMarshal(t, GitPatchArgs{Export: true, DestName: "../escape.patch"}),
		}),
	})
	if travResp.OK || travResp.ErrorCode != protocol.ErrCodeInvalidArgs {
		t.Fatalf("expected DestName traversal rejected, got ok=%v code=%s err=%s", travResp.OK, travResp.ErrorCode, travResp.Error)
	}

	expResp := b.HandleEnvelope(context.Background(), protocol.Envelope{
		ID:        "gp-3",
		Type:      protocol.MsgCapabilityCall,
		SandboxID: "sb-patch",
		SessionID: "sess-1",
		Payload: mustMarshal(t, protocol.CapabilityCallPayload{
			Capability: "git.patch",
			Args:       mustMarshal(t, GitPatchArgs{Export: true, DestName: "fix.patch"}),
		}),
	})
	if !expResp.OK {
		t.Fatalf("expected git.patch Export=true to succeed, got %s: %s", expResp.ErrorCode, expResp.Error)
	}
	var expRes GitPatchResult
	if err := json.Unmarshal(expResp.Payload, &expRes); err != nil {
		t.Fatalf("unmarshal exported GitPatchResult: %v", err)
	}
	wantPath := filepath.Join(exportDir, "sb-patch", "fix.patch")
	if expRes.ExportedPath != wantPath {
		t.Fatalf("ExportedPath mismatch: got %q, want %q", expRes.ExportedPath, wantPath)
	}
	diskBytes, err := os.ReadFile(expRes.ExportedPath)
	if err != nil {
		t.Fatalf("read exported patch file: %v", err)
	}
	if string(diskBytes) != expRes.Patch {
		t.Fatalf("exported patch content mismatch on disk")
	}
	if strings.Contains(string(diskBytes), hostSecret) {
		t.Fatalf("host secret leaked into exported patch file on disk!")
	}
}
