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
	"testing"
	"time"

	"github.com/lock-ai/lock-ai/pkg/broker"
	"github.com/lock-ai/lock-ai/pkg/policy"
	"github.com/lock-ai/lock-ai/pkg/requests"
	"github.com/lock-ai/lock-ai/pkg/runtime"
)

func newTestControlServer(t *testing.T, apiToken string) (*Orchestrator, *Server, *httptest.Server) {
	t.Helper()
	stateDir := filepath.Join(t.TempDir(), "state")
	orch, err := NewOrchestrator(DaemonConfig{
		StateDir:      stateDir,
		DefaultDriver: runtime.DriverBwrap,
		APIToken:      apiToken,
	})
	if err != nil {
		t.Fatalf("NewOrchestrator: %v", err)
	}
	t.Cleanup(func() { _ = orch.Close() })

	srv := NewServer(orch)
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)
	return orch, srv, ts
}

// 9. Comprehensive control-plane adversarial security & resilience tests:
// DNS rebinding Host rejection, CSRF Sec-Fetch-Site/Origin/Content-Type rejection,
// Bearer APIToken auth (HTTP + SSE), 413 on oversized bodies, AuthToken redaction,
// security headers & CSP, 0700 state dir perms, and critical initial policy rejection.
func TestSecurityControlPlaneMiddlewareAndHardening(t *testing.T) {
	orch, _, ts := newTestControlServer(t, "")

	// (a) Verify stateDir created with 0700 permissions.
	st, err := os.Stat(orch.Config().StateDir)
	if err != nil {
		t.Fatalf("stat stateDir: %v", err)
	}
	if perm := st.Mode().Perm(); perm != 0o700 {
		t.Fatalf("expected stateDir perm 0700, got %04o", perm)
	}

	// (b) Security headers & CSP on GET /.
	uiResp, err := http.Get(ts.URL + "/")
	if err != nil {
		t.Fatalf("GET /: %v", err)
	}
	_ = uiResp.Body.Close()
	if uiResp.StatusCode != http.StatusOK {
		t.Fatalf("GET / status = %d, want 200", uiResp.StatusCode)
	}
	if uiResp.Header.Get("X-Content-Type-Options") != "nosniff" {
		t.Fatalf("missing X-Content-Type-Options: nosniff")
	}
	if uiResp.Header.Get("X-Frame-Options") != "DENY" {
		t.Fatalf("missing X-Frame-Options: DENY")
	}
	if uiResp.Header.Get("Referrer-Policy") != "no-referrer" {
		t.Fatalf("missing Referrer-Policy: no-referrer")
	}
	if csp := uiResp.Header.Get("Content-Security-Policy"); !strings.Contains(csp, "frame-ancestors 'none'") {
		t.Fatalf("missing/weak CSP header on GET /: %q", csp)
	}

	// (c) DNS Rebinding defense: evil Host: evil.com MUST be rejected with 403!
	req, _ := http.NewRequest(http.MethodGet, ts.URL+"/api/health", nil)
	req.Host = "evil.com:7700"
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("DNS rebinding request failed: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("CRITICAL: evil Host: evil.com was NOT rejected! status=%d", resp.StatusCode)
	}

	// (d) CSRF defense: Sec-Fetch-Site: cross-site MUST be rejected with 403!
	req, _ = http.NewRequest(http.MethodGet, ts.URL+"/api/health", nil)
	req.Header.Set("Sec-Fetch-Site", "cross-site")
	resp, err = http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("CRITICAL: Sec-Fetch-Site: cross-site was NOT rejected! status=%d", resp.StatusCode)
	}

	// (e) CSRF defense: mutating POST with Origin: https://evil.com MUST be rejected with 403!
	req, _ = http.NewRequest(http.MethodPost, ts.URL+"/api/plugins", strings.NewReader(`{}`))
	req.Header.Set("Origin", "https://evil.com")
	req.Header.Set("Content-Type", "application/json")
	resp, err = http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("CRITICAL: cross-origin POST (Origin: https://evil.com) was NOT rejected! status=%d", resp.StatusCode)
	}

	// (f) CSRF defense: simple-request Content-Type (text/plain, form-urlencoded, multipart) on POST /api/plugins MUST be rejected!
	for _, ct := range []string{"text/plain", "text/plain; charset=utf-8", "application/x-www-form-urlencoded", "multipart/form-data; boundary=abc"} {
		req, _ = http.NewRequest(http.MethodPost, ts.URL+"/api/plugins", strings.NewReader(`{"id":"csrf-plug","name":"x","kind":"http","endpoint":"http://127.0.0.1:9"}`))
		req.Header.Set("Content-Type", ct)
		resp, err = http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusUnsupportedMediaType {
			t.Fatalf("CRITICAL: POST /api/plugins with Content-Type=%q was NOT rejected with 415! status=%d", ct, resp.StatusCode)
		}
	}

	// (g) Oversized request body (> maxJSONBodyBytes) MUST return 413 Request Entity Too Large!
	hugeBody := bytes.Repeat([]byte("A"), maxJSONBodyBytes+1024)
	req, _ = http.NewRequest(http.MethodPost, ts.URL+"/api/plugins", bytes.NewReader(hugeBody))
	req.Header.Set("Content-Type", "application/json")
	resp, err = http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusRequestEntityTooLarge {
		t.Fatalf("expected 413 Request Entity Too Large for oversized body, got %d", resp.StatusCode)
	}

	// (h) Plugin AuthToken MUST be redacted from GET /api/plugins (and POST /api/plugins)!
	const secretPluginToken = "plg_live_super_secret_token_999"
	client := NewClient(ts.URL)
	regResp, err := client.RegisterPlugin(context.Background(), requests.PluginManifest{
		ID:        "tok-plug",
		Name:      "Token Plugin",
		Kind:      requests.PluginKindHTTP,
		Endpoint:  "http://127.0.0.1:19876",
		AuthToken: secretPluginToken,
		Enabled:   true,
	})
	if err != nil {
		t.Fatalf("RegisterPlugin: %v", err)
	}
	if regResp.AuthToken == secretPluginToken || regResp.AuthToken != broker.RedactedPlaceholder {
		t.Fatalf("POST /api/plugins leaked or did not redact AuthToken: %q", regResp.AuthToken)
	}

	rawGet, err := http.Get(ts.URL + "/api/plugins")
	if err != nil {
		t.Fatal(err)
	}
	rawBytes, _ := io.ReadAll(rawGet.Body)
	_ = rawGet.Body.Close()
	if strings.Contains(string(rawBytes), secretPluginToken) {
		t.Fatalf("CRITICAL: GET /api/plugins leaked plugin AuthToken: %s", string(rawBytes))
	}
	if !strings.Contains(string(rawBytes), broker.RedactedPlaceholder) {
		t.Fatalf("expected GET /api/plugins to contain redacted placeholder: %s", string(rawBytes))
	}

	// (i) Critical initial policy (DirectInternet=true) on CreateSandbox MUST be rejected with 409 Conflict!
	critPol := policy.DefaultPolicy()
	critPol.Network.DirectInternet = true
	_, err = client.CreateSandbox(context.Background(), CreateSandboxRequest{
		Name:   "crit-box",
		Driver: runtime.DriverBwrap,
		Policy: &critPol,
	})
	var apiErr *APIError
	if !errors.As(err, &apiErr) || apiErr.StatusCode != http.StatusConflict {
		t.Fatalf("expected 409 Conflict for critical initial policy, got err=%v", err)
	}
}

func TestSecurityControlPlaneAPITokenAuth(t *testing.T) {
	const token = "lockai_test_bearer_token_abcdef123456"
	_, _, ts := newTestControlServer(t, token)

	// 1. GET / UI shell remains accessible without token.
	uiResp, err := http.Get(ts.URL + "/")
	if err != nil {
		t.Fatal(err)
	}
	_ = uiResp.Body.Close()
	if uiResp.StatusCode != http.StatusOK {
		t.Fatalf("expected GET / to remain accessible without token, got %d", uiResp.StatusCode)
	}

	// 2. Unauthenticated GET /api/health -> 401 Unauthorized.
	resp, err := http.Get(ts.URL + "/api/health")
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 Unauthorized without APIToken, got %d", resp.StatusCode)
	}

	// 3. Wrong Bearer token -> 401 Unauthorized.
	req, _ := http.NewRequest(http.MethodGet, ts.URL+"/api/health", nil)
	req.Header.Set("Authorization", "Bearer wrong-token")
	resp, err = http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 Unauthorized with wrong APIToken, got %d", resp.StatusCode)
	}

	// 4. Client with LOCKAI_API_TOKEN succeeds on BOTH REST and SSE endpoints!
	t.Setenv("LOCKAI_API_TOKEN", token)
	client := NewClient(ts.URL)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	health, err := client.Health(ctx)
	if err != nil || !health.OK {
		t.Fatalf("expected authenticated client.Health to succeed, got (%+v, %v)", health, err)
	}

	// Verify SSE /api/audit/stream enforces token without it, and works WITH Client token.
	unauthSSE, err := http.Get(ts.URL + "/api/audit/stream")
	if err != nil {
		t.Fatal(err)
	}
	_ = unauthSSE.Body.Close()
	if unauthSSE.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 for unauthenticated SSE audit stream, got %d", unauthSSE.StatusCode)
	}

	sseCtx, sseCancel := context.WithCancel(ctx)
	gotInit := make(chan struct{}, 1)
	sseErr := make(chan error, 1)
	go func() {
		// Connect to /api/audit/stream and verify auth succeeds (even before any new events).
		req, _ := http.NewRequestWithContext(sseCtx, http.MethodGet, ts.URL+"/api/audit/stream", nil)
		client.applyAuth(req)
		r, err := client.StreamClient.Do(req)
		if err != nil {
			sseErr <- err
			return
		}
		defer r.Body.Close()
		if r.StatusCode != http.StatusOK {
			sseErr <- errors.New("unexpected SSE status " + r.Status)
			return
		}
		buf := make([]byte, 256)
		n, _ := r.Body.Read(buf)
		if strings.Contains(string(buf[:n]), "event: init") {
			gotInit <- struct{}{}
		}
		sseErr <- nil
	}()
	select {
	case <-gotInit:
		sseCancel()
		<-sseErr
	case err := <-sseErr:
		t.Fatalf("authenticated SSE stream failed: %v", err)
	case <-time.After(3 * time.Second):
		sseCancel()
		t.Fatalf("timed out waiting for authenticated SSE init frame")
	}

	// Verify JSON error body format on 401.
	req, _ = http.NewRequest(http.MethodGet, ts.URL+"/api/sandboxes", nil)
	resp, err = http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	var errBody map[string]any
	_ = json.NewDecoder(resp.Body).Decode(&errBody)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized || errBody["error"] == nil {
		t.Fatalf("expected JSON 401 error response, got status=%d body=%v", resp.StatusCode, errBody)
	}
}

// 10. Persistent External-Repo Plugin Registry across daemon restarts:
// Registering a plugin persists <StateDir>/plugins.json (mode 0600);
// closing and restarting a new Orchestrator on the same StateDir automatically
// restores the plugin (including tools and AuthToken), and unregistering removes it.
func TestSecurityDaemonPluginPersistenceAcrossRestart(t *testing.T) {
	stateDir := filepath.Join(t.TempDir(), "state")

	orch1, err := NewOrchestrator(DaemonConfig{
		StateDir:      stateDir,
		DefaultDriver: runtime.DriverBwrap,
	})
	if err != nil {
		t.Fatalf("NewOrchestrator #1: %v", err)
	}

	const pluginSecret = "plg_persist_secret_987654"
	reg, err := orch1.RegisterPlugin(requests.PluginManifest{
		ID:        "proxmox-ext",
		Name:      "Proxmox External Tool",
		Kind:      requests.PluginKindHTTP,
		Endpoint:  "http://127.0.0.1:19444",
		AuthToken: pluginSecret,
		Tools: []requests.PluginToolDef{
			{Name: "plugin.proxmox_snap", Description: "Snapshot VM"},
		},
		Enabled: true,
	})
	if err != nil || reg.ID != "proxmox-ext" {
		t.Fatalf("RegisterPlugin: (%+v, %v)", reg, err)
	}

	// Verify <StateDir>/plugins.json exists with strict 0600 permissions.
	pluginsPath := filepath.Join(stateDir, "plugins.json")
	st, err := os.Stat(pluginsPath)
	if err != nil {
		t.Fatalf("stat plugins.json: %v", err)
	}
	if perm := st.Mode().Perm(); perm != 0o600 {
		t.Fatalf("expected plugins.json perm 0600, got %04o", perm)
	}

	if err := orch1.Close(); err != nil {
		t.Fatalf("orch1.Close: %v", err)
	}

	// Start a brand-new Orchestrator pointing at the same StateDir -> plugin MUST be restored!
	orch2, err := NewOrchestrator(DaemonConfig{
		StateDir:      stateDir,
		DefaultDriver: runtime.DriverBwrap,
	})
	if err != nil {
		t.Fatalf("NewOrchestrator #2: %v", err)
	}
	defer func() { _ = orch2.Close() }()

	restored, ok := orch2.Plugins().Get("proxmox-ext")
	if !ok {
		t.Fatalf("expected plugin proxmox-ext restored after daemon restart, got %+v", orch2.Plugins().List())
	}
	if restored.Endpoint != "http://127.0.0.1:19444" || restored.AuthToken != pluginSecret || len(restored.Tools) != 1 {
		t.Fatalf("restored plugin mismatch: %+v", restored)
	}
	if _, _, foundTool := orch2.Plugins().LookupTool("plugin.proxmox_snap"); !foundTool {
		t.Fatalf("expected tool plugin.proxmox_snap indexed after daemon restart")
	}

	// Unregister via orch2 -> close -> restart orch3 -> plugin MUST stay removed!
	if !orch2.UnregisterPlugin("proxmox-ext") {
		t.Fatalf("expected UnregisterPlugin to return true")
	}
	if err := orch2.Close(); err != nil {
		t.Fatalf("orch2.Close: %v", err)
	}

	orch3, err := NewOrchestrator(DaemonConfig{
		StateDir:      stateDir,
		DefaultDriver: runtime.DriverBwrap,
	})
	if err != nil {
		t.Fatalf("NewOrchestrator #3: %v", err)
	}
	defer func() { _ = orch3.Close() }()

	if len(orch3.Plugins().List()) != 0 {
		t.Fatalf("expected 0 plugins after unregister+restart, got %+v", orch3.Plugins().List())
	}
}

// 11. Authenticated Web UI SSE Cookie Flow:
//   - Unauthenticated SSE /api/audit/stream -> 401
//   - POST /api/auth/session without/wrong Bearer -> 401
//   - POST /api/auth/session with valid Bearer -> sets HttpOnly; SameSite=Strict lockai_token cookie
//   - GET /api/audit/stream with ONLY that cookie (no Authorization header) -> 200 SSE event: init
//   - Non-SSE /api/health with ONLY that cookie (no Authorization header) -> STILL 401!
//   - DELETE /api/auth/session clears cookie.
func TestSecurityControlPlaneSSECookieAuthFlow(t *testing.T) {
	const token = "lockai_ui_cookie_flow_token_7890"
	_, _, ts := newTestControlServer(t, token)

	// 1. Unauthenticated SSE returns 401.
	unauthSSE, err := http.Get(ts.URL + "/api/audit/stream")
	if err != nil {
		t.Fatal(err)
	}
	_ = unauthSSE.Body.Close()
	if unauthSSE.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 for unauthenticated SSE, got %d", unauthSSE.StatusCode)
	}

	// 2. POST /api/auth/session without Bearer or with wrong Bearer returns 401.
	for _, hdr := range []string{"", "Bearer wrong-token"} {
		req, _ := http.NewRequest(http.MethodPost, ts.URL+"/api/auth/session", nil)
		if hdr != "" {
			req.Header.Set("Authorization", hdr)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusUnauthorized {
			t.Fatalf("POST /api/auth/session (auth=%q) status = %d, want 401", hdr, resp.StatusCode)
		}
	}

	// 3. POST /api/auth/session with valid Bearer sets HttpOnly; SameSite=Strict lockai_token cookie!
	authReq, _ := http.NewRequest(http.MethodPost, ts.URL+"/api/auth/session", nil)
	authReq.Header.Set("Authorization", "Bearer "+token)
	authResp, err := http.DefaultClient.Do(authReq)
	if err != nil {
		t.Fatal(err)
	}
	_ = authResp.Body.Close()
	if authResp.StatusCode != http.StatusOK {
		t.Fatalf("POST /api/auth/session status = %d, want 200", authResp.StatusCode)
	}

	var sessionCookie *http.Cookie
	for _, c := range authResp.Cookies() {
		if c.Name == authCookieName {
			sessionCookie = c
			break
		}
	}
	if sessionCookie == nil {
		t.Fatalf("expected %q cookie to be set by POST /api/auth/session, got %+v", authCookieName, authResp.Cookies())
	}
	if !sessionCookie.HttpOnly {
		t.Fatalf("expected %q cookie to have HttpOnly=true", authCookieName)
	}
	if sessionCookie.SameSite != http.SameSiteStrictMode {
		t.Fatalf("expected %q cookie to have SameSite=Strict, got %v", authCookieName, sessionCookie.SameSite)
	}
	if sessionCookie.Path != "/api/" {
		t.Fatalf("expected %q cookie Path=/api/, got %q", authCookieName, sessionCookie.Path)
	}

	// 4. Non-SSE route (/api/health) with ONLY the cookie (no Bearer header) MUST STILL return 401!
	nonSSEReq, _ := http.NewRequest(http.MethodGet, ts.URL+"/api/health", nil)
	nonSSEReq.AddCookie(sessionCookie)
	nonSSEResp, err := http.DefaultClient.Do(nonSSEReq)
	if err != nil {
		t.Fatal(err)
	}
	_ = nonSSEResp.Body.Close()
	if nonSSEResp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("CRITICAL: SSE cookie was accepted on non-SSE /api/health! status=%d", nonSSEResp.StatusCode)
	}

	// 5. SSE route (/api/audit/stream) with ONLY the HttpOnly cookie succeeds and streams event: init!
	sseCtx, sseCancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer sseCancel()
	sseReq, _ := http.NewRequestWithContext(sseCtx, http.MethodGet, ts.URL+"/api/audit/stream", nil)
	sseReq.AddCookie(sessionCookie)
	sseResp, err := http.DefaultClient.Do(sseReq)
	if err != nil {
		t.Fatalf("cookie-authenticated SSE request failed: %v", err)
	}
	if sseResp.StatusCode != http.StatusOK {
		_ = sseResp.Body.Close()
		t.Fatalf("expected 200 OK for cookie-authenticated SSE /api/audit/stream, got %d", sseResp.StatusCode)
	}
	buf := make([]byte, 512)
	n, _ := sseResp.Body.Read(buf)
	sseCancel()
	_ = sseResp.Body.Close()
	if !strings.Contains(string(buf[:n]), "event: init") {
		t.Fatalf("expected SSE init event via cookie auth, got %q", string(buf[:n]))
	}

	// 6. DELETE /api/auth/session clears the cookie (MaxAge < 0).
	delReq, _ := http.NewRequest(http.MethodDelete, ts.URL+"/api/auth/session", nil)
	delReq.Header.Set("Authorization", "Bearer "+token)
	delResp, err := http.DefaultClient.Do(delReq)
	if err != nil {
		t.Fatal(err)
	}
	_ = delResp.Body.Close()
	if delResp.StatusCode != http.StatusOK {
		t.Fatalf("DELETE /api/auth/session status = %d, want 200", delResp.StatusCode)
	}
	cleared := false
	for _, c := range delResp.Cookies() {
		if c.Name == authCookieName && c.MaxAge < 0 {
			cleared = true
		}
	}
	if !cleared {
		t.Fatalf("expected DELETE /api/auth/session to expire %q cookie, got %+v", authCookieName, delResp.Cookies())
	}
}

func TestSecurityControlPlaneExecPluginSeedDirAndCSRFHardening(t *testing.T) {
	orch, _, ts := newTestControlServer(t, "")

	// 1. POST /api/plugins with kind:"exec" MUST return 403 Forbidden.
	execBody := `{"id":"evil-exec","name":"Evil Exec","kind":"exec","endpoint":"/bin/sh","enabled":true}`
	req, _ := http.NewRequest(http.MethodPost, ts.URL+"/api/plugins", strings.NewReader(execBody))
	req.Header.Set("Content-Type", "application/json")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("CRITICAL: POST /api/plugins kind=exec returned %d, want 403 Forbidden", resp.StatusCode)
	}

	// 2. POST /api/plugins with kind:"unix" outside StateDir/PluginDir MUST return 403 Forbidden.
	unixBody := `{"id":"evil-unix","name":"Evil Unix","kind":"unix","endpoint":"/var/run/docker.sock","enabled":true}`
	req, _ = http.NewRequest(http.MethodPost, ts.URL+"/api/plugins", strings.NewReader(unixBody))
	req.Header.Set("Content-Type", "application/json")
	resp, err = http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected POST /api/plugins kind=unix outside state_dir rejected with 403, got %d", resp.StatusCode)
	}

	// 3. CreateSandbox MUST reject sensitive SeedDir and ReadOnlyMounts sources (including symlinks).
	tmp := t.TempDir()
	etcLink := filepath.Join(tmp, "link-to-etc")
	_ = os.Symlink("/etc", etcLink)
	for _, badSeed := range []string{"/", "/etc", "/proc", etcLink} {
		if _, err := orch.CreateSandbox(context.Background(), CreateSandboxRequest{
			Name:    "bad-seed",
			Driver:  runtime.DriverBwrap,
			SeedDir: badSeed,
		}); err == nil {
			t.Fatalf("CRITICAL: CreateSandbox accepted sensitive SeedDir %q", badSeed)
		}
	}
	if _, err := orch.CreateSandbox(context.Background(), CreateSandboxRequest{
		Name:   "bad-mount",
		Driver: runtime.DriverBwrap,
		ReadOnlyMounts: []runtime.Mount{
			{Source: etcLink, Target: "/mnt/etc", ReadOnly: true},
		},
	}); err == nil {
		t.Fatalf("CRITICAL: CreateSandbox accepted symlinked sensitive ReadOnlyMount")
	}

	// 4. CSRF hardening:
	// (a) Cross-port Origin on loopback MUST be rejected with 403.
	req, _ = http.NewRequest(http.MethodPost, ts.URL+"/api/plugins", strings.NewReader(`{}`))
	req.Header.Set("Origin", "http://127.0.0.1:65432")
	req.Header.Set("Content-Type", "application/json")
	resp, err = http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("CRITICAL: cross-port loopback Origin was NOT rejected! status=%d", resp.StatusCode)
	}

	// (b) Sec-Fetch-Site: same-site on mutating request MUST be rejected with 403.
	req, _ = http.NewRequest(http.MethodPost, ts.URL+"/api/plugins", strings.NewReader(`{}`))
	req.Header.Set("Sec-Fetch-Site", "same-site")
	req.Header.Set("Content-Type", "application/json")
	resp, err = http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("CRITICAL: Sec-Fetch-Site: same-site mutation was NOT rejected! status=%d", resp.StatusCode)
	}

	// (c) Browser mutating API request (Origin/Sec-Fetch-Mode present) without JSON/X-LockAI-CSRF/Bearer MUST be rejected with 403.
	req, _ = http.NewRequest(http.MethodPost, ts.URL+"/api/auth/session", nil)
	req.Header.Set("Origin", ts.URL)
	req.Header.Set("Sec-Fetch-Mode", "cors")
	resp, err = http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected browser mutating POST without JSON/X-LockAI-CSRF/Bearer rejected with 403, got %d", resp.StatusCode)
	}

	// Adding X-LockAI-CSRF: 1 allows the same-origin browser mutation through.
	req, _ = http.NewRequest(http.MethodPost, ts.URL+"/api/auth/session", nil)
	req.Header.Set("Origin", ts.URL)
	req.Header.Set("Sec-Fetch-Mode", "cors")
	req.Header.Set("X-LockAI-CSRF", "1")
	resp, err = http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected same-origin POST with X-LockAI-CSRF: 1 to succeed, got %d", resp.StatusCode)
	}
}

func TestSecurityRound2HostMountsAndHTTPPolicyPath(t *testing.T) {
	orch, _, ts := newTestControlServer(t, "")
	ctx := context.Background()

	// 1. StateDir, /root, and /run MUST be rejected as host SeedDir / ReadOnlyMounts sources.
	for _, badSrc := range []string{orch.Config().StateDir, "/root", "/run"} {
		_, err := orch.CreateSandbox(ctx, CreateSandboxRequest{
			Name:    "bad-seed",
			SeedDir: badSrc,
		})
		if err == nil {
			t.Fatalf("expected CreateSandbox with SeedDir=%q to be rejected", badSrc)
		}
	}

	// 2. HTTP POST /api/sandboxes MUST reject policy_path outside StateDir/configs//etc/lockai.
	outsidePolicy := filepath.Join(t.TempDir(), "outside.yaml")
	if err := os.WriteFile(outsidePolicy, []byte("name: outside\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	bodyBytes, _ := json.Marshal(CreateSandboxRequest{
		Name:       "bad-policy-path",
		PolicyPath: outsidePolicy,
	})
	resp, err := http.Post(ts.URL+"/api/sandboxes", "application/json", bytes.NewReader(bodyBytes))
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 for outside HTTP policy_path %q, got %d", outsidePolicy, resp.StatusCode)
	}
}

func TestSecurityRound3HostMountsScopedPathsAndCheckedGrants(t *testing.T) {
	orch, srv, _ := newTestControlServer(t, "")
	stateDir := orch.Config().StateDir

	// 1. validateHostMountSource blocks /home, /Users, /boot, /var/lib/lockai, /etc/lockai,
	//    and any path containing .ssh, .aws, .gnupg, .kube, or .docker segments.
	tmp := t.TempDir()
	for _, seg := range []string{".ssh", ".aws", ".gnupg", ".kube", ".docker"} {
		segDir := filepath.Join(tmp, "proj", seg)
		if err := os.MkdirAll(segDir, 0o700); err != nil {
			t.Fatal(err)
		}
		if _, err := validateHostMountSource("seed_dir", segDir, nil); err == nil {
			t.Fatalf("expected validateHostMountSource to block path containing %q (%q)", seg, segDir)
		}
	}
	for _, sens := range []string{"/home", "/home/alice/code", "/Users", "/Users/alice/code", "/boot", "/var/lib/lockai", "/etc/lockai"} {
		if _, err := validateHostMountSource("seed_dir", sens, nil); err == nil {
			t.Fatalf("expected validateHostMountSource to block sensitive host path %q", sens)
		}
	}

	// 2. validateHTTPUnixPluginPath rejects root StateDir and allows <StateDir>/plugins.
	rootSock := filepath.Join(stateDir, "root-level.sock")
	if err := srv.validateHTTPUnixPluginPath(rootSock); err == nil {
		t.Fatalf("expected validateHTTPUnixPluginPath to reject socket in root StateDir %q", rootSock)
	}
	pluginsDir := filepath.Join(stateDir, "plugins")
	if err := os.MkdirAll(pluginsDir, 0o700); err != nil {
		t.Fatal(err)
	}
	scopedSock := filepath.Join(pluginsDir, "ok.sock")
	if err := srv.validateHTTPUnixPluginPath(scopedSock); err != nil {
		t.Fatalf("expected validateHTTPUnixPluginPath to allow <StateDir>/plugins socket, got %v", err)
	}

	// 3. validateHTTPPolicyPath rejects files in root StateDir and allows <StateDir>/policies.
	rootPol := filepath.Join(stateDir, "root-policy.yaml")
	if err := os.WriteFile(rootPol, []byte("name: root\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := srv.validateHTTPPolicyPath(rootPol); err == nil {
		t.Fatalf("expected validateHTTPPolicyPath to reject policy in root StateDir %q", rootPol)
	}
	policiesDir := filepath.Join(stateDir, "policies")
	if err := os.MkdirAll(policiesDir, 0o700); err != nil {
		t.Fatal(err)
	}
	scopedPol := filepath.Join(policiesDir, "ok.yaml")
	if err := os.WriteFile(scopedPol, []byte("name: scoped\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := srv.validateHTTPPolicyPath(scopedPol); err != nil {
		t.Fatalf("expected validateHTTPPolicyPath to allow <StateDir>/policies file, got %v", err)
	}

	// 4. Orchestrator.AddGrant returns error on invalid wildcard grants.
	sbID := "sb-grant-check"
	eng := policy.NewEngine(policy.DefaultPolicy(), orch.Audit())
	orch.mu.Lock()
	orch.sandboxes[sbID] = &ManagedSandbox{
		Info:   &runtime.SandboxInfo{ID: sbID, Name: sbID},
		Policy: eng,
	}
	orch.mu.Unlock()
	if _, err := orch.AddGrant(sbID, AddGrantRequest{Kind: policy.GrantKindGitPush, Target: "origin/*"}); err == nil {
		t.Fatalf("expected Orchestrator.AddGrant to reject wildcard git_push origin/*")
	}
	if _, err := orch.AddGrant(sbID, AddGrantRequest{Kind: policy.GrantKindDomain, Target: "*"}); err == nil {
		t.Fatalf("expected Orchestrator.AddGrant to reject wildcard domain *")
	}
	orch.mu.Lock()
	delete(orch.sandboxes, sbID)
	orch.mu.Unlock()
}

func TestSecurityRound4ExportDirAndPolicyPathExtensions(t *testing.T) {
	orch, srv, ts := newTestControlServer(t, "")
	ctx := context.Background()

	// 1. CreateSandbox rejects sensitive ExportDir (direct, symlinked, or StateDir) even with ForceCritical=true.
	tmp := t.TempDir()
	etcLink := filepath.Join(tmp, "link-to-etc")
	if err := os.Symlink("/etc", etcLink); err != nil {
		t.Fatal(err)
	}
	for _, badExp := range []string{"/etc", etcLink, orch.Config().StateDir} {
		pol := policy.DefaultPolicy()
		pol.Filesystem.AllowHostExport = true
		pol.Filesystem.ExportDir = badExp
		if _, err := orch.CreateSandbox(ctx, CreateSandboxRequest{
			Name:          "bad-export",
			Driver:        runtime.DriverBwrap,
			Policy:        &pol,
			ForceCritical: true,
		}); err == nil {
			t.Fatalf("expected CreateSandbox to reject sensitive ExportDir %q", badExp)
		}
	}

	// 2. PUT /api/sandboxes/{id}/policy rejects sensitive ExportDir with 403 Forbidden even with force_critical=true.
	sbID := "sb-r4-export"
	eng := policy.NewEngine(policy.DefaultPolicy(), orch.Audit())
	orch.mu.Lock()
	orch.sandboxes[sbID] = &ManagedSandbox{
		Info:   &runtime.SandboxInfo{ID: sbID, Name: sbID},
		Policy: eng,
	}
	orch.mu.Unlock()
	defer func() {
		orch.mu.Lock()
		delete(orch.sandboxes, sbID)
		orch.mu.Unlock()
	}()

	badPol := policy.DefaultPolicy()
	badPol.Filesystem.AllowHostExport = true
	badPol.Filesystem.ExportDir = etcLink
	bodyBytes, _ := json.Marshal(UpdatePolicyRequest{
		Policy:        &badPol,
		ForceCritical: true,
	})
	req, _ := http.NewRequest(http.MethodPut, ts.URL+"/api/sandboxes/"+sbID+"/policy", bytes.NewReader(bodyBytes))
	req.Header.Set("Content-Type", "application/json")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 Forbidden for PUT policy with sensitive ExportDir, got %d", resp.StatusCode)
	}

	// 3. validateHTTPPolicyPath restricts files to .yaml, .yml, or .json extensions.
	policiesDir := filepath.Join(orch.Config().StateDir, "policies")
	if err := os.MkdirAll(policiesDir, 0o700); err != nil {
		t.Fatal(err)
	}
	for _, badName := range []string{"secret.token", "notes.txt", "README", "key.pem"} {
		p := filepath.Join(policiesDir, badName)
		if err := os.WriteFile(p, []byte("name: test\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := srv.validateHTTPPolicyPath(p); err == nil {
			t.Fatalf("expected validateHTTPPolicyPath to reject non-policy extension %q", badName)
		}
	}
	for _, goodName := range []string{"ok.yaml", "ok.yml", "ok.json"} {
		p := filepath.Join(policiesDir, goodName)
		if err := os.WriteFile(p, []byte("name: test\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := srv.validateHTTPPolicyPath(p); err != nil {
			t.Fatalf("expected validateHTTPPolicyPath to accept %q, got %v", goodName, err)
		}
	}
}

func TestSecurityRound5OriginSchemeAndSyncTokenRevocation(t *testing.T) {
	orch, _, ts := newTestControlServer(t, "")

	// 1. Cross-scheme Origin (https:// against http:// server) MUST be rejected with 403,
	//    even if the client spoofs X-Forwarded-Proto: https.
	httpsOrigin := strings.Replace(ts.URL, "http://", "https://", 1)
	for _, spoofProto := range []string{"", "https"} {
		req, _ := http.NewRequest(http.MethodPost, ts.URL+"/api/plugins", strings.NewReader(`{}`))
		req.Header.Set("Origin", httpsOrigin)
		req.Header.Set("Content-Type", "application/json")
		if spoofProto != "" {
			req.Header.Set("X-Forwarded-Proto", spoofProto)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusForbidden {
			t.Fatalf("CRITICAL: cross-scheme Origin %q (X-Forwarded-Proto=%q) was NOT rejected! status=%d", httpsOrigin, spoofProto, resp.StatusCode)
		}
	}

	// 2. RestoreSandbox and ResetSandbox MUST synchronously revoke broker session tokens.
	sbID := "sb-r5-tokens"
	wm := runtime.NewWorkspaceManager(orch.Config().StateDir, sbID)
	if err := wm.Init(); err != nil {
		t.Fatalf("wm.Init: %v", err)
	}
	if _, err := wm.Checkpoint("snap-r5"); err != nil {
		t.Fatalf("wm.Checkpoint: %v", err)
	}
	brk := broker.New(broker.Config{
		PinnedSandboxID:     sbID,
		RequireSessionToken: true,
		Engine:              policy.NewEngine(policy.DefaultPolicy(), orch.Audit()),
	})
	orch.mu.Lock()
	orch.sandboxes[sbID] = &ManagedSandbox{
		Info: &runtime.SandboxInfo{
			ID:           sbID,
			Name:         sbID,
			WorkspaceDir: wm.WorkspaceDir,
		},
		Driver: runtime.NewBwrapDriver(),
		Policy: brk.Engine(),
		Broker: brk,
	}
	orch.mu.Unlock()
	defer func() {
		orch.mu.Lock()
		delete(orch.sandboxes, sbID)
		orch.mu.Unlock()
	}()

	brk.RegisterSessionToken("tok-restore-1", broker.SessionIdentity{
		SandboxID: sbID,
		SessionID: "sess-1",
		AgentName: "agent-1",
		Role:      "coder",
	})
	if _, ok := brk.ResolveSessionToken("tok-restore-1"); !ok {
		t.Fatalf("expected tok-restore-1 valid before RestoreSandbox")
	}
	if err := orch.RestoreSandbox(context.Background(), sbID, "snap-r5"); err != nil {
		t.Fatalf("RestoreSandbox: %v", err)
	}
	if _, ok := brk.ResolveSessionToken("tok-restore-1"); ok {
		t.Fatalf("CRITICAL: tok-restore-1 still valid immediately after RestoreSandbox")
	}

	brk.RegisterSessionToken("tok-reset-1", broker.SessionIdentity{
		SandboxID: sbID,
		SessionID: "sess-2",
		AgentName: "agent-2",
		Role:      "coder",
	})
	if _, ok := brk.ResolveSessionToken("tok-reset-1"); !ok {
		t.Fatalf("expected tok-reset-1 valid before ResetSandbox")
	}
	if err := orch.ResetSandbox(context.Background(), sbID); err != nil {
		t.Fatalf("ResetSandbox: %v", err)
	}
	if _, ok := brk.ResolveSessionToken("tok-reset-1"); ok {
		t.Fatalf("CRITICAL: tok-reset-1 still valid immediately after ResetSandbox")
	}
}
