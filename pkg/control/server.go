package control

import (
	"bytes"
	"context"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/lock-ai/lock-ai/pkg/broker"
	"github.com/lock-ai/lock-ai/pkg/policy"
	"github.com/lock-ai/lock-ai/pkg/requests"
	"github.com/lock-ai/lock-ai/pkg/runtime"
	"github.com/lock-ai/lock-ai/pkg/session"
)

const (
	maxJSONBodyBytes  = 4 * 1024 * 1024 // 4 MiB
	maxInputBodyBytes = 1 * 1024 * 1024 // 1 MiB
	maxSSEClients     = 64
	sseWriteTimeout   = 15 * time.Second
	authCookieName    = "lockai_token"
)

// Server exposes the Lock-AI host control plane over HTTP (REST + SSE)
// and serves the embedded multi-session Web Prompt Window dashboard.
type Server struct {
	orch       *Orchestrator
	mux        *http.ServeMux
	addr       string
	listenHost string
	sseSem     chan struct{}
}

// NewServer constructs an HTTP control plane Server backed by orch.
func NewServer(orch *Orchestrator) *Server {
	addr := orch.Config().ListenAddr
	s := &Server{
		orch:       orch,
		mux:        http.NewServeMux(),
		addr:       addr,
		listenHost: extractHostname(addr),
		sseSem:     make(chan struct{}, maxSSEClients),
	}
	s.registerRoutes()
	return s
}

// Handler returns the root http.Handler (wrapped with security middleware)
// for embedding or testing with httptest.
func (s *Server) Handler() http.Handler {
	return s.securityMiddleware(s.mux)
}

// ListenAndServe starts the HTTP server on listenAddr (defaulting to DaemonConfig.ListenAddr)
// and gracefully shuts it down when ctx is cancelled.
func (s *Server) ListenAndServe(ctx context.Context, listenAddr string) error {
	addr := strings.TrimSpace(listenAddr)
	if addr == "" {
		addr = s.addr
	}
	if addr == "" {
		addr = "127.0.0.1:7700"
	}
	s.listenHost = extractHostname(addr)

	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return fmt.Errorf("listen control server on %q: %w", addr, err)
	}
	return s.Serve(ctx, ln)
}

// Serve serves HTTP requests on ln until ctx is cancelled.
func (s *Server) Serve(ctx context.Context, ln net.Listener) error {
	httpSrv := &http.Server{
		Handler:           s.Handler(),
		ReadHeaderTimeout: 15 * time.Second,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    1 << 20,
		// WriteTimeout is intentionally 0 so long-lived SSE session & audit streams stay open;
		// per-write deadlines are enforced via http.ResponseController inside SSE handlers.
	}

	errCh := make(chan error, 1)
	go func() {
		if err := httpSrv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
			errCh <- err
		}
		close(errCh)
	}()

	select {
	case <-ctx.Done():
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = httpSrv.Shutdown(shutdownCtx)
		return nil
	case err := <-errCh:
		return err
	}
}

func (s *Server) securityMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Baseline browser hardening headers on every response.
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("Referrer-Policy", "no-referrer")

		// 1. DNS Rebinding defense: Host header must be loopback or the configured listen host.
		reqHost := extractHostname(r.Host)
		if !s.isAllowedHost(reqHost) {
			writeError(w, http.StatusForbidden, "forbidden Host header")
			return
		}

		// 2. CSRF / Cross-site defense.
		secFetchSite := strings.ToLower(strings.TrimSpace(r.Header.Get("Sec-Fetch-Site")))
		if secFetchSite == "cross-site" {
			writeError(w, http.StatusForbidden, "cross-site request blocked")
			return
		}
		if isMutatingMethod(r.Method) {
			// On mutating requests, allow only same-origin, none, or absent Sec-Fetch-Site
			// (blocks cross-site AND same-site subdomain/cross-port attacks).
			if secFetchSite != "" && secFetchSite != "same-origin" && secFetchSite != "none" {
				writeError(w, http.StatusForbidden, fmt.Sprintf("mutating request with Sec-Fetch-Site %q blocked", secFetchSite))
				return
			}
			origin := strings.TrimSpace(r.Header.Get("Origin"))
			if origin != "" {
				originURL, err := url.Parse(origin)
				if err != nil || originURL.Hostname() == "" || !s.isAllowedHost(originURL.Hostname()) || !originMatchesRequestHost(originURL, r) {
					writeError(w, http.StatusForbidden, "cross-origin mutating request blocked")
					return
				}
			}
			if strings.HasPrefix(r.URL.Path, "/api/") {
				mediaType := ""
				if ct := strings.TrimSpace(r.Header.Get("Content-Type")); ct != "" {
					var err error
					mediaType, _, err = mime.ParseMediaType(ct)
					if err != nil {
						mediaType = strings.ToLower(strings.TrimSpace(strings.Split(ct, ";")[0]))
					} else {
						mediaType = strings.ToLower(mediaType)
					}
					switch mediaType {
					case "text/plain", "application/x-www-form-urlencoded", "multipart/form-data":
						writeError(w, http.StatusUnsupportedMediaType, fmt.Sprintf("unsupported Content-Type %q for API mutation", mediaType))
						return
					}
				}
				// Browser-initiated mutating API requests must carry a CORS-preflighted signal:
				// Content-Type: application/json, X-LockAI-CSRF: 1, or Authorization: Bearer ...
				if origin != "" || strings.TrimSpace(r.Header.Get("Sec-Fetch-Mode")) != "" {
					hasJSON := mediaType == "application/json"
					hasCSRFHeader := strings.TrimSpace(r.Header.Get("X-LockAI-CSRF")) == "1"
					hasBearer := hasBearerHeaderPresent(r)
					if !hasJSON && !hasCSRFHeader && !hasBearer {
						writeError(w, http.StatusForbidden, "browser mutating API request requires application/json, X-LockAI-CSRF: 1, or Authorization: Bearer")
						return
					}
				}
			}
		}

		// 3. Optional Bearer token authentication on /api/* when APIToken is configured.
		// Browser SSE endpoints (GET /api/*/stream) also accept the HttpOnly; SameSite=Strict
		// session cookie minted by POST /api/auth/session because EventSource cannot send
		// custom Authorization headers.
		if token := strings.TrimSpace(s.orch.Config().APIToken); token != "" && strings.HasPrefix(r.URL.Path, "/api/") {
			authed := hasValidBearerToken(r, token)
			if !authed && isSSEStreamRequest(r) {
				authed = hasValidAuthCookie(r, token)
			}
			if !authed {
				w.Header().Set("WWW-Authenticate", "Bearer")
				writeError(w, http.StatusUnauthorized, "missing or invalid Authorization bearer token")
				return
			}
		}

		next.ServeHTTP(w, r)
	})
}

func (s *Server) isAllowedHost(host string) bool {
	h := strings.ToLower(strings.TrimSpace(strings.Trim(host, "[]")))
	if h == "" {
		return false
	}
	switch h {
	case "127.0.0.1", "localhost", "::1":
		return true
	}
	if s.listenHost != "" && s.listenHost != "0.0.0.0" && s.listenHost != "::" && strings.EqualFold(h, s.listenHost) {
		return true
	}
	return false
}

func extractHostname(hostport string) string {
	trimmed := strings.TrimSpace(hostport)
	if trimmed == "" {
		return ""
	}
	if h, _, err := net.SplitHostPort(trimmed); err == nil {
		return strings.ToLower(strings.Trim(h, "[]"))
	}
	return strings.ToLower(strings.Trim(trimmed, "[]"))
}

func normalizeHostPortWithDefault(hostport, scheme string) (string, string) {
	defaultPort := "80"
	if strings.EqualFold(scheme, "https") {
		defaultPort = "443"
	}
	trimmed := strings.TrimSpace(hostport)
	if h, p, err := net.SplitHostPort(trimmed); err == nil {
		if p == "" {
			p = defaultPort
		}
		return strings.ToLower(strings.Trim(h, "[]")), p
	}
	return strings.ToLower(strings.Trim(trimmed, "[]")), defaultPort
}

func originMatchesRequestHost(originURL *url.URL, r *http.Request) bool {
	if originURL == nil || r == nil {
		return false
	}
	reqScheme := "http"
	if r.TLS != nil || strings.EqualFold(strings.TrimSpace(r.Header.Get("X-Forwarded-Proto")), "https") {
		reqScheme = "https"
	}
	oh, op := normalizeHostPortWithDefault(originURL.Host, originURL.Scheme)
	rh, rp := normalizeHostPortWithDefault(r.Host, reqScheme)
	return oh != "" && oh == rh && op == rp
}

func hasBearerHeaderPresent(r *http.Request) bool {
	auth := strings.TrimSpace(r.Header.Get("Authorization"))
	const prefix = "bearer "
	return len(auth) > len(prefix) && strings.EqualFold(auth[:len(prefix)], prefix) && strings.TrimSpace(auth[len(prefix):]) != ""
}

func isMutatingMethod(method string) bool {
	switch method {
	case http.MethodPost, http.MethodPut, http.MethodDelete, http.MethodPatch:
		return true
	default:
		return false
	}
}

func isSSEStreamRequest(r *http.Request) bool {
	return r.Method == http.MethodGet &&
		strings.HasPrefix(r.URL.Path, "/api/") &&
		strings.HasSuffix(r.URL.Path, "/stream")
}

func hasValidBearerToken(r *http.Request, token string) bool {
	auth := strings.TrimSpace(r.Header.Get("Authorization"))
	const prefix = "bearer "
	if len(auth) < len(prefix) || !strings.EqualFold(auth[:len(prefix)], prefix) {
		return false
	}
	got := strings.TrimSpace(auth[len(prefix):])
	return subtle.ConstantTimeCompare([]byte(got), []byte(token)) == 1
}

func hasValidAuthCookie(r *http.Request, token string) bool {
	c, err := r.Cookie(authCookieName)
	if err != nil {
		return false
	}
	got := strings.TrimSpace(c.Value)
	return subtle.ConstantTimeCompare([]byte(got), []byte(token)) == 1
}

func (s *Server) registerRoutes() {
	// Embedded Interactive Prompt Window Dashboard.
	s.mux.HandleFunc("GET /{$}", s.handleUI)

	// Browser SSE cookie session exchange (validates Authorization: Bearer <token>).
	s.mux.HandleFunc("POST /api/auth/session", s.handleAuthSession)
	s.mux.HandleFunc("DELETE /api/auth/session", s.handleAuthSessionDelete)

	// Health, metrics & capabilities probe.
	s.mux.HandleFunc("GET /api/health", s.handleHealth)
	s.mux.HandleFunc("GET /api/metrics", s.handleMetrics)

	// Sandbox lifecycle.
	s.mux.HandleFunc("GET /api/sandboxes", s.handleListSandboxes)
	s.mux.HandleFunc("POST /api/sandboxes", s.handleCreateSandbox)
	s.mux.HandleFunc("GET /api/sandboxes/{id}", s.handleGetSandbox)
	s.mux.HandleFunc("DELETE /api/sandboxes/{id}", s.handleDestroySandbox)
	s.mux.HandleFunc("POST /api/sandboxes/{id}/checkpoint", s.handleCheckpointSandbox)
	s.mux.HandleFunc("POST /api/sandboxes/{id}/restore", s.handleRestoreSandbox)
	s.mux.HandleFunc("POST /api/sandboxes/{id}/reset", s.handleResetSandbox)
	s.mux.HandleFunc("GET /api/sandboxes/{id}/diff", s.handleDiffSandbox)

	// Multi-session PTY management + SSE streaming.
	s.mux.HandleFunc("GET /api/sandboxes/{id}/sessions", s.handleListSessions)
	s.mux.HandleFunc("POST /api/sandboxes/{id}/sessions", s.handleSpawnSession)
	s.mux.HandleFunc("DELETE /api/sandboxes/{id}/sessions/{sess}", s.handleStopSession)
	s.mux.HandleFunc("POST /api/sandboxes/{id}/sessions/{sess}/input", s.handleSessionInput)
	s.mux.HandleFunc("POST /api/sandboxes/{id}/sessions/{sess}/resize", s.handleSessionResize)
	s.mux.HandleFunc("GET /api/sandboxes/{id}/sessions/{sess}/stream", s.handleSessionStream)

	// Dynamic least-privilege policy & on-the-fly grants.
	s.mux.HandleFunc("GET /api/sandboxes/{id}/policy", s.handleGetPolicy)
	s.mux.HandleFunc("PUT /api/sandboxes/{id}/policy", s.handleUpdatePolicy)
	s.mux.HandleFunc("POST /api/sandboxes/{id}/policy/grant", s.handleAddGrant)
	s.mux.HandleFunc("DELETE /api/sandboxes/{id}/policy/grant/{grantId}", s.handleRevokeGrant)

	// Agent requests (permissions, features, tools).
	s.mux.HandleFunc("GET /api/sandboxes/{id}/requests", s.handleListRequests)
	s.mux.HandleFunc("POST /api/sandboxes/{id}/requests/{reqId}/approve", s.handleApproveRequest)
	s.mux.HandleFunc("POST /api/sandboxes/{id}/requests/{reqId}/deny", s.handleDenyRequest)
	s.mux.HandleFunc("POST /api/sandboxes/{id}/requests/{reqId}/fulfill", s.handleFulfillRequest)

	// Internal sandbox agent bus & explicitly emitted outputs.
	s.mux.HandleFunc("GET /api/sandboxes/{id}/bus", s.handleGetBus)
	s.mux.HandleFunc("POST /api/sandboxes/{id}/bus", s.handlePostBus)
	s.mux.HandleFunc("GET /api/sandboxes/{id}/outputs", s.handleGetOutputs)

	// External-repo plugin registry.
	s.mux.HandleFunc("GET /api/plugins", s.handleListPlugins)
	s.mux.HandleFunc("POST /api/plugins", s.handleRegisterPlugin)
	s.mux.HandleFunc("DELETE /api/plugins/{id}", s.handleUnregisterPlugin)

	// Audit log + live SSE stream.
	s.mux.HandleFunc("GET /api/audit", s.handleGetAudit)
	s.mux.HandleFunc("GET /api/audit/stream", s.handleAuditStream)
}

func (s *Server) handleUI(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Security-Policy", "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; connect-src 'self'; img-src 'self' data:; frame-ancestors 'none'; base-uri 'none'; form-action 'self'")
	w.WriteHeader(http.StatusOK)
	_, _ = io.WriteString(w, uiHTML)
}

func (s *Server) handleAuthSession(w http.ResponseWriter, r *http.Request) {
	token := strings.TrimSpace(s.orch.Config().APIToken)
	if token == "" {
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "auth_required": false})
		return
	}
	if !hasValidBearerToken(r, token) {
		w.Header().Set("WWW-Authenticate", "Bearer")
		writeError(w, http.StatusUnauthorized, "missing or invalid Authorization bearer token")
		return
	}
	isSecure := r.TLS != nil || strings.EqualFold(strings.TrimSpace(r.Header.Get("X-Forwarded-Proto")), "https")
	http.SetCookie(w, &http.Cookie{
		Name:     authCookieName,
		Value:    token,
		Path:     "/api/",
		HttpOnly: true,
		SameSite: http.SameSiteStrictMode,
		Secure:   isSecure,
	})
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "auth_required": true})
}

func (s *Server) handleAuthSessionDelete(w http.ResponseWriter, r *http.Request) {
	isSecure := r.TLS != nil || strings.EqualFold(strings.TrimSpace(r.Header.Get("X-Forwarded-Proto")), "https")
	http.SetCookie(w, &http.Cookie{
		Name:     authCookieName,
		Value:    "",
		Path:     "/api/",
		MaxAge:   -1,
		HttpOnly: true,
		SameSite: http.SameSiteStrictMode,
		Secure:   isSecure,
	})
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) handleHealth(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, s.orch.Health())
}

func (s *Server) handleMetrics(w http.ResponseWriter, r *http.Request) {
	snap := s.orch.Metrics()
	format := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("format")))
	accept := strings.ToLower(r.Header.Get("Accept"))
	if format == "json" || (format == "" && strings.Contains(accept, "application/json")) {
		writeJSON(w, http.StatusOK, snap)
		return
	}

	var b strings.Builder
	fmt.Fprintf(&b, "# HELP lockai_uptime_seconds Control plane uptime in seconds.\n")
	fmt.Fprintf(&b, "# TYPE lockai_uptime_seconds gauge\n")
	fmt.Fprintf(&b, "lockai_uptime_seconds %.3f\n", snap.UptimeSeconds)
	fmt.Fprintf(&b, "# HELP lockai_sandboxes_active Number of active managed sandboxes.\n")
	fmt.Fprintf(&b, "# TYPE lockai_sandboxes_active gauge\n")
	fmt.Fprintf(&b, "lockai_sandboxes_active %d\n", snap.SandboxesActive)
	fmt.Fprintf(&b, "# HELP lockai_sessions_running Number of currently running agent sessions.\n")
	fmt.Fprintf(&b, "# TYPE lockai_sessions_running gauge\n")
	fmt.Fprintf(&b, "lockai_sessions_running %d\n", snap.SessionsRunning)
	fmt.Fprintf(&b, "# HELP lockai_sessions_total Total number of sessions across active sandboxes.\n")
	fmt.Fprintf(&b, "# TYPE lockai_sessions_total gauge\n")
	fmt.Fprintf(&b, "lockai_sessions_total %d\n", snap.SessionsTotal)
	fmt.Fprintf(&b, "# HELP lockai_plugins_registered Number of registered external-repo plugins.\n")
	fmt.Fprintf(&b, "# TYPE lockai_plugins_registered gauge\n")
	fmt.Fprintf(&b, "lockai_plugins_registered %d\n", snap.PluginsRegistered)
	fmt.Fprintf(&b, "# HELP lockai_requests_total Agent requests across active sandboxes by status.\n")
	fmt.Fprintf(&b, "# TYPE lockai_requests_total gauge\n")
	fmt.Fprintf(&b, "lockai_requests_total{status=\"pending\"} %d\n", snap.RequestsPending)
	fmt.Fprintf(&b, "lockai_requests_total{status=\"approved\"} %d\n", snap.RequestsApproved)
	fmt.Fprintf(&b, "lockai_requests_total{status=\"denied\"} %d\n", snap.RequestsDenied)
	fmt.Fprintf(&b, "lockai_requests_total{status=\"fulfilled\"} %d\n", snap.RequestsFulfilled)
	fmt.Fprintf(&b, "# HELP lockai_audit_events_total Total security audit events recorded by decision.\n")
	fmt.Fprintf(&b, "# TYPE lockai_audit_events_total counter\n")
	fmt.Fprintf(&b, "lockai_audit_events_total{decision=\"allow\"} %d\n", snap.AuditAllows)
	fmt.Fprintf(&b, "lockai_audit_events_total{decision=\"deny\"} %d\n", snap.AuditDenies)
	fmt.Fprintf(&b, "lockai_audit_events_total{decision=\"policy_update\"} %d\n", snap.AuditPolicyUpdates)
	fmt.Fprintf(&b, "lockai_audit_events_total{decision=\"request\"} %d\n", snap.AuditRequests)

	w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	_, _ = io.WriteString(w, b.String())
}

// --- Sandboxes ---

func (s *Server) handleListSandboxes(w http.ResponseWriter, r *http.Request) {
	sbs := s.orch.ListSandboxes()
	if sbs == nil {
		sbs = []SandboxView{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"sandboxes": sbs})
}

type createSandboxWire struct {
	Name           string                `json:"name,omitempty"`
	Driver         runtime.DriverKind    `json:"driver,omitempty"`
	SeedDir        string                `json:"seed_dir,omitempty"`
	PolicyPath     string                `json:"policy_path,omitempty"`
	Policy         json.RawMessage       `json:"policy,omitempty"`
	PolicyRaw      string                `json:"policy_raw,omitempty"`
	ForceCritical  bool                  `json:"force_critical,omitempty"`
	UseLandlock    bool                  `json:"use_landlock,omitempty"`
	UseSeccomp     bool                  `json:"use_seccomp,omitempty"`
	EnableProxy    *bool                 `json:"enable_proxy,omitempty"`
	ReadOnlyMounts []runtime.Mount       `json:"read_only_mounts,omitempty"`
	ExtraEnv       map[string]string     `json:"extra_env,omitempty"`
	CPUs           int                   `json:"cpus,omitempty"`
	MemoryMB       int                   `json:"memory_mb,omitempty"`
	MaxProcesses   int                   `json:"max_processes,omitempty"`
	MaxFileSizeMB  int                   `json:"max_file_size_mb,omitempty"`
	MaxCPUSec      int                   `json:"max_cpu_sec,omitempty"`
	Sessions       []SpawnSessionRequest `json:"sessions,omitempty"`
}

func (s *Server) handleCreateSandbox(w http.ResponseWriter, r *http.Request) {
	var wire createSandboxWire
	if err := decodeOptionalJSON(w, r, &wire); err != nil {
		writeDecodeError(w, err)
		return
	}

	req := CreateSandboxRequest{
		Name:           wire.Name,
		Driver:         wire.Driver,
		SeedDir:        wire.SeedDir,
		PolicyPath:     wire.PolicyPath,
		PolicyRaw:      wire.PolicyRaw,
		ForceCritical:  wire.ForceCritical,
		UseLandlock:    wire.UseLandlock,
		UseSeccomp:     wire.UseSeccomp,
		EnableProxy:    wire.EnableProxy,
		ReadOnlyMounts: wire.ReadOnlyMounts,
		ExtraEnv:       wire.ExtraEnv,
		CPUs:           wire.CPUs,
		MemoryMB:       wire.MemoryMB,
		MaxProcesses:   wire.MaxProcesses,
		MaxFileSizeMB:  wire.MaxFileSizeMB,
		MaxCPUSec:      wire.MaxCPUSec,
		Sessions:       wire.Sessions,
	}

	if strings.TrimSpace(req.PolicyPath) != "" {
		validPolPath, err := s.validateHTTPPolicyPath(req.PolicyPath)
		if err != nil {
			writeError(w, http.StatusForbidden, err.Error())
			return
		}
		req.PolicyPath = validPolPath
	}

	if err := parseFlexiblePolicyField(wire.Policy, &req.Policy, &req.PolicyRaw); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	view, err := s.orch.CreateSandbox(r.Context(), req)
	if err != nil {
		if errors.Is(err, policy.ErrCriticalPolicyBlocked) {
			writeError(w, http.StatusConflict, err.Error())
			return
		}
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusCreated, view)
}

func (s *Server) handleGetSandbox(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	view, ok := s.orch.GetSandboxView(id)
	if !ok {
		writeError(w, http.StatusNotFound, fmt.Sprintf("sandbox %q not found", id))
		return
	}
	writeJSON(w, http.StatusOK, view)
}

func (s *Server) handleDestroySandbox(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if err := s.orch.DestroySandbox(r.Context(), id); err != nil {
		if errors.Is(err, ErrSandboxNotFound) {
			writeError(w, http.StatusNotFound, err.Error())
			return
		}
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "id": id})
}

func (s *Server) handleCheckpointSandbox(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	var body struct {
		Name string `json:"name"`
	}
	if err := decodeOptionalJSON(w, r, &body); err != nil {
		writeDecodeError(w, err)
		return
	}
	ckpt, err := s.orch.CheckpointSandbox(r.Context(), id, body.Name)
	if err != nil {
		if errors.Is(err, ErrSandboxNotFound) {
			writeError(w, http.StatusNotFound, err.Error())
			return
		}
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "checkpoint": ckpt})
}

func (s *Server) handleRestoreSandbox(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	var body struct {
		Name string `json:"name"`
	}
	if err := decodeJSON(w, r, &body); err != nil {
		writeDecodeError(w, err)
		return
	}
	if strings.TrimSpace(body.Name) == "" {
		writeError(w, http.StatusBadRequest, "checkpoint name is required")
		return
	}
	if err := s.orch.RestoreSandbox(r.Context(), id, body.Name); err != nil {
		if errors.Is(err, ErrSandboxNotFound) {
			writeError(w, http.StatusNotFound, err.Error())
			return
		}
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "checkpoint": body.Name})
}

func (s *Server) handleResetSandbox(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if err := s.orch.ResetSandbox(r.Context(), id); err != nil {
		if errors.Is(err, ErrSandboxNotFound) {
			writeError(w, http.StatusNotFound, err.Error())
			return
		}
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "id": id})
}

func (s *Server) handleDiffSandbox(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	sb, ok := s.orch.GetSandbox(id)
	if !ok {
		writeError(w, http.StatusNotFound, fmt.Sprintf("sandbox %q not found", id))
		return
	}
	sb.mu.RLock()
	realID := sb.Info.ID
	sb.mu.RUnlock()

	changes, err := s.orch.DiffSandbox(realID)
	if err != nil {
		if errors.Is(err, ErrSandboxNotFound) {
			writeError(w, http.StatusNotFound, err.Error())
			return
		}
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if changes == nil {
		changes = []runtime.FileChange{}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"sandbox_id": realID,
		"changes":    changes,
	})
}

// --- Sessions & SSE Streaming ---

func (s *Server) handleListSessions(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if _, ok := s.orch.GetSandbox(id); !ok {
		writeError(w, http.StatusNotFound, fmt.Sprintf("sandbox %q not found", id))
		return
	}
	sessions := s.orch.ListSessions(id)
	if sessions == nil {
		sessions = []session.SessionInfo{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"sessions": sessions})
}

func (s *Server) handleSpawnSession(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	var wire struct {
		Name    string            `json:"name,omitempty"`
		Role    string            `json:"role,omitempty"`
		Cmd     []string          `json:"cmd,omitempty"`
		Command []string          `json:"command,omitempty"`
		WorkDir string            `json:"work_dir,omitempty"`
		Env     map[string]string `json:"env,omitempty"`
		Cols    uint16            `json:"cols,omitempty"`
		Rows    uint16            `json:"rows,omitempty"`
	}
	if err := decodeOptionalJSON(w, r, &wire); err != nil {
		writeDecodeError(w, err)
		return
	}
	cmd := wire.Cmd
	if len(cmd) == 0 && len(wire.Command) > 0 {
		cmd = wire.Command
	}

	info, err := s.orch.SpawnSession(r.Context(), id, SpawnSessionRequest{
		Name:    wire.Name,
		Role:    wire.Role,
		Cmd:     cmd,
		WorkDir: wire.WorkDir,
		Env:     wire.Env,
		Cols:    wire.Cols,
		Rows:    wire.Rows,
	})
	if err != nil {
		if errors.Is(err, ErrSandboxNotFound) {
			writeError(w, http.StatusNotFound, err.Error())
			return
		}
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusCreated, info)
}

func (s *Server) handleStopSession(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	sessID := r.PathValue("sess")
	if err := s.orch.StopSession(id, sessID); err != nil {
		if errors.Is(err, ErrSandboxNotFound) || strings.Contains(err.Error(), "not found") {
			writeError(w, http.StatusNotFound, err.Error())
			return
		}
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) handleSessionInput(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	sessID := r.PathValue("sess")

	r.Body = http.MaxBytesReader(w, r.Body, maxInputBodyBytes)
	rawBody, err := io.ReadAll(r.Body)
	if err != nil {
		writeDecodeError(w, err)
		return
	}

	var data []byte
	ct := strings.ToLower(strings.TrimSpace(r.Header.Get("Content-Type")))
	if strings.Contains(ct, "application/json") || (ct == "" && len(bytes.TrimSpace(rawBody)) > 0 && bytes.TrimSpace(rawBody)[0] == '{') {
		var payload struct {
			Input      *string `json:"input,omitempty"`
			DataBase64 string  `json:"data_base64,omitempty"`
		}
		if err := json.Unmarshal(rawBody, &payload); err != nil {
			writeError(w, http.StatusBadRequest, fmt.Sprintf("invalid json input: %v", err))
			return
		}
		if payload.DataBase64 != "" {
			decoded, decErr := base64.StdEncoding.DecodeString(payload.DataBase64)
			if decErr != nil {
				writeError(w, http.StatusBadRequest, fmt.Sprintf("invalid data_base64: %v", decErr))
				return
			}
			data = decoded
		} else if payload.Input != nil {
			data = []byte(*payload.Input)
		}
	} else {
		data = rawBody
	}

	if err := s.orch.WriteSessionInput(id, sessID, data); err != nil {
		if errors.Is(err, ErrSandboxNotFound) || strings.Contains(err.Error(), "not found") {
			writeError(w, http.StatusNotFound, err.Error())
			return
		}
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "bytes": len(data)})
}

func (s *Server) handleSessionResize(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	sessID := r.PathValue("sess")
	var body struct {
		Cols uint16 `json:"cols"`
		Rows uint16 `json:"rows"`
	}
	if err := decodeJSON(w, r, &body); err != nil {
		writeDecodeError(w, err)
		return
	}
	if body.Cols == 0 || body.Rows == 0 {
		writeError(w, http.StatusBadRequest, "cols and rows must be > 0")
		return
	}
	if err := s.orch.ResizeSession(id, sessID, body.Cols, body.Rows); err != nil {
		if errors.Is(err, ErrSandboxNotFound) || strings.Contains(err.Error(), "not found") {
			writeError(w, http.StatusNotFound, err.Error())
			return
		}
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "cols": body.Cols, "rows": body.Rows})
}

func (s *Server) handleSessionStream(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	sessID := r.PathValue("sess")

	select {
	case s.sseSem <- struct{}{}:
		defer func() { <-s.sseSem }()
	default:
		writeError(w, http.StatusServiceUnavailable, "maximum concurrent SSE streams reached")
		return
	}

	scrollback, ch, unsub, err := s.orch.SubscribeSession(id, sessID)
	if err != nil {
		if errors.Is(err, ErrSandboxNotFound) || strings.Contains(err.Error(), "not found") {
			writeError(w, http.StatusNotFound, err.Error())
			return
		}
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	defer unsub()

	flusher, ok := w.(http.Flusher)
	if !ok {
		writeError(w, http.StatusInternalServerError, "streaming unsupported")
		return
	}
	rc := http.NewResponseController(w)

	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Connection", "keep-alive")
	w.Header().Set("X-Accel-Buffering", "no")
	w.WriteHeader(http.StatusOK)

	// Send initial scrollback snapshot (base64-encoded so binary/ANSI/newlines never break SSE).
	if err := writeSSEJSON(w, flusher, rc, "scrollback", map[string]any{
		"data_base64": base64.StdEncoding.EncodeToString(scrollback),
	}); err != nil {
		return
	}

	ticker := time.NewTicker(15 * time.Second)
	defer ticker.Stop()

	for {
		select {
		case <-r.Context().Done():
			return
		case <-ticker.C:
			if err := writeSSEKeepalive(w, flusher, rc); err != nil {
				return
			}
		case chunk, open := <-ch:
			if !open {
				statusPayload := map[string]any{"status": string(session.StatusExited)}
				if sess, found := s.orch.GetSession(id, sessID); found {
					info := sess.Info()
					statusPayload["status"] = string(info.Status)
					statusPayload["exit_code"] = info.ExitCode
				}
				_ = writeSSEJSON(w, flusher, rc, "status", statusPayload)
				return
			}
			if len(chunk) == 0 {
				continue
			}
			if err := writeSSEJSON(w, flusher, rc, "output", map[string]any{
				"data_base64": base64.StdEncoding.EncodeToString(chunk),
			}); err != nil {
				return
			}
		}
	}
}

// --- Policy & Live Grants ---

func (s *Server) handleGetPolicy(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	sb, ok := s.orch.GetSandbox(id)
	if !ok {
		writeError(w, http.StatusNotFound, fmt.Sprintf("sandbox %q not found", id))
		return
	}
	grants := sb.Policy.ListGrants()
	if grants == nil {
		grants = []policy.TempGrant{}
	}
	writeJSON(w, http.StatusOK, PolicyView{
		Version: sb.Policy.Version(),
		Policy:  sb.Policy.Snapshot(),
		Grants:  grants,
		Summary: sb.Policy.Summary("", ""),
	})
}

func (s *Server) handleUpdatePolicy(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	sb, ok := s.orch.GetSandbox(id)
	if !ok {
		writeError(w, http.StatusNotFound, fmt.Sprintf("sandbox %q not found", id))
		return
	}

	var wire struct {
		Policy        json.RawMessage `json:"policy,omitempty"`
		PolicyRaw     string          `json:"policy_raw,omitempty"`
		Actor         string          `json:"actor,omitempty"`
		ForceCritical bool            `json:"force_critical,omitempty"`
	}
	if err := decodeJSON(w, r, &wire); err != nil {
		writeDecodeError(w, err)
		return
	}

	var parsedPol *policy.Policy
	policyRaw := wire.PolicyRaw
	if err := parseFlexiblePolicyField(wire.Policy, &parsedPol, &policyRaw); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	var proposed policy.Policy
	if parsedPol != nil {
		proposed = *parsedPol
	} else if strings.TrimSpace(policyRaw) != "" {
		p, err := policy.ParsePolicy([]byte(policyRaw), "")
		if err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		proposed = p
	} else {
		writeError(w, http.StatusBadRequest, "policy or policy_raw is required")
		return
	}

	if expDir := strings.TrimSpace(proposed.Filesystem.ExportDir); expDir != "" {
		mountDenyPaths := s.orch.hostMountDenyPaths(proposed.Filesystem.DenyPaths)
		canonExp, expErr := validateHostMountSource("filesystem.export_dir", expDir, mountDenyPaths)
		if expErr != nil {
			writeError(w, http.StatusForbidden, expErr.Error())
			return
		}
		proposed.Filesystem.ExportDir = canonExp
	}

	actor := strings.TrimSpace(wire.Actor)
	if actor == "" {
		actor = "operator"
	}

	report, err := sb.Policy.UpdatePolicy(proposed, actor, wire.ForceCritical)
	if err != nil {
		if errors.Is(err, policy.ErrCriticalPolicyBlocked) {
			writeJSON(w, http.StatusConflict, map[string]any{
				"error":  err.Error(),
				"report": report,
			})
			return
		}
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	writeJSON(w, http.StatusOK, UpdatePolicyResponse{
		Version: sb.Policy.Version(),
		Report:  report,
		Policy:  sb.Policy.Snapshot(),
	})
}

func (s *Server) handleAddGrant(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	var req AddGrantRequest
	if err := decodeJSON(w, r, &req); err != nil {
		writeDecodeError(w, err)
		return
	}
	grant, err := s.orch.AddGrant(id, req)
	if err != nil {
		if errors.Is(err, ErrSandboxNotFound) {
			writeError(w, http.StatusNotFound, err.Error())
			return
		}
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusCreated, grant)
}

func (s *Server) handleRevokeGrant(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	grantID := r.PathValue("grantId")
	sb, ok := s.orch.GetSandbox(id)
	if !ok {
		writeError(w, http.StatusNotFound, fmt.Sprintf("sandbox %q not found", id))
		return
	}
	if !sb.Policy.RevokeGrant(grantID) {
		writeError(w, http.StatusNotFound, fmt.Sprintf("grant %q not found", grantID))
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "revoked": grantID})
}

// --- Agent Requests ---

func (s *Server) handleListRequests(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	sb, ok := s.orch.GetSandbox(id)
	if !ok {
		writeError(w, http.StatusNotFound, fmt.Sprintf("sandbox %q not found", id))
		return
	}
	statusFilter := requests.RequestStatus(strings.TrimSpace(r.URL.Query().Get("status")))
	list := sb.Requests.List(statusFilter)
	if list == nil {
		list = []*requests.AgentRequest{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"requests": list})
}

func (s *Server) handleApproveRequest(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	reqID := r.PathValue("reqId")
	sb, ok := s.orch.GetSandbox(id)
	if !ok {
		writeError(w, http.StatusNotFound, fmt.Sprintf("sandbox %q not found", id))
		return
	}
	var dec RequestDecisionRequest
	if err := decodeOptionalJSON(w, r, &dec); err != nil {
		writeDecodeError(w, err)
		return
	}
	actor := strings.TrimSpace(dec.Actor)
	if actor == "" {
		actor = "operator"
	}
	var ttl time.Duration
	if dec.TTLSeconds > 0 {
		ttl = time.Duration(dec.TTLSeconds) * time.Second
	}
	ar, err := sb.Requests.Approve(reqID, actor, dec.Note, ttl)
	if err != nil {
		writeRequestErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, ar)
}

func (s *Server) handleDenyRequest(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	reqID := r.PathValue("reqId")
	sb, ok := s.orch.GetSandbox(id)
	if !ok {
		writeError(w, http.StatusNotFound, fmt.Sprintf("sandbox %q not found", id))
		return
	}
	var dec RequestDecisionRequest
	if err := decodeOptionalJSON(w, r, &dec); err != nil {
		writeDecodeError(w, err)
		return
	}
	actor := strings.TrimSpace(dec.Actor)
	if actor == "" {
		actor = "operator"
	}
	ar, err := sb.Requests.Deny(reqID, actor, dec.Note)
	if err != nil {
		writeRequestErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, ar)
}

func (s *Server) handleFulfillRequest(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	reqID := r.PathValue("reqId")
	sb, ok := s.orch.GetSandbox(id)
	if !ok {
		writeError(w, http.StatusNotFound, fmt.Sprintf("sandbox %q not found", id))
		return
	}
	var dec RequestDecisionRequest
	if err := decodeOptionalJSON(w, r, &dec); err != nil {
		writeDecodeError(w, err)
		return
	}
	actor := strings.TrimSpace(dec.Actor)
	if actor == "" {
		actor = "operator"
	}
	ar, err := sb.Requests.Fulfill(reqID, actor, dec.Note, dec.Metadata)
	if err != nil {
		writeRequestErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, ar)
}

// --- Internal Bus & Emitted Outputs ---

func (s *Server) handleGetBus(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if _, ok := s.orch.GetSandbox(id); !ok {
		writeError(w, http.StatusNotFound, fmt.Sprintf("sandbox %q not found", id))
		return
	}
	q := r.URL.Query()
	channel := strings.TrimSpace(q.Get("channel"))
	afterID, _ := strconv.ParseUint(q.Get("after_id"), 10, 64)
	limit, _ := strconv.Atoi(q.Get("limit"))
	if limit <= 0 {
		limit = 100
	}

	pollResp := s.orch.BusMessages(id, channel, afterID, limit)
	writeJSON(w, http.StatusOK, map[string]any{
		"messages": pollResp.Messages,
		"last_id":  pollResp.LastID,
		"channels": s.orch.BusChannels(id),
	})
}

func (s *Server) handlePostBus(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	var body struct {
		Channel string          `json:"channel"`
		From    string          `json:"from"`
		Kind    string          `json:"kind"`
		Body    string          `json:"body"`
		Data    json.RawMessage `json:"data,omitempty"`
	}
	if err := decodeJSON(w, r, &body); err != nil {
		writeDecodeError(w, err)
		return
	}
	if strings.TrimSpace(body.From) == "" {
		body.From = "operator"
	}
	msg, err := s.orch.PublishBus(id, body.Channel, body.From, body.Kind, body.Body, body.Data)
	if err != nil {
		if errors.Is(err, ErrSandboxNotFound) {
			writeError(w, http.StatusNotFound, err.Error())
			return
		}
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusCreated, msg)
}

func (s *Server) handleGetOutputs(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if _, ok := s.orch.GetSandbox(id); !ok {
		writeError(w, http.StatusNotFound, fmt.Sprintf("sandbox %q not found", id))
		return
	}
	outputs := s.orch.EmittedOutputs(id)
	writeJSON(w, http.StatusOK, map[string]any{"outputs": outputs})
}

// --- External-Repo Plugins ---

func (s *Server) handleListPlugins(w http.ResponseWriter, r *http.Request) {
	plugins := s.orch.Plugins().List()
	redacted := make([]*requests.PluginManifest, 0, len(plugins))
	for _, p := range plugins {
		redacted = append(redacted, redactPluginManifest(p))
	}
	writeJSON(w, http.StatusOK, map[string]any{"plugins": redacted})
}

func (s *Server) handleRegisterPlugin(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, maxJSONBodyBytes)
	raw, err := io.ReadAll(r.Body)
	if err != nil {
		writeDecodeError(w, err)
		return
	}
	var m requests.PluginManifest
	if err := json.Unmarshal(raw, &m); err != nil {
		writeError(w, http.StatusBadRequest, fmt.Sprintf("invalid plugin manifest: %v", err))
		return
	}
	// Default enabled=true when omitted in JSON.
	var rawMap map[string]json.RawMessage
	if err := json.Unmarshal(raw, &rawMap); err == nil {
		if _, hasEnabled := rawMap["enabled"]; !hasEnabled {
			m.Enabled = true
		}
	}

	// Exec plugins cannot be registered over HTTP (prevents RCE via control API);
	// they must be placed in the local operator --plugin-dir.
	if m.Kind == requests.PluginKindExec {
		writeError(w, http.StatusForbidden, "exec plugins cannot be registered over HTTP; configure them in operator --plugin-dir")
		return
	}
	// Unix socket plugins registered over HTTP must reside strictly within StateDir or PluginDir.
	if m.Kind == requests.PluginKindUnix {
		if err := s.validateHTTPUnixPluginPath(m.Endpoint); err != nil {
			writeError(w, http.StatusForbidden, err.Error())
			return
		}
	}

	reg, err := s.orch.RegisterPlugin(m)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusCreated, redactPluginManifest(reg))
}

func (s *Server) handleUnregisterPlugin(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if !s.orch.UnregisterPlugin(id) {
		writeError(w, http.StatusNotFound, fmt.Sprintf("plugin %q not found", id))
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "id": id})
}

// --- Audit Log & SSE Stream ---

func (s *Server) handleGetAudit(w http.ResponseWriter, r *http.Request) {
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	if limit <= 0 {
		limit = 200
	}
	events := s.orch.Audit().Recent(limit)
	if events == nil {
		events = []policy.AuditEvent{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"events": events})
}

func (s *Server) handleAuditStream(w http.ResponseWriter, r *http.Request) {
	select {
	case s.sseSem <- struct{}{}:
		defer func() { <-s.sseSem }()
	default:
		writeError(w, http.StatusServiceUnavailable, "maximum concurrent SSE streams reached")
		return
	}

	flusher, ok := w.(http.Flusher)
	if !ok {
		writeError(w, http.StatusInternalServerError, "streaming unsupported")
		return
	}
	rc := http.NewResponseController(w)

	ch, unsub := s.orch.Audit().Subscribe()
	defer unsub()

	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Connection", "keep-alive")
	w.Header().Set("X-Accel-Buffering", "no")
	w.WriteHeader(http.StatusOK)

	// Send initial recent snapshot so clients immediately see recent history.
	recent := s.orch.Audit().Recent(50)
	if err := writeSSEJSON(w, flusher, rc, "init", map[string]any{"events": recent}); err != nil {
		return
	}

	ticker := time.NewTicker(15 * time.Second)
	defer ticker.Stop()

	for {
		select {
		case <-r.Context().Done():
			return
		case <-ticker.C:
			if err := writeSSEKeepalive(w, flusher, rc); err != nil {
				return
			}
		case ev, open := <-ch:
			if !open {
				return
			}
			if err := writeSSEJSON(w, flusher, rc, "audit", ev); err != nil {
				return
			}
		}
	}
}

// --- Helpers ---

func parseFlexiblePolicyField(raw json.RawMessage, outPol **policy.Policy, outRaw *string) error {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return nil
	}
	if trimmed[0] == '"' {
		var str string
		if err := json.Unmarshal(trimmed, &str); err != nil {
			return fmt.Errorf("invalid policy string: %w", err)
		}
		if strings.TrimSpace(str) != "" {
			*outRaw = str
		}
		return nil
	}
	p, err := policy.ParsePolicy(trimmed, "json")
	if err != nil {
		return err
	}
	*outPol = &p
	return nil
}

func decodeJSON(w http.ResponseWriter, r *http.Request, dst any) error {
	r.Body = http.MaxBytesReader(w, r.Body, maxJSONBodyBytes)
	raw, err := io.ReadAll(r.Body)
	if err != nil {
		return fmt.Errorf("read request body: %w", err)
	}
	if len(bytes.TrimSpace(raw)) == 0 {
		return errors.New("request body is empty")
	}
	if err := json.Unmarshal(raw, dst); err != nil {
		return fmt.Errorf("invalid JSON body: %w", err)
	}
	return nil
}

func decodeOptionalJSON(w http.ResponseWriter, r *http.Request, dst any) error {
	if r.Body == nil {
		return nil
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxJSONBodyBytes)
	raw, err := io.ReadAll(r.Body)
	if err != nil {
		return fmt.Errorf("read request body: %w", err)
	}
	if len(bytes.TrimSpace(raw)) == 0 {
		return nil
	}
	if err := json.Unmarshal(raw, dst); err != nil {
		return fmt.Errorf("invalid JSON body: %w", err)
	}
	return nil
}

func writeDecodeError(w http.ResponseWriter, err error) {
	var maxErr *http.MaxBytesError
	if errors.As(err, &maxErr) {
		writeError(w, http.StatusRequestEntityTooLarge, "request body too large")
		return
	}
	writeError(w, http.StatusBadRequest, err.Error())
}

func (s *Server) validateHTTPUnixPluginPath(rawEndpoint string) error {
	ep := strings.TrimSpace(rawEndpoint)
	if ep == "" || strings.HasPrefix(ep, "@") || strings.ContainsRune(ep, 0) || !filepath.IsAbs(ep) {
		return fmt.Errorf("unix plugin endpoint %q must be a clean absolute socket path", rawEndpoint)
	}
	for _, seg := range strings.Split(filepath.ToSlash(ep), "/") {
		if seg == ".." {
			return fmt.Errorf("unix plugin endpoint %q must not contain path traversal", rawEndpoint)
		}
	}
	cleanEP := filepath.Clean(ep)
	parentCanon, err := filepath.EvalSymlinks(filepath.Dir(cleanEP))
	if err != nil {
		return fmt.Errorf("unix plugin socket parent directory invalid: %v", err)
	}
	resolvedEP := filepath.Join(parentCanon, filepath.Base(cleanEP))

	cfg := s.orch.Config()
	allowedDirs := []string{filepath.Join(cfg.StateDir, "plugins")}
	if strings.TrimSpace(cfg.PluginDir) != "" {
		allowedDirs = append(allowedDirs, cfg.PluginDir)
	}
	sep := string(os.PathSeparator)
	for _, dir := range allowedDirs {
		if strings.TrimSpace(dir) == "" {
			continue
		}
		absDir, err := filepath.Abs(dir)
		if err != nil {
			continue
		}
		if canonDir, err := filepath.EvalSymlinks(absDir); err == nil {
			absDir = canonDir
		}
		absDir = filepath.Clean(absDir)
		if strings.HasPrefix(resolvedEP, absDir+sep) {
			return nil
		}
	}
	return fmt.Errorf("unix plugin socket %q must reside within plugin_dir or <state_dir>/plugins", rawEndpoint)
}

func (s *Server) validateHTTPPolicyPath(rawPath string) (string, error) {
	p := strings.TrimSpace(rawPath)
	if p == "" || strings.ContainsRune(p, 0) {
		return "", fmt.Errorf("policy_path %q is invalid", rawPath)
	}
	for _, seg := range strings.Split(filepath.ToSlash(p), "/") {
		if seg == ".." {
			return "", fmt.Errorf("policy_path %q must not contain path traversal", rawPath)
		}
	}
	absPath, err := filepath.Abs(p)
	if err != nil {
		return "", fmt.Errorf("resolve policy_path %q: %w", rawPath, err)
	}
	resolvedPath, err := filepath.EvalSymlinks(absPath)
	if err != nil {
		return "", fmt.Errorf("policy_path %q cannot be resolved: %w", rawPath, err)
	}
	resolvedPath = filepath.Clean(resolvedPath)
	ext := strings.ToLower(filepath.Ext(resolvedPath))
	if ext != ".yaml" && ext != ".yml" && ext != ".json" {
		return "", fmt.Errorf("policy_path %q must have a .yaml, .yml, or .json extension", rawPath)
	}

	f, err := os.Open(resolvedPath)
	if err != nil {
		return "", fmt.Errorf("open policy_path %q: %w", rawPath, err)
	}
	fi, statErr := f.Stat()
	_ = f.Close()
	if statErr != nil || !fi.Mode().IsRegular() {
		return "", fmt.Errorf("policy_path %q must be a regular file", rawPath)
	}

	cfg := s.orch.Config()
	allowedDirs := []string{filepath.Join(cfg.StateDir, "policies"), "/etc/lockai"}
	if wd, wdErr := os.Getwd(); wdErr == nil && wd != "" {
		allowedDirs = append(allowedDirs, filepath.Join(wd, "configs"))
	}
	sep := string(os.PathSeparator)
	for _, dir := range allowedDirs {
		if strings.TrimSpace(dir) == "" {
			continue
		}
		absDir, err := filepath.Abs(dir)
		if err != nil {
			continue
		}
		if canonDir, err := filepath.EvalSymlinks(absDir); err == nil {
			absDir = canonDir
		}
		absDir = filepath.Clean(absDir)
		if strings.HasPrefix(resolvedPath, absDir+sep) {
			return resolvedPath, nil
		}
	}
	return "", fmt.Errorf("policy_path %q must reside within <state_dir>/policies, configs, or /etc/lockai", rawPath)
}

func redactPluginManifest(m *requests.PluginManifest) *requests.PluginManifest {
	if m == nil {
		return nil
	}
	cp := m.Clone()
	if cp.AuthToken != "" {
		cp.AuthToken = broker.RedactedPlaceholder
	}
	return cp
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeError(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]any{"error": msg})
}

func writeRequestErr(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, requests.ErrRequestNotFound):
		writeError(w, http.StatusNotFound, err.Error())
	case errors.Is(err, requests.ErrRequestAlreadyDecided):
		writeError(w, http.StatusConflict, err.Error())
	default:
		writeError(w, http.StatusBadRequest, err.Error())
	}
}

func writeSSEJSON(w io.Writer, flusher http.Flusher, rc *http.ResponseController, event string, payload any) error {
	data, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	if rc != nil {
		_ = rc.SetWriteDeadline(time.Now().Add(sseWriteTimeout))
		defer func() { _ = rc.SetWriteDeadline(time.Time{}) }()
	}
	if _, err := fmt.Fprintf(w, "event: %s\ndata: %s\n\n", event, data); err != nil {
		return err
	}
	flusher.Flush()
	return nil
}

func writeSSEKeepalive(w io.Writer, flusher http.Flusher, rc *http.ResponseController) error {
	if rc != nil {
		_ = rc.SetWriteDeadline(time.Now().Add(sseWriteTimeout))
		defer func() { _ = rc.SetWriteDeadline(time.Time{}) }()
	}
	if _, err := io.WriteString(w, ": keepalive\n\n"); err != nil {
		return err
	}
	flusher.Flush()
	return nil
}
