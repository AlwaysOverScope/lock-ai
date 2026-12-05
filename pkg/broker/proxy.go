package broker

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/lock-ai/lock-ai/pkg/policy"
	"github.com/lock-ai/lock-ai/pkg/protocol"
)

const (
	maxProxyTunnels        = 32
	proxyTunnelIdleTimeout = 5 * time.Minute
)

// EgressProxy is a host-side Credential-Masking HTTP & HTTPS CONNECT proxy.
// Sandboxed processes can point HTTP_PROXY / HTTPS_PROXY at this proxy (over
// a bind-mounted Unix socket or loopback TCP bridge) to reach policy-allowlisted
// domains without direct internet access or raw host credentials.
type EgressProxy struct {
	engine      *policy.Engine
	secrets     *SecretVault
	audit       *policy.AuditLog
	transport   *http.Transport
	rateLimiter *sandboxRateLimiter

	mu            sync.Mutex
	sandboxID     string
	sessionID     string
	role          string
	server        *http.Server
	listeners     []net.Listener
	unixPaths     []string
	activeTunnels int
	tunnelConns   map[net.Conn]struct{}
	closed        bool
}

// NewEgressProxy creates a host-side EgressProxy backed by engine, secrets, and audit.
func NewEgressProxy(engine *policy.Engine, secrets *SecretVault, audit *policy.AuditLog) *EgressProxy {
	if engine == nil {
		engine = policy.NewEngine(policy.DefaultPolicy(), audit)
	}
	if secrets == nil {
		secrets = NewSecretVault()
	}
	p := &EgressProxy{
		engine:  engine,
		secrets: secrets,
		audit:   audit,
		transport: &http.Transport{
			Proxy:                 nil, // Never loop back through host HTTP_PROXY env vars.
			DialContext:           SafeDialContext,
			ForceAttemptHTTP2:     false,
			MaxIdleConns:          64,
			IdleConnTimeout:       60 * time.Second,
			TLSHandshakeTimeout:   10 * time.Second,
			ExpectContinueTimeout: 1 * time.Second,
		},
		rateLimiter: newSandboxRateLimiter(),
		tunnelConns: make(map[net.Conn]struct{}),
	}
	p.server = &http.Server{
		Handler:           p,
		ReadHeaderTimeout: 15 * time.Second,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    1 << 20,
	}
	return p
}

// SetContext configures default sandbox, session, and role metadata attached to
// policy evaluations and audit logs when requests do not specify override headers.
func (p *EgressProxy) SetContext(sandboxID, sessionID, role string) {
	p.mu.Lock()
	p.sandboxID = sandboxID
	p.sessionID = sessionID
	p.role = role
	p.mu.Unlock()
}

// StartUnix binds the EgressProxy to a Unix domain socket at sockPath and begins
// serving proxy requests in a background goroutine.
func (p *EgressProxy) StartUnix(sockPath string) error {
	if strings.TrimSpace(sockPath) == "" {
		return errors.New("unix socket path is empty")
	}
	if err := os.MkdirAll(filepath.Dir(sockPath), 0o700); err != nil {
		return fmt.Errorf("create proxy socket dir: %w", err)
	}
	_ = os.Remove(sockPath)

	ln, err := net.Listen("unix", sockPath)
	if err != nil {
		return fmt.Errorf("listen proxy unix %q: %w", sockPath, err)
	}
	if err := os.Chmod(sockPath, 0o600); err != nil {
		_ = ln.Close()
		_ = os.Remove(sockPath)
		return fmt.Errorf("chmod proxy unix %q: %w", sockPath, err)
	}

	p.mu.Lock()
	if p.closed {
		p.mu.Unlock()
		_ = ln.Close()
		_ = os.Remove(sockPath)
		return errors.New("egress proxy already closed")
	}
	p.listeners = append(p.listeners, ln)
	p.unixPaths = append(p.unixPaths, sockPath)
	p.mu.Unlock()

	go func() {
		_ = p.server.Serve(ln)
	}()
	return nil
}

// StartTCP binds the EgressProxy to a TCP address (e.g. "127.0.0.1:0") and
// begins serving proxy requests in a background goroutine.
func (p *EgressProxy) StartTCP(addr string) error {
	if strings.TrimSpace(addr) == "" {
		addr = "127.0.0.1:0"
	}
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return fmt.Errorf("listen proxy tcp %q: %w", addr, err)
	}

	p.mu.Lock()
	if p.closed {
		p.mu.Unlock()
		_ = ln.Close()
		return errors.New("egress proxy already closed")
	}
	p.listeners = append(p.listeners, ln)
	p.mu.Unlock()

	go func() {
		_ = p.server.Serve(ln)
	}()
	return nil
}

// Addr returns the bound address of the first active listener, or "" if none.
func (p *EgressProxy) Addr() string {
	p.mu.Lock()
	defer p.mu.Unlock()
	if len(p.listeners) == 0 {
		return ""
	}
	return p.listeners[0].Addr().String()
}

// TCPAddr returns the bound address of the first active TCP listener, or "" if none.
func (p *EgressProxy) TCPAddr() string {
	p.mu.Lock()
	defer p.mu.Unlock()
	for _, ln := range p.listeners {
		if _, ok := ln.Addr().(*net.TCPAddr); ok {
			return ln.Addr().String()
		}
	}
	return ""
}

// Close gracefully stops the proxy, closes all listeners and active hijacked
// CONNECT tunnels, and removes any Unix socket files created by StartUnix.
func (p *EgressProxy) Close() error {
	p.mu.Lock()
	if p.closed {
		p.mu.Unlock()
		return nil
	}
	p.closed = true
	listeners := p.listeners
	unixPaths := p.unixPaths
	tunnels := make([]net.Conn, 0, len(p.tunnelConns))
	for c := range p.tunnelConns {
		tunnels = append(tunnels, c)
	}
	p.listeners = nil
	p.unixPaths = nil
	p.tunnelConns = make(map[net.Conn]struct{})
	p.mu.Unlock()

	for _, c := range tunnels {
		_ = c.Close()
	}

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	err := p.server.Shutdown(ctx)

	for _, ln := range listeners {
		_ = ln.Close()
	}
	for _, path := range unixPaths {
		_ = os.Remove(path)
	}
	p.transport.CloseIdleConnections()
	return err
}

// ServeHTTP handles both HTTP forward-proxy requests and HTTPS CONNECT tunnels.
func (p *EgressProxy) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodConnect {
		p.handleConnect(w, r)
		return
	}
	p.handleHTTP(w, r)
}

// requestIdentity always returns the server-pinned (sandboxID, sessionID, role),
// strictly ignoring untrusted X-LockAI-* client headers.
func (p *EgressProxy) requestIdentity(_ *http.Request) (sandboxID, sessionID, role string) {
	p.mu.Lock()
	sandboxID, sessionID, role = p.sandboxID, p.sessionID, p.role
	p.mu.Unlock()
	return sandboxID, sessionID, role
}

func (p *EgressProxy) allowRate(sandboxID string) bool {
	if p.rateLimiter == nil {
		return true
	}
	limit := p.engine.Snapshot().Network.RateLimitPerMin
	return p.rateLimiter.Allow(sandboxID, limit)
}

func (p *EgressProxy) handleConnect(w http.ResponseWriter, r *http.Request) {
	sandboxID, sessionID, role := p.requestIdentity(r)

	rawHost := strings.TrimSpace(r.Host)
	rawURLHost := strings.TrimSpace(r.URL.Host)
	if rawHost != "" && rawURLHost != "" && !hostsAgree(rawHost, rawURLHost, "443") {
		http.Error(w, "conflicting Host header and CONNECT target", http.StatusBadRequest)
		return
	}

	target := rawHost
	if target == "" {
		target = rawURLHost
	}
	if target == "" {
		http.Error(w, "missing CONNECT target host", http.StatusBadRequest)
		return
	}
	host, port, err := net.SplitHostPort(target)
	if err != nil {
		host = strings.Trim(target, "[]")
		port = "443"
		target = net.JoinHostPort(host, port)
	}
	portNum, portErr := strconv.Atoi(port)
	if portErr != nil || portNum < 1 || portNum > 65535 {
		http.Error(w, "invalid CONNECT target port", http.StatusBadRequest)
		return
	}

	if !p.allowRate(sandboxID) {
		p.recordAudit(policy.AuditEvent{
			SandboxID: sandboxID,
			SessionID: sessionID,
			Actor:     role,
			Action:    "proxy.connect",
			Target:    target,
			Decision:  policy.AuditDecisionDeny,
			Reason:    "rate limit exceeded",
		})
		http.Error(w, "rate limit exceeded", http.StatusTooManyRequests)
		return
	}

	dec := p.engine.CheckDomain(sandboxID, sessionID, role, host, http.MethodConnect)
	if !dec.Allowed {
		p.recordAudit(policy.AuditEvent{
			SandboxID: sandboxID,
			SessionID: sessionID,
			Actor:     role,
			Action:    "proxy.connect",
			Target:    target,
			Decision:  policy.AuditDecisionDeny,
			Reason:    dec.Reason,
		})
		http.Error(w, "blocked by lock-ai policy: "+dec.Reason, http.StatusForbidden)
		return
	}

	// Restrict CONNECT tunnels strictly to policy-allowed ports (defaulting to [443]
	// when unset), including on loopback targets (127.0.0.1 / ::1).
	allowedPorts := p.engine.Snapshot().Network.AllowedConnectPorts
	if len(allowedPorts) == 0 {
		allowedPorts = []int{443}
	}
	portAllowed := false
	for _, ap := range allowedPorts {
		if ap == portNum {
			portAllowed = true
			break
		}
	}
	if !portAllowed {
		p.recordAudit(policy.AuditEvent{
			SandboxID: sandboxID,
			SessionID: sessionID,
			Actor:     role,
			Action:    "proxy.connect",
			Target:    target,
			Decision:  policy.AuditDecisionDeny,
			Reason:    fmt.Sprintf("CONNECT port %d is not in allowed_connect_ports", portNum),
		})
		http.Error(w, fmt.Sprintf("blocked by lock-ai policy: CONNECT port %d is not allowed", portNum), http.StatusForbidden)
		return
	}

	if !p.acquireTunnelSlot() {
		http.Error(w, "maximum concurrent CONNECT tunnels exceeded", http.StatusServiceUnavailable)
		return
	}
	defer p.releaseTunnelSlot()

	dialCtx, dialCancel := context.WithTimeout(r.Context(), 15*time.Second)
	upstream, err := SafeDialContext(dialCtx, "tcp", target)
	dialCancel()
	if err != nil {
		var ssrfErr *ssrfBlockedError
		if errors.As(err, &ssrfErr) {
			p.recordAudit(policy.AuditEvent{
				SandboxID: sandboxID,
				SessionID: sessionID,
				Actor:     role,
				Action:    "proxy.connect",
				Target:    target,
				Decision:  policy.AuditDecisionDeny,
				Reason:    ssrfErr.reason,
			})
			http.Error(w, "blocked by lock-ai SSRF guard: "+ssrfErr.reason, http.StatusForbidden)
			return
		}
		http.Error(w, fmt.Sprintf("dial upstream failed: %v", err), http.StatusBadGateway)
		return
	}

	hijacker, ok := w.(http.Hijacker)
	if !ok {
		_ = upstream.Close()
		http.Error(w, "proxy hijacking unsupported", http.StatusInternalServerError)
		return
	}

	clientConn, clientBuf, err := hijacker.Hijack()
	if err != nil {
		_ = upstream.Close()
		http.Error(w, fmt.Sprintf("hijack failed: %v", err), http.StatusInternalServerError)
		return
	}

	if !p.trackTunnelConns(clientConn, upstream) {
		_ = upstream.Close()
		_ = clientConn.Close()
		return
	}
	defer p.untrackTunnelConns(clientConn, upstream)

	_ = clientConn.SetDeadline(time.Now().Add(proxyTunnelIdleTimeout))
	_ = upstream.SetDeadline(time.Now().Add(proxyTunnelIdleTimeout))

	if _, err := io.WriteString(clientConn, "HTTP/1.1 200 Connection Established\r\n\r\n"); err != nil {
		_ = upstream.Close()
		_ = clientConn.Close()
		return
	}

	p.recordAudit(policy.AuditEvent{
		SandboxID: sandboxID,
		SessionID: sessionID,
		Actor:     role,
		Action:    "proxy.connect",
		Target:    target,
		Decision:  policy.AuditDecisionAllow,
		Reason:    dec.Reason,
	})

	// Flush any already-buffered bytes from the client before raw splice.
	if clientBuf != nil && clientBuf.Reader.Buffered() > 0 {
		buffered := make([]byte, clientBuf.Reader.Buffered())
		if n, rErr := clientBuf.Read(buffered); rErr == nil && n > 0 {
			_, _ = upstream.Write(buffered[:n])
		}
	}

	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		copyWithIdleDeadline(upstream, clientConn, proxyTunnelIdleTimeout)
		if tc, ok := upstream.(*net.TCPConn); ok {
			_ = tc.CloseWrite()
		}
	}()
	go func() {
		defer wg.Done()
		copyWithIdleDeadline(clientConn, upstream, proxyTunnelIdleTimeout)
		if tc, ok := clientConn.(*net.TCPConn); ok {
			_ = tc.CloseWrite()
		}
	}()
	wg.Wait()
	_ = upstream.Close()
	_ = clientConn.Close()
}

func (p *EgressProxy) acquireTunnelSlot() bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.closed || p.activeTunnels >= maxProxyTunnels {
		return false
	}
	p.activeTunnels++
	return true
}

func (p *EgressProxy) releaseTunnelSlot() {
	p.mu.Lock()
	if p.activeTunnels > 0 {
		p.activeTunnels--
	}
	p.mu.Unlock()
}

func (p *EgressProxy) trackTunnelConns(a, b net.Conn) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.closed {
		return false
	}
	if p.tunnelConns == nil {
		p.tunnelConns = make(map[net.Conn]struct{})
	}
	p.tunnelConns[a] = struct{}{}
	p.tunnelConns[b] = struct{}{}
	return true
}

func (p *EgressProxy) untrackTunnelConns(a, b net.Conn) {
	p.mu.Lock()
	delete(p.tunnelConns, a)
	delete(p.tunnelConns, b)
	p.mu.Unlock()
}

func copyWithIdleDeadline(dst, src net.Conn, idle time.Duration) {
	buf := make([]byte, 32*1024)
	for {
		_ = src.SetReadDeadline(time.Now().Add(idle))
		n, rErr := src.Read(buf)
		if n > 0 {
			_ = dst.SetWriteDeadline(time.Now().Add(idle))
			if _, wErr := dst.Write(buf[:n]); wErr != nil {
				return
			}
		}
		if rErr != nil {
			return
		}
	}
}

func (p *EgressProxy) handleHTTP(w http.ResponseWriter, r *http.Request) {
	sandboxID, sessionID, role := p.requestIdentity(r)

	targetURL := cloneURL(r.URL)
	if targetURL.Scheme == "" {
		targetURL.Scheme = "http"
	}
	scheme := strings.ToLower(targetURL.Scheme)
	if scheme != "http" && scheme != "https" {
		http.Error(w, fmt.Sprintf("unsupported scheme %q", targetURL.Scheme), http.StatusBadRequest)
		return
	}
	defaultPort := "80"
	if scheme == "https" {
		defaultPort = "443"
	}
	if strings.TrimSpace(r.Host) != "" && strings.TrimSpace(targetURL.Host) != "" && !hostsAgree(r.Host, targetURL.Host, defaultPort) {
		http.Error(w, "conflicting Host header and request URL host", http.StatusBadRequest)
		return
	}
	if targetURL.Host == "" {
		targetURL.Host = r.Host
	}
	if targetURL.Hostname() == "" {
		http.Error(w, "missing target host", http.StatusBadRequest)
		return
	}

	if !p.allowRate(sandboxID) {
		p.recordAudit(policy.AuditEvent{
			SandboxID: sandboxID,
			SessionID: sessionID,
			Actor:     role,
			Action:    "proxy.http",
			Target:    r.Method + " " + targetURL.Host,
			Decision:  policy.AuditDecisionDeny,
			Reason:    "rate limit exceeded",
		})
		http.Error(w, "rate limit exceeded", http.StatusTooManyRequests)
		return
	}

	dec := p.engine.CheckDomain(sandboxID, sessionID, role, targetURL.Host, r.Method)
	if !dec.Allowed {
		p.recordAudit(policy.AuditEvent{
			SandboxID: sandboxID,
			SessionID: sessionID,
			Actor:     role,
			Action:    "proxy.http",
			Target:    r.Method + " " + targetURL.Host,
			Decision:  policy.AuditDecisionDeny,
			Reason:    dec.Reason,
		})
		http.Error(w, "blocked by lock-ai policy: "+dec.Reason, http.StatusForbidden)
		return
	}

	secretRules := secretsForDecision(p.engine, targetURL.Host, dec)

	// Read request body (bounded) so placeholders in request payloads can be substituted.
	var reqBody []byte
	if r.Body != nil {
		defer r.Body.Close()
		var err error
		reqBody, err = io.ReadAll(io.LimitReader(r.Body, defaultMaxBodyBytes))
		if err != nil {
			http.Error(w, "failed to read request body", http.StatusBadRequest)
			return
		}
	}

	finalURL, subErr := substituteURLSafely(p.secrets, secretRules, targetURL)
	if subErr != nil {
		http.Error(w, subErr.Error(), http.StatusForbidden)
		return
	}
	if p.secrets != nil && len(secretRules) > 0 && len(reqBody) > 0 {
		reqBody = []byte(p.secrets.SubstitutePlaceholders(secretRules, string(reqBody)))
	}

	var bodyReader io.Reader
	if len(reqBody) > 0 {
		bodyReader = bytes.NewReader(reqBody)
	}
	outReq, err := http.NewRequestWithContext(r.Context(), r.Method, finalURL, bodyReader)
	if err != nil {
		http.Error(w, fmt.Sprintf("invalid outbound request: %v", err), http.StatusBadRequest)
		return
	}
	if len(reqBody) > 0 {
		outReq.ContentLength = int64(len(reqBody))
	}

	copyHeadersExcludingHopByHop(outReq.Header, r.Header)
	outReq.Header.Del("X-LockAI-Sandbox")
	outReq.Header.Del("X-LockAI-Session")
	outReq.Header.Del("X-LockAI-Role")
	// Force identity encoding so compressed responses cannot bypass SecretVault.Redact.
	outReq.Header.Set("Accept-Encoding", "identity")

	if p.secrets != nil && len(secretRules) > 0 {
		for k, vals := range outReq.Header {
			for i, val := range vals {
				outReq.Header[k][i] = p.secrets.SubstitutePlaceholders(secretRules, val)
			}
		}
		p.secrets.InjectHeaders(secretRules, outReq.Header)
	}

	// Use RoundTrip directly so redirects are returned to the client and re-evaluated
	// through the proxy instead of bypassing policy on redirect hops.
	resp, err := p.transport.RoundTrip(outReq)
	if err != nil {
		var ssrfErr *ssrfBlockedError
		if errors.As(err, &ssrfErr) {
			p.recordAudit(policy.AuditEvent{
				SandboxID: sandboxID,
				SessionID: sessionID,
				Actor:     role,
				Action:    "proxy.http",
				Target:    r.Method + " " + targetURL.Host,
				Decision:  policy.AuditDecisionDeny,
				Reason:    ssrfErr.reason,
			})
			http.Error(w, "blocked by lock-ai SSRF guard: "+ssrfErr.reason, http.StatusForbidden)
			return
		}
		msg := err.Error()
		if p.secrets != nil {
			msg = p.secrets.RedactString(msg)
		}
		http.Error(w, "upstream error: "+msg, http.StatusBadGateway)
		return
	}
	defer resp.Body.Close()

	maxBytes := maxBodyBytesForDomain(p.engine.Snapshot(), sessionID, role, targetURL.Host, r.Method)
	readLimit := maxBytes
	if p.secrets != nil {
		if extra := int64(p.secrets.MaxSecretLen()); extra > 0 {
			readLimit += extra
		}
	}
	respBody, _, _, readErr := readAndDecodeResponseBody(resp.Body, resp.Header.Values("Content-Encoding"), readLimit)
	if readErr != nil {
		var ce *capError
		if errors.As(readErr, &ce) && ce.code == protocol.ErrCodePolicyDenied {
			http.Error(w, ce.msg, http.StatusBadGateway)
			return
		}
		http.Error(w, "failed to read upstream response", http.StatusBadGateway)
		return
	}

	outHeaders := make(http.Header, len(resp.Header))
	copyHeadersExcludingHopByHop(outHeaders, resp.Header)
	if p.secrets != nil {
		respBody, _ = p.secrets.RedactAndTruncate(respBody, maxBytes)
		p.secrets.RedactHeaders(outHeaders)
	} else if int64(len(respBody)) > maxBytes {
		respBody = respBody[:maxBytes]
	}
	outHeaders.Del("Content-Encoding")
	outHeaders.Set("Content-Length", strconv.Itoa(len(respBody)))

	for k, vals := range outHeaders {
		for _, val := range vals {
			w.Header().Add(k, val)
		}
	}
	w.WriteHeader(resp.StatusCode)
	_, _ = w.Write(respBody)

	p.recordAudit(policy.AuditEvent{
		SandboxID: sandboxID,
		SessionID: sessionID,
		Actor:     role,
		Action:    "proxy.http",
		Target:    r.Method + " " + targetURL.Scheme + "://" + targetURL.Host + targetURL.Path,
		Decision:  policy.AuditDecisionAllow,
		Reason:    fmt.Sprintf("HTTP %d (%d bytes)", resp.StatusCode, len(respBody)),
		Metadata: map[string]string{
			"status": fmt.Sprintf("%d", resp.StatusCode),
			"bytes":  fmt.Sprintf("%d", len(respBody)),
		},
	})
}

func (p *EgressProxy) recordAudit(ev policy.AuditEvent) {
	if p.audit != nil {
		p.audit.Record(ev)
	}
}

func cloneURL(u *url.URL) *url.URL {
	if u == nil {
		return &url.URL{}
	}
	cp := *u
	return &cp
}

func hostsAgree(a, b, defaultPort string) bool {
	splitNorm := func(raw string) (string, string) {
		raw = strings.TrimSpace(raw)
		if h, p, err := net.SplitHostPort(raw); err == nil {
			return strings.ToLower(strings.Trim(h, "[]")), p
		}
		return strings.ToLower(strings.Trim(raw, "[]")), defaultPort
	}
	ha, pa := splitNorm(a)
	hb, pb := splitNorm(b)
	return ha == hb && pa == pb
}

var hopByHopHeaders = map[string]bool{
	"Connection":          true,
	"Keep-Alive":          true,
	"Proxy-Authenticate":  true,
	"Proxy-Authorization": true,
	"Proxy-Connection":    true,
	"Te":                  true,
	"Trailers":            true,
	"Transfer-Encoding":   true,
	"Upgrade":             true,
}

func copyHeadersExcludingHopByHop(dst, src http.Header) {
	// Also remove any headers listed in the Connection header.
	connTokens := make(map[string]bool)
	for _, connVal := range src.Values("Connection") {
		for _, tok := range strings.Split(connVal, ",") {
			if name := http.CanonicalHeaderKey(strings.TrimSpace(tok)); name != "" {
				connTokens[name] = true
			}
		}
	}
	for k, vals := range src {
		ck := http.CanonicalHeaderKey(k)
		if hopByHopHeaders[ck] || connTokens[ck] {
			continue
		}
		for _, v := range vals {
			dst.Add(ck, v)
		}
	}
}
