package broker

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/lock-ai/lock-ai/pkg/policy"
	"github.com/lock-ai/lock-ai/pkg/protocol"
	"github.com/lock-ai/lock-ai/pkg/requests"
)

const (
	maxBrokerConns         = 64
	brokerReadTimeout      = 30 * time.Second
	brokerWriteTimeout     = 15 * time.Second
	defaultCallTimeout     = 60 * time.Second
	maxCallTimeout         = 5 * time.Minute
	maxEmittedPayloadBytes = 1 * 1024 * 1024 // 1 MiB
	maxEmittedPerSandbox   = 500
	maxEmittedGlobal       = 2000
	defaultBusWaitTimeout  = 30 * time.Second
	maxBusWaitTimeout      = 60 * time.Second
	maxConcurrentBusWaits  = 32
)

// BusAdapter decouples the broker from pkg/session's internal sandbox bus,
// avoiding circular package dependencies while keeping messages strictly scoped
// to a single sandbox.
type BusAdapter interface {
	Publish(sandboxID, channel, from, kind, body string, data json.RawMessage) protocol.BusMessage
	Poll(sandboxID, channel string, afterID uint64, limit int) ([]protocol.BusMessage, uint64)
	Channels(sandboxID string) []string
}

// SubscribableBus is optionally implemented by BusAdapter backends to support
// zero-polling event-driven MsgBusWait handoffs between collaborating sessions.
type SubscribableBus interface {
	Subscribe(sandboxID, channel string) (<-chan protocol.BusMessage, func())
}

// BrokerMetrics holds atomic runtime counters exposed to host control APIs.
type BrokerMetrics struct {
	CallsTotal     int64 `json:"calls_total"`
	CallsAllowed   int64 `json:"calls_allowed"`
	CallsDenied    int64 `json:"calls_denied"`
	BusWaitsActive int64 `json:"bus_waits_active"`
}

// SessionMetaResolver resolves an agent's display name and security role for a
// (sandboxID, sessionID) pair.
type SessionMetaResolver func(sandboxID, sessionID string) (agentName, role string)

// SessionIdentity represents the broker-verified canonical identity bound to a
// cryptographic per-session token.
type SessionIdentity struct {
	SandboxID string
	SessionID string
	AgentName string
	Role      string
}

// SessionTokenResolver resolves a cryptographic session token to its canonical
// SessionIdentity.
type SessionTokenResolver func(token string) (SessionIdentity, bool)

// WorkspaceResolver resolves the trusted host-side filesystem directory backing
// a sandbox's /workspace mount.
type WorkspaceResolver func(sandboxID string) string

// Config configures a Broker instance.
type Config struct {
	PinnedSandboxID      string // When non-empty, unconditionally overwrites env.SandboxID on every envelope
	Engine               *policy.Engine
	Requests             *requests.Manager
	Plugins              *requests.PluginRegistry
	Audit                *policy.AuditLog
	Secrets              *SecretVault
	Bus                  BusAdapter
	WorkspaceResolver    WorkspaceResolver
	SessionResolver      SessionMetaResolver
	SessionTokenResolver SessionTokenResolver
	RequireSessionToken  bool
	DefaultExportDir     string
	EmitLogPath          string      // Optional JSONL file to persist emitted outputs on host
	SocketMode           os.FileMode // Permissions for ServeUnix socket (default 0600)
	HTTPTransport        http.RoundTripper
	ProxyURL             string // Optional HTTP egress proxy URL used by networked git.fetch/git.push to pin DNS via SafeDialContext
	ExpectedVsockCID     uint32 // Optional expected AF_VSOCK peer CID for QEMU MicroVM sandboxes
}

// Broker is the trusted host-side supervisor and external access gateway.
// Untrusted sandboxes communicate with the Broker exclusively over framed RPC
// (Unix domain socket or Linux AF_VSOCK) to access host-mediated capabilities,
// submit permission/feature/tool requests, and collaborate via the internal bus.
type Broker struct {
	pinnedSandboxID      string
	engine               *policy.Engine
	requests             *requests.Manager
	plugins              *requests.PluginRegistry
	audit                *policy.AuditLog
	secrets              *SecretVault
	bus                  BusAdapter
	workspaceResolver    WorkspaceResolver
	sessionResolver      SessionMetaResolver
	sessionTokenResolver SessionTokenResolver
	requireSessionToken  bool
	defaultExportDir     string
	emitLogPath          string
	socketMode           os.FileMode
	httpTransport        http.RoundTripper
	expectedVsockCID     uint32

	proxyMu  sync.RWMutex
	proxyURL string

	rateLimiter *sandboxRateLimiter

	tokenMu       sync.RWMutex
	sessionTokens map[string]SessionIdentity

	connMu      sync.Mutex
	activeConns map[net.Conn]struct{}

	concMu     sync.Mutex
	inFlight   map[string]int // sandboxID -> active capability call count
	emittedMu  sync.RWMutex
	emitted    map[string][]EmittedOutput // sandboxID -> outputs
	emittedAll []EmittedOutput

	callsTotal     atomic.Int64
	callsAllowed   atomic.Int64
	callsDenied    atomic.Int64
	busWaitsActive atomic.Int64
}

// New constructs a Broker wired to the provided policy engine, request manager,
// plugin registry, audit log, secret vault, and bus adapter.
func New(cfg Config) *Broker {
	eng := cfg.Engine
	if eng == nil {
		eng = policy.NewEngine(policy.DefaultPolicy(), cfg.Audit)
	}
	vault := cfg.Secrets
	if vault == nil {
		vault = NewSecretVault()
	}
	vault.BindEngine(eng)

	mode := cfg.SocketMode
	if mode == 0 {
		mode = 0o600
	}

	return &Broker{
		pinnedSandboxID:      strings.TrimSpace(cfg.PinnedSandboxID),
		engine:               eng,
		requests:             cfg.Requests,
		plugins:              cfg.Plugins,
		audit:                cfg.Audit,
		secrets:              vault,
		bus:                  cfg.Bus,
		workspaceResolver:    cfg.WorkspaceResolver,
		sessionResolver:      cfg.SessionResolver,
		sessionTokenResolver: cfg.SessionTokenResolver,
		requireSessionToken:  cfg.RequireSessionToken,
		defaultExportDir:     cfg.DefaultExportDir,
		emitLogPath:          cfg.EmitLogPath,
		socketMode:           mode,
		httpTransport:        cfg.HTTPTransport,
		expectedVsockCID:     cfg.ExpectedVsockCID,
		proxyURL:             strings.TrimSpace(cfg.ProxyURL),
		rateLimiter:          newSandboxRateLimiter(),
		sessionTokens:        make(map[string]SessionIdentity),
		activeConns:          make(map[net.Conn]struct{}),
		inFlight:             make(map[string]int),
		emitted:              make(map[string][]EmittedOutput),
	}
}

// RegisterSessionToken binds a cryptographic session token to its canonical
// SessionIdentity in the broker's thread-safe token table.
func (b *Broker) RegisterSessionToken(token string, id SessionIdentity) {
	tok := strings.TrimSpace(token)
	if tok == "" {
		return
	}
	b.tokenMu.Lock()
	if b.sessionTokens == nil {
		b.sessionTokens = make(map[string]SessionIdentity)
	}
	b.sessionTokens[tok] = id
	b.tokenMu.Unlock()
}

// RevokeSessionToken removes a single session token from the broker's token table.
func (b *Broker) RevokeSessionToken(token string) {
	tok := strings.TrimSpace(token)
	if tok == "" {
		return
	}
	b.tokenMu.Lock()
	delete(b.sessionTokens, tok)
	b.tokenMu.Unlock()
}

// RevokeSessionTokensForSession revokes all tokens bound to sessionID.
func (b *Broker) RevokeSessionTokensForSession(sessionID string) {
	sid := strings.TrimSpace(sessionID)
	if sid == "" {
		return
	}
	b.tokenMu.Lock()
	for tok, id := range b.sessionTokens {
		if id.SessionID == sid {
			delete(b.sessionTokens, tok)
		}
	}
	b.tokenMu.Unlock()
}

// RevokeSessionTokensForSandbox revokes all session tokens bound to sandboxID.
func (b *Broker) RevokeSessionTokensForSandbox(sandboxID string) {
	sbID := strings.TrimSpace(sandboxID)
	if sbID == "" {
		return
	}
	b.tokenMu.Lock()
	for tok, id := range b.sessionTokens {
		if id.SandboxID == sbID {
			delete(b.sessionTokens, tok)
		}
	}
	b.tokenMu.Unlock()
}

// ResolveSessionToken validates a cryptographic session token and returns its
// canonical SessionIdentity. Used by the broker and EgressProxy (proxy.sock).
func (b *Broker) ResolveSessionToken(token string) (SessionIdentity, bool) {
	return b.resolveSessionToken(token)
}

func (b *Broker) resolveSessionToken(token string) (SessionIdentity, bool) {
	tok := strings.TrimSpace(token)
	if tok == "" {
		return SessionIdentity{}, false
	}

	var matched SessionIdentity
	found := false
	b.tokenMu.RLock()
	for k, id := range b.sessionTokens {
		if subtle.ConstantTimeCompare([]byte(k), []byte(tok)) == 1 {
			matched = id
			found = true
		}
	}
	b.tokenMu.RUnlock()
	if found {
		return matched, true
	}

	if b.sessionTokenResolver != nil {
		return b.sessionTokenResolver(tok)
	}
	return SessionIdentity{}, false
}

// Engine returns the Broker's active policy Engine.
func (b *Broker) Engine() *policy.Engine { return b.engine }

// Secrets returns the Broker's host-side SecretVault.
func (b *Broker) Secrets() *SecretVault { return b.secrets }

// Requests returns the Broker's request Manager (may be nil).
func (b *Broker) Requests() *requests.Manager { return b.requests }

// Plugins returns the Broker's external PluginRegistry (may be nil).
func (b *Broker) Plugins() *requests.PluginRegistry { return b.plugins }

// SetProxyURL configures an HTTP egress proxy URL (e.g. "http://127.0.0.1:PORT")
// for host-mediated git.fetch/git.push HTTPS connections so SafeDialContext pins
// resolved IPs and eliminates DNS rebinding TOCTOU windows.
func (b *Broker) SetProxyURL(rawURL string) {
	b.proxyMu.Lock()
	b.proxyURL = strings.TrimSpace(rawURL)
	b.proxyMu.Unlock()
}

// ProxyURL returns the configured HTTP egress proxy URL, or "" if unset.
func (b *Broker) ProxyURL() string {
	b.proxyMu.RLock()
	u := b.proxyURL
	b.proxyMu.RUnlock()
	return u
}

// Metrics returns a snapshot of the broker's atomic operational counters.
func (b *Broker) Metrics() BrokerMetrics {
	return BrokerMetrics{
		CallsTotal:     b.callsTotal.Load(),
		CallsAllowed:   b.callsAllowed.Load(),
		CallsDenied:    b.callsDenied.Load(),
		BusWaitsActive: b.busWaitsActive.Load(),
	}
}

// RecordEmittedOutput appends a structured output to the host store (and
// optional JSONL persistence file), enforcing bounded payload size and ring caps.
func (b *Broker) RecordEmittedOutput(out EmittedOutput) {
	cp := out.Clone()
	if len(cp.Data) > maxEmittedPayloadBytes {
		cp.Data = json.RawMessage(`{"error":"emitted payload exceeded 1 MiB limit and was truncated"}`)
	}

	b.emittedMu.Lock()
	sbList := append(b.emitted[cp.SandboxID], cp)
	if len(sbList) > maxEmittedPerSandbox {
		trimmed := make([]EmittedOutput, maxEmittedPerSandbox)
		copy(trimmed, sbList[len(sbList)-maxEmittedPerSandbox:])
		sbList = trimmed
	}
	b.emitted[cp.SandboxID] = sbList

	b.emittedAll = append(b.emittedAll, cp)
	if len(b.emittedAll) > maxEmittedGlobal {
		trimmed := make([]EmittedOutput, maxEmittedGlobal)
		copy(trimmed, b.emittedAll[len(b.emittedAll)-maxEmittedGlobal:])
		b.emittedAll = trimmed
	}
	logPath := b.emitLogPath
	b.emittedMu.Unlock()

	if logPath != "" {
		if err := os.MkdirAll(filepath.Dir(logPath), 0o700); err == nil {
			if f, err := os.OpenFile(logPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600); err == nil {
				if line, err := json.Marshal(cp); err == nil {
					line = append(line, '\n')
					_, _ = f.Write(line)
				}
				_ = f.Close()
			}
		}
	}
}

// ClearSandbox releases in-memory state (emitted outputs, concurrency tracking,
// and rate-limit buckets) held for sbID when a sandbox is destroyed.
func (b *Broker) ClearSandbox(sbID string) {
	if sbID == "" {
		return
	}

	b.emittedMu.Lock()
	delete(b.emitted, sbID)
	if len(b.emittedAll) > 0 {
		kept := make([]EmittedOutput, 0, len(b.emittedAll))
		for _, item := range b.emittedAll {
			if item.SandboxID != sbID {
				kept = append(kept, item)
			}
		}
		b.emittedAll = kept
	}
	b.emittedMu.Unlock()

	b.concMu.Lock()
	delete(b.inFlight, sbID)
	b.concMu.Unlock()

	if b.rateLimiter != nil {
		b.rateLimiter.Delete(sbID)
	}

	b.RevokeSessionTokensForSandbox(sbID)
}

// EmittedOutputs returns deep copies of all emitted outputs recorded for
// sandboxID. If sandboxID is empty, returns all emitted outputs across all sandboxes.
func (b *Broker) EmittedOutputs(sandboxID string) []EmittedOutput {
	b.emittedMu.RLock()
	defer b.emittedMu.RUnlock()

	var src []EmittedOutput
	if sandboxID == "" {
		src = b.emittedAll
	} else {
		src = b.emitted[sandboxID]
	}
	out := make([]EmittedOutput, len(src))
	for i, item := range src {
		out[i] = item.Clone()
	}
	return out
}

// ServeUnix creates a Unix domain socket listener at sockPath (setting socket
// permissions so locked-down sandbox users can connect via bind mount) and
// starts serving framed RPC connections until ctx is cancelled.
func (b *Broker) ServeUnix(ctx context.Context, sockPath string) (net.Listener, error) {
	if strings.TrimSpace(sockPath) == "" {
		return nil, errors.New("unix socket path is empty")
	}
	if err := os.MkdirAll(filepath.Dir(sockPath), 0o700); err != nil {
		return nil, fmt.Errorf("create broker socket dir: %w", err)
	}
	_ = os.Remove(sockPath)

	ln, err := net.Listen("unix", sockPath)
	if err != nil {
		return nil, fmt.Errorf("listen broker unix %q: %w", sockPath, err)
	}
	if err := os.Chmod(sockPath, b.socketMode); err != nil {
		_ = ln.Close()
		_ = os.Remove(sockPath)
		return nil, fmt.Errorf("chmod broker socket %q: %w", sockPath, err)
	}

	go func() {
		b.ServeListener(ctx, ln)
		_ = os.Remove(sockPath)
	}()
	return ln, nil
}

// ServeVsock opens a Linux AF_VSOCK listener on port (for Firecracker / QEMU
// MicroVM guests) and starts serving framed RPC connections until ctx is cancelled.
// If ExpectedVsockCID was configured on the Broker, peer CID verification is enforced.
func (b *Broker) ServeVsock(ctx context.Context, port uint32) (net.Listener, error) {
	return b.ServeVsockForCID(ctx, port, b.expectedVsockCID)
}

// ServeVsockForCID opens a Linux AF_VSOCK listener on port enforcing that every
// accepted connection originates from expectedPeerCID (when non-zero).
func (b *Broker) ServeVsockForCID(ctx context.Context, port, expectedPeerCID uint32) (net.Listener, error) {
	if port == 0 {
		port = protocol.DefaultVsockPt
	}
	ln, err := protocol.ListenVsockForCID(protocol.VsockCIDAny, port, expectedPeerCID)
	if err != nil {
		return nil, fmt.Errorf("listen broker vsock port %d: %w", port, err)
	}
	go b.ServeListener(ctx, ln)
	return ln, nil
}

// ServeListener accepts concurrent framed RPC connections on ln until ctx is
// cancelled or ln is closed, capping concurrent connections and closing all
// active connections when ctx cancels.
func (b *Broker) ServeListener(ctx context.Context, ln net.Listener) {
	done := make(chan struct{})
	defer func() {
		close(done)
		b.closeAllConns()
	}()

	go func() {
		select {
		case <-ctx.Done():
			_ = ln.Close()
			b.closeAllConns()
		case <-done:
		}
	}()

	for {
		conn, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return
			}
			// Transient error; brief backoff to avoid tight spin.
			select {
			case <-ctx.Done():
				return
			case <-time.After(10 * time.Millisecond):
				continue
			}
		}
		if b.expectedVsockCID != 0 && b.expectedVsockCID != protocol.VsockCIDAny {
			if vsockAddr, ok := conn.RemoteAddr().(*protocol.VsockAddr); ok && vsockAddr != nil && vsockAddr.CID != b.expectedVsockCID {
				b.recordAudit(policy.AuditEvent{
					SandboxID: b.pinnedSandboxID,
					Action:    "vsock.peer_auth",
					Target:    vsockAddr.String(),
					Decision:  policy.AuditDecisionDeny,
					Reason:    fmt.Sprintf("peer vsock CID %d does not match expected sandbox CID %d", vsockAddr.CID, b.expectedVsockCID),
				})
				_ = conn.Close()
				continue
			}
		}
		if !b.registerConn(ctx, conn) {
			_ = conn.Close()
			continue
		}
		go func(c net.Conn) {
			defer b.unregisterConn(c)
			b.handleConn(ctx, c)
		}(conn)
	}
}

func (b *Broker) registerConn(ctx context.Context, conn net.Conn) bool {
	if ctx.Err() != nil {
		return false
	}
	b.connMu.Lock()
	defer b.connMu.Unlock()
	if b.activeConns == nil {
		b.activeConns = make(map[net.Conn]struct{})
	}
	if len(b.activeConns) >= maxBrokerConns {
		return false
	}
	b.activeConns[conn] = struct{}{}
	return true
}

func (b *Broker) unregisterConn(conn net.Conn) {
	b.connMu.Lock()
	delete(b.activeConns, conn)
	b.connMu.Unlock()
}

func (b *Broker) closeAllConns() {
	b.connMu.Lock()
	conns := make([]net.Conn, 0, len(b.activeConns))
	for c := range b.activeConns {
		conns = append(conns, c)
	}
	b.activeConns = make(map[net.Conn]struct{})
	b.connMu.Unlock()

	for _, c := range conns {
		_ = c.Close()
	}
}

func (b *Broker) ActiveConnCount() int {
	b.connMu.Lock()
	defer b.connMu.Unlock()
	return len(b.activeConns)
}

func (b *Broker) handleConn(ctx context.Context, conn net.Conn) {
	defer conn.Close()

	for {
		if ctx.Err() != nil {
			return
		}
		_ = conn.SetReadDeadline(time.Now().Add(brokerReadTimeout))
		var env protocol.Envelope
		if err := protocol.ReadFrame(conn, &env); err != nil {
			if errors.Is(err, io.EOF) || errors.Is(err, net.ErrClosed) {
				return
			}
			var netErr net.Error
			if errors.As(err, &netErr) && netErr.Timeout() {
				return
			}
			_ = conn.SetWriteDeadline(time.Now().Add(brokerWriteTimeout))
			resp := errorResponse("", protocol.ErrCodeInvalidArgs, fmt.Sprintf("invalid request frame: %v", err), 0)
			_ = protocol.WriteFrame(conn, &resp)
			return
		}
		_ = conn.SetReadDeadline(time.Time{})

		resp := b.HandleEnvelope(ctx, env)
		_ = conn.SetWriteDeadline(time.Now().Add(brokerWriteTimeout))
		if err := protocol.WriteFrame(conn, &resp); err != nil {
			return
		}
	}
}

// HandleEnvelope routes a single protocol.Envelope through policy enforcement,
// built-in capabilities, external plugins, request management, and internal bus.
func (b *Broker) HandleEnvelope(ctx context.Context, env protocol.Envelope) protocol.Response {
	start := time.Now()
	elapsed := func() int64 { return time.Since(start).Milliseconds() }

	// Extract and immediately clear SessionToken so it NEVER leaks into audit
	// logs, downstream handlers, or external plugins.
	rawToken := strings.TrimSpace(env.SessionToken)
	env.SessionToken = ""

	// Enforce server-side sandbox identity pinning BEFORE any resolver, rate
	// limit, concurrency cap, handler, or audit log executes.
	if b.pinnedSandboxID != "" {
		env.SandboxID = b.pinnedSandboxID
	}

	agentName := strings.TrimSpace(env.AgentName)
	role := ""
	tokenAuthenticated := false

	if rawToken != "" || b.requireSessionToken {
		id, ok := b.resolveSessionToken(rawToken)
		if !ok || id.SandboxID != env.SandboxID {
			reason := "invalid or missing session token"
			if rawToken == "" {
				reason = "missing session token"
			} else if ok && id.SandboxID != env.SandboxID {
				reason = "session token sandbox mismatch"
			}
			b.recordAudit(policy.AuditEvent{
				SandboxID: env.SandboxID,
				SessionID: env.SessionID,
				Actor:     agentName,
				Action:    "session.auth",
				Target:    string(env.Type),
				Decision:  policy.AuditDecisionDeny,
				Reason:    reason,
			})
			return errorResponse(env.ID, protocol.ErrCodePolicyDenied, "invalid or missing session token", elapsed())
		}
		// Cryptographically authenticated session: unconditionally overwrite
		// untrusted client-supplied session_id, agent_name, and role.
		env.SessionID = id.SessionID
		env.AgentName = id.AgentName
		agentName = strings.TrimSpace(id.AgentName)
		role = strings.TrimSpace(id.Role)
		tokenAuthenticated = true
	}

	if !tokenAuthenticated && b.sessionResolver != nil {
		resolvedName, resolvedRole := b.sessionResolver(env.SandboxID, env.SessionID)
		if resolvedName != "" {
			agentName = resolvedName
		}
		role = strings.TrimSpace(resolvedRole)
	}

	switch env.Type {
	case protocol.MsgPing:
		return okResponse(env.ID, map[string]any{
			"pong":           true,
			"policy_version": b.engine.Version(),
		}, elapsed())

	case protocol.MsgPolicySummary:
		return okResponse(env.ID, b.engine.Summary(env.SessionID, role), elapsed())

	case protocol.MsgSessionInfo:
		return okResponse(env.ID, map[string]any{
			"sandbox_id":     env.SandboxID,
			"session_id":     env.SessionID,
			"agent_name":     agentName,
			"role":           role,
			"policy_version": b.engine.Version(),
		}, elapsed())

	case protocol.MsgCapabilityList:
		caps := b.listCapabilitiesForSession(env.SessionID, role)
		return okResponse(env.ID, protocol.CapabilityListResponse{Capabilities: caps}, elapsed())

	case protocol.MsgCapabilityCall:
		return b.handleCapabilityCall(ctx, env, agentName, role, start)

	case protocol.MsgRequestSubmit:
		return b.handleRequestSubmit(ctx, env, agentName, start)

	case protocol.MsgRequestStatus:
		return b.handleRequestStatus(env, start)

	case protocol.MsgBusPublish:
		return b.handleBusPublish(env, agentName, role, start)

	case protocol.MsgBusPoll:
		return b.handleBusPoll(env, start)

	case protocol.MsgBusWait:
		return b.handleBusWait(ctx, env, start)

	case protocol.MsgBusList:
		return b.handleBusList(env, start)

	default:
		return errorResponse(env.ID, protocol.ErrCodeInvalidArgs, fmt.Sprintf("unknown message type %q", env.Type), elapsed())
	}
}

func (b *Broker) handleCapabilityCall(ctx context.Context, env protocol.Envelope, agentName, role string, start time.Time) (resp protocol.Response) {
	b.callsTotal.Add(1)
	defer func() {
		if resp.OK {
			b.callsAllowed.Add(1)
		} else if resp.ErrorCode == protocol.ErrCodePolicyDenied ||
			resp.ErrorCode == protocol.ErrCodeApprovalRequired ||
			resp.ErrorCode == protocol.ErrCodeRateLimited {
			b.callsDenied.Add(1)
		}
	}()

	elapsed := func() int64 { return time.Since(start).Milliseconds() }

	var req protocol.CapabilityCallPayload
	if err := json.Unmarshal(env.Payload, &req); err != nil {
		return errorResponse(env.ID, protocol.ErrCodeInvalidArgs, fmt.Sprintf("invalid capability.call payload: %v", err), elapsed())
	}
	capName := strings.TrimSpace(req.Capability)
	if capName == "" {
		return errorResponse(env.ID, protocol.ErrCodeInvalidArgs, "capability name is required", elapsed())
	}

	// Enforce capability policy BEFORE invoking any built-in or external plugin.
	// Reject any plugin capability whose stripped name falls in a reserved built-in
	// namespace (defense-in-depth). For valid plugin tools, evaluate BOTH the
	// canonical "plugin.<name>" capability and the unprefixed alias so calling an
	// unprefixed alias can NEVER bypass deny: ["plugin.*"] or require_approval: ["plugin.*"].
	var capDec policy.Decision
	if !isBuiltinCapability(capName) {
		lower := strings.ToLower(capName)
		if strings.HasPrefix(lower, "plugin.") && requests.IsReservedPluginToolNamespace(lower) {
			b.recordAudit(policy.AuditEvent{
				SandboxID: env.SandboxID,
				SessionID: env.SessionID,
				Actor:     role,
				Action:    "capability.check",
				Target:    lower,
				Decision:  policy.AuditDecisionDeny,
				Reason:    fmt.Sprintf("plugin capability %q uses reserved built-in namespace", capName),
			})
			return errorResponse(env.ID, protocol.ErrCodePolicyDenied, fmt.Sprintf("plugin capability %q uses reserved built-in namespace", capName), elapsed())
		}
		if b.plugins != nil {
			if _, toolDef, found := b.plugins.LookupTool(capName); found {
				unprefixed := strings.TrimPrefix(lower, "plugin.")
				if unprefixed == "" || requests.IsReservedPluginToolNamespace(lower) || (toolDef != nil && requests.IsReservedPluginToolNamespace(toolDef.Name)) {
					b.recordAudit(policy.AuditEvent{
						SandboxID: env.SandboxID,
						SessionID: env.SessionID,
						Actor:     role,
						Action:    "capability.check",
						Target:    lower,
						Decision:  policy.AuditDecisionDeny,
						Reason:    fmt.Sprintf("plugin tool %q uses reserved built-in namespace", capName),
					})
					return errorResponse(env.ID, protocol.ErrCodePolicyDenied, fmt.Sprintf("plugin tool %q uses reserved built-in namespace", capName), elapsed())
				}
				canonical := "plugin." + unprefixed
				canonDec := b.engine.CheckCapability(env.SandboxID, env.SessionID, role, canonical)
				if unprefixed != "" && unprefixed != canonical {
					aliasDec := b.engine.CheckCapability(env.SandboxID, env.SessionID, role, unprefixed)
					capDec = combinePluginCapabilityDecisions(canonDec, aliasDec)
				} else {
					capDec = canonDec
				}
			} else {
				capDec = b.engine.CheckCapability(env.SandboxID, env.SessionID, role, capName)
			}
		} else {
			capDec = b.engine.CheckCapability(env.SandboxID, env.SessionID, role, capName)
		}
	} else {
		capDec = b.engine.CheckCapability(env.SandboxID, env.SessionID, role, capName)
	}
	if !capDec.Allowed {
		code := protocol.ErrCodePolicyDenied
		if capDec.RequireApproval {
			code = protocol.ErrCodeApprovalRequired
		}
		return errorResponse(env.ID, code, capDec.Reason, elapsed())
	}

	// Enforce per-sandbox max concurrent capability calls if configured.
	if !b.acquireConcurrency(env.SandboxID) {
		return errorResponse(env.ID, protocol.ErrCodeRateLimited, "maximum concurrent capability calls exceeded", elapsed())
	}
	defer b.releaseConcurrency(env.SandboxID)

	timeout := defaultCallTimeout
	if req.TimeoutMs > 0 {
		timeout = time.Duration(req.TimeoutMs) * time.Millisecond
		if timeout > maxCallTimeout {
			timeout = maxCallTimeout
		}
	}
	callCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	// 1. Built-in host-mediated capabilities.
	if res, handled, err := b.dispatchBuiltin(callCtx, env, agentName, role, capName, capDec, req.Args); handled {
		if err != nil {
			var ce *capError
			if errors.As(err, &ce) {
				return errorResponse(env.ID, ce.code, ce.msg, elapsed())
			}
			return errorResponse(env.ID, protocol.ErrCodeInternal, err.Error(), elapsed())
		}
		return okResponse(env.ID, res, elapsed())
	}

	// 2. Dynamically registered external-repo plugin tools.
	if b.plugins != nil {
		if manifest, _, found := b.plugins.LookupTool(capName); found {
			invokeReq := requests.PluginInvokeRequest{
				Tool:      capName,
				SandboxID: env.SandboxID,
				SessionID: env.SessionID,
				AgentName: agentName,
				Args:      req.Args,
				Metadata: map[string]string{
					"role": role,
				},
			}
			plugResp, err := b.plugins.InvokeTool(callCtx, capName, invokeReq)
			if err != nil {
				errMsg := err.Error()
				if b.secrets != nil {
					errMsg = b.secrets.RedactString(errMsg)
				}
				b.recordAudit(policy.AuditEvent{
					SandboxID: env.SandboxID,
					SessionID: env.SessionID,
					Actor:     role,
					Action:    "plugin.invoke",
					Target:    capName,
					Decision:  policy.AuditDecisionDeny,
					Reason:    errMsg,
					Metadata:  map[string]string{"plugin_id": manifest.ID},
				})
				if errors.Is(err, context.DeadlineExceeded) {
					return errorResponse(env.ID, protocol.ErrCodeTimeout, errMsg, elapsed())
				}
				return errorResponse(env.ID, protocol.ErrCodeInternal, errMsg, elapsed())
			}
			if !plugResp.OK {
				errMsg := plugResp.Error
				if errMsg == "" {
					errMsg = "plugin returned error"
				}
				if b.secrets != nil {
					errMsg = b.secrets.RedactString(errMsg)
				}
				return errorResponse(env.ID, protocol.ErrCodeInternal, errMsg, elapsed())
			}

			resultRaw := plugResp.Result
			if len(resultRaw) == 0 {
				resultRaw = json.RawMessage(`{}`)
			}
			if b.secrets != nil {
				resultRaw = b.secrets.Redact(resultRaw)
			}
			b.recordAudit(policy.AuditEvent{
				SandboxID: env.SandboxID,
				SessionID: env.SessionID,
				Actor:     role,
				Action:    "plugin.invoke",
				Target:    capName,
				Decision:  policy.AuditDecisionAllow,
				Metadata:  map[string]string{"plugin_id": manifest.ID},
			})
			return protocol.Response{
				ID:       env.ID,
				OK:       true,
				Payload:  resultRaw,
				Duration: elapsed(),
			}
		}
	}

	return errorResponse(env.ID, protocol.ErrCodeUnknownCap, fmt.Sprintf("unknown capability %q", capName), elapsed())
}

func (b *Broker) handleRequestSubmit(ctx context.Context, env protocol.Envelope, agentName string, start time.Time) protocol.Response {
	elapsed := func() int64 { return time.Since(start).Milliseconds() }
	if b.requests == nil {
		return errorResponse(env.ID, protocol.ErrCodeInternal, "request manager is not configured on broker", elapsed())
	}
	var payload protocol.AgentRequestPayload
	if err := json.Unmarshal(env.Payload, &payload); err != nil {
		return errorResponse(env.ID, protocol.ErrCodeInvalidArgs, fmt.Sprintf("invalid request.submit payload: %v", err), elapsed())
	}
	timeout := defaultCallTimeout
	if payload.WaitTimeoutMs > 0 {
		timeout = time.Duration(payload.WaitTimeoutMs) * time.Millisecond
		if timeout > maxCallTimeout {
			timeout = maxCallTimeout
		}
	}
	callCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	ar, err := b.requests.Submit(callCtx, env.SandboxID, env.SessionID, agentName, payload)
	if err != nil {
		if errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled) {
			if ar != nil {
				return okResponse(env.ID, ar.ToResult(), elapsed())
			}
			return errorResponse(env.ID, protocol.ErrCodeTimeout, err.Error(), elapsed())
		}
		return errorResponse(env.ID, protocol.ErrCodeInvalidArgs, err.Error(), elapsed())
	}
	return okResponse(env.ID, ar.ToResult(), elapsed())
}

func (b *Broker) handleRequestStatus(env protocol.Envelope, start time.Time) protocol.Response {
	elapsed := func() int64 { return time.Since(start).Milliseconds() }
	if b.requests == nil {
		return errorResponse(env.ID, protocol.ErrCodeInternal, "request manager is not configured on broker", elapsed())
	}
	var payload protocol.AgentRequestStatusPayload
	if err := json.Unmarshal(env.Payload, &payload); err != nil {
		return errorResponse(env.ID, protocol.ErrCodeInvalidArgs, fmt.Sprintf("invalid request.status payload: %v", err), elapsed())
	}
	reqID := strings.TrimSpace(payload.RequestID)
	if reqID == "" {
		return errorResponse(env.ID, protocol.ErrCodeInvalidArgs, "request_id is required", elapsed())
	}
	ar, ok := b.requests.Get(reqID)
	if !ok {
		return errorResponse(env.ID, protocol.ErrCodeInvalidArgs, fmt.Sprintf("request %q not found", reqID), elapsed())
	}
	if ar.SandboxID != env.SandboxID {
		return errorResponse(env.ID, protocol.ErrCodePolicyDenied, "request belongs to a different sandbox", elapsed())
	}
	return okResponse(env.ID, ar.ToResult(), elapsed())
}

func (b *Broker) handleBusPublish(env protocol.Envelope, agentName, role string, start time.Time) protocol.Response {
	elapsed := func() int64 { return time.Since(start).Milliseconds() }
	if b.bus == nil {
		return errorResponse(env.ID, protocol.ErrCodeInternal, "sandbox bus is not configured on broker", elapsed())
	}
	var payload protocol.BusPublishPayload
	if err := json.Unmarshal(env.Payload, &payload); err != nil {
		return errorResponse(env.ID, protocol.ErrCodeInvalidArgs, fmt.Sprintf("invalid bus.publish payload: %v", err), elapsed())
	}
	if strings.TrimSpace(payload.Channel) == "" {
		payload.Channel = "general"
	}
	if strings.TrimSpace(payload.Kind) == "" {
		payload.Kind = "chat"
	}
	from := agentName
	if from == "" {
		from = env.SessionID
	}
	if from == "" {
		from = role
	}
	msg := b.bus.Publish(env.SandboxID, payload.Channel, from, payload.Kind, payload.Body, payload.Data)
	return okResponse(env.ID, msg, elapsed())
}

func (b *Broker) handleBusPoll(env protocol.Envelope, start time.Time) protocol.Response {
	elapsed := func() int64 { return time.Since(start).Milliseconds() }
	if b.bus == nil {
		return errorResponse(env.ID, protocol.ErrCodeInternal, "sandbox bus is not configured on broker", elapsed())
	}
	var payload protocol.BusPollPayload
	if len(env.Payload) > 0 {
		if err := json.Unmarshal(env.Payload, &payload); err != nil {
			return errorResponse(env.ID, protocol.ErrCodeInvalidArgs, fmt.Sprintf("invalid bus.poll payload: %v", err), elapsed())
		}
	}
	msgs, lastID := b.bus.Poll(env.SandboxID, payload.Channel, payload.AfterID, payload.Limit)
	if msgs == nil {
		msgs = []protocol.BusMessage{}
	}
	return okResponse(env.ID, protocol.BusPollResponse{
		Messages: msgs,
		LastID:   lastID,
	}, elapsed())
}

func (b *Broker) handleBusWait(ctx context.Context, env protocol.Envelope, start time.Time) protocol.Response {
	elapsed := func() int64 { return time.Since(start).Milliseconds() }
	if b.bus == nil {
		return errorResponse(env.ID, protocol.ErrCodeInternal, "sandbox bus is not configured on broker", elapsed())
	}

	var req protocol.BusWaitPayload
	if len(env.Payload) > 0 {
		if err := json.Unmarshal(env.Payload, &req); err != nil {
			return errorResponse(env.ID, protocol.ErrCodeInvalidArgs, fmt.Sprintf("invalid bus.wait payload: %v", err), elapsed())
		}
	}

	timeout := defaultBusWaitTimeout
	if req.TimeoutMs > 0 {
		timeout = time.Duration(req.TimeoutMs) * time.Millisecond
		if timeout > maxBusWaitTimeout {
			timeout = maxBusWaitTimeout
		}
	}

	// Enforce per-broker concurrent bus waiter cap atomically.
	for {
		cur := b.busWaitsActive.Load()
		if cur >= maxConcurrentBusWaits {
			return errorResponse(env.ID, protocol.ErrCodeRateLimited, "maximum concurrent bus waiters exceeded", elapsed())
		}
		if b.busWaitsActive.CompareAndSwap(cur, cur+1) {
			break
		}
	}
	defer b.busWaitsActive.Add(-1)

	channel := strings.TrimSpace(req.Channel)

	// Fast path: if messages with ID > req.AfterID already exist, return immediately.
	if msgs, lastID := b.bus.Poll(env.SandboxID, channel, req.AfterID, req.Limit); len(msgs) > 0 {
		return okResponse(env.ID, protocol.BusPollResponse{
			Messages: msgs,
			LastID:   lastID,
		}, elapsed())
	}

	// Event-driven path when the bus backend supports subscriptions.
	if sb, ok := b.bus.(SubscribableBus); ok {
		subCh, unsub := sb.Subscribe(env.SandboxID, channel)
		defer unsub()

		// Re-poll AFTER subscribing to eliminate any missed-message race.
		if msgs, lastID := b.bus.Poll(env.SandboxID, channel, req.AfterID, req.Limit); len(msgs) > 0 {
			return okResponse(env.ID, protocol.BusPollResponse{
				Messages: msgs,
				LastID:   lastID,
			}, elapsed())
		}

		timer := time.NewTimer(timeout)
		defer timer.Stop()

		for {
			select {
			case msg, open := <-subCh:
				if !open {
					return okResponse(env.ID, protocol.BusPollResponse{
						Messages: []protocol.BusMessage{},
						LastID:   req.AfterID,
					}, elapsed())
				}
				if msg.ID <= req.AfterID {
					continue
				}
				if channel != "" && msg.Channel != channel {
					continue
				}
				if msgs, lastID := b.bus.Poll(env.SandboxID, channel, req.AfterID, req.Limit); len(msgs) > 0 {
					return okResponse(env.ID, protocol.BusPollResponse{
						Messages: msgs,
						LastID:   lastID,
					}, elapsed())
				}
				return okResponse(env.ID, protocol.BusPollResponse{
					Messages: []protocol.BusMessage{msg},
					LastID:   msg.ID,
				}, elapsed())

			case <-timer.C:
				return okResponse(env.ID, protocol.BusPollResponse{
					Messages: []protocol.BusMessage{},
					LastID:   req.AfterID,
				}, elapsed())

			case <-ctx.Done():
				return errorResponse(env.ID, protocol.ErrCodeTimeout, ctx.Err().Error(), elapsed())
			}
		}
	}

	// Fallback path for BusAdapter backends that do not implement SubscribableBus.
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	ticker := time.NewTicker(50 * time.Millisecond)
	defer ticker.Stop()

	for {
		select {
		case <-ticker.C:
			if msgs, lastID := b.bus.Poll(env.SandboxID, channel, req.AfterID, req.Limit); len(msgs) > 0 {
				return okResponse(env.ID, protocol.BusPollResponse{
					Messages: msgs,
					LastID:   lastID,
				}, elapsed())
			}
		case <-timer.C:
			return okResponse(env.ID, protocol.BusPollResponse{
				Messages: []protocol.BusMessage{},
				LastID:   req.AfterID,
			}, elapsed())
		case <-ctx.Done():
			return errorResponse(env.ID, protocol.ErrCodeTimeout, ctx.Err().Error(), elapsed())
		}
	}
}

func (b *Broker) handleBusList(env protocol.Envelope, start time.Time) protocol.Response {
	elapsed := func() int64 { return time.Since(start).Milliseconds() }
	if b.bus == nil {
		return errorResponse(env.ID, protocol.ErrCodeInternal, "sandbox bus is not configured on broker", elapsed())
	}
	chans := b.bus.Channels(env.SandboxID)
	if chans == nil {
		chans = []string{}
	}
	return okResponse(env.ID, map[string]any{"channels": chans}, elapsed())
}

// listCapabilitiesForSession enumerates built-in + plugin capabilities and
// annotates each with whether it is currently allowed for (sessionID, role),
// mirroring handleCapabilityCall's canonical+alias evaluation for plugin tools
// without polluting the security audit log.
func (b *Broker) listCapabilitiesForSession(sessionID, role string) []protocol.CapabilityDescriptor {
	builtins := builtinCapabilityDescriptors()
	descs := make([]protocol.CapabilityDescriptor, 0, len(builtins))
	descs = append(descs, builtins...)
	builtinCount := len(descs)
	if b.plugins != nil {
		descs = append(descs, b.plugins.ListTools()...)
	}

	pol := b.engine.Snapshot()
	grants := b.engine.ListGrants()
	now := time.Now().UTC()

	for i := range descs {
		if i < builtinCount || isBuiltinCapability(descs[i].Name) {
			descs[i].Allowed = evalCapabilityDecisionReadOnly(pol, grants, now, sessionID, role, descs[i].Name).Allowed
			continue
		}
		lower := strings.ToLower(strings.TrimSpace(descs[i].Name))
		unprefixed := strings.TrimPrefix(lower, "plugin.")
		if unprefixed == "" || requests.IsReservedPluginToolNamespace(lower) {
			descs[i].Allowed = false
			continue
		}
		canonical := "plugin." + unprefixed
		canonDec := evalCapabilityDecisionReadOnly(pol, grants, now, sessionID, role, canonical)
		if unprefixed != "" && unprefixed != canonical {
			aliasDec := evalCapabilityDecisionReadOnly(pol, grants, now, sessionID, role, unprefixed)
			descs[i].Allowed = combinePluginCapabilityDecisions(canonDec, aliasDec).Allowed
		} else {
			descs[i].Allowed = canonDec.Allowed
		}
	}
	return descs
}

// evalCapabilityReadOnly mirrors policy.Engine.CheckCapability precedence
// without writing synthetic check events to the audit log.
func evalCapabilityReadOnly(pol policy.Policy, grants []policy.TempGrant, now time.Time, sessionID, role, capability string) bool {
	return evalCapabilityDecisionReadOnly(pol, grants, now, sessionID, role, capability).Allowed
}

func evalCapabilityDecisionReadOnly(pol policy.Policy, grants []policy.TempGrant, now time.Time, sessionID, role, capability string) policy.Decision {
	norm := strings.ToLower(strings.TrimSpace(capability))
	if norm == "" {
		return policy.Decision{Allowed: false, Reason: "empty capability name"}
	}

	for _, pat := range pol.Capabilities.Deny {
		if policy.MatchCapability(pat, norm) {
			return policy.Decision{
				Allowed:     false,
				Reason:      fmt.Sprintf("capability %q is denied by policy", norm),
				MatchedRule: "capabilities.deny:" + pat,
			}
		}
	}

	keys := make([]string, 0, 2)
	if sessionID != "" {
		keys = append(keys, sessionID)
	}
	if role != "" && role != sessionID {
		keys = append(keys, role)
	}

	for _, k := range keys {
		if ov := pol.SessionOverrides[k]; ov != nil {
			for _, pat := range ov.DenyCapabilities {
				if policy.MatchCapability(pat, norm) {
					return policy.Decision{
						Allowed:     false,
						Reason:      fmt.Sprintf("capability %q is denied by session override %q", norm, k),
						MatchedRule: fmt.Sprintf("session_overrides.%s.deny_capabilities:%s", k, pat),
					}
				}
			}
		}
	}

	for _, g := range grants {
		if g.Kind != policy.GrantKindCapability || g.IsExpired(now) || policy.ValidateGrant(g) != nil {
			continue
		}
		applies := g.Scope == "" || g.Scope == policy.GrantScopeSandbox || (g.Scope == policy.GrantScopeSession && sessionID != "" && g.SessionID == sessionID)
		if applies && policy.MatchCapability(g.Target, norm) {
			return policy.Decision{
				Allowed:     true,
				Reason:      fmt.Sprintf("allowed by live temporary grant %s", g.ID),
				MatchedRule: "temp_grant:" + g.ID,
			}
		}
	}

	for _, pat := range pol.Capabilities.RequireApproval {
		if policy.MatchCapability(pat, norm) {
			return policy.Decision{
				Allowed:         false,
				Reason:          fmt.Sprintf("capability %q requires operator approval", norm),
				MatchedRule:     "capabilities.require_approval:" + pat,
				RequireApproval: true,
			}
		}
	}

	for _, k := range keys {
		if ov := pol.SessionOverrides[k]; ov != nil {
			for _, pat := range ov.AllowCapabilities {
				if policy.MatchCapability(pat, norm) {
					return policy.Decision{
						Allowed:     true,
						Reason:      fmt.Sprintf("allowed by session override %q", k),
						MatchedRule: fmt.Sprintf("session_overrides.%s.allow_capabilities:%s", k, pat),
					}
				}
			}
		}
	}

	for _, pat := range pol.Capabilities.Allow {
		if policy.MatchCapability(pat, norm) {
			return policy.Decision{
				Allowed:     true,
				Reason:      fmt.Sprintf("allowed by capability rule %q", pat),
				MatchedRule: "capabilities.allow:" + pat,
			}
		}
	}

	if pol.DefaultAction == "allow" {
		return policy.Decision{
			Allowed:     true,
			Reason:      "allowed by policy default_action",
			MatchedRule: "default_action",
		}
	}

	return policy.Decision{
		Allowed:     false,
		Reason:      fmt.Sprintf("capability %q is not in allowlist (default deny)", norm),
		MatchedRule: "default_deny",
	}
}

func (b *Broker) allowRate(sandboxID string) bool {
	if b.rateLimiter == nil {
		return true
	}
	limit := b.engine.Snapshot().Network.RateLimitPerMin
	return b.rateLimiter.Allow(sandboxID, limit)
}

func (b *Broker) acquireConcurrency(sandboxID string) bool {
	maxConc := b.engine.Snapshot().Capabilities.MaxConcurrent
	if maxConc <= 0 {
		return true
	}
	b.concMu.Lock()
	defer b.concMu.Unlock()
	if b.inFlight[sandboxID] >= maxConc {
		return false
	}
	b.inFlight[sandboxID]++
	return true
}

func (b *Broker) releaseConcurrency(sandboxID string) {
	b.concMu.Lock()
	if b.inFlight[sandboxID] > 0 {
		b.inFlight[sandboxID]--
		if b.inFlight[sandboxID] == 0 {
			delete(b.inFlight, sandboxID)
		}
	}
	b.concMu.Unlock()
}

func (b *Broker) baseHTTPTransport() http.RoundTripper {
	if b.httpTransport != nil {
		return b.httpTransport
	}
	return &http.Transport{
		Proxy:                 nil,
		DialContext:           SafeDialContext,
		MaxIdleConns:          32,
		IdleConnTimeout:       30 * time.Second,
		TLSHandshakeTimeout:   10 * time.Second,
		ExpectContinueTimeout: 1 * time.Second,
	}
}

func (b *Broker) recordAudit(ev policy.AuditEvent) {
	if b.audit != nil {
		b.audit.Record(ev)
	}
}

func isBuiltinCapability(capName string) bool {
	switch strings.ToLower(strings.TrimSpace(capName)) {
	case "web.fetch",
		"git.status",
		"git.diff",
		"git.patch",
		"git.fetch",
		"git.push",
		"export.artifact",
		"emit.response":
		return true
	default:
		return false
	}
}

func isExplicitCapabilityDeny(dec policy.Decision) bool {
	return !dec.Allowed && !dec.RequireApproval && dec.MatchedRule != "default_deny"
}

func combinePluginCapabilityDecisions(canonDec, aliasDec policy.Decision) policy.Decision {
	// Any explicit deny on either canonical ("plugin.<name>") or unprefixed alias always wins.
	if isExplicitCapabilityDeny(canonDec) {
		return canonDec
	}
	if isExplicitCapabilityDeny(aliasDec) {
		return aliasDec
	}
	// Any require_approval gate on either form cannot be bypassed via the other alias.
	if !canonDec.Allowed && canonDec.RequireApproval {
		return canonDec
	}
	if !aliasDec.Allowed && aliasDec.RequireApproval {
		return aliasDec
	}
	if canonDec.Allowed {
		return canonDec
	}
	if aliasDec.Allowed {
		return aliasDec
	}
	return canonDec
}

func okResponse(id string, payload any, durationMs int64) protocol.Response {
	raw, err := json.Marshal(payload)
	if err != nil {
		return errorResponse(id, protocol.ErrCodeInternal, fmt.Sprintf("marshal response: %v", err), durationMs)
	}
	return protocol.Response{
		ID:       id,
		OK:       true,
		Payload:  raw,
		Duration: durationMs,
	}
}

func errorResponse(id, code, msg string, durationMs int64) protocol.Response {
	return protocol.Response{
		ID:        id,
		OK:        false,
		Error:     msg,
		ErrorCode: code,
		Duration:  durationMs,
	}
}

// sandboxRateLimiter implements a thread-safe per-sandbox 1-minute sliding window
// with periodic stale-key pruning and slice compaction.
type sandboxRateLimiter struct {
	mu      sync.Mutex
	windows map[string][]time.Time
	ops     uint64
}

func newSandboxRateLimiter() *sandboxRateLimiter {
	return &sandboxRateLimiter{
		windows: make(map[string][]time.Time),
	}
}

func (rl *sandboxRateLimiter) Delete(sandboxID string) {
	rl.mu.Lock()
	delete(rl.windows, sandboxID)
	rl.mu.Unlock()
}

func (rl *sandboxRateLimiter) Allow(sandboxID string, limitPerMin int) bool {
	if limitPerMin <= 0 {
		return true
	}
	now := time.Now()
	cutoff := now.Add(-time.Minute)

	rl.mu.Lock()
	defer rl.mu.Unlock()

	rl.ops++
	if rl.ops%64 == 0 {
		for k, entries := range rl.windows {
			if k == sandboxID {
				continue
			}
			active := false
			for _, t := range entries {
				if t.After(cutoff) {
					active = true
					break
				}
			}
			if !active {
				delete(rl.windows, k)
			}
		}
	}

	ts := rl.windows[sandboxID]
	kept := make([]time.Time, 0, min(len(ts)+1, limitPerMin))
	for _, t := range ts {
		if t.After(cutoff) {
			kept = append(kept, t)
		}
	}
	if len(kept) >= limitPerMin {
		rl.windows[sandboxID] = kept
		return false
	}
	kept = append(kept, now)
	rl.windows[sandboxID] = kept
	return true
}
