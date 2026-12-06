package requests

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/lock-ai/lock-ai/pkg/policy"
	"github.com/lock-ai/lock-ai/pkg/protocol"
)

const (
	// MaxStoredRequests caps total retained requests in memory to prevent OOM DoS
	// from agents spamming request submissions.
	MaxStoredRequests = 1000

	// DefaultWaitTimeout is used when WaitForDecision is called with timeout <= 0.
	DefaultWaitTimeout = 60 * time.Second

	// MaxWaitTimeout caps the maximum blocking duration of WaitForDecision.
	MaxWaitTimeout = 5 * time.Minute
)

var (
	// ErrRequestNotFound indicates no request exists with the specified ID.
	ErrRequestNotFound = errors.New("agent request not found")
	// ErrRequestAlreadyDecided indicates an attempt to decide a non-pending request.
	ErrRequestAlreadyDecided = errors.New("agent request is already in a terminal state")
	// ErrTooManyPendingRequests indicates the request queue is full of pending requests.
	ErrTooManyPendingRequests = errors.New("too many pending agent requests")
)

// Manager coordinates the lifecycle of agent permission, feature, and tool
// requests, integrating live policy grants, blocking wait channels, external
// plugin dispatch, and real-time UI/CLI subscriptions.
type Manager struct {
	mu       sync.RWMutex
	requests map[string]*AgentRequest
	order    []string
	waiters  map[string][]chan AgentRequest
	subs     map[uint64]chan AgentRequest
	nextSub  uint64

	engine  *policy.Engine
	plugins *PluginRegistry
	audit   *policy.AuditLog
	now     func() time.Time
}

// NewManager creates a request Manager wired to the policy Engine, PluginRegistry,
// and AuditLog (any of which may be nil for minimal/standalone usage).
func NewManager(engine *policy.Engine, plugins *PluginRegistry, audit *policy.AuditLog) *Manager {
	return &Manager{
		requests: make(map[string]*AgentRequest),
		order:    make([]string, 0),
		waiters:  make(map[string][]chan AgentRequest),
		subs:     make(map[uint64]chan AgentRequest),
		engine:   engine,
		plugins:  plugins,
		audit:    audit,
		now:      time.Now,
	}
}

// Submit records a new agent request, dispatches it to any subscribed external
// plugins, and optionally blocks until decided or timeout if p.Wait is true.
func (m *Manager) Submit(ctx context.Context, sandboxID, sessionID, agentName string, p protocol.AgentRequestPayload) (*AgentRequest, error) {
	kind := p.Kind
	switch kind {
	case protocol.RequestKindPermission, protocol.RequestKindFeature, protocol.RequestKindTool:
	default:
		return nil, fmt.Errorf("invalid request kind %q (expected permission, feature, or tool)", kind)
	}

	title := strings.TrimSpace(p.Title)
	target := strings.TrimSpace(p.Target)
	if title == "" {
		if target != "" {
			title = fmt.Sprintf("%s request: %s", kind, target)
		} else {
			return nil, errors.New("request requires a non-empty title or target")
		}
	}

	scope := strings.ToLower(strings.TrimSpace(p.Scope))
	if scope == "" {
		if sessionID != "" {
			scope = policy.GrantScopeSession
		} else {
			scope = policy.GrantScopeSandbox
		}
	}

	now := m.now().UTC()
	var meta map[string]string
	if len(p.Metadata) > 0 {
		// Strip reserved grant classification / tracking metadata keys so untrusted
		// sandbox agents cannot escalate or spoof grant types via Metadata.
		meta = make(map[string]string, len(p.Metadata))
		for k, v := range p.Metadata {
			switch strings.ToLower(strings.TrimSpace(k)) {
			case "grant_kind", "permission_type", "grant_id", "grant_target", "grant_ids",
				"methods", "remote", "branch":
				continue
			}
			meta[k] = v
		}
		if len(meta) == 0 {
			meta = nil
		}
	}
	var spec json.RawMessage
	if len(p.Spec) > 0 {
		spec = slices.Clone(p.Spec)
	}

	ar := &AgentRequest{
		ID:            newRequestID(),
		SandboxID:     sandboxID,
		SessionID:     sessionID,
		AgentName:     agentName,
		Kind:          kind,
		Title:         title,
		Justification: strings.TrimSpace(p.Justification),
		Target:        target,
		Scope:         scope,
		TTLSeconds:    p.TTLSeconds,
		Spec:          spec,
		Metadata:      meta,
		Status:        StatusPending,
		CreatedAt:     now,
		UpdatedAt:     now,
	}

	m.mu.Lock()
	if len(m.requests) >= MaxStoredRequests {
		if !m.evictOldestTerminalLocked() {
			m.mu.Unlock()
			return nil, fmt.Errorf("%w (limit %d)", ErrTooManyPendingRequests, MaxStoredRequests)
		}
	}
	m.requests[ar.ID] = ar
	m.order = append(m.order, ar.ID)
	snapshot := ar.Clone()
	m.mu.Unlock()

	m.notifySubscribers(*snapshot)
	m.recordAudit(policy.AuditEvent{
		SandboxID: sandboxID,
		SessionID: sessionID,
		Actor:     agentName,
		Action:    "request.submit." + string(kind),
		Target:    target,
		Decision:  policy.AuditDecisionRequest,
		Reason:    title,
		Metadata: map[string]string{
			"request_id": ar.ID,
			"scope":      scope,
		},
	})

	// Dispatch asynchronously/synchronously to subscribed external-repo plugins.
	if m.plugins != nil {
		dec, pluginID, err := m.plugins.DispatchRequestEvent(ctx, snapshot)
		if err != nil {
			m.attachMetadata(ar.ID, map[string]string{"plugin_dispatch_error": err.Error()})
		} else if dec != nil {
			if len(dec.Metadata) > 0 {
				m.attachMetadata(ar.ID, dec.Metadata)
			}
			actor := "plugin:" + pluginID
			switch dec.Action {
			case "approve":
				var ttl time.Duration
				if dec.TTLSeconds > 0 {
					ttl = time.Duration(dec.TTLSeconds) * time.Second
				}
				if resolved, aErr := m.Approve(ar.ID, actor, dec.Note, ttl); aErr == nil {
					return resolved, nil
				}
			case "deny":
				if resolved, dErr := m.Deny(ar.ID, actor, dec.Note); dErr == nil {
					return resolved, nil
				}
			case "fulfill":
				if resolved, fErr := m.Fulfill(ar.ID, actor, dec.Note, dec.Metadata); fErr == nil {
					return resolved, nil
				}
			default:
				if dec.Note != "" {
					m.attachMetadata(ar.ID, map[string]string{
						"plugin_handler": pluginID,
						"plugin_note":    dec.Note,
					})
				}
			}
		}
	}

	if p.Wait {
		var timeout time.Duration
		if p.WaitTimeoutMs > 0 {
			timeout = time.Duration(p.WaitTimeoutMs) * time.Millisecond
		}
		return m.WaitForDecision(ctx, ar.ID, timeout)
	}

	cur, _ := m.Get(ar.ID)
	return cur, nil
}

// WaitForDecision blocks until the request reaches a terminal state, timeout
// elapses, or ctx is cancelled. Timeouts <= 0 default to DefaultWaitTimeout and
// timeouts exceeding MaxWaitTimeout are clamped to MaxWaitTimeout.
func (m *Manager) WaitForDecision(ctx context.Context, id string, timeout time.Duration) (*AgentRequest, error) {
	if timeout <= 0 {
		timeout = DefaultWaitTimeout
	}
	if timeout > MaxWaitTimeout {
		timeout = MaxWaitTimeout
	}

	ch := make(chan AgentRequest, 1)

	m.mu.Lock()
	req, ok := m.requests[id]
	if !ok {
		m.mu.Unlock()
		return nil, fmt.Errorf("%w: %s", ErrRequestNotFound, id)
	}
	if req.Status.IsTerminal() {
		cp := req.Clone()
		m.mu.Unlock()
		return cp, nil
	}
	m.waiters[id] = append(m.waiters[id], ch)
	m.mu.Unlock()

	cleanup := func() {
		m.mu.Lock()
		list := m.waiters[id]
		for i, w := range list {
			if w == ch {
				m.waiters[id] = append(list[:i], list[i+1:]...)
				break
			}
		}
		if len(m.waiters[id]) == 0 {
			delete(m.waiters, id)
		}
		m.mu.Unlock()
	}

	timer := time.NewTimer(timeout)
	defer timer.Stop()

	select {
	case resolved := <-ch:
		return &resolved, nil
	case <-timer.C:
		cleanup()
		cur, _ := m.Get(id)
		return cur, nil
	case <-ctx.Done():
		cleanup()
		cur, _ := m.Get(id)
		return cur, ctx.Err()
	}
}

// Approve approves a pending request. For permission requests, it validates and
// activates the corresponding live TempGrant via AddGrantChecked BEFORE
// transitioning the request to StatusApproved, returning an error if the grant
// is rejected by policy validation.
func (m *Manager) Approve(id, actor, note string, overrideTTL time.Duration) (*AgentRequest, error) {
	now := m.now().UTC()

	m.mu.RLock()
	req, ok := m.requests[id]
	if !ok {
		m.mu.RUnlock()
		return nil, fmt.Errorf("%w: %s", ErrRequestNotFound, id)
	}
	if req.Status != StatusPending {
		status := req.Status
		m.mu.RUnlock()
		return nil, fmt.Errorf("%w: %s is %s", ErrRequestAlreadyDecided, id, status)
	}

	ttl := overrideTTL
	if ttl <= 0 && req.TTLSeconds > 0 {
		ttl = time.Duration(req.TTLSeconds) * time.Second
	}
	var exp *time.Time
	if ttl > 0 {
		t := now.Add(ttl)
		exp = &t
	}
	reqCopyForGrant := req.Clone()
	m.mu.RUnlock()

	// Validate and apply live temporary grant via AddGrantChecked BEFORE
	// transitioning AgentRequest.Status to StatusApproved.
	var appliedGrants []policy.TempGrant
	if reqCopyForGrant.Kind == protocol.RequestKindPermission && m.engine != nil && reqCopyForGrant.Target != "" {
		var grantErr error
		appliedGrants, grantErr = m.applyPermissionGrant(reqCopyForGrant, actor, note, ttl)
		if grantErr != nil {
			return nil, grantErr
		}
	}

	m.mu.Lock()
	req, ok = m.requests[id]
	if !ok {
		m.mu.Unlock()
		for _, g := range appliedGrants {
			if m.engine != nil && g.ID != "" {
				m.engine.RevokeGrant(g.ID)
			}
		}
		return nil, fmt.Errorf("%w: %s", ErrRequestNotFound, id)
	}
	if req.Status != StatusPending {
		status := req.Status
		m.mu.Unlock()
		for _, g := range appliedGrants {
			if m.engine != nil && g.ID != "" {
				m.engine.RevokeGrant(g.ID)
			}
		}
		return nil, fmt.Errorf("%w: %s is %s", ErrRequestAlreadyDecided, id, status)
	}

	req.Status = StatusApproved
	req.Handler = actor
	req.DecisionNote = note
	req.UpdatedAt = now
	req.ExpiresAt = exp
	if len(appliedGrants) > 0 {
		if req.Metadata == nil {
			req.Metadata = make(map[string]string)
		}
		req.Metadata["grant_id"] = appliedGrants[0].ID
		req.Metadata["grant_kind"] = appliedGrants[0].Kind
		req.Metadata["grant_target"] = appliedGrants[0].Target
		if len(appliedGrants) > 1 {
			ids := make([]string, len(appliedGrants))
			for i, g := range appliedGrants {
				ids[i] = g.ID
			}
			req.Metadata["grant_ids"] = strings.Join(ids, ",")
		}
	}
	snapshot := req.Clone()
	waiters := m.popWaitersLocked(id)
	m.mu.Unlock()

	wakeWaiters(waiters, *snapshot)
	m.notifySubscribers(*snapshot)
	m.recordAudit(policy.AuditEvent{
		SandboxID: snapshot.SandboxID,
		SessionID: snapshot.SessionID,
		Actor:     actor,
		Action:    "request.approve." + string(snapshot.Kind),
		Target:    snapshot.Target,
		Decision:  policy.AuditDecisionAllow,
		Reason:    note,
		Metadata: map[string]string{
			"request_id": snapshot.ID,
			"grant_id":   snapshot.Metadata["grant_id"],
		},
	})
	return snapshot, nil
}

// Deny denies a pending request and unblocks any waiting callers.
func (m *Manager) Deny(id, actor, note string) (*AgentRequest, error) {
	now := m.now().UTC()

	m.mu.Lock()
	req, ok := m.requests[id]
	if !ok {
		m.mu.Unlock()
		return nil, fmt.Errorf("%w: %s", ErrRequestNotFound, id)
	}
	if req.Status != StatusPending {
		m.mu.Unlock()
		return nil, fmt.Errorf("%w: %s is %s", ErrRequestAlreadyDecided, id, req.Status)
	}
	req.Status = StatusDenied
	req.Handler = actor
	req.DecisionNote = note
	req.UpdatedAt = now

	snapshot := req.Clone()
	waiters := m.popWaitersLocked(id)
	m.mu.Unlock()

	wakeWaiters(waiters, *snapshot)
	m.notifySubscribers(*snapshot)
	m.recordAudit(policy.AuditEvent{
		SandboxID: snapshot.SandboxID,
		SessionID: snapshot.SessionID,
		Actor:     actor,
		Action:    "request.deny." + string(snapshot.Kind),
		Target:    snapshot.Target,
		Decision:  policy.AuditDecisionDeny,
		Reason:    note,
		Metadata: map[string]string{
			"request_id": snapshot.ID,
		},
	})
	return snapshot, nil
}

// Fulfill marks a pending request as fulfilled (for example, a feature request
// filed in an external issue tracker or a newly provisioned tool) and merges
// optional response metadata.
func (m *Manager) Fulfill(id, actor, note string, meta map[string]string) (*AgentRequest, error) {
	now := m.now().UTC()

	m.mu.Lock()
	req, ok := m.requests[id]
	if !ok {
		m.mu.Unlock()
		return nil, fmt.Errorf("%w: %s", ErrRequestNotFound, id)
	}
	if req.Status != StatusPending {
		m.mu.Unlock()
		return nil, fmt.Errorf("%w: %s is %s", ErrRequestAlreadyDecided, id, req.Status)
	}
	req.Status = StatusFulfilled
	req.Handler = actor
	req.DecisionNote = note
	req.UpdatedAt = now
	if len(meta) > 0 {
		if req.Metadata == nil {
			req.Metadata = make(map[string]string, len(meta))
		}
		maps.Copy(req.Metadata, meta)
	}

	snapshot := req.Clone()
	waiters := m.popWaitersLocked(id)
	m.mu.Unlock()

	wakeWaiters(waiters, *snapshot)
	m.notifySubscribers(*snapshot)
	m.recordAudit(policy.AuditEvent{
		SandboxID: snapshot.SandboxID,
		SessionID: snapshot.SessionID,
		Actor:     actor,
		Action:    "request.fulfill." + string(snapshot.Kind),
		Target:    snapshot.Target,
		Decision:  policy.AuditDecisionAllow,
		Reason:    note,
		Metadata: map[string]string{
			"request_id": snapshot.ID,
		},
	})
	return snapshot, nil
}

// Get retrieves a deep copy of a request by ID.
func (m *Manager) Get(id string) (*AgentRequest, bool) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	req, ok := m.requests[id]
	if !ok {
		return nil, false
	}
	return req.Clone(), true
}

// List returns all requests matching filterStatus (or all requests if
// filterStatus is empty), ordered by submission time.
func (m *Manager) List(filterStatus RequestStatus) []*AgentRequest {
	m.mu.RLock()
	defer m.mu.RUnlock()

	out := make([]*AgentRequest, 0, len(m.order))
	for _, id := range m.order {
		req := m.requests[id]
		if req == nil {
			continue
		}
		if filterStatus != "" && req.Status != filterStatus {
			continue
		}
		out = append(out, req.Clone())
	}
	return out
}

// Subscribe returns a live channel receiving AgentRequest creation and state
// updates, plus an idempotent unsubscribe function.
func (m *Manager) Subscribe() (<-chan AgentRequest, func()) {
	ch := make(chan AgentRequest, 64)
	m.mu.Lock()
	m.nextSub++
	id := m.nextSub
	m.subs[id] = ch
	m.mu.Unlock()

	var once sync.Once
	unsub := func() {
		once.Do(func() {
			m.mu.Lock()
			if c, ok := m.subs[id]; ok {
				delete(m.subs, id)
				close(c)
			}
			m.mu.Unlock()
		})
	}
	return ch, unsub
}

func (m *Manager) applyPermissionGrant(req *AgentRequest, actor, note string, ttl time.Duration) ([]policy.TempGrant, error) {
	sessionID := req.SessionID
	if req.Scope == policy.GrantScopeSandbox {
		sessionID = ""
	}
	scope := policy.GrantScopeSandbox
	if strings.TrimSpace(sessionID) != "" {
		scope = policy.GrantScopeSession
	}
	reason := note
	if reason == "" {
		reason = req.Justification
	}
	if reason == "" {
		reason = "approved request " + req.ID
	}
	now := m.now().UTC()
	var exp *time.Time
	if ttl > 0 {
		t := now.Add(ttl)
		exp = &t
	}

	grantKind, target := classifyPermissionTarget(req.Target)
	// Security (LCK-R2-H5 / LAI-R3-H5): Never derive HTTP methods or git remote/branch
	// grant targets from untrusted agent-supplied Metadata. Agent-initiated
	// domain grants default strictly to read-only GET/HEAD, and git push
	// branch grants must be visibly specified in req.Target (e.g.
	// "git_push:origin:feat/branch") so operators review the exact target.
	// Validate via AddGrantChecked and only grant git.push capability when
	// the git_push branch grant itself succeeds.
	switch grantKind {
	case policy.GrantKindDomain:
		g, err := m.engine.AddGrantChecked(policy.TempGrant{
			Kind:      policy.GrantKindDomain,
			Target:    target,
			Methods:   []string{"GET", "HEAD"},
			Scope:     scope,
			SessionID: sessionID,
			GrantedBy: actor,
			Reason:    reason,
			CreatedAt: now,
			ExpiresAt: exp,
		})
		if err != nil {
			return nil, err
		}
		return []policy.TempGrant{g}, nil
	case policy.GrantKindGitPush:
		g, err := m.engine.AddGrantChecked(policy.TempGrant{
			Kind:      policy.GrantKindGitPush,
			Target:    target,
			Scope:     scope,
			SessionID: sessionID,
			GrantedBy: actor,
			Reason:    reason,
			CreatedAt: now,
			ExpiresAt: exp,
		})
		if err != nil {
			return nil, err
		}
		// Only grant git.push capability after the git_push target grant succeeded.
		capG, capErr := m.engine.AddGrantChecked(policy.TempGrant{
			Kind:      policy.GrantKindCapability,
			Target:    "git.push",
			Scope:     scope,
			SessionID: sessionID,
			GrantedBy: actor,
			Reason:    reason,
			CreatedAt: now,
			ExpiresAt: exp,
		})
		if capErr != nil {
			m.engine.RevokeGrant(g.ID)
			return nil, capErr
		}
		return []policy.TempGrant{g, capG}, nil
	default:
		g, err := m.engine.AddGrantChecked(policy.TempGrant{
			Kind:      policy.GrantKindCapability,
			Target:    target,
			Scope:     scope,
			SessionID: sessionID,
			GrantedBy: actor,
			Reason:    reason,
			CreatedAt: now,
			ExpiresAt: exp,
		})
		if err != nil {
			return nil, err
		}
		return []policy.TempGrant{g}, nil
	}
}

var capabilityNamespaces = []string{
	"bus.",
	"session.",
	"request.",
	"web.",
	"git.",
	"export.",
	"emit.",
	"plugin.",
	"fs.",
	"exec.",
	"tool.",
}

func classifyPermissionTarget(rawTarget string) (string, string) {
	target := strings.TrimSpace(rawTarget)

	// 1. Explicit prefix on target (visibly displayed to operator during review).
	lower := strings.ToLower(target)
	switch {
	case strings.HasPrefix(lower, "domain:"):
		return policy.GrantKindDomain, strings.TrimSpace(target[len("domain:"):])
	case strings.HasPrefix(lower, "capability:"):
		return policy.GrantKindCapability, strings.TrimSpace(target[len("capability:"):])
	case strings.HasPrefix(lower, "cap:"):
		return policy.GrantKindCapability, strings.TrimSpace(target[len("cap:"):])
	case strings.HasPrefix(lower, "git_push:"):
		return policy.GrantKindGitPush, strings.TrimSpace(target[len("git_push:"):])
	}

	// 2. Heuristic inference: capability namespaces vs DNS domain names.
	for _, ns := range capabilityNamespaces {
		if strings.HasPrefix(lower, ns) {
			return policy.GrantKindCapability, target
		}
	}
	if strings.Contains(target, ".") && !strings.Contains(target, "_") {
		return policy.GrantKindDomain, target
	}
	return policy.GrantKindCapability, target
}

func (m *Manager) attachMetadata(id string, kv map[string]string) {
	if len(kv) == 0 {
		return
	}
	m.mu.Lock()
	req, ok := m.requests[id]
	if ok {
		if req.Metadata == nil {
			req.Metadata = make(map[string]string, len(kv))
		}
		maps.Copy(req.Metadata, kv)
		req.UpdatedAt = m.now().UTC()
	}
	m.mu.Unlock()
}

func (m *Manager) evictOldestTerminalLocked() bool {
	for i, id := range m.order {
		req := m.requests[id]
		if req == nil || req.Status.IsTerminal() {
			delete(m.requests, id)
			delete(m.waiters, id)
			m.order = append(m.order[:i], m.order[i+1:]...)
			return true
		}
	}
	return false
}

func (m *Manager) popWaitersLocked(id string) []chan AgentRequest {
	ws := m.waiters[id]
	delete(m.waiters, id)
	return ws
}

func wakeWaiters(waiters []chan AgentRequest, ar AgentRequest) {
	for _, ch := range waiters {
		select {
		case ch <- *ar.Clone():
		default:
		}
	}
}

func (m *Manager) notifySubscribers(ar AgentRequest) {
	m.mu.RLock()
	for _, ch := range m.subs {
		select {
		case ch <- *ar.Clone():
		default:
		}
	}
	m.mu.RUnlock()
}

func (m *Manager) recordAudit(ev policy.AuditEvent) {
	if m.audit != nil {
		m.audit.Record(ev)
	}
}

func newRequestID() string {
	var b [6]byte
	_, _ = rand.Read(b[:])
	return "req-" + hex.EncodeToString(b[:])
}
