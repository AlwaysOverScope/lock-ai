package policy

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"time"
)

// ErrCriticalPolicyBlocked is returned by UpdatePolicy when the Policy Prover
// detects a critical risk finding and forceCritical is false.
var ErrCriticalPolicyBlocked = errors.New("policy update blocked by prover: critical risk detected")

var (
	policyPrefixCGNAT      = netip.MustParsePrefix("100.64.0.0/10")
	policyPrefixThisNet    = netip.MustParsePrefix("0.0.0.0/8")
	policyPrefixBroadcast  = netip.MustParsePrefix("255.255.255.255/32")
	policyPrefixBenchmark  = netip.MustParsePrefix("198.18.0.0/15")
	policyPrefixNAT64Well  = netip.MustParsePrefix("64:ff9b::/96")
	policyPrefixNAT64Local = netip.MustParsePrefix("64:ff9b:1::/48")
	policyPrefixIPv4Compat = netip.MustParsePrefix("::/96")
	policyPrefix6to4       = netip.MustParsePrefix("2002::/16")
	policyPrefixSiteLocal  = netip.MustParsePrefix("fec0::/10")
)

// Decision is the result of evaluating a security check against the active policy.
type Decision struct {
	Allowed         bool     `json:"allowed"`
	Reason          string   `json:"reason"`
	MatchedRule     string   `json:"matched_rule,omitempty"`
	RequireApproval bool     `json:"require_approval,omitempty"`
	InjectSecrets   []string `json:"inject_secrets,omitempty"`
}

// Engine evaluates least-privilege security checks in real time with atomic
// hot-reloading, TTL-expiring temporary grants, and full audit logging.
type Engine struct {
	mu       sync.RWMutex
	policy   Policy
	grants   []TempGrant
	audit    *AuditLog
	version  uint64
	onChange []func(old, next Policy, version uint64)
	now      func() time.Time
}

// NewEngine creates a policy Engine initialized with initial (normalized and cloned).
func NewEngine(initial Policy, audit *AuditLog) *Engine {
	p := initial.Clone()
	p.Normalize()
	return &Engine{
		policy:  p,
		grants:  make([]TempGrant, 0),
		audit:   audit,
		version: 1,
		now:     time.Now,
	}
}

// Snapshot returns a deep copy of the current active Policy.
func (e *Engine) Snapshot() Policy {
	e.mu.RLock()
	defer e.mu.RUnlock()
	return e.policy.Clone()
}

// Version returns the monotonically increasing policy version number.
func (e *Engine) Version() uint64 {
	e.mu.RLock()
	defer e.mu.RUnlock()
	return e.version
}

// OnChange registers a callback invoked whenever UpdatePolicy swaps in a new policy.
func (e *Engine) OnChange(fn func(old, next Policy, version uint64)) {
	if fn == nil {
		return
	}
	e.mu.Lock()
	e.onChange = append(e.onChange, fn)
	e.mu.Unlock()
}

// UpdatePolicy statically proves proposed against the active policy, blocks
// critical risks unless forceCritical is true, atomically swaps the policy,
// records an audit event, and notifies registered OnChange callbacks.
func (e *Engine) UpdatePolicy(proposed Policy, actor string, forceCritical bool) (ProofReport, error) {
	next := proposed.Clone()
	next.Normalize()

	e.mu.Lock()
	old := e.policy.Clone()
	report := ProveChange(old, next)

	if report.HasCritical() && !forceCritical {
		e.mu.Unlock()
		e.recordAudit(AuditEvent{
			Actor:    actor,
			Action:   "policy.update",
			Target:   next.Name,
			Decision: AuditDecisionDeny,
			Reason:   report.Summary,
			Risk:     string(report.MaxRisk),
			Metadata: map[string]string{
				"force_critical": "false",
			},
		})
		return report, fmt.Errorf("%w: %s", ErrCriticalPolicyBlocked, report.Summary)
	}

	e.policy = next
	e.version++
	ver := e.version
	callbacks := slices.Clone(e.onChange)
	e.mu.Unlock()

	e.recordAudit(AuditEvent{
		Actor:    actor,
		Action:   "policy.update",
		Target:   next.Name,
		Decision: AuditDecisionPolicyUpdate,
		Reason:   report.Summary,
		Risk:     string(report.MaxRisk),
		Metadata: map[string]string{
			"version":        fmt.Sprintf("%d", ver),
			"force_critical": fmt.Sprintf("%t", forceCritical),
		},
	})

	for _, cb := range callbacks {
		cb(old.Clone(), next.Clone(), ver)
	}

	return report, nil
}

// ErrInvalidGrant is returned when a TempGrant specifies a disallowed or overly
// broad target (such as bare "*" or "*.*").
var ErrInvalidGrant = errors.New("invalid temporary grant")

// ValidateGrant checks that a TempGrant has a supported kind and a non-empty,
// non-universal target (rejecting bare "*" / "*.*" and broad TLD wildcards, as
// well as literal private/loopback/link-local IPs by default, while allowing
// scoped patterns such as "plugin.*" or "*.docs.rs").
func ValidateGrant(grant TempGrant) error {
	return ValidateGrantForPolicy(grant, false)
}

// ValidateGrantForPolicy validates grant with awareness of whether the active
// policy explicitly enables network.allow_private_ips.
func ValidateGrantForPolicy(grant TempGrant, allowPrivateIPs bool) error {
	switch grant.Kind {
	case GrantKindDomain:
		target := normalizeDomainPattern(grant.Target)
		if target == "" {
			return fmt.Errorf("%w: empty domain target", ErrInvalidGrant)
		}
		if target == "*" || target == "*.*" || isBroadWildcardDomain(target) {
			return fmt.Errorf("%w: wildcard domain target %q is not allowed", ErrInvalidGrant, grant.Target)
		}
		if !allowPrivateIPs {
			if ip, isIP := parseLiteralIP(target); isIP && isPrivateOrLoopbackIPAddr(ip) {
				return fmt.Errorf("%w: private/loopback/link-local IP target %q is not allowed when network.allow_private_ips=false", ErrInvalidGrant, grant.Target)
			}
		}
		return nil
	case GrantKindCapability:
		target := normalizeCapPattern(grant.Target)
		if target == "" {
			return fmt.Errorf("%w: empty capability target", ErrInvalidGrant)
		}
		if target == "*" {
			return fmt.Errorf("%w: wildcard capability target \"*\" is not allowed", ErrInvalidGrant)
		}
		return nil
	case GrantKindGitPush:
		target := strings.TrimSpace(grant.Target)
		if target == "" {
			return fmt.Errorf("%w: empty git_push target", ErrInvalidGrant)
		}
		if strings.Trim(target, "*:/ ") == "" {
			return fmt.Errorf("%w: wildcard git_push target %q is not allowed", ErrInvalidGrant, grant.Target)
		}
		if idx := strings.IndexByte(target, ':'); idx >= 0 {
			branchPart := strings.TrimSpace(target[idx+1:])
			if branchPart == "" || strings.Trim(branchPart, "*") == "" || strings.Trim(branchPart, "*/ ") == "" {
				return fmt.Errorf("%w: wildcard git_push target %q is not allowed", ErrInvalidGrant, grant.Target)
			}
			return nil
		}
		if idx := strings.IndexByte(target, '/'); idx >= 0 {
			remotePart := strings.TrimSpace(target[:idx])
			branchPart := strings.TrimSpace(target[idx+1:])
			if remotePart == "" || strings.Trim(remotePart, "*") == "" {
				return fmt.Errorf("%w: wildcard git_push target %q is not allowed", ErrInvalidGrant, grant.Target)
			}
			if branchPart == "" || strings.Trim(branchPart, "*") == "" || strings.Trim(branchPart, "*/ ") == "" {
				return fmt.Errorf("%w: wildcard git_push target %q is not allowed", ErrInvalidGrant, grant.Target)
			}
			return nil
		}
		if strings.Trim(target, "*") == "" {
			return fmt.Errorf("%w: wildcard git_push target %q is not allowed", ErrInvalidGrant, grant.Target)
		}
		return nil
	default:
		return fmt.Errorf("%w: unsupported grant kind %q", ErrInvalidGrant, grant.Kind)
	}
}

// AddGrant inserts a live TempGrant, purging any expired grants first.
// Grants failing ValidateGrant (such as bare "*" targets) are rejected, audited
// as denied, and return an empty TempGrant.
func (e *Engine) AddGrant(grant TempGrant) TempGrant {
	g, _ := e.AddGrantChecked(grant)
	return g
}

// AddGrantChecked validates and inserts a live TempGrant, purging any expired
// grants first, and returns an error if the grant is invalid.
func (e *Engine) AddGrantChecked(grant TempGrant) (TempGrant, error) {
	e.mu.RLock()
	allowPrivateIPs := e.policy.Network.AllowPrivateIPs
	e.mu.RUnlock()
	if err := ValidateGrantForPolicy(grant, allowPrivateIPs); err != nil {
		e.recordAudit(AuditEvent{
			SessionID: grant.SessionID,
			Actor:     grant.GrantedBy,
			Action:    "policy.grant.add",
			Target:    grant.Target,
			Decision:  AuditDecisionDeny,
			Reason:    err.Error(),
			Risk:      string(RiskCritical),
			Metadata: map[string]string{
				"grant_kind": grant.Kind,
				"scope":      grant.Scope,
			},
		})
		return TempGrant{}, err
	}

	now := e.now().UTC()
	g := grant.Clone()
	if strings.TrimSpace(g.ID) == "" {
		g.ID = newGrantID()
	}
	if g.CreatedAt.IsZero() {
		g.CreatedAt = now
	}
	if strings.TrimSpace(g.Scope) == "" {
		if strings.TrimSpace(g.SessionID) != "" {
			g.Scope = GrantScopeSession
		} else {
			g.Scope = GrantScopeSandbox
		}
	}
	if g.Kind == GrantKindDomain {
		g.Target = normalizeDomainPattern(g.Target)
	} else if g.Kind == GrantKindCapability {
		g.Target = normalizeCapPattern(g.Target)
	}

	e.mu.Lock()
	e.purgeExpiredLocked(now)
	e.grants = append(e.grants, g.Clone())
	e.mu.Unlock()

	meta := map[string]string{
		"grant_id":   g.ID,
		"grant_kind": g.Kind,
		"scope":      g.Scope,
	}
	if g.ExpiresAt != nil {
		meta["expires_at"] = g.ExpiresAt.UTC().Format(time.RFC3339)
	}
	e.recordAudit(AuditEvent{
		SessionID: g.SessionID,
		Actor:     g.GrantedBy,
		Action:    "policy.grant.add",
		Target:    g.Target,
		Decision:  AuditDecisionPolicyUpdate,
		Reason:    g.Reason,
		Risk:      string(RiskMedium),
		Metadata:  meta,
	})

	return g, nil
}

// RevokeGrant removes an active grant by ID and reports whether it existed.
func (e *Engine) RevokeGrant(id string) bool {
	now := e.now().UTC()
	var removed *TempGrant

	e.mu.Lock()
	e.purgeExpiredLocked(now)
	for i, g := range e.grants {
		if g.ID == id {
			cp := g.Clone()
			removed = &cp
			e.grants = append(e.grants[:i], e.grants[i+1:]...)
			break
		}
	}
	e.mu.Unlock()

	if removed != nil {
		e.recordAudit(AuditEvent{
			SessionID: removed.SessionID,
			Action:    "policy.grant.revoke",
			Target:    removed.Target,
			Decision:  AuditDecisionPolicyUpdate,
			Reason:    "grant revoked",
			Metadata: map[string]string{
				"grant_id":   removed.ID,
				"grant_kind": removed.Kind,
			},
		})
		return true
	}
	return false
}

// ListGrants purges expired grants and returns a snapshot of currently active grants.
func (e *Engine) ListGrants() []TempGrant {
	now := e.now().UTC()
	e.mu.Lock()
	e.purgeExpiredLocked(now)
	out := make([]TempGrant, len(e.grants))
	for i, g := range e.grants {
		out[i] = g.Clone()
	}
	e.mu.Unlock()
	return out
}

// AllowDomainLive creates and activates a live TempGrant allowing egress to domain.
func (e *Engine) AllowDomainLive(domain string, methods []string, ttl time.Duration, sessionID, actor, reason string) TempGrant {
	now := e.now().UTC()
	scope := GrantScopeSandbox
	if strings.TrimSpace(sessionID) != "" {
		scope = GrantScopeSession
	}
	var exp *time.Time
	if ttl > 0 {
		t := now.Add(ttl)
		exp = &t
	}
	return e.AddGrant(TempGrant{
		Kind:      GrantKindDomain,
		Target:    domain,
		Methods:   slices.Clone(methods),
		Scope:     scope,
		SessionID: sessionID,
		GrantedBy: actor,
		Reason:    reason,
		CreatedAt: now,
		ExpiresAt: exp,
	})
}

// AllowCapabilityLive creates and activates a live TempGrant allowing a capability.
func (e *Engine) AllowCapabilityLive(capName string, ttl time.Duration, sessionID, actor, reason string) TempGrant {
	now := e.now().UTC()
	scope := GrantScopeSandbox
	if strings.TrimSpace(sessionID) != "" {
		scope = GrantScopeSession
	}
	var exp *time.Time
	if ttl > 0 {
		t := now.Add(ttl)
		exp = &t
	}
	return e.AddGrant(TempGrant{
		Kind:      GrantKindCapability,
		Target:    capName,
		Scope:     scope,
		SessionID: sessionID,
		GrantedBy: actor,
		Reason:    reason,
		CreatedAt: now,
		ExpiresAt: exp,
	})
}

// AllowGitPushLive creates and activates a live TempGrant allowing git push to target.
func (e *Engine) AllowGitPushLive(target string, ttl time.Duration, sessionID, actor, reason string) TempGrant {
	now := e.now().UTC()
	scope := GrantScopeSandbox
	if strings.TrimSpace(sessionID) != "" {
		scope = GrantScopeSession
	}
	var exp *time.Time
	if ttl > 0 {
		t := now.Add(ttl)
		exp = &t
	}
	return e.AddGrant(TempGrant{
		Kind:      GrantKindGitPush,
		Target:    target,
		Scope:     scope,
		SessionID: sessionID,
		GrantedBy: actor,
		Reason:    reason,
		CreatedAt: now,
		ExpiresAt: exp,
	})
}

// CheckDomain evaluates whether a sandbox/session/role may access host with HTTP method.
// Evaluation order:
//  1. Policy deny_domains (always wins)
//  2. Session overrides (sessionID / role)
//  3. Active non-expired TempGrants
//  4. Policy allow_domains
//  5. Policy direct_internet / default_action
func (e *Engine) CheckDomain(sandboxID, sessionID, role, host, method string) Decision {
	normHost := normalizeHost(host)
	normMethod := strings.ToUpper(strings.TrimSpace(method))
	if normMethod == "" {
		normMethod = "GET"
	}
	now := e.now().UTC()

	e.mu.RLock()
	pol := e.policy
	grants := e.grants
	dec := e.evalDomainLocked(pol, grants, now, sessionID, role, normHost, normMethod)
	e.mu.RUnlock()

	auditDec := AuditDecisionDeny
	if dec.Allowed {
		auditDec = AuditDecisionAllow
	}
	e.recordAudit(AuditEvent{
		SandboxID: sandboxID,
		SessionID: sessionID,
		Actor:     role,
		Action:    "network.domain",
		Target:    normMethod + " " + normHost,
		Decision:  auditDec,
		Reason:    dec.Reason,
		Metadata: map[string]string{
			"host":         normHost,
			"method":       normMethod,
			"matched_rule": dec.MatchedRule,
		},
	})
	return dec
}

func (e *Engine) evalDomainLocked(pol Policy, grants []TempGrant, now time.Time, sessionID, role, host, method string) Decision {
	if host == "" {
		return Decision{Allowed: false, Reason: "empty target host"}
	}

	// 1. Deny list always takes precedence.
	for _, denied := range pol.Network.DenyDomains {
		if MatchDomain(denied, host) {
			return Decision{
				Allowed:     false,
				Reason:      fmt.Sprintf("domain %q is explicitly denied by policy", host),
				MatchedRule: "network.deny_domains:" + denied,
			}
		}
	}

	secretAllowedForHost := func(secretName string) bool {
		for _, sec := range pol.Secrets {
			if sec.Name != secretName {
				continue
			}
			for _, dom := range sec.AllowedDomains {
				if MatchDomain(dom, host) {
					return true
				}
			}
		}
		return false
	}

	collectSecrets := func(ruleSecrets []string) []string {
		seen := make(map[string]bool)
		var out []string
		// Intersect DomainRule.InjectSecrets with SecretRule.AllowedDomains so a
		// broad domain rule can never force injection onto an unauthorized domain.
		for _, s := range ruleSecrets {
			if s != "" && !seen[s] && secretAllowedForHost(s) {
				seen[s] = true
				out = append(out, s)
			}
		}
		for _, sec := range pol.Secrets {
			for _, dom := range sec.AllowedDomains {
				if MatchDomain(dom, host) {
					if !seen[sec.Name] {
						seen[sec.Name] = true
						out = append(out, sec.Name)
					}
					break
				}
			}
		}
		return out
	}

	// 2. Session overrides (match by sessionID first, then by role).
	for _, key := range overrideLookupKeys(sessionID, role) {
		ov := pol.SessionOverrides[key]
		if ov == nil {
			continue
		}
		for _, rule := range ov.AllowDomains {
			if MatchDomain(rule.Domain, host) && matchMethod(rule.Methods, method) {
				return Decision{
					Allowed:       true,
					Reason:        fmt.Sprintf("allowed by session override %q", key),
					MatchedRule:   fmt.Sprintf("session_overrides.%s.allow_domains:%s", key, rule.Domain),
					InjectSecrets: collectSecrets(rule.InjectSecrets),
				}
			}
		}
	}

	// 3. Active non-expired TempGrants.
	for _, g := range grants {
		if g.Kind != GrantKindDomain || g.IsExpired(now) || ValidateGrantForPolicy(g, pol.Network.AllowPrivateIPs) != nil {
			continue
		}
		if !grantAppliesToSession(g, sessionID) {
			continue
		}
		if MatchDomain(g.Target, host) && matchMethod(g.Methods, method) {
			return Decision{
				Allowed:       true,
				Reason:        fmt.Sprintf("allowed by live temporary grant %s", g.ID),
				MatchedRule:   "temp_grant:" + g.ID,
				InjectSecrets: collectSecrets(nil),
			}
		}
	}

	// 4. Policy allowlist.
	for _, rule := range pol.Network.AllowDomains {
		if MatchDomain(rule.Domain, host) && matchMethod(rule.Methods, method) {
			return Decision{
				Allowed:       true,
				Reason:        fmt.Sprintf("allowed by domain rule %q", rule.Domain),
				MatchedRule:   "network.allow_domains:" + rule.Domain,
				InjectSecrets: collectSecrets(rule.InjectSecrets),
			}
		}
	}

	// 5. Direct internet escape hatch (false by default).
	// Even with DirectInternet or DefaultAction=="allow", private/loopback/link-local
	// literal IPs require either an explicit exact literal-IP rule above or AllowPrivateIPs=true.
	if hostIP, isIP := parseLiteralIP(host); isIP && isPrivateOrLoopbackIPAddr(hostIP) && !pol.Network.AllowPrivateIPs {
		return Decision{
			Allowed:     false,
			Reason:      fmt.Sprintf("private/loopback literal IP %q is blocked (network.allow_private_ips=false)", host),
			MatchedRule: "network.allow_private_ips:false",
		}
	}

	if pol.Network.DirectInternet {
		return Decision{
			Allowed:       true,
			Reason:        "allowed by network.direct_internet",
			MatchedRule:   "network.direct_internet",
			InjectSecrets: collectSecrets(nil),
		}
	}

	if pol.DefaultAction == "allow" {
		return Decision{
			Allowed:       true,
			Reason:        "allowed by policy default_action",
			MatchedRule:   "default_action",
			InjectSecrets: collectSecrets(nil),
		}
	}

	return Decision{
		Allowed:     false,
		Reason:      fmt.Sprintf("domain %q (%s) is not in allowlist (default deny)", host, method),
		MatchedRule: "default_deny",
	}
}

// CheckCapability evaluates whether a sandbox/session/role may invoke a host-mediated capability.
// Evaluation order:
//  1. Policy capabilities.deny
//  2. Session override deny_capabilities
//  3. Active non-expired TempGrants (live operator approval)
//  4. Policy capabilities.require_approval
//  5. Session override allow_capabilities
//  6. Policy capabilities.allow
//  7. Default action (deny)
func (e *Engine) CheckCapability(sandboxID, sessionID, role, capability string) Decision {
	normCap := normalizeCapPattern(capability)
	now := e.now().UTC()

	e.mu.RLock()
	pol := e.policy
	grants := e.grants
	dec := e.evalCapabilityLocked(pol, grants, now, sessionID, role, normCap)
	e.mu.RUnlock()

	auditDec := AuditDecisionDeny
	if dec.Allowed {
		auditDec = AuditDecisionAllow
	}
	e.recordAudit(AuditEvent{
		SandboxID: sandboxID,
		SessionID: sessionID,
		Actor:     role,
		Action:    "capability.check",
		Target:    normCap,
		Decision:  auditDec,
		Reason:    dec.Reason,
		Metadata: map[string]string{
			"matched_rule":     dec.MatchedRule,
			"require_approval": fmt.Sprintf("%t", dec.RequireApproval),
		},
	})
	return dec
}

func (e *Engine) evalCapabilityLocked(pol Policy, grants []TempGrant, now time.Time, sessionID, role, capability string) Decision {
	if capability == "" {
		return Decision{Allowed: false, Reason: "empty capability name"}
	}

	// 1. Policy deny list.
	for _, pat := range pol.Capabilities.Deny {
		if MatchCapability(pat, capability) {
			return Decision{
				Allowed:     false,
				Reason:      fmt.Sprintf("capability %q is denied by policy", capability),
				MatchedRule: "capabilities.deny:" + pat,
			}
		}
	}

	// 2. Session override deny list.
	for _, key := range overrideLookupKeys(sessionID, role) {
		ov := pol.SessionOverrides[key]
		if ov == nil {
			continue
		}
		for _, pat := range ov.DenyCapabilities {
			if MatchCapability(pat, capability) {
				return Decision{
					Allowed:     false,
					Reason:      fmt.Sprintf("capability %q is denied by session override %q", capability, key),
					MatchedRule: fmt.Sprintf("session_overrides.%s.deny_capabilities:%s", key, pat),
				}
			}
		}
	}

	// 3. Active non-expired TempGrants (explicit live approval satisfies require_approval).
	for _, g := range grants {
		if g.Kind != GrantKindCapability || g.IsExpired(now) || ValidateGrant(g) != nil {
			continue
		}
		if !grantAppliesToSession(g, sessionID) {
			continue
		}
		if MatchCapability(g.Target, capability) {
			return Decision{
				Allowed:     true,
				Reason:      fmt.Sprintf("allowed by live temporary grant %s", g.ID),
				MatchedRule: "temp_grant:" + g.ID,
			}
		}
	}

	// 4. Require approval gate.
	for _, pat := range pol.Capabilities.RequireApproval {
		if MatchCapability(pat, capability) {
			return Decision{
				Allowed:         false,
				Reason:          fmt.Sprintf("capability %q requires operator approval", capability),
				MatchedRule:     "capabilities.require_approval:" + pat,
				RequireApproval: true,
			}
		}
	}

	// 5. Session override allowlist.
	for _, key := range overrideLookupKeys(sessionID, role) {
		ov := pol.SessionOverrides[key]
		if ov == nil {
			continue
		}
		for _, pat := range ov.AllowCapabilities {
			if MatchCapability(pat, capability) {
				return Decision{
					Allowed:     true,
					Reason:      fmt.Sprintf("allowed by session override %q", key),
					MatchedRule: fmt.Sprintf("session_overrides.%s.allow_capabilities:%s", key, pat),
				}
			}
		}
	}

	// 6. Policy allowlist.
	for _, pat := range pol.Capabilities.Allow {
		if MatchCapability(pat, capability) {
			return Decision{
				Allowed:     true,
				Reason:      fmt.Sprintf("allowed by capability rule %q", pat),
				MatchedRule: "capabilities.allow:" + pat,
			}
		}
	}

	if pol.DefaultAction == "allow" {
		return Decision{
			Allowed:     true,
			Reason:      "allowed by policy default_action",
			MatchedRule: "default_action",
		}
	}

	return Decision{
		Allowed:     false,
		Reason:      fmt.Sprintf("capability %q is not in allowlist (default deny)", capability),
		MatchedRule: "default_deny",
	}
}

// CheckGitPush evaluates whether a sandbox/session/role may push branch to remote.
func (e *Engine) CheckGitPush(sandboxID, sessionID, role, remote, branch string) Decision {
	normRemote := strings.TrimSpace(remote)
	normBranch := strings.TrimSpace(branch)
	now := e.now().UTC()

	e.mu.RLock()
	pol := e.policy
	grants := e.grants
	dec := e.evalGitPushLocked(pol, grants, now, sessionID, normRemote, normBranch)
	e.mu.RUnlock()

	auditDec := AuditDecisionDeny
	if dec.Allowed {
		auditDec = AuditDecisionAllow
	}
	e.recordAudit(AuditEvent{
		SandboxID: sandboxID,
		SessionID: sessionID,
		Actor:     role,
		Action:    "git.push",
		Target:    normRemote + "/" + normBranch,
		Decision:  auditDec,
		Reason:    dec.Reason,
		Metadata: map[string]string{
			"remote":       normRemote,
			"branch":       normBranch,
			"matched_rule": dec.MatchedRule,
		},
	})
	return dec
}

func (e *Engine) evalGitPushLocked(pol Policy, grants []TempGrant, now time.Time, sessionID, remote, branch string) Decision {
	if branch == "" {
		return Decision{Allowed: false, Reason: "empty git branch"}
	}

	// 1. Denied branches always block push (e.g. main, master).
	for _, denied := range pol.Git.DeniedBranches {
		if matchBranchPattern(denied, branch) {
			return Decision{
				Allowed:     false,
				Reason:      fmt.Sprintf("pushing to protected branch %q is denied by policy", branch),
				MatchedRule: "git.denied_branches:" + denied,
			}
		}
	}

	// 2. Remote allowlist (if specified) always applies, including for bare-branch TempGrants.
	if len(pol.Git.AllowedRemotes) > 0 {
		matched := false
		for _, ar := range pol.Git.AllowedRemotes {
			if ar == "*" || strings.EqualFold(strings.TrimSpace(ar), remote) {
				matched = true
				break
			}
		}
		if !matched {
			return Decision{
				Allowed:     false,
				Reason:      fmt.Sprintf("git remote %q is not in allowed_remotes", remote),
				MatchedRule: "git.allowed_remotes",
			}
		}
	}

	// 3. Active non-expired git_push TempGrants.
	for _, g := range grants {
		if g.Kind != GrantKindGitPush || g.IsExpired(now) || ValidateGrant(g) != nil {
			continue
		}
		if !grantAppliesToSession(g, sessionID) {
			continue
		}
		if matchGitPushTarget(g.Target, remote, branch) {
			return Decision{
				Allowed:     true,
				Reason:      fmt.Sprintf("allowed by live temporary grant %s", g.ID),
				MatchedRule: "temp_grant:" + g.ID,
			}
		}
	}

	// 4. Policy AllowPush switch.
	if !pol.Git.AllowPush {
		reqApproval := false
		for _, pat := range pol.Capabilities.RequireApproval {
			if MatchCapability(pat, "git.push") {
				reqApproval = true
				break
			}
		}
		return Decision{
			Allowed:         false,
			Reason:          "git push is disabled by policy",
			MatchedRule:     "git.allow_push:false",
			RequireApproval: reqApproval,
		}
	}

	// 5. Branch allowlist (if specified).
	if len(pol.Git.AllowedBranches) > 0 {
		matched := false
		for _, ab := range pol.Git.AllowedBranches {
			if matchBranchPattern(ab, branch) {
				matched = true
				break
			}
		}
		if !matched {
			return Decision{
				Allowed:     false,
				Reason:      fmt.Sprintf("git branch %q is not in allowed_branches", branch),
				MatchedRule: "git.allowed_branches",
			}
		}
	}

	return Decision{
		Allowed:     true,
		Reason:      "git push permitted by policy",
		MatchedRule: "git.allow_push:true",
	}
}

// SecretsForDomain returns all SecretRules whose AllowedDomains permit injection
// into outbound requests targeting host.
func (e *Engine) SecretsForDomain(host string) []SecretRule {
	normHost := normalizeHost(host)
	if normHost == "" {
		return nil
	}
	e.mu.RLock()
	defer e.mu.RUnlock()

	var matched []SecretRule
	for _, sec := range e.policy.Secrets {
		for _, dom := range sec.AllowedDomains {
			if MatchDomain(dom, normHost) {
				cp := sec
				cp.AllowedDomains = slices.Clone(sec.AllowedDomains)
				matched = append(matched, cp)
				break
			}
		}
	}
	return matched
}

// Summary returns a compact, safe-for-sandbox summary of the active policy
// for the given sessionID and role (never exposes raw secret values or env vars).
func (e *Engine) Summary(sessionID, role string) map[string]any {
	now := e.now().UTC()
	e.mu.RLock()
	pol := e.policy
	ver := e.version

	domains := make([]string, 0, len(pol.Network.AllowDomains))
	domainSeen := make(map[string]bool)
	addDom := func(d string) {
		d = normalizeDomainPattern(d)
		if d != "" && !domainSeen[d] {
			domainSeen[d] = true
			domains = append(domains, d)
		}
	}
	for _, r := range pol.Network.AllowDomains {
		addDom(r.Domain)
	}

	caps := make([]string, 0, len(pol.Capabilities.Allow))
	capSeen := make(map[string]bool)
	addCap := func(c string) {
		c = normalizeCapPattern(c)
		if c != "" && !capSeen[c] {
			capSeen[c] = true
			caps = append(caps, c)
		}
	}
	for _, c := range pol.Capabilities.Allow {
		addCap(c)
	}

	readOnlyWS := false
	for _, key := range overrideLookupKeys(sessionID, role) {
		ov := pol.SessionOverrides[key]
		if ov == nil {
			continue
		}
		if ov.ReadOnlyWorkspace {
			readOnlyWS = true
		}
		for _, r := range ov.AllowDomains {
			addDom(r.Domain)
		}
		for _, c := range ov.AllowCapabilities {
			addCap(c)
		}
	}

	activeGrants := 0
	for _, g := range e.grants {
		if g.IsExpired(now) || !grantAppliesToSession(g, sessionID) {
			continue
		}
		activeGrants++
		switch g.Kind {
		case GrantKindDomain:
			addDom(g.Target)
		case GrantKindCapability:
			addCap(g.Target)
		}
	}

	secretPlaceholders := make([]string, 0, len(pol.Secrets))
	for _, s := range pol.Secrets {
		if s.Placeholder != "" {
			secretPlaceholders = append(secretPlaceholders, s.Placeholder)
		} else {
			secretPlaceholders = append(secretPlaceholders, s.Name)
		}
	}
	e.mu.RUnlock()

	return map[string]any{
		"version":              ver,
		"policy_version":       pol.Version,
		"name":                 pol.Name,
		"default_action":       pol.DefaultAction,
		"direct_internet":      pol.Network.DirectInternet,
		"allowed_domains":      domains,
		"allowed_capabilities": caps,
		"require_approval":     slices.Clone(pol.Capabilities.RequireApproval),
		"read_only_workspace":  readOnlyWS,
		"active_grants":        activeGrants,
		"secret_placeholders":  secretPlaceholders,
		"git": map[string]any{
			"allow_fetch":     pol.Git.AllowFetch,
			"allow_push":      pol.Git.AllowPush,
			"denied_branches": slices.Clone(pol.Git.DeniedBranches),
		},
	}
}

func (e *Engine) purgeExpiredLocked(now time.Time) {
	if len(e.grants) == 0 {
		return
	}
	kept := e.grants[:0]
	for _, g := range e.grants {
		if !g.IsExpired(now) {
			kept = append(kept, g)
		}
	}
	e.grants = kept
}

func (e *Engine) recordAudit(ev AuditEvent) {
	if e.audit != nil {
		e.audit.Record(ev)
	}
}

// --- Pattern matching and normalization helpers ---

// MatchDomain reports whether host matches a domain rule pattern.
// Supports exact match, "*" wildcard, and subdomain wildcards like "*.example.com".
// Literal IP addresses NEVER match wildcard patterns ("*" or "*.foo"); they require
// an exact literal IP match (comparing canonical unmapped IP addresses).
func MatchDomain(pattern, host string) bool {
	pat := normalizeDomainPattern(pattern)
	h := normalizeHost(host)
	if pat == "" || h == "" {
		return false
	}
	hIP, hostIsIP := parseLiteralIP(h)
	if pat == "*" {
		if hostIsIP {
			return false
		}
		return true
	}
	if strings.HasPrefix(pat, "*.") {
		if hostIsIP {
			return false
		}
		suffix := pat[2:]
		if suffix == "" || strings.HasPrefix(suffix, ".") || strings.HasSuffix(suffix, ".") || strings.Contains(suffix, "..") {
			return false
		}
		if !strings.HasSuffix(h, "."+suffix) {
			return false
		}
		prefix := strings.TrimSuffix(h, "."+suffix)
		return prefix != "" && !strings.HasPrefix(prefix, ".") && !strings.HasSuffix(prefix, ".")
	}
	if hostIsIP {
		if patIP, patIsIP := parseLiteralIP(pat); patIsIP {
			return patIP == hIP
		}
	}
	return h == pat
}

func parseLiteralIP(host string) (netip.Addr, bool) {
	trimmed := strings.Trim(strings.TrimSpace(host), "[]")
	if trimmed == "" {
		return netip.Addr{}, false
	}
	addr, err := netip.ParseAddr(trimmed)
	if err != nil {
		return netip.Addr{}, false
	}
	return addr.Unmap(), true
}

func isPrivateOrLoopbackIPAddr(ip netip.Addr) bool {
	if !ip.IsValid() || ip.Zone() != "" {
		return true
	}
	ip = ip.Unmap()
	if ip.IsLoopback() ||
		ip.IsPrivate() ||
		ip.IsLinkLocalUnicast() ||
		ip.IsLinkLocalMulticast() ||
		ip.IsInterfaceLocalMulticast() ||
		ip.IsMulticast() ||
		ip.IsUnspecified() {
		return true
	}
	if ip.Is4() && (policyPrefixCGNAT.Contains(ip) ||
		policyPrefixThisNet.Contains(ip) ||
		policyPrefixBroadcast.Contains(ip) ||
		policyPrefixBenchmark.Contains(ip)) {
		return true
	}
	if ip.Is6() && (policyPrefixNAT64Well.Contains(ip) ||
		policyPrefixNAT64Local.Contains(ip) ||
		policyPrefixIPv4Compat.Contains(ip) ||
		policyPrefix6to4.Contains(ip) ||
		policyPrefixSiteLocal.Contains(ip)) {
		return true
	}
	return false
}

// MatchCapability reports whether capability matches a pattern.
// Supports exact match, "*", and prefix wildcards like "plugin.*" or "git.*".
func MatchCapability(pattern, capability string) bool {
	pat := normalizeCapPattern(pattern)
	c := normalizeCapPattern(capability)
	if pat == "" || c == "" {
		return false
	}
	if pat == "*" {
		return true
	}
	if strings.HasSuffix(pat, "*") {
		prefix := strings.TrimSuffix(pat, "*")
		return strings.HasPrefix(c, prefix)
	}
	return pat == c
}

func normalizeDomainPattern(d string) string {
	d = strings.ToLower(strings.TrimSpace(d))
	if d == "" {
		return ""
	}
	if d == "*" || d == "*.*" {
		return d
	}
	prefix := ""
	if strings.HasPrefix(d, "*.") {
		prefix = "*."
		d = d[2:]
	}
	// Strip port if present (handles IPv4:port, host:port, and [IPv6]:port).
	if parsedHost, _, err := net.SplitHostPort(d); err == nil {
		d = parsedHost
	}
	d = strings.TrimPrefix(d, "[")
	d = strings.TrimSuffix(d, "]")
	d = strings.TrimSuffix(d, ".")
	if d == "" {
		return ""
	}
	return prefix + d
}

func normalizeHost(host string) string {
	h := strings.ToLower(strings.TrimSpace(host))
	// Strip scheme if accidentally passed.
	if idx := strings.Index(h, "://"); idx >= 0 {
		h = h[idx+3:]
	}
	// Strip path if present.
	if idx := strings.IndexByte(h, '/'); idx >= 0 {
		h = h[:idx]
	}
	// Strip port if present (handles IPv4:port, host:port, and [IPv6]:port).
	if parsedHost, _, err := net.SplitHostPort(h); err == nil {
		h = parsedHost
	}
	h = strings.TrimPrefix(h, "[")
	h = strings.TrimSuffix(h, "]")
	// Trim a single trailing FQDN dot, then reject malformed leading/trailing/double dots.
	h = strings.TrimSuffix(h, ".")
	if h == "" || strings.HasPrefix(h, ".") || strings.HasSuffix(h, ".") || strings.Contains(h, "..") {
		return ""
	}
	return h
}

func normalizeCapPattern(c string) string {
	return strings.ToLower(strings.TrimSpace(c))
}

func matchMethod(allowed []string, method string) bool {
	if len(allowed) == 0 {
		return true
	}
	for _, m := range allowed {
		m = strings.ToUpper(strings.TrimSpace(m))
		if m == "*" || m == method {
			return true
		}
	}
	return false
}

func matchBranchPattern(pattern, branch string) bool {
	pat := strings.TrimSpace(pattern)
	b := strings.TrimSpace(branch)
	if pat == "" || b == "" {
		return false
	}
	if pat == "*" {
		return true
	}
	if strings.HasSuffix(pat, "*") {
		return strings.HasPrefix(b, strings.TrimSuffix(pat, "*"))
	}
	return pat == b
}

func matchGitPushTarget(target, remote, branch string) bool {
	t := strings.TrimSpace(target)
	if t == "" || t == "*" {
		return true
	}
	// Support "remote:branch" or "remote/branch" or bare branch name.
	if strings.Contains(t, ":") {
		parts := strings.SplitN(t, ":", 2)
		rPat, bPat := strings.TrimSpace(parts[0]), strings.TrimSpace(parts[1])
		rOK := rPat == "" || rPat == "*" || strings.EqualFold(rPat, remote)
		return rOK && matchBranchPattern(bPat, branch)
	}
	if remote != "" && strings.HasPrefix(t, remote+"/") {
		return matchBranchPattern(strings.TrimPrefix(t, remote+"/"), branch)
	}
	return matchBranchPattern(t, branch)
}

func grantAppliesToSession(g TempGrant, sessionID string) bool {
	if g.Scope == "" || g.Scope == GrantScopeSandbox {
		return true
	}
	if g.Scope == GrantScopeSession {
		return sessionID != "" && g.SessionID == sessionID
	}
	return false
}

func overrideLookupKeys(sessionID, role string) []string {
	var keys []string
	if sessionID != "" {
		keys = append(keys, sessionID)
	}
	if role != "" && role != sessionID {
		keys = append(keys, role)
	}
	return keys
}

func newGrantID() string {
	var b [6]byte
	_, _ = rand.Read(b[:])
	return "grant-" + hex.EncodeToString(b[:])
}
