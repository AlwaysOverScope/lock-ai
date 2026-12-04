package policy

import (
	"slices"
	"strings"
	"time"
)

// Grant kind constants for live on-the-fly temporary policy grants.
const (
	GrantKindDomain     = "domain"
	GrantKindCapability = "capability"
	GrantKindGitPush    = "git_push"
)

// Grant scope constants.
const (
	GrantScopeSandbox = "sandbox"
	GrantScopeSession = "session"
)

// Policy defines the dynamic least-privilege security posture for a sandbox.
type Policy struct {
	Version          string                            `json:"version"`
	Name             string                            `json:"name,omitempty"`
	DefaultAction    string                            `json:"default_action"`
	Filesystem       FilesystemPolicy                  `json:"filesystem"`
	Network          NetworkPolicy                     `json:"network"`
	Capabilities     CapabilityPolicy                  `json:"capabilities"`
	Git              GitPolicy                         `json:"git"`
	Secrets          []SecretRule                      `json:"secrets,omitempty"`
	Resources        ResourceLimits                    `json:"resources"`
	SessionOverrides map[string]*SessionPolicyOverride `json:"session_overrides,omitempty"`
}

// FilesystemPolicy controls mounted paths, read/write boundaries, and host export.
type FilesystemPolicy struct {
	ReadOnlyPaths   []string `json:"read_only_paths,omitempty"`
	ReadWritePaths  []string `json:"read_write_paths,omitempty"`
	DenyPaths       []string `json:"deny_paths,omitempty"`
	AllowHostExport bool     `json:"allow_host_export,omitempty"`
	ExportDir       string   `json:"export_dir,omitempty"`
}

// NetworkPolicy controls host-mediated egress and domain allow/deny rules.
type NetworkPolicy struct {
	DirectInternet      bool         `json:"direct_internet"`
	AllowPrivateIPs     bool         `json:"allow_private_ips,omitempty"`
	AllowedConnectPorts []int        `json:"allowed_connect_ports,omitempty"`
	AllowDomains        []DomainRule `json:"allow_domains,omitempty"`
	DenyDomains         []string     `json:"deny_domains,omitempty"`
	RateLimitPerMin     int          `json:"rate_limit_per_min,omitempty"`
}

// DomainRule authorizes egress to a specific domain or wildcard subdomain.
type DomainRule struct {
	Domain        string   `json:"domain"`
	Methods       []string `json:"methods,omitempty"`
	MaxBodyBytes  int64    `json:"max_body_bytes,omitempty"`
	InjectSecrets []string `json:"inject_secrets,omitempty"`
}

// CapabilityPolicy governs host-mediated built-in and plugin capabilities.
type CapabilityPolicy struct {
	Allow           []string `json:"allow,omitempty"`
	Deny            []string `json:"deny,omitempty"`
	RequireApproval []string `json:"require_approval,omitempty"`
	MaxConcurrent   int      `json:"max_concurrent,omitempty"`
}

// GitPolicy governs host-mediated git fetch and push operations.
type GitPolicy struct {
	AllowFetch      bool     `json:"allow_fetch,omitempty"`
	AllowPush       bool     `json:"allow_push,omitempty"`
	AllowedRemotes  []string `json:"allowed_remotes,omitempty"`
	AllowedBranches []string `json:"allowed_branches,omitempty"`
	DeniedBranches  []string `json:"denied_branches,omitempty"`
}

// SecretRule describes a host-side secret that is never revealed inside the sandbox
// and is injected only into outbound requests matching AllowedDomains.
type SecretRule struct {
	Name           string   `json:"name"`
	Placeholder    string   `json:"placeholder"`
	EnvVar         string   `json:"env_var"`
	AllowedDomains []string `json:"allowed_domains,omitempty"`
	HeaderName     string   `json:"header_name,omitempty"`
	HeaderPrefix   string   `json:"header_prefix,omitempty"`
}

// ResourceLimits caps compute, memory, process, disk, and session duration.
type ResourceLimits struct {
	MaxCPUs           int `json:"max_cpus,omitempty"`
	MemoryMB          int `json:"memory_mb,omitempty"`
	MaxProcesses      int `json:"max_processes,omitempty"`
	MaxDiskMB         int `json:"max_disk_mb,omitempty"`
	SessionTimeoutSec int `json:"session_timeout_sec,omitempty"`
}

// SessionPolicyOverride applies per-session or per-role policy adjustments inside a sandbox.
type SessionPolicyOverride struct {
	AllowCapabilities []string     `json:"allow_capabilities,omitempty"`
	DenyCapabilities  []string     `json:"deny_capabilities,omitempty"`
	AllowDomains      []DomainRule `json:"allow_domains,omitempty"`
	ReadOnlyWorkspace bool         `json:"read_only_workspace,omitempty"`
}

// TempGrant is a live, dynamically applied, optionally TTL-expiring permission grant.
type TempGrant struct {
	ID        string     `json:"id"`
	Kind      string     `json:"kind"` // "domain", "capability", "git_push"
	Target    string     `json:"target"`
	Methods   []string   `json:"methods,omitempty"`
	Scope     string     `json:"scope"` // "sandbox" or "session"
	SessionID string     `json:"session_id,omitempty"`
	GrantedBy string     `json:"granted_by,omitempty"`
	Reason    string     `json:"reason,omitempty"`
	CreatedAt time.Time  `json:"created_at"`
	ExpiresAt *time.Time `json:"expires_at,omitempty"`
}

// IsExpired reports whether the grant has passed its expiration timestamp.
func (g TempGrant) IsExpired(now time.Time) bool {
	if g.ExpiresAt == nil {
		return false
	}
	return !now.Before(*g.ExpiresAt)
}

// Clone returns a deep copy of the TempGrant.
func (g TempGrant) Clone() TempGrant {
	cp := g
	if g.Methods != nil {
		cp.Methods = slices.Clone(g.Methods)
	}
	if g.ExpiresAt != nil {
		t := *g.ExpiresAt
		cp.ExpiresAt = &t
	}
	return cp
}

// DefaultPolicy returns a strict zero-trust least-privilege baseline policy:
// no direct internet, no allowed external domains, no git push, only internal
// bus/session/request capabilities allowed, and sensitive host paths denied.
func DefaultPolicy() Policy {
	return Policy{
		Version:       "v1",
		Name:          "default-least-privilege",
		DefaultAction: "deny",
		Filesystem: FilesystemPolicy{
			ReadWritePaths:  []string{"/workspace"},
			DenyPaths:       []string{"~/.ssh", "~/.aws", "~/.gnupg", "~/.kube", "/etc/shadow", "/etc/sudoers", "/var/run/docker.sock"},
			AllowHostExport: false,
		},
		Network: NetworkPolicy{
			DirectInternet:  false,
			DenyDomains:     []string{"169.254.169.254", "metadata.google.internal"},
			RateLimitPerMin: 60,
		},
		Capabilities: CapabilityPolicy{
			Allow:           []string{"bus.*", "session.*", "request.*"},
			RequireApproval: []string{"git.push", "export.artifact"},
			MaxConcurrent:   4,
		},
		Git: GitPolicy{
			AllowFetch:     false,
			AllowPush:      false,
			DeniedBranches: []string{"main", "master"},
		},
		Resources: ResourceLimits{
			MaxCPUs:           2,
			MemoryMB:          2048,
			MaxProcesses:      128,
			MaxDiskMB:         4096,
			SessionTimeoutSec: 3600,
		},
	}
}

// Normalize fills in default structural values (such as Version and DefaultAction)
// without weakening any security restrictions.
func (p *Policy) Normalize() {
	if strings.TrimSpace(p.Version) == "" {
		p.Version = "v1"
	}
	p.DefaultAction = strings.ToLower(strings.TrimSpace(p.DefaultAction))
	if p.DefaultAction == "" {
		p.DefaultAction = "deny"
	}
}

// Clone returns a deep copy of the policy so callers cannot mutate engine state.
func (p Policy) Clone() Policy {
	cp := p
	cp.Filesystem.ReadOnlyPaths = slices.Clone(p.Filesystem.ReadOnlyPaths)
	cp.Filesystem.ReadWritePaths = slices.Clone(p.Filesystem.ReadWritePaths)
	cp.Filesystem.DenyPaths = slices.Clone(p.Filesystem.DenyPaths)

	cp.Network.AllowedConnectPorts = slices.Clone(p.Network.AllowedConnectPorts)
	cp.Network.DenyDomains = slices.Clone(p.Network.DenyDomains)
	if p.Network.AllowDomains != nil {
		cp.Network.AllowDomains = make([]DomainRule, len(p.Network.AllowDomains))
		for i, r := range p.Network.AllowDomains {
			cp.Network.AllowDomains[i] = cloneDomainRule(r)
		}
	}

	cp.Capabilities.Allow = slices.Clone(p.Capabilities.Allow)
	cp.Capabilities.Deny = slices.Clone(p.Capabilities.Deny)
	cp.Capabilities.RequireApproval = slices.Clone(p.Capabilities.RequireApproval)

	cp.Git.AllowedRemotes = slices.Clone(p.Git.AllowedRemotes)
	cp.Git.AllowedBranches = slices.Clone(p.Git.AllowedBranches)
	cp.Git.DeniedBranches = slices.Clone(p.Git.DeniedBranches)

	if p.Secrets != nil {
		cp.Secrets = make([]SecretRule, len(p.Secrets))
		for i, s := range p.Secrets {
			s.AllowedDomains = slices.Clone(s.AllowedDomains)
			cp.Secrets[i] = s
		}
	}

	if p.SessionOverrides != nil {
		cp.SessionOverrides = make(map[string]*SessionPolicyOverride, len(p.SessionOverrides))
		for k, v := range p.SessionOverrides {
			if v == nil {
				continue
			}
			ov := &SessionPolicyOverride{
				AllowCapabilities: slices.Clone(v.AllowCapabilities),
				DenyCapabilities:  slices.Clone(v.DenyCapabilities),
				ReadOnlyWorkspace: v.ReadOnlyWorkspace,
			}
			if v.AllowDomains != nil {
				ov.AllowDomains = make([]DomainRule, len(v.AllowDomains))
				for i, r := range v.AllowDomains {
					ov.AllowDomains[i] = cloneDomainRule(r)
				}
			}
			cp.SessionOverrides[k] = ov
		}
	}

	return cp
}

func cloneDomainRule(r DomainRule) DomainRule {
	r.Methods = slices.Clone(r.Methods)
	r.InjectSecrets = slices.Clone(r.InjectSecrets)
	return r
}
