package policy

import (
	"testing"
	"time"
)

func benchmarkDevPolicy() Policy {
	p := DefaultPolicy()
	p.Name = "dev-project-bench"
	p.Network.DenyDomains = []string{
		"169.254.169.254",
		"metadata.google.internal",
		"metadata.azure.com",
		"localhost",
		"127.0.0.1",
	}
	p.Network.AllowDomains = []DomainRule{
		{
			Domain:        "api.github.com",
			Methods:       []string{"GET"},
			MaxBodyBytes:  5 * 1024 * 1024,
			InjectSecrets: []string{"GITHUB_TOKEN"},
		},
		{
			Domain:       "*.pkg.go.dev",
			Methods:      []string{"GET"},
			MaxBodyBytes: 5 * 1024 * 1024,
		},
		{
			Domain:       "*.docs.rs",
			Methods:      []string{"GET"},
			MaxBodyBytes: 5 * 1024 * 1024,
		},
		{
			Domain:       "pypi.org",
			Methods:      []string{"GET"},
			MaxBodyBytes: 5 * 1024 * 1024,
		},
	}
	p.Capabilities = CapabilityPolicy{
		Allow:           []string{"bus.*", "session.*", "request.*", "git.status", "git.diff"},
		Deny:            []string{"web.post", "web.delete"},
		RequireApproval: []string{"plugin.*", "export.artifact"},
		MaxConcurrent:   8,
	}
	p.Git = GitPolicy{
		AllowFetch:     true,
		AllowPush:      true,
		AllowedRemotes: []string{"origin"},
		AllowedBranches: []string{
			"feat/*",
			"agent/*",
		},
		DeniedBranches: []string{"main", "master"},
	}
	p.Secrets = []SecretRule{
		{
			Name:           "GITHUB_TOKEN",
			Placeholder:    "LOCKAI_SECRET_GITHUB_TOKEN",
			EnvVar:         "GITHUB_TOKEN",
			AllowedDomains: []string{"api.github.com"},
			HeaderName:     "Authorization",
			HeaderPrefix:   "Bearer ",
		},
	}
	p.SessionOverrides = map[string]*SessionPolicyOverride{
		"planner": {
			ReadOnlyWorkspace: true,
			AllowCapabilities: []string{"web.fetch", "git.status", "git.diff", "emit.response"},
			DenyCapabilities:  []string{"git.push", "export.artifact"},
		},
		"coder": {
			ReadOnlyWorkspace: false,
			AllowCapabilities: []string{"git.status", "git.diff", "git.push", "export.artifact"},
			DenyCapabilities:  []string{"web.fetch"},
		},
		"reviewer": {
			ReadOnlyWorkspace: true,
			AllowCapabilities: []string{"git.status", "git.diff", "emit.response"},
			DenyCapabilities:  []string{"git.push", "export.artifact", "web.fetch"},
		},
	}
	p.Normalize()
	return p
}

// BenchmarkCheckDomainAllow measures domain wildcard policy evaluation throughput
// (deny list scan, session override lookup, wildcard allow rule matching, and
// secret injection cross-check).
func BenchmarkCheckDomainAllow(b *testing.B) {
	eng := NewEngine(benchmarkDevPolicy(), nil)
	if dec := eng.CheckDomain("sb-bench", "sess-planner", "planner", "sub.docs.rs", "GET"); !dec.Allowed {
		b.Fatalf("expected sub.docs.rs to be allowed, got %+v", dec)
	}

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		dec := eng.CheckDomain("sb-bench", "sess-planner", "planner", "sub.docs.rs", "GET")
		if !dec.Allowed {
			b.Fatalf("unexpected deny: %+v", dec)
		}
	}
}

// BenchmarkCheckCapability measures capability evaluation throughput across
// per-role session overrides and active TTL-scoped live temporary grants.
func BenchmarkCheckCapability(b *testing.B) {
	eng := NewEngine(benchmarkDevPolicy(), nil)
	eng.AllowCapabilityLive("plugin.ci_status", time.Hour, "sess-coder", "operator", "benchmark live grant")

	if dec := eng.CheckCapability("sb-bench", "sess-coder", "coder", "git.push"); !dec.Allowed {
		b.Fatalf("expected git.push allowed for coder, got %+v", dec)
	}
	if dec := eng.CheckCapability("sb-bench", "sess-coder", "coder", "plugin.ci_status"); !dec.Allowed {
		b.Fatalf("expected plugin.ci_status allowed via live grant, got %+v", dec)
	}

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		var dec Decision
		if i&1 == 0 {
			dec = eng.CheckCapability("sb-bench", "sess-coder", "coder", "git.push")
		} else {
			dec = eng.CheckCapability("sb-bench", "sess-coder", "coder", "plugin.ci_status")
		}
		if !dec.Allowed {
			b.Fatalf("unexpected deny: %+v", dec)
		}
	}
}

// BenchmarkProveChange measures static Policy Prover evaluation speed when
// analyzing a realistic policy update diff.
func BenchmarkProveChange(b *testing.B) {
	current := benchmarkDevPolicy()
	proposed := current.Clone()
	proposed.Network.AllowDomains = append(proposed.Network.AllowDomains, DomainRule{
		Domain:       "*.crates.io",
		Methods:      []string{"GET"},
		MaxBodyBytes: 5 * 1024 * 1024,
	})
	proposed.Capabilities.Allow = append(proposed.Capabilities.Allow, "web.search")
	proposed.SessionOverrides["qa"] = &SessionPolicyOverride{
		ReadOnlyWorkspace: true,
		AllowCapabilities: []string{"git.status", "git.diff", "emit.response"},
		DenyCapabilities:  []string{"git.push"},
	}

	report := ProveChange(current, proposed)
	if report.HasCritical() {
		b.Fatalf("expected non-critical proof report, got %+v", report)
	}

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		rep := ProveChange(current, proposed)
		if rep.HasCritical() {
			b.Fatalf("unexpected critical finding: %+v", rep)
		}
	}
}
