package policy

import (
	"bufio"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestDefaultPolicyLeastPrivilege(t *testing.T) {
	p := DefaultPolicy()
	audit, err := NewAuditLog("", 100)
	if err != nil {
		t.Fatalf("NewAuditLog: %v", err)
	}
	eng := NewEngine(p, audit)

	if p.DefaultAction != "deny" {
		t.Fatalf("expected default_action=deny, got %q", p.DefaultAction)
	}
	if p.Network.DirectInternet {
		t.Fatalf("expected direct_internet=false by default")
	}
	if p.Git.AllowPush {
		t.Fatalf("expected git.allow_push=false by default")
	}

	// External domains denied by default.
	if dec := eng.CheckDomain("sb-1", "sess-1", "coder", "api.github.com", "GET"); dec.Allowed {
		t.Fatalf("expected api.github.com denied by default, got %+v", dec)
	}
	// Cloud metadata explicitly denied.
	if dec := eng.CheckDomain("sb-1", "sess-1", "coder", "169.254.169.254", "GET"); dec.Allowed {
		t.Fatalf("expected metadata IP denied, got %+v", dec)
	}

	// Internal bus/session/request capabilities allowed.
	for _, capName := range []string{"bus.publish", "bus.poll", "session.info", "request.submit"} {
		if dec := eng.CheckCapability("sb-1", "sess-1", "coder", capName); !dec.Allowed {
			t.Fatalf("expected %q allowed by default, got %+v", capName, dec)
		}
	}

	// Unknown/external capability denied by default.
	if dec := eng.CheckCapability("sb-1", "sess-1", "coder", "web.fetch"); dec.Allowed {
		t.Fatalf("expected web.fetch denied by default, got %+v", dec)
	}

	// Capabilities in require_approval return RequireApproval=true.
	dec := eng.CheckCapability("sb-1", "sess-1", "coder", "git.push")
	if dec.Allowed || !dec.RequireApproval {
		t.Fatalf("expected git.push denied with RequireApproval=true, got %+v", dec)
	}

	// Git push to main denied by default.
	if dec := eng.CheckGitPush("sb-1", "sess-1", "coder", "origin", "main"); dec.Allowed {
		t.Fatalf("expected git push to main denied, got %+v", dec)
	}
}

func TestYAMLAndJSONParsing(t *testing.T) {
	yamlPolicy := `
# Production sandbox policy for lock-ai
version: "v1"
name: coder-sandbox
default_action: deny # least privilege

filesystem:
  read_only_paths:
    - /usr/share/docs
  read_write_paths:
    - /workspace
  deny_paths: ["~/.ssh", "/etc/shadow"]
  allow_host_export: true
  export_dir: /exports

network:
  direct_internet: false
  rate_limit_per_min: 120
  deny_domains:
    - metadata.google.internal
  allow_domains:
    - domain: "api.github.com"
      methods: [GET, POST]
      max_body_bytes: 1048576
      inject_secrets: ["github_token"]
    - domain: '*.docs.rs'
      methods:
        - GET

capabilities:
  allow:
    - bus.*
    - session.*
    - request.*
    - web.fetch
    - plugin.*
  deny:
    - plugin.shell_exec
  require_approval: [git.push, export.artifact]
  max_concurrent: 8

git:
  allow_fetch: true
  allow_push: true
  allowed_remotes: [origin]
  allowed_branches: ["feat/*", "fix/*"]
  denied_branches: [main, master]

secrets:
  - name: github_token
    placeholder: LOCKAI_SECRET_GITHUB_TOKEN
    env_var: GITHUB_TOKEN
    allowed_domains: [api.github.com]
    header_name: Authorization
    header_prefix: "Bearer "

resources:
  max_cpus: 4
  memory_mb: 4096
  max_processes: 256
  max_disk_mb: 8192
  session_timeout_sec: 7200

session_overrides:
  reviewer:
    read_only_workspace: true
    allow_capabilities: [git.diff]
    deny_capabilities: [web.fetch]
    allow_domains:
      - domain: pkg.go.dev
        methods: [GET]
`
	dir := t.TempDir()
	yamlPath := filepath.Join(dir, "policy.yaml")
	if err := os.WriteFile(yamlPath, []byte(yamlPolicy), 0o600); err != nil {
		t.Fatalf("write yaml: %v", err)
	}

	parsedYAML, err := LoadPolicyFile(yamlPath)
	if err != nil {
		t.Fatalf("LoadPolicyFile(yaml): %v", err)
	}

	if parsedYAML.Name != "coder-sandbox" || parsedYAML.Version != "v1" || parsedYAML.DefaultAction != "deny" {
		t.Fatalf("unexpected header fields: %+v", parsedYAML)
	}
	if !parsedYAML.Filesystem.AllowHostExport || parsedYAML.Filesystem.ExportDir != "/exports" {
		t.Fatalf("unexpected filesystem: %+v", parsedYAML.Filesystem)
	}
	if len(parsedYAML.Network.AllowDomains) != 2 {
		t.Fatalf("expected 2 allow_domains, got %d: %+v", len(parsedYAML.Network.AllowDomains), parsedYAML.Network.AllowDomains)
	}
	if parsedYAML.Network.AllowDomains[0].Domain != "api.github.com" || parsedYAML.Network.AllowDomains[0].MaxBodyBytes != 1048576 {
		t.Fatalf("unexpected domain rule 0: %+v", parsedYAML.Network.AllowDomains[0])
	}
	if parsedYAML.Network.AllowDomains[1].Domain != "*.docs.rs" {
		t.Fatalf("unexpected domain rule 1: %+v", parsedYAML.Network.AllowDomains[1])
	}
	if len(parsedYAML.Secrets) != 1 || parsedYAML.Secrets[0].HeaderPrefix != "Bearer " {
		t.Fatalf("unexpected secrets: %+v", parsedYAML.Secrets)
	}
	if ov := parsedYAML.SessionOverrides["reviewer"]; ov == nil || !ov.ReadOnlyWorkspace || len(ov.AllowDomains) != 1 {
		t.Fatalf("unexpected session_overrides: %+v", parsedYAML.SessionOverrides)
	}

	// Round-trip through MarshalJSON -> LoadPolicyFile(.json).
	jsonBytes, err := MarshalJSON(parsedYAML)
	if err != nil {
		t.Fatalf("MarshalJSON: %v", err)
	}
	jsonPath := filepath.Join(dir, "policy.json")
	if err := os.WriteFile(jsonPath, jsonBytes, 0o600); err != nil {
		t.Fatalf("write json: %v", err)
	}
	parsedJSON, err := LoadPolicyFile(jsonPath)
	if err != nil {
		t.Fatalf("LoadPolicyFile(json): %v", err)
	}
	if parsedJSON.Name != parsedYAML.Name || len(parsedJSON.Network.AllowDomains) != len(parsedYAML.Network.AllowDomains) {
		t.Fatalf("JSON roundtrip mismatch: %+v vs %+v", parsedJSON, parsedYAML)
	}
}

func TestDomainWildcardsMethodsSecretsAndOverrides(t *testing.T) {
	p := DefaultPolicy()
	p.Network.DenyDomains = append(p.Network.DenyDomains, "evil.github.com", "*.internal.corp")
	p.Network.AllowDomains = []DomainRule{
		{Domain: "*.github.com", Methods: []string{"GET", "POST"}, InjectSecrets: []string{"gh"}},
		{Domain: "docs.rs", Methods: []string{"GET"}},
	}
	p.Secrets = []SecretRule{
		{
			Name:           "gh",
			Placeholder:    "LOCKAI_SECRET_GITHUB_TOKEN",
			EnvVar:         "GITHUB_TOKEN",
			AllowedDomains: []string{"api.github.com"},
			HeaderName:     "Authorization",
			HeaderPrefix:   "Bearer ",
		},
	}
	p.SessionOverrides = map[string]*SessionPolicyOverride{
		"researcher": {
			ReadOnlyWorkspace: true,
			AllowCapabilities: []string{"web.fetch"},
			DenyCapabilities:  []string{"bus.publish"},
			AllowDomains: []DomainRule{
				{Domain: "arxiv.org", Methods: []string{"GET"}},
			},
		},
	}

	eng := NewEngine(p, nil)

	// Subdomain wildcard matches api.github.com:443 (with port stripped) and injects secret.
	dec := eng.CheckDomain("sb1", "s1", "coder", "API.GITHUB.COM:443", "get")
	if !dec.Allowed {
		t.Fatalf("expected api.github.com allowed, got %+v", dec)
	}
	if len(dec.InjectSecrets) != 1 || dec.InjectSecrets[0] != "gh" {
		t.Fatalf("expected secret 'gh' injected, got %+v", dec.InjectSecrets)
	}

	// Bare domain does NOT match *.github.com.
	if dec := eng.CheckDomain("sb1", "s1", "coder", "github.com", "GET"); dec.Allowed {
		t.Fatalf("bare github.com must not match *.github.com")
	}

	// Deny always beats allow wildcard.
	if dec := eng.CheckDomain("sb1", "s1", "coder", "evil.github.com", "GET"); dec.Allowed {
		t.Fatalf("expected evil.github.com denied by deny_domains")
	}

	// Method restriction enforced.
	if dec := eng.CheckDomain("sb1", "s1", "coder", "docs.rs", "DELETE"); dec.Allowed {
		t.Fatalf("expected DELETE docs.rs denied")
	}
	if dec := eng.CheckDomain("sb1", "s1", "coder", "docs.rs", "GET"); !dec.Allowed {
		t.Fatalf("expected GET docs.rs allowed")
	}

	// SecretsForDomain returns only matching rules.
	if secs := eng.SecretsForDomain("api.github.com"); len(secs) != 1 || secs[0].Name != "gh" {
		t.Fatalf("expected 1 secret for api.github.com, got %+v", secs)
	}
	if secs := eng.SecretsForDomain("docs.rs"); len(secs) != 0 {
		t.Fatalf("expected 0 secrets for docs.rs, got %+v", secs)
	}

	// Session override by role.
	if dec := eng.CheckDomain("sb1", "s2", "researcher", "arxiv.org", "GET"); !dec.Allowed {
		t.Fatalf("expected researcher allowed arxiv.org")
	}
	if dec := eng.CheckDomain("sb1", "s1", "coder", "arxiv.org", "GET"); dec.Allowed {
		t.Fatalf("expected coder denied arxiv.org")
	}
	if dec := eng.CheckCapability("sb1", "s2", "researcher", "web.fetch"); !dec.Allowed {
		t.Fatalf("expected researcher allowed web.fetch")
	}
	if dec := eng.CheckCapability("sb1", "s2", "researcher", "bus.publish"); dec.Allowed {
		t.Fatalf("expected researcher denied bus.publish via session override")
	}

	// Summary exposes placeholders only (never raw env var names/values) and read_only_workspace.
	sum := eng.Summary("s2", "researcher")
	if ro, _ := sum["read_only_workspace"].(bool); !ro {
		t.Fatalf("expected read_only_workspace=true in summary: %+v", sum)
	}
	placeholders, _ := sum["secret_placeholders"].([]string)
	if len(placeholders) != 1 || placeholders[0] != "LOCKAI_SECRET_GITHUB_TOKEN" {
		t.Fatalf("unexpected secret placeholders: %+v", placeholders)
	}
}

func TestLiveHotReloadAndProver(t *testing.T) {
	eng := NewEngine(DefaultPolicy(), nil)

	var mu sync.Mutex
	var changedToVersion uint64
	eng.OnChange(func(old, next Policy, version uint64) {
		mu.Lock()
		changedToVersion = version
		mu.Unlock()
	})

	// 1. Safe incremental update (adds docs.rs and web.fetch -> medium risk, allowed).
	safeProposed := eng.Snapshot()
	safeProposed.Network.AllowDomains = append(safeProposed.Network.AllowDomains, DomainRule{Domain: "docs.rs", Methods: []string{"GET"}})
	safeProposed.Capabilities.Allow = append(safeProposed.Capabilities.Allow, "web.fetch")

	report, err := eng.UpdatePolicy(safeProposed, "operator", false)
	if err != nil {
		t.Fatalf("expected safe update to succeed, got err=%v report=%+v", err, report)
	}
	if report.MaxRisk != RiskMedium || !report.Safe {
		t.Fatalf("expected MaxRisk=medium Safe=true, got %+v", report)
	}
	if len(report.AddedDomains) != 1 || report.AddedDomains[0] != "docs.rs" {
		t.Fatalf("expected AddedDomains=[docs.rs], got %+v", report.AddedDomains)
	}
	if len(report.AddedCapabilities) != 1 || report.AddedCapabilities[0] != "web.fetch" {
		t.Fatalf("expected AddedCapabilities=[web.fetch], got %+v", report.AddedCapabilities)
	}
	if eng.Version() != 2 {
		t.Fatalf("expected version=2, got %d", eng.Version())
	}
	mu.Lock()
	gotVer := changedToVersion
	mu.Unlock()
	if gotVer != 2 {
		t.Fatalf("expected OnChange callback version=2, got %d", gotVer)
	}
	if dec := eng.CheckDomain("sb1", "s1", "coder", "docs.rs", "GET"); !dec.Allowed {
		t.Fatalf("expected docs.rs allowed after hot reload")
	}

	// 2. Critical risks must be rejected unless forceCritical=true.
	cases := []struct {
		name         string
		mutate       func(*Policy)
		expectedCode string
		expectedRisk RiskLevel
	}{
		{
			name:         "direct_internet",
			mutate:       func(p *Policy) { p.Network.DirectInternet = true },
			expectedCode: "DIRECT_INTERNET_ENABLED",
			expectedRisk: RiskCritical,
		},
		{
			name:         "wildcard_domain",
			mutate:       func(p *Policy) { p.Network.AllowDomains = append(p.Network.AllowDomains, DomainRule{Domain: "*"}) },
			expectedCode: "WILDCARD_DOMAIN",
			expectedRisk: RiskCritical,
		},
		{
			name:         "wildcard_capability",
			mutate:       func(p *Policy) { p.Capabilities.Allow = append(p.Capabilities.Allow, "*") },
			expectedCode: "WILDCARD_CAPABILITY",
			expectedRisk: RiskCritical,
		},
		{
			name: "secret_on_wildcard_domain",
			mutate: func(p *Policy) {
				p.Secrets = append(p.Secrets, SecretRule{
					Name:           "api_key",
					Placeholder:    "LOCKAI_SECRET_KEY",
					EnvVar:         "API_KEY",
					AllowedDomains: []string{"*.example.com"},
				})
			},
			expectedCode: "SECRET_WILDCARD_DOMAIN",
			expectedRisk: RiskCritical,
		},
		{
			name:         "sensitive_host_path_rw",
			mutate:       func(p *Policy) { p.Filesystem.ReadWritePaths = append(p.Filesystem.ReadWritePaths, "~/.ssh") },
			expectedCode: "SENSITIVE_HOST_PATH_RW",
			expectedRisk: RiskCritical,
		},
		{
			name:         "docker_sock_rw",
			mutate:       func(p *Policy) { p.Filesystem.ReadWritePaths = append(p.Filesystem.ReadWritePaths, "/var/run/docker.sock") },
			expectedCode: "SENSITIVE_HOST_PATH_RW",
			expectedRisk: RiskCritical,
		},
		{
			name:         "etc_rw",
			mutate:       func(p *Policy) { p.Filesystem.ReadWritePaths = append(p.Filesystem.ReadWritePaths, "/etc") },
			expectedCode: "SENSITIVE_HOST_PATH_RW",
			expectedRisk: RiskCritical,
		},
		{
			name:         "broad_tld_wildcard",
			mutate:       func(p *Policy) { p.Network.AllowDomains = append(p.Network.AllowDomains, DomainRule{Domain: "*.com"}) },
			expectedCode: "BROAD_WILDCARD_DOMAIN",
			expectedRisk: RiskCritical,
		},
		{
			name: "push_to_main",
			mutate: func(p *Policy) {
				p.Git.AllowPush = true
				p.Git.DeniedBranches = nil
			},
			expectedCode: "PROTECTED_BRANCH_PUSH",
			expectedRisk: RiskHigh,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			prop := eng.Snapshot()
			tc.mutate(&prop)
			rep := ProveChange(eng.Snapshot(), prop)
			if rep.MaxRisk != tc.expectedRisk {
				t.Fatalf("expected MaxRisk=%s, got %s (findings=%+v)", tc.expectedRisk, rep.MaxRisk, rep.Findings)
			}
			found := false
			for _, f := range rep.Findings {
				if f.Code == tc.expectedCode && f.Severity == tc.expectedRisk {
					found = true
					break
				}
			}
			if !found {
				t.Fatalf("expected finding %s/%s, got %+v", tc.expectedCode, tc.expectedRisk, rep.Findings)
			}

			if tc.expectedRisk == RiskCritical {
				_, err := eng.UpdatePolicy(prop, "operator", false)
				if !errors.Is(err, ErrCriticalPolicyBlocked) {
					t.Fatalf("expected ErrCriticalPolicyBlocked, got %v", err)
				}
			}
		})
	}

	// 3. forceCritical=true overrides critical block.
	risky := eng.Snapshot()
	risky.Network.DirectInternet = true
	rep, err := eng.UpdatePolicy(risky, "admin", true)
	if err != nil {
		t.Fatalf("expected forceCritical=true to succeed, got %v", err)
	}
	if !rep.HasCritical() || eng.Version() != 3 {
		t.Fatalf("unexpected state after forced update: version=%d report=%+v", eng.Version(), rep)
	}
}

func TestTempGrantTTLAndRevocation(t *testing.T) {
	eng := NewEngine(DefaultPolicy(), nil)
	now := time.Date(2026, 11, 29, 12, 0, 0, 0, time.UTC)
	eng.now = func() time.Time { return now }

	// Grant domain to session s1 for 5 minutes.
	gDom := eng.AllowDomainLive("pypi.org", []string{"GET"}, 5*time.Minute, "s1", "operator", "install pytest")
	if dec := eng.CheckDomain("sb1", "s1", "coder", "pypi.org", "GET"); !dec.Allowed {
		t.Fatalf("expected pypi.org allowed for s1")
	}
	// Other session s2 must NOT inherit session-scoped grant.
	if dec := eng.CheckDomain("sb1", "s2", "coder", "pypi.org", "GET"); dec.Allowed {
		t.Fatalf("expected pypi.org denied for s2")
	}
	// Wrong HTTP method denied.
	if dec := eng.CheckDomain("sb1", "s1", "coder", "pypi.org", "POST"); dec.Allowed {
		t.Fatalf("expected POST pypi.org denied")
	}

	// Grant capability git.push (which is in require_approval) at sandbox scope.
	gCap := eng.AllowCapabilityLive("git.push", 5*time.Minute, "", "operator", "one-time push")
	if dec := eng.CheckCapability("sb1", "s2", "coder", "git.push"); !dec.Allowed {
		t.Fatalf("expected git.push allowed by live TempGrant, got %+v", dec)
	}

	// Grant git_push for feat/auth branch (while main remains denied!).
	eng.AllowGitPushLive("origin:feat/*", 5*time.Minute, "", "operator", "push feature branch")
	if dec := eng.CheckGitPush("sb1", "s2", "coder", "origin", "feat/auth"); !dec.Allowed {
		t.Fatalf("expected git push feat/auth allowed by grant, got %+v", dec)
	}
	if dec := eng.CheckGitPush("sb1", "s2", "coder", "origin", "main"); dec.Allowed {
		t.Fatalf("expected protected branch main still denied, got %+v", dec)
	}

	// Revoke capability grant immediately.
	if !eng.RevokeGrant(gCap.ID) {
		t.Fatalf("expected RevokeGrant to return true")
	}
	if dec := eng.CheckCapability("sb1", "s2", "coder", "git.push"); dec.Allowed || !dec.RequireApproval {
		t.Fatalf("expected git.push back to RequireApproval after revoke, got %+v", dec)
	}

	// Advance clock past 5 minutes -> domain grant expires automatically!
	now = now.Add(6 * time.Minute)
	if dec := eng.CheckDomain("sb1", "s1", "coder", "pypi.org", "GET"); dec.Allowed {
		t.Fatalf("expected pypi.org grant expired after TTL")
	}
	if active := eng.ListGrants(); len(active) != 0 {
		t.Fatalf("expected 0 active grants after expiry, got %+v (first was %s)", active, gDom.ID)
	}
}

func TestAuditLogRingFileAndStreaming(t *testing.T) {
	dir := t.TempDir()
	logPath := filepath.Join(dir, "audit.jsonl")

	audit, err := NewAuditLog(logPath, 5)
	if err != nil {
		t.Fatalf("NewAuditLog: %v", err)
	}
	defer audit.Close()

	ch, unsub := audit.Subscribe()
	defer unsub()

	eng := NewEngine(DefaultPolicy(), audit)
	for i := 0; i < 8; i++ {
		eng.CheckDomain("sb1", "s1", "coder", "example.com", "GET")
	}

	// Ring buffer capped at 5.
	recent := audit.Recent(10)
	if len(recent) != 5 {
		t.Fatalf("expected 5 buffered events, got %d", len(recent))
	}
	recent2 := audit.Recent(2)
	if len(recent2) != 2 {
		t.Fatalf("expected 2 recent events, got %d", len(recent2))
	}

	// Subscriber received events in real time.
	received := 0
	for i := 0; i < 8; i++ {
		select {
		case ev := <-ch:
			if ev.Action != "network.domain" || ev.Decision != AuditDecisionDeny {
				t.Fatalf("unexpected streamed audit event: %+v", ev)
			}
			received++
		case <-time.After(time.Second):
			t.Fatalf("timed out waiting for streamed event %d", i)
		}
	}
	if received != 8 {
		t.Fatalf("expected 8 streamed events, got %d", received)
	}

	// Unsubscribe closes cleanly.
	unsub()
	if _, ok := <-ch; ok {
		t.Fatalf("expected subscriber channel closed after unsub")
	}

	// Verify JSONL file has all 8 valid JSON lines.
	f, err := os.Open(logPath)
	if err != nil {
		t.Fatalf("open audit file: %v", err)
	}
	defer f.Close()
	scanner := bufio.NewScanner(f)
	lineCount := 0
	for scanner.Scan() {
		var ev AuditEvent
		if err := json.Unmarshal(scanner.Bytes(), &ev); err != nil {
			t.Fatalf("invalid jsonl line %d: %v", lineCount, err)
		}
		if !strings.Contains(ev.Target, "example.com") {
			t.Fatalf("unexpected target in jsonl: %+v", ev)
		}
		lineCount++
	}
	if lineCount != 8 {
		t.Fatalf("expected 8 JSONL lines, got %d", lineCount)
	}
}

func TestAdversarialYAMLDepthSizeAndErrorRedaction(t *testing.T) {
	// 1. 500-deep nested flow sequence [[[[...]]]] must return a clean error without stack overflow.
	deepFlow := strings.Repeat("[", 500) + "1" + strings.Repeat("]", 500)
	if _, err := ParsePolicy([]byte("name: "+deepFlow+"\n"), "yaml"); err == nil {
		t.Fatalf("expected error for 500-deep nested YAML flow sequence, got nil")
	}

	// Deeply nested block mappings (> MaxYAMLDepth) must return a clean error.
	var deepMap strings.Builder
	for i := 0; i < MaxYAMLDepth+20; i++ {
		deepMap.WriteString(strings.Repeat("  ", i))
		deepMap.WriteString("k:\n")
	}
	if _, err := ParsePolicy([]byte(deepMap.String()), "yaml"); err == nil {
		t.Fatalf("expected error for deeply nested YAML block mappings, got nil")
	}

	// Deeply nested inline lists "- - - ..." must return a clean error without O(N^2) blowup.
	deepInlineList := strings.Repeat("- ", MaxYAMLDepth+20) + "x\n"
	if _, err := ParsePolicy([]byte(deepInlineList), "yaml"); err == nil {
		t.Fatalf("expected error for deeply nested inline YAML list, got nil")
	}

	// 2. Policy exceeding MaxPolicyBytes (1 MiB) must be rejected cleanly by both ParsePolicy and LoadPolicyFile.
	oversized := make([]byte, MaxPolicyBytes+128)
	for i := range oversized {
		oversized[i] = 'a'
	}
	if _, err := ParsePolicy(oversized, "yaml"); err == nil {
		t.Fatalf("expected ParsePolicy to reject policy exceeding MaxPolicyBytes")
	}
	oversizedPath := filepath.Join(t.TempDir(), "huge.yaml")
	if err := os.WriteFile(oversizedPath, oversized, 0o600); err != nil {
		t.Fatalf("write oversized file: %v", err)
	}
	if _, err := LoadPolicyFile(oversizedPath); err == nil {
		t.Fatalf("expected LoadPolicyFile to reject file exceeding MaxPolicyBytes")
	}

	// 3. LoadPolicyFile must NOT echo raw file lines in error messages (prevents host file disclosure).
	const secretLine = "root:$6$SUPER_SECRET_SHADOW_HASH_VALUE:19000:0:99999:7:::"
	fakeShadowPath := filepath.Join(t.TempDir(), "shadow")
	if err := os.WriteFile(fakeShadowPath, []byte(secretLine+"\n"), 0o600); err != nil {
		t.Fatalf("write fake shadow: %v", err)
	}
	_, err := LoadPolicyFile(fakeShadowPath)
	if err == nil {
		t.Fatalf("expected LoadPolicyFile to fail on non-policy file")
	}
	if strings.Contains(err.Error(), "SUPER_SECRET_SHADOW_HASH_VALUE") {
		t.Fatalf("LoadPolicyFile leaked raw file contents in error: %v", err)
	}

	// Also test a key: value non-policy file to verify unknown field names are not leaked.
	const secretKeyLine = "SUPER_SECRET_API_KEY_NAME: some_secret_value\n"
	fakeKVPath := filepath.Join(t.TempDir(), "env.yaml")
	if err := os.WriteFile(fakeKVPath, []byte(secretKeyLine), 0o600); err != nil {
		t.Fatalf("write fake kv file: %v", err)
	}
	_, err = LoadPolicyFile(fakeKVPath)
	if err == nil {
		t.Fatalf("expected LoadPolicyFile to fail on unknown field file")
	}
	if strings.Contains(err.Error(), "SUPER_SECRET_API_KEY_NAME") || strings.Contains(err.Error(), "some_secret_value") {
		t.Fatalf("LoadPolicyFile leaked raw key/value contents in error: %v", err)
	}
}

func TestAdversarialDomainMatchingGitRemotesAndSecrets(t *testing.T) {
	// 1. [::1] in DenyDomains must block [::1]:7700 and ::1; *.example.com must NOT match .example.com.
	p := DefaultPolicy()
	p.Network.DirectInternet = true
	p.Network.DenyDomains = append(p.Network.DenyDomains, "[::1]")
	eng := NewEngine(p, nil)

	if dec := eng.CheckDomain("sb1", "s1", "coder", "[::1]:7700", "GET"); dec.Allowed {
		t.Fatalf("expected [::1]:7700 denied by [::1] in deny_domains, got %+v", dec)
	}
	if dec := eng.CheckDomain("sb1", "s1", "coder", "::1", "GET"); dec.Allowed {
		t.Fatalf("expected ::1 denied by [::1] in deny_domains, got %+v", dec)
	}
	if MatchDomain("*.example.com", ".example.com") {
		t.Fatalf("*.example.com must NOT match .example.com")
	}
	if MatchDomain("*.example.com", "a..example.com") {
		t.Fatalf("*.example.com must NOT match a..example.com")
	}
	if MatchDomain("*.example.com", "sub.example.com..") {
		t.Fatalf("*.example.com must NOT match double-trailing-dot host")
	}
	if !MatchDomain("*.example.com", "sub.example.com.") {
		t.Fatalf("*.example.com should match valid FQDN sub.example.com.")
	}

	// 2. git_push bare-branch TempGrant must still enforce AllowedRemotes.
	gitPol := DefaultPolicy()
	gitPol.Git.AllowedRemotes = []string{"origin"}
	gitEng := NewEngine(gitPol, nil)
	gitEng.AllowGitPushLive("feat/auth", 5*time.Minute, "", "operator", "bare branch grant")

	if dec := gitEng.CheckGitPush("sb1", "s1", "coder", "evil", "feat/auth"); dec.Allowed {
		t.Fatalf("expected bare-branch TempGrant to STILL enforce AllowedRemotes and block remote 'evil', got %+v", dec)
	}
	if dec := gitEng.CheckGitPush("sb1", "s1", "coder", "origin", "feat/auth"); !dec.Allowed {
		t.Fatalf("expected bare-branch TempGrant to allow remote 'origin', got %+v", dec)
	}

	// 3. DomainRule.InjectSecrets must intersect with SecretRule.AllowedDomains.
	secPol := DefaultPolicy()
	secPol.Network.AllowDomains = []DomainRule{
		{
			Domain:        "*.github.com",
			Methods:       []string{"GET"},
			InjectSecrets: []string{"gh_token"},
		},
	}
	secPol.Secrets = []SecretRule{
		{
			Name:           "gh_token",
			Placeholder:    "LOCKAI_SECRET_GH",
			EnvVar:         "GH_TOKEN",
			AllowedDomains: []string{"api.github.com"},
		},
	}
	secEng := NewEngine(secPol, nil)

	decAllowed := secEng.CheckDomain("sb1", "s1", "coder", "api.github.com", "GET")
	if !decAllowed.Allowed || len(decAllowed.InjectSecrets) != 1 || decAllowed.InjectSecrets[0] != "gh_token" {
		t.Fatalf("expected gh_token injected for api.github.com, got %+v", decAllowed)
	}
	decExcluded := secEng.CheckDomain("sb1", "s1", "coder", "gist.github.com", "GET")
	if !decExcluded.Allowed {
		t.Fatalf("expected gist.github.com allowed by *.github.com, got %+v", decExcluded)
	}
	if len(decExcluded.InjectSecrets) != 0 {
		t.Fatalf("expected gh_token NOT injected for gist.github.com (excluded by SecretRule.AllowedDomains), got %+v", decExcluded.InjectSecrets)
	}

	// 4. AddGrant rejects bare "*" and "*.*", while allowing scoped prefix globs like "plugin.*".
	grantEng := NewEngine(DefaultPolicy(), nil)
	if g := grantEng.AllowDomainLive("*", nil, time.Minute, "", "op", "bad"); g.ID != "" {
		t.Fatalf("expected bare '*' domain grant rejected, got %+v", g)
	}
	if g := grantEng.AllowDomainLive("*.*", nil, time.Minute, "", "op", "bad"); g.ID != "" {
		t.Fatalf("expected '*.*' domain grant rejected, got %+v", g)
	}
	if g := grantEng.AllowCapabilityLive("*", time.Minute, "", "op", "bad"); g.ID != "" {
		t.Fatalf("expected bare '*' capability grant rejected, got %+v", g)
	}
	if g := grantEng.AllowCapabilityLive("plugin.*", time.Minute, "", "op", "ok"); g.ID == "" {
		t.Fatalf("expected scoped 'plugin.*' capability grant accepted")
	}
	if len(grantEng.ListGrants()) != 1 {
		t.Fatalf("expected only 1 valid grant active, got %+v", grantEng.ListGrants())
	}

	// 5. NetworkPolicy new fields parse and clone cleanly.
	netPol, err := ParsePolicy([]byte(`
version: v1
default_action: deny
network:
  direct_internet: false
  allow_private_ips: true
  allowed_connect_ports: [443, 8443]
`), "yaml")
	if err != nil {
		t.Fatalf("ParsePolicy network fields: %v", err)
	}
	if !netPol.Network.AllowPrivateIPs || len(netPol.Network.AllowedConnectPorts) != 2 || netPol.Network.AllowedConnectPorts[1] != 8443 {
		t.Fatalf("unexpected parsed network policy: %+v", netPol.Network)
	}
	cloned := netPol.Clone()
	cloned.Network.AllowedConnectPorts[0] = 9999
	if netPol.Network.AllowedConnectPorts[0] != 443 {
		t.Fatalf("Policy.Clone did not deep-copy AllowedConnectPorts")
	}
}

func TestAdversarialProverFindings(t *testing.T) {
	base := DefaultPolicy()

	cases := []struct {
		name         string
		mutate       func(*Policy)
		expectedCode string
	}{
		{
			name: "run_docker_sock_rw",
			mutate: func(p *Policy) {
				p.Filesystem.ReadWritePaths = append(p.Filesystem.ReadWritePaths, "/run/docker.sock")
			},
			expectedCode: "SENSITIVE_HOST_PATH_RW",
		},
		{
			name: "run_docker_sock_ro",
			mutate: func(p *Policy) {
				p.Filesystem.ReadOnlyPaths = append(p.Filesystem.ReadOnlyPaths, "/run/docker.sock")
			},
			expectedCode: "SENSITIVE_HOST_PATH_RO",
		},
		{
			name: "etc_shadow_ro",
			mutate: func(p *Policy) {
				p.Filesystem.ReadOnlyPaths = append(p.Filesystem.ReadOnlyPaths, "/etc/shadow")
			},
			expectedCode: "SENSITIVE_HOST_PATH_RO",
		},
		{
			name: "proc_ro",
			mutate: func(p *Policy) {
				p.Filesystem.ReadOnlyPaths = append(p.Filesystem.ReadOnlyPaths, "/proc")
			},
			expectedCode: "SENSITIVE_HOST_PATH_RO",
		},
		{
			name: "sys_ro",
			mutate: func(p *Policy) {
				p.Filesystem.ReadOnlyPaths = append(p.Filesystem.ReadOnlyPaths, "/sys")
			},
			expectedCode: "SENSITIVE_HOST_PATH_RO",
		},
		{
			name: "sensitive_export_dir",
			mutate: func(p *Policy) {
				p.Filesystem.AllowHostExport = true
				p.Filesystem.ExportDir = "~/.ssh"
			},
			expectedCode: "SENSITIVE_EXPORT_DIR",
		},
		{
			name: "domain_rule_inject_secrets_wildcard",
			mutate: func(p *Policy) {
				p.Secrets = append(p.Secrets, SecretRule{
					Name:           "gh_token",
					Placeholder:    "LOCKAI_SECRET_GH",
					EnvVar:         "GH_TOKEN",
					AllowedDomains: []string{"api.github.com"},
				})
				p.Network.AllowDomains = append(p.Network.AllowDomains, DomainRule{
					Domain:        "*.github.com",
					Methods:       []string{"GET"},
					InjectSecrets: []string{"gh_token"},
				})
			},
			expectedCode: "SECRET_WILDCARD_DOMAIN",
		},
		{
			name: "domain_rule_inject_secrets_mismatched_domain",
			mutate: func(p *Policy) {
				p.Secrets = append(p.Secrets, SecretRule{
					Name:           "gh_token",
					Placeholder:    "LOCKAI_SECRET_GH",
					EnvVar:         "GH_TOKEN",
					AllowedDomains: []string{"api.github.com"},
				})
				p.Network.AllowDomains = append(p.Network.AllowDomains, DomainRule{
					Domain:        "evil.example.com",
					Methods:       []string{"GET"},
					InjectSecrets: []string{"gh_token"},
				})
			},
			expectedCode: "SECRET_DOMAIN_MISMATCH",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			prop := base.Clone()
			tc.mutate(&prop)
			rep := ProveChange(base, prop)
			if !rep.HasCritical() || rep.MaxRisk != RiskCritical {
				t.Fatalf("expected critical finding for %s, got MaxRisk=%s findings=%+v", tc.name, rep.MaxRisk, rep.Findings)
			}
			found := false
			for _, f := range rep.Findings {
				if f.Code == tc.expectedCode && f.Severity == RiskCritical {
					found = true
					break
				}
			}
			if !found {
				t.Fatalf("expected finding code %q with critical severity, got %+v", tc.expectedCode, rep.Findings)
			}
		})
	}
}

func TestSecurityWildcardNeverMatchesLiteralIPAndPrivateIPGating(t *testing.T) {
	// 1. Wildcard patterns must NEVER match literal IP addresses.
	for _, tc := range [][2]string{
		{"*", "127.0.0.1"},
		{"*", "10.0.0.1"},
		{"*", "8.8.8.8"},
		{"*", "::1"},
		{"*.1", "127.0.0.1"},
		{"*.0.0.1", "127.0.0.1"},
	} {
		if MatchDomain(tc[0], tc[1]) {
			t.Fatalf("MatchDomain(%q, %q) must be false (literal IPs never match wildcards)", tc[0], tc[1])
		}
	}
	// Exact IP rules still match (including canonical IPv4-mapped IPv6 comparison).
	if !MatchDomain("127.0.0.1", "127.0.0.1") {
		t.Fatalf("exact literal IP match 127.0.0.1 must succeed")
	}
	if !MatchDomain("169.254.169.254", "::ffff:169.254.169.254") {
		t.Fatalf("IPv4-mapped IPv6 metadata address must match IPv4 deny rule")
	}

	// 2. DirectInternet=true with AllowPrivateIPs=false blocks private/loopback literal IPs
	// unless explicitly listed as an exact literal-IP rule.
	p := DefaultPolicy()
	p.Network.DirectInternet = true
	p.Network.AllowPrivateIPs = false
	p.Network.AllowDomains = []DomainRule{
		{Domain: "*"},
		{Domain: "127.0.0.1"},
	}
	eng := NewEngine(p, nil)

	if dec := eng.CheckDomain("sb1", "s1", "coder", "127.0.0.1", "GET"); !dec.Allowed {
		t.Fatalf("expected explicit exact 127.0.0.1 rule to remain allowed, got %+v", dec)
	}
	for _, priv := range []string{
		"10.0.0.5", "192.168.1.1", "172.16.0.1", "::1", "::ffff:10.0.0.5",
		"198.18.0.1", "64:ff9b::127.0.0.1", "64:ff9b:1::10.0.0.1",
		"2002:7f00:0001::1", "fec0::1", "::127.0.0.1",
	} {
		if dec := eng.CheckDomain("sb1", "s1", "coder", priv, "GET"); dec.Allowed {
			t.Fatalf("expected private/loopback IP %q blocked when AllowPrivateIPs=false, got %+v", priv, dec)
		}
	}

	// 3. Setting AllowPrivateIPs=true permits private IPs under DirectInternet=true.
	p2 := p.Clone()
	p2.Network.AllowPrivateIPs = true
	eng2 := NewEngine(p2, nil)
	if dec := eng2.CheckDomain("sb1", "s1", "coder", "10.0.0.5", "GET"); !dec.Allowed {
		t.Fatalf("expected 10.0.0.5 allowed when DirectInternet=true and AllowPrivateIPs=true, got %+v", dec)
	}
}

func TestSecurityRound2GrantAndProverHardening(t *testing.T) {
	// 1. ValidateGrant MUST reject <remote>:* and empty branch patterns.
	for _, bad := range []string{"*", "origin:*", "origin: *", "origin:", "upstream:**"} {
		if err := ValidateGrant(TempGrant{Kind: GrantKindGitPush, Target: bad}); err == nil {
			t.Fatalf("expected ValidateGrant to reject git_push target %q", bad)
		}
	}
	if err := ValidateGrant(TempGrant{Kind: GrantKindGitPush, Target: "origin:feat/safe"}); err != nil {
		t.Fatalf("expected ValidateGrant to allow origin:feat/safe, got %v", err)
	}

	// 2. Prover flags allow_private_ips, allow_host_export, and sensitive host paths + ancestors.
	base := DefaultPolicy()

	privPol := base.Clone()
	privPol.Network.AllowPrivateIPs = true
	repPriv := ProveChange(base, privPol)
	if repPriv.MaxRisk != RiskHigh {
		t.Fatalf("expected RiskHigh for allow_private_ips, got %s (%+v)", repPriv.MaxRisk, repPriv.Findings)
	}

	expPol := base.Clone()
	expPol.Filesystem.AllowHostExport = true
	repExp := ProveChange(base, expPol)
	if repExp.MaxRisk != RiskHigh {
		t.Fatalf("expected RiskHigh for allow_host_export, got %s (%+v)", repExp.MaxRisk, repExp.Findings)
	}

	for _, pth := range []string{"~", "/home", "/Users", "/run", "/var"} {
		p := base.Clone()
		p.Filesystem.ReadOnlyPaths = append(p.Filesystem.ReadOnlyPaths, pth)
		rep := ProveChange(base, p)
		if !rep.HasCritical() {
			t.Fatalf("expected critical finding for sensitive host path %q, got %+v", pth, rep.Findings)
		}
	}
}

func TestSecurityRound3GitPushSlashValidationAndProverHardening(t *testing.T) {
	// 1. ValidateGrant rejects both remote:branch and remote/branch wildcard-only targets.
	for _, bad := range []string{
		"*", "**", "origin:*", "origin:**", "origin:",
		"origin/*", "origin/**", "origin/", "*/*", "*/**", "*/main", "/main",
	} {
		if err := ValidateGrant(TempGrant{Kind: GrantKindGitPush, Target: bad}); err == nil {
			t.Fatalf("expected ValidateGrant to reject git_push target %q", bad)
		}
	}
	for _, good := range []string{"origin:feat/*", "origin:feat/safe", "origin/feat/safe", "feat/auth"} {
		if err := ValidateGrant(TempGrant{Kind: GrantKindGitPush, Target: good}); err != nil {
			t.Fatalf("expected ValidateGrant to allow git_push target %q, got %v", good, err)
		}
	}

	base := DefaultPolicy()

	// 2. Prover flags non-443 entries in network.allowed_connect_ports.
	portPol := base.Clone()
	portPol.Network.AllowedConnectPorts = []int{443, 8443}
	repPort := ProveChange(base, portPol)
	if repPort.MaxRisk != RiskHigh {
		t.Fatalf("expected RiskHigh for non-443 allowed_connect_ports, got %s (%+v)", repPort.MaxRisk, repPort.Findings)
	}

	// 3. Prover flags relative paths and /var/lib/lockai & /etc/lockai as critical.
	for _, badPath := range []string{"../etc/shadow", ".ssh", "relative/dir", "/var/lib/lockai", "/etc/lockai", "/boot"} {
		p := base.Clone()
		p.Filesystem.ReadOnlyPaths = append(p.Filesystem.ReadOnlyPaths, badPath)
		rep := ProveChange(base, p)
		if !rep.HasCritical() {
			t.Fatalf("expected critical finding for path %q, got %+v", badPath, rep.Findings)
		}
	}

	// 4. Generalized two-label ccTLD wildcard detection.
	for _, broad := range []string{"*.co.nz", "*.com.sg", "*.org.au", "*.gob.mx", "*.gouv.fr", "*.co.kr"} {
		if !isBroadWildcardDomain(broad) {
			t.Fatalf("expected %q flagged as broad two-label ccTLD wildcard", broad)
		}
	}
	for _, safe := range []string{"*.docs.rs", "*.example.de", "*.api.github.com"} {
		if isBroadWildcardDomain(safe) {
			t.Fatalf("expected %q NOT flagged as broad wildcard", safe)
		}
	}
}

func TestSecurityRound4PrivateIPProverAndGrantValidation(t *testing.T) {
	base := DefaultPolicy()

	// 1. ProveChange classifies literal private/loopback/link-local IPs in allow_domains as RiskHigh.
	for _, privIP := range []string{"127.0.0.1", "10.0.0.1", "192.168.1.10", "169.254.169.254", "::1"} {
		prop := base.Clone()
		prop.Network.AllowDomains = append(prop.Network.AllowDomains, DomainRule{Domain: privIP})
		rep := ProveChange(base, prop)
		if rep.MaxRisk != RiskHigh || rep.Safe {
			t.Fatalf("expected RiskHigh/Safe=false for private IP %q in allow_domains, got MaxRisk=%s Safe=%v findings=%+v",
				privIP, rep.MaxRisk, rep.Safe, rep.Findings)
		}
		foundCode := false
		for _, f := range rep.Findings {
			if f.Code == "PRIVATE_IP_DOMAIN" && f.Severity == RiskHigh {
				foundCode = true
				break
			}
		}
		if !foundCode {
			t.Fatalf("expected PRIVATE_IP_DOMAIN RiskHigh finding for %q, got %+v", privIP, rep.Findings)
		}
	}

	// 2. ValidateGrant & AddGrantChecked reject private/loopback/link-local IPs when AllowPrivateIPs=false.
	eng := NewEngine(DefaultPolicy(), nil)
	for _, privIP := range []string{"127.0.0.1", "10.0.0.5", "169.254.169.254", "::1"} {
		g := TempGrant{Kind: GrantKindDomain, Target: privIP}
		if err := ValidateGrant(g); err == nil {
			t.Fatalf("expected ValidateGrant to reject private IP %q", privIP)
		}
		if _, err := eng.AddGrantChecked(g); err == nil {
			t.Fatalf("expected AddGrantChecked to reject private IP %q when AllowPrivateIPs=false", privIP)
		}
	}

	// 3. When AllowPrivateIPs=true, explicit private IP grants are permitted.
	polPriv := DefaultPolicy()
	polPriv.Network.AllowPrivateIPs = true
	engPriv := NewEngine(polPriv, nil)
	if _, err := engPriv.AddGrantChecked(TempGrant{Kind: GrantKindDomain, Target: "127.0.0.1"}); err != nil {
		t.Fatalf("expected AddGrantChecked to accept 127.0.0.1 when AllowPrivateIPs=true, got %v", err)
	}
}

func TestSecurityRound5IPRangeAlignmentWithNetguard(t *testing.T) {
	pol := DefaultPolicy()
	pol.Network.DirectInternet = true
	pol.Network.AllowPrivateIPs = false
	eng := NewEngine(pol, nil)

	for _, blockedIP := range []string{
		"0.0.0.0",
		"0.1.2.3",
		"224.0.0.1",
		"239.255.255.250",
		"255.255.255.255",
		"ff02::1",
	} {
		if dec := eng.CheckDomain("sb-r5", "s1", "coder", blockedIP, "GET"); dec.Allowed {
			t.Fatalf("expected special/multicast/broadcast IP %q blocked when AllowPrivateIPs=false, got %+v", blockedIP, dec)
		}
		if err := ValidateGrant(TempGrant{Kind: GrantKindDomain, Target: blockedIP}); err == nil {
			t.Fatalf("expected ValidateGrant to reject special/multicast/broadcast IP %q", blockedIP)
		}
	}

	if dec := eng.CheckDomain("sb-r5", "s1", "coder", "93.184.216.34", "GET"); !dec.Allowed {
		t.Fatalf("expected public IP 93.184.216.34 allowed under DirectInternet=true, got %+v", dec)
	}
}
