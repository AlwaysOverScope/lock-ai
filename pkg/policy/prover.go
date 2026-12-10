package policy

import (
	"fmt"
	"path"
	"sort"
	"strings"
)

// RiskLevel classifies the severity of a static policy analysis finding.
type RiskLevel string

const (
	RiskLow      RiskLevel = "low"
	RiskMedium   RiskLevel = "medium"
	RiskHigh     RiskLevel = "high"
	RiskCritical RiskLevel = "critical"
)

// RiskRank returns a numeric ordering for comparing risk levels.
func RiskRank(r RiskLevel) int {
	switch r {
	case RiskCritical:
		return 4
	case RiskHigh:
		return 3
	case RiskMedium:
		return 2
	case RiskLow:
		return 1
	default:
		return 0
	}
}

// Finding represents a single risk or change detected by the policy prover.
type Finding struct {
	Severity RiskLevel `json:"severity"`
	Code     string    `json:"code"`
	Message  string    `json:"message"`
	Field    string    `json:"field"`
}

// ProofReport is the static safety proof produced before applying a policy change.
type ProofReport struct {
	Safe              bool      `json:"safe"`
	MaxRisk           RiskLevel `json:"max_risk"`
	Findings          []Finding `json:"findings"`
	AddedDomains      []string  `json:"added_domains,omitempty"`
	AddedCapabilities []string  `json:"added_capabilities,omitempty"`
	Summary           string    `json:"summary"`
}

// HasCritical reports whether any critical finding was raised.
func (r ProofReport) HasCritical() bool {
	return r.MaxRisk == RiskCritical
}

var sensitiveHostPaths = []string{
	"/",
	"~",
	"/home",
	"/Users",
	"/boot",
	"/etc/shadow",
	"/etc/sudoers",
	"/etc/lockai",
	"/etc",
	"/root",
	"~/.ssh",
	"~/.aws",
	"~/.gnupg",
	"~/.kube",
	"~/.docker",
	"/var/lib/lockai",
	"/var/run/docker.sock",
	"/run/docker.sock",
	"/run",
	"/var/run",
	"/proc",
	"/sys",
	"/dev",
}

var broadTwoLabelTLDs = map[string]bool{
	"co.uk":  true,
	"org.uk": true,
	"ac.uk":  true,
	"gov.uk": true,
	"com.au": true,
	"co.jp":  true,
	"com.br": true,
	"co.in":  true,
	"com.cn": true,
}

var commonTwoLabelSLDs = map[string]bool{
	"ac":   true,
	"asn":  true,
	"biz":  true,
	"co":   true,
	"com":  true,
	"ed":   true,
	"edu":  true,
	"firm": true,
	"gen":  true,
	"go":   true,
	"gob":  true,
	"gouv": true,
	"gov":  true,
	"gr":   true,
	"gv":   true,
	"id":   true,
	"in":   true,
	"ind":  true,
	"info": true,
	"int":  true,
	"lg":   true,
	"ltd":  true,
	"me":   true,
	"mil":  true,
	"ne":   true,
	"net":  true,
	"nic":  true,
	"nom":  true,
	"or":   true,
	"org":  true,
	"plc":  true,
	"priv": true,
	"res":  true,
	"sch":  true,
	"web":  true,
}

// ProveChange statically analyzes a proposed Policy (and its diff against current)
// to detect privilege escalations, overly broad wildcards, secret exfiltration risks,
// and sensitive host filesystem exposure.
func ProveChange(current, proposed Policy) ProofReport {
	current.Normalize()
	proposed.Normalize()

	report := ProofReport{
		Safe:     true,
		MaxRisk:  RiskLow,
		Findings: make([]Finding, 0),
	}

	addFinding := func(sev RiskLevel, code, field, msg string) {
		report.Findings = append(report.Findings, Finding{
			Severity: sev,
			Code:     code,
			Message:  msg,
			Field:    field,
		})
		if RiskRank(sev) > RiskRank(report.MaxRisk) {
			report.MaxRisk = sev
		}
		if sev == RiskCritical || sev == RiskHigh {
			report.Safe = false
		}
	}

	// 1. Default action check.
	if proposed.DefaultAction != "deny" {
		addFinding(
			RiskCritical,
			"DEFAULT_ACTION_NOT_DENY",
			"default_action",
			fmt.Sprintf("default_action is %q; least-privilege requires \"deny\"", proposed.DefaultAction),
		)
	}

	// 2. Direct internet egress bypasses host-mediated domain filtering.
	if proposed.Network.DirectInternet {
		addFinding(
			RiskCritical,
			"DIRECT_INTERNET_ENABLED",
			"network.direct_internet",
			"direct_internet is true; sandboxes must not have unrestricted direct internet access",
		)
	}
	if proposed.Network.AllowPrivateIPs {
		addFinding(
			RiskHigh,
			"ALLOW_PRIVATE_IPS_ENABLED",
			"network.allow_private_ips",
			"allow_private_ips is true; permits outbound access to private/loopback IP ranges",
		)
	}
	for i, port := range proposed.Network.AllowedConnectPorts {
		if port != 443 {
			addFinding(
				RiskHigh,
				"NON_443_CONNECT_PORT",
				fmt.Sprintf("network.allowed_connect_ports[%d]", i),
				fmt.Sprintf("allowed_connect_ports permits non-443 CONNECT tunnel port %d", port),
			)
		}
	}

	// 3. Domain rules (global + session overrides): wildcard checks & diff.
	curDomains := make(map[string]bool)
	for _, d := range current.Network.AllowDomains {
		curDomains[normalizeDomainPattern(d.Domain)] = true
	}
	for _, ov := range current.SessionOverrides {
		if ov == nil {
			continue
		}
		for _, d := range ov.AllowDomains {
			curDomains[normalizeDomainPattern(d.Domain)] = true
		}
	}

	// Index proposed secrets for DomainRule.InjectSecrets cross-checking.
	secretByName := make(map[string]SecretRule, len(proposed.Secrets))
	for _, sec := range proposed.Secrets {
		if sec.Name != "" {
			secretByName[sec.Name] = sec
		}
	}

	addedDomainSet := make(map[string]bool)
	checkDomainRule := func(field string, dr DomainRule) {
		dom := normalizeDomainPattern(dr.Domain)
		if dom == "" {
			return
		}
		if dom == "*" || dom == "*.*" {
			addFinding(
				RiskCritical,
				"WILDCARD_DOMAIN",
				field,
				fmt.Sprintf("wildcard domain %q grants unrestricted outbound access", dr.Domain),
			)
		} else if isBroadWildcardDomain(dom) {
			addFinding(
				RiskCritical,
				"BROAD_WILDCARD_DOMAIN",
				field,
				fmt.Sprintf("broad subdomain wildcard %q matches an entire TLD", dr.Domain),
			)
		} else if ip, isIP := parseLiteralIP(dom); isIP && isPrivateOrLoopbackIPAddr(ip) {
			addFinding(
				RiskHigh,
				"PRIVATE_IP_DOMAIN",
				field,
				fmt.Sprintf("domain rule %q permits outbound access to private/loopback/link-local IP %s", dr.Domain, ip),
			)
		}

		// Cross-check DomainRule.InjectSecrets against wildcard domains and SecretRule.AllowedDomains.
		if len(dr.InjectSecrets) > 0 {
			injectField := strings.TrimSuffix(field, ".domain") + ".inject_secrets"
			if strings.Contains(dom, "*") {
				addFinding(
					RiskCritical,
					"SECRET_WILDCARD_DOMAIN",
					injectField,
					fmt.Sprintf("domain rule %q injects secrets onto wildcard domain (risk of credential exfiltration)", dr.Domain),
				)
			}
			for _, secName := range dr.InjectSecrets {
				secName = strings.TrimSpace(secName)
				if secName == "" {
					continue
				}
				sec, ok := secretByName[secName]
				if !ok {
					addFinding(
						RiskCritical,
						"SECRET_DOMAIN_MISMATCH",
						injectField,
						fmt.Sprintf("domain rule %q injects undefined secret %q", dr.Domain, secName),
					)
					continue
				}
				if !strings.Contains(dom, "*") {
					allowed := false
					for _, allowedDom := range sec.AllowedDomains {
						if MatchDomain(allowedDom, dom) {
							allowed = true
							break
						}
					}
					if !allowed {
						addFinding(
							RiskCritical,
							"SECRET_DOMAIN_MISMATCH",
							injectField,
							fmt.Sprintf("domain rule %q injects secret %q which is not permitted by its allowed_domains", dr.Domain, secName),
						)
					}
				}
			}
		}

		if !curDomains[dom] && !addedDomainSet[dom] {
			addedDomainSet[dom] = true
			report.AddedDomains = append(report.AddedDomains, dom)
			addFinding(
				RiskMedium,
				"ADDED_DOMAIN",
				field,
				fmt.Sprintf("newly allowed external domain %q", dom),
			)
		}
	}

	for i, dr := range proposed.Network.AllowDomains {
		checkDomainRule(fmt.Sprintf("network.allow_domains[%d].domain", i), dr)
	}
	overrideKeys := sortedOverrideKeys(proposed.SessionOverrides)
	for _, k := range overrideKeys {
		ov := proposed.SessionOverrides[k]
		if ov == nil {
			continue
		}
		for i, dr := range ov.AllowDomains {
			checkDomainRule(fmt.Sprintf("session_overrides.%s.allow_domains[%d].domain", k, i), dr)
		}
	}

	// 4. Capabilities (global + session overrides): wildcard checks & diff.
	curCaps := make(map[string]bool)
	for _, c := range current.Capabilities.Allow {
		curCaps[normalizeCapPattern(c)] = true
	}
	for _, ov := range current.SessionOverrides {
		if ov == nil {
			continue
		}
		for _, c := range ov.AllowCapabilities {
			curCaps[normalizeCapPattern(c)] = true
		}
	}

	addedCapSet := make(map[string]bool)
	checkCap := func(field, capName string) {
		norm := normalizeCapPattern(capName)
		if norm == "" {
			return
		}
		if norm == "*" {
			addFinding(
				RiskCritical,
				"WILDCARD_CAPABILITY",
				field,
				"wildcard capability \"*\" grants access to every host capability and plugin",
			)
		}
		if !curCaps[norm] && !addedCapSet[norm] {
			addedCapSet[norm] = true
			report.AddedCapabilities = append(report.AddedCapabilities, norm)
			addFinding(
				RiskMedium,
				"ADDED_CAPABILITY",
				field,
				fmt.Sprintf("newly allowed capability %q", norm),
			)
		}
	}

	for i, c := range proposed.Capabilities.Allow {
		checkCap(fmt.Sprintf("capabilities.allow[%d]", i), c)
	}
	for _, k := range overrideKeys {
		ov := proposed.SessionOverrides[k]
		if ov == nil {
			continue
		}
		for i, c := range ov.AllowCapabilities {
			checkCap(fmt.Sprintf("session_overrides.%s.allow_capabilities[%d]", k, i), c)
		}
	}

	// 5. Git policy: flag pushing to main/master as high risk.
	if proposed.Git.AllowPush {
		for _, protected := range []string{"main", "master"} {
			if branchPushPermitted(proposed.Git, protected) {
				addFinding(
					RiskHigh,
					"PROTECTED_BRANCH_PUSH",
					"git.allow_push",
					fmt.Sprintf("git.allow_push permits pushing directly to protected branch %q", protected),
				)
			}
		}
	}

	// 6. Secrets: flag any secret allowed on a wildcard domain (or unrestricted domains).
	for i, sec := range proposed.Secrets {
		field := fmt.Sprintf("secrets[%d].allowed_domains", i)
		if len(sec.AllowedDomains) == 0 {
			addFinding(
				RiskCritical,
				"SECRET_UNRESTRICTED_DOMAIN",
				field,
				fmt.Sprintf("secret %q has no allowed_domains restriction", sec.Name),
			)
			continue
		}
		for _, d := range sec.AllowedDomains {
			dom := normalizeDomainPattern(d)
			if strings.Contains(dom, "*") {
				addFinding(
					RiskCritical,
					"SECRET_WILDCARD_DOMAIN",
					field,
					fmt.Sprintf("secret %q is allowed on wildcard domain %q (risk of credential exfiltration)", sec.Name, d),
				)
			}
		}
	}

	// 7. Filesystem: sensitive host paths in ReadWritePaths, ReadOnlyPaths, and ExportDir.
	for i, rwPath := range proposed.Filesystem.ReadWritePaths {
		if matched, sens := isSensitiveHostPath(rwPath); matched {
			addFinding(
				RiskCritical,
				"SENSITIVE_HOST_PATH_RW",
				fmt.Sprintf("filesystem.read_write_paths[%d]", i),
				fmt.Sprintf("read-write path %q exposes sensitive host path %q", rwPath, sens),
			)
		}
	}
	for i, roPath := range proposed.Filesystem.ReadOnlyPaths {
		if matched, sens := isSensitiveHostPath(roPath); matched {
			addFinding(
				RiskCritical,
				"SENSITIVE_HOST_PATH_RO",
				fmt.Sprintf("filesystem.read_only_paths[%d]", i),
				fmt.Sprintf("read-only path %q exposes sensitive host path %q", roPath, sens),
			)
		}
	}
	if proposed.Filesystem.AllowHostExport {
		addFinding(
			RiskHigh,
			"HOST_EXPORT_ENABLED",
			"filesystem.allow_host_export",
			"allow_host_export is true; sandbox may write artifacts to host export_dir",
		)
	}
	if strings.TrimSpace(proposed.Filesystem.ExportDir) != "" {
		if matched, sens := isSensitiveHostPath(proposed.Filesystem.ExportDir); matched {
			addFinding(
				RiskCritical,
				"SENSITIVE_EXPORT_DIR",
				"filesystem.export_dir",
				fmt.Sprintf("export_dir %q targets sensitive host path %q", proposed.Filesystem.ExportDir, sens),
			)
		}
	}

	sort.Strings(report.AddedDomains)
	sort.Strings(report.AddedCapabilities)

	// Build concise human-readable summary.
	if len(report.Findings) == 0 {
		report.Summary = "No risk findings detected; policy change is safe."
	} else {
		counts := map[RiskLevel]int{}
		for _, f := range report.Findings {
			counts[f.Severity]++
		}
		report.Summary = fmt.Sprintf(
			"Max risk: %s (critical=%d, high=%d, medium=%d, low=%d); added_domains=%d, added_capabilities=%d",
			report.MaxRisk,
			counts[RiskCritical],
			counts[RiskHigh],
			counts[RiskMedium],
			counts[RiskLow],
			len(report.AddedDomains),
			len(report.AddedCapabilities),
		)
	}

	return report
}

func isBroadWildcardDomain(dom string) bool {
	if !strings.HasPrefix(dom, "*.") {
		return false
	}
	rest := strings.TrimPrefix(dom, "*.")
	if rest == "" {
		return true
	}
	if !strings.Contains(rest, ".") {
		// e.g. "*.com", "*.io", "*.org"
		return true
	}
	if broadTwoLabelTLDs[rest] {
		return true
	}
	parts := strings.Split(rest, ".")
	if len(parts) == 2 {
		sld, tld := parts[0], parts[1]
		if len(tld) == 2 &&
			tld[0] >= 'a' && tld[0] <= 'z' &&
			tld[1] >= 'a' && tld[1] <= 'z' &&
			commonTwoLabelSLDs[sld] {
			return true
		}
	}
	return false
}

func branchPushPermitted(g GitPolicy, branch string) bool {
	if !g.AllowPush {
		return false
	}
	for _, denied := range g.DeniedBranches {
		if matchBranchPattern(denied, branch) {
			return false
		}
	}
	if len(g.AllowedBranches) == 0 {
		return true
	}
	for _, allowed := range g.AllowedBranches {
		if matchBranchPattern(allowed, branch) {
			return true
		}
	}
	return false
}

func isSensitiveHostPath(p string) (bool, string) {
	trimmed := strings.TrimSpace(p)
	if trimmed == "" {
		return false, ""
	}
	// Reject/flag relative host paths (e.g. "../etc/shadow", ".ssh", "./state")
	// that could bypass absolute prefix checks or resolve ambiguously.
	if !strings.HasPrefix(trimmed, "/") && trimmed != "~" && !strings.HasPrefix(trimmed, "~/") {
		return true, "relative path"
	}
	// Normalize home-relative paths and absolute paths.
	cleaned := trimmed
	if strings.HasPrefix(cleaned, "~/") {
		sub := path.Clean(strings.TrimPrefix(cleaned, "~/"))
		if sub == ".." || strings.HasPrefix(sub, "../") {
			return true, "path traversal"
		}
		cleaned = "~/" + sub
	} else if cleaned != "~" {
		cleaned = path.Clean(cleaned)
	}

	for _, sens := range sensitiveHostPaths {
		if sens == "/" {
			if cleaned == "/" {
				return true, sens
			}
			continue
		}
		if cleaned == sens || strings.HasPrefix(cleaned, sens+"/") || strings.HasPrefix(sens, cleaned+"/") {
			return true, sens
		}
		// Also catch /home/<user>/.ssh or /Users/<user>/.ssh or any nested .ssh/.aws/.gnupg/.kube/.docker
		if strings.HasPrefix(sens, "~/") {
			suffix := strings.TrimPrefix(sens, "~") // e.g. "/.ssh"
			if strings.HasSuffix(cleaned, suffix) || strings.Contains(cleaned, suffix+"/") {
				return true, sens
			}
		}
	}
	return false, ""
}

func sortedOverrideKeys(m map[string]*SessionPolicyOverride) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}
