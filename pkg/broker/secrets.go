package broker

import (
	"bytes"
	"encoding/base64"
	"net/http"
	"net/url"
	"os"
	"sort"
	"strings"
	"sync"

	"github.com/lock-ai/lock-ai/pkg/policy"
)

// RedactedPlaceholder replaces any raw host secret value detected in data
// returning to an untrusted sandbox.
const RedactedPlaceholder = "[REDACTED]"

// SecretVault is a thread-safe host-side secret resolver and output redactor.
// Real secret values remain strictly on the trusted host and are never exposed
// inside the sandbox environment.
type SecretVault struct {
	mu        sync.RWMutex
	overrides map[string]string          // secret name or env var -> real value
	observed  map[string]struct{}        // all non-empty secret values ever resolved/set
	engines   map[*policy.Engine]struct{} // all bound sandbox policy engines
}

// NewSecretVault creates an empty host-side SecretVault.
func NewSecretVault() *SecretVault {
	return &SecretVault{
		overrides: make(map[string]string),
		observed:  make(map[string]struct{}),
		engines:   make(map[*policy.Engine]struct{}),
	}
}

// BindEngine links a policy Engine so Redact can also proactively scrub any
// secret configured in any active sandbox's policy even before it is injected.
func (v *SecretVault) BindEngine(engine *policy.Engine) {
	if v == nil || engine == nil {
		return
	}
	v.mu.Lock()
	if v.engines == nil {
		v.engines = make(map[*policy.Engine]struct{})
	}
	v.engines[engine] = struct{}{}
	v.mu.Unlock()
}

// UnbindEngine detaches a destroyed sandbox's policy Engine from the vault.
func (v *SecretVault) UnbindEngine(engine *policy.Engine) {
	if v == nil || engine == nil {
		return
	}
	v.mu.Lock()
	delete(v.engines, engine)
	v.mu.Unlock()
}

// Set stores an explicit in-memory secret override (useful for daemon config
// or testing without mutating process environment variables). Passing an empty
// value removes the override.
func (v *SecretVault) Set(name, value string) {
	if v == nil || strings.TrimSpace(name) == "" {
		return
	}
	v.mu.Lock()
	defer v.mu.Unlock()
	if value == "" {
		delete(v.overrides, name)
		return
	}
	v.overrides[name] = value
	v.observed[value] = struct{}{}
}

// Delete removes an in-memory secret override by name.
func (v *SecretVault) Delete(name string) {
	if v == nil {
		return
	}
	v.mu.Lock()
	delete(v.overrides, name)
	v.mu.Unlock()
}

// Resolve looks up the real secret value for rule, preferring explicit in-memory
// overrides (by rule.Name or rule.EnvVar) and falling back to os.Getenv(rule.EnvVar).
func (v *SecretVault) Resolve(rule policy.SecretRule) (string, bool) {
	if v == nil {
		return "", false
	}
	v.mu.RLock()
	if rule.Name != "" {
		if val, ok := v.overrides[rule.Name]; ok && val != "" {
			v.mu.RUnlock()
			return val, true
		}
	}
	if rule.EnvVar != "" {
		if val, ok := v.overrides[rule.EnvVar]; ok && val != "" {
			v.mu.RUnlock()
			return val, true
		}
	}
	v.mu.RUnlock()

	if rule.EnvVar != "" {
		if val := os.Getenv(rule.EnvVar); val != "" {
			v.recordObserved(val)
			return val, true
		}
	}
	return "", false
}

// InjectHeaders sets HeaderName: HeaderPrefix + realSecret on headers for each
// policy-approved SecretRule that resolves to a non-empty host secret.
func (v *SecretVault) InjectHeaders(rules []policy.SecretRule, headers http.Header) {
	if v == nil || headers == nil || len(rules) == 0 {
		return
	}
	for _, rule := range rules {
		if strings.TrimSpace(rule.HeaderName) == "" {
			continue
		}
		val, ok := v.Resolve(rule)
		if !ok || val == "" {
			continue
		}
		headers.Set(rule.HeaderName, rule.HeaderPrefix+val)
	}
}

// SubstitutePlaceholders replaces any configured secret placeholder (such as
// LOCKAI_SECRET_GITHUB_TOKEN) in input with its resolved real secret value on
// the host side.
func (v *SecretVault) SubstitutePlaceholders(rules []policy.SecretRule, input string) string {
	if v == nil || input == "" || len(rules) == 0 {
		return input
	}
	out := input
	for _, rule := range rules {
		if rule.Placeholder == "" || !strings.Contains(out, rule.Placeholder) {
			continue
		}
		val, ok := v.Resolve(rule)
		if !ok || val == "" {
			continue
		}
		out = strings.ReplaceAll(out, rule.Placeholder, val)
	}
	return out
}

// Redact scrubs EVERY known real secret value from data so that even an echoing
// remote endpoint or verbose error message can never leak raw host credentials
// back into the sandbox.
func (v *SecretVault) Redact(data []byte) []byte {
	if v == nil || len(data) == 0 {
		return data
	}
	secrets := v.collectSecrets()
	if len(secrets) == 0 {
		return data
	}
	out := data
	repl := []byte(RedactedPlaceholder)
	for _, sec := range secrets {
		needle := []byte(sec)
		if bytes.Contains(out, needle) {
			out = bytes.ReplaceAll(out, needle, repl)
		}
	}
	return out
}

// RedactString is a convenience wrapper around Redact for string payloads.
func (v *SecretVault) RedactString(s string) string {
	if v == nil || s == "" {
		return s
	}
	return string(v.Redact([]byte(s)))
}

// ContainsSecret reports whether s contains any tracked real secret value
// (including URL-encoded and Base64-encoded variants).
func (v *SecretVault) ContainsSecret(s string) bool {
	if v == nil || s == "" {
		return false
	}
	for _, sec := range v.collectSecrets() {
		if strings.Contains(s, sec) {
			return true
		}
	}
	return false
}

// MaxSecretLen returns the maximum byte length among all tracked secrets and
// their encoded forms (URL-encoded, Base64), or 0 if no secrets are tracked.
func (v *SecretVault) MaxSecretLen() int {
	if v == nil {
		return 0
	}
	secrets := v.collectSecrets()
	maxLen := 0
	for _, s := range secrets {
		if len(s) > maxLen {
			maxLen = len(s)
		}
	}
	return maxLen
}

// RedactAndTruncate scrubs all tracked secrets from data (including any secret
// straddling the maxBytes truncation boundary) BEFORE truncating to maxBytes,
// and strips any trailing partial prefix of a tracked secret when truncated.
func (v *SecretVault) RedactAndTruncate(data []byte, maxBytes int64) ([]byte, bool) {
	if maxBytes <= 0 {
		return nil, len(data) > 0
	}
	truncated := int64(len(data)) > maxBytes
	if v == nil {
		if truncated {
			return data[:maxBytes], true
		}
		return data, false
	}
	secrets := v.collectSecrets()
	if len(secrets) == 0 {
		if truncated {
			return data[:maxBytes], true
		}
		return data, false
	}
	if !truncated {
		return v.Redact(data), false
	}

	present := make([][]byte, 0, len(secrets))
	for _, sec := range secrets {
		needle := []byte(sec)
		if bytes.Contains(data, needle) {
			present = append(present, needle)
		}
	}

	var out []byte
	if len(present) == 0 {
		out = append([]byte(nil), data[:maxBytes]...)
	} else {
		out = make([]byte, 0, maxBytes)
		repl := []byte(RedactedPlaceholder)
		for i := 0; int64(i) < maxBytes; {
			matchedLen := 0
			for _, needle := range present {
				if bytes.HasPrefix(data[i:], needle) {
					matchedLen = len(needle)
					break
				}
			}
			if matchedLen > 0 {
				out = append(out, repl...)
				i += matchedLen
			} else {
				out = append(out, data[i])
				i++
			}
		}
	}

	// Defense-in-depth: strip any trailing partial prefix (>= 6 bytes) of a
	// tracked secret so partial echoes at the truncation boundary cannot leak.
	for _, sec := range secrets {
		if len(sec) < 6 {
			continue
		}
		maxPfx := len(sec) - 1
		if maxPfx > len(out) {
			maxPfx = len(out)
		}
		for pfxLen := maxPfx; pfxLen >= 6; pfxLen-- {
			if bytes.HasSuffix(out, []byte(sec[:pfxLen])) {
				out = append(out[:len(out)-pfxLen], RedactedPlaceholder...)
				break
			}
		}
	}

	if int64(len(out)) > maxBytes {
		out = out[:maxBytes]
	}
	return out, true
}

// RedactHeaders scrubs known secret values from all values in headers in place.
func (v *SecretVault) RedactHeaders(headers http.Header) {
	if v == nil || len(headers) == 0 {
		return
	}
	for k, vals := range headers {
		for i, val := range vals {
			headers[k][i] = v.RedactString(val)
		}
	}
}

func (v *SecretVault) recordObserved(val string) {
	if val == "" {
		return
	}
	v.mu.Lock()
	v.observed[val] = struct{}{}
	v.mu.Unlock()
}

func (v *SecretVault) collectSecrets() []string {
	rawSeen := make(map[string]struct{})

	v.mu.RLock()
	for _, val := range v.overrides {
		if val != "" {
			rawSeen[val] = struct{}{}
		}
	}
	for val := range v.observed {
		if val != "" {
			rawSeen[val] = struct{}{}
		}
	}
	engines := make([]*policy.Engine, 0, len(v.engines))
	for eng := range v.engines {
		if eng != nil {
			engines = append(engines, eng)
		}
	}
	v.mu.RUnlock()

	for _, eng := range engines {
		pol := eng.Snapshot()
		for _, rule := range pol.Secrets {
			if val, ok := v.Resolve(rule); ok && val != "" {
				rawSeen[val] = struct{}{}
			}
		}
	}

	if len(rawSeen) == 0 {
		return nil
	}

	seen := make(map[string]struct{}, len(rawSeen)*3)
	for val := range rawSeen {
		seen[val] = struct{}{}
		if len(val) >= 6 {
			if esc := url.QueryEscape(val); esc != "" {
				seen[esc] = struct{}{}
			}
			if b64 := base64.StdEncoding.EncodeToString([]byte(val)); b64 != "" {
				seen[b64] = struct{}{}
			}
			if b64Raw := base64.RawStdEncoding.EncodeToString([]byte(val)); b64Raw != "" {
				seen[b64Raw] = struct{}{}
			}
			if b64URL := base64.URLEncoding.EncodeToString([]byte(val)); b64URL != "" {
				seen[b64URL] = struct{}{}
			}
			if b64RawURL := base64.RawURLEncoding.EncodeToString([]byte(val)); b64RawURL != "" {
				seen[b64RawURL] = struct{}{}
			}
		}
	}

	list := make([]string, 0, len(seen))
	for s := range seen {
		list = append(list, s)
	}
	// Replace longest secrets first to prevent partial-substring redaction artifacts.
	sort.Slice(list, func(i, j int) bool {
		if len(list[i]) != len(list[j]) {
			return len(list[i]) > len(list[j])
		}
		return list[i] < list[j]
	})
	return list
}

// secretsForDecision merges SecretRules matched by host AllowedDomains with any
// SecretRules explicitly named in Decision.InjectSecrets.
func secretsForDecision(engine *policy.Engine, host string, dec policy.Decision) []policy.SecretRule {
	if engine == nil {
		return nil
	}
	matched := engine.SecretsForDomain(host)
	seen := make(map[string]bool, len(matched))
	for _, r := range matched {
		seen[r.Name] = true
	}
	if len(dec.InjectSecrets) > 0 {
		pol := engine.Snapshot()
		byName := make(map[string]policy.SecretRule, len(pol.Secrets))
		for _, s := range pol.Secrets {
			byName[s.Name] = s
		}
		for _, name := range dec.InjectSecrets {
			if seen[name] {
				continue
			}
			if rule, ok := byName[name]; ok {
				seen[name] = true
				matched = append(matched, rule)
			}
		}
	}
	return matched
}
