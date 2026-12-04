package broker

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/lock-ai/lock-ai/pkg/policy"
	"github.com/lock-ai/lock-ai/pkg/protocol"
)

const (
	defaultMaxBodyBytes   int64 = 5 * 1024 * 1024   // 5 MiB
	defaultFetchTimeoutMs       = 15000
	maxFetchTimeoutMs           = 120000
	maxRedirects                = 10
	maxGitOutputBytes           = 4 * 1024 * 1024   // 4 MiB
	maxGitConfigBytes     int64 = 1 * 1024 * 1024   // 1 MiB
	maxExportBytes        int64 = 100 * 1024 * 1024 // 100 MiB
	maxExportFiles              = 5000
	maxExportDirDepth           = 64
)

var (
	gitRemoteNameRe = regexp.MustCompile(`^[A-Za-z0-9._-]+$`)
	gitRefNameRe    = regexp.MustCompile(`^[A-Za-z0-9._/-]+$`)
)

// WebFetchArgs defines the JSON arguments for the built-in "web.fetch" capability.
type WebFetchArgs struct {
	URL       string            `json:"url"`
	Method    string            `json:"method,omitempty"`
	Headers   map[string]string `json:"headers,omitempty"`
	Body      string            `json:"body,omitempty"`
	TimeoutMs int               `json:"timeout_ms,omitempty"`
}

// WebFetchResult is returned by the built-in "web.fetch" capability.
type WebFetchResult struct {
	Status    int               `json:"status"`
	Headers   map[string]string `json:"headers,omitempty"`
	Body      string            `json:"body"`
	Truncated bool              `json:"truncated"`
	Bytes     int               `json:"bytes"`
}

// GitStatusArgs defines the JSON arguments for "git.status".
type GitStatusArgs struct {
	Short     bool `json:"short,omitempty"`
	Porcelain bool `json:"porcelain,omitempty"`
}

// GitDiffArgs defines the JSON arguments for "git.diff".
type GitDiffArgs struct {
	Staged bool     `json:"staged,omitempty"`
	Stat   bool     `json:"stat,omitempty"`
	Ref    string   `json:"ref,omitempty"`
	Paths  []string `json:"paths,omitempty"`
}

// GitPatchArgs defines the JSON arguments for "git.patch".
type GitPatchArgs struct {
	Staged   bool   `json:"staged,omitempty"`
	Ref      string `json:"ref,omitempty"`
	Export   bool   `json:"export,omitempty"`    // if true, also write patch to ExportDir (requires AllowHostExport + export.artifact check!)
	DestName string `json:"dest_name,omitempty"` // optional filename when Export=true (default "changes.patch")
}

// GitPatchResult is returned by "git.patch".
type GitPatchResult struct {
	Patch        string `json:"patch"`
	Bytes        int    `json:"bytes"`
	SHA256       string `json:"sha256"`
	ExportedPath string `json:"exported_path,omitempty"`
}

// GitFetchArgs defines the JSON arguments for "git.fetch".
type GitFetchArgs struct {
	Remote string `json:"remote,omitempty"`
	Ref    string `json:"ref,omitempty"`
	Prune  bool   `json:"prune,omitempty"`
	Tags   bool   `json:"tags,omitempty"`
}

// GitPushArgs defines the JSON arguments for "git.push".
type GitPushArgs struct {
	Remote      string `json:"remote,omitempty"`
	Branch      string `json:"branch,omitempty"`
	SetUpstream bool   `json:"set_upstream,omitempty"`
}

// GitCommandResult is returned by host-mediated git.* capabilities.
type GitCommandResult struct {
	Command  string `json:"command"`
	Stdout   string `json:"stdout"`
	Stderr   string `json:"stderr,omitempty"`
	ExitCode int    `json:"exit_code"`
}

// ExportArtifactArgs defines the JSON arguments for "export.artifact".
type ExportArtifactArgs struct {
	Path     string `json:"path"`
	DestName string `json:"dest_name,omitempty"`
}

// ExportArtifactResult is returned by "export.artifact".
type ExportArtifactResult struct {
	HostPath string `json:"host_path"`
	DestName string `json:"dest_name"`
	SHA256   string `json:"sha256"`
	Size     int64  `json:"size"`
	IsDir    bool   `json:"is_dir"`
	Files    int    `json:"files"`
}

// EmitResponseArgs defines the JSON arguments for "emit.response".
type EmitResponseArgs struct {
	Kind  string          `json:"kind,omitempty"` // "result", "summary", "patch", "event"
	Title string          `json:"title,omitempty"`
	Data  json.RawMessage `json:"data,omitempty"`
}

// EmittedOutput is a structured record emitted from an ephemeral sandbox so
// external orchestrators can harvest outputs cleanly before teardown.
type EmittedOutput struct {
	ID        string          `json:"id"`
	SandboxID string          `json:"sandbox_id"`
	SessionID string          `json:"session_id"`
	AgentName string          `json:"agent_name,omitempty"`
	Kind      string          `json:"kind"`
	Title     string          `json:"title,omitempty"`
	Data      json.RawMessage `json:"data,omitempty"`
	Timestamp time.Time       `json:"timestamp"`
}

// Clone returns a deep copy of EmittedOutput.
func (e EmittedOutput) Clone() EmittedOutput {
	cp := e
	if e.Data != nil {
		cp.Data = append(json.RawMessage(nil), e.Data...)
	}
	return cp
}

// capError carries a structured protocol error code from capability handlers.
type capError struct {
	code string
	msg  string
}

func (e *capError) Error() string { return e.msg }

type policyRedirectError struct {
	reason string
}

func (e *policyRedirectError) Error() string { return e.reason }

func builtinCapabilityDescriptors() []protocol.CapabilityDescriptor {
	return []protocol.CapabilityDescriptor{
		{
			Name:        "web.fetch",
			Category:    "web",
			Description: "Host-mediated HTTP/HTTPS fetch with domain policy, secret injection, and redaction",
			Provider:    "builtin",
			ArgsHint:    `{"url":"https://...","method":"GET","headers":{},"body":"","timeout_ms":15000}`,
		},
		{
			Name:        "git.status",
			Category:    "git",
			Description: "Host-side git status on sandbox workspace",
			Provider:    "builtin",
			ArgsHint:    `{"short":true}`,
		},
		{
			Name:        "git.diff",
			Category:    "git",
			Description: "Host-side git diff on sandbox workspace",
			Provider:    "builtin",
			ArgsHint:    `{"staged":false,"stat":false,"ref":""}`,
		},
		{
			Name:        "git.patch",
			Category:    "git",
			Description: "Generate secret-redacted unified git patch (optionally persist to export dir)",
			Provider:    "builtin",
			ArgsHint:    `{"staged":false,"ref":"","export":false,"dest_name":"changes.patch"}`,
		},
		{
			Name:        "git.fetch",
			Category:    "git",
			Description: "Host-side git fetch using host credentials (never exposed to sandbox)",
			Provider:    "builtin",
			ArgsHint:    `{"remote":"origin","ref":""}`,
		},
		{
			Name:        "git.push",
			Category:    "git",
			Description: "Host-side git push gated by branch and remote policy",
			Provider:    "builtin",
			ArgsHint:    `{"remote":"origin","branch":"feature-x","set_upstream":false}`,
		},
		{
			Name:        "export.artifact",
			Category:    "export",
			Description: "Export a file or directory from sandbox workspace to host export directory",
			Provider:    "builtin",
			ArgsHint:    `{"path":"rel/path","dest_name":"optional-name"}`,
		},
		{
			Name:        "emit.response",
			Category:    "emit",
			Description: "Emit structured output from ephemeral sandbox for host harvesting",
			Provider:    "builtin",
			ArgsHint:    `{"kind":"result|summary|patch|event","title":"...","data":{}}`,
		},
	}
}

func (b *Broker) dispatchBuiltin(
	ctx context.Context,
	env protocol.Envelope,
	agentName, role, capName string,
	capDec policy.Decision,
	rawArgs json.RawMessage,
) (any, bool, error) {
	switch strings.ToLower(strings.TrimSpace(capName)) {
	case "web.fetch":
		res, err := b.handleWebFetch(ctx, env, role, rawArgs)
		return res, true, err
	case "git.status":
		res, err := b.handleGitStatus(ctx, env, role, rawArgs)
		return res, true, err
	case "git.diff":
		res, err := b.handleGitDiff(ctx, env, role, rawArgs)
		return res, true, err
	case "git.patch":
		res, err := b.handleGitPatch(ctx, env, role, rawArgs)
		return res, true, err
	case "git.fetch":
		res, err := b.handleGitFetch(ctx, env, role, capDec, rawArgs)
		return res, true, err
	case "git.push":
		res, err := b.handleGitPush(ctx, env, role, rawArgs)
		return res, true, err
	case "export.artifact":
		res, err := b.handleExportArtifact(ctx, env, role, rawArgs)
		return res, true, err
	case "emit.response":
		res, err := b.handleEmitResponse(ctx, env, agentName, role, rawArgs)
		return res, true, err
	default:
		return nil, false, nil
	}
}

// --- web.fetch ---

func (b *Broker) handleWebFetch(ctx context.Context, env protocol.Envelope, role string, rawArgs json.RawMessage) (*WebFetchResult, error) {
	var args WebFetchArgs
	if err := json.Unmarshal(rawArgs, &args); err != nil {
		return nil, &capError{code: protocol.ErrCodeInvalidArgs, msg: fmt.Sprintf("invalid web.fetch args: %v", err)}
	}
	rawURL := strings.TrimSpace(args.URL)
	if rawURL == "" {
		return nil, &capError{code: protocol.ErrCodeInvalidArgs, msg: "web.fetch requires non-empty url"}
	}

	parsed, err := url.Parse(rawURL)
	if err != nil {
		return nil, &capError{code: protocol.ErrCodeInvalidArgs, msg: fmt.Sprintf("invalid url: %v", err)}
	}
	scheme := strings.ToLower(parsed.Scheme)
	if scheme != "http" && scheme != "https" {
		return nil, &capError{code: protocol.ErrCodeInvalidArgs, msg: fmt.Sprintf("unsupported url scheme %q (only http/https allowed)", parsed.Scheme)}
	}
	if parsed.Hostname() == "" {
		return nil, &capError{code: protocol.ErrCodeInvalidArgs, msg: "url missing host"}
	}

	method := strings.ToUpper(strings.TrimSpace(args.Method))
	if method == "" {
		method = http.MethodGet
	}

	if !b.allowRate(env.SandboxID) {
		b.recordAudit(policy.AuditEvent{
			SandboxID: env.SandboxID,
			SessionID: env.SessionID,
			Actor:     role,
			Action:    "web.fetch",
			Target:    method + " " + parsed.Host,
			Decision:  policy.AuditDecisionDeny,
			Reason:    "rate limit exceeded",
		})
		return nil, &capError{code: protocol.ErrCodeRateLimited, msg: "network rate limit exceeded"}
	}

	dec := b.engine.CheckDomain(env.SandboxID, env.SessionID, role, parsed.Host, method)
	if !dec.Allowed {
		code := protocol.ErrCodePolicyDenied
		if dec.RequireApproval {
			code = protocol.ErrCodeApprovalRequired
		}
		return nil, &capError{code: code, msg: dec.Reason}
	}

	timeoutMs := args.TimeoutMs
	if timeoutMs <= 0 {
		timeoutMs = defaultFetchTimeoutMs
	}
	if timeoutMs > maxFetchTimeoutMs {
		timeoutMs = maxFetchTimeoutMs
	}
	reqCtx, cancel := context.WithTimeout(ctx, time.Duration(timeoutMs)*time.Millisecond)
	defer cancel()

	secretRules := secretsForDecision(b.engine, parsed.Host, dec)

	// Disallow secret placeholder substitution in URL scheme, host, or userinfo authority.
	finalURL, err := substituteURLSafely(b.secrets, secretRules, parsed)
	if err != nil {
		return nil, err
	}
	finalBody := args.Body
	if b.secrets != nil && len(secretRules) > 0 {
		finalBody = b.secrets.SubstitutePlaceholders(secretRules, finalBody)
	}

	var bodyReader io.Reader
	if finalBody != "" {
		bodyReader = strings.NewReader(finalBody)
	}
	req, err := http.NewRequestWithContext(reqCtx, method, finalURL, bodyReader)
	if err != nil {
		return nil, &capError{code: protocol.ErrCodeInvalidArgs, msg: fmt.Sprintf("build request: %v", err)}
	}
	substitutedHeaders := make(map[string]bool)
	for k, v := range args.Headers {
		if strings.EqualFold(strings.TrimSpace(k), "Accept-Encoding") {
			continue
		}
		origVal := v
		if b.secrets != nil && len(secretRules) > 0 {
			v = b.secrets.SubstitutePlaceholders(secretRules, v)
		}
		if v != origVal {
			substitutedHeaders[http.CanonicalHeaderKey(k)] = true
		}
		req.Header.Set(k, v)
	}
	// Force uncompressed responses so upstream cannot bypass SecretVault.Redact via compression.
	req.Header.Set("Accept-Encoding", "identity")
	if b.secrets != nil && len(secretRules) > 0 {
		b.secrets.InjectHeaders(secretRules, req.Header)
	}

	// Track which secret headers were injected/substituted on the previous hop so
	// we NEVER leak them across a redirect to another host.
	prevSecretRules := secretRules
	lastHost := parsed.Host

	transport := b.baseHTTPTransport()
	client := &http.Client{
		Transport: transport,
		CheckRedirect: func(nextReq *http.Request, via []*http.Request) error {
			if len(via) >= maxRedirects {
				return errors.New("stopped after maximum redirects")
			}
			nextScheme := strings.ToLower(nextReq.URL.Scheme)
			if nextScheme != "http" && nextScheme != "https" {
				return &policyRedirectError{reason: fmt.Sprintf("redirect to unsupported scheme %q blocked", nextReq.URL.Scheme)}
			}
			if len(via) > 0 && strings.EqualFold(via[len(via)-1].URL.Scheme, "https") && nextScheme == "http" {
				return &policyRedirectError{reason: "redirect protocol downgrade from https to http blocked"}
			}
			hopDec := b.engine.CheckDomain(env.SandboxID, env.SessionID, role, nextReq.URL.Host, nextReq.Method)
			if !hopDec.Allowed {
				return &policyRedirectError{reason: fmt.Sprintf("redirect to %q blocked: %s", nextReq.URL.Host, hopDec.Reason)}
			}
			nextReq.Header.Set("Accept-Encoding", "identity")
			if !strings.EqualFold(nextReq.URL.Hostname(), stripHostPort(lastHost)) {
				// Strip all auth/cookie headers, all placeholder-substituted headers,
				// and all previously injected secret headers before crossing hosts.
				nextReq.Header.Del("Authorization")
				nextReq.Header.Del("Cookie")
				nextReq.Header.Del("Proxy-Authorization")
				for hdrName := range substitutedHeaders {
					nextReq.Header.Del(hdrName)
				}
				substitutedHeaders = make(map[string]bool)
				for _, sr := range prevSecretRules {
					if sr.HeaderName != "" {
						nextReq.Header.Del(sr.HeaderName)
					}
				}
				// Inject secrets approved for the new host only.
				nextRules := secretsForDecision(b.engine, nextReq.URL.Host, hopDec)
				if b.secrets != nil && len(nextRules) > 0 {
					b.secrets.InjectHeaders(nextRules, nextReq.Header)
				}
				prevSecretRules = nextRules
				lastHost = nextReq.URL.Host
			}
			return nil
		},
	}

	resp, err := client.Do(req)
	if err != nil {
		var redirErr *policyRedirectError
		if errors.As(err, &redirErr) {
			return nil, &capError{code: protocol.ErrCodePolicyDenied, msg: redirErr.reason}
		}
		var ssrfErr *ssrfBlockedError
		if errors.As(err, &ssrfErr) {
			return nil, &capError{code: protocol.ErrCodePolicyDenied, msg: ssrfErr.reason}
		}
		if errors.Is(err, context.DeadlineExceeded) {
			return nil, &capError{code: protocol.ErrCodeTimeout, msg: "web.fetch timed out"}
		}
		errMsg := err.Error()
		if b.secrets != nil {
			errMsg = b.secrets.RedactString(errMsg)
		}
		return nil, &capError{code: protocol.ErrCodeInternal, msg: fmt.Sprintf("web.fetch failed: %s", errMsg)}
	}
	defer resp.Body.Close()

	maxBytes := maxBodyBytesForDomain(b.engine.Snapshot(), env.SessionID, role, resp.Request.URL.Host, method)
	rawResp, truncated, strippedEncoding, err := readAndDecodeResponseBody(resp.Body, resp.Header.Get("Content-Encoding"), maxBytes)
	if err != nil {
		return nil, err
	}

	if b.secrets != nil {
		rawResp = b.secrets.Redact(rawResp)
	}

	respHeaders := make(map[string]string, len(resp.Header))
	for k, vals := range resp.Header {
		if strippedEncoding && strings.EqualFold(k, "Content-Encoding") {
			continue
		}
		joined := strings.Join(vals, ", ")
		if b.secrets != nil {
			joined = b.secrets.RedactString(joined)
		}
		respHeaders[k] = joined
	}

	b.recordAudit(policy.AuditEvent{
		SandboxID: env.SandboxID,
		SessionID: env.SessionID,
		Actor:     role,
		Action:    "web.fetch",
		Target:    method + " " + parsed.Scheme + "://" + parsed.Host + parsed.Path,
		Decision:  policy.AuditDecisionAllow,
		Reason:    fmt.Sprintf("HTTP %d (%d bytes)", resp.StatusCode, len(rawResp)),
		Metadata: map[string]string{
			"status":    fmt.Sprintf("%d", resp.StatusCode),
			"bytes":     fmt.Sprintf("%d", len(rawResp)),
			"truncated": fmt.Sprintf("%t", truncated),
		},
	})

	return &WebFetchResult{
		Status:    resp.StatusCode,
		Headers:   respHeaders,
		Body:      string(rawResp),
		Truncated: truncated,
		Bytes:     len(rawResp),
	}, nil
}

// --- git.* ---

func (b *Broker) resolveWorkspace(sandboxID string) (string, error) {
	if b.workspaceResolver == nil {
		return "", &capError{code: protocol.ErrCodeInternal, msg: "workspace resolver not configured on broker"}
	}
	ws := strings.TrimSpace(b.workspaceResolver(sandboxID))
	if ws == "" {
		return "", &capError{code: protocol.ErrCodeInvalidArgs, msg: fmt.Sprintf("no workspace found for sandbox %q", sandboxID)}
	}
	info, err := os.Stat(ws)
	if err != nil || !info.IsDir() {
		return "", &capError{code: protocol.ErrCodeInternal, msg: fmt.Sprintf("sandbox workspace %q is not an accessible directory", ws)}
	}
	return ws, nil
}

// gitHardenedPrefixArgs are always passed BEFORE the git subcommand to neutralize
// untrusted repository config, hooks, external diff helpers, and unsafe protocols.
var gitHardenedPrefixArgs = []string{
	"--no-pager",
	"--literal-pathspecs",
	"-c", "core.fsmonitor=false",
	"-c", "core.hooksPath=/dev/null",
	"-c", "diff.external=",
	"-c", "core.pager=cat",
	"-c", "core.sshCommand=ssh",
	"-c", "core.gitProxy=",
	"-c", "core.askPass=",
	"-c", "credential.helper=",
	"-c", "protocol.allow=user",
	"-c", "protocol.file.allow=never",
	"-c", "protocol.ext.allow=never",
	"-c", "core.symlinks=false",
}

// gitRemoteConfig holds parsed remote URLs from .git/config.
type gitRemoteConfig struct {
	URLs     []string
	PushURLs []string
}

// validateGitWorkspace verifies that workspace/.git is a real directory (not a
// symlink or gitdir: pointer file) and that workspace/.git/config contains no
// dangerous RCE / redirect directives. It returns the parsed remote URLs map.
func validateGitWorkspace(workspace string) (map[string]*gitRemoteConfig, error) {
	dotGitPath := filepath.Join(workspace, ".git")
	st, err := os.Lstat(dotGitPath)
	if err != nil {
		return nil, &capError{code: protocol.ErrCodeInvalidArgs, msg: fmt.Sprintf("workspace is not a valid git repository: %v", err)}
	}
	if st.Mode()&os.ModeSymlink != 0 || !st.IsDir() {
		return nil, &capError{code: protocol.ErrCodePolicyDenied, msg: ".git must be a real directory (symlinks and gitdir pointer files are blocked)"}
	}

	root, err := os.OpenRoot(workspace)
	if err != nil {
		return nil, &capError{code: protocol.ErrCodeInternal, msg: fmt.Sprintf("open workspace root: %v", err)}
	}
	defer root.Close()

	rootDotGit, err := root.Lstat(".git")
	if err != nil || rootDotGit.Mode()&os.ModeSymlink != 0 || !rootDotGit.IsDir() {
		return nil, &capError{code: protocol.ErrCodePolicyDenied, msg: ".git must be a real directory within workspace"}
	}

	remotes := make(map[string]*gitRemoteConfig)

	cfgStat, err := root.Lstat(filepath.Join(".git", "config"))
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return remotes, nil
		}
		return nil, &capError{code: protocol.ErrCodePolicyDenied, msg: fmt.Sprintf("invalid .git/config: %v", err)}
	}
	if cfgStat.Mode()&os.ModeSymlink != 0 || !cfgStat.Mode().IsRegular() {
		return nil, &capError{code: protocol.ErrCodePolicyDenied, msg: ".git/config must be a regular file (symlinks blocked)"}
	}

	cfgFile, err := root.Open(filepath.Join(".git", "config"))
	if err != nil {
		return nil, &capError{code: protocol.ErrCodePolicyDenied, msg: fmt.Sprintf("open .git/config: %v", err)}
	}
	defer cfgFile.Close()

	cfgBytes, err := io.ReadAll(io.LimitReader(cfgFile, maxGitConfigBytes+1))
	if err != nil {
		return nil, &capError{code: protocol.ErrCodeInternal, msg: fmt.Sprintf("read .git/config: %v", err)}
	}
	if int64(len(cfgBytes)) > maxGitConfigBytes {
		return nil, &capError{code: protocol.ErrCodePolicyDenied, msg: ".git/config exceeds maximum allowed size"}
	}

	if err := inspectGitConfig(string(cfgBytes), remotes); err != nil {
		return nil, err
	}
	return remotes, nil
}

var forbiddenGitConfigPatterns = []string{
	"include.path",
	"includeif",
	"core.worktree",
	"core.fsmonitor",
	"core.sshcommand",
	"core.hookspath",
	"core.pager",
	"core.askpass",
	"core.gitproxy",
	"diff.external",
	"credential.helper",
	"uploadpack",
	"receivepack",
	"filter.",
	"ext::",
	"protocol.ext",
}

func inspectGitConfig(content string, remotes map[string]*gitRemoteConfig) error {
	// Fast substring check across the full lowercased config for defense-in-depth.
	lowerFull := strings.ToLower(content)
	for _, pat := range forbiddenGitConfigPatterns {
		if strings.Contains(lowerFull, pat) {
			return &capError{
				code: protocol.ErrCodePolicyDenied,
				msg:  fmt.Sprintf("untrusted .git/config contains forbidden directive %q", pat),
			}
		}
	}

	// Structured INI parse to catch section-scoped directives (e.g. [core] fsmonitor = ...)
	// and extract remote URLs.
	scanner := bufio.NewScanner(strings.NewReader(content))
	scanner.Buffer(make([]byte, 0, 16*1024), int(maxGitConfigBytes))

	curSection := ""
	curSubsection := ""
	var pendingLine string

	for scanner.Scan() {
		rawLine := scanner.Text()
		if pendingLine != "" {
			rawLine = pendingLine + rawLine
			pendingLine = ""
		}
		// Handle backslash line continuation.
		if strings.HasSuffix(rawLine, "\\") {
			pendingLine = strings.TrimSuffix(rawLine, "\\")
			continue
		}

		line := strings.TrimSpace(rawLine)
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") {
			continue
		}

		if strings.HasPrefix(line, "[") {
			endIdx := strings.Index(line, "]")
			if endIdx < 0 {
				return &capError{code: protocol.ErrCodePolicyDenied, msg: "malformed section header in .git/config"}
			}
			header := strings.TrimSpace(line[1:endIdx])
			curSection, curSubsection = parseGitConfigSectionHeader(header)
			secLower := strings.ToLower(curSection)
			subLower := strings.ToLower(curSubsection)
			switch secLower {
			case "include", "includeif":
				return &capError{code: protocol.ErrCodePolicyDenied, msg: fmt.Sprintf("forbidden .git/config section [%s]", curSection)}
			case "filter":
				return &capError{code: protocol.ErrCodePolicyDenied, msg: "forbidden .git/config [filter] section"}
			case "credential":
				return &capError{code: protocol.ErrCodePolicyDenied, msg: "forbidden .git/config [credential] section"}
			case "protocol":
				if subLower == "ext" || subLower == "file" || subLower == "" {
					return &capError{code: protocol.ErrCodePolicyDenied, msg: fmt.Sprintf("forbidden .git/config [protocol %q] section", curSubsection)}
				}
			case "alias":
				return &capError{code: protocol.ErrCodePolicyDenied, msg: "forbidden .git/config [alias] section"}
			}
			continue
		}

		// Parse key = value (strip unquoted inline comments).
		key := line
		val := ""
		if eqIdx := strings.IndexByte(line, '='); eqIdx >= 0 {
			key = strings.TrimSpace(line[:eqIdx])
			val = stripGitConfigValue(line[eqIdx+1:])
		}
		secLower := strings.ToLower(curSection)
		keyLower := strings.ToLower(key)
		valLower := strings.ToLower(val)

		if strings.Contains(valLower, "ext::") {
			return &capError{code: protocol.ErrCodePolicyDenied, msg: "forbidden ext:: transport in .git/config"}
		}

		switch secLower {
		case "core":
			switch keyLower {
			case "worktree", "fsmonitor", "sshcommand", "hookspath", "pager", "askpass", "gitproxy", "editor", "attributesfile", "excludesfile", "alternateobjectdirectories":
				return &capError{code: protocol.ErrCodePolicyDenied, msg: fmt.Sprintf("forbidden .git/config directive core.%s", keyLower)}
			}
		case "diff":
			switch keyLower {
			case "external", "textconv", "command":
				return &capError{code: protocol.ErrCodePolicyDenied, msg: fmt.Sprintf("forbidden .git/config directive diff.%s", keyLower)}
			}
		case "url":
			if keyLower == "insteadof" || keyLower == "pushinsteadof" {
				return &capError{code: protocol.ErrCodePolicyDenied, msg: fmt.Sprintf("forbidden .git/config directive url.%s", keyLower)}
			}
		case "remote":
			if keyLower == "uploadpack" || keyLower == "receivepack" || keyLower == "proxy" {
				return &capError{code: protocol.ErrCodePolicyDenied, msg: fmt.Sprintf("forbidden .git/config directive remote.%s", keyLower)}
			}
			if curSubsection != "" {
				rc := remotes[curSubsection]
				if rc == nil {
					rc = &gitRemoteConfig{}
					remotes[curSubsection] = rc
				}
				if keyLower == "url" {
					rc.URLs = append(rc.URLs, val)
				} else if keyLower == "pushurl" {
					rc.PushURLs = append(rc.PushURLs, val)
				}
			}
		case "protocol":
			if keyLower == "allow" {
				return &capError{code: protocol.ErrCodePolicyDenied, msg: "forbidden .git/config directive protocol.allow"}
			}
		}

		if keyLower == "uploadpack" || keyLower == "receivepack" || keyLower == "fsmonitor" || keyLower == "sshcommand" || keyLower == "hookspath" || keyLower == "askpass" || keyLower == "gitproxy" || keyLower == "helper" {
			return &capError{code: protocol.ErrCodePolicyDenied, msg: fmt.Sprintf("forbidden .git/config key %q", key)}
		}
	}
	if err := scanner.Err(); err != nil {
		return &capError{code: protocol.ErrCodeInternal, msg: fmt.Sprintf("scan .git/config: %v", err)}
	}
	return nil
}

func parseGitConfigSectionHeader(header string) (section, subsection string) {
	if qStart := strings.IndexByte(header, '"'); qStart >= 0 {
		section = strings.TrimSpace(header[:qStart])
		rest := header[qStart+1:]
		if qEnd := strings.LastIndexByte(rest, '"'); qEnd >= 0 {
			subsection = rest[:qEnd]
		} else {
			subsection = rest
		}
		return section, subsection
	}
	// Legacy dot notation: [section.subsection]
	if dot := strings.IndexByte(header, '.'); dot >= 0 {
		return strings.TrimSpace(header[:dot]), strings.TrimSpace(header[dot+1:])
	}
	return strings.TrimSpace(header), ""
}

func stripGitConfigValue(raw string) string {
	s := strings.TrimSpace(raw)
	inQuotes := false
	escaped := false
	var out strings.Builder
	for i := 0; i < len(s); i++ {
		c := s[i]
		if escaped {
			out.WriteByte(c)
			escaped = false
			continue
		}
		if c == '\\' {
			escaped = true
			continue
		}
		if c == '"' {
			inQuotes = !inQuotes
			continue
		}
		if !inQuotes && (c == '#' || c == ';') {
			break
		}
		out.WriteByte(c)
	}
	return strings.TrimSpace(out.String())
}

func isValidGitRemoteName(remote string) bool {
	if remote == "" || remote == "." || remote == ".." || strings.HasPrefix(remote, "-") {
		return false
	}
	return gitRemoteNameRe.MatchString(remote)
}

func isValidGitRefName(ref string) bool {
	if ref == "" || strings.HasPrefix(ref, "-") || strings.HasPrefix(ref, "/") || strings.HasSuffix(ref, "/") {
		return false
	}
	if strings.HasPrefix(ref, ".") || strings.HasSuffix(ref, ".") {
		return false
	}
	if strings.Contains(ref, "..") || strings.Contains(ref, "//") || strings.Contains(ref, "/.") || strings.Contains(ref, "@{") {
		return false
	}
	if !gitRefNameRe.MatchString(ref) {
		return false
	}
	for _, seg := range strings.Split(ref, "/") {
		if seg == "" || seg == "." || seg == ".." || strings.HasSuffix(seg, ".lock") || strings.HasPrefix(seg, ".") {
			return false
		}
	}
	return true
}

func validateRemoteURLs(remotes map[string]*gitRemoteConfig, remote string, checkPush bool) error {
	rc, ok := remotes[remote]
	if !ok || (len(rc.URLs) == 0 && len(rc.PushURLs) == 0) {
		return &capError{code: protocol.ErrCodeInvalidArgs, msg: fmt.Sprintf("git remote %q is not configured in .git/config", remote)}
	}
	urlsToCheck := rc.URLs
	if checkPush && len(rc.PushURLs) > 0 {
		urlsToCheck = append(append([]string(nil), rc.URLs...), rc.PushURLs...)
	}
	if len(urlsToCheck) == 0 {
		return &capError{code: protocol.ErrCodeInvalidArgs, msg: fmt.Sprintf("git remote %q has no configured URL", remote)}
	}
	for _, u := range urlsToCheck {
		trimmed := strings.TrimSpace(u)
		lower := strings.ToLower(trimmed)
		if !(strings.HasPrefix(lower, "https://") || strings.HasPrefix(lower, "ssh://")) {
			return &capError{
				code: protocol.ErrCodePolicyDenied,
				msg:  fmt.Sprintf("git remote %q URL %q must use https:// or ssh:// protocol", remote, trimmed),
			}
		}
		if strings.ContainsAny(trimmed, " \t\r\n\x00") {
			return &capError{code: protocol.ErrCodePolicyDenied, msg: fmt.Sprintf("git remote %q URL contains invalid whitespace", remote)}
		}
	}
	return nil
}

// readCurrentGitBranchSafely reads .git/HEAD directly via os.OpenRoot without
// spawning a git subprocess before authorization checks.
func readCurrentGitBranchSafely(workspace string) (string, error) {
	root, err := os.OpenRoot(workspace)
	if err != nil {
		return "", &capError{code: protocol.ErrCodeInternal, msg: fmt.Sprintf("open workspace root: %v", err)}
	}
	defer root.Close()

	dotGit, err := root.Lstat(".git")
	if err != nil || dotGit.Mode()&os.ModeSymlink != 0 || !dotGit.IsDir() {
		return "", &capError{code: protocol.ErrCodePolicyDenied, msg: ".git must be a real directory within workspace"}
	}

	headPath := filepath.Join(".git", "HEAD")
	headInfo, err := root.Lstat(headPath)
	if err != nil {
		return "", &capError{code: protocol.ErrCodeInvalidArgs, msg: "git.push could not read .git/HEAD; specify branch explicitly"}
	}
	if headInfo.Mode()&os.ModeSymlink != 0 || !headInfo.Mode().IsRegular() {
		return "", &capError{code: protocol.ErrCodePolicyDenied, msg: ".git/HEAD must be a regular file"}
	}

	f, err := root.Open(headPath)
	if err != nil {
		return "", &capError{code: protocol.ErrCodeInvalidArgs, msg: "git.push could not open .git/HEAD; specify branch explicitly"}
	}
	defer f.Close()

	data, err := io.ReadAll(io.LimitReader(f, 4096))
	if err != nil {
		return "", &capError{code: protocol.ErrCodeInvalidArgs, msg: "git.push could not read .git/HEAD; specify branch explicitly"}
	}
	line := strings.TrimSpace(string(data))
	const prefix = "ref: refs/heads/"
	if !strings.HasPrefix(line, prefix) {
		return "", &capError{code: protocol.ErrCodeInvalidArgs, msg: "git.push requires explicit branch name on detached HEAD"}
	}
	branch := strings.TrimSpace(strings.TrimPrefix(line, prefix))
	if branch == "" {
		return "", &capError{code: protocol.ErrCodeInvalidArgs, msg: "git.push requires explicit branch name on detached HEAD"}
	}
	return branch, nil
}

func (b *Broker) runGit(ctx context.Context, workspace string, readOnly bool, gitArgs ...string) (*GitCommandResult, error) {
	if _, err := validateGitWorkspace(workspace); err != nil {
		return nil, err
	}

	fullArgs := make([]string, 0, len(gitHardenedPrefixArgs)+len(gitArgs))
	fullArgs = append(fullArgs, gitHardenedPrefixArgs...)
	fullArgs = append(fullArgs, gitArgs...)

	cmd := exec.CommandContext(ctx, "git", fullArgs...)
	cmd.Dir = workspace
	if readOnly {
		pathEnv := os.Getenv("PATH")
		if pathEnv == "" {
			pathEnv = "/usr/bin:/bin"
		}
		cmd.Env = []string{
			"PATH=" + pathEnv,
			"HOME=/nonexistent",
			"LANG=C",
			"LC_ALL=C",
			"GIT_CONFIG_NOSYSTEM=1",
			"GIT_CONFIG_GLOBAL=/dev/null",
			"GIT_TERMINAL_PROMPT=0",
			"GIT_LITERAL_PATHSPECS=1",
		}
	} else {
		// Runs on host so host SSH_AUTH_SOCK / GITHUB_TOKEN / GIT_SSL_CAINFO work
		// strictly on the host side without ever entering the sandbox, while blocking
		// dangerous GIT_* repository/command overrides.
		baseEnv := os.Environ()
		filtered := make([]string, 0, len(baseEnv)+3)
		for _, kv := range baseEnv {
			k, _, _ := strings.Cut(kv, "=")
			switch k {
			case "GIT_DIR", "GIT_WORK_TREE", "GIT_INDEX_FILE", "GIT_COMMON_DIR",
				"GIT_SSH", "GIT_SSH_COMMAND", "GIT_EXTERNAL_DIFF", "GIT_PROXY_COMMAND":
				continue
			}
			filtered = append(filtered, kv)
		}
		cmd.Env = append(filtered,
			"GIT_CONFIG_NOSYSTEM=1",
			"GIT_TERMINAL_PROMPT=0",
			"GIT_LITERAL_PATHSPECS=1",
		)
	}

	var stdout, stderr bytes.Buffer
	cmd.Stdout = &cappedBuffer{buf: &stdout, max: maxGitOutputBytes}
	cmd.Stderr = &cappedBuffer{buf: &stderr, max: maxGitOutputBytes}

	err := cmd.Run()
	exitCode := 0
	if err != nil {
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) {
			exitCode = exitErr.ExitCode()
		} else if errors.Is(ctx.Err(), context.DeadlineExceeded) {
			return nil, &capError{code: protocol.ErrCodeTimeout, msg: "git command timed out"}
		} else {
			return nil, &capError{code: protocol.ErrCodeInternal, msg: fmt.Sprintf("run git: %v", err)}
		}
	}

	outBytes := stdout.Bytes()
	errBytes := stderr.Bytes()
	if b.secrets != nil {
		outBytes = b.secrets.Redact(outBytes)
		errBytes = b.secrets.Redact(errBytes)
	}

	return &GitCommandResult{
		Command:  "git " + strings.Join(gitArgs, " "),
		Stdout:   string(outBytes),
		Stderr:   string(errBytes),
		ExitCode: exitCode,
	}, nil
}

func (b *Broker) handleGitStatus(ctx context.Context, env protocol.Envelope, role string, rawArgs json.RawMessage) (*GitCommandResult, error) {
	var args GitStatusArgs
	if len(bytes.TrimSpace(rawArgs)) > 0 {
		if err := json.Unmarshal(rawArgs, &args); err != nil {
			return nil, &capError{code: protocol.ErrCodeInvalidArgs, msg: fmt.Sprintf("invalid git.status args: %v", err)}
		}
	}
	ws, err := b.resolveWorkspace(env.SandboxID)
	if err != nil {
		return nil, err
	}
	gitArgs := []string{"status"}
	if args.Porcelain {
		gitArgs = append(gitArgs, "--porcelain=v1")
	} else if args.Short {
		gitArgs = append(gitArgs, "--short", "--branch")
	}
	res, err := b.runGit(ctx, ws, true, gitArgs...)
	if err != nil {
		return nil, err
	}
	b.recordAudit(policy.AuditEvent{
		SandboxID: env.SandboxID,
		SessionID: env.SessionID,
		Actor:     role,
		Action:    "git.status",
		Target:    ws,
		Decision:  policy.AuditDecisionAllow,
	})
	return res, nil
}

func (b *Broker) handleGitDiff(ctx context.Context, env protocol.Envelope, role string, rawArgs json.RawMessage) (*GitCommandResult, error) {
	var args GitDiffArgs
	if len(bytes.TrimSpace(rawArgs)) > 0 {
		if err := json.Unmarshal(rawArgs, &args); err != nil {
			return nil, &capError{code: protocol.ErrCodeInvalidArgs, msg: fmt.Sprintf("invalid git.diff args: %v", err)}
		}
	}
	ref := strings.TrimSpace(args.Ref)
	if strings.HasPrefix(ref, "-") || strings.HasPrefix(ref, ":(") || strings.ContainsRune(ref, 0) {
		return nil, &capError{code: protocol.ErrCodeInvalidArgs, msg: "invalid git.diff ref"}
	}
	ws, err := b.resolveWorkspace(env.SandboxID)
	if err != nil {
		return nil, err
	}
	gitArgs := []string{"diff", "--no-ext-diff", "--no-textconv"}
	if args.Staged {
		gitArgs = append(gitArgs, "--cached")
	}
	if args.Stat {
		gitArgs = append(gitArgs, "--stat")
	}
	if ref != "" {
		gitArgs = append(gitArgs, ref)
	}
	if len(args.Paths) > 0 {
		gitArgs = append(gitArgs, "--")
		for _, p := range args.Paths {
			p = strings.TrimSpace(p)
			if p == "" {
				continue
			}
			if strings.ContainsRune(p, 0) || strings.HasPrefix(p, ":(") || filepath.IsAbs(p) || strings.HasPrefix(filepath.Clean(p), "..") {
				return nil, &capError{code: protocol.ErrCodePolicyDenied, msg: fmt.Sprintf("invalid git.diff path %q", p)}
			}
			gitArgs = append(gitArgs, p)
		}
	}
	res, err := b.runGit(ctx, ws, true, gitArgs...)
	if err != nil {
		return nil, err
	}
	b.recordAudit(policy.AuditEvent{
		SandboxID: env.SandboxID,
		SessionID: env.SessionID,
		Actor:     role,
		Action:    "git.diff",
		Target:    ws,
		Decision:  policy.AuditDecisionAllow,
	})
	return res, nil
}

func (b *Broker) handleGitPatch(ctx context.Context, env protocol.Envelope, role string, rawArgs json.RawMessage) (*GitPatchResult, error) {
	var args GitPatchArgs
	if len(bytes.TrimSpace(rawArgs)) > 0 {
		if err := json.Unmarshal(rawArgs, &args); err != nil {
			return nil, &capError{code: protocol.ErrCodeInvalidArgs, msg: fmt.Sprintf("invalid git.patch args: %v", err)}
		}
	}

	ref := strings.TrimSpace(args.Ref)
	if ref != "" {
		if strings.HasPrefix(ref, "-") || strings.HasPrefix(ref, ":(") {
			return nil, &capError{code: protocol.ErrCodeInvalidArgs, msg: "invalid git.patch ref"}
		}
		for _, r := range ref {
			if r < 0x20 || r == 0x7f {
				return nil, &capError{code: protocol.ErrCodeInvalidArgs, msg: "invalid git.patch ref: control characters are not allowed"}
			}
		}
	}

	var (
		exportBase string
		destName   string
	)
	if args.Export {
		pol := b.engine.Snapshot()
		if !pol.Filesystem.AllowHostExport {
			b.recordAudit(policy.AuditEvent{
				SandboxID: env.SandboxID,
				SessionID: env.SessionID,
				Actor:     role,
				Action:    "git.patch",
				Target:    args.DestName,
				Decision:  policy.AuditDecisionDeny,
				Reason:    "host artifact export is disabled by policy (filesystem.allow_host_export=false)",
			})
			return nil, &capError{code: protocol.ErrCodePolicyDenied, msg: "host artifact export is disabled by policy"}
		}

		expDec := b.engine.CheckCapability(env.SandboxID, env.SessionID, role, "export.artifact")
		if !expDec.Allowed {
			code := protocol.ErrCodePolicyDenied
			if expDec.RequireApproval {
				code = protocol.ErrCodeApprovalRequired
			}
			return nil, &capError{code: code, msg: expDec.Reason}
		}

		destName = strings.TrimSpace(args.DestName)
		if destName == "" {
			destName = "changes.patch"
		}
		if destName == "." || destName == ".." || strings.Contains(destName, "..") || strings.ContainsAny(destName, `/\`) {
			return nil, &capError{code: protocol.ErrCodeInvalidArgs, msg: fmt.Sprintf("invalid dest_name %q", destName)}
		}
		for _, r := range destName {
			if r < 0x20 || r == 0x7f {
				return nil, &capError{code: protocol.ErrCodeInvalidArgs, msg: fmt.Sprintf("invalid dest_name %q", destName)}
			}
		}

		exportBase = strings.TrimSpace(pol.Filesystem.ExportDir)
		if exportBase == "" {
			exportBase = strings.TrimSpace(b.defaultExportDir)
		}
		if exportBase == "" {
			return nil, &capError{code: protocol.ErrCodeInternal, msg: "export_dir is not configured on policy or broker"}
		}
	}

	ws, err := b.resolveWorkspace(env.SandboxID)
	if err != nil {
		return nil, err
	}

	gitArgs := []string{"diff", "--no-ext-diff", "--no-textconv"}
	if args.Staged {
		gitArgs = append(gitArgs, "--cached")
	}
	if ref != "" {
		gitArgs = append(gitArgs, ref)
	}

	res, err := b.runGit(ctx, ws, true, gitArgs...)
	if err != nil {
		return nil, err
	}
	if res.ExitCode != 0 {
		errMsg := strings.TrimSpace(res.Stderr)
		if errMsg == "" {
			errMsg = fmt.Sprintf("git diff exited with code %d", res.ExitCode)
		}
		return nil, &capError{code: protocol.ErrCodeInvalidArgs, msg: errMsg}
	}

	patch := res.Stdout
	if b.secrets != nil {
		patch = b.secrets.RedactString(patch)
	}
	sum := sha256.Sum256([]byte(patch))
	hashHex := hex.EncodeToString(sum[:])

	var exportedPath string
	if args.Export {
		sbDir := sanitizePathSegment(env.SandboxID)
		if sbDir == "" {
			sbDir = "default"
		}
		destRoot := filepath.Join(exportBase, sbDir)
		if err := os.MkdirAll(destRoot, 0o700); err != nil {
			return nil, &capError{code: protocol.ErrCodeInternal, msg: fmt.Sprintf("create export dir: %v", err)}
		}
		destPath := filepath.Join(destRoot, destName)
		if !isWithinDir(destRoot, destPath) {
			return nil, &capError{code: protocol.ErrCodePolicyDenied, msg: "invalid export destination path"}
		}
		if err := os.WriteFile(destPath, []byte(patch), 0o600); err != nil {
			return nil, &capError{code: protocol.ErrCodeInternal, msg: fmt.Sprintf("write exported patch: %v", err)}
		}
		exportedPath = destPath
	}

	meta := map[string]string{
		"bytes":  fmt.Sprintf("%d", len(patch)),
		"sha256": hashHex,
		"staged": fmt.Sprintf("%t", args.Staged),
	}
	if ref != "" {
		meta["ref"] = ref
	}
	if exportedPath != "" {
		meta["exported_path"] = exportedPath
	}
	b.recordAudit(policy.AuditEvent{
		SandboxID: env.SandboxID,
		SessionID: env.SessionID,
		Actor:     role,
		Action:    "git.patch",
		Target:    ws,
		Decision:  policy.AuditDecisionAllow,
		Reason:    fmt.Sprintf("generated patch (%d bytes)", len(patch)),
		Metadata:  meta,
	})

	return &GitPatchResult{
		Patch:        patch,
		Bytes:        len(patch),
		SHA256:       hashHex,
		ExportedPath: exportedPath,
	}, nil
}

func (b *Broker) handleGitFetch(ctx context.Context, env protocol.Envelope, role string, capDec policy.Decision, rawArgs json.RawMessage) (*GitCommandResult, error) {
	var args GitFetchArgs
	if len(bytes.TrimSpace(rawArgs)) > 0 {
		if err := json.Unmarshal(rawArgs, &args); err != nil {
			return nil, &capError{code: protocol.ErrCodeInvalidArgs, msg: fmt.Sprintf("invalid git.fetch args: %v", err)}
		}
	}

	remote := strings.TrimSpace(args.Remote)
	if remote == "" {
		remote = "origin"
	}
	ref := strings.TrimSpace(args.Ref)
	if !isValidGitRemoteName(remote) {
		return nil, &capError{code: protocol.ErrCodePolicyDenied, msg: fmt.Sprintf("invalid git remote name %q", remote)}
	}
	if ref != "" && !isValidGitRefName(ref) {
		return nil, &capError{code: protocol.ErrCodePolicyDenied, msg: fmt.Sprintf("invalid git ref name %q", ref)}
	}

	pol := b.engine.Snapshot()
	explicitGrant := strings.HasPrefix(capDec.MatchedRule, "temp_grant:")
	if !pol.Git.AllowFetch && !explicitGrant {
		b.recordAudit(policy.AuditEvent{
			SandboxID: env.SandboxID,
			SessionID: env.SessionID,
			Actor:     role,
			Action:    "git.fetch",
			Target:    remote,
			Decision:  policy.AuditDecisionDeny,
			Reason:    "git fetch is disabled by policy",
		})
		return nil, &capError{code: protocol.ErrCodePolicyDenied, msg: "git fetch is disabled by policy"}
	}

	if len(pol.Git.AllowedRemotes) > 0 {
		matched := false
		for _, ar := range pol.Git.AllowedRemotes {
			if ar == "*" || strings.EqualFold(strings.TrimSpace(ar), remote) {
				matched = true
				break
			}
		}
		if !matched {
			b.recordAudit(policy.AuditEvent{
				SandboxID: env.SandboxID,
				SessionID: env.SessionID,
				Actor:     role,
				Action:    "git.fetch",
				Target:    remote,
				Decision:  policy.AuditDecisionDeny,
				Reason:    fmt.Sprintf("git remote %q is not in allowed_remotes", remote),
			})
			return nil, &capError{code: protocol.ErrCodePolicyDenied, msg: fmt.Sprintf("git remote %q is not in allowed_remotes", remote)}
		}
	}

	if !b.allowRate(env.SandboxID) {
		return nil, &capError{code: protocol.ErrCodeRateLimited, msg: "network rate limit exceeded"}
	}

	ws, err := b.resolveWorkspace(env.SandboxID)
	if err != nil {
		return nil, err
	}
	remotes, err := validateGitWorkspace(ws)
	if err != nil {
		return nil, err
	}
	if err := validateRemoteURLs(remotes, remote, false); err != nil {
		return nil, err
	}

	gitArgs := []string{"fetch"}
	if args.Prune {
		gitArgs = append(gitArgs, "--prune")
	}
	if args.Tags {
		gitArgs = append(gitArgs, "--tags")
	}
	gitArgs = append(gitArgs, "--", remote)
	if ref != "" {
		gitArgs = append(gitArgs, ref)
	}

	res, err := b.runGit(ctx, ws, false, gitArgs...)
	if err != nil {
		return nil, err
	}
	b.recordAudit(policy.AuditEvent{
		SandboxID: env.SandboxID,
		SessionID: env.SessionID,
		Actor:     role,
		Action:    "git.fetch",
		Target:    remote,
		Decision:  policy.AuditDecisionAllow,
	})
	return res, nil
}

func (b *Broker) handleGitPush(ctx context.Context, env protocol.Envelope, role string, rawArgs json.RawMessage) (*GitCommandResult, error) {
	var args GitPushArgs
	if len(bytes.TrimSpace(rawArgs)) > 0 {
		if err := json.Unmarshal(rawArgs, &args); err != nil {
			return nil, &capError{code: protocol.ErrCodeInvalidArgs, msg: fmt.Sprintf("invalid git.push args: %v", err)}
		}
	}

	ws, err := b.resolveWorkspace(env.SandboxID)
	if err != nil {
		return nil, err
	}

	remote := strings.TrimSpace(args.Remote)
	if remote == "" {
		remote = "origin"
	}
	if !isValidGitRemoteName(remote) {
		return nil, &capError{code: protocol.ErrCodePolicyDenied, msg: fmt.Sprintf("invalid git remote name %q", remote)}
	}

	branch := strings.TrimSpace(args.Branch)
	if branch == "" {
		var headErr error
		branch, headErr = readCurrentGitBranchSafely(ws)
		if headErr != nil {
			return nil, headErr
		}
	}
	if !isValidGitRefName(branch) {
		return nil, &capError{code: protocol.ErrCodePolicyDenied, msg: fmt.Sprintf("invalid git branch name %q", branch)}
	}

	// Enforce CheckGitPush BEFORE running any git subprocess.
	pushDec := b.engine.CheckGitPush(env.SandboxID, env.SessionID, role, remote, branch)
	if !pushDec.Allowed {
		code := protocol.ErrCodePolicyDenied
		if pushDec.RequireApproval {
			code = protocol.ErrCodeApprovalRequired
		}
		return nil, &capError{code: code, msg: pushDec.Reason}
	}

	remotes, err := validateGitWorkspace(ws)
	if err != nil {
		return nil, err
	}
	if err := validateRemoteURLs(remotes, remote, true); err != nil {
		return nil, err
	}

	if !b.allowRate(env.SandboxID) {
		return nil, &capError{code: protocol.ErrCodeRateLimited, msg: "network rate limit exceeded"}
	}

	gitArgs := []string{"push"}
	if args.SetUpstream {
		gitArgs = append(gitArgs, "-u")
	}
	gitArgs = append(gitArgs, "--", remote, "refs/heads/"+branch)

	res, err := b.runGit(ctx, ws, false, gitArgs...)
	if err != nil {
		return nil, err
	}
	return res, nil
}

// --- export.artifact ---

func (b *Broker) handleExportArtifact(_ context.Context, env protocol.Envelope, role string, rawArgs json.RawMessage) (*ExportArtifactResult, error) {
	var args ExportArtifactArgs
	if err := json.Unmarshal(rawArgs, &args); err != nil {
		return nil, &capError{code: protocol.ErrCodeInvalidArgs, msg: fmt.Sprintf("invalid export.artifact args: %v", err)}
	}

	pol := b.engine.Snapshot()
	if !pol.Filesystem.AllowHostExport {
		b.recordAudit(policy.AuditEvent{
			SandboxID: env.SandboxID,
			SessionID: env.SessionID,
			Actor:     role,
			Action:    "export.artifact",
			Target:    args.Path,
			Decision:  policy.AuditDecisionDeny,
			Reason:    "host artifact export is disabled by policy (filesystem.allow_host_export=false)",
		})
		return nil, &capError{code: protocol.ErrCodePolicyDenied, msg: "host artifact export is disabled by policy"}
	}

	relInput := strings.TrimSpace(args.Path)
	if relInput == "" {
		return nil, &capError{code: protocol.ErrCodeInvalidArgs, msg: "export.artifact requires non-empty path"}
	}
	if filepath.IsAbs(relInput) || strings.HasPrefix(relInput, "/") || strings.HasPrefix(relInput, "\\") {
		b.recordAudit(policy.AuditEvent{
			SandboxID: env.SandboxID,
			SessionID: env.SessionID,
			Actor:     role,
			Action:    "export.artifact",
			Target:    relInput,
			Decision:  policy.AuditDecisionDeny,
			Reason:    "absolute path rejected",
		})
		return nil, &capError{code: protocol.ErrCodePolicyDenied, msg: "export.artifact path must be relative to sandbox workspace"}
	}

	ws, err := b.resolveWorkspace(env.SandboxID)
	if err != nil {
		return nil, err
	}
	absWS, err := filepath.EvalSymlinks(ws)
	if err != nil {
		absWS, err = filepath.Abs(ws)
		if err != nil {
			return nil, &capError{code: protocol.ErrCodeInternal, msg: fmt.Sprintf("resolve workspace path: %v", err)}
		}
	}

	cleaned := filepath.Clean(relInput)
	if cleaned == ".." || strings.HasPrefix(cleaned, ".."+string(os.PathSeparator)) || filepath.IsAbs(cleaned) {
		b.recordAudit(policy.AuditEvent{
			SandboxID: env.SandboxID,
			SessionID: env.SessionID,
			Actor:     role,
			Action:    "export.artifact",
			Target:    relInput,
			Decision:  policy.AuditDecisionDeny,
			Reason:    "path traversal outside workspace blocked",
		})
		return nil, &capError{code: protocol.ErrCodePolicyDenied, msg: "path traversal outside sandbox workspace is blocked"}
	}

	root, err := os.OpenRoot(absWS)
	if err != nil {
		return nil, &capError{code: protocol.ErrCodeInternal, msg: fmt.Sprintf("open workspace root: %v", err)}
	}
	defer root.Close()

	linfo, err := root.Lstat(cleaned)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, &capError{code: protocol.ErrCodeInvalidArgs, msg: fmt.Sprintf("artifact path not found: %v", err)}
		}
		b.recordAudit(policy.AuditEvent{
			SandboxID: env.SandboxID,
			SessionID: env.SessionID,
			Actor:     role,
			Action:    "export.artifact",
			Target:    relInput,
			Decision:  policy.AuditDecisionDeny,
			Reason:    "symlink or path escape outside workspace blocked",
		})
		return nil, &capError{code: protocol.ErrCodePolicyDenied, msg: "symlink escape outside sandbox workspace is blocked"}
	}
	if linfo.Mode()&os.ModeSymlink != 0 {
		b.recordAudit(policy.AuditEvent{
			SandboxID: env.SandboxID,
			SessionID: env.SessionID,
			Actor:     role,
			Action:    "export.artifact",
			Target:    relInput,
			Decision:  policy.AuditDecisionDeny,
			Reason:    "symlink export blocked",
		})
		return nil, &capError{code: protocol.ErrCodePolicyDenied, msg: "symlink escape outside sandbox workspace is blocked"}
	}

	destName := strings.TrimSpace(args.DestName)
	if destName == "" {
		if cleaned == "." {
			destName = filepath.Base(absWS)
		} else {
			destName = filepath.Base(cleaned)
		}
	}
	if destName == "" || destName == "." || destName == ".." || strings.ContainsAny(destName, `/\`) {
		return nil, &capError{code: protocol.ErrCodeInvalidArgs, msg: fmt.Sprintf("invalid dest_name %q", destName)}
	}

	exportBase := strings.TrimSpace(pol.Filesystem.ExportDir)
	if exportBase == "" {
		exportBase = strings.TrimSpace(b.defaultExportDir)
	}
	if exportBase == "" {
		return nil, &capError{code: protocol.ErrCodeInternal, msg: "export_dir is not configured on policy or broker"}
	}

	sbDir := sanitizePathSegment(env.SandboxID)
	if sbDir == "" {
		sbDir = "default"
	}
	destRoot := filepath.Join(exportBase, sbDir)
	if err := os.MkdirAll(destRoot, 0o700); err != nil {
		return nil, &capError{code: protocol.ErrCodeInternal, msg: fmt.Sprintf("create export dir: %v", err)}
	}
	destPath := filepath.Join(destRoot, destName)
	if !isWithinDir(destRoot, destPath) {
		return nil, &capError{code: protocol.ErrCodePolicyDenied, msg: "invalid export destination path"}
	}

	var (
		totalSize int64
		fileCount int
		hashHex   string
		isDir     = linfo.IsDir()
	)

	if !isDir {
		if !linfo.Mode().IsRegular() {
			return nil, &capError{code: protocol.ErrCodeInvalidArgs, msg: "export.artifact only supports regular files and directories"}
		}
		h := sha256.New()
		n, copyErr := copyFileWithHash(root, cleaned, destPath, h, maxExportBytes)
		if copyErr != nil {
			_ = os.Remove(destPath)
			var ce *capError
			if errors.As(copyErr, &ce) {
				return nil, ce
			}
			return nil, &capError{code: protocol.ErrCodeInternal, msg: fmt.Sprintf("copy artifact: %v", copyErr)}
		}
		totalSize = n
		fileCount = 1
		hashHex = hex.EncodeToString(h.Sum(nil))
	} else {
		var copyErr error
		totalSize, fileCount, hashHex, copyErr = copyDirSafely(root, cleaned, destPath)
		if copyErr != nil {
			_ = os.RemoveAll(destPath)
			var ce *capError
			if errors.As(copyErr, &ce) {
				return nil, ce
			}
			return nil, &capError{code: protocol.ErrCodeInternal, msg: fmt.Sprintf("copy artifact directory: %v", copyErr)}
		}
	}

	b.recordAudit(policy.AuditEvent{
		SandboxID: env.SandboxID,
		SessionID: env.SessionID,
		Actor:     role,
		Action:    "export.artifact",
		Target:    relInput,
		Decision:  policy.AuditDecisionAllow,
		Reason:    fmt.Sprintf("exported %d file(s), %d bytes", fileCount, totalSize),
		Metadata: map[string]string{
			"host_path": destPath,
			"sha256":    hashHex,
			"size":      fmt.Sprintf("%d", totalSize),
		},
	})

	return &ExportArtifactResult{
		HostPath: destPath,
		DestName: destName,
		SHA256:   hashHex,
		Size:     totalSize,
		IsDir:    isDir,
		Files:    fileCount,
	}, nil
}

// --- emit.response ---

func (b *Broker) handleEmitResponse(_ context.Context, env protocol.Envelope, agentName, role string, rawArgs json.RawMessage) (*EmittedOutput, error) {
	var args EmitResponseArgs
	if err := json.Unmarshal(rawArgs, &args); err != nil {
		return nil, &capError{code: protocol.ErrCodeInvalidArgs, msg: fmt.Sprintf("invalid emit.response args: %v", err)}
	}
	kind := strings.ToLower(strings.TrimSpace(args.Kind))
	if kind == "" {
		kind = "result"
	}
	switch kind {
	case "result", "summary", "patch", "event":
	default:
		return nil, &capError{code: protocol.ErrCodeInvalidArgs, msg: fmt.Sprintf("invalid emit.response kind %q (expected result, summary, patch, or event)", args.Kind)}
	}

	title := strings.TrimSpace(args.Title)
	if len(title) > 4096 {
		return nil, &capError{code: protocol.ErrCodeInvalidArgs, msg: "emit.response title exceeds maximum length"}
	}
	if len(args.Data) > maxEmittedPayloadBytes {
		return nil, &capError{code: protocol.ErrCodeInvalidArgs, msg: "emit.response payload exceeds 1 MiB limit"}
	}
	data := args.Data
	if b.secrets != nil {
		title = b.secrets.RedactString(title)
		if len(data) > 0 {
			data = b.secrets.Redact(data)
		}
	}

	out := EmittedOutput{
		ID:        newEmitID(),
		SandboxID: env.SandboxID,
		SessionID: env.SessionID,
		AgentName: agentName,
		Kind:      kind,
		Title:     title,
		Data:      data,
		Timestamp: time.Now().UTC(),
	}
	b.RecordEmittedOutput(out)

	b.recordAudit(policy.AuditEvent{
		SandboxID: env.SandboxID,
		SessionID: env.SessionID,
		Actor:     role,
		Action:    "emit.response",
		Target:    kind,
		Decision:  policy.AuditDecisionAllow,
		Reason:    title,
		Metadata: map[string]string{
			"emit_id": out.ID,
			"kind":    kind,
		},
	})
	return &out, nil
}

// --- helpers ---

func maxBodyBytesForDomain(pol policy.Policy, sessionID, role, host, method string) int64 {
	normMethod := strings.ToUpper(strings.TrimSpace(method))
	matchRule := func(r policy.DomainRule) bool {
		if !policy.MatchDomain(r.Domain, host) {
			return false
		}
		if len(r.Methods) == 0 {
			return true
		}
		for _, m := range r.Methods {
			m = strings.ToUpper(strings.TrimSpace(m))
			if m == "*" || m == normMethod {
				return true
			}
		}
		return false
	}

	for _, key := range []string{sessionID, role} {
		if key == "" {
			continue
		}
		ov := pol.SessionOverrides[key]
		if ov == nil {
			continue
		}
		for _, r := range ov.AllowDomains {
			if matchRule(r) && r.MaxBodyBytes > 0 {
				return r.MaxBodyBytes
			}
		}
	}
	for _, r := range pol.Network.AllowDomains {
		if matchRule(r) && r.MaxBodyBytes > 0 {
			return r.MaxBodyBytes
		}
	}
	return defaultMaxBodyBytes
}

func stripHostPort(host string) string {
	if h, _, err := net.SplitHostPort(host); err == nil {
		return h
	}
	return strings.Trim(host, "[]")
}

func isWithinDir(baseDir, targetPath string) bool {
	rel, err := filepath.Rel(baseDir, targetPath)
	if err != nil {
		return false
	}
	if rel == "." {
		return true
	}
	if rel == ".." || strings.HasPrefix(rel, ".."+string(os.PathSeparator)) {
		return false
	}
	return true
}

func sanitizePathSegment(s string) string {
	s = strings.TrimSpace(s)
	if s == "" {
		return ""
	}
	var b strings.Builder
	for _, r := range s {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-' || r == '_' || r == '.' {
			b.WriteRune(r)
		} else {
			b.WriteByte('_')
		}
	}
	out := b.String()
	if out == "." || out == ".." {
		return "sandbox"
	}
	return out
}

func copyFileWithHash(root *os.Root, relSrc, dst string, h io.Writer, maxBytes int64) (int64, error) {
	linfo, err := root.Lstat(relSrc)
	if err != nil {
		return 0, err
	}
	if linfo.Mode()&os.ModeSymlink != 0 {
		return 0, &capError{code: protocol.ErrCodePolicyDenied, msg: fmt.Sprintf("symlink %q not allowed in artifact export", relSrc)}
	}
	if !linfo.Mode().IsRegular() {
		return 0, &capError{code: protocol.ErrCodeInvalidArgs, msg: fmt.Sprintf("artifact %q is not a regular file", relSrc)}
	}

	in, err := root.Open(relSrc)
	if err != nil {
		return 0, &capError{code: protocol.ErrCodePolicyDenied, msg: fmt.Sprintf("open artifact %q blocked: %v", relSrc, err)}
	}
	defer in.Close()

	// Kernel fstat check on the opened fd to defeat TOCTOU swaps with FIFOs/devices/sockets.
	fi, err := in.Stat()
	if err != nil {
		return 0, err
	}
	if !fi.Mode().IsRegular() {
		return 0, &capError{code: protocol.ErrCodePolicyDenied, msg: fmt.Sprintf("artifact %q is not a regular file", relSrc)}
	}

	if err := os.MkdirAll(filepath.Dir(dst), 0o700); err != nil {
		return 0, err
	}
	out, err := os.OpenFile(dst, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return 0, err
	}
	defer out.Close()

	w := io.MultiWriter(out, h)
	n, err := io.Copy(w, io.LimitReader(in, maxBytes+1))
	if err != nil {
		return n, err
	}
	if n > maxBytes {
		return n, &capError{code: protocol.ErrCodePolicyDenied, msg: fmt.Sprintf("export exceeds maximum allowed size (%d bytes)", maxExportBytes)}
	}
	if err := out.Close(); err != nil {
		return n, err
	}
	return n, nil
}

func copyDirSafely(root *os.Root, rootRelDir, dstDir string) (int64, int, string, error) {
	var relFiles []string
	var walk func(curRel, subRel string, depth int) error
	walk = func(curRel, subRel string, depth int) error {
		if depth > maxExportDirDepth {
			return &capError{code: protocol.ErrCodePolicyDenied, msg: "artifact directory nesting depth exceeded"}
		}
		dir, err := root.Open(curRel)
		if err != nil {
			return &capError{code: protocol.ErrCodePolicyDenied, msg: fmt.Sprintf("open directory %q blocked: %v", curRel, err)}
		}
		entries, readErr := dir.ReadDir(-1)
		_ = dir.Close()
		if readErr != nil {
			return readErr
		}
		sort.Slice(entries, func(i, j int) bool { return entries[i].Name() < entries[j].Name() })
		for _, entry := range entries {
			name := entry.Name()
			childRootRel := name
			if curRel != "." {
				childRootRel = filepath.Join(curRel, name)
			}
			childSubRel := name
			if subRel != "" {
				childSubRel = filepath.Join(subRel, name)
			}
			linfo, err := root.Lstat(childRootRel)
			if err != nil {
				return &capError{code: protocol.ErrCodePolicyDenied, msg: fmt.Sprintf("stat %q blocked: %v", childRootRel, err)}
			}
			if linfo.Mode()&os.ModeSymlink != 0 {
				return &capError{code: protocol.ErrCodePolicyDenied, msg: fmt.Sprintf("symlink %q escapes or is not allowed in artifact export", childRootRel)}
			}
			if linfo.IsDir() {
				if err := walk(childRootRel, childSubRel, depth+1); err != nil {
					return err
				}
				continue
			}
			// Skip FIFOs, sockets, and device nodes safely.
			if !linfo.Mode().IsRegular() {
				continue
			}
			if len(relFiles)+1 > maxExportFiles {
				return &capError{code: protocol.ErrCodePolicyDenied, msg: fmt.Sprintf("export exceeds maximum file count (%d)", maxExportFiles)}
			}
			relFiles = append(relFiles, childSubRel)
		}
		return nil
	}

	if err := walk(rootRelDir, "", 0); err != nil {
		return 0, 0, "", err
	}

	sort.Strings(relFiles)
	if err := os.MkdirAll(dstDir, 0o700); err != nil {
		return 0, 0, "", err
	}

	h := sha256.New()
	var totalBytes int64
	for _, rel := range relFiles {
		srcRel := rel
		if rootRelDir != "." {
			srcRel = filepath.Join(rootRelDir, rel)
		}
		dstFile := filepath.Join(dstDir, rel)
		if !isWithinDir(dstDir, dstFile) {
			return totalBytes, len(relFiles), "", &capError{code: protocol.ErrCodePolicyDenied, msg: "invalid destination file path"}
		}
		remaining := maxExportBytes - totalBytes
		if remaining < 0 {
			remaining = 0
		}
		_, _ = io.WriteString(h, filepath.ToSlash(rel)+"\x00")
		n, err := copyFileWithHash(root, srcRel, dstFile, h, remaining)
		if err != nil {
			return totalBytes, len(relFiles), "", err
		}
		totalBytes += n
	}
	return totalBytes, len(relFiles), hex.EncodeToString(h.Sum(nil)), nil
}

// substituteURLSafely substitutes secret placeholders ONLY in URL path, query,
// and fragment, rejecting placeholders in scheme/host/userinfo authority and
// verifying the resulting authority matches the policy-evaluated URL.
func substituteURLSafely(vault *SecretVault, rules []policy.SecretRule, orig *url.URL) (string, error) {
	if vault == nil || len(rules) == 0 {
		return orig.String(), nil
	}
	userStr := ""
	if orig.User != nil {
		userStr = orig.User.String()
	}
	for _, rule := range rules {
		if rule.Placeholder == "" {
			continue
		}
		if strings.Contains(orig.Scheme, rule.Placeholder) ||
			strings.Contains(orig.Host, rule.Placeholder) ||
			strings.Contains(userStr, rule.Placeholder) {
			return "", &capError{
				code: protocol.ErrCodePolicyDenied,
				msg:  "secret placeholder substitution is not permitted in URL scheme, host, or userinfo",
			}
		}
	}

	cp := *orig
	cp.Path = vault.SubstitutePlaceholders(rules, cp.Path)
	if cp.RawPath != "" {
		cp.RawPath = vault.SubstitutePlaceholders(rules, cp.RawPath)
	}
	cp.RawQuery = vault.SubstitutePlaceholders(rules, cp.RawQuery)
	cp.Fragment = vault.SubstitutePlaceholders(rules, cp.Fragment)
	finalStr := cp.String()

	reparsed, err := url.Parse(finalStr)
	if err != nil {
		return "", &capError{code: protocol.ErrCodeInvalidArgs, msg: fmt.Sprintf("invalid url after substitution: %v", err)}
	}
	reparsedUser := ""
	if reparsed.User != nil {
		reparsedUser = reparsed.User.String()
	}
	if !strings.EqualFold(reparsed.Scheme, orig.Scheme) || !strings.EqualFold(reparsed.Host, orig.Host) || reparsedUser != userStr {
		return "", &capError{
			code: protocol.ErrCodePolicyDenied,
			msg:  "secret placeholder substitution altered URL authority",
		}
	}
	return finalStr, nil
}

// readAndDecodeResponseBody reads up to maxBytes from body, decompressing gzip
// if a server ignored Accept-Encoding: identity (bounded to prevent zip bombs)
// and rejecting opaque/unsupported encodings that could smuggle secrets past redaction.
func readAndDecodeResponseBody(body io.Reader, contentEncoding string, maxBytes int64) ([]byte, bool, bool, error) {
	ce := strings.ToLower(strings.TrimSpace(contentEncoding))
	reader := body
	strippedEncoding := false

	switch ce {
	case "", "identity":
	case "gzip", "x-gzip":
		gr, err := gzip.NewReader(body)
		if err != nil {
			return nil, false, false, &capError{code: protocol.ErrCodeInternal, msg: fmt.Sprintf("decompress gzip response: %v", err)}
		}
		defer gr.Close()
		reader = gr
		strippedEncoding = true
	default:
		return nil, false, false, &capError{
			code: protocol.ErrCodePolicyDenied,
			msg:  fmt.Sprintf("unsupported upstream Content-Encoding %q blocked to guarantee secret redaction", contentEncoding),
		}
	}

	rawResp, err := io.ReadAll(io.LimitReader(reader, maxBytes+1))
	if err != nil {
		return nil, false, false, &capError{code: protocol.ErrCodeInternal, msg: fmt.Sprintf("read response body: %v", err)}
	}
	truncated := false
	if int64(len(rawResp)) > maxBytes {
		rawResp = rawResp[:maxBytes]
		truncated = true
	}
	return rawResp, truncated, strippedEncoding, nil
}

type cappedBuffer struct {
	buf *bytes.Buffer
	max int
}

func (c *cappedBuffer) Write(p []byte) (int, error) {
	rem := c.max - c.buf.Len()
	if rem <= 0 {
		return len(p), nil
	}
	if len(p) > rem {
		_, _ = c.buf.Write(p[:rem])
		return len(p), nil
	}
	return c.buf.Write(p)
}

func newEmitID() string {
	var b [6]byte
	_, _ = rand.Read(b[:])
	return "emit-" + hex.EncodeToString(b[:])
}
