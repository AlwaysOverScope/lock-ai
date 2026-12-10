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
	"net/netip"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"syscall"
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
	maxSafeGitFiles             = 50000
	maxSafeGitBytes       int64 = 256 * 1024 * 1024 // 256 MiB
	maxSafeGitDirDepth          = 64
	maxSafeWorkTreeFiles        = 50000
	maxSafeWorkTreeBytes  int64 = 256 * 1024 * 1024 // 256 MiB
	maxSafeWorkTreeDepth        = 64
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
	urlHadSecret := finalURL != parsed.String()
	finalBody := args.Body
	if b.secrets != nil && len(secretRules) > 0 {
		finalBody = b.secrets.SubstitutePlaceholders(secretRules, finalBody)
	}
	bodyHadSecret := finalBody != args.Body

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
	// we NEVER leak them across a redirect to another host or port.
	prevSecretRules := secretRules
	lastOriginHostPort := canonicalHostPort(parsed)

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
			// Always strip Referer across redirects so path/query secrets or sensitive paths never leak.
			nextReq.Header.Del("Referer")
			// Reject any redirect Location / target URL that echoes a tracked secret value.
			if b.secrets != nil {
				if b.secrets.ContainsSecret(nextReq.URL.String()) {
					return &policyRedirectError{reason: "redirect target URL contains a protected secret value"}
				}
				if nextReq.Response != nil {
					if rawLoc := nextReq.Response.Header.Get("Location"); rawLoc != "" && b.secrets.ContainsSecret(rawLoc) {
						return &policyRedirectError{reason: "redirect Location header contains a protected secret value"}
					}
				}
			}
			hopDec := b.engine.CheckDomain(env.SandboxID, env.SessionID, role, nextReq.URL.Host, nextReq.Method)
			if !hopDec.Allowed {
				return &policyRedirectError{reason: fmt.Sprintf("redirect to %q blocked: %s", nextReq.URL.Host, hopDec.Reason)}
			}
			nextReq.Header.Set("Accept-Encoding", "identity")
			nextOriginHostPort := canonicalHostPort(nextReq.URL)
			if nextOriginHostPort != lastOriginHostPort {
				// Block cross-origin (host or port) redirects when the originating URL carried a substituted secret.
				if urlHadSecret {
					return &policyRedirectError{reason: "cross-host redirect from secret-bearing URL blocked"}
				}
				// Block cross-origin 307/308 redirects that would replay a secret-bearing request body.
				if bodyHadSecret && (nextReq.Body != nil || nextReq.GetBody != nil) {
					return &policyRedirectError{reason: "cross-host redirect with secret-bearing request body blocked"}
				}
				// Strip all auth/cookie headers, all placeholder-substituted headers,
				// and all previously injected secret headers before crossing origins.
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
				lastOriginHostPort = nextOriginHostPort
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
	readLimit := maxBytes
	if b.secrets != nil {
		if extra := int64(b.secrets.MaxSecretLen()); extra > 0 {
			readLimit += extra
		}
	}
	rawResp, overReadLimit, strippedEncoding, err := readAndDecodeResponseBody(resp.Body, resp.Header.Values("Content-Encoding"), readLimit)
	if err != nil {
		return nil, err
	}

	truncated := overReadLimit
	if b.secrets != nil {
		var redTrunc bool
		rawResp, redTrunc = b.secrets.RedactAndTruncate(rawResp, maxBytes)
		if redTrunc {
			truncated = true
		}
	} else if int64(len(rawResp)) > maxBytes {
		rawResp = rawResp[:maxBytes]
		truncated = true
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
// untrusted repository config, hooks, external diff helpers, attributes/excludes, and unsafe protocols.
var gitHardenedPrefixArgs = []string{
	"--no-pager",
	"--literal-pathspecs",
	"-c", "core.fsmonitor=false",
	"-c", "core.hooksPath=/dev/null",
	"-c", "core.attributesFile=/dev/null",
	"-c", "core.excludesFile=/dev/null",
	"-c", "diff.external=",
	"-c", "core.pager=cat",
	"-c", "core.sshCommand=ssh -F /dev/null -o GlobalKnownHostsFile=/dev/null -o StrictHostKeyChecking=yes -o BatchMode=yes",
	"-c", "core.gitProxy=",
	"-c", "core.askPass=",
	"-c", "credential.helper=",
	"-c", "http.followRedirects=false",
	"-c", "protocol.allow=user",
	"-c", "protocol.file.allow=never",
	"-c", "protocol.ext.allow=never",
	"-c", "core.symlinks=false",
	"-c", "diff.ignoreSubmodules=all",
	"-c", "status.submoduleSummary=false",
	"-c", "submodule.recurse=false",
}

// gitRemoteConfig holds parsed remote URLs from .git/config.
type gitRemoteConfig struct {
	URLs     []string
	PushURLs []string
}

var gitConfigKeyRe = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9-]*$`)

// isForbiddenGitRelPath blocks git alternate object store pointers that would
// allow host-side git commands to read objects from arbitrary host repositories.
func isForbiddenGitRelPath(relSlash string) bool {
	trimmed := strings.TrimPrefix(strings.TrimPrefix(strings.ToLower(relSlash), "./"), ".git/")
	return trimmed == "objects/info/alternates" || trimmed == "objects/info/http-alternates"
}

// copyRegularFileFromRoot copies a single validated regular file from root into
// dstPath, enforcing file-count and total-byte caps and using fstat on the open
// fd to defeat TOCTOU swaps with symlinks, FIFOs, sockets, or device nodes.
func copyRegularFileFromRoot(root *os.Root, relSrc, dstPath string, totalFiles *int, totalBytes *int64) error {
	relSlash := filepath.ToSlash(relSrc)
	if isForbiddenGitRelPath(relSlash) {
		return &capError{code: protocol.ErrCodePolicyDenied, msg: fmt.Sprintf("forbidden git metadata file %q is blocked", relSlash)}
	}
	linfo, err := root.Lstat(relSrc)
	if err != nil {
		return &capError{code: protocol.ErrCodePolicyDenied, msg: fmt.Sprintf("stat %q blocked: %v", relSlash, err)}
	}
	if linfo.Mode()&os.ModeSymlink != 0 {
		return &capError{code: protocol.ErrCodePolicyDenied, msg: fmt.Sprintf("symlink %q in .git is blocked", relSlash)}
	}
	if !linfo.Mode().IsRegular() {
		return &capError{code: protocol.ErrCodePolicyDenied, msg: fmt.Sprintf("non-regular file %q in .git is blocked", relSlash)}
	}
	if *totalFiles+1 > maxSafeGitFiles {
		return &capError{code: protocol.ErrCodePolicyDenied, msg: fmt.Sprintf(".git exceeds maximum file count (%d)", maxSafeGitFiles)}
	}

	in, err := root.OpenFile(relSrc, os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		return &capError{code: protocol.ErrCodePolicyDenied, msg: fmt.Sprintf("open %q blocked: %v", relSlash, err)}
	}
	defer in.Close()

	fi, err := in.Stat()
	if err != nil {
		return &capError{code: protocol.ErrCodeInternal, msg: fmt.Sprintf("fstat %q: %v", relSlash, err)}
	}
	if !fi.Mode().IsRegular() {
		return &capError{code: protocol.ErrCodePolicyDenied, msg: fmt.Sprintf("non-regular file %q in .git is blocked", relSlash)}
	}

	if err := os.MkdirAll(filepath.Dir(dstPath), 0o700); err != nil {
		return &capError{code: protocol.ErrCodeInternal, msg: fmt.Sprintf("mkdir synthetic gitdir parent: %v", err)}
	}
	out, err := os.OpenFile(dstPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return &capError{code: protocol.ErrCodeInternal, msg: fmt.Sprintf("create synthetic git file %q: %v", relSlash, err)}
	}
	defer out.Close()

	remaining := maxSafeGitBytes - *totalBytes
	if remaining < 0 {
		remaining = 0
	}
	n, err := io.Copy(out, io.LimitReader(in, remaining+1))
	if err != nil {
		return &capError{code: protocol.ErrCodeInternal, msg: fmt.Sprintf("copy %q: %v", relSlash, err)}
	}
	if n > remaining {
		return &capError{code: protocol.ErrCodePolicyDenied, msg: fmt.Sprintf(".git exceeds maximum allowed size (%d bytes)", maxSafeGitBytes)}
	}
	if err := out.Close(); err != nil {
		return &capError{code: protocol.ErrCodeInternal, msg: fmt.Sprintf("close synthetic git file %q: %v", relSlash, err)}
	}
	*totalFiles++
	*totalBytes += n
	return nil
}

// copyGitTreeFromRoot recursively copies a validated directory tree from root
// into dstDir, rejecting ANY symlink, non-regular file, or alternates pointer.
func copyGitTreeFromRoot(root *os.Root, relSrc, dstDir string, depth int, totalFiles *int, totalBytes *int64) error {
	if depth > maxSafeGitDirDepth {
		return &capError{code: protocol.ErrCodePolicyDenied, msg: ".git directory nesting depth exceeded"}
	}
	if err := os.MkdirAll(dstDir, 0o700); err != nil {
		return &capError{code: protocol.ErrCodeInternal, msg: fmt.Sprintf("mkdir synthetic git dir: %v", err)}
	}
	dir, err := root.OpenFile(relSrc, os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		return &capError{code: protocol.ErrCodePolicyDenied, msg: fmt.Sprintf("open %q blocked: %v", filepath.ToSlash(relSrc), err)}
	}
	dirInfo, statErr := dir.Stat()
	if statErr != nil || !dirInfo.IsDir() {
		_ = dir.Close()
		return &capError{code: protocol.ErrCodePolicyDenied, msg: fmt.Sprintf("%q must be a real directory", filepath.ToSlash(relSrc))}
	}
	entries, readErr := dir.ReadDir(-1)
	_ = dir.Close()
	if readErr != nil {
		return &capError{code: protocol.ErrCodeInternal, msg: fmt.Sprintf("readdir %q: %v", filepath.ToSlash(relSrc), readErr)}
	}
	sort.Slice(entries, func(i, j int) bool { return entries[i].Name() < entries[j].Name() })
	for _, entry := range entries {
		name := entry.Name()
		childRel := filepath.Join(relSrc, name)
		childSlash := filepath.ToSlash(childRel)
		if isForbiddenGitRelPath(childSlash) {
			return &capError{code: protocol.ErrCodePolicyDenied, msg: fmt.Sprintf("forbidden git metadata file %q is blocked", childSlash)}
		}
		linfo, err := root.Lstat(childRel)
		if err != nil {
			return &capError{code: protocol.ErrCodePolicyDenied, msg: fmt.Sprintf("stat %q blocked: %v", childSlash, err)}
		}
		if linfo.Mode()&os.ModeSymlink != 0 {
			return &capError{code: protocol.ErrCodePolicyDenied, msg: fmt.Sprintf("symlink %q in .git is blocked", childSlash)}
		}
		if linfo.IsDir() {
			if err := copyGitTreeFromRoot(root, childRel, filepath.Join(dstDir, name), depth+1, totalFiles, totalBytes); err != nil {
				return err
			}
			continue
		}
		if !linfo.Mode().IsRegular() {
			return &capError{code: protocol.ErrCodePolicyDenied, msg: fmt.Sprintf("non-regular file %q in .git is blocked", childSlash)}
		}
		if err := copyRegularFileFromRoot(root, childRel, filepath.Join(dstDir, name), totalFiles, totalBytes); err != nil {
			return err
		}
	}
	return nil
}

func gitRootMkdirAll(r *os.Root, rel string) error {
	clean := filepath.ToSlash(filepath.Clean(rel))
	if clean == "." || clean == "" {
		return nil
	}
	if strings.HasPrefix(clean, "/") || clean == ".." || strings.HasPrefix(clean, "../") {
		return &capError{code: protocol.ErrCodePolicyDenied, msg: fmt.Sprintf("unsafe git sync path %q", rel)}
	}
	parts := strings.Split(clean, "/")
	cur := ""
	for _, part := range parts {
		if part == "" || part == "." {
			continue
		}
		if cur == "" {
			cur = part
		} else {
			cur = cur + "/" + part
		}
		err := r.Mkdir(cur, 0o700)
		if err == nil {
			continue
		}
		if errors.Is(err, os.ErrExist) {
			st, statErr := r.Lstat(cur)
			if statErr != nil {
				return &capError{code: protocol.ErrCodePolicyDenied, msg: fmt.Sprintf("stat git dir %q: %v", cur, statErr)}
			}
			if st.Mode()&os.ModeSymlink != 0 || !st.IsDir() {
				return &capError{code: protocol.ErrCodePolicyDenied, msg: fmt.Sprintf("symlink or non-directory at %q is blocked", cur)}
			}
			continue
		}
		return &capError{code: protocol.ErrCodeInternal, msg: fmt.Sprintf("create git dir %q: %v", cur, err)}
	}
	return nil
}

// syncSafeGitFetchBack copies ONLY validated new/updated regular files under
// objects/, refs/, packed-refs, and FETCH_HEAD from the host-owned safeGitDir
// back into workspace/.git via os.OpenRoot, rejecting any symlink at destination
// and any alternates file.
func syncSafeGitFetchBack(safeGitDir, workspace string) error {
	absWS, err := filepath.EvalSymlinks(workspace)
	if err != nil {
		absWS, err = filepath.Abs(workspace)
		if err != nil {
			return &capError{code: protocol.ErrCodeInternal, msg: fmt.Sprintf("resolve workspace path: %v", err)}
		}
	}

	wsRoot, err := os.OpenRoot(absWS)
	if err != nil {
		return &capError{code: protocol.ErrCodeInternal, msg: fmt.Sprintf("open workspace root for sync: %v", err)}
	}
	defer wsRoot.Close()

	dotGit, err := wsRoot.Lstat(".git")
	if err != nil || dotGit.Mode()&os.ModeSymlink != 0 || !dotGit.IsDir() {
		return &capError{code: protocol.ErrCodePolicyDenied, msg: ".git must be a real directory within workspace"}
	}

	safeRoot, err := os.OpenRoot(safeGitDir)
	if err != nil {
		return &capError{code: protocol.ErrCodeInternal, msg: fmt.Sprintf("open synthetic gitdir for sync: %v", err)}
	}
	defer safeRoot.Close()

	totalFiles := 0
	var totalBytes int64

	syncFile := func(srcRel string) error {
		srcSlash := filepath.ToSlash(srcRel)
		if isForbiddenGitRelPath(srcSlash) {
			return &capError{code: protocol.ErrCodePolicyDenied, msg: fmt.Sprintf("forbidden git metadata file %q is blocked", srcSlash)}
		}
		srcInfo, err := safeRoot.Lstat(srcRel)
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				return nil
			}
			return &capError{code: protocol.ErrCodeInternal, msg: fmt.Sprintf("stat synthetic git file %q: %v", srcSlash, err)}
		}
		if srcInfo.Mode()&os.ModeSymlink != 0 || !srcInfo.Mode().IsRegular() {
			return &capError{code: protocol.ErrCodePolicyDenied, msg: fmt.Sprintf("non-regular synthetic git file %q is blocked", srcSlash)}
		}
		if totalFiles+1 > maxSafeGitFiles {
			return &capError{code: protocol.ErrCodePolicyDenied, msg: fmt.Sprintf("git.fetch sync exceeds maximum file count (%d)", maxSafeGitFiles)}
		}

		dstRel := filepath.ToSlash(filepath.Join(".git", srcRel))
		if err := gitRootMkdirAll(wsRoot, filepath.Dir(dstRel)); err != nil {
			return err
		}

		dstInfo, lstatErr := wsRoot.Lstat(dstRel)
		if lstatErr == nil {
			if dstInfo.Mode()&os.ModeSymlink != 0 {
				return &capError{code: protocol.ErrCodePolicyDenied, msg: fmt.Sprintf("destination symlink %q in .git is blocked", dstRel)}
			}
			if !dstInfo.Mode().IsRegular() {
				return &capError{code: protocol.ErrCodePolicyDenied, msg: fmt.Sprintf("destination %q in .git is not a regular file", dstRel)}
			}
			// Immutable content-addressed git objects with matching size need not be rewritten.
			if strings.HasPrefix(srcSlash, "objects/") && !strings.HasPrefix(srcSlash, "objects/info/") && dstInfo.Size() == srcInfo.Size() {
				totalFiles++
				return nil
			}
		} else if !errors.Is(lstatErr, os.ErrNotExist) {
			return &capError{code: protocol.ErrCodePolicyDenied, msg: fmt.Sprintf("stat destination %q blocked: %v", dstRel, lstatErr)}
		}

		in, err := safeRoot.OpenFile(srcRel, os.O_RDONLY|syscall.O_NONBLOCK, 0)
		if err != nil {
			return &capError{code: protocol.ErrCodeInternal, msg: fmt.Sprintf("open synthetic git file %q: %v", srcSlash, err)}
		}
		defer in.Close()
		inStat, err := in.Stat()
		if err != nil || !inStat.Mode().IsRegular() {
			return &capError{code: protocol.ErrCodePolicyDenied, msg: fmt.Sprintf("non-regular synthetic git file %q is blocked", srcSlash)}
		}

		out, err := wsRoot.OpenFile(dstRel, os.O_CREATE|os.O_WRONLY|os.O_TRUNC|syscall.O_NONBLOCK, 0o600)
		if errors.Is(err, os.ErrPermission) {
			// Overwrite read-only (0444) existing regular git files cleanly after re-verifying non-symlink.
			reInfo, reErr := wsRoot.Lstat(dstRel)
			if reErr != nil || reInfo.Mode()&os.ModeSymlink != 0 || !reInfo.Mode().IsRegular() {
				return &capError{code: protocol.ErrCodePolicyDenied, msg: fmt.Sprintf("destination %q in .git cannot be safely overwritten", dstRel)}
			}
			if rmErr := wsRoot.Remove(dstRel); rmErr != nil {
				return &capError{code: protocol.ErrCodeInternal, msg: fmt.Sprintf("remove read-only git file %q: %v", dstRel, rmErr)}
			}
			out, err = wsRoot.OpenFile(dstRel, os.O_CREATE|os.O_WRONLY|os.O_EXCL|syscall.O_NONBLOCK, 0o600)
		}
		if err != nil {
			return &capError{code: protocol.ErrCodePolicyDenied, msg: fmt.Sprintf("open destination %q blocked: %v", dstRel, err)}
		}
		defer out.Close()
		outStat, statErr := out.Stat()
		if statErr != nil || !outStat.Mode().IsRegular() {
			return &capError{code: protocol.ErrCodePolicyDenied, msg: fmt.Sprintf("destination %q in .git is not a regular file", dstRel)}
		}

		remaining := maxSafeGitBytes - totalBytes
		if remaining < 0 {
			remaining = 0
		}
		n, copyErr := io.Copy(out, io.LimitReader(in, remaining+1))
		if copyErr != nil {
			return &capError{code: protocol.ErrCodeInternal, msg: fmt.Sprintf("sync %q: %v", dstRel, copyErr)}
		}
		if n > remaining {
			return &capError{code: protocol.ErrCodePolicyDenied, msg: fmt.Sprintf("git.fetch sync exceeds maximum allowed size (%d bytes)", maxSafeGitBytes)}
		}
		if err := out.Close(); err != nil {
			return &capError{code: protocol.ErrCodeInternal, msg: fmt.Sprintf("close synced git file %q: %v", dstRel, err)}
		}
		totalFiles++
		totalBytes += n
		return nil
	}

	var syncTree func(rel string, depth int) error
	syncTree = func(rel string, depth int) error {
		if depth > maxSafeGitDirDepth {
			return &capError{code: protocol.ErrCodePolicyDenied, msg: "git.fetch sync directory depth exceeded"}
		}
		st, err := safeRoot.Lstat(rel)
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				return nil
			}
			return &capError{code: protocol.ErrCodeInternal, msg: fmt.Sprintf("stat synthetic git dir %q: %v", rel, err)}
		}
		if st.Mode()&os.ModeSymlink != 0 || !st.IsDir() {
			return &capError{code: protocol.ErrCodePolicyDenied, msg: fmt.Sprintf("synthetic git path %q must be a real directory", rel)}
		}
		if err := gitRootMkdirAll(wsRoot, filepath.ToSlash(filepath.Join(".git", rel))); err != nil {
			return err
		}
		dir, err := safeRoot.Open(rel)
		if err != nil {
			return &capError{code: protocol.ErrCodeInternal, msg: fmt.Sprintf("open synthetic git dir %q: %v", rel, err)}
		}
		entries, readErr := dir.ReadDir(-1)
		_ = dir.Close()
		if readErr != nil {
			return &capError{code: protocol.ErrCodeInternal, msg: fmt.Sprintf("readdir synthetic git dir %q: %v", rel, readErr)}
		}
		sort.Slice(entries, func(i, j int) bool { return entries[i].Name() < entries[j].Name() })
		for _, entry := range entries {
			childRel := filepath.ToSlash(filepath.Join(rel, entry.Name()))
			if isForbiddenGitRelPath(childRel) {
				return &capError{code: protocol.ErrCodePolicyDenied, msg: fmt.Sprintf("forbidden git metadata file %q is blocked", childRel)}
			}
			cInfo, err := safeRoot.Lstat(childRel)
			if err != nil {
				return &capError{code: protocol.ErrCodeInternal, msg: fmt.Sprintf("stat synthetic git entry %q: %v", childRel, err)}
			}
			if cInfo.Mode()&os.ModeSymlink != 0 {
				return &capError{code: protocol.ErrCodePolicyDenied, msg: fmt.Sprintf("symlink %q in synthetic gitdir is blocked", childRel)}
			}
			if cInfo.IsDir() {
				if err := syncTree(childRel, depth+1); err != nil {
					return err
				}
				continue
			}
			if !cInfo.Mode().IsRegular() {
				continue
			}
			if err := syncFile(childRel); err != nil {
				return err
			}
		}
		return nil
	}

	for _, dirName := range []string{"objects", "refs"} {
		if err := syncTree(dirName, 0); err != nil {
			return err
		}
	}
	for _, fileName := range []string{"packed-refs", "FETCH_HEAD"} {
		if err := syncFile(fileName); err != nil {
			return err
		}
	}
	return nil
}

// prepareSafeGitDir reads workspace/.git via os.OpenRoot, strictly validates &
// sanitizes .git/config against an explicit allowlist, and copies ONLY validated
// non-symlink regular files from .git/{objects,refs,logs,info,HEAD,index,packed-refs,FETCH_HEAD}
// into a host-owned temporary synthetic gitdir (rejecting any symlink anywhere
// in the tree as well as .git/objects/info/alternates and http-alternates).
//
// Host `git` is then invoked with `--git-dir=<safeGitDir> --work-tree=<workspace>`,
// eliminating .git/config TOCTOU races, alternates reads, and symlink escapes.
func prepareSafeGitDir(workspace string) (string, map[string]*gitRemoteConfig, func(), error) {
	absWS, err := filepath.EvalSymlinks(workspace)
	if err != nil {
		absWS, err = filepath.Abs(workspace)
		if err != nil {
			return "", nil, nil, &capError{code: protocol.ErrCodeInternal, msg: fmt.Sprintf("resolve workspace path: %v", err)}
		}
	}

	dotGitPath := filepath.Join(absWS, ".git")
	st, err := os.Lstat(dotGitPath)
	if err != nil {
		return "", nil, nil, &capError{code: protocol.ErrCodeInvalidArgs, msg: fmt.Sprintf("workspace is not a valid git repository: %v", err)}
	}
	if st.Mode()&os.ModeSymlink != 0 || !st.IsDir() {
		return "", nil, nil, &capError{code: protocol.ErrCodePolicyDenied, msg: ".git must be a real directory (symlinks and gitdir pointer files are blocked)"}
	}

	root, err := os.OpenRoot(absWS)
	if err != nil {
		return "", nil, nil, &capError{code: protocol.ErrCodeInternal, msg: fmt.Sprintf("open workspace root: %v", err)}
	}
	defer root.Close()

	rootDotGit, err := root.Lstat(".git")
	if err != nil || rootDotGit.Mode()&os.ModeSymlink != 0 || !rootDotGit.IsDir() {
		return "", nil, nil, &capError{code: protocol.ErrCodePolicyDenied, msg: ".git must be a real directory within workspace"}
	}

	remotes := make(map[string]*gitRemoteConfig)
	sanitizedConfig := "[core]\n\trepositoryformatversion = 0\n\tbare = false\n"

	cfgStat, err := root.Lstat(filepath.Join(".git", "config"))
	if err != nil {
		if !errors.Is(err, os.ErrNotExist) {
			return "", nil, nil, &capError{code: protocol.ErrCodePolicyDenied, msg: fmt.Sprintf("invalid .git/config: %v", err)}
		}
	} else {
		if cfgStat.Mode()&os.ModeSymlink != 0 || !cfgStat.Mode().IsRegular() {
			return "", nil, nil, &capError{code: protocol.ErrCodePolicyDenied, msg: ".git/config must be a regular file (symlinks blocked)"}
		}
		cfgFile, err := root.OpenFile(filepath.Join(".git", "config"), os.O_RDONLY|syscall.O_NONBLOCK, 0)
		if err != nil {
			return "", nil, nil, &capError{code: protocol.ErrCodePolicyDenied, msg: fmt.Sprintf("open .git/config: %v", err)}
		}
		cfgFi, fstatErr := cfgFile.Stat()
		if fstatErr != nil || !cfgFi.Mode().IsRegular() {
			_ = cfgFile.Close()
			return "", nil, nil, &capError{code: protocol.ErrCodePolicyDenied, msg: ".git/config must be a regular file (symlinks/FIFOs blocked)"}
		}
		cfgBytes, readErr := io.ReadAll(io.LimitReader(cfgFile, maxGitConfigBytes+1))
		_ = cfgFile.Close()
		if readErr != nil {
			return "", nil, nil, &capError{code: protocol.ErrCodeInternal, msg: fmt.Sprintf("read .git/config: %v", readErr)}
		}
		if int64(len(cfgBytes)) > maxGitConfigBytes {
			return "", nil, nil, &capError{code: protocol.ErrCodePolicyDenied, msg: ".git/config exceeds maximum allowed size"}
		}

		var parseErr error
		sanitizedConfig, parseErr = inspectAndSanitizeGitConfig(string(cfgBytes), remotes)
		if parseErr != nil {
			return "", nil, nil, parseErr
		}
	}

	safeGitDir, err := os.MkdirTemp("", "lockai-gitdir-*")
	if err != nil {
		return "", nil, nil, &capError{code: protocol.ErrCodeInternal, msg: fmt.Sprintf("create synthetic gitdir: %v", err)}
	}
	cleanup := func() { _ = os.RemoveAll(safeGitDir) }
	if err := os.Chmod(safeGitDir, 0o700); err != nil {
		cleanup()
		return "", nil, nil, &capError{code: protocol.ErrCodeInternal, msg: fmt.Sprintf("chmod synthetic gitdir: %v", err)}
	}

	if err := os.WriteFile(filepath.Join(safeGitDir, "config"), []byte(sanitizedConfig), 0o600); err != nil {
		cleanup()
		return "", nil, nil, &capError{code: protocol.ErrCodeInternal, msg: fmt.Sprintf("write synthetic git config: %v", err)}
	}
	if err := os.Mkdir(filepath.Join(safeGitDir, "hooks"), 0o700); err != nil {
		cleanup()
		return "", nil, nil, &capError{code: protocol.ErrCodeInternal, msg: fmt.Sprintf("create synthetic hooks dir: %v", err)}
	}

	type gitEntrySpec struct {
		name      string
		expectDir bool
	}
	allowedEntries := []gitEntrySpec{
		{name: "objects", expectDir: true},
		{name: "refs", expectDir: true},
		{name: "logs", expectDir: true},
		{name: "info", expectDir: true},
		{name: "HEAD", expectDir: false},
		{name: "index", expectDir: false},
		{name: "packed-refs", expectDir: false},
		{name: "FETCH_HEAD", expectDir: false},
	}

	totalFiles := 0
	var totalBytes int64
	for _, entry := range allowedEntries {
		rel := filepath.Join(".git", entry.name)
		est, err := root.Lstat(rel)
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				continue
			}
			cleanup()
			return "", nil, nil, &capError{code: protocol.ErrCodePolicyDenied, msg: fmt.Sprintf("invalid .git/%s: %v", entry.name, err)}
		}
		if est.Mode()&os.ModeSymlink != 0 {
			cleanup()
			return "", nil, nil, &capError{code: protocol.ErrCodePolicyDenied, msg: fmt.Sprintf("symlink .git/%s is blocked", entry.name)}
		}
		if entry.expectDir {
			if !est.IsDir() {
				cleanup()
				return "", nil, nil, &capError{code: protocol.ErrCodePolicyDenied, msg: fmt.Sprintf(".git/%s must be a directory", entry.name)}
			}
			if copyErr := copyGitTreeFromRoot(root, rel, filepath.Join(safeGitDir, entry.name), 0, &totalFiles, &totalBytes); copyErr != nil {
				cleanup()
				return "", nil, nil, copyErr
			}
			continue
		}
		if !est.Mode().IsRegular() {
			cleanup()
			return "", nil, nil, &capError{code: protocol.ErrCodePolicyDenied, msg: fmt.Sprintf(".git/%s must be a regular file", entry.name)}
		}
		if copyErr := copyRegularFileFromRoot(root, rel, filepath.Join(safeGitDir, entry.name), &totalFiles, &totalBytes); copyErr != nil {
			cleanup()
			return "", nil, nil, copyErr
		}
	}

	return safeGitDir, remotes, cleanup, nil
}

// prepareSafeWorkTree materializes a bounded, host-owned snapshot of workspace's
// working tree via os.OpenRoot (copying regular files only, rejecting symlinks,
// FIFOs, sockets, and device nodes, enforcing file-count and total-byte caps,
// and excluding .git and .gitmodules at every directory depth) so host git never
// dereferences a sandbox-writable work-tree or nested submodule git metadata.
func prepareSafeWorkTree(workspace string) (string, func(), error) {
	absWS, err := filepath.EvalSymlinks(workspace)
	if err != nil {
		absWS, err = filepath.Abs(workspace)
		if err != nil {
			return "", nil, &capError{code: protocol.ErrCodeInternal, msg: fmt.Sprintf("resolve workspace path: %v", err)}
		}
	}

	root, err := os.OpenRoot(absWS)
	if err != nil {
		return "", nil, &capError{code: protocol.ErrCodeInternal, msg: fmt.Sprintf("open workspace root: %v", err)}
	}
	defer root.Close()

	safeWorkTree, err := os.MkdirTemp("", "lockai-worktree-*")
	if err != nil {
		return "", nil, &capError{code: protocol.ErrCodeInternal, msg: fmt.Sprintf("create synthetic worktree: %v", err)}
	}
	cleanup := func() { _ = os.RemoveAll(safeWorkTree) }
	if err := os.Chmod(safeWorkTree, 0o700); err != nil {
		cleanup()
		return "", nil, &capError{code: protocol.ErrCodeInternal, msg: fmt.Sprintf("chmod synthetic worktree: %v", err)}
	}

	totalFiles := 0
	var totalBytes int64

	var copyWorkTree func(relDir, dstDir string, depth int) error
	copyWorkTree = func(relDir, dstDir string, depth int) error {
		if depth > maxSafeWorkTreeDepth {
			return &capError{code: protocol.ErrCodePolicyDenied, msg: "workspace directory nesting depth exceeded"}
		}
		if relDir != "." {
			if err := os.MkdirAll(dstDir, 0o700); err != nil {
				return &capError{code: protocol.ErrCodeInternal, msg: fmt.Sprintf("mkdir synthetic worktree dir: %v", err)}
			}
		}
		dir, err := root.OpenFile(relDir, os.O_RDONLY|syscall.O_NONBLOCK, 0)
		if err != nil {
			return &capError{code: protocol.ErrCodePolicyDenied, msg: fmt.Sprintf("open workspace dir %q blocked: %v", filepath.ToSlash(relDir), err)}
		}
		dirInfo, statErr := dir.Stat()
		if statErr != nil || !dirInfo.IsDir() {
			_ = dir.Close()
			return &capError{code: protocol.ErrCodePolicyDenied, msg: fmt.Sprintf("workspace path %q must be a real directory", filepath.ToSlash(relDir))}
		}
		entries, readErr := dir.ReadDir(-1)
		_ = dir.Close()
		if readErr != nil {
			return &capError{code: protocol.ErrCodeInternal, msg: fmt.Sprintf("readdir workspace %q: %v", filepath.ToSlash(relDir), readErr)}
		}
		sort.Slice(entries, func(i, j int) bool { return entries[i].Name() < entries[j].Name() })
		for _, entry := range entries {
			name := entry.Name()
			if name == ".git" || name == ".gitmodules" {
				continue
			}
			childRel := name
			if relDir != "." {
				childRel = filepath.Join(relDir, name)
			}
			childSlash := filepath.ToSlash(childRel)

			linfo, err := root.Lstat(childRel)
			if err != nil {
				if errors.Is(err, os.ErrNotExist) {
					continue
				}
				return &capError{code: protocol.ErrCodePolicyDenied, msg: fmt.Sprintf("stat %q blocked: %v", childSlash, err)}
			}
			if linfo.Mode()&os.ModeSymlink != 0 {
				return &capError{code: protocol.ErrCodePolicyDenied, msg: fmt.Sprintf("symlink %q in workspace is blocked for host git", childSlash)}
			}
			if linfo.IsDir() {
				if err := copyWorkTree(childRel, filepath.Join(dstDir, name), depth+1); err != nil {
					return err
				}
				continue
			}
			if !linfo.Mode().IsRegular() {
				return &capError{code: protocol.ErrCodePolicyDenied, msg: fmt.Sprintf("non-regular file %q in workspace is blocked for host git", childSlash)}
			}
			if totalFiles+1 > maxSafeWorkTreeFiles {
				return &capError{code: protocol.ErrCodePolicyDenied, msg: fmt.Sprintf("workspace exceeds maximum file count (%d)", maxSafeWorkTreeFiles)}
			}

			in, err := root.OpenFile(childRel, os.O_RDONLY|syscall.O_NONBLOCK, 0)
			if err != nil {
				if errors.Is(err, os.ErrNotExist) {
					continue
				}
				return &capError{code: protocol.ErrCodePolicyDenied, msg: fmt.Sprintf("open %q blocked: %v", childSlash, err)}
			}
			fi, fstatErr := in.Stat()
			if fstatErr != nil {
				_ = in.Close()
				return &capError{code: protocol.ErrCodeInternal, msg: fmt.Sprintf("fstat %q: %v", childSlash, fstatErr)}
			}
			if !fi.Mode().IsRegular() {
				_ = in.Close()
				return &capError{code: protocol.ErrCodePolicyDenied, msg: fmt.Sprintf("non-regular file %q in workspace is blocked for host git", childSlash)}
			}

			perm := os.FileMode(0o600)
			if fi.Mode()&0o100 != 0 {
				perm = 0o700
			}
			out, err := os.OpenFile(filepath.Join(dstDir, name), os.O_CREATE|os.O_WRONLY|os.O_TRUNC, perm)
			if err != nil {
				_ = in.Close()
				return &capError{code: protocol.ErrCodeInternal, msg: fmt.Sprintf("create synthetic worktree file %q: %v", childSlash, err)}
			}
			remaining := maxSafeWorkTreeBytes - totalBytes
			if remaining < 0 {
				remaining = 0
			}
			n, copyErr := io.Copy(out, io.LimitReader(in, remaining+1))
			_ = in.Close()
			closeErr := out.Close()
			if copyErr != nil {
				return &capError{code: protocol.ErrCodeInternal, msg: fmt.Sprintf("copy %q: %v", childSlash, copyErr)}
			}
			if closeErr != nil {
				return &capError{code: protocol.ErrCodeInternal, msg: fmt.Sprintf("close synthetic worktree file %q: %v", childSlash, closeErr)}
			}
			if n > remaining {
				return &capError{code: protocol.ErrCodePolicyDenied, msg: fmt.Sprintf("workspace exceeds maximum allowed size (%d bytes)", maxSafeWorkTreeBytes)}
			}
			totalFiles++
			totalBytes += n
		}
		return nil
	}

	if err := copyWorkTree(".", safeWorkTree, 0); err != nil {
		cleanup()
		return "", nil, err
	}
	return safeWorkTree, cleanup, nil
}

// validateGitWorkspace verifies workspace/.git and returns the parsed remotes map
// without leaving a synthetic gitdir on disk.
func validateGitWorkspace(workspace string) (map[string]*gitRemoteConfig, error) {
	_, remotes, cleanup, err := prepareSafeGitDir(workspace)
	if err != nil {
		return nil, err
	}
	cleanup()
	return remotes, nil
}

func isAllowedCoreGitKey(keyLower string) bool {
	switch keyLower {
	case "repositoryformatversion", "filemode", "bare", "logallrefupdates", "ignorecase", "precomposeunicode":
		return true
	default:
		return false
	}
}

func isAllowedRemoteGitKey(keyLower string) bool {
	switch keyLower {
	case "url", "pushurl", "fetch":
		return true
	default:
		return false
	}
}

func isAllowedBranchGitKey(keyLower string) bool {
	switch keyLower {
	case "remote", "merge", "pushremote", "description":
		return true
	default:
		return false
	}
}

// findSectionHeaderEnd locates the closing ']' of a git config section header
// starting at s[0] == '[', respecting quoted subsection names.
func findSectionHeaderEnd(s string) int {
	inQuotes := false
	escaped := false
	for i := 1; i < len(s); i++ {
		c := s[i]
		if escaped {
			escaped = false
			continue
		}
		if inQuotes {
			if c == '\\' {
				escaped = true
			} else if c == '"' {
				inQuotes = false
			}
			continue
		}
		if c == '"' {
			inQuotes = true
			continue
		}
		if c == ']' {
			return i
		}
	}
	return -1
}

func formatGitConfigValue(val string) string {
	var b strings.Builder
	b.WriteByte('"')
	for i := 0; i < len(val); i++ {
		c := val[i]
		if c == '\\' || c == '"' {
			b.WriteByte('\\')
		}
		b.WriteByte(c)
	}
	b.WriteByte('"')
	return b.String()
}

func inspectAndSanitizeGitConfig(content string, remotes map[string]*gitRemoteConfig) (string, error) {
	if strings.ContainsRune(content, 0) {
		return "", &capError{code: protocol.ErrCodePolicyDenied, msg: ".git/config contains NUL byte"}
	}

	scanner := bufio.NewScanner(strings.NewReader(content))
	scanner.Buffer(make([]byte, 0, 16*1024), int(maxGitConfigBytes))

	curSection := ""
	curSubsection := ""
	var pendingLine string
	var sanitized strings.Builder

	emitSectionHeader := func(secLower, sub string) error {
		if strings.ContainsAny(sub, "\r\n\x00\"") {
			return &capError{code: protocol.ErrCodePolicyDenied, msg: "invalid characters in .git/config subsection header"}
		}
		if sub == "" {
			fmt.Fprintf(&sanitized, "[%s]\n", secLower)
		} else {
			fmt.Fprintf(&sanitized, "[%s %q]\n", secLower, sub)
		}
		return nil
	}

	handleKV := func(entry string) error {
		if curSection == "" {
			return &capError{code: protocol.ErrCodePolicyDenied, msg: ".git/config entry outside any section header"}
		}
		key := entry
		val := "true"
		if eqIdx := strings.IndexByte(entry, '='); eqIdx >= 0 {
			key = strings.TrimSpace(entry[:eqIdx])
			val = stripGitConfigValue(entry[eqIdx+1:])
		} else {
			key = stripGitConfigValue(entry)
		}
		if !gitConfigKeyRe.MatchString(key) {
			return &capError{code: protocol.ErrCodePolicyDenied, msg: fmt.Sprintf("invalid .git/config key %q", key)}
		}
		if strings.ContainsAny(val, "\r\n\x00") {
			return &capError{code: protocol.ErrCodePolicyDenied, msg: fmt.Sprintf("invalid control character in .git/config value for %q", key)}
		}

		secLower := strings.ToLower(curSection)
		keyLower := strings.ToLower(key)
		valLower := strings.ToLower(val)

		if strings.Contains(valLower, "ext::") {
			return &capError{code: protocol.ErrCodePolicyDenied, msg: "forbidden ext:: transport in .git/config"}
		}

		switch secLower {
		case "core":
			if curSubsection != "" {
				return &capError{code: protocol.ErrCodePolicyDenied, msg: "forbidden subsection under [core] in .git/config"}
			}
			if !isAllowedCoreGitKey(keyLower) {
				return &capError{code: protocol.ErrCodePolicyDenied, msg: fmt.Sprintf("forbidden .git/config directive core.%s", keyLower)}
			}
			if keyLower == "repositoryformatversion" && val != "0" {
				return &capError{code: protocol.ErrCodePolicyDenied, msg: fmt.Sprintf("unsupported core.repositoryformatversion=%q in .git/config", val)}
			}
		case "remote":
			if !isValidGitRemoteName(curSubsection) {
				return &capError{code: protocol.ErrCodePolicyDenied, msg: fmt.Sprintf("invalid remote name %q in .git/config", curSubsection)}
			}
			if !isAllowedRemoteGitKey(keyLower) {
				return &capError{code: protocol.ErrCodePolicyDenied, msg: fmt.Sprintf("forbidden .git/config directive remote.%s", keyLower)}
			}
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
		case "branch":
			if curSubsection == "" {
				return &capError{code: protocol.ErrCodePolicyDenied, msg: "forbidden bare [branch] section in .git/config"}
			}
			if !isAllowedBranchGitKey(keyLower) {
				return &capError{code: protocol.ErrCodePolicyDenied, msg: fmt.Sprintf("forbidden .git/config directive branch.%s", keyLower)}
			}
		default:
			return &capError{code: protocol.ErrCodePolicyDenied, msg: fmt.Sprintf("forbidden .git/config section [%s]", curSection)}
		}

		fmt.Fprintf(&sanitized, "\t%s = %s\n", keyLower, formatGitConfigValue(val))
		return nil
	}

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

		rest := strings.TrimSpace(rawLine)
		for rest != "" {
			if strings.HasPrefix(rest, "#") || strings.HasPrefix(rest, ";") {
				break
			}
			if strings.HasPrefix(rest, "[") {
				endIdx := findSectionHeaderEnd(rest)
				if endIdx < 0 {
					return "", &capError{code: protocol.ErrCodePolicyDenied, msg: "malformed section header in .git/config"}
				}
				header := strings.TrimSpace(rest[1:endIdx])
				curSection, curSubsection = parseGitConfigSectionHeader(header)
				secLower := strings.ToLower(curSection)
				switch secLower {
				case "core":
					if curSubsection != "" {
						return "", &capError{code: protocol.ErrCodePolicyDenied, msg: "forbidden subsection in [core]"}
					}
				case "remote":
					if !isValidGitRemoteName(curSubsection) {
						return "", &capError{code: protocol.ErrCodePolicyDenied, msg: fmt.Sprintf("invalid [remote %q] section in .git/config", curSubsection)}
					}
				case "branch":
					if curSubsection == "" {
						return "", &capError{code: protocol.ErrCodePolicyDenied, msg: "forbidden bare [branch] section in .git/config"}
					}
				default:
					return "", &capError{code: protocol.ErrCodePolicyDenied, msg: fmt.Sprintf("forbidden .git/config section [%s]", curSection)}
				}
				if err := emitSectionHeader(secLower, curSubsection); err != nil {
					return "", err
				}
				// Continue parsing any trailing directive on the same line (blocks `[core] worktree = ...` bypass!).
				rest = strings.TrimSpace(rest[endIdx+1:])
				continue
			}

			if err := handleKV(rest); err != nil {
				return "", err
			}
			break
		}
	}
	if err := scanner.Err(); err != nil {
		return "", &capError{code: protocol.ErrCodeInternal, msg: fmt.Sprintf("scan .git/config: %v", err)}
	}
	if pendingLine != "" {
		return "", &capError{code: protocol.ErrCodePolicyDenied, msg: "unterminated line continuation in .git/config"}
	}
	return sanitized.String(), nil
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

func (b *Broker) validateRemoteURLs(
	ctx context.Context,
	env protocol.Envelope,
	role string,
	remotes map[string]*gitRemoteConfig,
	remote string,
	checkPush bool,
) (string, error) {
	rc, ok := remotes[remote]
	if !ok || (len(rc.URLs) == 0 && len(rc.PushURLs) == 0) {
		return "", &capError{code: protocol.ErrCodeInvalidArgs, msg: fmt.Sprintf("git remote %q is not configured in .git/config", remote)}
	}
	urlsToCheck := rc.URLs
	if checkPush && len(rc.PushURLs) > 0 {
		urlsToCheck = append(append([]string(nil), rc.URLs...), rc.PushURLs...)
	}
	if len(urlsToCheck) == 0 {
		return "", &capError{code: protocol.ErrCodeInvalidArgs, msg: fmt.Sprintf("git remote %q has no configured URL", remote)}
	}
	method := http.MethodGet
	if checkPush {
		method = http.MethodPost
	}
	var sshPinnedIP string
	for _, u := range urlsToCheck {
		trimmed := strings.TrimSpace(u)
		lower := strings.ToLower(trimmed)
		if !(strings.HasPrefix(lower, "https://") || strings.HasPrefix(lower, "ssh://")) {
			return "", &capError{
				code: protocol.ErrCodePolicyDenied,
				msg:  fmt.Sprintf("git remote %q URL %q must use https:// or ssh:// protocol", remote, trimmed),
			}
		}
		if strings.ContainsAny(trimmed, " \t\r\n\x00") {
			return "", &capError{code: protocol.ErrCodePolicyDenied, msg: fmt.Sprintf("git remote %q URL contains invalid whitespace", remote)}
		}
		parsed, err := url.Parse(trimmed)
		if err != nil || parsed.Hostname() == "" {
			return "", &capError{code: protocol.ErrCodePolicyDenied, msg: fmt.Sprintf("git remote %q has invalid URL %q", remote, trimmed)}
		}
		if parsed.User != nil {
			return "", &capError{code: protocol.ErrCodePolicyDenied, msg: fmt.Sprintf("git remote %q URL must not embed userinfo credentials", remote)}
		}
		if strings.EqualFold(parsed.Scheme, "ssh") {
			if p := parsed.Port(); p != "" && p != "22" {
				return "", &capError{
					code: protocol.ErrCodePolicyDenied,
					msg:  fmt.Sprintf("git remote %q ssh:// port %q is blocked (only default port 22 allowed)", remote, p),
				}
			}
		}
		dec := b.engine.CheckDomain(env.SandboxID, env.SessionID, role, parsed.Host, method)
		if !dec.Allowed {
			code := protocol.ErrCodePolicyDenied
			if dec.RequireApproval {
				code = protocol.ErrCodeApprovalRequired
			}
			return "", &capError{code: code, msg: dec.Reason}
		}
		validatedIP, dialErr := ValidateHostForDial(ctx, parsed.Hostname())
		if dialErr != nil {
			var ssrfErr *ssrfBlockedError
			if errors.As(dialErr, &ssrfErr) {
				return "", &capError{code: protocol.ErrCodePolicyDenied, msg: ssrfErr.reason}
			}
			return "", &capError{code: protocol.ErrCodePolicyDenied, msg: fmt.Sprintf("git remote %q host check failed: %v", remote, dialErr)}
		}
		if strings.EqualFold(parsed.Scheme, "ssh") {
			if sshPinnedIP != "" && sshPinnedIP != validatedIP {
				return "", &capError{code: protocol.ErrCodePolicyDenied, msg: fmt.Sprintf("git remote %q defines multiple distinct ssh:// targets", remote)}
			}
			sshPinnedIP = validatedIP
		}
	}
	return sshPinnedIP, nil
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

	f, err := root.OpenFile(headPath, os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		return "", &capError{code: protocol.ErrCodeInvalidArgs, msg: "git.push could not open .git/HEAD; specify branch explicitly"}
	}
	defer f.Close()

	fi, fstatErr := f.Stat()
	if fstatErr != nil || !fi.Mode().IsRegular() {
		return "", &capError{code: protocol.ErrCodePolicyDenied, msg: ".git/HEAD must be a regular file"}
	}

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

func remoteUsesHTTPS(remotes map[string]*gitRemoteConfig, remote string, includePush bool) bool {
	rc := remotes[remote]
	if rc == nil {
		return false
	}
	for _, u := range rc.URLs {
		if strings.HasPrefix(strings.ToLower(strings.TrimSpace(u)), "https://") {
			return true
		}
	}
	if includePush {
		for _, u := range rc.PushURLs {
			if strings.HasPrefix(strings.ToLower(strings.TrimSpace(u)), "https://") {
				return true
			}
		}
	}
	return false
}

func scrubProxyCredentialsFromBytes(data []byte, rawProxyURL string) []byte {
	if len(data) == 0 || rawProxyURL == "" {
		return data
	}
	parsed, err := url.Parse(rawProxyURL)
	if err != nil || parsed.User == nil {
		return data
	}
	out := data
	if pass, hasPass := parsed.User.Password(); hasPass && pass != "" {
		out = bytes.ReplaceAll(out, []byte(pass), []byte(RedactedPlaceholder))
	}
	if full := parsed.String(); full != "" {
		sanitized := *parsed
		sanitized.User = nil
		out = bytes.ReplaceAll(out, []byte(full), []byte(sanitized.String()))
	}
	return out
}

func pinnedSSHCommand(validatedIP string) (string, error) {
	addr, err := netip.ParseAddr(strings.TrimSpace(validatedIP))
	if err != nil {
		return "", &capError{code: protocol.ErrCodePolicyDenied, msg: fmt.Sprintf("invalid validated SSH IP %q", validatedIP)}
	}
	return fmt.Sprintf(
		"ssh -F /dev/null -o GlobalKnownHostsFile=/dev/null -o StrictHostKeyChecking=yes -o BatchMode=yes -o Hostname=%s",
		addr.Unmap().String(),
	), nil
}

func (b *Broker) runGit(ctx context.Context, workspace string, readOnly bool, gitArgs ...string) (*GitCommandResult, error) {
	safeGitDir, _, cleanup, err := prepareSafeGitDir(workspace)
	if err != nil {
		return nil, err
	}
	defer cleanup()
	safeWorkTree, wtCleanup, err := prepareSafeWorkTree(workspace)
	if err != nil {
		return nil, err
	}
	defer wtCleanup()
	return b.runGitWithDir(ctx, safeWorkTree, safeGitDir, readOnly, nil, "", gitArgs...)
}

func (b *Broker) runGitWithDir(ctx context.Context, workTree, safeGitDir string, readOnly bool, extraCfgArgs []string, proxyURL string, gitArgs ...string) (*GitCommandResult, error) {
	fullArgs := make([]string, 0, len(gitHardenedPrefixArgs)+len(extraCfgArgs)+len(gitArgs)+6)
	fullArgs = append(fullArgs, "--git-dir="+safeGitDir, "--work-tree="+workTree)
	fullArgs = append(fullArgs, gitHardenedPrefixArgs...)
	if readOnly {
		fullArgs = append(fullArgs, "-c", "core.sshCommand=/bin/false")
	}
	if len(extraCfgArgs) > 0 {
		fullArgs = append(fullArgs, extraCfgArgs...)
	}
	fullArgs = append(fullArgs, gitArgs...)

	cmd := exec.CommandContext(ctx, "git", fullArgs...)
	cmd.Dir = workTree

	pathEnv := os.Getenv("PATH")
	if pathEnv == "" {
		pathEnv = "/usr/bin:/bin"
	}
	if readOnly {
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
		// Strict minimal allowlist for networked git operations — never leak host HOME,
		// SSH_AUTH_SOCK, GITHUB_TOKEN, LOCKAI_API_TOKEN, or arbitrary host environment variables.
		envList := []string{
			"PATH=" + pathEnv,
			"HOME=/nonexistent",
			"GIT_CONFIG_NOSYSTEM=1",
			"GIT_CONFIG_GLOBAL=/dev/null",
			"GIT_TERMINAL_PROMPT=0",
			"GIT_LITERAL_PATHSPECS=1",
		}
		if lang := os.Getenv("LANG"); lang != "" {
			envList = append(envList, "LANG="+lang)
		} else {
			envList = append(envList, "LANG=C")
		}
		if lcAll := os.Getenv("LC_ALL"); lcAll != "" {
			envList = append(envList, "LC_ALL="+lcAll)
		} else {
			envList = append(envList, "LC_ALL=C")
		}
		for _, k := range []string{"GIT_SSL_CAINFO", "SSL_CERT_FILE", "SSL_CERT_DIR"} {
			if v := os.Getenv(k); v != "" {
				envList = append(envList, k+"="+v)
			}
		}
		if proxyURL != "" {
			// Pass the authenticated loopback egress proxy via environment variables
			// rather than `-c http.proxy=...` in argv so the 256-bit proxy token is
			// never exposed in /proc/<pid>/cmdline.
			envList = append(envList,
				"HTTPS_PROXY="+proxyURL,
				"https_proxy="+proxyURL,
				"HTTP_PROXY="+proxyURL,
				"http_proxy="+proxyURL,
			)
		}
		cmd.Env = envList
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
			errMsg := string(scrubProxyCredentialsFromBytes([]byte(err.Error()), proxyURL))
			if b.secrets != nil {
				errMsg = b.secrets.RedactString(errMsg)
			}
			return nil, &capError{code: protocol.ErrCodeInternal, msg: fmt.Sprintf("run git: %s", errMsg)}
		}
	}

	outBytes := scrubProxyCredentialsFromBytes(stdout.Bytes(), proxyURL)
	errBytes := scrubProxyCredentialsFromBytes(stderr.Bytes(), proxyURL)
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
	gitArgs := []string{"status", "--ignore-submodules=all"}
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
	gitArgs := []string{"diff", "--no-ext-diff", "--no-textconv", "--ignore-submodules=all"}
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

	gitArgs := []string{"diff", "--no-ext-diff", "--no-textconv", "--ignore-submodules=all"}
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
	safeGitDir, remotes, cleanup, err := prepareSafeGitDir(ws)
	if err != nil {
		return nil, err
	}
	defer cleanup()
	sshPinnedIP, err := b.validateRemoteURLs(ctx, env, role, remotes, remote, false)
	if err != nil {
		return nil, err
	}

	gitArgs := []string{"fetch", "--recurse-submodules=no"}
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

	var extraCfg []string
	if sshPinnedIP != "" {
		sshCmd, pinErr := pinnedSSHCommand(sshPinnedIP)
		if pinErr != nil {
			return nil, pinErr
		}
		extraCfg = append(extraCfg, "-c", "core.sshCommand="+sshCmd)
	}
	var proxyURL string
	if remoteUsesHTTPS(remotes, remote, false) {
		proxyURL = b.ProxyURL()
		if proxyURL == "" {
			// Always route host git HTTPS through an internal authenticated IP-pinning
			// SafeDialContext proxy even when the sandbox-facing proxy.sock is disabled.
			ep := NewEgressProxy(b.engine, b.secrets, b.audit)
			ep.SetContext(env.SandboxID, env.SessionID, role)
			if pErr := ep.StartTCP("127.0.0.1:0"); pErr != nil {
				return nil, &capError{code: protocol.ErrCodeInternal, msg: fmt.Sprintf("start internal git egress proxy: %v", pErr)}
			}
			defer ep.Close()
			proxyURL = ep.TCPProxyURL()
		}
	}

	emptyWorkTree, wtErr := os.MkdirTemp("", "lockai-gitwt-*")
	if wtErr != nil {
		return nil, &capError{code: protocol.ErrCodeInternal, msg: fmt.Sprintf("create empty worktree: %v", wtErr)}
	}
	defer os.RemoveAll(emptyWorkTree)
	_ = os.Chmod(emptyWorkTree, 0o700)

	res, err := b.runGitWithDir(ctx, emptyWorkTree, safeGitDir, false, extraCfg, proxyURL, gitArgs...)
	if err != nil {
		return nil, err
	}
	if res.ExitCode == 0 {
		if syncErr := syncSafeGitFetchBack(safeGitDir, ws); syncErr != nil {
			return nil, syncErr
		}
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

	safeGitDir, remotes, cleanup, err := prepareSafeGitDir(ws)
	if err != nil {
		return nil, err
	}
	defer cleanup()
	sshPinnedIP, err := b.validateRemoteURLs(ctx, env, role, remotes, remote, true)
	if err != nil {
		return nil, err
	}

	if !b.allowRate(env.SandboxID) {
		return nil, &capError{code: protocol.ErrCodeRateLimited, msg: "network rate limit exceeded"}
	}

	gitArgs := []string{"push", "--recurse-submodules=no"}
	if args.SetUpstream {
		gitArgs = append(gitArgs, "-u")
	}
	gitArgs = append(gitArgs, "--", remote, "refs/heads/"+branch)

	var extraCfg []string
	if sshPinnedIP != "" {
		sshCmd, pinErr := pinnedSSHCommand(sshPinnedIP)
		if pinErr != nil {
			return nil, pinErr
		}
		extraCfg = append(extraCfg, "-c", "core.sshCommand="+sshCmd)
	}
	var proxyURL string
	if remoteUsesHTTPS(remotes, remote, true) {
		proxyURL = b.ProxyURL()
		if proxyURL == "" {
			ep := NewEgressProxy(b.engine, b.secrets, b.audit)
			ep.SetContext(env.SandboxID, env.SessionID, role)
			if pErr := ep.StartTCP("127.0.0.1:0"); pErr != nil {
				return nil, &capError{code: protocol.ErrCodeInternal, msg: fmt.Sprintf("start internal git egress proxy: %v", pErr)}
			}
			defer ep.Close()
			proxyURL = ep.TCPProxyURL()
		}
	}

	emptyWorkTree, wtErr := os.MkdirTemp("", "lockai-gitwt-*")
	if wtErr != nil {
		return nil, &capError{code: protocol.ErrCodeInternal, msg: fmt.Sprintf("create empty worktree: %v", wtErr)}
	}
	defer os.RemoveAll(emptyWorkTree)
	_ = os.Chmod(emptyWorkTree, 0o700)

	res, err := b.runGitWithDir(ctx, emptyWorkTree, safeGitDir, false, extraCfg, proxyURL, gitArgs...)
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

func canonicalHostPort(u *url.URL) string {
	if u == nil {
		return ""
	}
	host := strings.ToLower(strings.Trim(strings.TrimSpace(u.Hostname()), "[]"))
	port := strings.TrimSpace(u.Port())
	if port == "" {
		if strings.EqualFold(u.Scheme, "https") {
			port = "443"
		} else {
			port = "80"
		}
	}
	return net.JoinHostPort(host, port)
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

	in, err := root.OpenFile(relSrc, os.O_RDONLY|syscall.O_NONBLOCK, 0)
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
		dir, err := root.OpenFile(curRel, os.O_RDONLY|syscall.O_NONBLOCK, 0)
		if err != nil {
			return &capError{code: protocol.ErrCodePolicyDenied, msg: fmt.Sprintf("open directory %q blocked: %v", curRel, err)}
		}
		dirInfo, statErr := dir.Stat()
		if statErr != nil || !dirInfo.IsDir() {
			_ = dir.Close()
			return &capError{code: protocol.ErrCodePolicyDenied, msg: fmt.Sprintf("artifact path %q must be a real directory", curRel)}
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
// and rejecting multiple, stacked, or opaque/unsupported Content-Encoding headers
// that could smuggle secrets past redaction.
func readAndDecodeResponseBody(body io.Reader, contentEncodings []string, maxBytes int64) ([]byte, bool, bool, error) {
	var tokens []string
	for _, hdr := range contentEncodings {
		for _, part := range strings.Split(hdr, ",") {
			tok := strings.ToLower(strings.TrimSpace(part))
			if tok != "" {
				tokens = append(tokens, tok)
			}
		}
	}
	if len(tokens) > 1 {
		return nil, false, false, &capError{
			code: protocol.ErrCodePolicyDenied,
			msg:  fmt.Sprintf("multiple Content-Encoding values (%q) blocked to guarantee secret redaction", strings.Join(tokens, ", ")),
		}
	}

	ce := ""
	if len(tokens) == 1 {
		ce = tokens[0]
	}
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
			msg:  fmt.Sprintf("unsupported upstream Content-Encoding %q blocked to guarantee secret redaction", ce),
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
