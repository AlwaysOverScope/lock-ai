package control

import (
	"bufio"
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/lock-ai/lock-ai/pkg/broker"
	"github.com/lock-ai/lock-ai/pkg/policy"
	"github.com/lock-ai/lock-ai/pkg/protocol"
	"github.com/lock-ai/lock-ai/pkg/requests"
	"github.com/lock-ai/lock-ai/pkg/runtime"
	"github.com/lock-ai/lock-ai/pkg/session"
)

// APIError represents an HTTP error returned by the Lock-AI control plane.
type APIError struct {
	StatusCode int                 `json:"status_code"`
	Message    string              `json:"error"`
	Report     *policy.ProofReport `json:"report,omitempty"`
}

func (e *APIError) Error() string {
	if e.Message != "" {
		return fmt.Sprintf("lock-ai API error (HTTP %d): %s", e.StatusCode, e.Message)
	}
	return fmt.Sprintf("lock-ai API error (HTTP %d)", e.StatusCode)
}

// Client is a pure-stdlib HTTP & SSE client for the Lock-AI host control plane.
type Client struct {
	BaseURL      string
	APIToken     string
	HTTPClient   *http.Client
	StreamClient *http.Client
}

// NewClient constructs a Client targeting baseURL (falling back to LOCKAI_ADDR
// env var or http://127.0.0.1:7700) and automatically picks up LOCKAI_API_TOKEN.
func NewClient(baseURL string) *Client {
	addr := strings.TrimSpace(baseURL)
	if addr == "" {
		addr = strings.TrimSpace(os.Getenv("LOCKAI_ADDR"))
	}
	if addr == "" {
		addr = "http://127.0.0.1:7700"
	}
	if !strings.HasPrefix(addr, "http://") && !strings.HasPrefix(addr, "https://") {
		addr = "http://" + addr
	}
	addr = strings.TrimRight(addr, "/")

	return &Client{
		BaseURL:  addr,
		APIToken: strings.TrimSpace(os.Getenv("LOCKAI_API_TOKEN")),
		HTTPClient: &http.Client{
			Timeout: 30 * time.Second,
		},
		StreamClient: &http.Client{
			// No Timeout for long-lived SSE streams; governed by caller context.
		},
	}
}

func (c *Client) applyAuth(req *http.Request) {
	if tok := strings.TrimSpace(c.APIToken); tok != "" {
		req.Header.Set("Authorization", "Bearer "+tok)
	}
}

// --- Health ---

// Health probes daemon status, available runtime drivers, Landlock, and helper binaries.
func (c *Client) Health(ctx context.Context) (*HealthStatus, error) {
	var out HealthStatus
	if err := c.doJSON(ctx, http.MethodGet, "/api/health", nil, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// Metrics fetches live operational and security metrics in JSON format.
func (c *Client) Metrics(ctx context.Context) (*MetricsSnapshot, error) {
	var out MetricsSnapshot
	if err := c.doJSON(ctx, http.MethodGet, "/api/metrics?format=json", nil, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// MetricsPrometheus fetches live operational and security metrics in Prometheus
// text exposition format.
func (c *Client) MetricsPrometheus(ctx context.Context) (string, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.BaseURL+"/api/metrics", nil)
	if err != nil {
		return "", err
	}
	req.Header.Set("Accept", "text/plain; version=0.0.4")
	c.applyAuth(req)

	resp, err := c.HTTPClient.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return "", parseAPIError(resp)
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, 4*1024*1024))
	if err != nil {
		return "", fmt.Errorf("read metrics response: %w", err)
	}
	return string(data), nil
}

// --- Sandboxes ---

// CreateSandbox provisions a new managed sandbox.
func (c *Client) CreateSandbox(ctx context.Context, req CreateSandboxRequest) (*SandboxView, error) {
	var out SandboxView
	if err := c.doJSON(ctx, http.MethodPost, "/api/sandboxes", req, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// ListSandboxes returns all active managed sandboxes.
func (c *Client) ListSandboxes(ctx context.Context) ([]SandboxView, error) {
	var wrap struct {
		Sandboxes []SandboxView `json:"sandboxes"`
	}
	if err := c.doJSON(ctx, http.MethodGet, "/api/sandboxes", nil, &wrap); err != nil {
		return nil, err
	}
	return wrap.Sandboxes, nil
}

// GetSandbox fetches detailed state for sandbox id.
func (c *Client) GetSandbox(ctx context.Context, id string) (*SandboxView, error) {
	var out SandboxView
	if err := c.doJSON(ctx, http.MethodGet, "/api/sandboxes/"+url.PathEscape(id), nil, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// DestroySandbox stops sessions and tears down sandbox id.
func (c *Client) DestroySandbox(ctx context.Context, id string) error {
	return c.doJSON(ctx, http.MethodDelete, "/api/sandboxes/"+url.PathEscape(id), nil, nil)
}

// CheckpointSandbox creates a named workspace snapshot in sandbox id.
func (c *Client) CheckpointSandbox(ctx context.Context, id, name string) (string, error) {
	var wrap struct {
		Checkpoint string `json:"checkpoint"`
	}
	body := map[string]string{"name": name}
	if err := c.doJSON(ctx, http.MethodPost, "/api/sandboxes/"+url.PathEscape(id)+"/checkpoint", body, &wrap); err != nil {
		return "", err
	}
	return wrap.Checkpoint, nil
}

// RestoreSandbox restores sandbox id's workspace to checkpoint name.
func (c *Client) RestoreSandbox(ctx context.Context, id, name string) error {
	body := map[string]string{"name": name}
	return c.doJSON(ctx, http.MethodPost, "/api/sandboxes/"+url.PathEscape(id)+"/restore", body, nil)
}

// ResetSandbox stops sessions and resets sandbox id's workspace back to its clean seed.
func (c *Client) ResetSandbox(ctx context.Context, id string) error {
	return c.doJSON(ctx, http.MethodPost, "/api/sandboxes/"+url.PathEscape(id)+"/reset", nil, nil)
}

// DiffSandbox inspects ephemeral workspace changes (added, modified, deleted) relative
// to the sandbox's original seed baseline.
func (c *Client) DiffSandbox(ctx context.Context, sbID string) ([]runtime.FileChange, error) {
	var wrap struct {
		SandboxID string               `json:"sandbox_id"`
		Changes   []runtime.FileChange `json:"changes"`
	}
	path := "/api/sandboxes/" + url.PathEscape(sbID) + "/diff"
	if err := c.doJSON(ctx, http.MethodGet, path, nil, &wrap); err != nil {
		return nil, err
	}
	if wrap.Changes == nil {
		return []runtime.FileChange{}, nil
	}
	return wrap.Changes, nil
}

// --- Sessions ---

// SpawnSession launches a new interactive agent/shell session inside sbID.
func (c *Client) SpawnSession(ctx context.Context, sbID string, req SpawnSessionRequest) (*session.SessionInfo, error) {
	var out session.SessionInfo
	path := "/api/sandboxes/" + url.PathEscape(sbID) + "/sessions"
	if err := c.doJSON(ctx, http.MethodPost, path, req, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// ListSessions returns all sessions belonging to sandbox sbID.
func (c *Client) ListSessions(ctx context.Context, sbID string) ([]session.SessionInfo, error) {
	var wrap struct {
		Sessions []session.SessionInfo `json:"sessions"`
	}
	path := "/api/sandboxes/" + url.PathEscape(sbID) + "/sessions"
	if err := c.doJSON(ctx, http.MethodGet, path, nil, &wrap); err != nil {
		return nil, err
	}
	return wrap.Sessions, nil
}

// SendInput writes raw bytes/keystrokes/prompt text into a live session's PTY.
func (c *Client) SendInput(ctx context.Context, sbID, sess string, data []byte) error {
	path := "/api/sandboxes/" + url.PathEscape(sbID) + "/sessions/" + url.PathEscape(sess) + "/input"
	body := map[string]string{
		"data_base64": base64.StdEncoding.EncodeToString(data),
	}
	return c.doJSON(ctx, http.MethodPost, path, body, nil)
}

// ResizeSession updates the PTY window size for a live session.
func (c *Client) ResizeSession(ctx context.Context, sbID, sess string, cols, rows uint16) error {
	path := "/api/sandboxes/" + url.PathEscape(sbID) + "/sessions/" + url.PathEscape(sess) + "/resize"
	body := map[string]uint16{"cols": cols, "rows": rows}
	return c.doJSON(ctx, http.MethodPost, path, body, nil)
}

// StopSession terminates a single session inside sbID.
func (c *Client) StopSession(ctx context.Context, sbID, sess string) error {
	path := "/api/sandboxes/" + url.PathEscape(sbID) + "/sessions/" + url.PathEscape(sess)
	return c.doJSON(ctx, http.MethodDelete, path, nil, nil)
}

// StreamSession subscribes to a session's SSE stream, invoking onChunk with
// scrollback and live PTY output bytes until the session exits or ctx is cancelled.
func (c *Client) StreamSession(ctx context.Context, sbID, sess string, onChunk func([]byte)) error {
	endpoint := c.BaseURL + "/api/sandboxes/" + url.PathEscape(sbID) + "/sessions/" + url.PathEscape(sess) + "/stream"
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return err
	}
	req.Header.Set("Accept", "text/event-stream")
	c.applyAuth(req)

	resp, err := c.StreamClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return parseAPIError(resp)
	}

	return readSSE(ctx, resp.Body, func(eventName, data string) bool {
		switch eventName {
		case "scrollback", "output":
			var payload struct {
				DataBase64 string `json:"data_base64"`
				Text       string `json:"text"`
			}
			if err := json.Unmarshal([]byte(data), &payload); err == nil {
				var chunk []byte
				if payload.DataBase64 != "" {
					if decoded, decErr := base64.StdEncoding.DecodeString(payload.DataBase64); decErr == nil {
						chunk = decoded
					}
				} else if payload.Text != "" {
					chunk = []byte(payload.Text)
				}
				if len(chunk) > 0 && onChunk != nil {
					onChunk(chunk)
				}
			}
		case "status":
			var st struct {
				Status string `json:"status"`
			}
			if err := json.Unmarshal([]byte(data), &st); err == nil && st.Status == string(session.StatusExited) {
				return false // stop cleanly on session exit
			}
		}
		return true
	})
}

// --- Policy & Grants ---

// GetPolicy fetches a sandbox's active policy, version, live grants, and summary.
func (c *Client) GetPolicy(ctx context.Context, sbID string) (*PolicyView, error) {
	var out PolicyView
	path := "/api/sandboxes/" + url.PathEscape(sbID) + "/policy"
	if err := c.doJSON(ctx, http.MethodGet, path, nil, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// UpdatePolicy statically proves and live-applies a full policy update to sbID.
func (c *Client) UpdatePolicy(ctx context.Context, sbID string, req UpdatePolicyRequest) (*UpdatePolicyResponse, error) {
	var out UpdatePolicyResponse
	path := "/api/sandboxes/" + url.PathEscape(sbID) + "/policy"
	if err := c.doJSON(ctx, http.MethodPut, path, req, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// AddGrant activates a live temporary grant on sandbox sbID.
func (c *Client) AddGrant(ctx context.Context, sbID string, req AddGrantRequest) (*policy.TempGrant, error) {
	var out policy.TempGrant
	path := "/api/sandboxes/" + url.PathEscape(sbID) + "/policy/grant"
	if err := c.doJSON(ctx, http.MethodPost, path, req, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// RevokeGrant immediately revokes an active live grant by ID.
func (c *Client) RevokeGrant(ctx context.Context, sbID, grantID string) error {
	path := "/api/sandboxes/" + url.PathEscape(sbID) + "/policy/grant/" + url.PathEscape(grantID)
	return c.doJSON(ctx, http.MethodDelete, path, nil, nil)
}

// --- Agent Requests ---

// ListRequests lists permission, feature, and tool requests for sbID.
func (c *Client) ListRequests(ctx context.Context, sbID string, status requests.RequestStatus) ([]*requests.AgentRequest, error) {
	var wrap struct {
		Requests []*requests.AgentRequest `json:"requests"`
	}
	path := "/api/sandboxes/" + url.PathEscape(sbID) + "/requests"
	if status != "" {
		path += "?status=" + url.QueryEscape(string(status))
	}
	if err := c.doJSON(ctx, http.MethodGet, path, nil, &wrap); err != nil {
		return nil, err
	}
	return wrap.Requests, nil
}

// ApproveRequest approves a pending request (and live-applies any permission grant).
func (c *Client) ApproveRequest(ctx context.Context, sbID, reqID string, dec RequestDecisionRequest) (*requests.AgentRequest, error) {
	var out requests.AgentRequest
	path := "/api/sandboxes/" + url.PathEscape(sbID) + "/requests/" + url.PathEscape(reqID) + "/approve"
	if err := c.doJSON(ctx, http.MethodPost, path, dec, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// DenyRequest denies a pending agent request.
func (c *Client) DenyRequest(ctx context.Context, sbID, reqID string, dec RequestDecisionRequest) (*requests.AgentRequest, error) {
	var out requests.AgentRequest
	path := "/api/sandboxes/" + url.PathEscape(sbID) + "/requests/" + url.PathEscape(reqID) + "/deny"
	if err := c.doJSON(ctx, http.MethodPost, path, dec, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// FulfillRequest marks a pending feature or tool request as fulfilled.
func (c *Client) FulfillRequest(ctx context.Context, sbID, reqID string, dec RequestDecisionRequest) (*requests.AgentRequest, error) {
	var out requests.AgentRequest
	path := "/api/sandboxes/" + url.PathEscape(sbID) + "/requests/" + url.PathEscape(reqID) + "/fulfill"
	if err := c.doJSON(ctx, http.MethodPost, path, dec, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// --- Internal Bus & Emitted Outputs ---

// BusMessages polls recent internal agent bus messages inside sbID.
func (c *Client) BusMessages(ctx context.Context, sbID, channel string, afterID uint64, limit int) (*protocol.BusPollResponse, error) {
	q := url.Values{}
	if channel != "" {
		q.Set("channel", channel)
	}
	if afterID > 0 {
		q.Set("after_id", strconv.FormatUint(afterID, 10))
	}
	if limit > 0 {
		q.Set("limit", strconv.Itoa(limit))
	}
	path := "/api/sandboxes/" + url.PathEscape(sbID) + "/bus"
	if encoded := q.Encode(); encoded != "" {
		path += "?" + encoded
	}
	var out protocol.BusPollResponse
	if err := c.doJSON(ctx, http.MethodGet, path, nil, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// PublishBus publishes an operator message onto sandbox sbID's internal bus.
func (c *Client) PublishBus(ctx context.Context, sbID, channel, from, kind, body string, data json.RawMessage) (*protocol.BusMessage, error) {
	var out protocol.BusMessage
	path := "/api/sandboxes/" + url.PathEscape(sbID) + "/bus"
	req := map[string]any{
		"channel": channel,
		"from":    from,
		"kind":    kind,
		"body":    body,
		"data":    data,
	}
	if err := c.doJSON(ctx, http.MethodPost, path, req, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// EmittedOutputs fetches explicitly emitted outputs from sandbox sbID.
func (c *Client) EmittedOutputs(ctx context.Context, sbID string) ([]broker.EmittedOutput, error) {
	var wrap struct {
		Outputs []broker.EmittedOutput `json:"outputs"`
	}
	path := "/api/sandboxes/" + url.PathEscape(sbID) + "/outputs"
	if err := c.doJSON(ctx, http.MethodGet, path, nil, &wrap); err != nil {
		return nil, err
	}
	return wrap.Outputs, nil
}

// --- External Plugins ---

// ListPlugins returns all registered external-repo plugins.
func (c *Client) ListPlugins(ctx context.Context) ([]*requests.PluginManifest, error) {
	var wrap struct {
		Plugins []*requests.PluginManifest `json:"plugins"`
	}
	if err := c.doJSON(ctx, http.MethodGet, "/api/plugins", nil, &wrap); err != nil {
		return nil, err
	}
	return wrap.Plugins, nil
}

// RegisterPlugin hot-registers an external-repo plugin manifest.
func (c *Client) RegisterPlugin(ctx context.Context, m requests.PluginManifest) (*requests.PluginManifest, error) {
	var out requests.PluginManifest
	if err := c.doJSON(ctx, http.MethodPost, "/api/plugins", m, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// UnregisterPlugin removes a registered plugin by ID.
func (c *Client) UnregisterPlugin(ctx context.Context, id string) error {
	return c.doJSON(ctx, http.MethodDelete, "/api/plugins/"+url.PathEscape(id), nil, nil)
}

// --- Audit ---

// AuditRecent retrieves up to limit most recent security audit events.
func (c *Client) AuditRecent(ctx context.Context, limit int) ([]policy.AuditEvent, error) {
	var wrap struct {
		Events []policy.AuditEvent `json:"events"`
	}
	path := "/api/audit"
	if limit > 0 {
		path += "?limit=" + strconv.Itoa(limit)
	}
	if err := c.doJSON(ctx, http.MethodGet, path, nil, &wrap); err != nil {
		return nil, err
	}
	return wrap.Events, nil
}

// StreamAudit subscribes to the live SSE audit log stream until ctx is cancelled.
func (c *Client) StreamAudit(ctx context.Context, onEvent func(policy.AuditEvent)) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.BaseURL+"/api/audit/stream", nil)
	if err != nil {
		return err
	}
	req.Header.Set("Accept", "text/event-stream")
	c.applyAuth(req)

	resp, err := c.StreamClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return parseAPIError(resp)
	}

	return readSSE(ctx, resp.Body, func(eventName, data string) bool {
		switch eventName {
		case "init":
			var wrap struct {
				Events []policy.AuditEvent `json:"events"`
			}
			if err := json.Unmarshal([]byte(data), &wrap); err == nil && onEvent != nil {
				for _, ev := range wrap.Events {
					onEvent(ev)
				}
			}
		case "audit":
			var ev policy.AuditEvent
			if err := json.Unmarshal([]byte(data), &ev); err == nil && onEvent != nil {
				onEvent(ev)
			}
		}
		return true
	})
}

// --- Internal HTTP / SSE helpers ---

func (c *Client) doJSON(ctx context.Context, method, path string, reqBody any, respOut any) error {
	var bodyReader io.Reader
	if reqBody != nil {
		b, err := json.Marshal(reqBody)
		if err != nil {
			return fmt.Errorf("marshal request: %w", err)
		}
		bodyReader = bytes.NewReader(b)
	}

	req, err := http.NewRequestWithContext(ctx, method, c.BaseURL+path, bodyReader)
	if err != nil {
		return err
	}
	if reqBody != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	req.Header.Set("Accept", "application/json")
	c.applyAuth(req)

	resp, err := c.HTTPClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return parseAPIError(resp)
	}

	if respOut == nil {
		_, _ = io.Copy(io.Discard, resp.Body)
		return nil
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, 16*1024*1024))
	if err != nil {
		return fmt.Errorf("read response: %w", err)
	}
	if len(bytes.TrimSpace(data)) == 0 {
		return nil
	}
	if err := json.Unmarshal(data, respOut); err != nil {
		return fmt.Errorf("decode response: %w", err)
	}
	return nil
}

func parseAPIError(resp *http.Response) error {
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 256*1024))
	apiErr := &APIError{
		StatusCode: resp.StatusCode,
		Message:    strings.TrimSpace(string(raw)),
	}
	var parsed struct {
		Error  string              `json:"error"`
		Report *policy.ProofReport `json:"report,omitempty"`
	}
	if err := json.Unmarshal(raw, &parsed); err == nil {
		if parsed.Error != "" {
			apiErr.Message = parsed.Error
		}
		apiErr.Report = parsed.Report
	}
	return apiErr
}

// readSSE parses Server-Sent Events frames from r and invokes handle(event, data).
// Returning false from handle stops streaming cleanly.
func readSSE(ctx context.Context, r io.Reader, handle func(event, data string) bool) error {
	scanner := bufio.NewScanner(r)
	scanner.Buffer(make([]byte, 64*1024), 4*1024*1024)

	var eventName string
	var dataLines []string

	dispatch := func() bool {
		if len(dataLines) == 0 {
			eventName = ""
			return true
		}
		ev := eventName
		if ev == "" {
			ev = "message"
		}
		payload := strings.Join(dataLines, "\n")
		eventName = ""
		dataLines = dataLines[:0]
		return handle(ev, payload)
	}

	for scanner.Scan() {
		line := scanner.Text()
		if line == "" {
			if !dispatch() {
				return nil
			}
			continue
		}
		if strings.HasPrefix(line, ":") {
			// SSE comment / keepalive
			continue
		}
		if strings.HasPrefix(line, "event:") {
			eventName = strings.TrimSpace(strings.TrimPrefix(line, "event:"))
			continue
		}
		if strings.HasPrefix(line, "data:") {
			val := strings.TrimPrefix(line, "data:")
			val = strings.TrimPrefix(val, " ")
			dataLines = append(dataLines, val)
		}
	}

	if err := scanner.Err(); err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		return err
	}
	_ = dispatch()
	return ctx.Err()
}
