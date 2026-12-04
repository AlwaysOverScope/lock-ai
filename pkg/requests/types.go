package requests

import (
	"encoding/json"
	"maps"
	"slices"
	"time"

	"github.com/lock-ai/lock-ai/pkg/protocol"
)

// RequestStatus represents the lifecycle state of an agent request.
type RequestStatus string

const (
	StatusPending   RequestStatus = "pending"
	StatusApproved  RequestStatus = "approved"
	StatusDenied    RequestStatus = "denied"
	StatusFulfilled RequestStatus = "fulfilled"
	StatusExpired   RequestStatus = "expired"
)

// IsTerminal reports whether the request has reached a final state.
func (s RequestStatus) IsTerminal() bool {
	switch s {
	case StatusApproved, StatusDenied, StatusFulfilled, StatusExpired:
		return true
	default:
		return false
	}
}

// AgentRequest is the full host-side record of a permission, feature, or tool
// request submitted by an in-sandbox agent.
type AgentRequest struct {
	ID            string                    `json:"id"`
	SandboxID     string                    `json:"sandbox_id"`
	SessionID     string                    `json:"session_id"`
	AgentName     string                    `json:"agent_name,omitempty"`
	Kind          protocol.AgentRequestKind `json:"kind"`
	Title         string                    `json:"title"`
	Justification string                    `json:"justification"`
	Target        string                    `json:"target,omitempty"`
	Scope         string                    `json:"scope,omitempty"`
	TTLSeconds    int                       `json:"ttl_seconds,omitempty"`
	Spec          json.RawMessage           `json:"spec,omitempty"`
	Metadata      map[string]string         `json:"metadata,omitempty"`
	Status        RequestStatus             `json:"status"`
	DecisionNote  string                    `json:"decision_note,omitempty"`
	Handler       string                    `json:"handler,omitempty"`
	CreatedAt     time.Time                 `json:"created_at"`
	UpdatedAt     time.Time                 `json:"updated_at"`
	ExpiresAt     *time.Time                `json:"expires_at,omitempty"`
}

// Clone returns a deep copy of the AgentRequest.
func (r *AgentRequest) Clone() *AgentRequest {
	if r == nil {
		return nil
	}
	cp := *r
	if r.Spec != nil {
		cp.Spec = slices.Clone(r.Spec)
	}
	if r.Metadata != nil {
		cp.Metadata = maps.Clone(r.Metadata)
	}
	if r.ExpiresAt != nil {
		t := *r.ExpiresAt
		cp.ExpiresAt = &t
	}
	return &cp
}

// ToResult converts an AgentRequest into the wire-level protocol.AgentRequestResult
// returned to in-sandbox agents.
func (r *AgentRequest) ToResult() protocol.AgentRequestResult {
	var exp *time.Time
	if r.ExpiresAt != nil {
		t := *r.ExpiresAt
		exp = &t
	}
	var meta map[string]string
	if r.Metadata != nil {
		meta = maps.Clone(r.Metadata)
	}
	return protocol.AgentRequestResult{
		RequestID: r.ID,
		Status:    string(r.Status),
		Decision:  r.DecisionNote,
		Handler:   r.Handler,
		ExpiresAt: exp,
		Metadata:  meta,
	}
}

// PluginKind identifies the transport mechanism used to communicate with an
// external-repo plugin.
type PluginKind string

const (
	PluginKindHTTP PluginKind = "http" // Webhook / REST service from another repo
	PluginKindUnix PluginKind = "unix" // Local Unix domain socket HTTP sidecar
	PluginKindExec PluginKind = "exec" // External CLI binary or script (JSON stdin/stdout)
)

// PluginToolDef declares a single host-mediated tool exposed by an external plugin.
type PluginToolDef struct {
	Name        string            `json:"name"`
	Category    string            `json:"category,omitempty"`
	Description string            `json:"description,omitempty"`
	ArgsHint    string            `json:"args_hint,omitempty"`
	Metadata    map[string]string `json:"metadata,omitempty"`
}

// PluginManifest describes an external-repo plugin registered with lock-ai.
type PluginManifest struct {
	ID                   string                      `json:"id"`
	Name                 string                      `json:"name"`
	Version              string                      `json:"version,omitempty"`
	Kind                 PluginKind                  `json:"kind"`
	Endpoint             string                      `json:"endpoint"`
	Args                 []string                    `json:"args,omitempty"`
	AuthToken            string                      `json:"auth_token,omitempty"`
	HandlesRequests      []protocol.AgentRequestKind `json:"handles_requests,omitempty"`
	Tools                []PluginToolDef             `json:"tools,omitempty"`
	TimeoutMs            int                         `json:"timeout_ms,omitempty"`
	Enabled              bool                        `json:"enabled"`
	AllowDynamicRegister bool                        `json:"allow_dynamic_register,omitempty"`
	RegisteredAt         time.Time                   `json:"registered_at"`
}

// Clone returns a deep copy of the PluginManifest.
func (m *PluginManifest) Clone() *PluginManifest {
	if m == nil {
		return nil
	}
	cp := *m
	cp.Args = slices.Clone(m.Args)
	cp.HandlesRequests = slices.Clone(m.HandlesRequests)
	if m.Tools != nil {
		cp.Tools = make([]PluginToolDef, len(m.Tools))
		for i, td := range m.Tools {
			if td.Metadata != nil {
				td.Metadata = maps.Clone(td.Metadata)
			}
			cp.Tools[i] = td
		}
	}
	return &cp
}

// RedactedClone returns a deep copy of the PluginManifest with any non-empty
// AuthToken replaced by "[REDACTED]" for safe API/UI serialization.
func (m *PluginManifest) RedactedClone() *PluginManifest {
	cp := m.Clone()
	if cp == nil {
		return nil
	}
	if cp.AuthToken != "" {
		cp.AuthToken = "[REDACTED]"
	}
	return cp
}

// PluginInvokeRequest is the JSON wire payload sent to an external plugin to
// execute a registered tool.
type PluginInvokeRequest struct {
	Tool      string            `json:"tool"`
	SandboxID string            `json:"sandbox_id"`
	SessionID string            `json:"session_id"`
	AgentName string            `json:"agent_name,omitempty"`
	Args      json.RawMessage   `json:"args,omitempty"`
	Metadata  map[string]string `json:"metadata,omitempty"`
}

// PluginInvokeResponse is the JSON wire response returned by an external plugin
// after executing a tool.
type PluginInvokeResponse struct {
	OK       bool              `json:"ok"`
	Result   json.RawMessage   `json:"result,omitempty"`
	Error    string            `json:"error,omitempty"`
	Metadata map[string]string `json:"metadata,omitempty"`
}

// PluginRequestEvent is the JSON wire payload dispatched to subscribed plugins
// when an agent submits a permission, feature, or tool request.
type PluginRequestEvent struct {
	Event   string       `json:"event"` // "agent.request"
	Request AgentRequest `json:"request"`
}

// PluginRequestDecision is the JSON wire response returned by a plugin handling
// an AgentRequest event.
//
// Action may be:
//   - "approve": approve the request (applying policy TempGrant for permission requests)
//   - "deny": deny the request
//   - "fulfill": mark the request fulfilled (e.g. issue filed or tool provisioned)
//   - "defer" or "": acknowledge/observe the request and leave decision to operator
type PluginRequestDecision struct {
	Action         string            `json:"action"`
	Note           string            `json:"note,omitempty"`
	TTLSeconds     int               `json:"ttl_seconds,omitempty"`
	Metadata       map[string]string `json:"metadata,omitempty"`
	RegisterPlugin *PluginManifest   `json:"register_plugin,omitempty"`
}
