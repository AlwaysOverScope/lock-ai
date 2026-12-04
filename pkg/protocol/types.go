package protocol

import (
	"encoding/json"
	"time"
)

// MessageType identifies the kind of framed message exchanged between
// in-sandbox guests (lockctl / agents) and the trusted host broker.
type MessageType string

const (
	MsgCapabilityCall   MessageType = "capability.call"
	MsgCapabilityList   MessageType = "capability.list"
	MsgRequestSubmit    MessageType = "request.submit"
	MsgRequestStatus    MessageType = "request.status"
	MsgBusPublish       MessageType = "bus.publish"
	MsgBusPoll          MessageType = "bus.poll"
	MsgBusWait          MessageType = "bus.wait"
	MsgBusList          MessageType = "bus.list"
	MsgSessionInfo      MessageType = "session.info"
	MsgPolicySummary    MessageType = "policy.summary"
	MsgPing             MessageType = "ping"
)

// Envelope is the canonical request frame sent from inside a sandbox to the host broker.
type Envelope struct {
	ID           string          `json:"id"`
	Type         MessageType     `json:"type"`
	SandboxID    string          `json:"sandbox_id"`
	SessionID    string          `json:"session_id"`
	AgentName    string          `json:"agent_name,omitempty"`
	SessionToken string          `json:"session_token,omitempty"`
	Payload      json.RawMessage `json:"payload,omitempty"`
	Timestamp    time.Time       `json:"timestamp"`
}

// Response is the canonical reply frame sent from the host broker back to the sandbox.
type Response struct {
	ID        string          `json:"id"`
	OK        bool            `json:"ok"`
	Error     string          `json:"error,omitempty"`
	ErrorCode string          `json:"error_code,omitempty"`
	Payload   json.RawMessage `json:"payload,omitempty"`
	Duration  int64           `json:"duration_ms"`
}

// Error codes returned by the broker for programmatic handling by agents.
const (
	ErrCodePolicyDenied     = "POLICY_DENIED"
	ErrCodeRateLimited      = "RATE_LIMITED"
	ErrCodeUnknownCap       = "UNKNOWN_CAPABILITY"
	ErrCodeInvalidArgs      = "INVALID_ARGS"
	ErrCodeTimeout          = "TIMEOUT"
	ErrCodeInternal         = "INTERNAL_ERROR"
	ErrCodeApprovalRequired = "APPROVAL_REQUIRED"
)

// CapabilityCallPayload invokes a host-mediated capability (built-in or external plugin).
type CapabilityCallPayload struct {
	Capability string          `json:"capability"` // e.g. "web.fetch", "git.push", "export.artifact", "plugin.sql_query"
	Args       json.RawMessage `json:"args,omitempty"`
	TimeoutMs  int             `json:"timeout_ms,omitempty"`
}

// CapabilityDescriptor describes an available host-mediated capability with minimal token footprint.
type CapabilityDescriptor struct {
	Name        string            `json:"name"`
	Category    string            `json:"category"` // "web", "git", "export", "emit", "plugin"
	Description string            `json:"description"`
	Provider    string            `json:"provider"` // "builtin" or external plugin ID
	ArgsHint    string            `json:"args_hint,omitempty"`
	Allowed     bool              `json:"allowed"`
	Metadata    map[string]string `json:"metadata,omitempty"`
}

// CapabilityListResponse lists capabilities visible to the calling session.
type CapabilityListResponse struct {
	Capabilities []CapabilityDescriptor `json:"capabilities"`
}

// AgentRequestKind classifies what an agent is asking the host/operator/external repo for.
type AgentRequestKind string

const (
	RequestKindPermission AgentRequestKind = "permission" // e.g. allow domain, allow capability, expand FS
	RequestKindFeature    AgentRequestKind = "feature"    // e.g. request a new capability/enhancement for external tooling
	RequestKindTool       AgentRequestKind = "tool"       // e.g. request mounting/installing a tool from another repo
)

// AgentRequestPayload is sent by an agent inside the sandbox via `lockctl req ...`.
type AgentRequestPayload struct {
	Kind          AgentRequestKind  `json:"kind"`
	Title         string            `json:"title"`
	Justification string            `json:"justification"`
	Target        string            `json:"target,omitempty"`     // e.g. domain "docs.rs", capability "git.push", tool name
	Scope         string            `json:"scope,omitempty"`      // "session" or "sandbox"
	TTLSeconds    int               `json:"ttl_seconds,omitempty"`
	Spec          json.RawMessage   `json:"spec,omitempty"`       // arbitrary structured spec for external repos
	Metadata      map[string]string `json:"metadata,omitempty"`
	Wait          bool              `json:"wait,omitempty"`       // if true, block until approved/denied or timeout
	WaitTimeoutMs int               `json:"wait_timeout_ms,omitempty"`
}

// AgentRequestStatusPayload queries the status of a previously submitted request.
type AgentRequestStatusPayload struct {
	RequestID string `json:"request_id"`
}

// AgentRequestResult is returned to the sandbox after submitting or polling a request.
type AgentRequestResult struct {
	RequestID string            `json:"request_id"`
	Status    string            `json:"status"` // "pending", "approved", "denied", "fulfilled", "expired"
	Decision  string            `json:"decision_note,omitempty"`
	Handler   string            `json:"handler,omitempty"` // "operator" or external plugin ID
	ExpiresAt *time.Time        `json:"expires_at,omitempty"`
	Metadata  map[string]string `json:"metadata,omitempty"`
}

// BusPublishPayload sends a message to another session or channel inside the SAME sandbox.
type BusPublishPayload struct {
	Channel string          `json:"channel"`          // e.g. "general", "review", or "@coder"
	Kind    string          `json:"kind,omitempty"`   // "chat", "handoff", "artifact", "status"
	Body    string          `json:"body"`
	Data    json.RawMessage `json:"data,omitempty"`
}

// BusPollPayload retrieves recent messages from the sandbox's internal agent bus.
type BusPollPayload struct {
	Channel string `json:"channel,omitempty"`
	AfterID uint64 `json:"after_id,omitempty"`
	Limit   int    `json:"limit,omitempty"`
}

// BusWaitPayload blocks until new messages arrive on the sandbox's internal agent bus
// or the requested timeout expires.
type BusWaitPayload struct {
	Channel   string `json:"channel,omitempty"`
	AfterID   uint64 `json:"after_id,omitempty"`
	TimeoutMs int    `json:"timeout_ms,omitempty"` // default 30000, max 60000
	Limit     int    `json:"limit,omitempty"`
}

// BusMessage is a single internal collaboration message shared among sessions in a sandbox.
type BusMessage struct {
	ID        uint64          `json:"id"`
	SandboxID string          `json:"sandbox_id"`
	Channel   string          `json:"channel"`
	From      string          `json:"from"`
	Kind      string          `json:"kind"`
	Body      string          `json:"body"`
	Data      json.RawMessage `json:"data,omitempty"`
	Timestamp time.Time       `json:"timestamp"`
}

// BusPollResponse returns messages from the internal sandbox bus.
type BusPollResponse struct {
	Messages []BusMessage `json:"messages"`
	LastID   uint64       `json:"last_id"`
}
