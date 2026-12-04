package broker

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"strings"
	"sync/atomic"
	"time"

	"github.com/lock-ai/lock-ai/pkg/protocol"
)

const (
	mcpProtocolVersion = "2024-11-05"
	defaultMCPTimeout  = 30 * time.Second
	maxMCPLineBytes    = 4 * 1024 * 1024 // 4 MiB
)

// MCPAdapter is a thin, ultra-low-token Meta-MCP server (JSON-RPC 2.0 over
// stdio / io.Reader+io.Writer) designed to run inside an isolated sandbox
// (`lockctl mcp`) with zero direct internet access and zero raw credentials.
//
// Instead of mounting N verbose MCP server schemas (10,000+ context tokens),
// MCPAdapter exposes ONLY 3 ultra-compact meta-tools (~200 tokens total):
//  1. list_capabilities
//  2. call_capability
//  3. request_access
//
// Every call is forwarded over the framed host broker endpoint via protocol.Call.
type MCPAdapter struct {
	BrokerEndpoint string
	SandboxID      string
	SessionID      string
	AgentName      string
	SessionToken   string
	Timeout        time.Duration
	ServerName     string
	ServerVersion  string

	reqSeq atomic.Uint64
}

// NewMCPAdapter constructs a Meta-MCP adapter targeting brokerEndpoint.
func NewMCPAdapter(brokerEndpoint, sandboxID, sessionID, agentName string) *MCPAdapter {
	return &MCPAdapter{
		BrokerEndpoint: brokerEndpoint,
		SandboxID:      sandboxID,
		SessionID:      sessionID,
		AgentName:      agentName,
		SessionToken:   strings.TrimSpace(os.Getenv("LOCKAI_SESSION_TOKEN")),
		Timeout:        defaultMCPTimeout,
		ServerName:     "lock-ai-broker",
		ServerVersion:  "0.1.0",
	}
}

type jsonRPCRequest struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params,omitempty"`
}

type jsonRPCResponse struct {
	JSONRPC string        `json:"jsonrpc"`
	ID      any           `json:"id"`
	Result  any           `json:"result,omitempty"`
	Error   *jsonRPCError `json:"error,omitempty"`
}

type jsonRPCError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

type mcpToolDef struct {
	Name        string         `json:"name"`
	Description string         `json:"description"`
	InputSchema map[string]any `json:"inputSchema"`
}

type mcpToolCallParams struct {
	Name      string          `json:"name"`
	Arguments json.RawMessage `json:"arguments,omitempty"`
}

type mcpToolResult struct {
	Content []mcpTextContent `json:"content"`
	IsError bool             `json:"isError,omitempty"`
}

type mcpTextContent struct {
	Type string `json:"type"`
	Text string `json:"text"`
}

// MCPTools returns the compact 3-tool meta-MCP tool catalog.
func MCPTools() []mcpToolDef {
	return []mcpToolDef{
		{
			Name:        "list_capabilities",
			Description: "Discover allowed host capabilities and plugins",
			InputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"category": map[string]any{"type": "string"},
				},
			},
		},
		{
			Name:        "call_capability",
			Description: "Invoke a host-mediated capability",
			InputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"capability": map[string]any{"type": "string"},
					"args":       map[string]any{"type": "object"},
				},
				"required": []string{"capability"},
			},
		},
		{
			Name:        "request_access",
			Description: "Request permission, feature, or tool from host",
			InputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"kind":          map[string]any{"type": "string", "enum": []string{"permission", "feature", "tool"}},
					"title":         map[string]any{"type": "string"},
					"justification": map[string]any{"type": "string"},
					"target":        map[string]any{"type": "string"},
					"wait":          map[string]any{"type": "boolean"},
				},
				"required": []string{"kind", "title", "justification"},
			},
		},
	}
}

// Serve runs the newline-delimited JSON-RPC 2.0 MCP loop over r and w until EOF
// or ctx cancellation.
func (a *MCPAdapter) Serve(ctx context.Context, r io.Reader, w io.Writer) error {
	scanner := bufio.NewScanner(r)
	scanner.Buffer(make([]byte, 0, 64*1024), maxMCPLineBytes)

	for scanner.Scan() {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		line := bytes.TrimSpace(scanner.Bytes())
		if len(line) == 0 {
			continue
		}
		out, hasReply := a.HandleRequest(ctx, line)
		if !hasReply {
			continue
		}
		if _, err := w.Write(append(out, '\n')); err != nil {
			return fmt.Errorf("write mcp response: %w", err)
		}
	}
	if err := scanner.Err(); err != nil {
		return fmt.Errorf("read mcp stream: %w", err)
	}
	return nil
}

// HandleRequest processes a single raw JSON-RPC 2.0 message.
// Returns (responseJSON, true) for requests or (nil, false) for notifications.
func (a *MCPAdapter) HandleRequest(ctx context.Context, raw []byte) ([]byte, bool) {
	var req jsonRPCRequest
	if err := json.Unmarshal(raw, &req); err != nil {
		return marshalRPC(jsonRPCResponse{
			JSONRPC: "2.0",
			ID:      nil,
			Error:   &jsonRPCError{Code: -32700, Message: "parse error: " + err.Error()},
		}), true
	}

	isNotification := len(bytes.TrimSpace(req.ID)) == 0
	var idVal any
	if !isNotification {
		_ = json.Unmarshal(req.ID, &idVal)
	}

	switch req.Method {
	case "notifications/initialized", "notifications/cancelled":
		return nil, false

	case "initialize":
		serverName := a.ServerName
		if serverName == "" {
			serverName = "lock-ai-broker"
		}
		serverVer := a.ServerVersion
		if serverVer == "" {
			serverVer = "0.1.0"
		}
		if isNotification {
			return nil, false
		}
		return marshalRPC(jsonRPCResponse{
			JSONRPC: "2.0",
			ID:      idVal,
			Result: map[string]any{
				"protocolVersion": mcpProtocolVersion,
				"capabilities": map[string]any{
					"tools": map[string]any{},
				},
				"serverInfo": map[string]any{
					"name":    serverName,
					"version": serverVer,
				},
			},
		}), true

	case "ping":
		if isNotification {
			return nil, false
		}
		return marshalRPC(jsonRPCResponse{
			JSONRPC: "2.0",
			ID:      idVal,
			Result:  map[string]any{},
		}), true

	case "tools/list":
		if isNotification {
			return nil, false
		}
		return marshalRPC(jsonRPCResponse{
			JSONRPC: "2.0",
			ID:      idVal,
			Result: map[string]any{
				"tools": MCPTools(),
			},
		}), true

	case "tools/call":
		if isNotification {
			return nil, false
		}
		return a.handleToolsCall(ctx, idVal, req.Params), true

	default:
		if isNotification {
			return nil, false
		}
		return marshalRPC(jsonRPCResponse{
			JSONRPC: "2.0",
			ID:      idVal,
			Error:   &jsonRPCError{Code: -32601, Message: fmt.Sprintf("method not found: %s", req.Method)},
		}), true
	}
}

func (a *MCPAdapter) handleToolsCall(ctx context.Context, idVal any, rawParams json.RawMessage) []byte {
	var params mcpToolCallParams
	if err := json.Unmarshal(rawParams, &params); err != nil {
		return marshalRPC(jsonRPCResponse{
			JSONRPC: "2.0",
			ID:      idVal,
			Error:   &jsonRPCError{Code: -32602, Message: "invalid tools/call params: " + err.Error()},
		})
	}

	switch params.Name {
	case "list_capabilities":
		return a.execListCapabilities(ctx, idVal, params.Arguments)
	case "call_capability":
		return a.execCallCapability(ctx, idVal, params.Arguments)
	case "request_access":
		return a.execRequestAccess(ctx, idVal, params.Arguments)
	default:
		return marshalRPC(jsonRPCResponse{
			JSONRPC: "2.0",
			ID:      idVal,
			Error:   &jsonRPCError{Code: -32602, Message: fmt.Sprintf("unknown tool: %s", params.Name)},
		})
	}
}

func (a *MCPAdapter) execListCapabilities(ctx context.Context, idVal any, rawArgs json.RawMessage) []byte {
	var filter struct {
		Category string `json:"category,omitempty"`
	}
	if len(bytes.TrimSpace(rawArgs)) > 0 {
		_ = json.Unmarshal(rawArgs, &filter)
	}

	resp, err := a.callBroker(ctx, protocol.MsgCapabilityList, nil)
	if err != nil {
		return toolErrorRPC(idVal, err.Error())
	}
	if !resp.OK {
		return brokerErrorRPC(idVal, resp)
	}

	if cat := strings.ToLower(strings.TrimSpace(filter.Category)); cat != "" {
		var list protocol.CapabilityListResponse
		if err := json.Unmarshal(resp.Payload, &list); err == nil {
			filtered := make([]protocol.CapabilityDescriptor, 0, len(list.Capabilities))
			for _, c := range list.Capabilities {
				if strings.ToLower(c.Category) == cat {
					filtered = append(filtered, c)
				}
			}
			compact, _ := json.Marshal(protocol.CapabilityListResponse{Capabilities: filtered})
			return toolSuccessRPC(idVal, string(compact))
		}
	}

	return toolSuccessRPC(idVal, string(resp.Payload))
}

func (a *MCPAdapter) execCallCapability(ctx context.Context, idVal any, rawArgs json.RawMessage) []byte {
	var args struct {
		Capability string          `json:"capability"`
		Args       json.RawMessage `json:"args,omitempty"`
		TimeoutMs  int             `json:"timeout_ms,omitempty"`
	}
	if err := json.Unmarshal(rawArgs, &args); err != nil {
		return toolErrorRPC(idVal, "invalid arguments: "+err.Error())
	}
	if strings.TrimSpace(args.Capability) == "" {
		return toolErrorRPC(idVal, "capability is required")
	}

	payload, err := json.Marshal(protocol.CapabilityCallPayload{
		Capability: args.Capability,
		Args:       args.Args,
		TimeoutMs:  args.TimeoutMs,
	})
	if err != nil {
		return toolErrorRPC(idVal, err.Error())
	}

	resp, err := a.callBroker(ctx, protocol.MsgCapabilityCall, payload)
	if err != nil {
		return toolErrorRPC(idVal, err.Error())
	}
	if !resp.OK {
		return brokerErrorRPC(idVal, resp)
	}
	return toolSuccessRPC(idVal, string(resp.Payload))
}

func (a *MCPAdapter) execRequestAccess(ctx context.Context, idVal any, rawArgs json.RawMessage) []byte {
	var args protocol.AgentRequestPayload
	if err := json.Unmarshal(rawArgs, &args); err != nil {
		return toolErrorRPC(idVal, "invalid arguments: "+err.Error())
	}
	if args.Kind == "" || strings.TrimSpace(args.Title) == "" {
		return toolErrorRPC(idVal, "kind and title are required")
	}

	payload, err := json.Marshal(args)
	if err != nil {
		return toolErrorRPC(idVal, err.Error())
	}
	resp, err := a.callBroker(ctx, protocol.MsgRequestSubmit, payload)
	if err != nil {
		return toolErrorRPC(idVal, err.Error())
	}
	if !resp.OK {
		return brokerErrorRPC(idVal, resp)
	}
	return toolSuccessRPC(idVal, string(resp.Payload))
}

func (a *MCPAdapter) callBroker(ctx context.Context, msgType protocol.MessageType, payload json.RawMessage) (*protocol.Response, error) {
	timeout := a.Timeout
	if timeout <= 0 {
		timeout = defaultMCPTimeout
	}
	if dl, ok := ctx.Deadline(); ok {
		if rem := time.Until(dl); rem > 0 && rem < timeout {
			timeout = rem
		}
	}

	sessionToken := strings.TrimSpace(a.SessionToken)
	if sessionToken == "" {
		sessionToken = strings.TrimSpace(os.Getenv("LOCKAI_SESSION_TOKEN"))
	}

	seq := a.reqSeq.Add(1)
	env := protocol.Envelope{
		ID:           fmt.Sprintf("mcp-%d", seq),
		Type:         msgType,
		SandboxID:    a.SandboxID,
		SessionID:    a.SessionID,
		AgentName:    a.AgentName,
		SessionToken: sessionToken,
		Payload:      payload,
		Timestamp:    time.Now().UTC(),
	}
	return protocol.Call(a.BrokerEndpoint, env, timeout)
}

func toolSuccessRPC(idVal any, text string) []byte {
	if text == "" {
		text = "{}"
	}
	return marshalRPC(jsonRPCResponse{
		JSONRPC: "2.0",
		ID:      idVal,
		Result: mcpToolResult{
			Content: []mcpTextContent{{Type: "text", Text: text}},
		},
	})
}

func toolErrorRPC(idVal any, msg string) []byte {
	return marshalRPC(jsonRPCResponse{
		JSONRPC: "2.0",
		ID:      idVal,
		Result: mcpToolResult{
			Content: []mcpTextContent{{Type: "text", Text: msg}},
			IsError: true,
		},
	})
}

func brokerErrorRPC(idVal any, resp *protocol.Response) []byte {
	errObj, _ := json.Marshal(map[string]string{
		"error_code": resp.ErrorCode,
		"error":      resp.Error,
	})
	return marshalRPC(jsonRPCResponse{
		JSONRPC: "2.0",
		ID:      idVal,
		Result: mcpToolResult{
			Content: []mcpTextContent{{Type: "text", Text: string(errObj)}},
			IsError: true,
		},
	})
}

func marshalRPC(v jsonRPCResponse) []byte {
	b, _ := json.Marshal(v)
	return b
}
