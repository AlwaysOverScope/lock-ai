package broker

import (
	"context"
	"encoding/json"
	"path/filepath"
	"testing"
	"time"

	"github.com/lock-ai/lock-ai/pkg/policy"
	"github.com/lock-ai/lock-ai/pkg/protocol"
	"github.com/lock-ai/lock-ai/pkg/session"
)

// benchSessionBusAdapter bridges the production session.Bus into Broker's BusAdapter.
type benchSessionBusAdapter struct {
	bus *session.Bus
}

func (a *benchSessionBusAdapter) Publish(sandboxID, channel, from, kind, body string, data json.RawMessage) protocol.BusMessage {
	return a.bus.Publish(sandboxID, channel, from, kind, body, data)
}

func (a *benchSessionBusAdapter) Poll(sandboxID, channel string, afterID uint64, limit int) ([]protocol.BusMessage, uint64) {
	resp := a.bus.Poll(sandboxID, channel, afterID, limit)
	return resp.Messages, resp.LastID
}

func (a *benchSessionBusAdapter) Channels(sandboxID string) []string {
	return a.bus.Channels(sandboxID)
}

// BenchmarkBrokerPingOverUnixSocket measures full end-to-end authenticated
// Broker.ServeUnix RPC latency over a real Unix domain socket with constant-time
// SessionToken verification.
func BenchmarkBrokerPingOverUnixSocket(b *testing.B) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	eng := policy.NewEngine(policy.DefaultPolicy(), nil)
	bkr := New(Config{
		PinnedSandboxID:     "sb-bench",
		Engine:              eng,
		RequireSessionToken: true,
	})

	const token = "a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90"
	bkr.RegisterSessionToken(token, SessionIdentity{
		SandboxID: "sb-bench",
		SessionID: "sess-planner",
		AgentName: "planner",
		Role:      "planner",
	})

	sockPath := filepath.Join(b.TempDir(), "broker.sock")
	ln, err := bkr.ServeUnix(ctx, sockPath)
	if err != nil {
		b.Fatalf("ServeUnix failed: %v", err)
	}
	defer ln.Close()

	endpoint := "unix://" + sockPath
	env := protocol.Envelope{
		ID:           "ping-1",
		Type:         protocol.MsgPing,
		SandboxID:    "sb-bench",
		SessionID:    "sess-planner",
		AgentName:    "planner",
		SessionToken: token,
		Timestamp:    time.Date(2026, 11, 29, 0, 0, 0, 0, time.UTC),
	}

	resp, err := protocol.Call(endpoint, env, 5*time.Second)
	if err != nil || !resp.OK {
		b.Fatalf("warmup authenticated ping failed: resp=%+v err=%v", resp, err)
	}

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		resp, err := protocol.Call(endpoint, env, 5*time.Second)
		if err != nil {
			b.Fatalf("protocol.Call failed: %v", err)
		}
		if !resp.OK {
			b.Fatalf("broker ping denied: %+v", resp)
		}
	}
	b.StopTimer()
	b.ReportMetric(float64(b.Elapsed().Nanoseconds())/float64(b.N)/1000.0, "µs/op")
}

// BenchmarkBrokerBusPublishPoll measures end-to-end multi-agent internal bus
// handoff latency (authenticated planner Publish + authenticated coder Poll)
// over a real Unix domain socket backed by session.Bus.
func BenchmarkBrokerBusPublishPoll(b *testing.B) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	eng := policy.NewEngine(policy.DefaultPolicy(), nil)
	bkr := New(Config{
		PinnedSandboxID:     "sb-bench",
		Engine:              eng,
		Bus:                 &benchSessionBusAdapter{bus: session.NewBus(256)},
		RequireSessionToken: true,
	})

	const plannerTok = "1111111111111111111111111111111111111111111111111111111111111111"
	const coderTok = "2222222222222222222222222222222222222222222222222222222222222222"
	bkr.RegisterSessionToken(plannerTok, SessionIdentity{
		SandboxID: "sb-bench",
		SessionID: "sess-planner",
		AgentName: "planner",
		Role:      "planner",
	})
	bkr.RegisterSessionToken(coderTok, SessionIdentity{
		SandboxID: "sb-bench",
		SessionID: "sess-coder",
		AgentName: "coder",
		Role:      "coder",
	})

	sockPath := filepath.Join(b.TempDir(), "bus-broker.sock")
	ln, err := bkr.ServeUnix(ctx, sockPath)
	if err != nil {
		b.Fatalf("ServeUnix failed: %v", err)
	}
	defer ln.Close()

	endpoint := "unix://" + sockPath
	pubPayload, _ := json.Marshal(protocol.BusPublishPayload{
		Channel: "handoff",
		Kind:    "handoff",
		Body:    "implement endpoint /v1/health with unit tests",
	})
	pubEnv := protocol.Envelope{
		ID:           "pub-1",
		Type:         protocol.MsgBusPublish,
		SandboxID:    "sb-bench",
		SessionID:    "sess-planner",
		AgentName:    "planner",
		SessionToken: plannerTok,
		Payload:      pubPayload,
		Timestamp:    time.Date(2026, 11, 29, 0, 0, 0, 0, time.UTC),
	}

	var lastID uint64
	// Warmup publish + poll
	if resp, err := protocol.Call(endpoint, pubEnv, 5*time.Second); err != nil || !resp.OK {
		b.Fatalf("warmup bus publish failed: resp=%+v err=%v", resp, err)
	}
	pollPayload, _ := json.Marshal(protocol.BusPollPayload{Channel: "handoff", AfterID: lastID, Limit: 10})
	pollResp, err := protocol.Call(endpoint, protocol.Envelope{
		ID:           "poll-0",
		Type:         protocol.MsgBusPoll,
		SandboxID:    "sb-bench",
		SessionID:    "sess-coder",
		AgentName:    "coder",
		SessionToken: coderTok,
		Payload:      pollPayload,
		Timestamp:    time.Date(2026, 11, 29, 0, 0, 0, 0, time.UTC),
	}, 5*time.Second)
	if err != nil || !pollResp.OK {
		b.Fatalf("warmup bus poll failed: resp=%+v err=%v", pollResp, err)
	}
	var parsed protocol.BusPollResponse
	if err := json.Unmarshal(pollResp.Payload, &parsed); err != nil || len(parsed.Messages) != 1 {
		b.Fatalf("unexpected warmup poll payload: %s err=%v", string(pollResp.Payload), err)
	}
	lastID = parsed.LastID

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		pubResp, err := protocol.Call(endpoint, pubEnv, 5*time.Second)
		if err != nil || !pubResp.OK {
			b.Fatalf("bus publish failed: resp=%+v err=%v", pubResp, err)
		}

		pBytes, _ := json.Marshal(protocol.BusPollPayload{Channel: "handoff", AfterID: lastID, Limit: 10})
		pollEnv := protocol.Envelope{
			ID:           "poll-1",
			Type:         protocol.MsgBusPoll,
			SandboxID:    "sb-bench",
			SessionID:    "sess-coder",
			AgentName:    "coder",
			SessionToken: coderTok,
			Payload:      pBytes,
			Timestamp:    time.Date(2026, 11, 29, 0, 0, 0, 0, time.UTC),
		}
		pResp, err := protocol.Call(endpoint, pollEnv, 5*time.Second)
		if err != nil || !pResp.OK {
			b.Fatalf("bus poll failed: resp=%+v err=%v", pResp, err)
		}
		var out protocol.BusPollResponse
		if err := json.Unmarshal(pResp.Payload, &out); err != nil {
			b.Fatalf("unmarshal bus poll response: %v", err)
		}
		if len(out.Messages) == 0 {
			b.Fatalf("expected >=1 bus message after publish (lastID=%d)", lastID)
		}
		lastID = out.LastID
	}
	b.StopTimer()
	b.ReportMetric(float64(b.Elapsed().Nanoseconds())/float64(b.N)/1000.0, "µs/op")
}

// BenchmarkMetaMCPToolsListSize benchmarks MCPAdapter.HandleRequest("tools/list")
// and records the exact JSON byte footprint and estimated context token count
// (len/4) compared to a typical multi-server MCP deployment.
func BenchmarkMetaMCPToolsListSize(b *testing.B) {
	ctx := context.Background()
	adapter := NewMCPAdapter("unix:///tmp/unused.sock", "sb-bench", "sess-planner", "planner")
	req := []byte(`{"jsonrpc":"2.0","id":1,"method":"tools/list"}`)

	out, ok := adapter.HandleRequest(ctx, req)
	if !ok || len(out) == 0 {
		b.Fatalf("expected non-empty tools/list response")
	}

	respBytes := len(out)
	estTokens := respBytes / 4
	const typicalMultiServerMCPTokens = 12500 // ~5 MCP servers x ~10 tools x ~250 tokens/schema
	savingsPct := (1.0 - float64(estTokens)/float64(typicalMultiServerMCPTokens)) * 100.0

	b.Logf("Meta-MCP tools/list JSON size: %d bytes (~%d tokens at 4 B/token) vs typical 5-server MCP (~%d tokens) => %.2f%% context token reduction",
		respBytes, estTokens, typicalMultiServerMCPTokens, savingsPct)

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		resp, hasReply := adapter.HandleRequest(ctx, req)
		if !hasReply || len(resp) != respBytes {
			b.Fatalf("unexpected tools/list response len=%d want=%d", len(resp), respBytes)
		}
	}
	b.StopTimer()
	b.ReportMetric(float64(respBytes), "json_bytes")
	b.ReportMetric(float64(estTokens), "est_tokens")
}
