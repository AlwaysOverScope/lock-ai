package protocol

import (
	"bytes"
	"encoding/json"
	"net"
	"path/filepath"
	"testing"
	"time"
)

// BenchmarkFrameEncodeDecode measures length-prefixed JSON envelope write and
// read throughput and memory allocations.
func BenchmarkFrameEncodeDecode(b *testing.B) {
	env := Envelope{
		ID:           "req-bench-001",
		Type:         MsgCapabilityCall,
		SandboxID:    "sb-bench",
		SessionID:    "sess-planner",
		AgentName:    "planner",
		SessionToken: "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
		Payload:      json.RawMessage(`{"capability":"web.fetch","args":{"url":"https://pkg.go.dev/net/http","method":"GET"}}`),
		Timestamp:    time.Date(2026, 11, 29, 0, 0, 0, 0, time.UTC),
	}

	var measure bytes.Buffer
	if err := WriteFrame(&measure, &env); err != nil {
		b.Fatalf("WriteFrame warmup failed: %v", err)
	}
	b.SetBytes(int64(measure.Len()))
	b.ReportAllocs()

	var buf bytes.Buffer
	buf.Grow(measure.Len())
	var got Envelope

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		buf.Reset()
		if err := WriteFrame(&buf, &env); err != nil {
			b.Fatalf("WriteFrame failed: %v", err)
		}
		got = Envelope{}
		if err := ReadFrame(&buf, &got); err != nil {
			b.Fatalf("ReadFrame failed: %v", err)
		}
	}
}

// BenchmarkUnixSocketPingRoundtrip measures live Unix domain socket framed RPC
// roundtrip latency (including dial, write frame, server decode/encode, read frame).
func BenchmarkUnixSocketPingRoundtrip(b *testing.B) {
	sock := filepath.Join(b.TempDir(), "bench.sock")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		b.Fatalf("listen unix: %v", err)
	}
	defer ln.Close()

	pongPayload := json.RawMessage(`{"pong":true}`)
	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			var req Envelope
			if err := ReadFrame(conn, &req); err == nil {
				_ = WriteFrame(conn, &Response{
					ID:      req.ID,
					OK:      true,
					Payload: pongPayload,
				})
			}
			_ = conn.Close()
		}
	}()

	endpoint := "unix://" + sock
	env := Envelope{
		ID:        "ping-bench",
		Type:      MsgPing,
		SandboxID: "sb-bench",
		SessionID: "sess-bench",
		Timestamp: time.Date(2026, 11, 29, 0, 0, 0, 0, time.UTC),
	}

	// Warmup single call to verify listener is ready.
	resp, err := Call(endpoint, env, 5*time.Second)
	if err != nil || !resp.OK {
		b.Fatalf("warmup Call failed: resp=%+v err=%v", resp, err)
	}

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		resp, err := Call(endpoint, env, 5*time.Second)
		if err != nil {
			b.Fatalf("Call failed: %v", err)
		}
		if !resp.OK {
			b.Fatalf("unexpected error response: %+v", resp)
		}
	}
	b.StopTimer()
	b.ReportMetric(float64(b.Elapsed().Nanoseconds())/float64(b.N)/1000.0, "µs/op")

	_ = ln.Close()
	<-done
}
