package protocol

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"net"
	"path/filepath"
	"runtime"
	"testing"
	"time"
)

func TestFrameRoundTrip(t *testing.T) {
	var buf bytes.Buffer
	env := Envelope{
		ID:        "req-1",
		Type:      MsgCapabilityCall,
		SandboxID: "sb-1",
		SessionID: "sess-1",
		Payload:   json.RawMessage(`{"capability":"web.fetch","args":{"url":"https://example.com"}}`),
		Timestamp: time.Now().UTC().Truncate(time.Millisecond),
	}
	if err := WriteFrame(&buf, &env); err != nil {
		t.Fatalf("WriteFrame failed: %v", err)
	}
	var got Envelope
	if err := ReadFrame(&buf, &got); err != nil {
		t.Fatalf("ReadFrame failed: %v", err)
	}
	if got.ID != env.ID || got.Type != env.Type || got.SandboxID != env.SandboxID {
		t.Fatalf("mismatch: got %+v want %+v", got, env)
	}
}

func TestUnixSocketCall(t *testing.T) {
	sock := filepath.Join(t.TempDir(), "broker.sock")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatalf("listen unix: %v", err)
	}
	defer ln.Close()

	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		var req Envelope
		if err := ReadFrame(conn, &req); err != nil {
			return
		}
		_ = WriteFrame(conn, &Response{
			ID:      req.ID,
			OK:      true,
			Payload: json.RawMessage(`{"pong":true}`),
		})
	}()

	resp, err := Call("unix://"+sock, Envelope{
		ID:        "ping-1",
		Type:      MsgPing,
		SandboxID: "sb-test",
		SessionID: "sess-test",
	}, 2*time.Second)
	if err != nil {
		t.Fatalf("Call failed: %v", err)
	}
	if !resp.OK || resp.ID != "ping-1" {
		t.Fatalf("unexpected response: %+v", resp)
	}
}

func TestReadFrameTruncatedMaxSizeNoOOM(t *testing.T) {
	var raw bytes.Buffer
	var hdr [4]byte
	binary.BigEndian.PutUint32(hdr[:], MaxFrameSize)
	raw.Write(hdr[:])
	raw.Write([]byte("0123456789")) // 10 bytes followed by EOF

	var before, after runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&before)

	var got Envelope
	err := ReadFrame(&raw, &got)
	if !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Fatalf("expected io.ErrUnexpectedEOF for truncated MaxFrameSize frame, got %v", err)
	}

	runtime.ReadMemStats(&after)
	// Incremental buffer growth should allocate ~64 KiB, nowhere near 16 MiB.
	if allocated := after.TotalAlloc - before.TotalAlloc; allocated > 1<<20 {
		t.Fatalf("ReadFrame allocated %d bytes for a 10-byte truncated MaxFrameSize frame (expected <= 1 MiB)", allocated)
	}
}
