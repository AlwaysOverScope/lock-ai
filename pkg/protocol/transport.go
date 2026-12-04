package protocol

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"time"
)

const (
	// MaxFrameSize bounds a single RPC frame to 16 MiB to protect host memory from untrusted sandboxes.
	MaxFrameSize = 16 * 1024 * 1024

	// maxInitialFrameAlloc caps the initial buffer pre-allocation when reading a frame
	// so a malicious/truncated large length header cannot trigger an immediate 16 MiB OOM allocation.
	maxInitialFrameAlloc = 64 * 1024
)

// WriteFrame writes a 4-byte big-endian length prefix followed by the JSON-encoded value.
func WriteFrame(w io.Writer, v any) error {
	data, err := json.Marshal(v)
	if err != nil {
		return fmt.Errorf("marshal frame: %w", err)
	}
	if len(data) > MaxFrameSize {
		return fmt.Errorf("frame size %d exceeds max %d", len(data), MaxFrameSize)
	}
	var hdr [4]byte
	binary.BigEndian.PutUint32(hdr[:], uint32(len(data)))
	if _, err := w.Write(hdr[:]); err != nil {
		return fmt.Errorf("write frame header: %w", err)
	}
	if _, err := w.Write(data); err != nil {
		return fmt.Errorf("write frame body: %w", err)
	}
	return nil
}

// ReadFrame reads a 4-byte big-endian length-prefixed JSON frame into v.
func ReadFrame(r io.Reader, v any) error {
	var hdr [4]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return err
	}
	n := binary.BigEndian.Uint32(hdr[:])
	if n == 0 {
		return errors.New("empty frame")
	}
	if n > MaxFrameSize {
		return fmt.Errorf("frame size %d exceeds max %d", n, MaxFrameSize)
	}
	var buf bytes.Buffer
	initCap := int(n)
	if initCap > maxInitialFrameAlloc {
		initCap = maxInitialFrameAlloc
	}
	buf.Grow(initCap)
	if _, err := buf.ReadFrom(io.LimitReader(r, int64(n))); err != nil {
		return fmt.Errorf("read frame body: %w", err)
	}
	if buf.Len() != int(n) {
		return fmt.Errorf("read frame body: %w (got %d of %d bytes)", io.ErrUnexpectedEOF, buf.Len(), n)
	}
	if err := json.Unmarshal(buf.Bytes(), v); err != nil {
		return fmt.Errorf("unmarshal frame: %w", err)
	}
	return nil
}

// DialEndpoint dials either a Unix domain socket ("unix:///path" or "/path")
// or a Linux virtio-vsock address ("vsock://CID:PORT").
func DialEndpoint(endpoint string, timeout time.Duration) (net.Conn, error) {
	if len(endpoint) > 8 && endpoint[:8] == "vsock://" {
		return dialVsock(endpoint[8:], timeout)
	}
	path := endpoint
	if len(endpoint) > 7 && endpoint[:7] == "unix://" {
		path = endpoint[7:]
	}
	return net.DialTimeout("unix", path, timeout)
}

// Call performs a single framed request/response exchange against a broker endpoint.
func Call(endpoint string, env Envelope, timeout time.Duration) (*Response, error) {
	if timeout <= 0 {
		timeout = 30 * time.Second
	}
	conn, err := DialEndpoint(endpoint, timeout)
	if err != nil {
		return nil, fmt.Errorf("dial broker %s: %w", endpoint, err)
	}
	defer conn.Close()

	_ = conn.SetDeadline(time.Now().Add(timeout))
	if env.Timestamp.IsZero() {
		env.Timestamp = time.Now().UTC()
	}
	if err := WriteFrame(conn, &env); err != nil {
		return nil, err
	}
	var resp Response
	if err := ReadFrame(conn, &resp); err != nil {
		return nil, err
	}
	return &resp, nil
}
