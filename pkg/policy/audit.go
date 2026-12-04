package policy

import (
	"encoding/json"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"time"
)

// Audit decision constants.
const (
	AuditDecisionAllow        = "allow"
	AuditDecisionDeny         = "deny"
	AuditDecisionPolicyUpdate = "policy_update"
	AuditDecisionRequest      = "request"
)

// AuditEvent captures a single security-relevant decision or state transition.
type AuditEvent struct {
	Timestamp time.Time         `json:"timestamp"`
	SandboxID string            `json:"sandbox_id,omitempty"`
	SessionID string            `json:"session_id,omitempty"`
	Actor     string            `json:"actor,omitempty"`
	Action    string            `json:"action"`
	Target    string            `json:"target,omitempty"`
	Decision  string            `json:"decision"` // "allow", "deny", "policy_update", "request"
	Reason    string            `json:"reason,omitempty"`
	Risk      string            `json:"risk,omitempty"`
	Metadata  map[string]string `json:"metadata,omitempty"`
}

// Clone returns a deep copy of the AuditEvent.
func (e AuditEvent) Clone() AuditEvent {
	cp := e
	if e.Metadata != nil {
		cp.Metadata = maps.Clone(e.Metadata)
	}
	return cp
}

// AuditStats holds monotonic O(1) counts of recorded audit events by decision,
// independent of the bounded in-memory ring buffer size.
type AuditStats struct {
	Allows        int64 `json:"allows"`
	Denies        int64 `json:"denies"`
	PolicyUpdates int64 `json:"policy_updates"`
	Requests      int64 `json:"requests"`
}

// AuditLog is a thread-safe append-only JSONL audit logger backed by a bounded
// in-memory ring buffer and real-time subscriber fan-out.
type AuditLog struct {
	mu      sync.RWMutex
	file    *os.File
	ring    []AuditEvent
	maxRing int
	head    int // next write position in ring
	count   int // number of valid events in ring
	subs    map[uint64]chan AuditEvent
	nextSub uint64

	allows        atomic.Int64
	denies        atomic.Int64
	policyUpdates atomic.Int64
	requests      atomic.Int64
}

// NewAuditLog creates an AuditLog. If filePath is non-empty, events are appended
// as JSON Lines to that file (creating parent directories as needed).
// If maxRing <= 0, defaults to 1000 events.
func NewAuditLog(filePath string, maxRing int) (*AuditLog, error) {
	if maxRing <= 0 {
		maxRing = 1000
	}
	var f *os.File
	if filePath != "" {
		if err := os.MkdirAll(filepath.Dir(filePath), 0o755); err != nil {
			return nil, fmt.Errorf("create audit log directory: %w", err)
		}
		var err error
		f, err = os.OpenFile(filePath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
		if err != nil {
			return nil, fmt.Errorf("open audit log file %q: %w", filePath, err)
		}
	}
	return &AuditLog{
		file:    f,
		ring:    make([]AuditEvent, maxRing),
		maxRing: maxRing,
		subs:    make(map[uint64]chan AuditEvent),
	}, nil
}

// Record appends an AuditEvent to the ring buffer, writes a JSONL line if
// configured, and broadcasts to live subscribers without blocking.
func (a *AuditLog) Record(ev AuditEvent) {
	if a == nil {
		return
	}
	if ev.Timestamp.IsZero() {
		ev.Timestamp = time.Now().UTC()
	}
	ev = ev.Clone()

	switch ev.Decision {
	case AuditDecisionAllow:
		a.allows.Add(1)
	case AuditDecisionDeny:
		a.denies.Add(1)
	case AuditDecisionPolicyUpdate:
		a.policyUpdates.Add(1)
	case AuditDecisionRequest:
		a.requests.Add(1)
	}

	a.mu.Lock()
	a.ring[a.head] = ev
	a.head = (a.head + 1) % a.maxRing
	if a.count < a.maxRing {
		a.count++
	}

	if a.file != nil {
		if line, err := json.Marshal(ev); err == nil {
			line = append(line, '\n')
			_, _ = a.file.Write(line)
		}
	}

	// Copy subscriber channel references while holding lock, then non-blocking send.
	for _, ch := range a.subs {
		select {
		case ch <- ev.Clone():
		default:
			// Slow subscriber drops oldest unread event by skipping; never block engine.
		}
	}
	a.mu.Unlock()
}

// Subscribe returns a live channel of AuditEvents and a cleanup function that
// unsubscribes and closes the channel.
func (a *AuditLog) Subscribe() (<-chan AuditEvent, func()) {
	ch := make(chan AuditEvent, 64)
	if a == nil {
		close(ch)
		return ch, func() {}
	}

	a.mu.Lock()
	a.nextSub++
	id := a.nextSub
	a.subs[id] = ch
	a.mu.Unlock()

	var once sync.Once
	unsub := func() {
		once.Do(func() {
			a.mu.Lock()
			if c, ok := a.subs[id]; ok {
				delete(a.subs, id)
				close(c)
			}
			a.mu.Unlock()
		})
	}
	return ch, unsub
}

// Recent returns up to limit most recent audit events in chronological order
// (oldest first). If limit <= 0 or exceeds buffered count, returns all buffered events.
func (a *AuditLog) Recent(limit int) []AuditEvent {
	if a == nil {
		return nil
	}
	a.mu.RLock()
	defer a.mu.RUnlock()

	if a.count == 0 {
		return []AuditEvent{}
	}
	n := a.count
	if limit > 0 && limit < n {
		n = limit
	}

	// Oldest valid index in the ring buffer:
	oldest := (a.head - a.count + a.maxRing) % a.maxRing
	start := (oldest + (a.count - n)) % a.maxRing

	out := make([]AuditEvent, n)
	for i := 0; i < n; i++ {
		out[i] = a.ring[(start+i)%a.maxRing].Clone()
	}
	return out
}

// Stats returns monotonic O(1) counts of all audit events ever recorded by decision.
func (a *AuditLog) Stats() AuditStats {
	if a == nil {
		return AuditStats{}
	}
	return AuditStats{
		Allows:        a.allows.Load(),
		Denies:        a.denies.Load(),
		PolicyUpdates: a.policyUpdates.Load(),
		Requests:      a.requests.Load(),
	}
}

// Close closes the underlying JSONL file if open.
func (a *AuditLog) Close() error {
	if a == nil {
		return nil
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.file != nil {
		err := a.file.Close()
		a.file = nil
		return err
	}
	return nil
}
