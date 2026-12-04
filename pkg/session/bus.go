package session

import (
	"encoding/json"
	"sort"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/lock-ai/lock-ai/pkg/protocol"
)

const (
	// DefaultBusRingSize bounds in-memory message count per sandbox.
	DefaultBusRingSize = 2000
	defaultPollLimit   = 100

	// Strict DoS bounds for internal agent bus messages and per-sandbox memory.
	MaxBusBodyBytes          = 64 * 1024        // 64 KiB max Body
	MaxBusDataBytes          = 256 * 1024       // 256 KiB max Data
	MaxBusFieldBytes         = 128              // 128 bytes max Channel / From / Kind
	MaxBusSandboxBytes       = 16 * 1024 * 1024 // 16 MiB total buffered bytes per sandbox
	MaxBusChannelsPerSandbox = 256              // max distinct channels tracked per sandbox
	MaxBusPollLimit          = 500              // max messages returned by a single Poll call
)

type busSubscriber struct {
	id      uint64
	channel string
	ch      chan protocol.BusMessage
}

type sandboxBus struct {
	nextID      uint64
	messages    []protocol.BusMessage
	totalBytes  int
	channels    map[string]struct{}
	nextSubID   uint64
	subscribers map[uint64]*busSubscriber
}

// Bus provides fast, in-memory, strictly sandbox-isolated pub/sub collaboration
// between multiple agent sessions sharing a sandbox.
type Bus struct {
	maxMessages int

	mu        sync.RWMutex
	sandboxes map[string]*sandboxBus
}

// NewBus constructs a new internal agent Bus with a bounded ring buffer per sandbox.
// If maxMessagesPerSandbox <= 0, DefaultBusRingSize (2000) is used.
func NewBus(maxMessagesPerSandbox int) *Bus {
	if maxMessagesPerSandbox <= 0 {
		maxMessagesPerSandbox = DefaultBusRingSize
	}
	return &Bus{
		maxMessages: maxMessagesPerSandbox,
		sandboxes:   make(map[string]*sandboxBus),
	}
}

func (b *Bus) getOrCreateLocked(sandboxID string) *sandboxBus {
	sb := b.sandboxes[sandboxID]
	if sb == nil {
		sb = &sandboxBus{
			channels:    make(map[string]struct{}),
			subscribers: make(map[uint64]*busSubscriber),
		}
		b.sandboxes[sandboxID] = sb
	}
	return sb
}

func truncateUTF8(s string, maxBytes int) string {
	if len(s) <= maxBytes {
		return s
	}
	if maxBytes <= 0 {
		return ""
	}
	cut := maxBytes
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return s[:cut]
}

func busMessageSize(m protocol.BusMessage) int {
	return len(m.SandboxID) + len(m.Channel) + len(m.From) + len(m.Kind) + len(m.Body) + len(m.Data)
}

// Publish appends a message to sandboxID's ring buffer and broadcasts it to matching
// subscribers within the same sandbox. Messages can never cross sandbox boundaries.
// Strict size, channel cardinality, and total per-sandbox memory bounds are enforced.
func (b *Bus) Publish(sandboxID, channel, from, kind, body string, data json.RawMessage) protocol.BusMessage {
	channel = truncateUTF8(strings.TrimSpace(channel), MaxBusFieldBytes)
	if channel == "" {
		channel = "general"
	}
	kind = truncateUTF8(strings.TrimSpace(kind), MaxBusFieldBytes)
	if kind == "" {
		kind = "chat"
	}
	from = truncateUTF8(strings.TrimSpace(from), MaxBusFieldBytes)
	if from == "" {
		from = "anonymous"
	}
	body = truncateUTF8(body, MaxBusBodyBytes)

	var dataCopy json.RawMessage
	if len(data) > 0 && len(data) <= MaxBusDataBytes {
		dataCopy = make(json.RawMessage, len(data))
		copy(dataCopy, data)
	}

	b.mu.Lock()
	sb := b.getOrCreateLocked(sandboxID)

	if _, exists := sb.channels[channel]; !exists {
		if len(sb.channels) >= MaxBusChannelsPerSandbox {
			// Cap distinct channels per sandbox to prevent map-exhaustion DoS.
			channel = "general"
		} else {
			sb.channels[channel] = struct{}{}
		}
	}

	sb.nextID++
	msg := protocol.BusMessage{
		ID:        sb.nextID,
		SandboxID: sandboxID,
		Channel:   channel,
		From:      from,
		Kind:      kind,
		Body:      body,
		Data:      dataCopy,
		Timestamp: time.Now().UTC(),
	}
	msgBytes := busMessageSize(msg)

	// Evict oldest messages if count cap OR total per-sandbox byte cap (16 MiB) would be exceeded.
	evictCount := 0
	for evictCount < len(sb.messages) {
		remainingCount := len(sb.messages) - evictCount
		if remainingCount < b.maxMessages && sb.totalBytes+msgBytes <= MaxBusSandboxBytes {
			break
		}
		sb.totalBytes -= busMessageSize(sb.messages[evictCount])
		evictCount++
	}
	if evictCount > 0 {
		remaining := len(sb.messages) - evictCount
		copy(sb.messages, sb.messages[evictCount:])
		for i := remaining; i < len(sb.messages); i++ {
			sb.messages[i] = protocol.BusMessage{}
		}
		sb.messages = sb.messages[:remaining]
	}
	if sb.totalBytes < 0 {
		sb.totalBytes = 0
	}
	sb.messages = append(sb.messages, msg)
	sb.totalBytes += msgBytes

	// Copy matching subscriber channels under lock, then deliver non-blockingly.
	var targets []*busSubscriber
	for _, sub := range sb.subscribers {
		if sub.channel == "" || sub.channel == channel {
			targets = append(targets, sub)
		}
	}
	for _, sub := range targets {
		select {
		case sub.ch <- msg:
		default:
			// Drop oldest unread message for slow subscriber so publishers never stall.
			select {
			case <-sub.ch:
			default:
			}
			select {
			case sub.ch <- msg:
			default:
			}
		}
	}
	b.mu.Unlock()

	return msg
}

// Poll returns messages strictly from sandboxID with ID > afterID, optionally filtered
// to a specific channel (e.g. "general", "review", "@coder"), capped by limit (<= MaxBusPollLimit).
func (b *Bus) Poll(sandboxID, channel string, afterID uint64, limit int) protocol.BusPollResponse {
	if limit <= 0 {
		limit = defaultPollLimit
	}
	if limit > MaxBusPollLimit {
		limit = MaxBusPollLimit
	}
	channel = truncateUTF8(strings.TrimSpace(channel), MaxBusFieldBytes)

	b.mu.RLock()
	defer b.mu.RUnlock()

	resp := protocol.BusPollResponse{
		Messages: []protocol.BusMessage{},
		LastID:   afterID,
	}
	sb := b.sandboxes[sandboxID]
	if sb == nil {
		return resp
	}

	for _, msg := range sb.messages {
		if msg.ID <= afterID {
			continue
		}
		if channel != "" && msg.Channel != channel {
			continue
		}
		resp.Messages = append(resp.Messages, msg)
		resp.LastID = msg.ID
		if len(resp.Messages) >= limit {
			break
		}
	}
	return resp
}

// Channels returns the sorted list of channels that have seen traffic inside sandboxID.
func (b *Bus) Channels(sandboxID string) []string {
	b.mu.RLock()
	defer b.mu.RUnlock()

	sb := b.sandboxes[sandboxID]
	if sb == nil || len(sb.channels) == 0 {
		return nil
	}
	out := make([]string, 0, len(sb.channels))
	for ch := range sb.channels {
		out = append(out, ch)
	}
	sort.Strings(out)
	return out
}

// Subscribe opens a live stream of messages published to sandboxID (all channels when channel == "").
// Call the returned unsubscribe function when done.
func (b *Bus) Subscribe(sandboxID, channel string) (<-chan protocol.BusMessage, func()) {
	channel = truncateUTF8(strings.TrimSpace(channel), MaxBusFieldBytes)

	b.mu.Lock()
	sb := b.getOrCreateLocked(sandboxID)
	sb.nextSubID++
	subID := sb.nextSubID
	sub := &busSubscriber{
		id:      subID,
		channel: channel,
		ch:      make(chan protocol.BusMessage, 64),
	}
	sb.subscribers[subID] = sub
	b.mu.Unlock()

	var once sync.Once
	unsubscribe := func() {
		once.Do(func() {
			b.mu.Lock()
			defer b.mu.Unlock()
			if cur := b.sandboxes[sandboxID]; cur != nil {
				if existing, ok := cur.subscribers[subID]; ok {
					delete(cur.subscribers, subID)
					close(existing.ch)
				}
			}
		})
	}
	return sub.ch, unsubscribe
}

// ClearSandbox deletes all buffered messages and closes all active subscribers for sandboxID.
func (b *Bus) ClearSandbox(sandboxID string) {
	b.mu.Lock()
	defer b.mu.Unlock()

	sb := b.sandboxes[sandboxID]
	if sb == nil {
		return
	}
	for id, sub := range sb.subscribers {
		delete(sb.subscribers, id)
		close(sub.ch)
	}
	delete(b.sandboxes, sandboxID)
}
