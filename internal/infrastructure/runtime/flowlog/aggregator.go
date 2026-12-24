// Package flowlog parses IPv4+L4 headers from Linux NFLOG events, aggregates them into 60s buckets
// inside a bounded ring buffer, and serves incremental batches over the local gateway Unix socket.
package flowlog

import (
	"encoding/binary"
	"encoding/json"
	"net/http"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	// DefaultMaxEntries caps in-memory aggregated flow buckets to prevent unbounded growth.
	DefaultMaxEntries = 10_000
	// NFLOGGroup is the fixed Netfilter log group shared with nftables rules.
	NFLOGGroup = 10
	// NFLOGSnapLen caps copied bytes to IPv4 + L4 headers only (zero payload captured).
	NFLOGSnapLen = 64
)

// Event represents one 60-second aggregated L3/L4 flow bucket captured on the gateway.
type Event struct {
	Seq         uint64
	BucketStart time.Time
	Action      string
	Protocol    string
	SrcIP       netip.Addr
	DstIP       netip.Addr
	DstPort     uint16
	Hits        uint32
	FirstSeen   time.Time
	LastSeen    time.Time
}

type bucketKey struct {
	bucketUnix int64
	action     string
	protocol   string
	srcIP      netip.Addr
	dstIP      netip.Addr
	dstPort    uint16
}

// ParsePacket decodes only the IPv4/IPv6 and L4 port header from a raw NFLOG packet snippet (<= 64 bytes).
func ParsePacket(prefix string, payload []byte) (action, proto string, srcIP, dstIP netip.Addr, dstPort uint16, ok bool) {
	trimmed := strings.TrimSpace(prefix)
	switch {
	case strings.HasPrefix(trimmed, "vpn-allow"):
		action = "allow"
	case strings.HasPrefix(trimmed, "vpn-deny"):
		action = "deny"
	default:
		return "", "", netip.Addr{}, netip.Addr{}, 0, false
	}
	if len(payload) < 20 {
		return "", "", netip.Addr{}, netip.Addr{}, 0, false
	}
	version := payload[0] >> 4
	switch version {
	case 4:
		ihl := int(payload[0]&0x0f) * 4
		if ihl < 20 || len(payload) < ihl {
			return "", "", netip.Addr{}, netip.Addr{}, 0, false
		}
		srcIP = netip.AddrFrom4([4]byte(payload[12:16]))
		dstIP = netip.AddrFrom4([4]byte(payload[16:20]))
		switch payload[9] {
		case 6:
			proto = "tcp"
			if len(payload) >= ihl+4 {
				dstPort = binary.BigEndian.Uint16(payload[ihl+2 : ihl+4])
			}
		case 17:
			proto = "udp"
			if len(payload) >= ihl+4 {
				dstPort = binary.BigEndian.Uint16(payload[ihl+2 : ihl+4])
			}
		case 1:
			proto = "icmp"
		default:
			proto = "other"
		}
		return action, proto, srcIP, dstIP, dstPort, true
	case 6:
		// Fixed IPv6 header is 40 bytes; NFLOGSnapLen (64 bytes) leaves 24 bytes for L4 TCP/UDP ports.
		if len(payload) < 40 {
			return "", "", netip.Addr{}, netip.Addr{}, 0, false
		}
		srcIP = netip.AddrFrom16([16]byte(payload[8:24]))
		dstIP = netip.AddrFrom16([16]byte(payload[24:40]))
		switch payload[6] {
		case 6:
			proto = "tcp"
			if len(payload) >= 44 {
				dstPort = binary.BigEndian.Uint16(payload[42:44])
			}
		case 17:
			proto = "udp"
			if len(payload) >= 44 {
				dstPort = binary.BigEndian.Uint16(payload[42:44])
			}
		case 58:
			proto = "icmpv6"
		default:
			proto = "other"
		}
		return action, proto, srcIP, dstIP, dstPort, true
	default:
		return "", "", netip.Addr{}, netip.Addr{}, 0, false
	}
}

// ParseIPv4Packet decodes only the IPv4 and L4 port header from a raw NFLOG packet snippet (<= 64 bytes).
func ParseIPv4Packet(prefix string, payload []byte) (action, proto string, srcIP, dstIP netip.Addr, dstPort uint16, ok bool) {
	action, proto, srcIP, dstIP, dstPort, ok = ParsePacket(prefix, payload)
	if !ok || !srcIP.Is4() {
		return "", "", netip.Addr{}, netip.Addr{}, 0, false
	}
	return action, proto, srcIP, dstIP, dstPort, true
}

// Aggregator deduplicates NFLOG packet events into 60-second buckets within a bounded in-memory buffer.
type Aggregator struct {
	mu         sync.Mutex
	maxEntries int
	nextSeq    uint64
	entries    map[bucketKey]*Event
	order      []bucketKey
}

// NewAggregator creates a bounded Aggregator (defaults to DefaultMaxEntries when maxEntries <= 0).
func NewAggregator(maxEntries int) *Aggregator {
	if maxEntries <= 0 {
		maxEntries = DefaultMaxEntries
	}
	return &Aggregator{
		maxEntries: maxEntries,
		entries:    make(map[bucketKey]*Event),
	}
}

// RecordPacket parses a raw IPv4/IPv6 packet snippet and records it into the 60-second bucket table.
func (a *Aggregator) RecordPacket(prefix string, payload []byte, now time.Time) bool {
	action, proto, srcIP, dstIP, dstPort, ok := ParsePacket(prefix, payload)
	if !ok {
		return false
	}
	a.Record(action, proto, srcIP, dstIP, dstPort, now)
	return true
}

// Record inserts or merges a flow event into the 60-second UTC bucket for now.
func (a *Aggregator) Record(action, proto string, srcIP, dstIP netip.Addr, dstPort uint16, now time.Time) {
	ts := now.UTC()
	bucket := ts.Truncate(time.Minute)
	key := bucketKey{
		bucketUnix: bucket.Unix(),
		action:     action,
		protocol:   proto,
		srcIP:      srcIP.Unmap(),
		dstIP:      dstIP.Unmap(),
		dstPort:    dstPort,
	}

	a.mu.Lock()
	defer a.mu.Unlock()
	a.nextSeq++
	if existing, ok := a.entries[key]; ok {
		existing.Hits++
		existing.Seq = a.nextSeq
		if ts.After(existing.LastSeen) {
			existing.LastSeen = ts
		}
		if ts.Before(existing.FirstSeen) {
			existing.FirstSeen = ts
		}
		return
	}
	if len(a.entries) >= a.maxEntries && len(a.order) > 0 {
		evict := a.order[0]
		a.order = a.order[1:]
		delete(a.entries, evict)
	}
	a.entries[key] = &Event{
		Seq:         a.nextSeq,
		BucketStart: bucket,
		Action:      action,
		Protocol:    proto,
		SrcIP:       key.srcIP,
		DstIP:       key.dstIP,
		DstPort:     dstPort,
		Hits:        1,
		FirstSeen:   ts,
		LastSeen:    ts,
	}
	a.order = append(a.order, key)
}

// Since returns up to limit flow events with Seq > afterSeq, sorted ascending by Seq.
func (a *Aggregator) Since(afterSeq uint64, limit int) ([]Event, uint64) {
	if limit <= 0 {
		limit = 500
	}
	if limit > 2000 {
		limit = 2000
	}

	a.mu.Lock()
	defer a.mu.Unlock()
	matched := make([]Event, 0, min(len(a.entries), limit))
	for _, ev := range a.entries {
		if ev.Seq > afterSeq {
			matched = append(matched, *ev)
		}
	}
	slices.SortFunc(matched, func(x, y Event) int {
		if x.Seq < y.Seq {
			return -1
		}
		if x.Seq > y.Seq {
			return 1
		}
		return 0
	})
	if len(matched) > limit {
		matched = matched[:limit]
	}
	lastSeq := afterSeq
	if len(matched) > 0 {
		lastSeq = matched[len(matched)-1].Seq
	} else if a.nextSeq > lastSeq {
		lastSeq = a.nextSeq
	}
	return matched, lastSeq
}

// Len returns the current number of buffered buckets.
func (a *Aggregator) Len() int {
	a.mu.Lock()
	defer a.mu.Unlock()
	return len(a.entries)
}

// BatchResponse is the JSON envelope served by GET /flow-logs on the gateway Unix socket.
type BatchResponse struct {
	Events  []Event
	LastSeq uint64
}

// Register mounts GET /flow-logs on the local gateway HTTP mux.
func (a *Aggregator) Register(mux *http.ServeMux) {
	mux.HandleFunc("GET /flow-logs", func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		var after uint64
		if raw := strings.TrimSpace(q.Get("after")); raw != "" {
			if parsed, err := strconv.ParseUint(raw, 10, 64); err == nil {
				after = parsed
			}
		}
		limit := 500
		if raw := strings.TrimSpace(q.Get("limit")); raw != "" {
			if parsed, err := strconv.Atoi(raw); err == nil && parsed > 0 {
				limit = parsed
			}
		}
		events, lastSeq := a.Since(after, limit)
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "no-store")
		_ = json.NewEncoder(w).Encode(BatchResponse{
			Events:  events,
			LastSeq: lastSeq,
		})
	})
}
