package flowlog

import (
	"encoding/binary"
	"net/netip"
	"testing"
	"time"
)

func buildIPv4Packet(proto byte, src, dst [4]byte, srcPort, dstPort uint16) []byte {
	pkt := make([]byte, 28)
	pkt[0] = 0x45 // IPv4, IHL=20 bytes
	pkt[9] = proto
	copy(pkt[12:16], src[:])
	copy(pkt[16:20], dst[:])
	binary.BigEndian.PutUint16(pkt[20:22], srcPort)
	binary.BigEndian.PutUint16(pkt[22:24], dstPort)
	return pkt
}

func TestParseIPv4PacketAndAggregation(t *testing.T) {
	pkt := buildIPv4Packet(6, [4]byte{10, 8, 0, 2}, [4]byte{10, 20, 0, 15}, 51234, 5432)
	action, proto, src, dst, port, ok := ParseIPv4Packet("vpn-allow ", pkt)
	if !ok || action != "allow" || proto != "tcp" || src.String() != "10.8.0.2" || dst.String() != "10.20.0.15" || port != 5432 {
		t.Fatalf("unexpected parse result: ok=%v action=%q proto=%q src=%v dst=%v port=%d", ok, action, proto, src, dst, port)
	}

	// Reject unknown prefix or truncated packet.
	if _, _, _, _, _, ok := ParseIPv4Packet("other ", pkt); ok {
		t.Fatalf("expected unknown prefix to be rejected")
	}
	if _, _, _, _, _, ok := ParseIPv4Packet("vpn-deny ", pkt[:10]); ok {
		t.Fatalf("expected truncated packet to be rejected")
	}

	agg := NewAggregator(3)
	t0 := time.Date(2026, 12, 24, 12, 0, 10, 0, time.UTC)
	agg.RecordPacket("vpn-allow ", pkt, t0)
	agg.RecordPacket("vpn-allow ", pkt, t0.Add(15*time.Second))

	events, seq1 := agg.Since(0, 100)
	if len(events) != 1 || events[0].Hits != 2 || seq1 != 2 {
		t.Fatalf("expected 1 merged bucket with 2 hits and seq 2, got %+v seq=%d", events, seq1)
	}

	// Test bounded eviction when capacity (3) is exceeded.
	for i := 1; i <= 5; i++ {
		p := buildIPv4Packet(17, [4]byte{10, 8, 0, 2}, [4]byte{10, 20, 0, byte(i)}, 40000, uint16(1000+i))
		agg.RecordPacket("vpn-deny ", p, t0.Add(time.Duration(i)*time.Second))
	}
	if agg.Len() != 3 {
		t.Fatalf("expected bounded buffer len 3, got %d", agg.Len())
	}
	next, seq2 := agg.Since(seq1, 100)
	if len(next) != 3 || seq2 <= seq1 {
		t.Fatalf("expected 3 incremental events after seq1, got %d (seq2=%d)", len(next), seq2)
	}
	// Verify SrcIP is valid netip.Addr.
	if next[0].SrcIP != netip.MustParseAddr("10.8.0.2") {
		t.Fatalf("unexpected src ip: %v", next[0].SrcIP)
	}
}
