package flowlog

import (
	"encoding/binary"
	"net/netip"
	"testing"
	"time"
)

func TestParsePacketIPv6TCPAndICMPv6(t *testing.T) {
	pkt := make([]byte, 48)
	pkt[0] = 0x60 // IPv6 version 6
	pkt[6] = 6    // Next Header = TCP
	src := netip.MustParseAddr("fd00:8::2").As16()
	dst := netip.MustParseAddr("fd10:20::443").As16()
	copy(pkt[8:24], src[:])
	copy(pkt[24:40], dst[:])
	binary.BigEndian.PutUint16(pkt[40:42], 51234)
	binary.BigEndian.PutUint16(pkt[42:44], 443)

	agg := NewAggregator(100)
	now := time.Date(2026, 12, 25, 12, 0, 15, 0, time.UTC)
	if !agg.RecordPacket("vpn-allow ", pkt, now) {
		t.Fatalf("expected IPv6 TCP packet to be parsed")
	}
	events, _ := agg.Since(0, 10)
	if len(events) != 1 || events[0].Action != "allow" || events[0].Protocol != "tcp" ||
		events[0].SrcIP != netip.MustParseAddr("fd00:8::2") ||
		events[0].DstIP != netip.MustParseAddr("fd10:20::443") ||
		events[0].DstPort != 443 {
		t.Fatalf("unexpected IPv6 flow event: %+v", events)
	}

	pktICMP := make([]byte, 44)
	pktICMP[0] = 0x60
	pktICMP[6] = 58 // ICMPv6
	copy(pktICMP[8:24], src[:])
	copy(pktICMP[24:40], dst[:])
	action, proto, _, _, port, ok := ParsePacket("vpn-deny ", pktICMP)
	if !ok || action != "deny" || proto != "icmpv6" || port != 0 {
		t.Fatalf("unexpected ICMPv6 parse: action=%s proto=%s port=%d ok=%v", action, proto, port, ok)
	}
}
