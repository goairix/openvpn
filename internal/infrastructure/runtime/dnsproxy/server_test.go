package dnsproxy

import (
	"context"
	"encoding/binary"
	"net"
	"net/netip"
	"strings"
	"testing"
	"time"

	domain "github.com/goairix/openvpn/internal/infrastructure/persistence/statedoc"
)

func buildTestQuery(id uint16, name string, qtype uint16) []byte {
	var out []byte
	var hdr [12]byte
	binary.BigEndian.PutUint16(hdr[0:2], id)
	binary.BigEndian.PutUint16(hdr[2:4], 0x0100) // RD=1
	binary.BigEndian.PutUint16(hdr[4:6], 1)      // QDCOUNT=1
	out = append(out, hdr[:]...)
	for _, label := range strings.Split(strings.TrimSuffix(name, "."), ".") {
		out = append(out, byte(len(label)))
		out = append(out, label...)
	}
	out = append(out, 0)
	var tail [4]byte
	binary.BigEndian.PutUint16(tail[0:2], qtype)
	binary.BigEndian.PutUint16(tail[2:4], 1)
	out = append(out, tail[:]...)
	return out
}

func TestParseQueryRejectsMalformedAndPointerLoop(t *testing.T) {
	// Truncated
	if _, err := ParseQuery([]byte{1, 2, 3}); err == nil {
		t.Fatalf("expected truncated packet error")
	}
	// Self-referencing compression pointer loop at offset 12 -> 0xC00C
	loopPkt := make([]byte, 20)
	binary.BigEndian.PutUint16(loopPkt[4:6], 1)
	loopPkt[12] = 0xC0
	loopPkt[13] = 0x0C
	if _, err := ParseQuery(loopPkt); err != ErrPointerLoop {
		t.Fatalf("expected ErrPointerLoop, got %v", err)
	}
	// Mutual 2-byte pointer loop (12 -> 14 -> 12)
	loop2 := make([]byte, 20)
	binary.BigEndian.PutUint16(loop2[4:6], 1)
	loop2[12], loop2[13] = 0xC0, 0x0E
	loop2[14], loop2[15] = 0xC0, 0x0C
	if _, err := ParseQuery(loop2); err != ErrPointerLoop {
		t.Fatalf("expected ErrPointerLoop on mutual loop, got %v", err)
	}
}

func TestServerSplitHorizonAuthorizationAndUpstreamForwarding(t *testing.T) {
	// Spin up a real local UDP mock upstream DNS server.
	upConn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatalf("listen mock upstream: %v", err)
	}
	defer upConn.Close()

	go func() {
		buf := make([]byte, 4096)
		for {
			n, addr, err := upConn.ReadFromUDP(buf)
			if err != nil {
				return
			}
			q, err := ParseQuery(buf[:n])
			if err != nil {
				continue
			}
			var answers []netip.Addr
			switch q.Name {
			case "app.corp.internal":
				answers = []netip.Addr{netip.MustParseAddr("10.20.0.10")}
			case "secret.corp.internal":
				answers = []netip.Addr{netip.MustParseAddr("10.99.0.50")}
			case "mixed.corp.internal":
				answers = []netip.Addr{netip.MustParseAddr("10.20.0.10"), netip.MustParseAddr("10.99.0.50")}
			case "public.example.com":
				answers = []netip.Addr{netip.MustParseAddr("93.184.216.34")}
			}
			resp, _ := BuildResponse(buf[:n], q, RCodeNoError, answers, 60)
			_, _ = upConn.WriteToUDP(resp, addr)
		}
	}()

	srv := NewServer(NewAggregator(64), false)
	now := time.Date(2026, 12, 25, 12, 0, 0, 0, time.UTC)
	srv.nowFn = func() time.Time { return now }

	snap := domain.Snapshot{
		Version: 1,
		DNSProxy: &domain.DNSProxyPolicy{
			Enabled:              true,
			ListenPort:           53,
			Upstreams:            []string{upConn.LocalAddr().String()},
			PrivateDomains:       []string{"corp.internal"},
			EnforceAuthorization: true,
			TunnelGateways:       []netip.Addr{netip.MustParseAddr("10.8.0.1")},
		},
		Devices: []domain.DevicePolicy{
			{
				TunnelIP:     netip.MustParseAddr("10.8.0.2"),
				Destinations: []netip.Prefix{netip.MustParsePrefix("10.20.0.10/32")},
			},
		},
	}
	if err := srv.ApplySnapshot(context.Background(), snap); err != nil {
		t.Fatalf("ApplySnapshot: %v", err)
	}

	ctx := context.Background()
	devIP := netip.MustParseAddr("10.8.0.2")

	// 1. Authorized private domain -> NOERROR with 10.20.0.10.
	resp1 := srv.HandlePacket(ctx, devIP, buildTestQuery(0x1001, "app.corp.internal", QTypeA))
	rcode, ips, err := ExtractAnswerIPs(resp1)
	if err != nil || rcode != RCodeNoError || len(ips) != 1 || ips[0] != netip.MustParseAddr("10.20.0.10") {
		t.Fatalf("expected authorized private allow, got rcode=%d ips=%v err=%v", rcode, ips, err)
	}

	// 2. Unauthorized private domain -> NXDOMAIN (Split-Horizon).
	resp2 := srv.HandlePacket(ctx, devIP, buildTestQuery(0x1002, "secret.corp.internal", QTypeA))
	rcode, ips, err = ExtractAnswerIPs(resp2)
	if err != nil || rcode != RCodeNXDomain || len(ips) != 0 {
		t.Fatalf("expected unauthorized private NXDOMAIN, got rcode=%d ips=%v err=%v", rcode, ips, err)
	}

	// 3. Mixed private domain -> returns ONLY authorized IP 10.20.0.10.
	resp3 := srv.HandlePacket(ctx, devIP, buildTestQuery(0x1003, "mixed.corp.internal", QTypeA))
	rcode, ips, err = ExtractAnswerIPs(resp3)
	if err != nil || rcode != RCodeNoError || len(ips) != 1 || ips[0] != netip.MustParseAddr("10.20.0.10") {
		t.Fatalf("expected filtered single IP, got rcode=%d ips=%v err=%v", rcode, ips, err)
	}

	// 4. Non-private domain -> forwarded normally.
	resp4 := srv.HandlePacket(ctx, devIP, buildTestQuery(0x1004, "public.example.com", QTypeA))
	rcode, ips, err = ExtractAnswerIPs(resp4)
	if err != nil || rcode != RCodeNoError || len(ips) != 1 || ips[0] != netip.MustParseAddr("93.184.216.34") {
		t.Fatalf("expected public allow, got rcode=%d ips=%v err=%v", rcode, ips, err)
	}

	// 5. Unknown source IP -> REFUSED.
	resp5 := srv.HandlePacket(ctx, netip.MustParseAddr("10.8.0.99"), buildTestQuery(0x1005, "app.corp.internal", QTypeA))
	rcode, _, err = ExtractAnswerIPs(resp5)
	if err != nil || rcode != RCodeRefused {
		t.Fatalf("expected REFUSED for unknown source IP, got rcode=%d err=%v", rcode, err)
	}

	// 6. Aggregator captured 4 valid device events (allow, nxdomain, allow, allow).
	events, nextSeq := srv.Aggregator().Snapshot(0, 100)
	if len(events) != 4 || nextSeq != 4 {
		t.Fatalf("expected 4 aggregated DNS events, got len=%d nextSeq=%d", len(events), nextSeq)
	}
}
