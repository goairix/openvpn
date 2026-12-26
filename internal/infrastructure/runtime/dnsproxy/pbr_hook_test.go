package dnsproxy

import (
	"context"
	"net/netip"
	"testing"
	"time"

	domain "github.com/goairix/openvpn/internal/infrastructure/persistence/statedoc"
)

func TestDNSProxyInvokesPBRHookForPublicQueriesOnly(t *testing.T) {
	srv := NewServer(NewAggregator(64), false)
	var hookedDomain string
	var hookedIPs []netip.Addr
	srv.SetAnswerHook(func(_ context.Context, qname string, ips []netip.Addr, _ time.Duration) {
		hookedDomain = qname
		hookedIPs = append([]netip.Addr(nil), ips...)
	})
	srv.forwardFn = func(_ context.Context, _ string, req []byte) ([]byte, error) {
		q, err := ParseQuery(req)
		if err != nil {
			return nil, err
		}
		return BuildResponse(req, q, RCodeNoError, []netip.Addr{netip.MustParseAddr("104.18.7.192")}, 120)
	}

	devIP := netip.MustParseAddr("10.8.0.2")
	_ = srv.ApplySnapshot(context.Background(), domain.Snapshot{
		Version: 1,
		Devices: []domain.DevicePolicy{{TunnelIP: devIP, AllowExitNode: true}},
		DNSProxy: &domain.DNSProxyPolicy{
			Enabled:              true,
			ListenPort:           53,
			Upstreams:            []string{"1.1.1.1:53"},
			PrivateDomains:       []string{"corp.internal"},
			EnforceAuthorization: true,
		},
	})

	req := buildTestQuery(0x1234, "api.openai.com", QTypeA)
	resp := srv.HandlePacket(context.Background(), devIP, req)
	if len(resp) == 0 {
		t.Fatal("expected DNS response")
	}
	if hookedDomain != "api.openai.com" || len(hookedIPs) != 1 || hookedIPs[0].String() != "104.18.7.192" {
		t.Fatalf("unexpected PBR hook invocation: domain=%q ips=%v", hookedDomain, hookedIPs)
	}
}
