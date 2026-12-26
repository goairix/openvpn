package pbr

import (
	"context"
	"net/netip"
	"strings"
	"testing"
	"time"

	domain "github.com/goairix/openvpn/internal/infrastructure/persistence/statedoc"
)

func TestPBRManagerTTLClampingPrivateGuardAndInjection(t *testing.T) {
	if got := ClampTTL(5 * time.Second); got != MinDynamicTTLSec {
		t.Fatalf("ClampTTL(5s) = %d, want %d", got, MinDynamicTTLSec)
	}
	if got := ClampTTL(48 * time.Hour); got != MaxDynamicTTLSec {
		t.Fatalf("ClampTTL(48h) = %d, want %d", got, MaxDynamicTTLSec)
	}
	if got := ClampTTL(300 * time.Second); got != 300 {
		t.Fatalf("ClampTTL(300s) = %d, want 300", got)
	}

	mgr := NewManager()
	mgr.maxElements = 2
	var calls []string
	mgr.run = func(_ context.Context, name string, args ...string) ([]byte, error) {
		calls = append(calls, name+" "+strings.Join(args, " "))
		return nil, nil
	}

	err := mgr.ApplySnapshot(context.Background(), domain.Snapshot{
		Version: 1,
		PBR: &domain.PBRPolicy{
			Enabled: true,
			Exits: []domain.PBRExitTarget{
				{
					ID:           "exit-sg",
					FWMark:       0x103,
					RouteTableID: 103,
					ViaMeshIP:    netip.MustParseAddr("100.127.0.3"),
					DomainSuffix: []string{"openai.com", "github.com"},
				},
			},
		},
	})
	if err != nil {
		t.Fatalf("ApplySnapshot: %v", err)
	}
	joined := strings.Join(calls, "\n")
	if !strings.Contains(joined, "ip rule add fwmark 0x103 table 103 pref 1103") ||
		!strings.Contains(joined, "ip route replace default via 100.127.0.3 dev wg-mesh table 103") {
		t.Fatalf("missing expected ip rule/route commands:\n%s", joined)
	}

	calls = nil
	// Feed a mix of public + private + metadata IPs for api.openai.com with tiny TTL=10s.
	n := mgr.HandleDNSAnswer(context.Background(), "api.openai.com", []netip.Addr{
		netip.MustParseAddr("104.18.7.192"),
		netip.MustParseAddr("10.20.0.5"),       // RFC 1918 -> MUST be blocked
		netip.MustParseAddr("100.64.1.2"),      // CGNAT -> MUST be blocked
		netip.MustParseAddr("169.254.169.254"), // Metadata -> MUST be blocked
		netip.MustParseAddr("104.18.6.192"),
		netip.MustParseAddr("104.18.8.192"), // Exceeds maxElements=2 -> skipped
	}, 10*time.Second)

	if n != 2 {
		t.Fatalf("injected count = %d, want 2 (private blocked + cap=2)", n)
	}
	inj := strings.Join(calls, "\n")
	if strings.Contains(inj, "10.20.0.5") || strings.Contains(inj, "100.64.1.2") || strings.Contains(inj, "169.254.169.254") {
		t.Fatalf("private/reserved IP was injected into exit PBR set:\n%s", inj)
	}
	if !strings.Contains(inj, "nft add element inet openvpn_management pbr_v4_103 { 104.18.7.192 timeout 60s }") {
		t.Fatalf("missing clamped 60s nft element add:\n%s", inj)
	}
}
