package instance

import (
	"net/netip"
	"strings"
	"testing"
)

func TestRenderDualStackIPv6OpenVPNConfig(t *testing.T) {
	cfg := Config{
		ListenIP:        netip.MustParseAddr("0.0.0.0"),
		Port:            1194,
		TunnelNetwork:   netip.MustParsePrefix("10.8.0.0/24"),
		TunnelNetworkV6: netip.MustParsePrefix("fd00:8::/64"),
		Routes: []netip.Prefix{
			netip.MustParsePrefix("10.20.0.0/24"),
			netip.MustParsePrefix("fd10:20::/64"),
		},
		DNS: []netip.Addr{
			netip.MustParseAddr("10.20.0.53"),
			netip.MustParseAddr("fd10:20::53"),
		},
		DNSSearch: []string{"corp.internal"},
	}
	out, err := Render("/etc/openvpn/managed", cfg)
	if err != nil {
		t.Fatalf("Render dual-stack failed: %v", err)
	}
	for _, want := range []string{
		"ifconfig-ipv6 fd00:8::1/64 fd00:8::1",
		`push "tun-ipv6"`,
		`push "route-ipv6 fd10:20::/64"`,
		`push "dhcp-option DNS6 fd10:20::53"`,
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("rendered server.conf missing %q:\n%s", want, out)
		}
	}

	// Reject IPv6 route without TunnelNetworkV6.
	cfgNoV6 := cfg
	cfgNoV6.TunnelNetworkV6 = netip.Prefix{}
	if _, err := Normalize(cfgNoV6); err == nil {
		t.Fatalf("expected IPv6 route without TunnelNetworkV6 to fail validation")
	}
}
