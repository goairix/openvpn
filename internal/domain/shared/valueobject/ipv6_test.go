package valueobject

import (
	"net/netip"
	"testing"
)

func TestValidateAndDeriveTunnelIPv6(t *testing.T) {
	if err := ValidateTunnelNetworkV6(netip.Prefix{}); err != nil {
		t.Fatalf("zero prefix should be valid (disabled): %v", err)
	}
	poolV6 := netip.MustParsePrefix("fd00:8::/64")
	if err := ValidateTunnelNetworkV6(poolV6); err != nil {
		t.Fatalf("valid ULA /64 rejected: %v", err)
	}
	for _, bad := range []string{
		"10.8.0.0/24",
		"fd00:8::1/64", // unmasked
		"fd00:8::/112", // too small
		"fd00::/32",    // too large
		"fe80::/64",    // link-local
		"ff02::/64",    // multicast
		"::/64",        // unspecified
	} {
		if err := ValidateTunnelNetworkV6(netip.MustParsePrefix(bad)); err == nil {
			t.Fatalf("expected invalid IPv6 tunnel pool %q to fail", bad)
		}
	}

	gw, ok := TunnelGatewayIPv6(poolV6)
	if !ok || gw != netip.MustParseAddr("fd00:8::1") {
		t.Fatalf("unexpected gateway IPv6: %v (ok=%v)", gw, ok)
	}

	poolV4 := netip.MustParsePrefix("10.8.0.0/24")
	ip6, ok := DeriveTunnelIPv6(poolV6, poolV4, netip.MustParseAddr("10.8.0.2"))
	if !ok || ip6 != netip.MustParseAddr("fd00:8::2") {
		t.Fatalf("unexpected derived IPv6: %v (ok=%v)", ip6, ok)
	}
	ip6Next, ok := DeriveTunnelIPv6(poolV6, poolV4, netip.MustParseAddr("10.8.0.25"))
	if !ok || ip6Next != netip.MustParseAddr("fd00:8::19") {
		t.Fatalf("unexpected derived IPv6 for .25: %v (ok=%v)", ip6Next, ok)
	}
	if _, ok := DeriveTunnelIPv6(netip.Prefix{}, poolV4, netip.MustParseAddr("10.8.0.2")); ok {
		t.Fatalf("disabled poolV6 must not derive IPv6")
	}
}
