package statedoc

import (
	"net/netip"
	"testing"
)

func TestSharedCredentialAddressPool(t *testing.T) {
	pool := netip.MustParsePrefix("10.8.0.0/29")
	bindings := []Device{{UserID: "user", TunnelIP: netip.MustParseAddr("10.8.0.2")}, {SiteID: "home", TunnelIP: netip.MustParseAddr("10.8.0.3"), Pending: true}}
	ip, err := AllocateTunnelIP(pool, bindings)
	if err != nil || ip.String() != "10.8.0.4" {
		t.Fatal(ip, err)
	}
	bindings[0].Revoked = true
	ip, err = AllocateTunnelIP(pool, bindings)
	if err != nil || ip.String() != "10.8.0.2" {
		t.Fatal(ip, err)
	}
}
