package service

import (
	"net/netip"
	"testing"

	accessmodel "github.com/goairix/openvpn/internal/domain/access/model"
	"github.com/goairix/openvpn/internal/domain/shared/valueobject"
)

func TestRevocationPlannerDetectsL3AndL4Loss(t *testing.T) {
	planner := NewRevocationPlanner()
	ipA := netip.MustParseAddr("10.8.0.2")
	ipB := netip.MustParseAddr("10.8.0.3")
	ipC := netip.MustParseAddr("10.8.0.4")

	prev := accessmodel.PolicySnapshot{
		Version: 1,
		Devices: []accessmodel.DevicePolicy{
			{TunnelIP: ipA, Destinations: []netip.Prefix{netip.MustParsePrefix("10.10.0.0/24")}},
			{TunnelIP: ipB, PortRules: []valueobject.PortDestination{{Prefix: netip.MustParsePrefix("10.20.0.5/32"), Protocol: "tcp", From: 5432, To: 5432}}},
			{TunnelIP: ipC, Destinations: []netip.Prefix{netip.MustParsePrefix("10.30.0.0/24")}},
		},
	}
	// ipA loses /24, ipB loses tcp:5432, ipC splits /24 into two /25s (still fully covered -> not isolated!).
	desired := accessmodel.PolicySnapshot{
		Version: 2,
		Devices: []accessmodel.DevicePolicy{
			{TunnelIP: ipA, Destinations: nil},
			{TunnelIP: ipB, PortRules: []valueobject.PortDestination{{Prefix: netip.MustParsePrefix("10.20.0.5/32"), Protocol: "tcp", From: 443, To: 443}}},
			{TunnelIP: ipC, Destinations: []netip.Prefix{
				netip.MustParsePrefix("10.30.0.0/25"),
				netip.MustParsePrefix("10.30.0.128/25"),
			}},
		},
	}

	lost := planner.DevicesLosingAccess(prev, desired)
	if len(lost) != 2 || lost[0] != ipA || lost[1] != ipB {
		t.Fatalf("expected [ipA, ipB] losing access and ipC preserved across subnet split, got %v", lost)
	}
}
