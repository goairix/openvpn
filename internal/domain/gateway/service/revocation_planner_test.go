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

func TestRevocationPlannerL4NarrowingAndAdjacentPortSplits(t *testing.T) {
	planner := NewRevocationPlanner()
	devIP := netip.MustParseAddr("10.9.0.2")
	target := netip.MustParsePrefix("10.0.0.13/32")

	// 1. Narrowing full IP -> single TCP port must flag device for isolation.
	prev := accessmodel.PolicySnapshot{
		Version: 1,
		Devices: []accessmodel.DevicePolicy{{TunnelIP: devIP, Destinations: []netip.Prefix{target}}},
	}
	narrowed := accessmodel.PolicySnapshot{
		Version: 2,
		Devices: []accessmodel.DevicePolicy{{
			TunnelIP:  devIP,
			PortRules: []valueobject.PortDestination{{Prefix: target, Protocol: "tcp", From: 5432, To: 5432}},
		}},
	}
	if lost := planner.DevicesLosingAccess(prev, narrowed); len(lost) != 1 || lost[0] != devIP {
		t.Fatalf("expected device flagged when narrowing L3 -> L4, got %v", lost)
	}

	// 2. Narrowing port range 8000-8080 -> 8000-8010 must flag device.
	prevRange := accessmodel.PolicySnapshot{
		Version: 2,
		Devices: []accessmodel.DevicePolicy{{
			TunnelIP:  devIP,
			PortRules: []valueobject.PortDestination{{Prefix: target, Protocol: "tcp", From: 8000, To: 8080}},
		}},
	}
	smallerRange := accessmodel.PolicySnapshot{
		Version: 3,
		Devices: []accessmodel.DevicePolicy{{
			TunnelIP:  devIP,
			PortRules: []valueobject.PortDestination{{Prefix: target, Protocol: "tcp", From: 8000, To: 8010}},
		}},
	}
	if lost := planner.DevicesLosingAccess(prevRange, smallerRange); len(lost) != 1 {
		t.Fatalf("expected device flagged when narrowing port range, got %v", lost)
	}

	// 3. Expanding L4 -> L3 or splitting into adjacent port ranges covering full span must NOT flag device.
	splitCovered := accessmodel.PolicySnapshot{
		Version: 3,
		Devices: []accessmodel.DevicePolicy{{
			TunnelIP: devIP,
			PortRules: []valueobject.PortDestination{
				{Prefix: target, Protocol: "tcp", From: 8000, To: 8040},
				{Prefix: target, Protocol: "tcp", From: 8041, To: 8080},
			},
		}},
	}
	if lost := planner.DevicesLosingAccess(prevRange, splitCovered); len(lost) != 0 {
		t.Fatalf("unexpected isolation when port range stays covered: %v", lost)
	}
	if lost := planner.DevicesLosingAccess(narrowed, prev); len(lost) != 0 {
		t.Fatalf("unexpected isolation when expanding L4 -> L3: %v", lost)
	}

	// 4. Splitting a /24 L4 rule into one L3 /25 + one L4 /25 must NOT trigger isolation.
	prevSubnet := accessmodel.PolicySnapshot{
		Version: 4,
		Devices: []accessmodel.DevicePolicy{{
			TunnelIP:  devIP,
			PortRules: []valueobject.PortDestination{{Prefix: netip.MustParsePrefix("10.0.0.0/24"), Protocol: "tcp", From: 443, To: 443}},
		}},
	}
	splitSubnet := accessmodel.PolicySnapshot{
		Version: 5,
		Devices: []accessmodel.DevicePolicy{{
			TunnelIP:     devIP,
			Destinations: []netip.Prefix{netip.MustParsePrefix("10.0.0.0/25")},
			PortRules:    []valueobject.PortDestination{{Prefix: netip.MustParsePrefix("10.0.0.128/25"), Protocol: "tcp", From: 443, To: 443}},
		}},
	}
	if lost := planner.DevicesLosingAccess(prevSubnet, splitSubnet); len(lost) != 0 {
		t.Fatalf("unexpected isolation on equivalent /25 subnet split: %v", lost)
	}
}
