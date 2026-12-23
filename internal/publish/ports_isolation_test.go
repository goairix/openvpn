package publish

import (
	"net/netip"
	"testing"

	"github.com/goairix/openvpn/internal/domain"
	"github.com/goairix/openvpn/internal/gateway"
)

func TestDevicesLosingAccessL4Narrowing(t *testing.T) {
	devIP := netip.MustParseAddr("10.9.0.2")
	target := netip.MustParsePrefix("10.0.0.13/32")

	// 1. Narrowing full IP -> single TCP port must flag device for isolation.
	prev := gateway.Snapshot{
		Version: 1,
		Devices: []gateway.DevicePolicy{{TunnelIP: devIP, Destinations: []netip.Prefix{target}}},
	}
	narrowed := gateway.Snapshot{
		Version: 2,
		Devices: []gateway.DevicePolicy{{
			TunnelIP:  devIP,
			PortRules: []domain.PortDestination{{Prefix: target, Protocol: "tcp", From: 5432, To: 5432}},
		}},
	}
	if lost := devicesLosingAccess(prev, narrowed); len(lost) != 1 || lost[0] != devIP {
		t.Fatalf("expected device flagged when narrowing L3 -> L4, got %v", lost)
	}

	// 2. Narrowing port range 8000-8080 -> 8000-8010 must flag device.
	prevRange := gateway.Snapshot{
		Version: 2,
		Devices: []gateway.DevicePolicy{{
			TunnelIP:  devIP,
			PortRules: []domain.PortDestination{{Prefix: target, Protocol: "tcp", From: 8000, To: 8080}},
		}},
	}
	smallerRange := gateway.Snapshot{
		Version: 3,
		Devices: []gateway.DevicePolicy{{
			TunnelIP:  devIP,
			PortRules: []domain.PortDestination{{Prefix: target, Protocol: "tcp", From: 8000, To: 8010}},
		}},
	}
	if lost := devicesLosingAccess(prevRange, smallerRange); len(lost) != 1 {
		t.Fatalf("expected device flagged when narrowing port range, got %v", lost)
	}

	// 3. Expanding L4 -> L3 or splitting into adjacent ranges covering full span must NOT flag device.
	splitCovered := gateway.Snapshot{
		Version: 3,
		Devices: []gateway.DevicePolicy{{
			TunnelIP: devIP,
			PortRules: []domain.PortDestination{
				{Prefix: target, Protocol: "tcp", From: 8000, To: 8040},
				{Prefix: target, Protocol: "tcp", From: 8041, To: 8080},
			},
		}},
	}
	if lost := devicesLosingAccess(prevRange, splitCovered); len(lost) != 0 {
		t.Fatalf("unexpected isolation when port range stays covered: %v", lost)
	}
	if lost := devicesLosingAccess(narrowed, prev); len(lost) != 0 {
		t.Fatalf("unexpected isolation when expanding L4 -> L3: %v", lost)
	}

	// 4. Splitting a /24 L4 rule into two /25 halves (or one L3 half + one L4 half) must NOT trigger isolation.
	prevSubnet := gateway.Snapshot{
		Version: 4,
		Devices: []gateway.DevicePolicy{{
			TunnelIP:  devIP,
			PortRules: []domain.PortDestination{{Prefix: netip.MustParsePrefix("10.0.0.0/24"), Protocol: "tcp", From: 443, To: 443}},
		}},
	}
	splitSubnet := gateway.Snapshot{
		Version: 5,
		Devices: []gateway.DevicePolicy{{
			TunnelIP:     devIP,
			Destinations: []netip.Prefix{netip.MustParsePrefix("10.0.0.0/25")},
			PortRules:    []domain.PortDestination{{Prefix: netip.MustParsePrefix("10.0.0.128/25"), Protocol: "tcp", From: 443, To: 443}},
		}},
	}
	if lost := devicesLosingAccess(prevSubnet, splitSubnet); len(lost) != 0 {
		t.Fatalf("unexpected isolation on equivalent /25 subnet split: %v", lost)
	}
}
