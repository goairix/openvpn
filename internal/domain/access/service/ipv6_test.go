package service

import (
	"net/netip"
	"testing"
	"time"

	"github.com/goairix/openvpn/internal/domain/access/model"
	"github.com/goairix/openvpn/internal/domain/shared/valueobject"
)

func TestDualStackResourceNormalizationAndSnapshotCompilation(t *testing.T) {
	addrs, err := NormalizeResources([]string{
		"10.20.0.5",
		"10.30.0.0/24",
		"fd10:20::1",
		"fd10:30::/64",
	})
	if err != nil {
		t.Fatalf("NormalizeResources dual-stack failed: %v", err)
	}
	if len(addrs) != 4 {
		t.Fatalf("expected 4 prefixes, got %v", addrs)
	}
	if addrs[2] != netip.MustParsePrefix("fd10:20::1/128") || addrs[3] != netip.MustParsePrefix("fd10:30::/64") {
		t.Fatalf("unexpected IPv6 normalized prefixes: %v", addrs)
	}

	// Reject unsafe IPv6 resources (default route, loopback, link-local, multicast).
	for _, bad := range []string{"::/0", "::1", "fe80::1", "ff02::1"} {
		if _, err := NormalizeResource(bad); err == nil {
			t.Fatalf("expected unsafe IPv6 resource %q to fail", bad)
		}
	}

	// Verify anti-rebinding IPv6 FQDN safety filter.
	ovpnV6 := netip.MustParsePrefix("fd00:8::/64")
	if !model.IsSafeFQDNTargetIP(netip.MustParseAddr("fd10:20::5"), ovpnV6) {
		t.Fatalf("expected normal ULA IPv6 FQDN target to be allowed")
	}
	for _, bad := range []string{"::1", "::", "fe80::1", "ff02::1", "fd00:8::2"} {
		if model.IsSafeFQDNTargetIP(netip.MustParseAddr(bad), ovpnV6) {
			t.Fatalf("expected unsafe IPv6 FQDN target %q to be rejected", bad)
		}
	}

	now := time.Date(2026, 12, 25, 10, 0, 0, 0, time.UTC)
	baseInput := model.CompileInput{
		Now:                  now,
		OpenVPNTunnelNetwork: netip.MustParsePrefix("10.8.0.0/24"),
		Users:                []model.PolicyUser{{ID: "u1", Enabled: true}},
		Devices: []model.PolicyDevice{
			{ID: "dev-1", UserID: "u1", Protocol: valueobject.ProtocolOpenVPN, TunnelIP: netip.MustParseAddr("10.8.0.2"), Enabled: true},
		},
		Resources: map[string]valueobject.ResourceAddresses{
			"res-dual": addrs,
		},
		ResourcePorts: map[string][]valueobject.PortRule{
			"res-dual": {{Protocol: "tcp", From: 443, To: 443}},
		},
		Grants: []model.Grant{
			{Kind: model.UserSubject, SubjectID: "u1", ResourceID: "res-dual"},
		},
	}

	// When IPv6 tunnel pool is NOT configured, IPv6 destinations & port rules must be filtered out cleanly.
	snapV4Only, err := BuildSnapshot(1, baseInput)
	if err != nil {
		t.Fatalf("BuildSnapshot v4-only: %v", err)
	}
	if len(snapV4Only.Devices) != 1 || snapV4Only.Devices[0].TunnelIPv6.IsValid() {
		t.Fatalf("expected no TunnelIPv6 when disabled: %+v", snapV4Only.Devices)
	}
	for _, pr := range snapV4Only.Devices[0].PortRules {
		if !pr.Prefix.Addr().Is4() {
			t.Fatalf("unexpected IPv6 port rule in v4-only snapshot: %+v", pr)
		}
	}

	// When OpenVPN IPv6 tunnel pool IS configured, TunnelIPv6 is derived deterministically and IPv6 rules are included!
	baseInput.OpenVPNTunnelNetworkV6 = ovpnV6
	snapDual, err := BuildSnapshot(2, baseInput)
	if err != nil {
		t.Fatalf("BuildSnapshot dual-stack: %v", err)
	}
	if len(snapDual.Devices) != 1 || snapDual.Devices[0].TunnelIPv6 != netip.MustParseAddr("fd00:8::2") {
		t.Fatalf("expected TunnelIPv6 fd00:8::2, got: %+v", snapDual.Devices)
	}
	if len(snapDual.Devices[0].PortRules) != 4 {
		t.Fatalf("expected 4 dual-stack port rules, got %d: %+v", len(snapDual.Devices[0].PortRules), snapDual.Devices[0].PortRules)
	}

	// Simulator should authorize IPv6 target IP on tcp:443 and reject tunnel pool IPv6.
	simCtx := model.SimulationContext{
		OpenVPNConfigured:      true,
		OpenVPNTunnelNetwork:   netip.MustParsePrefix("10.8.0.0/24"),
		OpenVPNTunnelNetworkV6: ovpnV6,
		Users:                  []model.SimulationUser{{ID: "u1", Username: "alice", Enabled: true}},
		Devices:                baseInput.Devices,
		Resources:              baseInput.Resources,
		ResourceNames:          map[string]string{"res-dual": "DualStack App"},
		ResourcePorts:          baseInput.ResourcePorts,
		Grants:                 baseInput.Grants,
	}
	resOK, err := SimulateAccess(simCtx, model.SimulationRequest{
		UserID:   "u1",
		TargetIP: netip.MustParseAddr("fd10:30::42"),
		Protocol: "tcp",
		Port:     443,
	}, now, nil)
	if err != nil || !resOK.Allowed {
		t.Fatalf("expected IPv6 simulation allow, got res=%+v err=%v", resOK, err)
	}
	resPool, err := SimulateAccess(simCtx, model.SimulationRequest{
		UserID:   "u1",
		TargetIP: netip.MustParseAddr("fd00:8::9"),
		Protocol: "tcp",
		Port:     443,
	}, now, nil)
	if err != nil || resPool.Allowed || resPool.RoutePath.Kind != "tunnel_blocked" {
		t.Fatalf("expected IPv6 tunnel pool target blocked, got res=%+v err=%v", resPool, err)
	}
}
