package service

import (
	"net/netip"
	"testing"
	"time"

	"github.com/goairix/openvpn/internal/domain/access/model"
	"github.com/goairix/openvpn/internal/domain/shared/valueobject"
)

func TestResourceICMPCompilationAndSimulation(t *testing.T) {
	now := time.Date(2026, 12, 25, 10, 0, 0, 0, time.UTC)
	resPing := valueobject.ResourceAddresses{
		netip.MustParsePrefix("10.50.0.10/32"),
		netip.MustParsePrefix("fd10:50::10/128"),
	}
	resNoPing := valueobject.ResourceAddresses{
		netip.MustParsePrefix("10.50.0.20/32"),
	}

	input := model.CompileInput{
		Now:                    now,
		OpenVPNTunnelNetwork:   netip.MustParsePrefix("10.8.0.0/24"),
		OpenVPNTunnelNetworkV6: netip.MustParsePrefix("fd00:8::/64"),
		Users:                  []model.PolicyUser{{ID: "u1", Enabled: true}},
		Devices: []model.PolicyDevice{
			{ID: "dev-1", UserID: "u1", Protocol: valueobject.ProtocolOpenVPN, TunnelIP: netip.MustParseAddr("10.8.0.2"), Enabled: true},
		},
		Resources: map[string]valueobject.ResourceAddresses{
			"res-ping":   resPing,
			"res-noping": resNoPing,
		},
		ResourcePorts: map[string][]valueobject.PortRule{
			"res-ping":   {{Protocol: "tcp", From: 443, To: 443}},
			"res-noping": {{Protocol: "tcp", From: 443, To: 443}},
		},
		ResourceMetadata: map[string]model.ResourceMeta{
			"res-ping":   {AllowICMP: true},
			"res-noping": {AllowICMP: false},
		},
		Grants: []model.Grant{
			{Kind: model.UserSubject, SubjectID: "u1", ResourceID: "res-ping"},
			{Kind: model.UserSubject, SubjectID: "u1", ResourceID: "res-noping"},
		},
	}

	snap, err := BuildSnapshot(1, input)
	if err != nil {
		t.Fatalf("BuildSnapshot failed: %v", err)
	}
	if len(snap.Devices) != 1 {
		t.Fatalf("expected 1 device policy, got %d", len(snap.Devices))
	}
	gotICMP := snap.Devices[0].ICMPDestinations
	if len(gotICMP) != 2 || gotICMP[0] != netip.MustParsePrefix("10.50.0.10/32") || gotICMP[1] != netip.MustParsePrefix("fd10:50::10/128") {
		t.Fatalf("unexpected ICMPDestinations: %+v", gotICMP)
	}

	// Verify SimulateAccess for ICMP on AllowICMP=true vs AllowICMP=false.
	simCtx := model.SimulationContext{
		OpenVPNConfigured:      true,
		OpenVPNTunnelNetwork:   input.OpenVPNTunnelNetwork,
		OpenVPNTunnelNetworkV6: input.OpenVPNTunnelNetworkV6,
		Users:                  []model.SimulationUser{{ID: "u1", Username: "alice", Enabled: true}},
		Devices:                input.Devices,
		Resources:              input.Resources,
		ResourceNames:          map[string]string{"res-ping": "Pingable", "res-noping": "NoPing"},
		ResourcePorts:          input.ResourcePorts,
		ResourceMetadata:       input.ResourceMetadata,
		Grants:                 input.Grants,
	}

	allowed, err := SimulateAccess(simCtx, model.SimulationRequest{
		UserID:   "u1",
		TargetIP: netip.MustParseAddr("10.50.0.10"),
		Protocol: "icmp",
	}, now, nil)
	if err != nil || !allowed.Allowed {
		t.Fatalf("expected ICMP allow on res-ping, got res=%+v err=%v", allowed, err)
	}

	allowedV6, err := SimulateAccess(simCtx, model.SimulationRequest{
		UserID:   "u1",
		TargetIP: netip.MustParseAddr("fd10:50::10"),
		Protocol: "icmpv6",
	}, now, nil)
	if err != nil || !allowedV6.Allowed {
		t.Fatalf("expected ICMPv6 allow on res-ping, got res=%+v err=%v", allowedV6, err)
	}

	denied, err := SimulateAccess(simCtx, model.SimulationRequest{
		UserID:   "u1",
		TargetIP: netip.MustParseAddr("10.50.0.20"),
		Protocol: "icmp",
	}, now, nil)
	if err != nil || denied.Allowed {
		t.Fatalf("expected ICMP deny on res-noping, got res=%+v err=%v", denied, err)
	}
}
