package policy

import (
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	domain "github.com/goairix/openvpn/internal/infrastructure/persistence/statedoc"
)

func TestSimulateAccessDepartmentInheritanceAndL4(t *testing.T) {
	now := time.Date(2026, 12, 23, 12, 0, 0, 0, time.UTC)
	future := now.Add(2 * time.Hour)
	state := domain.State{
		Users:             []domain.User{{ID: "local:alice", Username: "alice", DisplayName: "Alice", Enabled: true}},
		DepartmentParents: map[string]string{"root": "", "eng": "root", "be": "eng"},
		DepartmentNames:   map[string]string{"root": "总公司", "eng": "研发中心", "be": "后端组"},
		Memberships:       map[string]domain.Membership{"local:alice": {Departments: []string{"be"}}},
		Resources: map[string]domain.ResourceAddresses{
			"pg": {netip.MustParsePrefix("10.0.0.13/32")},
		},
		ResourceNames: map[string]string{"pg": "生产数据库"},
		ResourcePorts: map[string][]domain.PortRule{
			"pg": {{Protocol: "tcp", From: 5432, To: 5432}},
		},
		Grants: []domain.Grant{
			{Kind: domain.DepartmentSubject, SubjectID: "root", ResourceID: "pg", ExpiresAt: &future},
		},
	}

	// Exact TCP:5432 allowed with full department chain.
	res, err := SimulateAccess(state, SimulationRequest{
		UserID:   "local:alice",
		TargetIP: netip.MustParseAddr("10.0.0.13"),
		Protocol: "tcp",
		Port:     5432,
	}, now, nil)
	if err != nil {
		t.Fatal(err)
	}
	if !res.Allowed || len(res.MatchedGrants) != 1 {
		t.Fatalf("expected allowed with 1 grant, got %+v", res)
	}
	wantChain := []string{"总公司", "研发中心", "后端组"}
	if !slices.Equal(res.MatchedGrants[0].DepartmentChain, wantChain) {
		t.Fatalf("department chain got %v, want %v", res.MatchedGrants[0].DepartmentChain, wantChain)
	}

	// TCP:22 rejected by L4 port rule.
	res22, err := SimulateAccess(state, SimulationRequest{
		UserID:   "local:alice",
		TargetIP: netip.MustParseAddr("10.0.0.13"),
		Protocol: "tcp",
		Port:     22,
	}, now, nil)
	if err != nil {
		t.Fatal(err)
	}
	if res22.Allowed || !strings.Contains(res22.Reason, "L4") {
		t.Fatalf("expected tcp:22 denied by L4 rule, got %+v", res22)
	}

	// Empty protocol reports PortRestricted=true with allowed ports.
	resAny, err := SimulateAccess(state, SimulationRequest{
		UserID:   "local:alice",
		TargetIP: netip.MustParseAddr("10.0.0.13"),
	}, now, nil)
	if err != nil {
		t.Fatal(err)
	}
	if !resAny.Allowed || !resAny.PortRestricted || len(resAny.AllowedPorts) != 1 {
		t.Fatalf("expected PortRestricted=true, got %+v", resAny)
	}
}

func TestSimulateAccessMappedNodeRealIPHint(t *testing.T) {
	now := time.Date(2026, 12, 23, 12, 0, 0, 0, time.UTC)
	state := domain.State{
		WireGuard: &domain.WireGuardConfig{Enabled: true, TunnelNetwork: netip.MustParsePrefix("10.9.0.0/24")},
		Users:     []domain.User{{ID: "local:alice", Username: "alice", Enabled: true}},
		Sites: map[string]domain.Site{
			"site-a": {
				ID:          "site-a",
				Name:        "华东分部",
				Protocol:    domain.ProtocolWireGuard,
				AccessMode:  domain.SiteAccessLAN,
				Enabled:     true,
				Prefixes:    []netip.Prefix{netip.MustParsePrefix("192.168.1.0/24")},
				Mappings:    []domain.PrefixMapping{{Real: netip.MustParsePrefix("192.168.1.0/24"), Access: netip.MustParsePrefix("10.200.1.0/24")}},
				MappingPort: 52000,
			},
		},
		Devices: []domain.Device{
			{ID: "dev-site", SiteID: "site-a", Protocol: domain.ProtocolWireGuard, TunnelIP: netip.MustParseAddr("10.9.0.2"), Enabled: true},
			{ID: "dev-alice", UserID: "local:alice", Protocol: domain.ProtocolWireGuard, TunnelIP: netip.MustParseAddr("10.9.0.3"), Enabled: true, ExportedRoutes: []netip.Prefix{netip.MustParsePrefix("10.200.1.0/24")}},
		},
		Resources:     map[string]domain.ResourceAddresses{"lan": {netip.MustParsePrefix("192.168.1.0/24")}},
		ResourceNames: map[string]string{"lan": "分部内网"},
		ResourceSites: map[string]string{"lan": "site-a"},
		Grants:        []domain.Grant{{Kind: domain.UserSubject, SubjectID: "local:alice", ResourceID: "lan"}},
	}

	// Real LAN IP produces a helpful mapped hint.
	realRes, err := SimulateAccess(state, SimulationRequest{UserID: "local:alice", TargetIP: netip.MustParseAddr("192.168.1.50")}, now, nil)
	if err != nil {
		t.Fatal(err)
	}
	if realRes.Allowed || realRes.RoutePath.MappedHint != "10.200.1.50" {
		t.Fatalf("expected mapped hint 10.200.1.50, got %+v", realRes)
	}

	// Mapped VPN access IP is allowed with RoutePath.Mapped=true.
	mappedRes, err := SimulateAccess(state, SimulationRequest{UserID: "local:alice", TargetIP: netip.MustParseAddr("10.200.1.50")}, now, nil)
	if err != nil {
		t.Fatal(err)
	}
	if !mappedRes.Allowed || mappedRes.RoutePath.Kind != "site" || !mappedRes.RoutePath.Mapped || !mappedRes.DeviceSummary.WireGuardRoutesCovered {
		t.Fatalf("expected mapped access allowed, got %+v", mappedRes)
	}
}

func TestSimulateAccessTunnelPoolBlockedAndDeviceChecks(t *testing.T) {
	now := time.Date(2026, 12, 23, 12, 0, 0, 0, time.UTC)
	expired := now.Add(-time.Minute)
	state := domain.State{
		Instance:  &domain.Config{TunnelNetwork: netip.MustParsePrefix("10.8.0.0/24")},
		WireGuard: &domain.WireGuardConfig{Enabled: true, TunnelNetwork: netip.MustParsePrefix("10.9.0.0/24")},
		Users: []domain.User{
			{ID: "local:alice", Username: "alice", Enabled: true},
			{ID: "local:disabled", Username: "off", Enabled: false},
		},
		Devices: []domain.Device{
			{ID: "dev-wg", UserID: "local:alice", Protocol: domain.ProtocolWireGuard, TunnelIP: netip.MustParseAddr("10.9.0.5"), Enabled: true, ExportedRoutes: []netip.Prefix{netip.MustParsePrefix("10.1.0.0/24")}},
		},
		Resources: map[string]domain.ResourceAddresses{
			"new": {netip.MustParsePrefix("10.2.0.5/32")},
			"exp": {netip.MustParsePrefix("10.3.0.5/32")},
		},
		Grants: []domain.Grant{
			{Kind: domain.UserSubject, SubjectID: "local:alice", ResourceID: "new"},
			{Kind: domain.UserSubject, SubjectID: "local:alice", ResourceID: "exp", ExpiresAt: &expired},
		},
	}

	// Tunnel pool IP is blocked.
	tunRes, err := SimulateAccess(state, SimulationRequest{UserID: "local:alice", TargetIP: netip.MustParseAddr("10.8.0.9")}, now, nil)
	if err != nil || tunRes.Allowed || tunRes.RoutePath.Kind != "tunnel_blocked" {
		t.Fatalf("expected tunnel_blocked, got %+v err=%v", tunRes, err)
	}

	// WireGuard missing route + isolation flagged.
	wgRes, err := SimulateAccess(state, SimulationRequest{UserID: "local:alice", TargetIP: netip.MustParseAddr("10.2.0.5")}, now, []netip.Addr{netip.MustParseAddr("10.9.0.5")})
	if err != nil {
		t.Fatal(err)
	}
	if !wgRes.Allowed || wgRes.DeviceSummary.WireGuardRoutesCovered || !wgRes.DeviceSummary.AnyIsolated || len(wgRes.Devices) != 1 || !wgRes.Devices[0].Isolated {
		t.Fatalf("expected WG route warning and isolated flag, got %+v", wgRes)
	}

	// Expired grant denied.
	expRes, err := SimulateAccess(state, SimulationRequest{UserID: "local:alice", TargetIP: netip.MustParseAddr("10.3.0.5")}, now, nil)
	if err != nil || expRes.Allowed {
		t.Fatalf("expected expired grant denied, got %+v err=%v", expRes, err)
	}

	// Disabled user blocked.
	offRes, err := SimulateAccess(state, SimulationRequest{UserID: "local:disabled", TargetIP: netip.MustParseAddr("10.2.0.5")}, now, nil)
	if err != nil || offRes.Allowed || !offRes.AccountBlocked {
		t.Fatalf("expected disabled user blocked, got %+v err=%v", offRes, err)
	}
}
