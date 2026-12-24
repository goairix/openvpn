package service

import (
	"net/netip"
	"testing"
	"time"

	"github.com/goairix/openvpn/internal/domain/access/model"
	"github.com/goairix/openvpn/internal/domain/shared/valueobject"
)

func TestExitNodeAndSiteToSiteCompilation(t *testing.T) {
	now := time.Date(2026, 12, 25, 14, 0, 0, 0, time.UTC)
	input := model.CompileInput{
		Now:                    now,
		OpenVPNTunnelNetwork:   netip.MustParsePrefix("10.8.0.0/24"),
		OpenVPNTunnelNetworkV6: netip.MustParsePrefix("fd00:8::/64"),
		DepartmentParents:      map[string]string{"dept-root": "", "dept-sub": "dept-root"},
		Users: []model.PolicyUser{
			{ID: "u-exit", Enabled: true, Departments: []string{"dept-sub"}},
			{ID: "u-normal", Enabled: true},
		},
		Devices: []model.PolicyDevice{
			{ID: "dev-1", UserID: "u-exit", Protocol: valueobject.ProtocolOpenVPN, TunnelIP: netip.MustParseAddr("10.8.0.2"), Enabled: true},
			{ID: "dev-2", UserID: "u-normal", Protocol: valueobject.ProtocolOpenVPN, TunnelIP: netip.MustParseAddr("10.8.0.3"), Enabled: true},
			{ID: "dev-s1", SiteID: "site-1", Protocol: valueobject.ProtocolOpenVPN, TunnelIP: netip.MustParseAddr("10.8.0.10"), Enabled: true},
			{ID: "dev-s2", SiteID: "site-2", Protocol: valueobject.ProtocolOpenVPN, TunnelIP: netip.MustParseAddr("10.8.0.11"), Enabled: true},
		},
		Sites: map[string]model.SiteView{
			"site-1": {ID: "site-1", Protocol: valueobject.ProtocolOpenVPN, Prefixes: []netip.Prefix{netip.MustParsePrefix("10.100.0.0/24")}, Enabled: true},
			"site-2": {ID: "site-2", Protocol: valueobject.ProtocolOpenVPN, Prefixes: []netip.Prefix{netip.MustParsePrefix("10.200.0.0/24")}, Enabled: true},
		},
		ExitNode: &model.ExitNodePolicy{
			Enabled:            true,
			AllowedDepartments: []string{"dept-root"},
			EnableIPv6:         true,
		},
		SiteRoutes: []model.SiteRouteInput{
			{
				ID:            "s2s-1",
				SourceSiteID:  "site-1",
				DestSiteID:    "site-2",
				Ports:         []valueobject.PortRule{{Protocol: "tcp", From: 443, To: 443}},
				Bidirectional: true,
				Enabled:       true,
			},
			{
				ID:           "s2s-disabled",
				SourceSiteID: "site-1",
				DestSiteID:   "site-2",
				Enabled:      false,
			},
		},
	}

	snap, err := BuildSnapshot(1, input)
	if err != nil {
		t.Fatalf("BuildSnapshot M7 failed: %v", err)
	}
	if len(snap.Devices) != 2 {
		t.Fatalf("expected 2 devices, got %d", len(snap.Devices))
	}
	if !snap.Devices[0].AllowExitNode || !snap.Devices[0].AllowExitNodeV6 {
		t.Fatalf("expected u-exit device to inherit dept-root ExitNode + v6, got %+v", snap.Devices[0])
	}
	if snap.Devices[1].AllowExitNode || snap.Devices[1].AllowExitNodeV6 {
		t.Fatalf("expected u-normal device NOT to have ExitNode, got %+v", snap.Devices[1])
	}
	if len(snap.SiteRoutes) != 1 || snap.SiteRoutes[0].ID != "s2s-1" || !snap.SiteRoutes[0].Bidirectional {
		t.Fatalf("expected 1 active SiteRoute, got %+v", snap.SiteRoutes)
	}
}
