package service

import (
	"net/netip"
	"slices"
	"testing"
	"time"

	"github.com/goairix/openvpn/internal/domain/access/model"
	"github.com/goairix/openvpn/internal/domain/shared/valueobject"
)

func TestGrant_SameKeyDistinctTargetKind(t *testing.T) {
	a := model.Grant{Kind: model.UserSubject, SubjectID: "u1", ResourceID: "id-1"}
	b := model.Grant{Kind: model.UserSubject, SubjectID: "u1", TargetKind: model.TargetResource, ResourceID: "id-1"}
	c := model.Grant{Kind: model.UserSubject, SubjectID: "u1", TargetKind: model.TargetGroup, ResourceID: "id-1"}

	if !a.SameKey(b) {
		t.Fatalf("empty TargetKind must match explicit TargetResource")
	}
	if a.SameKey(c) {
		t.Fatalf("TargetResource and TargetGroup with same ID must not collide")
	}
}

func TestBuildSnapshot_ResourceGroupExpansion(t *testing.T) {
	now := time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)
	r1 := netip.MustParsePrefix("10.10.0.10/32")
	r2 := netip.MustParsePrefix("10.10.0.20/32")
	input := model.CompileInput{
		Now: now,
		Users: []model.PolicyUser{
			{ID: "u1", Enabled: true},
		},
		Devices: []model.PolicyDevice{
			{
				ID:       "dev1",
				UserID:   "u1",
				Protocol: valueobject.ProtocolOpenVPN,
				TunnelIP: netip.MustParseAddr("10.8.0.2"),
				Enabled:  true,
			},
		},
		Resources: map[string]valueobject.ResourceAddresses{
			"res-1": {r1},
			"res-2": {r2},
		},
		ResourcePorts: map[string][]valueobject.PortRule{
			"res-2": {{Protocol: "tcp", From: 5432, To: 5432}},
		},
		ResourceGroups: map[string]model.ResourceGroup{
			"grp-prod": {
				ID:          "grp-prod",
				Name:        "生产核心",
				ResourceIDs: []string{"res-1", "res-2"},
			},
		},
		Grants: []model.Grant{
			{
				Kind:       model.UserSubject,
				SubjectID:  "u1",
				TargetKind: model.TargetGroup,
				ResourceID: "grp-prod",
			},
		},
	}

	snap, err := BuildSnapshot(1, input)
	if err != nil {
		t.Fatalf("BuildSnapshot failed: %v", err)
	}
	if len(snap.Devices) != 1 {
		t.Fatalf("expected 1 device policy, got %d", len(snap.Devices))
	}
	dp := snap.Devices[0]
	if !slices.Equal(dp.Destinations, []netip.Prefix{r1}) {
		t.Fatalf("expected L3 destinations [%s], got %v", r1, dp.Destinations)
	}
	wantPorts := []valueobject.PortDestination{{Prefix: r2, Protocol: "tcp", From: 5432, To: 5432}}
	if !slices.Equal(dp.PortRules, wantPorts) {
		t.Fatalf("expected L4 port rules %v, got %v", wantPorts, dp.PortRules)
	}

	// Removing res-2 from the group must immediately drop res-2 from the compiled policy.
	input.ResourceGroups["grp-prod"] = model.ResourceGroup{
		ID:          "grp-prod",
		Name:        "生产核心",
		ResourceIDs: []string{"res-1"},
	}
	snap2, err := BuildSnapshot(2, input)
	if err != nil {
		t.Fatalf("BuildSnapshot after group edit failed: %v", err)
	}
	if len(snap2.Devices[0].PortRules) != 0 {
		t.Fatalf("expected res-2 port rule to be removed after group shrink, got %v", snap2.Devices[0].PortRules)
	}
}

func TestBuildSnapshot_EmptyResourceGroupAllowed(t *testing.T) {
	input := model.CompileInput{
		Users:   []model.PolicyUser{{ID: "u1", Enabled: true}},
		Devices: []model.PolicyDevice{{ID: "d1", UserID: "u1", TunnelIP: netip.MustParseAddr("10.8.0.2"), Enabled: true}},
		ResourceGroups: map[string]model.ResourceGroup{
			"grp-empty": {ID: "grp-empty", Name: "空组"},
		},
		Grants: []model.Grant{
			{Kind: model.UserSubject, SubjectID: "u1", TargetKind: model.TargetGroup, ResourceID: "grp-empty"},
		},
	}
	snap, err := BuildSnapshot(1, input)
	if err != nil {
		t.Fatalf("empty group should compile cleanly: %v", err)
	}
	if len(snap.Devices) != 1 || len(snap.Devices[0].Destinations) != 0 {
		t.Fatalf("expected 0 destinations for empty group, got %+v", snap.Devices)
	}
}

func TestSimulate_GroupGrantMatchedChain(t *testing.T) {
	now := time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)
	simCtx := model.SimulationContext{
		OpenVPNConfigured: true,
		Users: []model.SimulationUser{
			{ID: "u1", Username: "alice", DisplayName: "Alice", Enabled: true},
		},
		Devices: []model.PolicyDevice{
			{ID: "d1", UserID: "u1", TunnelIP: netip.MustParseAddr("10.8.0.2"), Enabled: true},
		},
		Resources: map[string]valueobject.ResourceAddresses{
			"res-db": {netip.MustParsePrefix("10.20.0.5/32")},
		},
		ResourceNames: map[string]string{
			"res-db": "核心库",
		},
		ResourceGroups: map[string]model.ResourceGroup{
			"grp-core": {
				ID:          "grp-core",
				Name:        "核心生产组",
				ResourceIDs: []string{"res-db"},
			},
		},
		Grants: []model.Grant{
			{Kind: model.UserSubject, SubjectID: "u1", TargetKind: model.TargetGroup, ResourceID: "grp-core"},
		},
	}

	res, err := SimulateAccess(simCtx, model.SimulationRequest{
		UserID:   "u1",
		TargetIP: netip.MustParseAddr("10.20.0.5"),
		Protocol: "tcp",
		Port:     5432,
	}, now, nil)
	if err != nil {
		t.Fatalf("SimulateAccess failed: %v", err)
	}
	if !res.Allowed {
		t.Fatalf("expected allowed=true, got reason=%q", res.Reason)
	}
	if len(res.MatchedGrants) != 1 {
		t.Fatalf("expected 1 matched grant, got %d", len(res.MatchedGrants))
	}
	if res.MatchedGrants[0].GroupID != "grp-core" || res.MatchedGrants[0].GroupName != "核心生产组" {
		t.Fatalf("expected GroupID=grp-core GroupName=核心生产组, got %+v", res.MatchedGrants[0])
	}

	userRes, err := UserResourcesAt(simCtx, simCtx.Users[0], now)
	if err != nil {
		t.Fatalf("UserResourcesAt failed: %v", err)
	}
	if len(userRes) != 1 || userRes[0].ID != "res-db" {
		t.Fatalf("expected UserResourcesAt to expand group to res-db, got %+v", userRes)
	}
}
