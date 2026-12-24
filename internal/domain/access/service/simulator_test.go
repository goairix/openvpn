package service

import (
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/goairix/openvpn/internal/domain/access/model"
	"github.com/goairix/openvpn/internal/domain/shared/valueobject"
)

func TestSimulatorAllowsAndExplainsDenials(t *testing.T) {
	now := time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)
	expired := now.Add(-time.Hour)

	simCtx := model.SimulationContext{
		Users: []model.SimulationUser{
			{ID: "u1", Username: "alice", DisplayName: "Alice", Enabled: true},
			{ID: "u2", Username: "bob", DisplayName: "Bob", Enabled: false},
		},
		Resources: map[string]valueobject.ResourceAddresses{
			"r-pg":  {netip.MustParsePrefix("10.20.0.10/32")},
			"r-exp": {netip.MustParsePrefix("10.20.0.20/32")},
		},
		ResourceNames: map[string]string{"r-pg": "PG", "r-exp": "Expired"},
		ResourcePorts: map[string][]valueobject.PortRule{
			"r-pg": {{Protocol: "tcp", From: 5432, To: 5432}},
		},
		Grants: []model.Grant{
			{Kind: model.UserSubject, SubjectID: "u1", ResourceID: "r-pg"},
			{Kind: model.UserSubject, SubjectID: "u1", ResourceID: "r-exp", ExpiresAt: &expired},
		},
	}

	// 1. Allowed L4 port match.
	res, err := SimulateAccess(simCtx, model.SimulationRequest{
		UserID:   "u1",
		TargetIP: netip.MustParseAddr("10.20.0.10"),
		Protocol: "tcp",
		Port:     5432,
	}, now, nil)
	if err != nil || !res.Allowed {
		t.Fatalf("expected allowed tcp:5432, got allowed=%v err=%v reason=%q", res.Allowed, err, res.Reason)
	}

	// 2. Denied wrong L4 port.
	res, err = SimulateAccess(simCtx, model.SimulationRequest{
		UserID:   "u1",
		TargetIP: netip.MustParseAddr("10.20.0.10"),
		Protocol: "tcp",
		Port:     22,
	}, now, nil)
	if err != nil || res.Allowed || !strings.Contains(res.Reason, "tcp:22") {
		t.Fatalf("expected denied tcp:22 with explanation, got %+v err=%v", res, err)
	}

	// 3. Denied expired grant.
	res, err = SimulateAccess(simCtx, model.SimulationRequest{
		UserID:   "u1",
		TargetIP: netip.MustParseAddr("10.20.0.20"),
	}, now, nil)
	if err != nil || res.Allowed {
		t.Fatalf("expected expired resource to be denied, got %+v err=%v", res, err)
	}

	// 4. Disabled user blocked.
	res, err = SimulateAccess(simCtx, model.SimulationRequest{
		UserID:   "u2",
		TargetIP: netip.MustParseAddr("10.20.0.10"),
	}, now, nil)
	if err != nil || res.Allowed || !res.AccountBlocked {
		t.Fatalf("expected disabled user AccountBlocked=true, got %+v err=%v", res, err)
	}
}
