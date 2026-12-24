package service

import (
	"errors"
	"net/netip"
	"testing"
	"time"

	accesserr "github.com/goairix/openvpn/internal/domain/access/errors"
	"github.com/goairix/openvpn/internal/domain/access/model"
	"github.com/goairix/openvpn/internal/domain/shared/valueobject"
)

func TestCompilerRejectsDepartmentCycleAndUnknownResource(t *testing.T) {
	base := model.CompileInput{
		Now: time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC),
		DepartmentParents: map[string]string{
			"d1": "d2",
			"d2": "d1",
		},
		Resources: map[string]valueobject.ResourceAddresses{
			"r1": {netip.MustParsePrefix("10.10.0.0/24")},
		},
		Grants: []model.Grant{
			{Kind: model.DepartmentSubject, SubjectID: "d1", ResourceID: "r1"},
		},
	}
	if _, err := BuildSnapshot(1, base); !errors.Is(err, accesserr.ErrDepartmentCycle) {
		t.Fatalf("expected ErrDepartmentCycle, got %v", err)
	}

	missingRes := model.CompileInput{
		Now:               base.Now,
		DepartmentParents: map[string]string{},
		Resources:         map[string]valueobject.ResourceAddresses{},
		Grants:            []model.Grant{{Kind: model.UserSubject, SubjectID: "u1", ResourceID: "missing"}},
	}
	if _, err := BuildSnapshot(1, missingRes); !errors.Is(err, accesserr.ErrInvalidResource) {
		t.Fatalf("expected ErrInvalidResource, got %v", err)
	}
}

func TestCompilerUnionAndExpiredGrantExclusion(t *testing.T) {
	now := time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)
	past := now.Add(-time.Minute)
	future := now.Add(time.Hour)

	snap, err := BuildSnapshot(3, model.CompileInput{
		Now: now,
		DepartmentParents: map[string]string{
			"root": "",
			"eng":  "root",
		},
		Users: []model.PolicyUser{
			{ID: "u1", Enabled: true, Departments: []string{"eng"}, Groups: []string{"ops"}},
		},
		Devices: []model.PolicyDevice{
			{ID: "dev-1", UserID: "u1", Protocol: valueobject.ProtocolOpenVPN, TunnelIP: netip.MustParseAddr("10.8.0.2"), Enabled: true},
		},
		Resources: map[string]valueobject.ResourceAddresses{
			"r-user": {netip.MustParsePrefix("10.1.0.0/24")},
			"r-dept": {netip.MustParsePrefix("10.2.0.0/24")},
			"r-grp":  {netip.MustParsePrefix("10.3.0.0/24")},
			"r-exp":  {netip.MustParsePrefix("10.4.0.0/24")},
		},
		Grants: []model.Grant{
			{Kind: model.UserSubject, SubjectID: "u1", ResourceID: "r-user", ExpiresAt: &future},
			{Kind: model.DepartmentSubject, SubjectID: "root", ResourceID: "r-dept"},
			{Kind: model.GroupSubject, SubjectID: "ops", ResourceID: "r-grp"},
			{Kind: model.UserSubject, SubjectID: "u1", ResourceID: "r-exp", ExpiresAt: &past},
		},
	})
	if err != nil {
		t.Fatalf("build snapshot: %v", err)
	}
	if snap.Version != 3 || len(snap.Devices) != 1 {
		t.Fatalf("unexpected snapshot: %+v", snap)
	}
	got := snap.Devices[0].Destinations
	if len(got) != 3 {
		t.Fatalf("expected 3 non-expired destinations, got %v", got)
	}
	for _, p := range got {
		if p == netip.MustParsePrefix("10.4.0.0/24") {
			t.Fatal("expired grant leaked into policy snapshot")
		}
	}
}

func TestCompilerMappedSitePrefixTranslationAndPorts(t *testing.T) {
	now := time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)
	snap, err := BuildSnapshot(2, model.CompileInput{
		Now: now,
		WireGuard: &model.WireGuardSettings{
			Enabled:       true,
			Port:          51820,
			PublicHost:    "vpn.example.com",
			TunnelNetwork: netip.MustParsePrefix("10.200.0.0/24"),
			MTU:           1420,
		},
		Sites: map[string]model.SiteView{
			"site-a": {
				ID:          "site-a",
				Name:        "Site A",
				Protocol:    valueobject.ProtocolWireGuard,
				AccessMode:  model.SiteAccessLAN,
				Prefixes:    []netip.Prefix{netip.MustParsePrefix("192.168.1.0/24")},
				Mappings:    []valueobject.PrefixMapping{{Real: netip.MustParsePrefix("192.168.1.0/24"), Access: netip.MustParsePrefix("10.240.1.0/24")}},
				MappingPort: 52001,
				Enabled:     true,
			},
		},
		ResourceSites: map[string]string{"r-db": "site-a"},
		Resources: map[string]valueobject.ResourceAddresses{
			"r-db": {netip.MustParsePrefix("192.168.1.10/32")},
		},
		ResourcePorts: map[string][]valueobject.PortRule{
			"r-db": {{Protocol: "tcp", From: 5432, To: 5432}},
		},
		Users: []model.PolicyUser{{ID: "u1", Enabled: true}},
		Devices: []model.PolicyDevice{
			{ID: "wg-site", SiteID: "site-a", Protocol: valueobject.ProtocolWireGuard, PublicKey: "k1", TunnelIP: netip.MustParseAddr("10.200.0.2"), Enabled: true},
			{ID: "wg-u1", UserID: "u1", Protocol: valueobject.ProtocolWireGuard, PublicKey: "k2", TunnelIP: netip.MustParseAddr("10.200.0.3"), Enabled: true},
		},
		Grants: []model.Grant{{Kind: model.UserSubject, SubjectID: "u1", ResourceID: "r-db"}},
	})
	if err != nil {
		t.Fatalf("build mapped snapshot: %v", err)
	}
	if len(snap.Devices) != 1 || len(snap.Devices[0].PortRules) != 1 {
		t.Fatalf("expected 1 device with 1 port rule, got %+v", snap.Devices)
	}
	pr := snap.Devices[0].PortRules[0]
	if pr.Prefix != netip.MustParsePrefix("10.240.1.10/32") || pr.Protocol != "tcp" || pr.From != 5432 {
		t.Fatalf("unexpected translated port rule: %+v", pr)
	}
}
