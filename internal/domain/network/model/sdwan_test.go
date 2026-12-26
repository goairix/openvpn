package model

import "testing"

func TestSDWANModelsValidation(t *testing.T) {
	mesh := MeshBackboneConfig{Enabled: true}
	if err := mesh.NormalizeAndValidate(); err != nil {
		t.Fatalf("default mesh config failed: %v", err)
	}
	if mesh.CIDRV4 != DefaultMeshCIDRV4 || mesh.ListenPort != DefaultMeshPort || mesh.MTU != DefaultMeshMTU {
		t.Fatalf("unexpected mesh defaults: %+v", mesh)
	}

	// Table and fwmark allocation stays unique in [101..249]
	var existing []ExitProfile
	tbl1, mark1, err := AllocateExitTableAndMark(existing)
	if err != nil || tbl1 != 101 || mark1 != 0x101 {
		t.Fatalf("first alloc = (%d, 0x%x, %v), want (101, 0x101, nil)", tbl1, mark1, err)
	}
	existing = append(existing, ExitProfile{ID: "ep-1", RouteTableID: tbl1, FWMark: mark1})
	tbl2, mark2, err := AllocateExitTableAndMark(existing)
	if err != nil || tbl2 != 102 || mark2 != 0x102 {
		t.Fatalf("second alloc = (%d, 0x%x, %v), want (102, 0x102, nil)", tbl2, mark2, err)
	}

	// PBR rule blocks private CIDRs (zero escape invariant)
	badPriv := EgressRouteRule{
		Name:          "Bad Private",
		Priority:      10,
		MatchType:     PBRMatchCIDR,
		MatchValues:   []string{"10.20.0.0/16"},
		Action:        PBRActionExitProfile,
		ExitProfileID: "ep-1",
	}
	if err := badPriv.NormalizeAndValidate(); err == nil {
		t.Fatal("expected RFC 1918 CIDR in egress PBR rule to be rejected")
	}

	badCGNAT := badPriv
	badCGNAT.MatchValues = []string{"100.64.1.0/24"}
	if err := badCGNAT.NormalizeAndValidate(); err == nil {
		t.Fatal("expected CGNAT CIDR in egress PBR rule to be rejected")
	}

	// Supernets covering private/reserved prefixes must also be rejected.
	for _, supernet := range []string{"8.0.0.0/5", "128.0.0.0/1", "192.0.0.0/8", "f800::/5"} {
		badSuper := badPriv
		badSuper.MatchValues = []string{supernet}
		if err := badSuper.NormalizeAndValidate(); err == nil {
			t.Fatalf("expected private-covering supernet %s to be rejected", supernet)
		}
	}

	// Reserved block FWMark 0x1ff must be rejected.
	badMark := ExitProfile{Name: "BadMark", FWMark: 0x1ff}
	if err := badMark.NormalizeAndValidate(); err == nil {
		t.Fatal("expected FWMark 0x1ff to be rejected")
	}

	goodDomain := EgressRouteRule{
		Name:          "AI SaaS",
		Priority:      10,
		MatchType:     PBRMatchDomainSuffix,
		MatchValues:   []string{"*.OpenAI.com.", "github.com"},
		Action:        PBRActionExitProfile,
		ExitProfileID: "ep-1",
		Enabled:       true,
	}
	if err := goodDomain.NormalizeAndValidate(); err != nil {
		t.Fatalf("valid domain PBR rule rejected: %v", err)
	}
	if len(goodDomain.MatchValues) != 2 || goodDomain.MatchValues[0] != "github.com" || goodDomain.MatchValues[1] != "openai.com" {
		t.Fatalf("unexpected normalized domains: %v", goodDomain.MatchValues)
	}

	sla := SLAPolicy{Enabled: true}
	if err := sla.NormalizeAndValidate(); err != nil {
		t.Fatalf("default SLA policy failed: %v", err)
	}
}
