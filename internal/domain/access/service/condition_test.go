package service

import (
	"net/netip"
	"slices"
	"testing"
	"time"

	"github.com/goairix/openvpn/internal/domain/access/model"
	"github.com/goairix/openvpn/internal/domain/shared/valueobject"
)

func TestEvaluateCondition_TimeWindowsAndOvernightWrap(t *testing.T) {
	shanghai, err := time.LoadLocation("Asia/Shanghai")
	if err != nil {
		t.Fatalf("load Asia/Shanghai: %v", err)
	}

	workHours := &model.AccessCondition{
		TimeWindows: []model.TimeWindow{
			{Timezone: "Asia/Shanghai", Weekdays: []int{1, 2, 3, 4, 5}, StartMinute: 9 * 60, EndMinute: 18 * 60},
		},
	}
	// 2026-12-21 is Monday.
	mon0859 := time.Date(2026, 12, 21, 8, 59, 0, 0, shanghai)
	mon0900 := time.Date(2026, 12, 21, 9, 0, 0, 0, shanghai)
	mon1800 := time.Date(2026, 12, 21, 18, 0, 0, 0, shanghai)
	sun1200 := time.Date(2026, 12, 20, 12, 0, 0, 0, shanghai)

	if ok, _ := EvaluateCondition(workHours, mon0859, netip.Addr{}, nil); ok {
		t.Fatalf("expected 08:59 rejected")
	}
	if ok, reason := EvaluateCondition(workHours, mon0900, netip.Addr{}, nil); !ok {
		t.Fatalf("expected 09:00 allowed, got %q", reason)
	}
	if ok, _ := EvaluateCondition(workHours, mon1800, netip.Addr{}, nil); ok {
		t.Fatalf("expected 18:00 rejected")
	}
	if ok, _ := EvaluateCondition(workHours, sun1200, netip.Addr{}, nil); ok {
		t.Fatalf("expected Sunday rejected")
	}

	// Overnight window: Monday 22:00 -> Tuesday 02:00.
	overnight := &model.AccessCondition{
		TimeWindows: []model.TimeWindow{
			{Timezone: "Asia/Shanghai", Weekdays: []int{1}, StartMinute: 22 * 60, EndMinute: 2 * 60},
		},
	}
	mon2230 := time.Date(2026, 12, 21, 22, 30, 0, 0, shanghai)
	tue0130 := time.Date(2026, 12, 22, 1, 30, 0, 0, shanghai)
	tue0200 := time.Date(2026, 12, 22, 2, 0, 0, 0, shanghai)
	tue2230 := time.Date(2026, 12, 22, 22, 30, 0, 0, shanghai)

	if ok, reason := EvaluateCondition(overnight, mon2230, netip.Addr{}, nil); !ok {
		t.Fatalf("expected Mon 22:30 allowed, got %q", reason)
	}
	if ok, reason := EvaluateCondition(overnight, tue0130, netip.Addr{}, nil); !ok {
		t.Fatalf("expected Tue 01:30 allowed (belongs to Mon overnight window), got %q", reason)
	}
	if ok, _ := EvaluateCondition(overnight, tue0200, netip.Addr{}, nil); ok {
		t.Fatalf("expected Tue 02:00 rejected")
	}
	if ok, _ := EvaluateCondition(overnight, tue2230, netip.Addr{}, nil); ok {
		t.Fatalf("expected Tue 22:30 rejected (Tuesday not in weekdays)")
	}
}

func TestGeoIPMatcher_LongestPrefixAndCSV(t *testing.T) {
	csv := `
# comment line
cidr,country_code
1.0.0.0/8,US
1.2.0.0/16,SG
1.2.3.0/24,CN
`
	ranges, err := ParseGeoIPCSV(csv)
	if err != nil {
		t.Fatalf("ParseGeoIPCSV: %v", err)
	}
	matcher := NewGeoIPMatcher(ranges)
	if got := matcher.Lookup(netip.MustParseAddr("1.2.3.45")); got != "CN" {
		t.Fatalf("expected CN for /24 LPM, got %q", got)
	}
	if got := matcher.Lookup(netip.MustParseAddr("1.2.9.9")); got != "SG" {
		t.Fatalf("expected SG for /16 LPM, got %q", got)
	}
	if got := matcher.Lookup(netip.MustParseAddr("1.9.9.9")); got != "US" {
		t.Fatalf("expected US for /8 LPM, got %q", got)
	}
	if got := matcher.Lookup(netip.MustParseAddr("8.8.8.8")); got != "" {
		t.Fatalf("expected empty for unknown IP, got %q", got)
	}
}

func TestBuildSnapshot_ConditionalPerDeviceEndpoints(t *testing.T) {
	now := time.Date(2026, 12, 21, 10, 0, 0, 0, time.UTC)
	matcher := NewGeoIPMatcher([]model.GeoIPRange{
		{Prefix: netip.MustParsePrefix("203.0.113.0/24"), Country: "CN"},
		{Prefix: netip.MustParsePrefix("198.51.100.0/24"), Country: "US"},
	})
	prod := netip.MustParsePrefix("10.50.0.10/32")
	common := netip.MustParsePrefix("10.50.0.20/32")

	input := model.CompileInput{
		Now: now,
		Users: []model.PolicyUser{
			{ID: "u1", Enabled: true},
		},
		Devices: []model.PolicyDevice{
			{ID: "dev-cn", UserID: "u1", Protocol: valueobject.ProtocolWireGuard, TunnelIP: netip.MustParseAddr("10.9.0.2"), Enabled: true},
			{ID: "dev-us", UserID: "u1", Protocol: valueobject.ProtocolWireGuard, TunnelIP: netip.MustParseAddr("10.9.0.3"), Enabled: true},
			{ID: "dev-unknown", UserID: "u1", Protocol: valueobject.ProtocolWireGuard, TunnelIP: netip.MustParseAddr("10.9.0.4"), Enabled: true},
		},
		WireGuard: &model.WireGuardSettings{Enabled: true, Port: 51820, TunnelNetwork: netip.MustParsePrefix("10.9.0.0/24")},
		Resources: map[string]valueobject.ResourceAddresses{
			"res-prod":   {prod},
			"res-common": {common},
		},
		Grants: []model.Grant{
			{
				Kind:       model.UserSubject,
				SubjectID:  "u1",
				ResourceID: "res-prod",
				Condition: &model.AccessCondition{
					AllowedCountries: []string{"CN"},
				},
			},
			{
				Kind:       model.UserSubject,
				SubjectID:  "u1",
				ResourceID: "res-common",
			},
		},
		DeviceEndpoints: map[string]netip.Addr{
			"dev-cn": netip.MustParseAddr("203.0.113.10"),
			"dev-us": netip.MustParseAddr("198.51.100.20"),
		},
		CountryLookup: matcher.Lookup,
	}

	snap, err := BuildSnapshot(1, input)
	if err != nil {
		t.Fatalf("BuildSnapshot: %v", err)
	}
	byIP := map[string][]netip.Prefix{}
	for _, dp := range snap.Devices {
		byIP[dp.TunnelIP.String()] = dp.Destinations
	}
	if !slices.Equal(byIP["10.9.0.2"], []netip.Prefix{prod, common}) {
		t.Fatalf("CN device must get prod+common, got %v", byIP["10.9.0.2"])
	}
	if !slices.Equal(byIP["10.9.0.3"], []netip.Prefix{common}) {
		t.Fatalf("US device must get only common, got %v", byIP["10.9.0.3"])
	}
	if !slices.Equal(byIP["10.9.0.4"], []netip.Prefix{common}) {
		t.Fatalf("unknown-endpoint device must fail-closed on prod and keep common, got %v", byIP["10.9.0.4"])
	}
}

func TestSimulate_ConditionalAccessAtAndSourceIP(t *testing.T) {
	matcher := NewGeoIPMatcher([]model.GeoIPRange{
		{Prefix: netip.MustParsePrefix("203.0.113.0/24"), Country: "CN"},
		{Prefix: netip.MustParsePrefix("198.51.100.0/24"), Country: "SG"},
	})
	simCtx := model.SimulationContext{
		OpenVPNConfigured: true,
		Users:             []model.SimulationUser{{ID: "u1", Username: "alice", Enabled: true}},
		Resources:         map[string]valueobject.ResourceAddresses{"r1": {netip.MustParsePrefix("10.10.0.1/32")}},
		ResourceNames:     map[string]string{"r1": "Prod"},
		CountryLookup:     matcher.Lookup,
		Grants: []model.Grant{
			{
				Kind:       model.UserSubject,
				SubjectID:  "u1",
				ResourceID: "r1",
				Condition: &model.AccessCondition{
					AllowedCountries: []string{"CN"},
				},
			},
		},
	}

	at := time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)
	denied, err := SimulateAccess(simCtx, model.SimulationRequest{
		UserID:   "u1",
		TargetIP: netip.MustParseAddr("10.10.0.1"),
		At:       &at,
		SourceIP: netip.MustParseAddr("198.51.100.8"),
	}, at, nil)
	if err != nil {
		t.Fatalf("SimulateAccess denied: %v", err)
	}
	if denied.Allowed || len(denied.MatchedGrants) != 1 || denied.MatchedGrants[0].ConditionMatched {
		t.Fatalf("expected denied with ConditionMatched=false, got %+v", denied)
	}

	allowed, err := SimulateAccess(simCtx, model.SimulationRequest{
		UserID:   "u1",
		TargetIP: netip.MustParseAddr("10.10.0.1"),
		At:       &at,
		SourceIP: netip.MustParseAddr("203.0.113.8"),
	}, at, nil)
	if err != nil {
		t.Fatalf("SimulateAccess allowed: %v", err)
	}
	if !allowed.Allowed || !allowed.MatchedGrants[0].ConditionMatched {
		t.Fatalf("expected allowed with ConditionMatched=true, got %+v", allowed)
	}
}
