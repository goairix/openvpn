package service

import (
	"context"
	"net/netip"
	"testing"

	netmodel "github.com/goairix/openvpn/internal/domain/network/model"
	netrepo "github.com/goairix/openvpn/internal/domain/network/repository"
)

type stubSDWANConfigRepo struct {
	netrepo.NetworkConfigRepository
	exits []netmodel.ExitProfile
	rules []netmodel.EgressRouteRule
}

func (r *stubSDWANConfigRepo) ListExitProfiles(_ context.Context) ([]netmodel.ExitProfile, error) {
	return r.exits, nil
}
func (r *stubSDWANConfigRepo) ListEgressRules(_ context.Context) ([]netmodel.EgressRouteRule, error) {
	return r.rules, nil
}
func (r *stubSDWANConfigRepo) UserMatchesSubjects(_ context.Context, userID string, users, departments, groups []string) (bool, error) {
	for _, u := range users {
		if u == userID {
			return true, nil
		}
	}
	return false, nil
}

func TestSDWANSimulateEgressPrivateBypassAndMatching(t *testing.T) {
	repo := &stubSDWANConfigRepo{
		exits: []netmodel.ExitProfile{
			{ID: "exit-sg", Name: "Singapore Exit", GatewayID: "sg-edge-02", RouteTableID: 103, FWMark: 0x103, Enabled: true},
			{ID: "exit-us", Name: "US Exit", GatewayID: "us-west-01", RouteTableID: 104, FWMark: 0x104, Enabled: true},
		},
		rules: []netmodel.EgressRouteRule{
			{ID: "pbr-1", Priority: 10, Name: "OpenAI SG", MatchType: netmodel.PBRMatchDomainSuffix, MatchValues: []string{"openai.com"}, Action: netmodel.PBRActionExitProfile, ExitProfileID: "exit-sg", Enabled: true},
			{ID: "pbr-2", Priority: 20, Name: "US GeoIP", MatchType: netmodel.PBRMatchGeoIPCountry, MatchValues: []string{"US"}, Action: netmodel.PBRActionExitProfile, ExitProfileID: "exit-us", Enabled: true},
			{ID: "pbr-3", Priority: 30, Name: "CN Direct", MatchType: netmodel.PBRMatchGeoIPCountry, MatchValues: []string{"CN"}, Action: netmodel.PBRActionDirect, Enabled: true},
		},
	}
	geoLookup := func(ip netip.Addr) string {
		if ip.String() == "8.8.8.8" {
			return "US"
		}
		if ip.String() == "114.114.114.114" {
			return "CN"
		}
		return ""
	}
	svc := NewSDWANService(repo, nil, nil, nil, nil, nil, nil, geoLookup)

	// 1. Private RFC 1918 IP MUST bypass PBR completely.
	priv, err := svc.SimulateEgress(context.Background(), "alice", "10.20.0.5")
	if err != nil || !priv.PrivateBypassed || priv.ExitProfile != nil {
		t.Fatalf("expected private bypass for 10.20.0.5, got %+v err=%v", priv, err)
	}

	// 2. Domain suffix matches exit-sg.
	dom, err := svc.SimulateEgress(context.Background(), "alice", "api.openai.com")
	if err != nil || dom.PrivateBypassed || dom.ExitProfile == nil || dom.ExitProfile.ID != "exit-sg" {
		t.Fatalf("expected exit-sg for api.openai.com, got %+v err=%v", dom, err)
	}

	// 3. GeoIP US matches exit-us.
	us, err := svc.SimulateEgress(context.Background(), "alice", "8.8.8.8")
	if err != nil || us.Country != "US" || us.ExitProfile == nil || us.ExitProfile.ID != "exit-us" {
		t.Fatalf("expected exit-us for 8.8.8.8, got %+v err=%v", us, err)
	}

	// 4. GeoIP CN matches direct.
	cn, err := svc.SimulateEgress(context.Background(), "alice", "114.114.114.114")
	if err != nil || cn.Action != netmodel.PBRActionDirect {
		t.Fatalf("expected direct for 114.114.114.114, got %+v err=%v", cn, err)
	}

	// 5. User-scoped rule must NOT match anonymous (userID=="") or other users.
	repo.rules = append([]netmodel.EgressRouteRule{{
		ID: "pbr-alice-only", Priority: 5, Name: "Alice Only",
		Users: []string{"alice"}, MatchType: netmodel.PBRMatchDomainSuffix,
		MatchValues: []string{"scoped.example.com"}, Action: netmodel.PBRActionExitProfile,
		ExitProfileID: "exit-sg", Enabled: true,
	}}, repo.rules...)
	anon, err := svc.SimulateEgress(context.Background(), "", "api.scoped.example.com")
	if err != nil || anon.ExitProfile != nil {
		t.Fatalf("anonymous query must not match user-scoped rule, got %+v err=%v", anon, err)
	}
	bob, err := svc.SimulateEgress(context.Background(), "bob", "api.scoped.example.com")
	if err != nil || bob.ExitProfile != nil {
		t.Fatalf("bob must not match alice-only rule, got %+v err=%v", bob, err)
	}
	alice, err := svc.SimulateEgress(context.Background(), "alice", "api.scoped.example.com")
	if err != nil || alice.ExitProfile == nil || alice.ExitProfile.ID != "exit-sg" {
		t.Fatalf("alice expected exit-sg, got %+v err=%v", alice, err)
	}
}
