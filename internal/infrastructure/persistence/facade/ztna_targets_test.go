package facade

import (
	"net/netip"
	"testing"

	domain "github.com/goairix/openvpn/internal/infrastructure/persistence/statedoc"
)

func TestCompileZTNATargets(t *testing.T) {
	state := domain.State{
		Resources: map[string]domain.ResourceAddresses{
			"res-lan": {netip.MustParsePrefix("192.168.10.0/24")},
		},
		ResourceDomains: map[string][]string{
			"res-lan": {"pve.home.lan"},
		},
		ZTNAApps: []domain.ZTNAApp{
			{ID: "pve", ResourceID: "res-lan", UpstreamURL: "https://192.168.10.3:8006", Enabled: true},
			{ID: "web", ResourceID: "res-lan", UpstreamURL: "http://192.168.10.5", Enabled: true},
			{ID: "off", ResourceID: "res-lan", UpstreamURL: "https://192.168.10.9:8443", Enabled: false},
			{ID: "fqdn", ResourceID: "res-lan", UpstreamURL: "https://pve.home.lan:8006", Enabled: true},
		},
	}
	inputs := DynamicPolicyInputs{
		ResolvedDomains: map[string][]netip.Prefix{
			"pve.home.lan": {netip.MustParsePrefix("192.168.10.3/32")},
		},
	}

	got := compileZTNATargets(state, inputs)
	wantPresent := map[domain.ZTNATargetPolicy]bool{
		{Prefix: netip.MustParsePrefix("192.168.10.3/32"), Port: 8006}: true,
		{Prefix: netip.MustParsePrefix("192.168.10.5/32"), Port: 80}:   true,
		{Prefix: netip.MustParsePrefix("192.168.10.0/24"), Port: 8006}: true,
	}
	found := map[domain.ZTNATargetPolicy]bool{}
	for _, target := range got {
		if target.Prefix == netip.MustParsePrefix("192.168.10.9/32") {
			t.Fatalf("disabled ZTNA app should not produce target: %+v", target)
		}
		found[target] = true
	}
	for want := range wantPresent {
		if !found[want] {
			t.Fatalf("missing expected ZTNA target %+v in %+v", want, got)
		}
	}
}
