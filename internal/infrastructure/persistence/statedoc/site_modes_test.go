package statedoc

import (
	"encoding/json"
	"net/netip"
	"testing"
)

func TestSiteAccessModes(t *testing.T) {
	for _, tc := range []struct {
		mode, protocol, prefixes string
		valid                    bool
	}{
		{"tunnel", "wireguard", "[]", true},
		{"tunnel", "openvpn", "[]", false},
		{"tunnel", "wireguard", `["192.0.2.0/24"]`, false},
		{"typo", "wireguard", `["192.0.2.0/24"]`, false},
		{"", "wireguard", `["192.0.2.0/24"]`, true},
	} {
		t.Run(tc.mode+tc.protocol+tc.prefixes, func(t *testing.T) {
			var node Site
			if err := json.Unmarshal([]byte(`{"ID":"node","Protocol":"`+tc.protocol+`","AccessMode":"`+tc.mode+`","TunnelAddress":"10.68.0.2","Prefixes":`+tc.prefixes+`}`), &node); err != nil {
				t.Fatal(err)
			}
			st := State{WireGuard: &WireGuardConfig{TunnelNetwork: netip.MustParsePrefix("10.68.0.0/24"), PublicHost: "vpn.example.com", Port: 51820, MTU: 1420}, Sites: map[string]Site{"node": node}}
			if err := st.ValidateVPNs(); (err == nil) != tc.valid {
				t.Fatalf("valid=%v error=%v", tc.valid, err)
			}
		})
	}
}
