package statedoc

import (
	"encoding/base64"
	"encoding/json"
	"net/netip"
	"testing"
)

func TestWireGuardStateCompatibility(t *testing.T) {
	var s State
	if err := json.Unmarshal([]byte(`{"Devices":[{"ID":"legacy","UserID":"u"}],"Sites":{"home":{"ID":"home"}}}`), &s); err != nil {
		t.Fatal(err)
	}
	if s.Devices[0].Protocol.Effective() != ProtocolOpenVPN || s.Sites["home"].Protocol.Effective() != ProtocolOpenVPN {
		t.Fatal("legacy identity changed")
	}
	if (User{Admin: true, Enabled: true, Modules: []Module{ModuleVPN}}).Can(ModuleWireGuard) {
		t.Fatal("implicit grant")
	}
}

func TestWireGuardValidation(t *testing.T) {
	config := WireGuardConfig{Enabled: true, Port: 51820, PublicHost: "vpn.example.com", TunnelNetwork: netip.MustParsePrefix("10.90.0.0/24"), MTU: 1420}
	base := func() State {
		return State{WireGuard: &config, Instance: &Config{TunnelNetwork: netip.MustParsePrefix("10.8.0.0/24")}}
	}
	if err := base().ValidateVPNs(); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name   string
		mutate func(*State)
	}{
		{"pool overlap", func(s *State) { c := *s.WireGuard; c.TunnelNetwork = s.Instance.TunnelNetwork; s.WireGuard = &c }},
		{"site overlap", func(s *State) {
			s.Sites = map[string]Site{"home": {ID: "home", Prefixes: []netip.Prefix{config.TunnelNetwork}}}
		}},
		{"unknown protocol", func(s *State) { s.Devices = []Device{{ID: "bad", Protocol: "bogus"}} }},
		{"endpoint injection", func(s *State) { c := *s.WireGuard; c.PublicHost = "vpn.example.com\nPostUp=evil"; s.WireGuard = &c }},
		{"zero port", func(s *State) { c := *s.WireGuard; c.Port = 0; s.WireGuard = &c }},
		{"invalid mtu", func(s *State) { c := *s.WireGuard; c.MTU = 9000; s.WireGuard = &c }},
		{"invalid key", func(s *State) {
			s.Devices = []Device{{ID: "bad", Protocol: ProtocolWireGuard, Enabled: true, TunnelIP: netip.MustParseAddr("10.90.0.2"), PublicKey: "bad"}}
		}},
		{"duplicate key", func(s *State) {
			key := base64.StdEncoding.EncodeToString([]byte("12345678901234567890123456789012"))
			s.Devices = []Device{{ID: "a", Protocol: ProtocolWireGuard, Enabled: true, TunnelIP: netip.MustParseAddr("10.90.0.2"), PublicKey: key}, {ID: "b", Protocol: ProtocolWireGuard, Enabled: true, TunnelIP: netip.MustParseAddr("10.90.0.3"), PublicKey: key}}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := base()
			tc.mutate(&s)
			if err := s.ValidateVPNs(); err == nil {
				t.Fatal("unsafe state accepted")
			}
		})
	}
}

func TestWireGuardCancelPendingIdentity(t *testing.T) {
	s := State{WireGuard: &WireGuardConfig{Enabled: true, Port: 51820, PublicHost: "vpn.example.com", TunnelNetwork: netip.MustParsePrefix("10.90.0.0/24"), MTU: 1420}, Devices: []Device{{ID: "dev-pending", Protocol: ProtocolWireGuard, TunnelIP: netip.MustParseAddr("10.90.0.2"), Enabled: false, Pending: false}}}
	if err := s.ValidateVPNs(); err != nil {
		t.Fatal("cannot cancel unissued identity", err)
	}
	s.Devices[0].Enabled = true
	if err := s.ValidateVPNs(); err == nil {
		t.Fatal("activated identity without public key")
	}
}
