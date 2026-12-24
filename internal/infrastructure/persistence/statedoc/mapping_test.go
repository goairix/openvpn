package statedoc

import (
	"net/netip"
	"testing"
)

func TestMappingPortAndAddressValidation(t *testing.T) {
	p := netip.MustParsePrefix
	c := WireGuardConfig{Enabled: true, Port: 51820, PublicHost: "vpn.example.com", TunnelNetwork: p("10.68.0.0/24"), MTU: 1420}
	for _, port := range []uint16{52000, 52199} {
		node := Site{ID: "a", Name: "A", Protocol: ProtocolWireGuard, Prefixes: []netip.Prefix{p("192.168.10.0/24")}, Mappings: []PrefixMapping{{Real: p("192.168.10.0/24"), Access: p("172.22.102.0/24")}}, MappingPort: port}
		s := State{WireGuard: &c, Sites: map[string]Site{"a": node}}
		if err := s.ValidateVPNs(); err != nil {
			t.Fatal(err)
		}
		for _, tc := range []struct{ real, want string }{{"192.168.10.10/32", "172.22.102.10/32"}, {"192.168.10.128/25", "172.22.102.128/25"}} {
			got, err := node.AccessPrefix(p(tc.real))
			if err != nil || got != p(tc.want) {
				t.Fatalf("%s: %s %v", tc.real, got, err)
			}
		}
		if _, err := node.AccessPrefix(p("192.168.11.0/24")); err == nil {
			t.Fatal("outside node")
		}
		for _, bad := range []uint16{0, 51999, 52200} {
			n := node
			n.MappingPort = bad
			s.Sites["a"] = n
			if s.ValidateVPNs() == nil {
				t.Fatalf("accepted port %d", bad)
			}
		}
		s.Sites["a"] = node
		other := node
		other.ID = "b"
		other.Mappings = []PrefixMapping{{Real: p("192.168.10.0/24"), Access: p("172.22.103.0/24")}}
		s.Sites["b"] = other
		if s.ValidateVPNs() == nil {
			t.Fatal("duplicate port")
		}
		other.MappingPort = 52001
		s.Sites["b"] = other
		if err := s.ValidateVPNs(); err != nil {
			t.Fatal("overlapping real networks", err)
		}
		other.Deleted = true
		s.Sites["b"] = other
		node.MappingPort = 52001
		s.Sites["a"] = node
		if s.ValidateVPNs() == nil {
			t.Fatal("reused pending deleted port")
		}
	}
}

func TestMappingRejectsPublicEndpoints(t *testing.T) {
	p := netip.MustParsePrefix
	node := Site{ID: "a", Name: "A", Protocol: ProtocolWireGuard, Prefixes: []netip.Prefix{p("192.168.10.0/24")}, Mappings: []PrefixMapping{{Real: p("192.168.10.0/24"), Access: p("203.0.113.0/24")}}, MappingPort: 52000}
	s := State{WireGuard: &WireGuardConfig{Enabled: true, PublicHost: "203.0.113.9", Port: 51820, TunnelNetwork: p("10.68.0.0/24"), MTU: 1420}, Sites: map[string]Site{"a": node}}
	if s.ValidateVPNs() == nil {
		t.Fatal("mapping hides WireGuard public endpoint")
	}
	s.WireGuard.PublicHost = "vpn.example.com"
	s.Instance = &Config{PublicHost: "203.0.113.8", Port: 1194, TunnelNetwork: p("10.8.0.0/24")}
	if s.ValidateVPNs() == nil {
		t.Fatal("mapping hides OpenVPN public endpoint")
	}
}
