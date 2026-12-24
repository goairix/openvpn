package policy

import (
	"net/netip"
	"testing"

	domain "github.com/goairix/openvpn/internal/infrastructure/persistence/statedoc"
)

func TestParsePortRules(t *testing.T) {
	rules, err := ParsePortRules([]string{"tcp:5432", "tcp:80,443", "udp:53", "8000-8080/tcp", "TCP:5432"})
	if err != nil {
		t.Fatalf("ParsePortRules: %v", err)
	}
	if len(rules) != 5 {
		t.Fatalf("expected 5 deduplicated rules, got %+v", rules)
	}
	for _, bad := range [][]string{
		{"icmp:8"},
		{"tcp:0"},
		{"tcp:70000"},
		{"tcp:9000-8000"},
		{"5432"},
		{"tcp:"},
		{"tcp:,"},
		{"/tcp"},
		{"tcp:80,,443"},
		{"tcp:80,"},
	} {
		if _, err := ParsePortRules(bad); err == nil {
			t.Fatalf("expected error for invalid port rule %v", bad)
		}
	}
}

func TestBuildSnapshotL4AndL3Union(t *testing.T) {
	p13 := netip.MustParsePrefix("10.0.0.13/32")
	p14 := netip.MustParsePrefix("10.0.0.14/32")
	state := State{
		Users: []User{{ID: "local:alice", Enabled: true}},
		Devices: []Device{
			{ID: "dev-1", UserID: "local:alice", TunnelIP: netip.MustParseAddr("10.9.0.2"), Enabled: true},
			{ID: "dev-wg", Protocol: domain.ProtocolWireGuard, PublicKey: "k1", UserID: "local:alice", TunnelIP: netip.MustParseAddr("10.68.0.2"), Enabled: true},
		},
		WireGuard: &domain.WireGuardConfig{Enabled: true, Port: 51820, PublicHost: "vpn.example.com", TunnelNetwork: netip.MustParsePrefix("10.68.0.0/24"), MTU: 1420},
		Resources: map[string]domain.ResourceAddresses{
			"pg":  {p13},
			"web": {p13},
			"all": {p14},
		},
		ResourcePorts: map[string][]domain.PortRule{
			"pg":  {{Protocol: "tcp", From: 5432, To: 5432}},
			"web": {{Protocol: "tcp", From: 443, To: 443}},
		},
		Grants: []Grant{
			{Kind: UserSubject, SubjectID: "local:alice", ResourceID: "pg"},
			{Kind: UserSubject, SubjectID: "local:alice", ResourceID: "web"},
			{Kind: UserSubject, SubjectID: "local:alice", ResourceID: "all"},
		},
	}

	snap, err := BuildSnapshot(1, state)
	if err != nil {
		t.Fatal(err)
	}
	if len(snap.Devices) != 2 {
		t.Fatalf("expected 2 devices, got %d", len(snap.Devices))
	}
	ovpn := snap.Devices[0]
	if len(ovpn.Destinations) != 1 || ovpn.Destinations[0] != p14 {
		t.Fatalf("expected only L3 destination %s, got %+v", p14, ovpn.Destinations)
	}
	if len(ovpn.PortRules) != 2 || ovpn.PortRules[0].From != 443 || ovpn.PortRules[1].From != 5432 {
		t.Fatalf("expected L4 rules 443 and 5432, got %+v", ovpn.PortRules)
	}
	// WireGuard peer AllowedIPs must include both L3 (p14) and L4 (p13) prefixes for routing.
	if len(snap.WireGuard.Peers) != 1 || len(snap.WireGuard.Peers[0].Destinations) != 2 {
		t.Fatalf("expected WireGuard peer to route both L3 and L4 prefixes: %+v", snap.WireGuard.Peers)
	}

	// If alice also gets an L3 grant covering p13, redundant L4 rules for p13 are dropped.
	state.Resources["full13"] = domain.ResourceAddresses{p13}
	state.Grants = append(state.Grants, Grant{Kind: UserSubject, SubjectID: "local:alice", ResourceID: "full13"})
	snap2, err := BuildSnapshot(2, state)
	if err != nil {
		t.Fatal(err)
	}
	if len(snap2.Devices[0].PortRules) != 0 || len(snap2.Devices[0].Destinations) != 2 {
		t.Fatalf("L3 grant should supersede L4 rules on same IP: dest=%+v ports=%+v", snap2.Devices[0].Destinations, snap2.Devices[0].PortRules)
	}
}
