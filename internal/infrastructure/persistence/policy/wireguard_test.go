package policy

import (
	"net/netip"
	"reflect"
	"testing"

	domain "github.com/goairix/openvpn/internal/infrastructure/persistence/statedoc"
)

func TestWireGuardSharedGrants(t *testing.T) {
	s := State{WireGuard: &domain.WireGuardConfig{Enabled: true}, Users: []User{{ID: "u", Enabled: true, Departments: []string{"child"}, Groups: []string{"g"}}}, DepartmentParents: map[string]string{"child": "parent", "parent": ""}, Resources: map[string]domain.ResourceAddresses{"a": {netip.MustParsePrefix("192.168.10.1/32")}, "b": {netip.MustParsePrefix("192.168.10.2/32")}, "c": {netip.MustParsePrefix("192.168.10.3/32")}}, Grants: []Grant{{Kind: UserSubject, SubjectID: "u", ResourceID: "a"}, {Kind: DepartmentSubject, SubjectID: "parent", ResourceID: "b"}, {Kind: GroupSubject, SubjectID: "g", ResourceID: "c"}}, Devices: []Device{{ID: "ov", UserID: "u", Enabled: true, TunnelIP: netip.MustParseAddr("10.8.0.2")}, {ID: "wg", UserID: "u", Enabled: true, Protocol: domain.ProtocolWireGuard, TunnelIP: netip.MustParseAddr("10.90.0.2"), PublicKey: "test-public"}}}
	snap, err := BuildSnapshot(1, s)
	if err != nil {
		t.Fatal(err)
	}
	if len(snap.Devices) != 2 || len(snap.Devices[0].Destinations) != 3 || !reflect.DeepEqual(snap.Devices[0].Destinations, snap.Devices[1].Destinations) {
		t.Fatal("grant divergence", snap)
	}
	if snap.WireGuard == nil || len(snap.WireGuard.Peers) != 1 || snap.Devices[1].Protocol != domain.ProtocolWireGuard {
		t.Fatal("missing source binding", snap)
	}
	s.WireGuard.Enabled = false
	snap, err = BuildSnapshot(2, s)
	if err != nil || len(snap.Devices) != 1 || len(snap.WireGuard.Peers) != 0 {
		t.Fatal("disabled WG still active", snap, err)
	}
	s.WireGuard.Enabled = true
	s.Users[0].Enabled = false
	snap, err = BuildSnapshot(3, s)
	if err != nil || len(snap.Devices) != 0 || len(snap.WireGuard.Peers) != 0 {
		t.Fatal("disabled user still active", snap, err)
	}
}
