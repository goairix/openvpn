package policy

import (
	"net/netip"
	"testing"

	domain "github.com/goairix/openvpn/internal/infrastructure/persistence/statedoc"
)

func TestMappedResourcesRemainDistinct(t *testing.T) {
	p := netip.MustParsePrefix
	s := domain.State{Users: []domain.User{{ID: "u", Enabled: true}}, Resources: map[string]domain.ResourceAddresses{"a": {p("192.168.10.10/32")}, "b": {p("192.168.10.10/32")}}, ResourceSites: map[string]string{"a": "a", "b": "b"}, Grants: []domain.Grant{{Kind: domain.UserSubject, SubjectID: "u", ResourceID: "a"}, {Kind: domain.UserSubject, SubjectID: "u", ResourceID: "b"}}, Sites: map[string]domain.Site{}}
	for id, alias := range map[string]string{"a": "172.22.102.0/24", "b": "172.22.103.0/24"} {
		s.Sites[id] = domain.Site{ID: id, Enabled: true, Prefixes: []netip.Prefix{p("192.168.10.0/24")}, Mappings: []domain.PrefixMapping{{Real: p("192.168.10.0/24"), Access: p(alias)}}}
	}
	got, err := UserDestinations(s, s.Users[0])
	if err != nil || len(got) != 2 || got[0] != p("172.22.102.10/32") || got[1] != p("172.22.103.10/32") {
		t.Fatalf("mapped destinations: %v %v", got, err)
	}
}
