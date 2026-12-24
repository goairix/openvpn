package policy

import (
	"net/netip"
	"testing"

	domain "github.com/goairix/openvpn/internal/infrastructure/persistence/statedoc"
)

func TestNodeResourcePresentation(t *testing.T) {
	u := domain.User{ID: "u", Enabled: true}
	st := domain.State{Resources: map[string]domain.ResourceAddresses{"r": {netip.MustParsePrefix("10.90.0.2/32")}}, ResourceSites: map[string]string{"r": "node"}, Sites: map[string]domain.Site{"node": {ID: "node", Name: "服务主机", Enabled: true, AccessMode: domain.SiteAccessTunnel}}, Grants: []domain.Grant{{Kind: domain.UserSubject, SubjectID: "u", ResourceID: "r"}}}
	rows, err := UserResources(st, u)
	if err != nil || len(rows) != 1 {
		t.Fatal(rows, err)
	}
	if rows[0].NodeName != "服务主机" || rows[0].AccessMode != domain.SiteAccessTunnel {
		t.Fatal(rows)
	}
}
