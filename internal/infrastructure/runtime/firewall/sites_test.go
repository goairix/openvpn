package firewall

import (
	"net/netip"
	"strings"
	"testing"

	domain "github.com/goairix/openvpn/internal/infrastructure/persistence/statedoc"
)

func TestSiteForwardingRules(t *testing.T) {
	s := Snapshot{Version: 1, NAT: true, Devices: []DevicePolicy{{TunnelIP: netip.MustParseAddr("10.8.0.2"), Destinations: []netip.Prefix{netip.MustParsePrefix("192.168.10.20/32")}}}, Sites: []domain.SitePolicy{{ID: "site-test", DeviceID: "dev-test", TunnelIP: netip.MustParseAddr("10.8.0.3"), Prefixes: []netip.Prefix{netip.MustParsePrefix("192.168.10.0/24")}}}}
	body, _, err := PolicyBatch(Interfaces{OpenVPN: "tun-vpn"}, s, false)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(body, "jump site_forward") || !strings.Contains(body, "ct direction reply") || !strings.Contains(body, `oifname != "tun-vpn"`) {
		t.Fatal(body)
	}
	s.Sites[0].TunnelIP = s.Devices[0].TunnelIP
	if _, _, err = PolicyBatch(Interfaces{OpenVPN: "tun-vpn"}, s, false); err == nil {
		t.Fatal("site impersonates user")
	}
}
