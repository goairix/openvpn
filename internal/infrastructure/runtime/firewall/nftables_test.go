package firewall

import (
	"net/netip"
	"strings"
	"testing"
)

func TestPolicyBatch(t *testing.T) {
	device := DevicePolicy{
		TunnelIP:     netip.MustParseAddr("10.8.0.2"),
		Destinations: []netip.Prefix{netip.MustParsePrefix("10.30.0.0/24")},
	}
	batch, status, err := PolicyBatch(Interfaces{OpenVPN: "tun-vpn"}, Snapshot{Version: 7, Devices: []DevicePolicy{device}}, true)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"delete table inet openvpn_management",
		"hook forward",
		"hook input",
		"iifname \"tun-vpn\" ip saddr 10.8.0.2 ip daddr @device_0 accept",
		"oifname \"tun-vpn\" ct direction reply ct state established ip daddr 10.8.0.2 ip saddr @device_0 accept",
		"iifname \"tun-vpn\" drop",
		"oifname \"tun-vpn\" drop",
		status.Digest,
	} {
		if !strings.Contains(batch, want) {
			t.Errorf("batch missing %q", want)
		}
	}
	if status.Version != 7 || len(status.Digest) != 64 {
		t.Fatalf("unexpected policy status: %+v", status)
	}
	for _, devices := range [][]DevicePolicy{
		{device, device},
		{{TunnelIP: netip.MustParseAddr("2001:db8::1")}},
		{{TunnelIP: device.TunnelIP, Destinations: []netip.Prefix{netip.MustParsePrefix("2001:db8::/64")}}},
	} {
		if _, _, err := PolicyBatch(Interfaces{OpenVPN: "tun-vpn"}, Snapshot{Version: 1, Devices: devices}, false); err == nil {
			t.Errorf("accepted invalid devices: %v", devices)
		}
	}
}

func TestBootPolicy(t *testing.T) {
	batch, _, err := PolicyBatch(Interfaces{OpenVPN: "tun-vpn"}, Snapshot{}, false)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Count(batch, "accept") != strings.Count(batch, "policy accept") {
		t.Fatalf("unexpected boot permission: %s", batch)
	}
	if strings.Count(batch, " drop") < 4 {
		t.Fatalf("boot policy does not block traffic in both directions: %s", batch)
	}
}

func TestTunnelSourceBinding(t *testing.T) {
	config := DeviceConfig{CommonName: "device-a", TunnelIP: netip.MustParseAddr("10.8.0.2")}
	if !config.AllowsSource("device-a", config.TunnelIP) {
		t.Fatal("assigned address rejected")
	}
	if config.AllowsSource("device-b", config.TunnelIP) ||
		config.AllowsSource("device-a", netip.MustParseAddr("10.8.0.3")) {
		t.Fatal("unexpected certificate or address accepted")
	}
}
