package wireguard

import (
	"context"
	"encoding/json"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"

	domain "github.com/goairix/openvpn/internal/infrastructure/persistence/statedoc"
)

func TestWireGuardProfileRoutes(t *testing.T) {
	ctx := context.Background()
	root := t.TempDir()
	r, err := Open(root)
	if err != nil {
		t.Fatal(err)
	}
	pub, err := r.EnsureKey(ctx, "dev-test")
	if err != nil {
		t.Fatal(err)
	}
	desired := domain.WireGuardPolicy{Config: domain.WireGuardConfig{Enabled: true, Port: 51820, PublicHost: "203.0.113.7", TunnelNetwork: netip.MustParsePrefix("10.90.0.0/24"), MTU: 1420}, Peers: []domain.WireGuardPeer{{DeviceID: "dev-test", PublicKey: pub, TunnelIP: netip.MustParseAddr("10.90.0.2"), Destinations: []netip.Prefix{netip.MustParsePrefix("192.168.10.0/24")}}}}
	data, _ := json.Marshal(desired)
	if err = os.WriteFile(filepath.Join(root, "wireguard", "applied.json"), data, 0600); err != nil {
		t.Fatal(err)
	}
	req := ProfileRequest{DeviceID: "dev-test", PublicKey: pub, Address: netip.MustParseAddr("10.90.0.2"), Endpoint: "203.0.113.7:51820", AllowedIPs: []netip.Prefix{netip.MustParsePrefix("192.168.10.0/24")}}
	profile, err := r.Profile(ctx, req)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(profile, "Address = 10.90.0.2/32") || !strings.Contains(profile, "AllowedIPs = 192.168.10.0/24") || strings.Contains(profile, "DNS") || strings.Contains(profile, "PostUp") {
		t.Fatal("unsafe profile")
	}
	for _, prefix := range []string{"0.0.0.0/0", "::/0", "203.0.113.0/24", "10.90.0.0/24"} {
		bad := req
		bad.AllowedIPs = []netip.Prefix{netip.MustParsePrefix(prefix)}
		if _, err = r.Profile(ctx, bad); err == nil {
			t.Fatalf("accepted %s", prefix)
		}
	}
	req.Address = netip.MustParseAddr("10.90.0.3")
	if _, err = r.Profile(ctx, req); err == nil {
		t.Fatal("unbound address exported")
	}
}

func TestWireGuardMissingServerKey(t *testing.T) {
	root := t.TempDir()
	r, err := Open(root)
	if err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(filepath.Join(root, "wireguard", "applied.json"), []byte(`{"Config":{"Enabled":true}}`), 0600); err != nil {
		t.Fatal(err)
	}
	_ = os.Remove(filepath.Join(root, "wireguard", "server.key"))
	if _, err = Open(root); err == nil {
		t.Fatal("lost server identity silently accepted")
	}
	_ = r
}

func TestTunnelNodeProfileRoutes(t *testing.T) {
	ctx := context.Background()
	r, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	key, err := r.EnsureKey(ctx, "dev-user")
	if err != nil {
		t.Fatal(err)
	}
	var d domain.WireGuardPolicy
	body := `{"Config":{"Enabled":true,"Port":51820,"PublicHost":"vpn.example.com","TunnelNetwork":"10.90.0.0/24","MTU":1420},"Peers":[{"DeviceID":"dev-user","PublicKey":"` + key + `","TunnelIP":"10.90.0.3","Destinations":["10.90.0.2/32"]},{"DeviceID":"dev-node","SiteID":"node-test","AccessMode":"tunnel","TunnelIP":"10.90.0.2"}]}`
	if err = json.Unmarshal([]byte(body), &d); err != nil {
		t.Fatal(err)
	}
	if err = r.saveApplied(&d); err != nil {
		t.Fatal(err)
	}
	q := ProfileRequest{DeviceID: "dev-user", PublicKey: key, Address: netip.MustParseAddr("10.90.0.3"), Endpoint: "vpn.example.com:51820", AllowedIPs: []netip.Prefix{netip.MustParsePrefix("10.90.0.2/32")}}
	if _, err = r.Profile(ctx, q); err != nil {
		t.Fatal(err)
	}
	for _, address := range []string{"10.90.0.0/24", "10.90.0.1/32", "10.90.0.3/32", "192.0.2.1/32"} {
		q.AllowedIPs = []netip.Prefix{netip.MustParsePrefix(address)}
		if _, err = r.Profile(ctx, q); err == nil {
			t.Fatal("accepted unauthorized", address)
		}
	}
}
