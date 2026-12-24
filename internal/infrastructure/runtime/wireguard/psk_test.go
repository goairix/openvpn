package wireguard

import (
	"context"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"

	domain "github.com/goairix/openvpn/internal/infrastructure/persistence/statedoc"
)

func TestWireGuardPSKGenerationProfileRotationAndCleanup(t *testing.T) {
	root := t.TempDir()
	ctx := context.Background()
	r, err := Open(root)
	if err != nil {
		t.Fatal(err)
	}
	pub, err := r.EnsureKey(ctx, "dev-pq1")
	if err != nil {
		t.Fatal(err)
	}
	_, serverPub, err := r.key("server", false)
	if err != nil {
		t.Fatal(err)
	}

	// Capture wg syncconf contents and mock ip/wg responses for Apply + Verify.
	var syncedConf string
	var installedPSK string
	r.run = func(_ context.Context, name string, args ...string) ([]byte, error) {
		cmd := name + " " + strings.Join(args, " ")
		switch {
		case cmd == "ip -j -d link show":
			return []byte(`[{"ifname":"wg-vpn","ifalias":"openvpn-management-wireguard","mtu":1420,"flags":["UP"],"linkinfo":{"info_kind":"wireguard"}}]`), nil
		case cmd == "ip -j -4 address show":
			return []byte(`[]`), nil
		case cmd == "ip -j -4 address show dev wg-vpn":
			return []byte(`[{"addr_info":[{"local":"10.88.0.1","prefixlen":32}]}]`), nil
		case strings.HasPrefix(cmd, "wg syncconf wg-vpn "):
			raw, e := os.ReadFile(args[2])
			if e != nil {
				return nil, e
			}
			syncedConf = string(raw)
			for _, line := range strings.Split(syncedConf, "\n") {
				if strings.HasPrefix(line, "PresharedKey = ") {
					installedPSK = strings.TrimPrefix(line, "PresharedKey = ")
				}
			}
			return nil, nil
		case cmd == "wg show wg-vpn public-key":
			return []byte(serverPub + "\n"), nil
		case cmd == "wg show wg-vpn listen-port":
			return []byte("51820\n"), nil
		case cmd == "wg show wg-vpn allowed-ips":
			return []byte(pub + "\t10.88.0.2/32\n"), nil
		case cmd == "wg show wg-vpn preshared-keys":
			return []byte(pub + "\t" + installedPSK + "\n"), nil
		case cmd == "wg show wg-vpn peers":
			return []byte(""), nil
		case cmd == "ip -N -j -4 route show table main":
			return []byte(`[{"dst":"10.88.0.0/24","dev":"wg-vpn","protocol":"186"}]`), nil
		default:
			return []byte(""), nil
		}
	}

	policy := &domain.WireGuardPolicy{
		Config: domain.WireGuardConfig{
			Enabled:       true,
			Port:          51820,
			PublicHost:    "vpn.example.com",
			TunnelNetwork: netip.MustParsePrefix("10.88.0.0/24"),
			MTU:           1420,
			EnablePSK:     true,
			PSKGeneration: 1,
		},
		Peers: []domain.WireGuardPeer{
			{
				DeviceID:     "dev-pq1",
				PublicKey:    pub,
				TunnelIP:     netip.MustParseAddr("10.88.0.2"),
				Destinations: []netip.Prefix{netip.MustParsePrefix("10.200.0.10/32")},
			},
		},
	}

	if err := r.Apply(ctx, policy); err != nil {
		t.Fatalf("Apply with EnablePSK failed: %v", err)
	}
	pskPath := filepath.Join(root, "wireguard", "dev-pq1.psk")
	info, err := os.Stat(pskPath)
	if err != nil {
		t.Fatalf("expected .psk file created: %v", err)
	}
	if info.Mode().Perm() != 0600 {
		t.Fatalf("expected 0600 perms on .psk, got %o", info.Mode().Perm())
	}
	if !strings.Contains(syncedConf, "PresharedKey = "+installedPSK) || installedPSK == "" {
		t.Fatalf("expected wg syncconf to contain PresharedKey, got:\n%s", syncedConf)
	}

	profile, err := r.Profile(ctx, ProfileRequest{
		DeviceID:   "dev-pq1",
		PublicKey:  pub,
		Address:    netip.MustParseAddr("10.88.0.2"),
		Endpoint:   "vpn.example.com:51820",
		AllowedIPs: []netip.Prefix{netip.MustParsePrefix("10.200.0.10/32")},
	})
	if err != nil {
		t.Fatalf("Profile with EnablePSK failed: %v", err)
	}
	if !strings.Contains(profile, "PresharedKey = "+installedPSK+"\n") {
		t.Fatalf("expected client profile to contain PresharedKey, got:\n%s", profile)
	}

	// Rotate PSK and verify the stored key changes.
	oldPSK := installedPSK
	if err := r.RotatePSK(ctx, ""); err != nil {
		t.Fatalf("RotatePSK(all) failed: %v", err)
	}
	newPSK, err := r.psk("dev-pq1", false)
	if err != nil {
		t.Fatalf("read rotated psk failed: %v", err)
	}
	if newPSK == "" || newPSK == oldPSK {
		t.Fatalf("expected rotated PSK to change: old=%q new=%q", oldPSK, newPSK)
	}

	// RemoveKey should clean up both .key and .psk files.
	if err := r.RemoveKey(ctx, "dev-pq1"); err != nil {
		t.Fatalf("RemoveKey failed: %v", err)
	}
	if _, err := os.Stat(pskPath); !os.IsNotExist(err) {
		t.Fatalf("expected .psk to be deleted by RemoveKey, err=%v", err)
	}
}
