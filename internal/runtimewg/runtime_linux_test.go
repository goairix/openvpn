package runtimewg

import (
	"context"
	"net/netip"
	"openvpn-management/internal/domain"
	"os"
	"os/exec"
	"strings"
	"testing"
)

func TestWireGuardRuntimeLinux(t *testing.T) {
	if os.Getenv("WIREGUARD_INTEGRATION") != "1" {
		t.Skip("requires isolated Linux WireGuard namespace")
	}
	ctx := context.Background()
	root := t.TempDir()
	r, err := Open(root)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = exec.Command("ip", "link", "del", "wg-vpn").Run() })
	key, err := r.EnsureKey(ctx, "dev-site")
	if err != nil {
		t.Fatal(err)
	}
	cfg := domain.WireGuardConfig{Enabled: true, Port: 51821, PublicHost: "203.0.113.9", TunnelNetwork: netip.MustParsePrefix("10.80.0.0/24"), MTU: 1420}
	desired := &domain.WireGuardPolicy{Config: cfg, Peers: []domain.WireGuardPeer{{DeviceID: "dev-site", PublicKey: key, TunnelIP: netip.MustParseAddr("10.80.0.2"), SitePrefixes: []netip.Prefix{netip.MustParsePrefix("192.168.10.0/24")}}}}
	if err = r.Apply(ctx, desired); err != nil {
		out, _ := exec.Command("ip", "-j", "-d", "link", "show").Output()
		t.Log(string(out))
		t.Fatal(err)
	}
	if err = r.Verify(ctx, desired); err != nil {
		t.Fatal(err)
	}
	profile, err := r.Profile(ctx, ProfileRequest{DeviceID: "dev-site", PublicKey: key, Address: netip.MustParseAddr("10.80.0.2"), Endpoint: "203.0.113.9:51821", AllowedIPs: []netip.Prefix{cfg.TunnelNetwork}, KeepaliveSeconds: 25})
	if err != nil || !strings.Contains(profile, "PrivateKey = ") {
		t.Fatal("profile export failed", err)
	}
	reopened, err := Open(root)
	if err != nil {
		t.Fatal(err)
	}
	if err = reopened.Verify(ctx, desired); err != nil {
		t.Fatal("reopen", err)
	}
	if err = r.RemoveKey(ctx, "dev-site"); err == nil {
		t.Fatal("removed active key")
	}
	if _, err = exec.Command("ip", "route", "del", "192.168.10.0/24").Output(); err != nil {
		t.Fatal(err)
	}
	if err = r.Verify(ctx, desired); err == nil {
		t.Fatal("missing route considered ready")
	}
	if err = r.Apply(ctx, desired); err != nil {
		t.Fatal("route recovery", err)
	}
	desired.Peers = nil
	if err = r.Apply(ctx, desired); err != nil {
		t.Fatal(err)
	}
	if err = r.RemoveKey(ctx, "dev-site"); err != nil {
		t.Fatal(err)
	}
	if _, err = r.Profile(ctx, ProfileRequest{DeviceID: "dev-site", PublicKey: key}); err == nil {
		t.Fatal("revoked profile exported")
	}
	if err = r.Apply(ctx, nil); err != nil {
		t.Fatal(err)
	}
	t.Log("PASS: actual wg syncconf, key compatibility, public readback, profiles, route repair and peer removal")
}
