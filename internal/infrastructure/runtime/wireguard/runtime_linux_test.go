package wireguard

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	domain "github.com/goairix/openvpn/internal/infrastructure/persistence/statedoc"
	gateway "github.com/goairix/openvpn/internal/infrastructure/runtime/firewall"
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
	desired := &domain.WireGuardPolicy{Config: cfg, Peers: []domain.WireGuardPeer{{DeviceID: "dev-site", SiteID: "site-abc", AccessMode: domain.SiteAccessLAN, PublicKey: key, TunnelIP: netip.MustParseAddr("10.80.0.2"), SitePrefixes: []netip.Prefix{netip.MustParsePrefix("192.168.10.0/24")}}}}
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
	// The public endpoint is persisted metadata; matching kernel state alone is insufficient.
	desired.Config.PublicHost = "vpn.example.com"
	if err = r.Verify(ctx, desired); err == nil {
		t.Fatal("changed endpoint considered ready before metadata publication")
	}
	appliedPath := filepath.Join(r.dir, "applied.json")
	if err = os.Remove(appliedPath); err != nil {
		t.Fatal(err)
	}
	if err = os.Mkdir(appliedPath, 0700); err != nil {
		t.Fatal(err)
	}
	if err = r.Apply(ctx, desired); err == nil {
		t.Fatal("metadata write failure ignored")
	}
	if err = r.Verify(ctx, desired); err == nil {
		t.Fatal("kernel-only success reported after metadata write failure")
	}
	if err = os.Remove(appliedPath); err != nil {
		t.Fatal(err)
	}
	if err = r.Apply(ctx, desired); err != nil {
		t.Fatal("retry metadata publication", err)
	}
	if err = reopened.Verify(ctx, desired); err != nil {
		t.Fatal("read back updated endpoint", err)
	}
	profile, err = reopened.Profile(ctx, ProfileRequest{DeviceID: "dev-site", PublicKey: key, Address: netip.MustParseAddr("10.80.0.2"), Endpoint: "vpn.example.com:51821", AllowedIPs: []netip.Prefix{cfg.TunnelNetwork}, KeepaliveSeconds: 25})
	if err != nil || !strings.Contains(profile, "Endpoint = vpn.example.com:51821") {
		t.Fatal("updated endpoint export failed", err)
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

func TestMappedRuntimeLinux(t *testing.T) {
	if os.Getenv("WIREGUARD_INTEGRATION") != "1" {
		t.Skip("requires isolated Linux")
	}
	ctx := context.Background()
	r, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	p := netip.MustParsePrefix
	d := &domain.WireGuardPolicy{Config: domain.WireGuardConfig{Enabled: true, Port: 51821, PublicHost: "203.0.113.9", TunnelNetwork: p("10.68.0.0/24"), MTU: 1420}}
	for i, id := range []string{"dev-a", "dev-b"} {
		key, e := r.EnsureKey(ctx, id)
		if e != nil {
			t.Fatal(e)
		}
		alias := []string{"172.22.102.0/24", "172.22.103.0/24"}[i]
		d.Peers = append(d.Peers, domain.WireGuardPeer{DeviceID: id, PublicKey: key, SiteID: id, AccessMode: domain.SiteAccessLAN, TunnelIP: netip.AddrFrom4([4]byte{10, 68, 0, byte(i + 2)}), SitePrefixes: []netip.Prefix{p("192.168.10.0/24")}, MappingPort: uint16(52000 + i), Mappings: []domain.PrefixMapping{{Real: p("192.168.10.0/24"), Access: p(alias)}}})
	}
	t.Cleanup(func() {
		if e := r.Apply(ctx, nil); e != nil {
			t.Error("cleanup", e)
		}
	})
	normalRun := r.run
	r.run = func(ctx context.Context, name string, args ...string) ([]byte, error) {
		if name == "ip" && slices.Contains(args, "readlink") {
			return nil, errors.New("injected ownership read failure")
		}
		return normalRun(ctx, name, args...)
	}
	if err = r.Apply(ctx, d); err == nil {
		t.Fatal("identity failure accepted")
	}
	r.run = normalRun
	if err = r.Apply(ctx, nil); err != nil {
		t.Fatal("recover namespace created before identity persisted", err)
	}

	occupied, err := net.ListenPacket("udp4", "0.0.0.0:52000")
	if err != nil {
		t.Fatal(err)
	}
	defer occupied.Close()
	if err = r.Apply(ctx, d); err == nil {
		t.Fatal("occupied UDP port accepted")
	}
	if err = r.Apply(ctx, nil); err != nil {
		t.Fatal("failed creation cleanup", err)
	}
	if _, err = occupied.WriteTo([]byte("alive"), &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 52000}); err != nil {
		t.Fatal("foreign socket damaged", err)
	}
	occupied.Close()
	if err = r.Apply(ctx, d); err != nil {
		t.Fatal(err)
	}
	if err = r.Verify(ctx, d); err != nil {
		t.Fatal(err)
	}
	profile, err := r.Profile(ctx, ProfileRequest{DeviceID: "dev-a", PublicKey: d.Peers[0].PublicKey, Address: d.Peers[0].TunnelIP, Endpoint: "203.0.113.9:52000", AllowedIPs: []netip.Prefix{d.Config.TunnelNetwork}})
	if err != nil || !strings.Contains(profile, "Endpoint = 203.0.113.9:52000") {
		t.Fatal("mapped endpoint export", err)
	}

	got, _ := exec.Command("wg", "show", "wg-vpn", "allowed-ips").Output()
	if strings.Contains(string(got), "192.168.10") {
		t.Fatal("real subnet in main peer")
	}
	if err = r.RemoveKey(ctx, "dev-a"); err == nil {
		t.Fatal("removed active mapped key")
	}
	reopened, err := Open(filepath.Dir(r.dir))
	if err != nil {
		t.Fatal(err)
	}
	if err = reopened.Verify(ctx, d); err != nil {
		t.Fatal("reopen", err)
	}
	rows, err := r.mappedInventory()
	if err != nil {
		t.Fatal(err)
	}
	foreign := rows[0]
	foreign.NamespaceID = "net:[unrelated]"
	if err = r.removeMapped(ctx, foreign); err == nil {
		t.Fatal("cleanup accepted a different namespace identity")
	}
	if err = r.Verify(ctx, d); err != nil {
		t.Fatal("identity mismatch damaged live mapping", err)
	}
	if _, err = r.ns(ctx, 52000, "ip", "link", "add", "unrelated", "type", "dummy"); err != nil {
		t.Fatal(err)
	}
	if err = r.removeMapped(ctx, rows[0]); err == nil {
		t.Fatal("cleanup accepted a foreign interface")
	}
	if _, err = r.ns(ctx, 52000, "ip", "link", "del", "unrelated"); err != nil {
		t.Fatal("foreign interface was removed", err)
	}
	if err = r.Verify(ctx, d); err != nil {
		t.Fatal("foreign interface refusal damaged mapping", err)
	}
	if _, err = exec.Command("ip", "route", "del", "172.22.102.0/24").Output(); err != nil {
		t.Fatal(err)
	}
	if err = r.Verify(ctx, d); err == nil {
		t.Fatal("missing mapped route accepted")
	}
	if err = r.Apply(ctx, d); err != nil {
		t.Fatal("mapped route recovery", err)
	}
	if _, err = r.ns(ctx, 52000, "nft", "flush", "table", "ip", "node_mapping"); err != nil {
		t.Fatal(err)
	}
	if err = r.Verify(ctx, d); err == nil {
		t.Fatal("lost NAT accepted")
	}
	if err = r.Apply(ctx, d); err != nil {
		t.Fatal("recover", err)
	}
	d.Peers = d.Peers[1:]
	if err = r.Apply(ctx, d); err != nil {
		t.Fatal(err)
	}
	if err = r.RemoveKey(ctx, "dev-a"); err != nil {
		t.Fatal(err)
	}
}

// TestMappingHarness is invoked by the isolated traffic script with public policy input.
func TestMappingHarness(t *testing.T) {
	path := os.Getenv("WIREGUARD_MAPPING_FIXTURE")
	if path == "" {
		t.Skip("isolated traffic fixture only")
	}
	if os.Getenv("WIREGUARD_INTEGRATION") != "1" {
		t.Fatal("integration gate required")
	}
	var req struct {
		Root     string
		Snapshot domain.Snapshot
		Cleanup  bool
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if err = json.Unmarshal(data, &req); err != nil {
		t.Fatal(err)
	}
	r, err := Open(req.Root)
	if err != nil {
		t.Fatal(err)
	}
	fw, err := gateway.NewFirewall(gateway.Interfaces{WireGuard: "wg-vpn"})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	if err = fw.BlockOnStart(ctx); err != nil {
		t.Fatal(err)
	}
	if req.Cleanup {
		if err = r.Apply(ctx, nil); err != nil {
			t.Fatal(err)
		}
		return
	}
	if err = r.Apply(ctx, req.Snapshot.WireGuard); err != nil {
		t.Fatal(err)
	}
	if err = r.Verify(ctx, req.Snapshot.WireGuard); err != nil {
		t.Fatal(err)
	}
	if _, err = fw.ApplyPolicy(ctx, req.Snapshot); err != nil {
		t.Fatal(err)
	}
}
