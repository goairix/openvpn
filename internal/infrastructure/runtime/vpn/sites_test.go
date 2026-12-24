package vpn

import (
	"context"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"

	domain "github.com/goairix/openvpn/internal/infrastructure/persistence/statedoc"
	"github.com/goairix/openvpn/internal/infrastructure/runtime/instance"
)

func TestSitePublicationRetryKeepsBarrier(t *testing.T) {
	dir := t.TempDir()
	r, err := Open(dir, "vpn.example.com")
	if err != nil {
		t.Fatal(err)
	}
	r.instance.Restart = func(context.Context) error { return nil }
	cfg := instance.Config{ListenIP: netip.MustParseAddr("0.0.0.0"), Port: 1194, TunnelNetwork: netip.MustParsePrefix("10.8.0.0/24")}
	if err = r.instance.PublishConfig(context.Background(), cfg); err != nil {
		t.Fatal(err)
	}
	id := "dev-00000000000000000000000000000001"
	if err = instance.WriteFile(filepath.Join(dir, "ccd", id), []byte("ifconfig-push 10.8.0.3 255.255.255.0\n"), 0600); err != nil {
		t.Fatal(err)
	}
	desired := domain.Snapshot{Version: 2, Sites: []domain.SitePolicy{{ID: "home", DeviceID: id, TunnelIP: netip.MustParseAddr("10.8.0.3"), Prefixes: []netip.Prefix{netip.MustParsePrefix("192.168.10.0/24")}}}}
	paused := false
	barrier := func(_ context.Context, v bool) error { paused = v; return nil }
	// Simulate an unwritable marker target; publication must leave forwarding paused.
	marker := filepath.Join(dir, "sites.pending")
	if err = os.Mkdir(marker, 0700); err != nil {
		t.Fatal(err)
	}
	if prepared, err := r.PrepareSites(context.Background(), desired, barrier); !prepared || err == nil || !paused {
		t.Fatal("write failure did not keep barrier", err)
	}
	if err = os.Remove(marker); err != nil {
		t.Fatal(err)
	}
	r.instance.Restart = func(context.Context) error { return errors.New("test restart failure") }
	prepared, err := r.PrepareSites(context.Background(), desired, barrier)
	if !prepared || err == nil || !paused {
		t.Fatal(prepared, err, paused)
	}
	// Reopen the process after a failed publication: the durable marker must force reconciliation.
	r, err = Open(dir, "vpn.example.com")
	if err != nil {
		t.Fatal(err)
	}
	r.instance.Restart = func(context.Context) error { return nil }
	prepared, err = r.PrepareSites(context.Background(), desired, barrier)
	if !prepared || err != nil || !paused {
		t.Fatal(prepared, err, paused)
	}
	if err = r.CompleteSites(context.Background(), barrier); err != nil || paused {
		t.Fatal(err, paused)
	}
	prepared, err = r.PrepareSites(context.Background(), desired, barrier)
	if prepared || err != nil {
		t.Fatal("retry not idempotent", err)
	}
	if _, err = os.Stat(filepath.Join(dir, "sites.pending")); !os.IsNotExist(err) {
		t.Fatal(err)
	}
}

func TestWireGuardSitesPushOnly(t *testing.T) {
	r, err := Open(t.TempDir(), "vpn.example.com")
	if err != nil {
		t.Fatal(err)
	}
	r.instance.Restart = func(context.Context) error { return nil }
	cfg := instance.Config{ListenIP: netip.MustParseAddr("0.0.0.0"), Port: 1194, TunnelNetwork: netip.MustParsePrefix("10.8.0.0/24")}
	if err = r.instance.PublishConfig(context.Background(), cfg); err != nil {
		t.Fatal(err)
	}
	snapshot := domain.Snapshot{Version: 1, Sites: []domain.SitePolicy{{ID: "site-home", DeviceID: "dev-00000000000000000000000000000001", Protocol: domain.ProtocolWireGuard, TunnelIP: netip.MustParseAddr("10.90.0.2"), Prefixes: []netip.Prefix{netip.MustParsePrefix("192.168.10.0/24")}}}}
	if _, err = r.PrepareSites(context.Background(), snapshot, func(context.Context, bool) error { return nil }); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(filepath.Join(r.dir, "server.conf"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(data), `push "route 192.168.10.0 255.255.255.0"`) || strings.Contains(string(data), "\nroute 192.168.10.0 ") {
		t.Fatal("WG site routed to wrong TUN")
	}
}
