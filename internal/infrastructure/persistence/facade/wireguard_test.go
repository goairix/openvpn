package facade_test

import (
	"context"
	"net/netip"
	"path/filepath"
	"reflect"
	"testing"

	application "github.com/goairix/openvpn/internal/infrastructure/persistence/facade"
	domain "github.com/goairix/openvpn/internal/infrastructure/persistence/statedoc"
	"github.com/goairix/openvpn/internal/infrastructure/persistence/store"
)

func TestWireGuardConfiguration(t *testing.T) {
	ctx := context.Background()
	db, err := store.Open(ctx, filepath.Join(t.TempDir(), "db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	app := application.New(db)
	if err = app.BootstrapAdmin(ctx, "admin", "test-password"); err != nil {
		t.Fatal(err)
	}
	config := domain.WireGuardConfig{Enabled: true, Port: 51820, PublicHost: "vpn.example.com", TunnelNetwork: netip.MustParsePrefix("10.90.0.0/24"), MTU: 1420}
	if err = app.SaveWireGuard(ctx, "nobody", config); err == nil {
		t.Fatal("unauthorized update")
	}
	if err = app.SaveWireGuard(ctx, "local:admin", config); err != nil {
		t.Fatal(err)
	}
	site, err := app.SaveSite(ctx, "local:admin", domain.Site{Name: "Home", Protocol: domain.ProtocolWireGuard, Enabled: true, Prefixes: []netip.Prefix{netip.MustParsePrefix("192.168.10.0/24")}})
	if err != nil {
		t.Fatal("WG-only site", err)
	}
	before, _ := app.State(ctx)
	latest, _ := app.Latest(ctx)
	audit, _ := app.Audit(ctx)
	bad := config
	bad.TunnelNetwork = netip.MustParsePrefix("192.168.10.0/24")
	if err = app.SaveWireGuard(ctx, "local:admin", bad); err == nil {
		t.Fatal("overlap accepted")
	}
	after, _ := app.State(ctx)
	next, _ := app.Latest(ctx)
	events, _ := app.Audit(ctx)
	if !reflect.DeepEqual(before, after) || latest.Version != next.Version || len(audit) != len(events) {
		t.Fatal("failed transaction changed state")
	}
	site.Protocol = domain.ProtocolOpenVPN
	if _, err = app.SaveSite(ctx, "local:admin", site); err == nil {
		t.Fatal("live protocol switch")
	}
}

func TestMappedNodePortReservations(t *testing.T) {
	ctx := context.Background()
	db, err := store.Open(ctx, filepath.Join(t.TempDir(), "db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	app := application.New(db)
	if err = app.BootstrapAdmin(ctx, "admin", "test-password"); err != nil {
		t.Fatal(err)
	}
	p := netip.MustParsePrefix
	cfg := domain.WireGuardConfig{Enabled: true, Port: 51820, PublicHost: "vpn.example.com", TunnelNetwork: p("10.68.0.0/24"), MTU: 1420}
	if err = app.SaveWireGuard(ctx, "local:admin", cfg); err != nil {
		t.Fatal(err)
	}
	node := domain.Site{Name: "mapped", Protocol: domain.ProtocolWireGuard, Enabled: true, MappingPort: 52000, Prefixes: []netip.Prefix{p("192.168.10.0/24")}, Mappings: []domain.PrefixMapping{{Real: p("192.168.10.0/24"), Access: p("172.22.102.0/24")}}}
	saved, err := app.SaveSite(ctx, "local:admin", node)
	if err != nil {
		t.Fatal(err)
	}
	saved.MappingPort = 52001
	if _, err = app.SaveSite(ctx, "local:admin", saved); err == nil {
		t.Fatal("changed live node endpoint")
	}
	cfg.MappingPorts = &domain.UDPPortRange{Start: 52001, End: 52199}
	if err = app.SaveWireGuard(ctx, "local:admin", cfg); err == nil {
		t.Fatal("excluded reserved port")
	}
	if err = app.DeleteSite(ctx, "local:admin", saved.ID); err != nil {
		t.Fatal(err)
	}
	if _, err = app.SaveSite(ctx, "local:admin", node); err == nil {
		t.Fatal("reused deletion pending reservation")
	}
}
