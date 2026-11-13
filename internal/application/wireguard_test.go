package application_test

import (
	"context"
	"net/netip"
	"openvpn-management/internal/application"
	"openvpn-management/internal/domain"
	"openvpn-management/internal/store"
	"path/filepath"
	"reflect"
	"testing"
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
