package facade_test

import (
	"context"
	"net/netip"
	"path/filepath"
	"testing"

	application "github.com/goairix/openvpn/internal/infrastructure/persistence/facade"
	domain "github.com/goairix/openvpn/internal/infrastructure/persistence/statedoc"
	"github.com/goairix/openvpn/internal/infrastructure/persistence/store"
)

func TestSiteMigrationIdempotent(t *testing.T) {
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
	err = app.Update(ctx, "test", "seed", func(s *domain.State) error {
		s.WireGuard = &domain.WireGuardConfig{Enabled: true, Port: 51820, PublicHost: "vpn.example.com", TunnelNetwork: netip.MustParsePrefix("10.68.0.0/29"), MTU: 1420}
		s.Sites = map[string]domain.Site{"legacy": {ID: "legacy", Protocol: domain.ProtocolWireGuard, Name: "legacy", Prefixes: []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24")}}}
		s.Devices = []domain.Device{{ID: "dev-old", SiteID: "legacy", Protocol: domain.ProtocolWireGuard, TunnelIP: netip.MustParseAddr("10.68.0.4")}}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if err = app.MigrateSites(ctx); err != nil {
		t.Fatal(err)
	}
	first, _ := app.State(ctx)
	if first.Sites["legacy"].TunnelAddress.String() != "10.68.0.4" || !domain.ValidDeploymentID(first.Sites["legacy"].DeploymentID) {
		t.Fatal(first.Sites)
	}
	v1, _ := app.Latest(ctx)
	if err = app.MigrateSites(ctx); err != nil {
		t.Fatal(err)
	}
	v2, _ := app.Latest(ctx)
	if v1.Version != v2.Version {
		t.Fatal("repeat migration changed policy")
	}
	node, err := app.SaveSite(ctx, "local:admin", domain.Site{Protocol: domain.ProtocolWireGuard, AccessMode: domain.SiteAccessTunnel, Name: "Compute", Enabled: true})
	if err != nil {
		t.Fatal(err)
	}
	if node.TunnelAddress.String() != "10.68.0.2" {
		t.Fatal(node)
	}
	old := node.DeploymentID
	node.Name = "renamed"
	node, err = app.SaveSite(ctx, "local:admin", node)
	if err != nil || node.DeploymentID != old {
		t.Fatal(node, err)
	}
	if err = app.SaveWireGuard(ctx, "local:admin", domain.WireGuardConfig{Enabled: true, Port: 51820, PublicHost: "vpn.example.com", TunnelNetwork: netip.MustParsePrefix("10.69.0.0/24"), MTU: 1420}); err == nil {
		t.Fatal("changed occupied pool")
	}
}
func TestSiteAddressReservation(t *testing.T) {
	s := domain.State{WireGuard: &domain.WireGuardConfig{TunnelNetwork: netip.MustParsePrefix("10.68.0.0/29")}, Sites: map[string]domain.Site{"n": {TunnelAddress: netip.MustParseAddr("10.68.0.2"), Deleted: true}}}
	ip, err := domain.AllocateWireGuardIP(s)
	if err != nil || ip.String() != "10.68.0.3" {
		t.Fatal(ip, err)
	}
	for _, ip := range []string{"10.68.0.3", "10.68.0.4", "10.68.0.5", "10.68.0.6"} {
		s.Devices = append(s.Devices, domain.Device{TunnelIP: netip.MustParseAddr(ip)})
	}
	if _, err = domain.AllocateWireGuardIP(s); err == nil {
		t.Fatal("allocated from exhausted pool")
	}
}

func TestSiteMigrationRefreshesLegacyUserPolicy(t *testing.T) {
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
	first, _ := app.Latest(ctx)
	if err = app.MigrateSites(ctx); err != nil {
		t.Fatal(err)
	}
	next, _ := app.Latest(ctx)
	if next.Version <= first.Version {
		t.Fatal("legacy user-only snapshot was not refreshed")
	}
	if err = app.MigrateSites(ctx); err != nil {
		t.Fatal(err)
	}
	again, _ := app.Latest(ctx)
	if again.Version != next.Version {
		t.Fatal("migration is not idempotent")
	}
}
