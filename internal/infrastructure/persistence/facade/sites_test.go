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

func TestSiteOwnershipAndDisable(t *testing.T) {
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
	if err = app.Update(ctx, "test", "seed", func(s *domain.State) error {
		s.Instance = &domain.Config{TunnelNetwork: netip.MustParsePrefix("10.8.0.0/24")}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	home, err := app.SaveSite(ctx, "local:admin", domain.Site{Name: "Home", Prefixes: []netip.Prefix{netip.MustParsePrefix("192.168.10.0/24")}, Enabled: true})
	if err != nil {
		t.Fatal(err)
	}
	for _, prefix := range []string{"192.168.10.1/32", "10.8.0.0/25", "0.0.0.0/0"} {
		if _, err = app.SaveSite(ctx, "local:admin", domain.Site{Name: "Invalid", Prefixes: []netip.Prefix{netip.MustParsePrefix(prefix)}, Enabled: true}); err == nil {
			t.Fatalf("accepted %s", prefix)
		}
	}
	if _, err = app.SaveSite(ctx, "nobody", home); err == nil {
		t.Fatal("unauthorized site update")
	}
	if err = app.Update(ctx, "test", "seed-resource", func(s *domain.State) error {
		s.Resources = map[string]domain.ResourceAddresses{"nas": {netip.MustParsePrefix("192.168.10.20/32")}}
		s.ResourceSites = map[string]string{"nas": home.ID}
		s.Grants = []domain.Grant{{Kind: domain.UserSubject, SubjectID: "local:admin", ResourceID: "nas"}}
		s.Devices = []domain.Device{{ID: "user", UserID: "local:admin", TunnelIP: netip.MustParseAddr("10.8.0.2"), Enabled: true}, {ID: "site", SiteID: home.ID, TunnelIP: netip.MustParseAddr("10.8.0.3"), Enabled: true}}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	active, err := app.Latest(ctx)
	if err != nil || len(active.Devices) != 1 || len(active.Devices[0].Destinations) != 1 {
		t.Fatalf("active policy: %+v %v", active, err)
	}
	if err = app.DeleteSite(ctx, "local:admin", home.ID); err == nil {
		t.Fatal("deleted referenced site")
	}
	bad := home
	bad.Prefixes = []netip.Prefix{netip.MustParsePrefix("192.168.11.0/24")}
	if _, err = app.SaveSite(ctx, "local:admin", bad); err == nil {
		t.Fatal("orphaned resource")
	}
	home.Enabled = false
	if _, err = app.SaveSite(ctx, "local:admin", home); err != nil {
		t.Fatal(err)
	}
	inactive, err := app.Latest(ctx)
	if err != nil || len(inactive.Devices[0].Destinations) != 0 {
		t.Fatalf("disabled site still allowed: %+v %v", inactive, err)
	}
	state, err := app.State(ctx)
	if err != nil || state.Sites[home.ID].Enabled || state.ResourceSites["nas"] != home.ID {
		t.Fatal("site persistence", err)
	}
}
