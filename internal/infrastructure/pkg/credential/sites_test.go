package credential

import (
	"context"
	"net/netip"
	"path/filepath"
	"strings"
	"testing"

	application "github.com/goairix/openvpn/internal/infrastructure/persistence/facade"
	domain "github.com/goairix/openvpn/internal/infrastructure/persistence/statedoc"
	"github.com/goairix/openvpn/internal/infrastructure/persistence/store"
	gateway "github.com/goairix/openvpn/internal/infrastructure/runtime/firewall"
)

type siteVPN struct{ config gateway.DeviceConfig }

func (v *siteVPN) IssueDevice(_ context.Context, c gateway.DeviceConfig) (string, error) {
	v.config = c
	return "site-profile", nil
}
func (v *siteVPN) RevokeDevice(context.Context, string) error { return nil }
func TestSiteCredentialLifecycle(t *testing.T) {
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
		s.Devices = []domain.Device{{ID: "user", UserID: "local:admin", TunnelIP: netip.MustParseAddr("10.8.0.2"), Enabled: true}}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	site, err := app.SaveSite(ctx, "local:admin", domain.Site{Name: "家", Enabled: true, Prefixes: []netip.Prefix{netip.MustParsePrefix("192.168.10.0/24")}})
	if err != nil {
		t.Fatal(err)
	}
	vpn := &siteVPN{}
	svc := Service{DB: app, VPN: vpn, Publish: func(context.Context) error { return nil }}
	if _, err = svc.DownloadForSite(ctx, "nobody", site.ID); err == nil {
		t.Fatal("unauthorized download")
	}
	first, err := svc.DownloadForSite(ctx, "local:admin", site.ID)
	if err != nil {
		t.Fatal(err)
	}
	second, err := svc.DownloadForSite(ctx, "local:admin", site.ID)
	if err != nil || first.DeviceID != second.DeviceID {
		t.Fatal("identity changed", err)
	}
	if vpn.config.TunnelIP.String() != "10.8.0.3" || len(vpn.config.SitePrefixes) != 1 || vpn.config.AccountProfile {
		t.Fatalf("wrong binding %+v", vpn.config)
	}
	snapshot, err := app.Latest(ctx)
	if err != nil || len(snapshot.Sites) != 1 {
		t.Fatal("site not published", err)
	}
	cfg := domain.WireGuardConfig{Enabled: true, PublicHost: "203.0.113.9", Port: 51820, MTU: 1420, TunnelNetwork: netip.MustParsePrefix("10.90.0.0/24")}
	if err = app.SaveWireGuard(ctx, "local:admin", cfg); err != nil {
		t.Fatal(err)
	}
	mixed, err := svc.DownloadForSite(ctx, "local:admin", site.ID)
	if err != nil || !strings.Contains(mixed.Profile, "route 10.90.0.0 255.255.255.0 vpn_gateway") {
		t.Fatal("missing cross-protocol return route", err)
	}
	site.Enabled = false
	if _, err = app.SaveSite(ctx, "local:admin", site); err != nil {
		t.Fatal(err)
	}
	if _, err = svc.DownloadForSite(ctx, "local:admin", site.ID); err == nil {
		t.Fatal("disabled download")
	}
	if err = svc.Revoke(ctx, first.DeviceID, "local:admin"); err != nil {
		t.Fatal(err)
	}
	site.Enabled = true
	if _, err = app.SaveSite(ctx, "local:admin", site); err != nil {
		t.Fatal(err)
	}
	third, err := svc.DownloadForSite(ctx, "local:admin", site.ID)
	if err != nil || third.DeviceID == first.DeviceID {
		t.Fatal("revoked identity reused", err)
	}
}
