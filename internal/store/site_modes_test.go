package store_test

import (
	"context"
	"net/netip"
	"openvpn-management/internal/application"
	"openvpn-management/internal/domain"
	"openvpn-management/internal/store"
	"os"
	"path/filepath"
	"sync"
	"testing"
)

func TestSiteConcurrentRepository(t *testing.T) {
	for _, backend := range []string{"sqlite", "postgres"} {
		t.Run(backend, func(t *testing.T) {
			ctx := context.Background()
			path := filepath.Join(t.TempDir(), "db")
			open := func() (*store.Store, error) {
				if backend == "postgres" {
					dsn := os.Getenv("OPENVPN_TEST_POSTGRES_DSN")
					if dsn == "" {
						t.Skip("dedicated PostgreSQL required")
					}
					return store.OpenPostgres(ctx, dsn)
				}
				return store.Open(ctx, path)
			}
			db, err := open()
			if err != nil {
				t.Fatal(err)
			}
			defer db.Close()
			other, err := open()
			if err != nil {
				t.Fatal(err)
			}
			defer other.Close()
			a, b := application.New(db), application.New(other)
			if err = a.BootstrapAdmin(ctx, "admin", "test-password"); err != nil {
				t.Fatal(err)
			}
			if err = a.Update(ctx, "test", "seed", func(s *domain.State) error {
				// Seed this contract independently of earlier PostgreSQL test users.
				s.Users = []domain.User{{ID: "local:admin", Source: "local", Username: "admin", Enabled: true, Admin: true, SuperAdmin: true}}
				s.Sites = map[string]domain.Site{}
				s.Devices = nil
				s.Resources = nil
				s.ResourceSites = nil
				s.Grants = nil
				s.Instance = nil
				s.WireGuard = &domain.WireGuardConfig{Enabled: true, Port: 51820, PublicHost: "vpn.example.com", TunnelNetwork: netip.MustParsePrefix("10.68.0.0/24"), MTU: 1420}
				return nil
			}); err != nil {
				t.Fatal(err)
			}
			var wg sync.WaitGroup
			for i := 0; i < 8; i++ {
				wg.Add(1)
				go func(i int) {
					defer wg.Done()
					app := a
					if i%2 != 0 {
						app = b
					}
					_, err := app.SaveSite(ctx, "local:admin", domain.Site{Name: "node", Protocol: domain.ProtocolWireGuard, AccessMode: domain.SiteAccessTunnel})
					if err != nil {
						t.Error(err)
					}
				}(i)
			}
			wg.Wait()
			st, err := b.State(ctx)
			if err != nil {
				t.Fatal(err)
			}
			ips := map[netip.Addr]bool{}
			ids := map[string]bool{}
			for _, n := range st.Sites {
				if !n.TunnelAddress.IsValid() || ips[n.TunnelAddress] || ids[n.DeploymentID] {
					t.Fatal("duplicate/invalid reservation", n)
				}
				ips[n.TunnelAddress] = true
				ids[n.DeploymentID] = true
			}
			if len(ips) != 8 {
				t.Fatal(len(ips))
			}
			if err = a.MigrateSites(ctx); err != nil {
				t.Fatal(err)
			}
		})
	}
}
