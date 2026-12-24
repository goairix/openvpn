package store_test

import (
	"context"
	"net/netip"
	"os"
	"path/filepath"
	"sync"
	"testing"

	application "github.com/goairix/openvpn/internal/infrastructure/persistence/facade"
	domain "github.com/goairix/openvpn/internal/infrastructure/persistence/statedoc"
	"github.com/goairix/openvpn/internal/infrastructure/persistence/store"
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
			// Two independent repository instances contend for the same UDP reservation.
			start := make(chan struct{})
			results := make(chan error, 2)
			for i, app := range []*application.Service{a, b} {
				go func(i int, app *application.Service) {
					<-start
					alias := []string{"172.22.102.0/24", "172.22.103.0/24"}[i]
					real := netip.MustParsePrefix("192.168.10.0/24")
					_, err := app.SaveSite(ctx, "local:admin", domain.Site{Name: "mapped", Protocol: domain.ProtocolWireGuard, MappingPort: 52000, Prefixes: []netip.Prefix{real}, Mappings: []domain.PrefixMapping{{Real: real, Access: netip.MustParsePrefix(alias)}}})
					results <- err
				}(i, app)
			}
			close(start)
			successes := 0
			for range 2 {
				if <-results == nil {
					successes++
				}
			}
			if successes != 1 {
				t.Fatalf("same port committed %d times", successes)
			}
			persisted, err := b.State(ctx)
			if err != nil {
				t.Fatal(err)
			}
			reserved := 0
			for _, site := range persisted.Sites {
				if site.MappingPort == 52000 {
					reserved++
				}
			}
			if reserved != 1 {
				t.Fatalf("persisted port owners: %d", reserved)
			}

			if err = a.MigrateSites(ctx); err != nil {
				t.Fatal(err)
			}
		})
	}
}
