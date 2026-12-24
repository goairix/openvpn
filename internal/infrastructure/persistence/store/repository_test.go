package store_test

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"sync"
	"testing"

	application "github.com/goairix/openvpn/internal/infrastructure/persistence/facade"
	domain "github.com/goairix/openvpn/internal/infrastructure/persistence/statedoc"
	"github.com/goairix/openvpn/internal/infrastructure/persistence/store"
)

func TestRepositoryContract(t *testing.T) {
	t.Run("sqlite", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "state.db")
		checkRepository(t, func(ctx context.Context) (*store.Store, error) { return store.Open(ctx, path) })
	})
	t.Run("postgres", func(t *testing.T) {
		dsn := os.Getenv("OPENVPN_TEST_POSTGRES_DSN")
		if dsn == "" {
			t.Skip("requires a dedicated empty PostgreSQL test database")
		}
		checkRepository(t, func(ctx context.Context) (*store.Store, error) { return store.OpenPostgres(ctx, dsn) })
	})
}

func checkRepository(t *testing.T, open func(context.Context) (*store.Store, error)) {
	t.Helper()
	ctx := context.Background()
	first, err := open(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer first.Close()
	second, err := open(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer second.Close()
	services := []*application.Service{application.New(first), application.New(second)}
	var wg sync.WaitGroup
	for i := range 12 {
		wg.Go(func() {
			if _, err := services[i%2].CreateLocalUser(ctx, fmt.Sprintf("user-%d", i), "VPN User"); err != nil {
				t.Error(err)
			}
		})
	}
	wg.Wait()
	rollback := errors.New("abort")
	if err := services[0].Update(ctx, "test", "abort", func(state *domain.State) error {
		state.Users = nil
		return rollback
	}); !errors.Is(err, rollback) {
		t.Fatal(err)
	}
	state, err := services[1].State(ctx)
	if err != nil || len(state.Users) != 12 {
		t.Fatalf("persisted users: %d, %v", len(state.Users), err)
	}
	snapshot, err := services[1].Latest(ctx)
	if err != nil || snapshot.Version != 12 {
		t.Fatalf("policy: %+v, %v", snapshot, err)
	}
	audit, err := services[1].Audit(ctx)
	if err != nil || len(audit) != 12 {
		t.Fatalf("audit: %d, %v", len(audit), err)
	}
	addresses := domain.ResourceAddresses{netip.MustParsePrefix("10.1.0.1/32"), netip.MustParsePrefix("10.2.0.0/24")}
	if err := services[0].Update(ctx, "test", "resource.seed", func(s *domain.State) error {
		s.Resources = map[string]domain.ResourceAddresses{"a": addresses}
		s.Sites = map[string]domain.Site{"site-test": {ID: "site-test", Name: "Home", Enabled: true, Prefixes: []netip.Prefix{netip.MustParsePrefix("10.1.0.0/16"), netip.MustParsePrefix("10.2.0.0/16")}}}
		s.ResourceSites = map[string]string{"a": "site-test"}
		s.AccessVersion = 1
		s.Users[0].Admin = true
		s.Users[0].Modules = []domain.Module{domain.ModuleAccounts, domain.ModuleAudit}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	state, err = services[1].State(ctx)
	if err != nil || !slices.Equal(state.Resources["a"], addresses) {
		t.Fatalf("resource persistence: %v, %v", state.Resources, err)
	}
	if state.Sites["site-test"].Name != "Home" || state.ResourceSites["a"] != "site-test" {
		t.Fatal("site ownership not persisted")
	}
	if state.AccessVersion != 1 || !state.Users[0].Can(domain.ModuleAudit) || state.Users[0].Can(domain.ModuleVPN) {
		t.Fatal("module grants not persisted")
	}

}

func TestMultiAddressRepository(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "resources.db")
	db, err := store.Open(ctx, path)
	if err != nil {
		t.Fatal(err)
	}
	service := application.New(db)
	addresses := domain.ResourceAddresses{netip.MustParsePrefix("10.1.0.1/32"), netip.MustParsePrefix("10.2.0.0/24")}
	if err := service.Update(ctx, "test", "resource.seed", func(s *domain.State) error {
		s.Resources = map[string]domain.ResourceAddresses{"a": addresses}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	db.Close()
	db, err = store.Open(ctx, path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	state, err := application.New(db).State(ctx)
	if err != nil || !slices.Equal(state.Resources["a"], addresses) {
		t.Fatalf("round trip: %v, %v", state.Resources, err)
	}
}

func TestWireGuardRepository(t *testing.T) {
	ctx := context.Background()
	for _, backend := range []string{"sqlite", "postgres"} {
		t.Run(backend, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "wg.db")
			open := func() (*store.Store, error) {
				if backend == "postgres" {
					dsn := os.Getenv("OPENVPN_TEST_POSTGRES_DSN")
					if dsn == "" {
						t.Skip("requires dedicated PostgreSQL")
					}
					return store.OpenPostgres(ctx, dsn)
				}
				return store.Open(ctx, path)
			}
			db, err := open()
			if err != nil {
				t.Fatal(err)
			}
			expected := domain.WireGuardConfig{Enabled: true, Port: 51820, PublicHost: "vpn.example.com", TunnelNetwork: netip.MustParsePrefix("10.90.0.0/24"), MTU: 1420}
			err = db.Commit(ctx, "test", "wg.seed", func(s *domain.State, v uint64) (domain.Snapshot, error) {
				s.WireGuard = &expected
				s.Devices = append(s.Devices, domain.Device{ID: "wg-test", Protocol: domain.ProtocolWireGuard, Pending: true, PublicKey: "public-only"})
				return domain.Snapshot{Version: v}, nil
			})
			if err != nil {
				t.Fatal(err)
			}
			db.Close()
			db, err = open()
			if err != nil {
				t.Fatal(err)
			}
			defer db.Close()
			s, err := db.State(ctx)
			if err != nil || s.WireGuard == nil || !reflect.DeepEqual(*s.WireGuard, expected) {
				t.Fatalf("configuration roundtrip: %+v %v", s.WireGuard, err)
			}
			d := s.Devices[len(s.Devices)-1]
			if d.Protocol != domain.ProtocolWireGuard || d.PublicKey != "public-only" {
				t.Fatal("identity roundtrip")
			}
		})
	}
}
