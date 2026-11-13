package store_test

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"testing"

	"openvpn-management/internal/application"
	"openvpn-management/internal/domain"
	"openvpn-management/internal/store"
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
}
