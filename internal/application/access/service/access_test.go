package service

import (
	"context"
	"errors"
	"net/netip"
	"path/filepath"
	"testing"
	"time"

	"github.com/goairix/openvpn/internal/application/access/dto/command"
	accesserr "github.com/goairix/openvpn/internal/domain/access/errors"
	accessmodel "github.com/goairix/openvpn/internal/domain/access/model"
	sharedadapter "github.com/goairix/openvpn/internal/infrastructure/adapter/shared"
	accessrepo "github.com/goairix/openvpn/internal/infrastructure/persistence/repository/access"
	domain "github.com/goairix/openvpn/internal/infrastructure/persistence/statedoc"
	"github.com/goairix/openvpn/internal/infrastructure/persistence/store"
	"github.com/goairix/openvpn/internal/infrastructure/persistence/uow"
)

func setupAccessTestEnv(t *testing.T) (*ResourceService, *GrantService, *SimulateService, *store.Store) {
	t.Helper()
	ctx := context.Background()
	db, err := store.Open(ctx, filepath.Join(t.TempDir(), "access.db"))
	if err != nil {
		t.Fatalf("open sqlite: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })

	if err := db.Commit(ctx, "system", "init", func(state *domain.State, v uint64) (domain.Snapshot, error) {
		state.Users = []domain.User{
			{ID: "local:admin", Username: "admin", DisplayName: "Admin", Admin: true, SuperAdmin: true, Enabled: true},
			{ID: "local:alice", Username: "alice", DisplayName: "Alice", Enabled: true},
		}
		state.Sites = map[string]domain.Site{
			"site-tunnel": {
				ID:            "site-tunnel",
				Name:          "Tunnel Node",
				Protocol:      domain.ProtocolWireGuard,
				AccessMode:    domain.SiteAccessTunnel,
				TunnelAddress: netip.MustParseAddr("10.200.0.10"),
				Enabled:       true,
			},
		}
		return domain.Snapshot{Version: v}, nil
	}); err != nil {
		t.Fatalf("seed state: %v", err)
	}

	committer := uow.NewPolicyCommitter(db, func(_ *domain.State, v uint64) (domain.Snapshot, error) {
		return domain.Snapshot{Version: v}, nil
	})
	resRepo := accessrepo.NewResourceRepository(committer)
	grantRepo := accessrepo.NewGrantRepository(committer)
	ids := sharedadapter.NewCryptoIDGenerator()
	clock := sharedadapter.NewSystemClock()

	return NewResourceService(resRepo, grantRepo, committer, ids),
		NewGrantService(resRepo, grantRepo, committer, clock),
		NewSimulateService(grantRepo, nil, clock, nil, nil, nil),
		db
}

func TestResourceSaveTunnelSiteEnforcesSingleSlash32(t *testing.T) {
	resSvc, _, _, db := setupAccessTestEnv(t)
	ctx := context.Background()

	// Empty addresses auto-fill node tunnel /32.
	id, err := resSvc.Save(ctx, "local:admin", command.SaveResourceCommand{
		Name:   "Node SSH",
		SiteID: "site-tunnel",
		Ports:  []string{"tcp:22"},
	})
	if err != nil {
		t.Fatalf("save tunnel resource: %v", err)
	}
	st, _ := db.State(ctx)
	if len(st.Resources[id]) != 1 || st.Resources[id][0] != netip.MustParsePrefix("10.200.0.10/32") {
		t.Fatalf("expected auto-filled tunnel /32, got %v", st.Resources[id])
	}

	// Wrong address on tunnel site must be rejected.
	_, err = resSvc.Save(ctx, "local:admin", command.SaveResourceCommand{
		Name:      "Wrong",
		SiteID:    "site-tunnel",
		Addresses: []string{"10.200.0.11/32"},
	})
	if !errors.Is(err, accesserr.ErrTunnelResourceMismatch) {
		t.Fatalf("expected ErrTunnelResourceMismatch, got %v", err)
	}
}

func TestResourceRemoveCascadesGrants(t *testing.T) {
	resSvc, grantSvc, _, db := setupAccessTestEnv(t)
	ctx := context.Background()

	id, err := resSvc.Save(ctx, "local:admin", command.SaveResourceCommand{
		Name:      "App",
		Addresses: []string{"10.10.0.0/24"},
	})
	if err != nil {
		t.Fatalf("save resource: %v", err)
	}
	if err := grantSvc.Add(ctx, "local:admin", command.AddGrantCommand{
		Kind:       accessmodel.UserSubject,
		SubjectID:  "local:alice",
		ResourceID: id,
	}); err != nil {
		t.Fatalf("add grant: %v", err)
	}
	if err := resSvc.Remove(ctx, "local:admin", id); err != nil {
		t.Fatalf("remove resource: %v", err)
	}
	st, _ := db.State(ctx)
	if len(st.Grants) != 0 || len(st.Resources) != 0 {
		t.Fatalf("expected resource and grants removed, got res=%v grants=%v", st.Resources, st.Grants)
	}
}

func TestGrantAddEnforces365DayMaxAndTargetExistence(t *testing.T) {
	resSvc, grantSvc, _, _ := setupAccessTestEnv(t)
	ctx := context.Background()

	id, err := resSvc.Save(ctx, "local:admin", command.SaveResourceCommand{
		Name:      "DB",
		Addresses: []string{"10.20.0.5/32"},
	})
	if err != nil {
		t.Fatalf("save resource: %v", err)
	}

	past := time.Now().UTC().Add(-time.Minute)
	if err := grantSvc.Add(ctx, "local:admin", command.AddGrantCommand{
		Kind:       accessmodel.UserSubject,
		SubjectID:  "local:alice",
		ResourceID: id,
		ExpiresAt:  &past,
	}); !errors.Is(err, accesserr.ErrInvalidGrantExpiry) {
		t.Fatalf("expected past expiry error, got %v", err)
	}

	tooFar := time.Now().UTC().Add(366 * 24 * time.Hour)
	if err := grantSvc.Add(ctx, "local:admin", command.AddGrantCommand{
		Kind:       accessmodel.UserSubject,
		SubjectID:  "local:alice",
		ResourceID: id,
		ExpiresAt:  &tooFar,
	}); !errors.Is(err, accesserr.ErrInvalidGrantExpiry) {
		t.Fatalf("expected >365d expiry error, got %v", err)
	}

	if err := grantSvc.Add(ctx, "local:admin", command.AddGrantCommand{
		Kind:       accessmodel.UserSubject,
		SubjectID:  "local:missing",
		ResourceID: id,
	}); !errors.Is(err, accesserr.ErrSubjectNotFound) {
		t.Fatalf("expected ErrSubjectNotFound, got %v", err)
	}
}

func TestExpireGrantsRemovesExpiredOnly(t *testing.T) {
	resSvc, grantSvc, _, db := setupAccessTestEnv(t)
	ctx := context.Background()

	id1, _ := resSvc.Save(ctx, "local:admin", command.SaveResourceCommand{Name: "R1", Addresses: []string{"10.1.0.1/32"}})
	id2, _ := resSvc.Save(ctx, "local:admin", command.SaveResourceCommand{Name: "R2", Addresses: []string{"10.1.0.2/32"}})

	soon := time.Now().UTC().Add(10 * time.Minute)
	later := time.Now().UTC().Add(2 * time.Hour)
	if err := grantSvc.Add(ctx, "local:admin", command.AddGrantCommand{Kind: accessmodel.UserSubject, SubjectID: "local:alice", ResourceID: id1, ExpiresAt: &soon}); err != nil {
		t.Fatalf("add grant 1: %v", err)
	}
	if err := grantSvc.Add(ctx, "local:admin", command.AddGrantCommand{Kind: accessmodel.UserSubject, SubjectID: "local:alice", ResourceID: id2, ExpiresAt: &later}); err != nil {
		t.Fatalf("add grant 2: %v", err)
	}

	expired, err := grantSvc.Expire(ctx, time.Now().UTC().Add(30*time.Minute))
	if err != nil || expired != 1 {
		t.Fatalf("expected 1 expired grant, got %d err=%v", expired, err)
	}
	st, _ := db.State(ctx)
	if len(st.Grants) != 1 || st.Grants[0].ResourceID != id2 {
		t.Fatalf("expected only id2 remaining, got %+v", st.Grants)
	}
}
