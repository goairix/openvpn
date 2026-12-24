package service

import (
	"context"
	"errors"
	"path/filepath"
	"slices"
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

func setupGovernanceTestEnv(t *testing.T) (*ResourceService, *GrantService, *GovernanceService, *store.Store) {
	t.Helper()
	ctx := context.Background()
	db, err := store.Open(ctx, filepath.Join(t.TempDir(), "gov.db"))
	if err != nil {
		t.Fatalf("open sqlite: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })

	if err := db.Commit(ctx, "system", "init", func(state *domain.State, v uint64) (domain.Snapshot, error) {
		state.Users = []domain.User{
			{ID: "local:admin", Username: "admin", DisplayName: "Admin", Admin: true, SuperAdmin: true, Enabled: true},
			{ID: "local:alice", Username: "alice", DisplayName: "Alice", Enabled: true},
			{ID: "local:owner", Username: "owner", DisplayName: "Owner", Enabled: true},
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
	govRepo := accessrepo.NewGovernanceRepository(committer)
	ids := sharedadapter.NewCryptoIDGenerator()
	clock := sharedadapter.NewSystemClock()

	return NewResourceService(resRepo, grantRepo, committer, ids),
		NewGrantService(resRepo, grantRepo, committer, clock),
		NewGovernanceService(resRepo, grantRepo, govRepo, committer, ids, clock),
		db
}

func TestGovernance_ResourceGroupLifecycleAndCascades(t *testing.T) {
	resSvc, grantSvc, govSvc, db := setupGovernanceTestEnv(t)
	ctx := context.Background()

	res1, err := resSvc.Save(ctx, "local:admin", command.SaveResourceCommand{
		Name:      "Prod DB",
		Addresses: []string{"10.10.1.10/32"},
		Meta: &accessmodel.ResourceMeta{
			Description:      "Primary PostgreSQL",
			Tags:             []string{"Prod", "DB", "prod"},
			OwnerIDs:         []string{"local:owner"},
			Requestable:      true,
			MaxGrantTTLHours: 8,
			RequireStepUp:    true,
		},
	})
	if err != nil {
		t.Fatalf("save res1 with meta: %v", err)
	}
	res2, err := resSvc.Save(ctx, "local:admin", command.SaveResourceCommand{
		Name:      "Prod Cache",
		Addresses: []string{"10.10.1.11/32"},
	})
	if err != nil {
		t.Fatalf("save res2: %v", err)
	}

	// Non-existent owner must fail validation.
	if _, err := resSvc.Save(ctx, "local:admin", command.SaveResourceCommand{
		Name:      "Bad Owner",
		Addresses: []string{"10.10.1.12/32"},
		Meta:      &accessmodel.ResourceMeta{OwnerIDs: []string{"local:nobody"}},
	}); !errors.Is(err, accesserr.ErrInvalidResourceMeta) {
		t.Fatalf("expected ErrInvalidResourceMeta for unknown owner, got %v", err)
	}

	grp, err := govSvc.SaveGroup(ctx, "local:admin", command.SaveResourceGroupCommand{
		Name:        "生产核心组",
		ResourceIDs: []string{res1, res2},
		Tags:        []string{"PROD"},
		OwnerIDs:    []string{"local:owner"},
		Requestable: true,
	})
	if err != nil {
		t.Fatalf("SaveGroup: %v", err)
	}

	// Duplicate group name rejected.
	if _, err := govSvc.SaveGroup(ctx, "local:admin", command.SaveResourceGroupCommand{
		Name: "生产核心组",
	}); !errors.Is(err, accesserr.ErrDuplicateResourceGroup) {
		t.Fatalf("expected ErrDuplicateResourceGroup, got %v", err)
	}

	// Grant group to alice and direct res1 to alice; SetUserResources must preserve the direct group grant!
	if err := grantSvc.Add(ctx, "local:admin", command.AddGrantCommand{
		Kind:       accessmodel.UserSubject,
		SubjectID:  "local:alice",
		TargetKind: accessmodel.TargetGroup,
		ResourceID: grp.ID,
	}); err != nil {
		t.Fatalf("Add group grant: %v", err)
	}
	if err := grantSvc.SetUserResources(ctx, "local:admin", "local:alice", []string{res1}); err != nil {
		t.Fatalf("SetUserResources: %v", err)
	}
	st, _ := db.State(ctx)
	hasGroupGrant := slices.ContainsFunc(st.Grants, func(g domain.Grant) bool {
		return g.Kind == domain.UserSubject && g.SubjectID == "local:alice" && g.TargetKind == domain.TargetGroup && g.ResourceID == grp.ID
	})
	if !hasGroupGrant {
		t.Fatalf("SetUserResources dropped direct TargetGroup grant: %+v", st.Grants)
	}

	// Deleting res2 cascades removal from group.ResourceIDs.
	if err := resSvc.Remove(ctx, "local:admin", res2); err != nil {
		t.Fatalf("Remove res2: %v", err)
	}
	st, _ = db.State(ctx)
	if slices.Contains(st.ResourceGroups[grp.ID].ResourceIDs, res2) {
		t.Fatalf("expected res2 removed from group after resource deletion")
	}

	// Deleting group cascades removal of group grant.
	if err := govSvc.DeleteGroup(ctx, "local:admin", grp.ID); err != nil {
		t.Fatalf("DeleteGroup: %v", err)
	}
	st, _ = db.State(ctx)
	if slices.ContainsFunc(st.Grants, func(g domain.Grant) bool { return g.TargetKind == domain.TargetGroup && g.ResourceID == grp.ID }) {
		t.Fatalf("expected group grant deleted when group deleted")
	}
}

func TestGovernance_ApplyTemplatePreservesLongerAndPermanentTTL(t *testing.T) {
	resSvc, grantSvc, govSvc, db := setupGovernanceTestEnv(t)
	ctx := context.Background()

	resPerm, _ := resSvc.Save(ctx, "local:admin", command.SaveResourceCommand{Name: "Perm", Addresses: []string{"10.1.0.1/32"}})
	resLong, _ := resSvc.Save(ctx, "local:admin", command.SaveResourceCommand{Name: "Long", Addresses: []string{"10.1.0.2/32"}})
	resNew, _ := resSvc.Save(ctx, "local:admin", command.SaveResourceCommand{Name: "New", Addresses: []string{"10.1.0.3/32"}})

	// Give alice a permanent grant on resPerm and a 48h grant on resLong.
	if err := grantSvc.Add(ctx, "local:admin", command.AddGrantCommand{
		Kind:       accessmodel.UserSubject,
		SubjectID:  "local:alice",
		ResourceID: resPerm,
	}); err != nil {
		t.Fatalf("add perm: %v", err)
	}
	longExp := time.Now().UTC().Add(48 * time.Hour)
	if err := grantSvc.Add(ctx, "local:admin", command.AddGrantCommand{
		Kind:       accessmodel.UserSubject,
		SubjectID:  "local:alice",
		ResourceID: resLong,
		ExpiresAt:  &longExp,
	}); err != nil {
		t.Fatalf("add long: %v", err)
	}

	tmpl, err := govSvc.SaveTemplate(ctx, "local:admin", command.SaveAccessTemplateCommand{
		Name:            "研发临时包",
		ResourceIDs:     []string{resPerm, resLong, resNew},
		DefaultTTLHours: 4,
	})
	if err != nil {
		t.Fatalf("SaveTemplate: %v", err)
	}

	applied, err := govSvc.ApplyTemplate(ctx, "local:admin", command.ApplyAccessTemplateCommand{
		TemplateID:  tmpl.ID,
		SubjectKind: accessmodel.UserSubject,
		SubjectID:   "local:alice",
	})
	if err != nil {
		t.Fatalf("ApplyTemplate: %v", err)
	}
	if applied != 3 {
		t.Fatalf("expected 3 grants processed, got %d", applied)
	}

	st, _ := db.State(ctx)
	byRes := map[string]domain.Grant{}
	for _, g := range st.Grants {
		if g.Kind == domain.UserSubject && g.SubjectID == "local:alice" {
			byRes[g.ResourceID] = g
		}
	}
	if byRes[resPerm].ExpiresAt != nil {
		t.Fatalf("permanent grant must not be downgraded to TTL, got %v", byRes[resPerm].ExpiresAt)
	}
	if byRes[resLong].ExpiresAt == nil || !byRes[resLong].ExpiresAt.Equal(longExp) {
		t.Fatalf("48h grant must not be shortened to 4h, got %v", byRes[resLong].ExpiresAt)
	}
	if byRes[resNew].ExpiresAt == nil || byRes[resNew].TemplateID != tmpl.ID {
		t.Fatalf("new grant should receive 4h TTL and TemplateID, got %+v", byRes[resNew])
	}
}
