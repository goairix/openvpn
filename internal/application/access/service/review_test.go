package service

import (
	"context"
	"errors"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/goairix/openvpn/internal/application/access/dto/command"
	accesserr "github.com/goairix/openvpn/internal/domain/access/errors"
	accessmodel "github.com/goairix/openvpn/internal/domain/access/model"
	"github.com/goairix/openvpn/internal/domain/shared/valueobject"
	sharedadapter "github.com/goairix/openvpn/internal/infrastructure/adapter/shared"
	accessrepo "github.com/goairix/openvpn/internal/infrastructure/persistence/repository/access"
	domain "github.com/goairix/openvpn/internal/infrastructure/persistence/statedoc"
	"github.com/goairix/openvpn/internal/infrastructure/persistence/store"
	"github.com/goairix/openvpn/internal/infrastructure/persistence/uow"
)

func setupReviewTestEnv(t *testing.T) (*ReviewService, *ResourceService, *GrantService, *store.Store) {
	t.Helper()
	ctx := context.Background()
	db, err := store.Open(ctx, filepath.Join(t.TempDir(), "review.db"))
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
	catRepo := accessrepo.NewRequestCatalogRepository(committer)
	revRepo := accessrepo.NewReviewRepository(db)
	ids := sharedadapter.NewCryptoIDGenerator()
	clock := sharedadapter.NewSystemClock()

	resSvc := NewResourceService(resRepo, grantRepo, committer, ids)
	grantSvc := NewGrantService(resRepo, grantRepo, committer, clock)
	revSvc := NewReviewService(revRepo, catRepo, grantSvc, nil, nil, ids, clock)
	return revSvc, resSvc, grantSvc, db
}

func TestReview_CampaignDecisionsSelfGuardAndCSVSanitization(t *testing.T) {
	revSvc, resSvc, grantSvc, db := setupReviewTestEnv(t)
	ctx := context.Background()

	res1, _ := resSvc.Save(ctx, "local:admin", command.SaveResourceCommand{
		Name:      "Prod Core",
		Addresses: []string{"10.10.0.1/32"},
		Meta:      &accessmodel.ResourceMeta{OwnerIDs: []string{"local:owner"}},
	})
	res2, _ := resSvc.Save(ctx, "local:admin", command.SaveResourceCommand{
		Name:      "Staging",
		Addresses: []string{"10.10.0.2/32"},
		Meta:      &accessmodel.ResourceMeta{OwnerIDs: []string{"local:owner"}},
	})
	_ = grantSvc.Add(ctx, "local:admin", command.AddGrantCommand{
		Kind:       accessmodel.UserSubject,
		SubjectID:  "local:alice",
		ResourceID: res1,
	})
	_ = grantSvc.Add(ctx, "local:admin", command.AddGrantCommand{
		Kind:       accessmodel.UserSubject,
		SubjectID:  "local:owner",
		ResourceID: res2,
	})
	shortExp := time.Now().UTC().Add(48 * time.Hour)
	_ = grantSvc.Add(ctx, "local:admin", command.AddGrantCommand{
		Kind:       accessmodel.UserSubject,
		SubjectID:  "local:alice",
		ResourceID: res2,
		ExpiresAt:  &shortExp,
	})

	detail, err := revSvc.CreateCampaign(ctx, "local:admin", command.CreateReviewCampaignCommand{
		Name:      "2026 Q4 复核",
		ScopeKind: accessmodel.ReviewScopeAllPermanent,
		DueAt:     time.Now().UTC().Add(14 * 24 * time.Hour),
	})
	if err != nil {
		t.Fatalf("CreateCampaign: %v", err)
	}
	// Short 48h grant must be excluded from all_permanent; 2 permanent grants included.
	if len(detail.Items) != 2 {
		t.Fatalf("expected 2 permanent review items, got %d", len(detail.Items))
	}

	var aliceItem, ownerItem accessmodel.ReviewItem
	for _, it := range detail.Items {
		if it.SubjectID == "local:alice" {
			aliceItem = it
		} else {
			ownerItem = it
		}
	}

	// Owner cannot self-review own direct grant!
	ownerActor := valueobject.Actor{ID: "local:owner", Username: "owner"}
	if _, _, err := revSvc.DecideItem(ctx, ownerActor, false, command.DecideReviewItemCommand{
		ItemID:   ownerItem.ID,
		Decision: accessmodel.ReviewDecisionKeep,
	}); !errors.Is(err, accesserr.ErrSelfReviewForbidden) {
		t.Fatalf("expected ErrSelfReviewForbidden, got %v", err)
	}

	// Owner revokes alice's grant with formula-like comment -> immediately revoked + CSV sanitized.
	_, changed, err := revSvc.DecideItem(ctx, ownerActor, false, command.DecideReviewItemCommand{
		ItemID:   aliceItem.ID,
		Decision: accessmodel.ReviewDecisionRevoke,
		Comment:  "  =CMD('calc')",
	})
	if err != nil || !changed {
		t.Fatalf("expected revoke success with policyChanged=true, got changed=%v err=%v", changed, err)
	}
	st, _ := db.State(ctx)
	for _, g := range st.Grants {
		if g.SubjectID == "local:alice" && g.ResourceID == res1 {
			t.Fatalf("expected alice grant on res1 immediately revoked")
		}
	}

	// Admin keeps owner's grant -> campaign auto-completes!
	adminActor := valueobject.Actor{ID: "local:admin", Username: "admin"}
	_, changed, err = revSvc.DecideItem(ctx, adminActor, true, command.DecideReviewItemCommand{
		ItemID:   ownerItem.ID,
		Decision: accessmodel.ReviewDecisionKeep,
	})
	if err != nil || changed {
		t.Fatalf("expected keep success with policyChanged=false, got changed=%v err=%v", changed, err)
	}
	finalDetail, err := revSvc.CampaignDetail(ctx, detail.Campaign.ID)
	if err != nil || finalDetail.Campaign.Status != accessmodel.ReviewCampaignCompleted {
		t.Fatalf("expected campaign auto-completed, got %+v err=%v", finalDetail.Campaign, err)
	}

	csvBytes, _, err := revSvc.ExportCampaign(ctx, detail.Campaign.ID, "csv")
	if err != nil {
		t.Fatalf("ExportCampaign CSV: %v", err)
	}
	if !strings.Contains(string(csvBytes), "'=CMD('calc')") {
		t.Fatalf("expected formula-injection neutralization in CSV export, got:\n%s", string(csvBytes))
	}
	if got := sanitizeCSVCell("  =SUM(A1)"); got != "'  =SUM(A1)" {
		t.Fatalf("expected leading-whitespace formula sanitized, got %q", got)
	}
}

func TestReview_OverdueAutoRevoke(t *testing.T) {
	revSvc, resSvc, grantSvc, db := setupReviewTestEnv(t)
	ctx := context.Background()

	res1, _ := resSvc.Save(ctx, "local:admin", command.SaveResourceCommand{Name: "Overdue Res", Addresses: []string{"10.10.9.1/32"}})
	_ = grantSvc.Add(ctx, "local:admin", command.AddGrantCommand{Kind: accessmodel.UserSubject, SubjectID: "local:alice", ResourceID: res1})

	due := time.Now().UTC().Add(2 * time.Second)
	detail, err := revSvc.CreateCampaign(ctx, "local:admin", command.CreateReviewCampaignCommand{
		Name:                "Auto Revoke Test",
		ScopeKind:           accessmodel.ReviewScopeAll,
		DueAt:               due,
		AutoRevokeOnOverdue: true,
	})
	if err != nil {
		t.Fatalf("CreateCampaign: %v", err)
	}

	// Simulate time past due_at.
	n, err := revSvc.ProcessSchedule(ctx, due.Add(time.Minute), true)
	if err != nil || n != 1 {
		t.Fatalf("expected 1 auto-revoked grant, got n=%d err=%v", n, err)
	}
	st, _ := db.State(ctx)
	if len(st.Grants) != 0 {
		t.Fatalf("expected grant auto-revoked on overdue, got %+v", st.Grants)
	}
	after, _ := revSvc.CampaignDetail(ctx, detail.Campaign.ID)
	if after.Campaign.Status != accessmodel.ReviewCampaignCompleted {
		t.Fatalf("expected campaign completed after overdue auto-revoke, got %s", after.Campaign.Status)
	}
}
