package service

import (
	"context"
	"errors"
	"path/filepath"
	"sync"
	"sync/atomic"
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

func setupJITTestEnv(t *testing.T) (*AccessRequestService, *ResourceService, *GrantService, *store.Store) {
	t.Helper()
	ctx := context.Background()
	db, err := store.Open(ctx, filepath.Join(t.TempDir(), "jit.db"))
	if err != nil {
		t.Fatalf("open sqlite: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })

	if err := db.Commit(ctx, "system", "init", func(state *domain.State, v uint64) (domain.Snapshot, error) {
		state.Users = []domain.User{
			{ID: "local:admin", Username: "admin", DisplayName: "Admin", Admin: true, SuperAdmin: true, Enabled: true},
			{ID: "local:alice", Username: "alice", DisplayName: "Alice", Enabled: true},
			{ID: "local:owner1", Username: "owner1", DisplayName: "Owner 1", Enabled: true},
			{ID: "local:owner2", Username: "owner2", DisplayName: "Owner 2", Enabled: true},
			{ID: "local:bob", Username: "bob", DisplayName: "Bob", Enabled: true},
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
	reqRepo := accessrepo.NewAccessRequestRepository(db)
	catRepo := accessrepo.NewRequestCatalogRepository(committer)
	ids := sharedadapter.NewCryptoIDGenerator()
	clock := sharedadapter.NewSystemClock()

	resSvc := NewResourceService(resRepo, grantRepo, committer, ids)
	grantSvc := NewGrantService(resRepo, grantRepo, committer, clock)
	reqSvc := NewAccessRequestService(reqRepo, catRepo, govRepo, committer, nil, nil, ids, clock)
	return reqSvc, resSvc, grantSvc, db
}

func TestJIT_RequestableCatalogAndGuards(t *testing.T) {
	reqSvc, resSvc, _, _ := setupJITTestEnv(t)
	ctx := context.Background()

	resOpen, err := resSvc.Save(ctx, "local:admin", command.SaveResourceCommand{
		Name:      "Prod DB",
		Addresses: []string{"10.99.0.10/32"},
		Ports:     []string{"tcp:5432"},
		Meta: &accessmodel.ResourceMeta{
			Description:      "核心数据库",
			Tags:             []string{"prod", "db"},
			OwnerIDs:         []string{"local:owner1", "local:owner2"},
			Requestable:      true,
			MaxGrantTTLHours: 4,
			RequireStepUp:    true,
		},
	})
	if err != nil {
		t.Fatalf("save resOpen: %v", err)
	}
	resHidden, err := resSvc.Save(ctx, "local:admin", command.SaveResourceCommand{
		Name:      "Hidden Secret",
		Addresses: []string{"10.99.0.99/32"},
	})
	if err != nil {
		t.Fatalf("save resHidden: %v", err)
	}

	catalog, err := reqSvc.ListRequestable(ctx, "local:alice")
	if err != nil {
		t.Fatalf("ListRequestable: %v", err)
	}
	if len(catalog) != 1 || catalog[0].TargetID != resOpen || catalog[0].MaxGrantTTLHours != 4 || !catalog[0].RequireStepUp {
		t.Fatalf("unexpected catalog: %+v", catalog)
	}

	// Requesting hidden resource rejected.
	alice := valueobject.Actor{ID: "local:alice", Username: "alice"}
	if _, err := reqSvc.Submit(ctx, alice, command.SubmitAccessRequestCommand{
		TargetKind:      accessmodel.TargetResource,
		TargetID:        resHidden,
		DurationMinutes: 60,
		Reason:          "need access",
	}); !errors.Is(err, accesserr.ErrInvalidAccessRequest) {
		t.Fatalf("expected ErrInvalidAccessRequest for hidden resource, got %v", err)
	}

	// Exceeding MaxGrantTTLHours rejected.
	if _, err := reqSvc.Submit(ctx, alice, command.SubmitAccessRequestCommand{
		TargetKind:      accessmodel.TargetResource,
		TargetID:        resOpen,
		DurationMinutes: 5 * 60,
		Reason:          "too long",
	}); !errors.Is(err, accesserr.ErrInvalidAccessRequest) {
		t.Fatalf("expected ErrInvalidAccessRequest for exceeding max TTL, got %v", err)
	}

	// Valid submission succeeds; duplicate pending submission returns conflict.
	req, err := reqSvc.Submit(ctx, alice, command.SubmitAccessRequestCommand{
		TargetKind:      accessmodel.TargetResource,
		TargetID:        resOpen,
		DurationMinutes: 120,
		Reason:          "排查线上慢查询",
	})
	if err != nil {
		t.Fatalf("Submit: %v", err)
	}
	if _, err := reqSvc.Submit(ctx, alice, command.SubmitAccessRequestCommand{
		TargetKind:      accessmodel.TargetResource,
		TargetID:        resOpen,
		DurationMinutes: 60,
		Reason:          "dup",
	}); !errors.Is(err, accesserr.ErrAccessRequestConflict) {
		t.Fatalf("expected conflict on duplicate pending request, got %v", err)
	}

	// Non-owner bob cannot approve.
	bob := valueobject.Actor{ID: "local:bob", Username: "bob"}
	if _, _, err := reqSvc.Decide(ctx, bob, false, command.DecideAccessRequestCommand{
		RequestID: req.ID,
		Approve:   true,
	}); !errors.Is(err, accesserr.ErrApprovalForbidden) {
		t.Fatalf("expected ErrApprovalForbidden for non-owner, got %v", err)
	}

	// Owner1 submitting own request cannot self-approve!
	owner1 := valueobject.Actor{ID: "local:owner1", Username: "owner1"}
	selfReq, err := reqSvc.Submit(ctx, owner1, command.SubmitAccessRequestCommand{
		TargetKind:      accessmodel.TargetResource,
		TargetID:        resOpen,
		DurationMinutes: 60,
		Reason:          "self test",
	})
	if err != nil {
		t.Fatalf("owner1 submit: %v", err)
	}
	if _, _, err := reqSvc.Decide(ctx, owner1, true, command.DecideAccessRequestCommand{
		RequestID: selfReq.ID,
		Approve:   true,
	}); !errors.Is(err, accesserr.ErrSelfApprovalForbidden) {
		t.Fatalf("expected ErrSelfApprovalForbidden, got %v", err)
	}

	// Concurrent approval race: 10 goroutines race to approve alice's request -> exactly 1 wins!
	var wins atomic.Int32
	var conflicts atomic.Int32
	var wg sync.WaitGroup
	for i := 0; i < 10; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			actor := valueobject.Actor{ID: "local:owner1", Username: "owner1"}
			if idx%2 == 1 {
				actor = valueobject.Actor{ID: "local:owner2", Username: "owner2"}
			}
			_, approved, err := reqSvc.Decide(ctx, actor, false, command.DecideAccessRequestCommand{
				RequestID: req.ID,
				Approve:   true,
				Comment:   "LGTM",
			})
			if err == nil && approved {
				wins.Add(1)
			} else if errors.Is(err, accesserr.ErrAccessRequestConflict) {
				conflicts.Add(1)
			} else {
				t.Errorf("unexpected error in concurrent Decide: %v", err)
			}
		}(i)
	}
	wg.Wait()
	if wins.Load() != 1 || conflicts.Load() != 9 {
		t.Fatalf("expected 1 win and 9 conflicts, got wins=%d conflicts=%d", wins.Load(), conflicts.Load())
	}
}

func TestJIT_ApproveDoesNotShortenExistingPermanentGrant(t *testing.T) {
	reqSvc, resSvc, grantSvc, db := setupJITTestEnv(t)
	ctx := context.Background()

	resID, _ := resSvc.Save(ctx, "local:admin", command.SaveResourceCommand{
		Name:      "Perm Res",
		Addresses: []string{"10.10.2.1/32"},
		Meta:      &accessmodel.ResourceMeta{Requestable: true, OwnerIDs: []string{"local:owner1"}},
	})
	if err := grantSvc.Add(ctx, "local:admin", command.AddGrantCommand{
		Kind:       accessmodel.UserSubject,
		SubjectID:  "local:alice",
		ResourceID: resID,
	}); err != nil {
		t.Fatalf("add permanent grant: %v", err)
	}

	req, err := reqSvc.Submit(ctx, valueobject.Actor{ID: "local:alice", Username: "alice"}, command.SubmitAccessRequestCommand{
		TargetKind:      accessmodel.TargetResource,
		TargetID:        resID,
		DurationMinutes: 60,
		Reason:          "test",
	})
	if err != nil {
		t.Fatalf("submit: %v", err)
	}
	_, approved, err := reqSvc.Decide(ctx, valueobject.Actor{ID: "local:owner1", Username: "owner1"}, false, command.DecideAccessRequestCommand{
		RequestID: req.ID,
		Approve:   true,
	})
	if err != nil || !approved {
		t.Fatalf("approve failed: approved=%v err=%v", approved, err)
	}
	st, _ := db.State(ctx)
	for _, g := range st.Grants {
		if g.SubjectID == "local:alice" && g.ResourceID == resID && g.ExpiresAt != nil {
			t.Fatalf("permanent grant was downgraded to TTL %v", g.ExpiresAt)
		}
	}
	_ = time.Second
}
