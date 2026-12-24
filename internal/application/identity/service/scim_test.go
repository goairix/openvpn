package service_test

import (
	"context"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	idapp "github.com/goairix/openvpn/internal/application/identity/service"
	idmodel "github.com/goairix/openvpn/internal/domain/identity/model"
	"github.com/goairix/openvpn/internal/infrastructure/adapter/shared"
	idrepo "github.com/goairix/openvpn/internal/infrastructure/persistence/repository/identity"
	domain "github.com/goairix/openvpn/internal/infrastructure/persistence/statedoc"
	"github.com/goairix/openvpn/internal/infrastructure/persistence/store"
	"github.com/goairix/openvpn/internal/infrastructure/persistence/uow"
)

type countingPublisher struct{ count atomic.Int32 }

func (p *countingPublisher) Publish(context.Context) error {
	p.count.Add(1)
	return nil
}

func TestSCIMUserAndGroupProvisioningLifecycle(t *testing.T) {
	ctx := context.Background()
	db, err := store.Open(ctx, filepath.Join(t.TempDir(), "scim.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()

	// Seed a local admin account to verify SCIM never touches local accounts.
	if err := db.Commit(ctx, "system", "init", func(s *domain.State, v uint64) (domain.Snapshot, error) {
		s.Users = []domain.User{{ID: "local:admin", Username: "admin", Admin: true, SuperAdmin: true, Enabled: true}}
		return domain.Snapshot{Version: v}, nil
	}); err != nil {
		t.Fatal(err)
	}

	committer := uow.NewPolicyCommitter(db, func(_ *domain.State, v uint64) (domain.Snapshot, error) {
		return domain.Snapshot{Version: v}, nil
	})
	pub := &countingPublisher{}
	svc := idapp.NewSCIMService(
		idrepo.NewSCIMRepository(committer),
		committer,
		shared.NewCryptoIDGenerator(),
		nil,
		nil,
		pub,
		nil,
	)

	// 1. Rotate token + enable SCIM.
	issued, err := svc.RotateToken(ctx, "local:admin")
	if err != nil || !strings.HasPrefix(issued.Token, idmodel.SCIMTokenPrefix) {
		t.Fatalf("RotateToken failed: %+v err=%v", issued, err)
	}
	if _, err := svc.SaveConfig(ctx, "local:admin", true, "scim"); err != nil {
		t.Fatalf("SaveConfig failed: %v", err)
	}
	src, ok, err := svc.Authenticate(ctx, issued.Token)
	if err != nil || !ok || src != "scim" {
		t.Fatalf("Authenticate failed: src=%q ok=%v err=%v", src, ok, err)
	}

	// 2. Create SCIM user and verify non-admin + filterable.
	u, err := svc.CreateUser(ctx, src, idmodel.SCIMUser{
		ExternalID:  "okta-u-1",
		UserName:    "bob@corp.test",
		DisplayName: "Bob",
	})
	if err != nil || u.ID == "" {
		t.Fatalf("CreateUser failed: %+v err=%v", u, err)
	}
	list, err := svc.ListUsers(ctx, src, `userName eq "bob@corp.test"`, 1, 50)
	if err != nil || list.TotalResults != 1 {
		t.Fatalf("ListUsers filter failed: %+v err=%v", list, err)
	}

	// 3. Create SCIM group + add/remove member via PatchOp.
	grp, err := svc.CreateGroup(ctx, src, idmodel.SCIMGroup{
		ExternalID:  "okta-g-eng",
		DisplayName: "Engineering",
		Members:     []idmodel.SCIMGroupMember{{Value: u.ID}},
	})
	if err != nil || len(grp.Members) != 1 {
		t.Fatalf("CreateGroup failed: %+v err=%v", grp, err)
	}
	grpPatched, err := svc.PatchGroup(ctx, src, grp.ID, idmodel.SCIMPatchRequest{
		Operations: []idmodel.SCIMPatchOperation{
			{Op: "remove", Path: `members[value eq "` + u.ID + `"]`},
		},
	})
	if err != nil || len(grpPatched.Members) != 0 {
		t.Fatalf("PatchGroup remove member failed: %+v err=%v", grpPatched, err)
	}

	// 4. Patch user active=false triggers publish revocation; DeleteUser marks Deleted; local:admin untouched.
	deactivated, err := svc.PatchUser(ctx, src, u.ID, idmodel.SCIMPatchRequest{
		Operations: []idmodel.SCIMPatchOperation{{Op: "replace", Path: "active", Value: false}},
	})
	if err != nil || deactivated.Active == nil || *deactivated.Active {
		t.Fatalf("PatchUser deactivate failed: %+v err=%v", deactivated, err)
	}
	if err := svc.DeleteUser(ctx, src, u.ID); err != nil {
		t.Fatalf("DeleteUser failed: %v", err)
	}
	if err := svc.DeleteUser(ctx, src, "local:admin"); err == nil {
		t.Fatalf("SCIM must never delete local:admin")
	}
	st, err := db.State(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if !st.User("local:admin").IsSuperAdmin() {
		t.Fatalf("local:admin was unexpectedly modified")
	}
	if pub.count.Load() < 4 {
		t.Fatalf("expected policy publish on SCIM mutations, got %d", pub.count.Load())
	}
}
