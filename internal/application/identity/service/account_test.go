package service

import (
	"context"
	"errors"
	"path/filepath"
	"testing"

	"github.com/goairix/openvpn/internal/application/identity/dto/command"
	iderr "github.com/goairix/openvpn/internal/domain/identity/errors"
	idmodel "github.com/goairix/openvpn/internal/domain/identity/model"
	idsvc "github.com/goairix/openvpn/internal/domain/identity/service"
	"github.com/goairix/openvpn/internal/domain/shared/valueobject"
	idadapter "github.com/goairix/openvpn/internal/infrastructure/adapter/identity"
	idrepo "github.com/goairix/openvpn/internal/infrastructure/persistence/repository/identity"
	domain "github.com/goairix/openvpn/internal/infrastructure/persistence/statedoc"
	"github.com/goairix/openvpn/internal/infrastructure/persistence/store"
	"github.com/goairix/openvpn/internal/infrastructure/persistence/uow"
)

type spyAccountHooks struct {
	clearedSessions []string
	deletedMFA      []string
	clearedMFAChal  []string
	published       int
	revokedDevices  []string
	roleAlerts      int
}

func (s *spyAccountHooks) DeleteUserSessions(_ context.Context, userID string) error {
	s.clearedSessions = append(s.clearedSessions, userID)
	return nil
}
func (s *spyAccountHooks) DeleteUserMFA(_ context.Context, userID string) error {
	s.deletedMFA = append(s.deletedMFA, userID)
	return nil
}
func (s *spyAccountHooks) DeleteUserChallenges(_ context.Context, userID string) {
	s.clearedMFAChal = append(s.clearedMFAChal, userID)
}
func (s *spyAccountHooks) Publish(context.Context) error {
	s.published++
	return nil
}
func (s *spyAccountHooks) Revoke(_ context.Context, deviceID, _ string) error {
	s.revokedDevices = append(s.revokedDevices, deviceID)
	return nil
}
func (s *spyAccountHooks) NotifyAdminRoleChanged(context.Context, string, string, string, string) {
	s.roleAlerts++
}

func setupAccountTestEnv(t *testing.T) (*AccountService, *spyAccountHooks, *store.Store) {
	t.Helper()
	ctx := context.Background()
	db, err := store.Open(ctx, filepath.Join(t.TempDir(), "accounts.db"))
	if err != nil {
		t.Fatalf("open sqlite: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })

	committer := uow.NewPolicyCommitter(db, func(_ *domain.State, v uint64) (domain.Snapshot, error) {
		return domain.Snapshot{Version: v}, nil
	})
	hooks := &spyAccountHooks{}
	svc := NewAccountService(
		idrepo.NewUserRepository(committer),
		committer,
		idsvc.NewAccessControlService(),
		idsvc.NewPasswordPolicyService(),
		idadapter.NewBcryptHasher(),
		hooks,
		hooks,
		hooks,
		hooks,
		hooks,
	)
	if err := svc.BootstrapAdmin(ctx, "admin", "super-secret-123"); err != nil {
		t.Fatalf("bootstrap admin: %v", err)
	}
	return svc, hooks, db
}

func TestAccountOrdinaryAdminBlockedFromAdminMutation(t *testing.T) {
	svc, _, _ := setupAccountTestEnv(t)
	ctx := context.Background()

	op, err := svc.CreateAccount(ctx, "local:admin", command.CreateAccountCommand{
		Username:    "operator",
		DisplayName: "Operator",
		Password:    "operator-pass-1",
	})
	if err != nil {
		t.Fatalf("create operator: %v", err)
	}
	isAdmin := true
	if err := svc.UpdateAccount(ctx, valueobject.Actor{ID: "local:admin", Username: "admin"}, op.ID, command.UpdateAccountCommand{
		Admin: &isAdmin,
	}); err != nil {
		t.Fatalf("promote operator: %v", err)
	}
	if err := svc.SetAdminModules(ctx, valueobject.Actor{ID: "local:admin", Username: "admin"}, op.ID, []idmodel.Module{idmodel.ModuleAccounts}); err != nil {
		t.Fatalf("grant accounts module: %v", err)
	}

	disabled := false
	if err := svc.UpdateAccount(ctx, valueobject.Actor{ID: op.ID, Username: op.Username}, "local:admin", command.UpdateAccountCommand{
		Enabled: &disabled,
	}); !errors.Is(err, iderr.ErrForbidden) {
		t.Fatalf("expected ordinary admin disabling superadmin to fail with ErrForbidden, got %v", err)
	}
	if err := svc.ResetPassword(ctx, op.ID, "local:admin", "new-password-123", false); !errors.Is(err, iderr.ErrForbidden) {
		t.Fatalf("expected ordinary admin resetting admin password to fail with ErrForbidden, got %v", err)
	}
	if err := svc.DeleteUser(ctx, op.ID, "local:admin"); !errors.Is(err, iderr.ErrForbidden) {
		t.Fatalf("expected ordinary admin deleting admin to fail with ErrForbidden, got %v", err)
	}
	if err := svc.SetAdminModules(ctx, valueobject.Actor{ID: op.ID, Username: op.Username}, op.ID, []idmodel.Module{idmodel.ModuleVPN}); !errors.Is(err, iderr.ErrForbidden) {
		t.Fatalf("expected ordinary admin setting modules to fail with ErrForbidden, got %v", err)
	}
}

func TestAccountDisableRevokesSessionsMFAChallengesAndDevices(t *testing.T) {
	svc, hooks, db := setupAccountTestEnv(t)
	ctx := context.Background()

	alice, err := svc.CreateAccount(ctx, "local:admin", command.CreateAccountCommand{
		Username:    "alice",
		DisplayName: "Alice",
		Password:    "alice-pass-123",
	})
	if err != nil {
		t.Fatalf("create alice: %v", err)
	}
	if err := db.Commit(ctx, "system", "seed.device", func(st *domain.State, v uint64) (domain.Snapshot, error) {
		st.Devices = append(st.Devices, domain.Device{ID: "dev-alice", UserID: alice.ID, Enabled: true})
		return domain.Snapshot{Version: v}, nil
	}); err != nil {
		t.Fatalf("seed device: %v", err)
	}

	disabled := false
	promote := true
	if err := svc.UpdateAccount(ctx, valueobject.Actor{ID: "local:admin", Username: "admin"}, alice.ID, command.UpdateAccountCommand{
		Enabled: &disabled,
		Admin:   &promote,
	}); err != nil {
		t.Fatalf("disable alice: %v", err)
	}
	if len(hooks.clearedSessions) != 1 || hooks.clearedSessions[0] != alice.ID {
		t.Fatalf("expected alice sessions cleared, got %v", hooks.clearedSessions)
	}
	if len(hooks.clearedMFAChal) != 1 || hooks.clearedMFAChal[0] != alice.ID {
		t.Fatalf("expected alice MFA challenges cleared, got %v", hooks.clearedMFAChal)
	}
	if hooks.published != 1 || hooks.roleAlerts != 1 {
		t.Fatalf("expected publish=1 roleAlerts=1, got %d %d", hooks.published, hooks.roleAlerts)
	}
	if len(hooks.revokedDevices) != 1 || hooks.revokedDevices[0] != "dev-alice" {
		t.Fatalf("expected dev-alice revoked, got %v", hooks.revokedDevices)
	}
}

func TestAccountChangeOwnPasswordClearsMustChangeFlag(t *testing.T) {
	svc, _, _ := setupAccountTestEnv(t)
	ctx := context.Background()

	bob, err := svc.CreateAccount(ctx, "local:admin", command.CreateAccountCommand{
		Username:           "bob",
		DisplayName:        "Bob",
		Password:           "initial-pass-1",
		MustChangePassword: true,
	})
	if err != nil {
		t.Fatalf("create bob: %v", err)
	}
	if _, err := svc.ChangeOwnPassword(ctx, bob.ID, "wrong-pass", "updated-pass-2"); !errors.Is(err, iderr.ErrCurrentPasswordWrong) {
		t.Fatalf("expected ErrCurrentPasswordWrong, got %v", err)
	}
	newHash, err := svc.ChangeOwnPassword(ctx, bob.ID, "initial-pass-1", "updated-pass-2")
	if err != nil || newHash == "" {
		t.Fatalf("change own password: err=%v hash=%q", err, newHash)
	}
	authed, err := svc.AuthenticateLocal(ctx, "bob", "updated-pass-2")
	if err != nil || authed.MustChangePassword {
		t.Fatalf("expected MustChangePassword cleared after change, got %+v err=%v", authed, err)
	}
}
