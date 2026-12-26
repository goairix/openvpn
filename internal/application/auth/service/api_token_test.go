package service_test

import (
	"context"
	"path/filepath"
	"strings"
	"testing"
	"time"

	authapp "github.com/goairix/openvpn/internal/application/auth/service"
	authmodel "github.com/goairix/openvpn/internal/domain/auth/model"
	idmodel "github.com/goairix/openvpn/internal/domain/identity/model"
	idrepo "github.com/goairix/openvpn/internal/domain/identity/repository"
	"github.com/goairix/openvpn/internal/infrastructure/adapter/shared"
	authrepo "github.com/goairix/openvpn/internal/infrastructure/persistence/repository/auth"
	"github.com/goairix/openvpn/internal/infrastructure/persistence/store"
)

type fakeTokenUserRepo struct {
	idrepo.UserRepository
	users map[string]idmodel.User
}

func (f fakeTokenUserRepo) FindByID(_ context.Context, id string) (idmodel.User, bool, error) {
	u, ok := f.users[id]
	return u, ok, nil
}

type mutableClock struct{ now time.Time }

func (c *mutableClock) Now() time.Time { return c.now }

func TestAPITokenLifecycleAndSecurityBoundaries(t *testing.T) {
	ctx := context.Background()
	db, err := store.Open(ctx, filepath.Join(t.TempDir(), "tokens.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()

	clk := &mutableClock{now: time.Date(2026, 12, 25, 10, 0, 0, 0, time.UTC)}
	users := &fakeTokenUserRepo{users: map[string]idmodel.User{
		"u-alice": {ID: "u-alice", Username: "alice", DisplayName: "Alice", Enabled: true},
	}}
	svc := authapp.NewAPITokenService(
		authrepo.NewAPITokenRepository(db),
		users,
		nil,
		shared.NewCryptoIDGenerator(),
		clk,
	)

	// 1. Service Account creation, auth (NEVER SuperAdmin), rotation, revocation.
	issued, err := svc.CreateServiceAccount(ctx, "local:admin", "CI Deploy", []idmodel.Module{idmodel.ModuleResources}, 30, false)
	if err != nil {
		t.Fatalf("CreateServiceAccount: %v", err)
	}
	if !strings.HasPrefix(issued.Token, authmodel.ServiceAccountTokenPrefix) {
		t.Fatalf("unexpected SA token prefix: %s", issued.Token)
	}
	sess, kind, ok, err := svc.AuthenticateBearer(ctx, issued.Token, "198.51.100.10")
	if err != nil || !ok || kind != authmodel.TokenKindServiceAccount {
		t.Fatalf("AuthenticateBearer SA failed: ok=%v kind=%s err=%v", ok, kind, err)
	}
	if sess.ReadOnly {
		t.Fatalf("expected non-readonly SA token, got ReadOnly=true")
	}
	if sess.User.SuperAdmin || !sess.User.Can(idmodel.ModuleResources) || sess.User.Can(idmodel.ModuleAccounts) {
		t.Fatalf("SA token privilege mismatch: %+v", sess.User)
	}
	if sess.User.ID != "sa:"+issued.Record.ID {
		t.Fatalf("expected audit actor sa:%s, got %s", issued.Record.ID, sess.User.ID)
	}

	// 1b. ReadOnly Service Account preserves ReadOnly flag across auth & rotation.
	roIssued, err := svc.CreateServiceAccount(ctx, "local:admin", "AI Patrol", []idmodel.Module{idmodel.ModuleSessions, idmodel.ModuleResources}, 90, true)
	if err != nil {
		t.Fatalf("CreateServiceAccount readonly: %v", err)
	}
	if !roIssued.Record.ReadOnly {
		t.Fatalf("expected issued readonly record ReadOnly=true")
	}
	roSess, roKind, roOK, err := svc.AuthenticateBearer(ctx, roIssued.Token, "198.51.100.11")
	if err != nil || !roOK || roKind != authmodel.TokenKindServiceAccount || !roSess.ReadOnly {
		t.Fatalf("AuthenticateBearer readonly SA failed: sess=%+v kind=%s ok=%v err=%v", roSess, roKind, roOK, err)
	}
	roRot, err := svc.RotateServiceAccount(ctx, "local:admin", roIssued.Record.ID)
	if err != nil || !roRot.Record.ReadOnly {
		t.Fatalf("RotateServiceAccount should preserve ReadOnly=true: err=%v rec=%+v", err, roRot.Record)
	}
	roSess2, _, roOK2, err := svc.AuthenticateBearer(ctx, roRot.Token, "198.51.100.11")
	if err != nil || !roOK2 || !roSess2.ReadOnly {
		t.Fatalf("rotated readonly SA must remain ReadOnly=true: sess=%+v ok=%v err=%v", roSess2, roOK2, err)
	}

	// Rotate invalidates old token immediately and activates new token.
	rotated, err := svc.RotateServiceAccount(ctx, "local:admin", issued.Record.ID)
	if err != nil || rotated.Token == issued.Token {
		t.Fatalf("RotateServiceAccount failed: err=%v", err)
	}
	if _, _, ok, _ := svc.AuthenticateBearer(ctx, issued.Token, "198.51.100.10"); ok {
		t.Fatalf("old token should fail after rotation")
	}
	if _, _, ok, _ := svc.AuthenticateBearer(ctx, rotated.Token, "198.51.100.10"); !ok {
		t.Fatalf("rotated token should authenticate")
	}

	// Expiry blocks authentication.
	clk.now = clk.now.Add(31 * 24 * time.Hour)
	if _, _, ok, _ := svc.AuthenticateBearer(ctx, rotated.Token, "198.51.100.10"); ok {
		t.Fatalf("expired token must fail authentication")
	}
	clk.now = clk.now.Add(-30 * 24 * time.Hour)

	// Revocation blocks authentication permanently.
	if err := svc.RevokeServiceAccount(ctx, "local:admin", issued.Record.ID); err != nil {
		t.Fatalf("RevokeServiceAccount: %v", err)
	}
	if _, _, ok, _ := svc.AuthenticateBearer(ctx, rotated.Token, "198.51.100.10"); ok {
		t.Fatalf("revoked token must fail authentication")
	}

	// 2. Personal CLI sync token cap (5) + disabled user block.
	var lastPersonal authmodel.IssuedAPIToken
	for i := 0; i < authapp.MaxPersonalSyncTokensPerUser; i++ {
		tok, err := svc.CreatePersonalToken(ctx, "u-alice", "laptop", 90)
		if err != nil {
			t.Fatalf("CreatePersonalToken #%d: %v", i, err)
		}
		lastPersonal = tok
	}
	if _, err := svc.CreatePersonalToken(ctx, "u-alice", "overflow", 90); err == nil {
		t.Fatalf("expected personal token cap error")
	}
	psess, pkind, ok, err := svc.AuthenticateBearer(ctx, lastPersonal.Token, "203.0.113.5")
	if err != nil || !ok || pkind != authmodel.TokenKindPersonalSync || psess.Realm != authmodel.RealmPersonal || psess.User.ID != "u-alice" {
		t.Fatalf("personal sync token auth mismatch: sess=%+v kind=%s ok=%v err=%v", psess, pkind, ok, err)
	}
	// Disabling user immediately invalidates personal sync token.
	u := users.users["u-alice"]
	u.Enabled = false
	users.users["u-alice"] = u
	if _, _, ok, _ := svc.AuthenticateBearer(ctx, lastPersonal.Token, "203.0.113.5"); ok {
		t.Fatalf("disabled user's personal sync token must be rejected")
	}
}
