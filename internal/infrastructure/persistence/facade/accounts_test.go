package facade_test

import (
	"context"
	"path/filepath"
	"testing"

	application "github.com/goairix/openvpn/internal/infrastructure/persistence/facade"
	"github.com/goairix/openvpn/internal/infrastructure/persistence/store"
)

func TestLocalLogin(t *testing.T) {
	ctx := context.Background()
	db, err := store.Open(ctx, filepath.Join(t.TempDir(), "state.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	app := application.New(db)
	if err := app.BootstrapAdmin(ctx, "admin", "admin123"); err != nil {
		t.Fatal(err)
	}
	admin, err := app.AuthenticateLocal(ctx, "ADMIN", "admin123")
	if err != nil || !admin.Admin {
		t.Fatalf("%+v %v", admin, err)
	}
	if _, err := app.CreateAccount(ctx, admin.ID, "short", "Short", "密码仅七个字符"); err == nil {
		t.Fatal("accepted a seven-character password")
	}
	user, err := app.CreateAccount(ctx, admin.ID, "alice", "Alice", "alice123")
	if err != nil || user.Admin {
		t.Fatalf("%+v %v", user, err)
	}
	if _, err := app.AuthenticateLocal(ctx, "alice", "wrong-password"); err == nil {
		t.Fatal("incorrect password accepted")
	}
	if _, err := app.AuthenticateLocal(ctx, "alice", "alice123"); err != nil {
		t.Fatal(err)
	}
	if err := app.ResetPassword(ctx, admin.ID, user.ID, "我的新密码八位啦"); err != nil {
		t.Fatal(err)
	}
	if _, err := app.AuthenticateLocal(ctx, "alice", "我的新密码八位啦"); err != nil {
		t.Fatal(err)
	}
}

func TestSelfChangePasswordAndMustChange(t *testing.T) {
	ctx := context.Background()
	db, err := store.Open(ctx, filepath.Join(t.TempDir(), "state.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	app := application.New(db)
	if err := app.BootstrapAdmin(ctx, "admin", "admin123"); err != nil {
		t.Fatal(err)
	}
	user, err := app.CreateAccountWithOptions(ctx, "local:admin", "bob", "Bob", "initial123", true)
	if err != nil {
		t.Fatalf("CreateAccountWithOptions: %v", err)
	}
	if !user.MustChangePassword {
		t.Fatal("expected MustChangePassword=true on created user")
	}

	// Wrong current password rejected.
	if _, err := app.ChangeOwnPassword(ctx, user.ID, "wrongpass", "newpass123"); err == nil {
		t.Fatal("accepted wrong current password")
	}
	// Identical new password rejected.
	if _, err := app.ChangeOwnPassword(ctx, user.ID, "initial123", "initial123"); err == nil {
		t.Fatal("accepted identical new password")
	}
	// Weak new password rejected.
	if _, err := app.ChangeOwnPassword(ctx, user.ID, "initial123", "short"); err == nil {
		t.Fatal("accepted short new password")
	}
	// Valid self-change updates hash and clears MustChangePassword.
	newHash, err := app.ChangeOwnPassword(ctx, user.ID, "initial123", "updated123")
	if err != nil || newHash == "" {
		t.Fatalf("ChangeOwnPassword: hash=%q err=%v", newHash, err)
	}
	if _, err := app.AuthenticateLocal(ctx, "bob", "initial123"); err == nil {
		t.Fatal("old password still accepted")
	}
	updated, err := app.AuthenticateLocal(ctx, "bob", "updated123")
	if err != nil || updated.MustChangePassword {
		t.Fatalf("expected authenticated user with MustChangePassword=false, got %+v err=%v", updated, err)
	}
	// ResetPasswordWithOptions sets MustChangePassword back to true.
	if err := app.ResetPasswordWithOptions(ctx, "local:admin", user.ID, "resetpass123", true); err != nil {
		t.Fatalf("ResetPasswordWithOptions: %v", err)
	}
	resetUser, err := app.AuthenticateLocal(ctx, "bob", "resetpass123")
	if err != nil || !resetUser.MustChangePassword {
		t.Fatalf("expected MustChangePassword=true after reset, got %+v err=%v", resetUser, err)
	}
	// Audit contains account.password.change.
	events, err := app.Audit(ctx)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, ev := range events {
		if ev.Actor == user.ID && ev.Action == "account.password.change" {
			found = true
			break
		}
	}
	if !found {
		t.Fatalf("missing account.password.change audit event: %+v", events)
	}
}
