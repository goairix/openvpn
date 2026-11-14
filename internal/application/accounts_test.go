package application_test

import (
	"context"
	"path/filepath"
	"testing"

	"github.com/goairix/openvpn/internal/application"
	"github.com/goairix/openvpn/internal/store"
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
