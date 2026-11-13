package application_test

import (
	"context"
	"openvpn-management/internal/application"
	"openvpn-management/internal/store"
	"path/filepath"
	"testing"
)

func TestLocalLogin(t *testing.T) {
	ctx := context.Background()
	db, err := store.Open(ctx, filepath.Join(t.TempDir(), "state.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	app := application.New(db)
	if err := app.BootstrapAdmin(ctx, "admin", "demo-admin-password"); err != nil {
		t.Fatal(err)
	}
	admin, err := app.AuthenticateLocal(ctx, "ADMIN", "demo-admin-password")
	if err != nil || !admin.Admin || !admin.Eligible {
		t.Fatalf("%+v %v", admin, err)
	}
	user, err := app.CreateAccount(ctx, admin.ID, "alice", "Alice", "demo-alice-password")
	if err != nil || user.Admin {
		t.Fatalf("%+v %v", user, err)
	}
	if _, err := app.AuthenticateLocal(ctx, "alice", "wrong-password"); err == nil {
		t.Fatal("incorrect password accepted")
	}
	if _, err := app.AuthenticateLocal(ctx, "alice", "demo-alice-password"); err != nil {
		t.Fatal(err)
	}
}
