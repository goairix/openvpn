package facade_test

import (
	"context"
	"path/filepath"
	"testing"

	application "github.com/goairix/openvpn/internal/infrastructure/persistence/facade"
	domain "github.com/goairix/openvpn/internal/infrastructure/persistence/statedoc"
	"github.com/goairix/openvpn/internal/infrastructure/persistence/store"
)

func TestAdministratorMigrationRunsOnce(t *testing.T) {
	ctx := context.Background()
	db, err := store.Open(ctx, filepath.Join(t.TempDir(), "db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	app := application.New(db)
	if err := app.BootstrapAdmin(ctx, "admin", "test-password"); err != nil {
		t.Fatal(err)
	}
	if _, err := app.CreateAccount(ctx, "local:admin", "old", "Old admin", "test-password"); err != nil {
		t.Fatal(err)
	}
	if err := app.Update(ctx, "test", "legacy.seed", func(s *domain.State) error {
		s.AccessVersion = 0
		s.Users[0].SuperAdmin = false
		s.Users[1].Admin = true
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if err := app.BootstrapAdmin(ctx, "admin", "different-password"); err != nil {
		t.Fatal(err)
	}
	state, _ := app.State(ctx)
	if !state.User("local:admin").IsSuperAdmin() || state.User("local:old").SuperAdmin || len(state.User("local:old").Modules) != 0 {
		t.Fatal("incorrect migration")
	}
	if _, err := app.AuthenticateLocal(ctx, "admin", "test-password"); err != nil {
		t.Fatal("migration reset password", err)
	}
	if err := app.SetAdminModules(ctx, "local:admin", "local:old", []domain.Module{domain.ModuleAudit}); err != nil {
		t.Fatal(err)
	}
	if err := app.BootstrapAdmin(ctx, "admin", "different-password"); err != nil {
		t.Fatal(err)
	}
	state, _ = app.State(ctx)
	if !state.User("local:old").Can(domain.ModuleAudit) {
		t.Fatal("restart cleared module grants")
	}
	if err := app.Update(ctx, "test", "legacy.no-admin", func(s *domain.State) error { s.AccessVersion = 0; s.Users[0].Enabled = false; return nil }); err != nil {
		t.Fatal(err)
	}
	if err := app.BootstrapAdmin(ctx, "admin", "test-password"); err == nil {
		t.Fatal("migrated unavailable bootstrap identity")
	}
	state, _ = app.State(ctx)
	if state.AccessVersion != 0 {
		t.Fatal("failed migration committed")
	}
}
