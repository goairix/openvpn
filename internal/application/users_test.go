package application_test

import (
	"context"
	"net/netip"
	"path/filepath"
	"strings"
	"testing"

	"github.com/goairix/openvpn/internal/application"
	"github.com/goairix/openvpn/internal/directory"
	"github.com/goairix/openvpn/internal/domain"
	"github.com/goairix/openvpn/internal/store"
)

type deletedSource struct{}

func (deletedSource) Fetch(context.Context) (directory.Snapshot, error) {
	return directory.Snapshot{Source: "ldap", Users: []directory.User{{ID: "1", Username: "external", DisplayName: "External"}}}, nil
}
func TestUserRemovalAndDirectGrants(t *testing.T) {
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
	user, err := app.CreateAccount(ctx, "local:admin", "alice", "Alice", "test-password")
	if err != nil {
		t.Fatal(err)
	}
	err = app.Update(ctx, "test", "seed", func(s *domain.State) error {
		s.Resources = map[string]domain.ResourceAddresses{"a": {netip.MustParsePrefix("10.1.0.0/24")}, "b": {netip.MustParsePrefix("10.2.0.0/24")}}
		s.Grants = []domain.Grant{{Kind: domain.GroupSubject, SubjectID: "g", ResourceID: "a"}}
		s.Devices = []domain.Device{{ID: "old", UserID: user.ID, Enabled: true, TunnelIP: netip.MustParseAddr("10.8.0.2")}}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := app.SetUserResources(ctx, "local:admin", user.ID, []string{"a", "b", "b"}); err != nil {
		t.Fatal(err)
	}
	if err := app.SetUserResources(ctx, "local:admin", user.ID, []string{"missing"}); err == nil {
		t.Fatal("accepted unknown resource")
	}
	events, err := app.Audit(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if action := events[len(events)-1].Action; !strings.Contains(action, `resources=["a","b","b"]`) || strings.Contains(action, "missing") {
		t.Fatalf("direct grants were not audited atomically: %s", action)
	}
	state, _ := app.State(ctx)
	if len(state.Grants) != 3 {
		t.Fatal(state.Grants)
	}
	if err := app.DeleteUser(ctx, "local:admin", "local:admin"); err == nil {
		t.Fatal("deleted last admin")
	}
	if err := app.DeleteUser(ctx, "local:admin", user.ID); err != nil {
		t.Fatal(err)
	}
	state, _ = app.State(ctx)
	if !state.Users[1].Deleted || state.Devices[0].Enabled || state.Devices[0].Pending || state.PasswordHashes[user.ID] != "" || len(state.Grants) != 1 {
		t.Fatal("incomplete removal")
	}
	if _, err := app.AuthenticateLocal(ctx, "alice", "test-password"); err == nil {
		t.Fatal("deleted account authenticated")
	}
	if _, err := app.CreateAccount(ctx, "local:admin", "alice", "New Alice", "test-password"); err == nil {
		t.Fatal("reused identity with outstanding revocation")
	}
	if err := app.Update(ctx, "test", "revoked", func(s *domain.State) error { s.Devices[0].Revoked = true; return nil }); err != nil {
		t.Fatal(err)
	}
	if _, err := app.CreateAccount(ctx, "local:admin", "alice", "New Alice", "test-password"); err != nil {
		t.Fatal(err)
	}
	if err := directory.Sync(ctx, app, deletedSource{}, "test"); err != nil {
		t.Fatal(err)
	}
	state, _ = app.State(ctx)
	external := state.Users[len(state.Users)-1]
	if err := app.DeleteUser(ctx, "local:admin", external.ID); err != nil {
		t.Fatal(err)
	}
	if err := directory.Sync(ctx, app, deletedSource{}, "test"); err != nil {
		t.Fatal(err)
	}
	state, _ = app.State(ctx)
	for _, u := range state.Users {
		if u.ID == external.ID && (!u.Deleted || u.Enabled) {
			t.Fatal("directory resurrected deleted user")
		}
	}
}
