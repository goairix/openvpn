package store_test

import (
	"context"
	"errors"
	"path/filepath"
	"reflect"
	"testing"

	application "github.com/goairix/openvpn/internal/infrastructure/persistence/facade"
	domain "github.com/goairix/openvpn/internal/infrastructure/persistence/statedoc"
	"github.com/goairix/openvpn/internal/infrastructure/persistence/store"
)

func TestCreateLocalUser(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "vpn.db")
	db, err := store.Open(ctx, path)
	if err != nil {
		t.Fatal(err)
	}
	user, err := application.New(db).CreateLocalUser(ctx, "alice", "Alice")
	if err != nil || user.ID == "" || !user.Enabled {
		t.Fatalf("create returned %+v, %v", user, err)
	}
	for _, username := range []string{"", " alice ", "ALICE"} {
		if _, err := application.New(db).CreateLocalUser(ctx, username, "Duplicate"); err == nil {
			t.Fatalf("accepted %q", username)
		}
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	db, err = store.Open(ctx, path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	state, err := db.State(ctx)
	if err != nil || len(state.Users) != 1 || !reflect.DeepEqual(state.Users[0], user) {
		t.Fatalf("persisted state %+v: %v", state, err)
	}
}

func TestMutationAtomicity(t *testing.T) {
	ctx := context.Background()
	db, err := store.Open(ctx, filepath.Join(t.TempDir(), "vpn.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	before, err := db.Latest(ctx)
	if err != nil {
		t.Fatal(err)
	}
	invalid := errors.New("mutation rejected")
	if err := application.New(db).Update(ctx, "test", "users.change", func(state *domain.State) error {
		state.Users = append(state.Users, domain.User{ID: "should-not-exist"})
		return invalid
	}); !errors.Is(err, invalid) {
		t.Fatalf("update: %v", err)
	}
	after, err := db.Latest(ctx)
	if err != nil || before.Version != after.Version {
		t.Fatalf("failed update changed desired policy: %v", err)
	}
	events, err := db.Audit(ctx)
	if err != nil || len(events) != 0 {
		t.Fatalf("failed update changed audit: %+v, %v", events, err)
	}
}
