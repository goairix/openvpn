package directory

import (
	"context"
	"errors"
	"path/filepath"
	"reflect"
	"slices"

	"github.com/go-ldap/ldap/v3"
	"testing"

	application "github.com/goairix/openvpn/internal/infrastructure/persistence/facade"
	"github.com/goairix/openvpn/internal/infrastructure/persistence/store"
)

type sourceStub struct {
	snapshot Snapshot
	err      error
}

func (s sourceStub) Fetch(context.Context) (Snapshot, error) { return s.snapshot, s.err }

func TestDirectorySync(t *testing.T) {
	ctx := context.Background()
	db, err := store.Open(ctx, filepath.Join(t.TempDir(), "db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	local, err := application.New(db).CreateLocalUser(ctx, "alice", "Alice Local")
	if err != nil {
		t.Fatal(err)
	}
	snapshot := Snapshot{Source: "ldap", Users: []User{{ID: "42", Username: "alice", DisplayName: "Alice"}}}
	if err := Sync(ctx, application.New(db), sourceStub{snapshot: snapshot}, "test"); err != nil {
		t.Fatal(err)
	}
	state, err := db.State(ctx)
	if err != nil || len(state.Users) != 2 || !reflect.DeepEqual(state.Users[0], local) || state.Users[1].ID == local.ID {
		t.Fatalf("%+v, %v", state, err)
	}
	if err := Sync(ctx, application.New(db), sourceStub{err: errors.New("read interrupted")}, "test"); err == nil {
		t.Fatal("sync unexpectedly succeeded")
	}
	snapshot.Users = nil
	if err := Sync(ctx, application.New(db), sourceStub{snapshot: snapshot}, "test"); err != nil {
		t.Fatal(err)
	}
	state, err = db.State(ctx)
	if err != nil || !reflect.DeepEqual(state.Users[0], local) || !state.Users[1].Enabled || !state.Users[1].NeedsReview {
		t.Fatalf("%+v, %v", state, err)
	}
}

func TestLDAPMembershipMapping(t *testing.T) {
	base := "dc=example,dc=test"
	entry := func(dn, id string, attrs map[string][]string) *ldap.Entry {
		attrs["entryUUID"] = []string{id}
		return ldap.NewEntry(dn, attrs)
	}
	root := "ou=Research," + base
	child := "ou=Platform," + root
	person := "uid=alice," + child
	locked := "uid=bob," + child
	fields, err := (LDAPFields{}).withDefaults()
	if err != nil {
		t.Fatal(err)
	}
	snapshot, err := fields.assemble("test",
		[]*ldap.Entry{entry(root, "root", map[string][]string{}), entry(child, "child", map[string][]string{})},
		[]*ldap.Entry{entry("cn=engineering,"+base, "group", map[string][]string{"cn": {"Engineering"}, "member": {person}})},
		[]*ldap.Entry{
			entry(person, "alice", map[string][]string{"uid": {"alice"}, "cn": {"Alice"}, "pwdAccountLockedTime": {"202611130000Z"}}),
			entry(locked, "bob", map[string][]string{"uid": {"bob"}, "cn": {"Bob"}, "pwdAccountLockedTime": {"000001010000Z"}}),
		},
	)
	if err != nil {
		t.Fatal(err)
	}
	if snapshot.Departments["child"] != "root" || len(snapshot.Users) != 2 || snapshot.Users[0].Disabled || !snapshot.Users[1].Disabled ||
		!slices.Equal(snapshot.Users[0].Departments, []string{"child"}) ||
		!slices.Equal(snapshot.Users[0].Groups, []string{"group"}) {
		t.Fatalf("unexpected snapshot: %+v", snapshot)
	}
}
