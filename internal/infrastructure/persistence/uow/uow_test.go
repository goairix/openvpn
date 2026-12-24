package uow

import (
	"context"
	"errors"
	"path/filepath"
	"testing"

	domain "github.com/goairix/openvpn/internal/infrastructure/persistence/statedoc"
	"github.com/goairix/openvpn/internal/infrastructure/persistence/store"
)

func TestPolicyCommitterRollbackOnError(t *testing.T) {
	ctx := context.Background()
	db, err := store.Open(ctx, filepath.Join(t.TempDir(), "test.db"))
	if err != nil {
		t.Fatalf("open sqlite: %v", err)
	}
	defer db.Close()

	committer := NewPolicyCommitter(db, func(state *domain.State, version uint64) (domain.Snapshot, error) {
		return domain.Snapshot{Version: version}, nil
	})

	sentinel := errors.New("abort transaction")
	err = committer.WithinPolicyTx(ctx, "admin", "test.abort", func(txCtx context.Context) error {
		state, ok := StateFromContext(txCtx)
		if !ok {
			t.Fatal("expected state in transaction context")
		}
		state.Users = append(state.Users, domain.User{ID: "local:alice", Username: "alice", Enabled: true})
		return sentinel
	})
	if !errors.Is(err, sentinel) {
		t.Fatalf("got err %v, want %v", err, sentinel)
	}

	state, err := db.State(ctx)
	if err != nil {
		t.Fatalf("read state: %v", err)
	}
	if len(state.Users) != 0 {
		t.Fatalf("expected rollback to leave 0 users, got %d", len(state.Users))
	}
	latest, err := db.Latest(ctx)
	if err != nil {
		t.Fatalf("read latest policy: %v", err)
	}
	if latest.Version != 0 {
		t.Fatalf("expected rollback to keep policy version 0, got %d", latest.Version)
	}
	events, err := db.Audit(ctx)
	if err != nil {
		t.Fatalf("read audit: %v", err)
	}
	if len(events) != 0 {
		t.Fatalf("expected rollback to record 0 audit events, got %d", len(events))
	}
}

func TestPolicyCommitterAtomicCommitAndNestedReuse(t *testing.T) {
	ctx := context.Background()
	db, err := store.Open(ctx, filepath.Join(t.TempDir(), "test.db"))
	if err != nil {
		t.Fatalf("open sqlite: %v", err)
	}
	defer db.Close()

	committer := NewPolicyCommitter(db, func(state *domain.State, version uint64) (domain.Snapshot, error) {
		return domain.Snapshot{Version: version}, nil
	})

	err = committer.WithinPolicyTx(ctx, "admin", "test.nested", func(txCtx context.Context) error {
		state, ok := StateFromContext(txCtx)
		if !ok {
			t.Fatal("expected state in outer txCtx")
		}
		state.Users = append(state.Users, domain.User{ID: "local:outer", Username: "outer", Enabled: true})
		return committer.WithinPolicyTx(txCtx, "admin", "ignored.inner", func(innerCtx context.Context) error {
			innerState, ok := StateFromContext(innerCtx)
			if !ok {
				t.Fatal("expected state in inner txCtx")
			}
			innerState.Users = append(innerState.Users, domain.User{ID: "local:inner", Username: "inner", Enabled: true})
			return nil
		})
	})
	if err != nil {
		t.Fatalf("commit nested tx: %v", err)
	}

	state, err := db.State(ctx)
	if err != nil {
		t.Fatalf("read state: %v", err)
	}
	if len(state.Users) != 2 {
		t.Fatalf("expected 2 users committed atomically, got %d", len(state.Users))
	}
	latest, err := db.Latest(ctx)
	if err != nil {
		t.Fatalf("read latest policy: %v", err)
	}
	if latest.Version != 1 {
		t.Fatalf("expected policy version 1, got %d", latest.Version)
	}
	events, err := db.Audit(ctx)
	if err != nil {
		t.Fatalf("read audit: %v", err)
	}
	if len(events) != 1 || events[0].Action != "test.nested" {
		t.Fatalf("expected 1 audit event for outer action, got %+v", events)
	}
}
