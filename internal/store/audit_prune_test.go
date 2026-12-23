package store

import (
	"context"
	"fmt"
	"path/filepath"
	"testing"

	"github.com/goairix/openvpn/internal/domain"
)

func TestPrunePoliciesRetainsWindowAndActiveVersion(t *testing.T) {
	ctx := context.Background()
	db, err := Open(ctx, filepath.Join(t.TempDir(), "prune.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()

	for i := range 10 {
		if err := db.Commit(ctx, "test", fmt.Sprintf("step.%d", i+1), func(state *domain.State, next uint64) (domain.Snapshot, error) {
			return domain.Snapshot{Version: next}, nil
		}); err != nil {
			t.Fatal(err)
		}
	}

	// Keep the latest 3 versions (8, 9, 10) AND an older active gateway version (2).
	deleted, err := db.PrunePolicies(ctx, 3, 2)
	if err != nil {
		t.Fatalf("PrunePolicies: %v", err)
	}
	if deleted != 6 {
		t.Fatalf("expected 6 deleted snapshots (1,3,4,5,6,7), got %d", deleted)
	}
	for _, mustExist := range []uint64{2, 8, 9, 10} {
		if snap, err := db.Policy(ctx, mustExist); err != nil || snap.Version != mustExist {
			t.Fatalf("expected version %d to remain: snap=%+v err=%v", mustExist, snap, err)
		}
	}
	for _, mustDelete := range []uint64{1, 3, 7} {
		if _, err := db.Policy(ctx, mustDelete); err == nil {
			t.Fatalf("expected version %d to be pruned", mustDelete)
		}
	}

	// AuditRecent returns only the newest N events in chronological order.
	recent, err := db.AuditRecent(ctx, 3)
	if err != nil {
		t.Fatal(err)
	}
	if len(recent) != 3 || recent[0].Action != "step.8" || recent[2].Action != "step.10" {
		t.Fatalf("unexpected AuditRecent order/content: %+v", recent)
	}
}
