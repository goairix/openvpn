package store

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	domain "github.com/goairix/openvpn/internal/infrastructure/persistence/statedoc"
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

func TestAuditQueryAndTimestampNormalization(t *testing.T) {
	for _, backend := range []string{"sqlite", "postgres"} {
		t.Run(backend, func(t *testing.T) {
			ctx := context.Background()
			path := filepath.Join(t.TempDir(), "audit.db")
			open := func() (*Store, error) {
				if backend == "postgres" {
					dsn := os.Getenv("OPENVPN_TEST_POSTGRES_DSN")
					if dsn == "" {
						t.Skip("dedicated PostgreSQL required")
					}
					return OpenPostgres(ctx, dsn)
				}
				return Open(ctx, path)
			}

			db, err := open()
			if err != nil {
				t.Fatal(err)
			}
			defer func() {
				_, _ = db.db.ExecContext(ctx, "DELETE FROM audit WHERE actor LIKE 'test-audit-%'")
				_ = db.Close()
			}()

			// Insert legacy variable-width RFC3339Nano exact-second row and fractional row.
			if _, err := db.db.ExecContext(ctx, db.bind("INSERT INTO audit (created_at, actor, action) VALUES (?, ?, ?)"),
				"2026-12-23T10:00:00Z", "test-audit-alice", "grant.add r1"); err != nil {
				t.Fatal(err)
			}
			if _, err := db.db.ExecContext(ctx, db.bind("INSERT INTO audit (created_at, actor, action) VALUES (?, ?, ?)"),
				"2026-12-23T10:00:00.500Z", "test-audit-bob", "grant.remove r1"); err != nil {
				t.Fatal(err)
			}

			// Re-open triggers timestamp normalization so exact-second 'Z' no longer sorts after '.500'.
			reopened, err := open()
			if err != nil {
				t.Fatal(err)
			}
			defer reopened.Close()

			from := time.Date(2026, 12, 23, 10, 0, 0, 0, time.UTC)
			to := time.Date(2026, 12, 23, 10, 0, 0, 250000000, time.UTC)
			events, total, err := reopened.AuditQuery(ctx, AuditFilter{
				ActionPrefix: "grant.",
				From:         from,
				To:           to,
				Limit:        10,
			})
			if err != nil {
				t.Fatalf("AuditQuery: %v", err)
			}
			if total != 1 || len(events) != 1 || events[0].Actor != "test-audit-alice" {
				t.Fatalf("expected only exact-second normalized row, got total=%d events=%+v", total, events)
			}
			if len(events[0].At) != len(sessionTimeLayout) {
				t.Fatalf("expected fixed-width timestamp, got %q", events[0].At)
			}
		})
	}
}
