package store_test

import (
	"context"
	"path/filepath"
	"sync"
	"testing"
	"time"

	domain "github.com/goairix/openvpn/internal/infrastructure/persistence/statedoc"
	"github.com/goairix/openvpn/internal/infrastructure/persistence/store"
)

// TestSQLiteRapidContextCancelNoLockLeak verifies that cancelling read contexts mid-flight
// never triggers modernc.org/sqlite's sqlite3_interrupt + sqlite3_close_v2 zombie read-lock leak.
func TestSQLiteRapidContextCancelNoLockLeak(t *testing.T) {
	ctx := context.Background()
	db, err := store.Open(ctx, filepath.Join(t.TempDir(), "cancel-race.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()

	// Seed initial state.
	if err := db.Commit(ctx, "test", "seed", func(state *domain.State, version uint64) (domain.Snapshot, error) {
		return domain.Snapshot{Version: version}, nil
	}); err != nil {
		t.Fatalf("seed commit: %v", err)
	}

	var wg sync.WaitGroup
	stop := make(chan struct{})

	// 4 goroutines firing reads with aggressive short timeouts/cancellations.
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				select {
				case <-stop:
					return
				default:
				}
				rCtx, cancel := context.WithTimeout(ctx, 200*time.Microsecond)
				_, _ = db.State(rCtx)
				_, _ = db.ListGateways(rCtx)
				_, _ = db.ListOpenReviewCampaigns(rCtx)
				cancel()
			}
		}()
	}

	// Perform 25 sequential writes; if any zombie FD held a shared lock, each write would stall 5s.
	start := time.Now()
	for i := 0; i < 25; i++ {
		wCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
		err := db.Record(wCtx, "test", "ping")
		cancel()
		if err != nil {
			close(stop)
			wg.Wait()
			t.Fatalf("write %d failed (possible SQLite lock leak): %v", i, err)
		}
	}
	close(stop)
	wg.Wait()

	if elapsed := time.Since(start); elapsed > 4*time.Second {
		t.Fatalf("writes took %v, expected < 4s (possible lock contention)", elapsed)
	}
}
