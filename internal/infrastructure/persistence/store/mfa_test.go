package store

import (
	"context"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	domain "github.com/goairix/openvpn/internal/infrastructure/persistence/statedoc"
)

func TestMFAStoreContractAndConcurrentReplay(t *testing.T) {
	for _, backend := range []string{"sqlite", "postgres"} {
		t.Run(backend, func(t *testing.T) {
			ctx := context.Background()
			path := filepath.Join(t.TempDir(), "mfa.db")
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
			userID := "test-mfa-alice"
			defer func() {
				_ = db.DeleteUserMFA(ctx, userID)
				_ = db.Close()
			}()

			now := time.Date(2026, 12, 23, 12, 0, 0, 0, time.UTC)
			if err := db.SetPendingMFA(ctx, userID, "enc:v1:pending", now.Add(10*time.Minute), now); err != nil {
				t.Fatalf("SetPendingMFA: %v", err)
			}
			rec, found, err := db.GetUserMFA(ctx, userID)
			if err != nil || !found || rec.Enabled || rec.PendingSecret != "enc:v1:pending" {
				t.Fatalf("unexpected pending MFA: rec=%+v found=%v err=%v", rec, found, err)
			}

			if err := db.ActivateMFA(ctx, userID, "enc:v1:secret", []string{"hash-1", "hash-2"}, 100, now); err != nil {
				t.Fatalf("ActivateMFA: %v", err)
			}

			// Concurrent TOTP replay on the exact same step 101: strictly one goroutine may succeed.
			var wins atomic.Int32
			var wg sync.WaitGroup
			for range 8 {
				wg.Add(1)
				go func() {
					defer wg.Done()
					if ok, err := db.VerifyAndConsumeTOTP(ctx, userID, 101, now); err == nil && ok {
						wins.Add(1)
					}
				}()
			}
			wg.Wait()
			if wins.Load() != 1 {
				t.Fatalf("expected exactly 1 concurrent TOTP win, got %d", wins.Load())
			}

			// Concurrent recovery code consumption: strictly one goroutine may consume hash-1.
			wins.Store(0)
			for range 8 {
				wg.Add(1)
				go func() {
					defer wg.Done()
					if ok, err := db.ConsumeRecoveryCode(ctx, userID, "hash-1", now); err == nil && ok {
						wins.Add(1)
					}
				}()
			}
			wg.Wait()
			if wins.Load() != 1 {
				t.Fatalf("expected exactly 1 concurrent recovery win, got %d", wins.Load())
			}

			// Challenge save, max attempts eviction, and single-use ConsumeMFAChallenge.
			if err := db.SaveMFAChallenge(ctx, domain.MFAChallenge{
				TokenHash: "chal-attempts",
				UserID:    userID,
				Realm:     "admin",
				ClientIP:  "203.0.113.10",
				ExpiresAt: now.Add(5 * time.Minute),
				CreatedAt: now,
			}); err != nil {
				t.Fatal(err)
			}
			for i := 1; i <= 5; i++ {
				exceeded, err := db.IncrementMFAChallengeAttempts(ctx, "chal-attempts", 5)
				if err != nil {
					t.Fatal(err)
				}
				if (i < 5 && exceeded) || (i == 5 && !exceeded) {
					t.Fatalf("attempt %d: exceeded=%v", i, exceeded)
				}
			}
			if _, found, err := db.GetMFAChallenge(ctx, "chal-attempts"); err != nil || found {
				t.Fatalf("exhausted challenge should be deleted: found=%v err=%v", found, err)
			}

			if err := db.SaveMFAChallenge(ctx, domain.MFAChallenge{
				TokenHash: "chal-once",
				UserID:    userID,
				Realm:     "personal",
				ExpiresAt: now.Add(5 * time.Minute),
				CreatedAt: now,
			}); err != nil {
				t.Fatal(err)
			}
			wins.Store(0)
			for range 6 {
				wg.Add(1)
				go func() {
					defer wg.Done()
					if _, ok, err := db.ConsumeMFAChallenge(ctx, "chal-once"); err == nil && ok {
						wins.Add(1)
					}
				}()
			}
			wg.Wait()
			if wins.Load() != 1 {
				t.Fatalf("expected exactly 1 ConsumeMFAChallenge win, got %d", wins.Load())
			}

			if err := db.DeleteUserMFA(ctx, userID); err != nil {
				t.Fatal(err)
			}
			if _, found, err := db.GetUserMFA(ctx, userID); err != nil || found {
				t.Fatalf("MFA record survived DeleteUserMFA: found=%v err=%v", found, err)
			}
		})
	}
}
