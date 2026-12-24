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

func TestSessionStoreContract(t *testing.T) {
	for _, backend := range []string{"sqlite", "postgres"} {
		t.Run(backend, func(t *testing.T) {
			ctx := context.Background()
			path := filepath.Join(t.TempDir(), "sessions.db")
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
				_, _ = db.db.ExecContext(ctx, "DELETE FROM sessions WHERE user_id LIKE 'test-sess-%'")
				_ = db.Close()
			}()

			base := time.Date(2026, 12, 23, 10, 0, 0, 0, time.UTC)
			userID := "test-sess-alice"

			// Save 4 sessions with maxPerUser=3: the oldest (0) must be evicted.
			for i := range 4 {
				rec := domain.SessionRecord{
					TokenHash:    fmt.Sprintf("hash-alice-%d", i),
					Realm:        "admin",
					UserID:       userID,
					PasswordHash: "pw-v1",
					CSRF:         fmt.Sprintf("csrf-%d", i),
					CreatedAt:    base.Add(time.Duration(i) * time.Second),
					ExpiresAt:    base.Add(8 * time.Hour),
				}
				if err := db.SaveSession(ctx, rec, 3); err != nil {
					t.Fatalf("SaveSession %d: %v", i, err)
				}
			}
			if _, found, err := db.GetSession(ctx, "hash-alice-0"); err != nil || found {
				t.Fatalf("oldest session should have been evicted: found=%v err=%v", found, err)
			}
			got, found, err := db.GetSession(ctx, "hash-alice-3")
			if err != nil || !found || got.CSRF != "csrf-3" || got.Realm != "admin" {
				t.Fatalf("GetSession newest: got=%+v found=%v err=%v", got, found, err)
			}

			// Reopen store and verify persistence across restart.
			reopened, err := open()
			if err != nil {
				t.Fatal(err)
			}
			defer reopened.Close()
			got2, found, err := reopened.GetSession(ctx, "hash-alice-3")
			if err != nil || !found || got2.UserID != userID {
				t.Fatalf("reopened GetSession failed: got=%+v found=%v err=%v", got2, found, err)
			}

			// PurgeExpiredSessions removes only expired entries.
			expired := domain.SessionRecord{
				TokenHash:    "hash-bob-expired",
				Realm:        "personal",
				UserID:       "test-sess-bob",
				PasswordHash: "pw-v1",
				CSRF:         "csrf-exp",
				CreatedAt:    base,
				ExpiresAt:    base.Add(time.Minute),
			}
			if err := reopened.SaveSession(ctx, expired, 16); err != nil {
				t.Fatal(err)
			}
			if err := reopened.PurgeExpiredSessions(ctx, base.Add(2*time.Minute)); err != nil {
				t.Fatal(err)
			}
			if _, found, err := reopened.GetSession(ctx, "hash-bob-expired"); err != nil || found {
				t.Fatalf("expired session not purged: found=%v err=%v", found, err)
			}

			// DeleteSession & DeleteUserSessions.
			if err := reopened.DeleteSession(ctx, "hash-alice-1"); err != nil {
				t.Fatal(err)
			}
			if _, found, err := reopened.GetSession(ctx, "hash-alice-1"); err != nil || found {
				t.Fatalf("deleted session still present: found=%v err=%v", found, err)
			}
			if err := reopened.DeleteUserSessions(ctx, userID); err != nil {
				t.Fatal(err)
			}
			if _, found, err := reopened.GetSession(ctx, "hash-alice-3"); err != nil || found {
				t.Fatalf("user session still present after DeleteUserSessions: found=%v err=%v", found, err)
			}

			// RotateUserSession atomically replaces all sessions for one user without affecting other users.
			for _, rec := range []domain.SessionRecord{
				{TokenHash: "hash-rot-a1", Realm: "personal", UserID: "test-sess-rot-a", PasswordHash: "pw-v1", CSRF: "c1", CreatedAt: base, ExpiresAt: base.Add(8 * time.Hour)},
				{TokenHash: "hash-rot-a2", Realm: "admin", UserID: "test-sess-rot-a", PasswordHash: "pw-v1", CSRF: "c2", CreatedAt: base.Add(time.Second), ExpiresAt: base.Add(8 * time.Hour)},
				{TokenHash: "hash-rot-b1", Realm: "personal", UserID: "test-sess-rot-b", PasswordHash: "pw-b", CSRF: "cb", CreatedAt: base, ExpiresAt: base.Add(8 * time.Hour)},
			} {
				if err := reopened.SaveSession(ctx, rec, 16); err != nil {
					t.Fatal(err)
				}
			}
			replacement := domain.SessionRecord{
				TokenHash:    "hash-rot-a-new",
				Realm:        "personal",
				UserID:       "test-sess-rot-a",
				PasswordHash: "pw-v2",
				CSRF:         "c-new",
				CreatedAt:    base.Add(2 * time.Second),
				ExpiresAt:    base.Add(8 * time.Hour),
			}
			if err := reopened.RotateUserSession(ctx, "test-sess-rot-a", replacement); err != nil {
				t.Fatalf("RotateUserSession: %v", err)
			}
			for _, stale := range []string{"hash-rot-a1", "hash-rot-a2"} {
				if _, found, err := reopened.GetSession(ctx, stale); err != nil || found {
					t.Fatalf("stale session %s survived rotation: found=%v err=%v", stale, found, err)
				}
			}
			gotRot, found, err := reopened.GetSession(ctx, "hash-rot-a-new")
			if err != nil || !found || gotRot.PasswordHash != "pw-v2" || gotRot.CSRF != "c-new" {
				t.Fatalf("rotated session missing or wrong: got=%+v found=%v err=%v", gotRot, found, err)
			}
			if _, found, err := reopened.GetSession(ctx, "hash-rot-b1"); err != nil || !found {
				t.Fatalf("other user session affected by rotation: found=%v err=%v", found, err)
			}
		})
	}
}
