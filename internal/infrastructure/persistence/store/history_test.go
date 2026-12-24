package store

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	domain "github.com/goairix/openvpn/internal/infrastructure/persistence/statedoc"
)

func TestSessionHistoryStoreContract(t *testing.T) {
	for _, backend := range []string{"sqlite", "postgres"} {
		t.Run(backend, func(t *testing.T) {
			ctx := context.Background()
			path := filepath.Join(t.TempDir(), "history.db")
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
				_, _ = db.db.ExecContext(ctx, "DELETE FROM session_history WHERE user_id LIKE 'test-hist-%'")
				_ = db.Close()
			}()

			base := time.Date(2026, 12, 23, 10, 0, 0, 0, time.UTC)
			if err := db.UpsertSessionHistory(ctx, domain.SessionHistoryRecord{
				SessionKey:  "test-hist-ovpn-1",
				Protocol:    domain.ProtocolOpenVPN,
				DeviceID:    "dev-1",
				UserID:      "test-hist-alice",
				Username:    "alice",
				DeviceName:  "MacBook",
				TunnelIP:    "10.8.0.2",
				RemoteAddr:  "203.0.113.1:5000",
				ConnectedAt: base,
				LastSeenAt:  base.Add(5 * time.Minute),
				BytesRx:     1000,
				BytesTx:     2000,
			}); err != nil {
				t.Fatalf("UpsertSessionHistory: %v", err)
			}
			// Stale close uses last_seen_at (5 min duration), not current wall clock.
			if err := db.CloseStaleOpenSessions(ctx, domain.ProtocolOpenVPN, nil); err != nil {
				t.Fatalf("CloseStaleOpenSessions: %v", err)
			}
			items, total, err := db.QuerySessionHistory(ctx, domain.SessionHistoryFilter{
				Protocol: "openvpn",
				UserID:   "test-hist-alice",
				Limit:    10,
			})
			if err != nil || total != 1 || len(items) != 1 {
				t.Fatalf("QuerySessionHistory: total=%d len=%d err=%v", total, len(items), err)
			}
			if items[0].DisconnectedAt == nil || items[0].DurationSeconds != 300 || items[0].BytesRx != 1000 {
				t.Fatalf("unexpected closed history row: %+v", items[0])
			}

			// Monotonic byte guard: closing with smaller post-restart delta must not decrease bytes_rx/tx.
			if err := db.UpsertSessionHistory(ctx, domain.SessionHistoryRecord{
				SessionKey:  "test-hist-wg-1",
				Protocol:    domain.ProtocolWireGuard,
				DeviceID:    "dev-wg",
				UserID:      "test-hist-alice",
				Username:    "alice",
				DeviceName:  "iPhone",
				TunnelIP:    "10.9.0.2",
				ConnectedAt: base,
				LastSeenAt:  base.Add(2 * time.Minute),
				BytesRx:     50000,
				BytesTx:     60000,
			}); err != nil {
				t.Fatalf("UpsertSessionHistory wg: %v", err)
			}
			if err := db.CloseSessionHistory(ctx, "test-hist-wg-1", base.Add(3*time.Minute), 180, 10, 20); err != nil {
				t.Fatalf("CloseSessionHistory wg: %v", err)
			}
			wgItems, _, err := db.QuerySessionHistory(ctx, domain.SessionHistoryFilter{Protocol: "wireguard", UserID: "test-hist-alice", Limit: 10})
			if err != nil || len(wgItems) != 1 || wgItems[0].BytesRx != 50000 || wgItems[0].BytesTx != 60000 {
				t.Fatalf("CloseSessionHistory overwrote higher byte counters: %+v err=%v", wgItems, err)
			}

			purged, err := db.PurgeOldSessionHistory(ctx, base.Add(time.Hour))
			if err != nil || purged < 2 {
				t.Fatalf("PurgeOldSessionHistory: purged=%d err=%v", purged, err)
			}
		})
	}
}
