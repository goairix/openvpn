package store_test

import (
	"context"
	"database/sql"
	"net/netip"
	"path/filepath"
	"testing"

	"github.com/goairix/openvpn/internal/infrastructure/persistence/facade"
	domain "github.com/goairix/openvpn/internal/infrastructure/persistence/statedoc"
	"github.com/goairix/openvpn/internal/infrastructure/persistence/store"
	"github.com/goairix/openvpn/internal/infrastructure/persistence/uow"
)

// TestLegacyStateSnapshotFullCompatibility verifies that legacy SQLite state JSON rows containing
// single-string resource addresses, devices without Protocol, and WireGuard configs without MappingPorts
// load cleanly through the refactored UoW + PolicyCompiler and commit new versions without data loss.
func TestLegacyStateSnapshotFullCompatibility(t *testing.T) {
	ctx := context.Background()
	dbPath := filepath.Join(t.TempDir(), "legacy.db")

	db, err := store.Open(ctx, dbPath)
	if err != nil {
		t.Fatalf("open sqlite: %v", err)
	}
	if err := db.Commit(ctx, "legacy-seed", "seed", func(state *domain.State, version uint64) (domain.Snapshot, error) {
		return domain.Snapshot{Version: version}, nil
	}); err != nil {
		t.Fatalf("initial commit: %v", err)
	}
	_ = db.Close()

	// Inject a legacy-format JSON payload directly into state(id=1):
	// - Resource "res-legacy" uses the old single-string prefix format ("10.50.0.0/24")
	// - Device "dev-legacy" omits Protocol (must default to OpenVPN)
	// - WireGuard omits MappingPorts (must default to 52000-52199)
	legacyJSON := `{
		"AccessVersion": 1,
		"Users": [
			{"ID": "local:admin", "Username": "admin", "DisplayName": "Admin", "Admin": true, "SuperAdmin": true, "Enabled": true},
			{"ID": "local:alice", "Username": "alice", "DisplayName": "Alice", "Enabled": true}
		],
		"Resources": {
			"res-legacy": "10.50.0.0/24"
		},
		"ResourceNames": {
			"res-legacy": "Legacy App"
		},
		"Grants": [
			{"Kind": "user", "SubjectID": "local:alice", "ResourceID": "res-legacy"}
		],
		"Devices": [
			{"ID": "dev-legacy", "UserID": "local:alice", "TunnelIP": "10.8.0.2", "Enabled": true}
		],
		"Instance": {
			"TunnelNetwork": "10.8.0.0/24",
			"Port": 1194,
			"PublicHost": "vpn.example.com"
		},
		"WireGuard": {
			"Enabled": true,
			"PublicHost": "vpn.example.com",
			"Port": 51820,
			"TunnelNetwork": "10.9.0.0/24",
			"MTU": 1420
		}
	}`
	rawSQL, err := sql.Open("sqlite", dbPath)
	if err != nil {
		t.Fatalf("open raw sqlite: %v", err)
	}
	if _, err := rawSQL.ExecContext(ctx, `UPDATE state SET body = ? WHERE id = 1`, legacyJSON); err != nil {
		_ = rawSQL.Close()
		t.Fatalf("inject legacy json: %v", err)
	}
	_ = rawSQL.Close()

	// Re-open via refactored store + PolicyCommitter and verify read + atomic policy commit.
	db, err = store.Open(ctx, dbPath)
	if err != nil {
		t.Fatalf("reopen sqlite: %v", err)
	}
	defer db.Close()

	mgmt := facade.New(db)
	committer := uow.NewStateUpdaterCommitter(mgmt)

	st, err := committer.ReadState(ctx)
	if err != nil {
		t.Fatalf("read legacy state: %v", err)
	}
	if got := st.Resources["res-legacy"]; len(got) != 1 || got[0] != netip.MustParsePrefix("10.50.0.0/24") {
		t.Fatalf("legacy single-string resource not decoded: %+v", got)
	}
	if len(st.Devices) != 1 || st.Devices[0].Protocol.Effective() != domain.ProtocolOpenVPN {
		t.Fatalf("legacy device protocol did not default to OpenVPN: %+v", st.Devices)
	}
	if st.WireGuard == nil || st.WireGuard.EffectiveMappingPorts().Start != 52000 || st.WireGuard.EffectiveMappingPorts().End != 52199 {
		t.Fatalf("legacy WireGuard mapping ports did not default to 52000-52199: %+v", st.WireGuard)
	}

	if err := committer.WithinPolicyTx(ctx, "local:admin", "legacy.compat.update", func(txCtx context.Context) error {
		cur, ok := uow.StateFromContext(txCtx)
		if !ok {
			t.Fatalf("expected in-tx state")
		}
		cur.ResourceNames["res-legacy"] = "Legacy App Updated"
		return nil
	}); err != nil {
		t.Fatalf("WithinPolicyTx on legacy state failed: %v", err)
	}

	snap, err := db.Latest(ctx)
	if err != nil {
		t.Fatalf("read latest policy snapshot: %v", err)
	}
	if snap.Version < 2 {
		t.Fatalf("expected version >= 2 after commit, got %d", snap.Version)
	}
	if len(snap.Devices) != 1 || snap.Devices[0].TunnelIP != netip.MustParseAddr("10.8.0.2") {
		t.Fatalf("expected legacy device preserved in compiled policy: %+v", snap.Devices)
	}
	if len(snap.Devices[0].Destinations) != 1 || snap.Devices[0].Destinations[0] != netip.MustParsePrefix("10.50.0.0/24") {
		t.Fatalf("expected legacy single-string resource compiled into device destinations: %+v", snap.Devices[0])
	}
}
