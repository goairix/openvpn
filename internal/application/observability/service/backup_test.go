package service_test

import (
	"context"
	"crypto/rand"
	"os"
	"path/filepath"
	"testing"
	"time"

	obsapp "github.com/goairix/openvpn/internal/application/observability/service"
	obsmodel "github.com/goairix/openvpn/internal/domain/observability/model"
	obsadapter "github.com/goairix/openvpn/internal/infrastructure/adapter/observability"
	sharedadapter "github.com/goairix/openvpn/internal/infrastructure/adapter/shared"
	obsrepo "github.com/goairix/openvpn/internal/infrastructure/persistence/repository/observability"
	domain "github.com/goairix/openvpn/internal/infrastructure/persistence/statedoc"
	"github.com/goairix/openvpn/internal/infrastructure/persistence/store"
	"github.com/goairix/openvpn/internal/infrastructure/persistence/uow"
	"github.com/goairix/openvpn/internal/infrastructure/pkg/backup"
	"github.com/goairix/openvpn/internal/infrastructure/pkg/secretbox"
)

func TestBackupServiceLocalRunRetentionAndOpenArchive(t *testing.T) {
	ctx := context.Background()
	tmp := t.TempDir()
	db, err := store.Open(ctx, filepath.Join(tmp, "vpn.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()

	if err := db.Commit(ctx, "system", "init", func(state *domain.State, v uint64) (domain.Snapshot, error) {
		state.Users = []domain.User{{ID: "local:admin", Username: "admin", Admin: true, SuperAdmin: true, Enabled: true}}
		return domain.Snapshot{Version: v}, nil
	}); err != nil {
		t.Fatal(err)
	}

	committer := uow.NewPolicyCommitter(db, func(_ *domain.State, v uint64) (domain.Snapshot, error) {
		return domain.Snapshot{Version: v}, nil
	})
	rawKey := make([]byte, 32)
	_, _ = rand.Read(rawKey)
	box, _ := secretbox.New(rawKey)
	cipher := sharedadapter.NewSecretCipher(box)
	ids := sharedadapter.NewCryptoIDGenerator()
	clk := &fixedObsClock{now: time.Date(2026, 12, 25, 3, 0, 0, 0, time.UTC)}

	repo := obsrepo.NewBackupRepository(db, committer)
	engine := obsadapter.NewBackupEngineAdapter(nil)
	svc := obsapp.NewBackupService(repo, committer, cipher, engine, nil, nil, ids, clk)

	bakDir := filepath.Join(tmp, "backups")
	pass := "super-secret-recovery-passphrase-2026"
	view, err := svc.SaveConfig(ctx, "local:admin", obsapp.SaveBackupConfigCommand{
		Enabled:        true,
		Schedule:       obsmodel.BackupScheduleDaily,
		LocalDir:       bakDir,
		RetentionCount: 2,
		Passphrase:     pass,
	})
	if err != nil || !view.HasPassphrase {
		t.Fatalf("save backup config: %+v err=%v", view, err)
	}

	// Run 3 backups -> retention=2 should keep the 2 newest files on disk!
	for i := 0; i < 3; i++ {
		clk.now = clk.now.Add(time.Minute)
		recs, err := svc.RunNow(ctx, "local:admin", obsmodel.BackupKindManual, "")
		if err != nil || len(recs) != 1 || recs[0].Status != obsmodel.BackupStatusCompleted {
			t.Fatalf("backup run %d failed: %+v err=%v", i, recs, err)
		}
	}

	list, err := svc.List(ctx)
	if err != nil || len(list) != 2 {
		t.Fatalf("expected 2 retained backups, got %d (err=%v)", len(list), err)
	}
	// Verify latest backup decrypts cleanly and contains both database.sqlite and state_snapshot.json.
	_, rawArchive, err := svc.ReadLocalArchive(ctx, list[0].ID)
	if err != nil {
		t.Fatalf("read local archive: %v", err)
	}
	manifest, files, err := backup.OpenArchive(pass, rawArchive)
	if err != nil {
		t.Fatalf("open sealed backup: %v", err)
	}
	if manifest.DBDriver != "sqlite" || len(files["database.sqlite"]) == 0 || len(files["state_snapshot.json"]) == 0 {
		t.Fatalf("unexpected restored archive contents: manifest=%+v keys=%v", manifest, len(files))
	}
	entries, _ := os.ReadDir(bakDir)
	if len(entries) != 2 {
		t.Fatalf("expected 2 files on disk after pruning, got %d", len(entries))
	}
}
