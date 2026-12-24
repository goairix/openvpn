package store

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	domain "github.com/goairix/openvpn/internal/infrastructure/persistence/statedoc"
)

func TestDesiredPolicyVersionSQLite(t *testing.T) {
	ctx := context.Background()
	missing := filepath.Join(t.TempDir(), "missing.db")
	if _, err := DesiredPolicyVersion(ctx, missing); err == nil {
		t.Fatal("expected error for missing SQLite database")
	}
	if _, err := os.Stat(missing); !os.IsNotExist(err) {
		t.Fatalf("read-only check created missing database file: %v", err)
	}

	path := filepath.Join(t.TempDir(), "state.db")
	db, err := Open(ctx, path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()

	version, err := DesiredPolicyVersion(ctx, path)
	if err != nil {
		t.Fatalf("empty database version: %v", err)
	}
	if version != 0 {
		t.Fatalf("expected version 0, got %d", version)
	}

	if err := db.Commit(ctx, "test", "seed", func(state *domain.State, next uint64) (domain.Snapshot, error) {
		return domain.Snapshot{Version: next}, nil
	}); err != nil {
		t.Fatal(err)
	}
	version, err = DesiredPolicyVersion(ctx, path)
	if err != nil {
		t.Fatalf("seeded database version: %v", err)
	}
	if version != 1 {
		t.Fatalf("expected version 1, got %d", version)
	}
}

func TestDesiredPolicyVersionPostgresSanitizesErrors(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()

	if _, err := DesiredPolicyVersionPostgres(ctx, "   "); err == nil {
		t.Fatal("expected error for empty DSN")
	}
	secret := "super-secret-pg-password-98765"
	_, err := DesiredPolicyVersionPostgres(ctx, "postgres://openvpn:"+secret+"@127.0.0.1:1/openvpn?sslmode=disable")
	if err == nil {
		t.Fatal("expected error for unreachable PostgreSQL endpoint")
	}
	if strings.Contains(err.Error(), secret) {
		t.Fatalf("error leaked PostgreSQL password: %v", err)
	}
}

func TestDesiredPolicyVersionPostgresContract(t *testing.T) {
	dsn := os.Getenv("OPENVPN_TEST_POSTGRES_DSN")
	if dsn == "" {
		t.Skip("requires a dedicated PostgreSQL test database")
	}
	ctx := context.Background()
	db, err := OpenPostgres(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()

	var oldState []byte
	_ = db.db.QueryRowContext(ctx, "SELECT body FROM state WHERE id = 1").Scan(&oldState)
	var maxAuditID int64
	_ = db.db.QueryRowContext(ctx, "SELECT COALESCE(MAX(id), 0) FROM audit").Scan(&maxAuditID)

	before, err := DesiredPolicyVersionPostgres(ctx, dsn)
	if err != nil {
		t.Fatalf("read initial postgres version: %v", err)
	}
	if err := db.Commit(ctx, "test", "desired.version", func(state *domain.State, next uint64) (domain.Snapshot, error) {
		return domain.Snapshot{Version: next}, nil
	}); err != nil {
		t.Fatal(err)
	}
	defer func() {
		_, _ = db.db.ExecContext(ctx, "DELETE FROM desired_policies WHERE version = $1", before+1)
		_, _ = db.db.ExecContext(ctx, "DELETE FROM audit WHERE id > $1", maxAuditID)
		if oldState == nil {
			_, _ = db.db.ExecContext(ctx, "DELETE FROM state WHERE id = 1")
		} else {
			_, _ = db.db.ExecContext(ctx, "UPDATE state SET body = $1 WHERE id = 1", oldState)
		}
	}()
	after, err := DesiredPolicyVersionPostgres(ctx, dsn)
	if err != nil {
		t.Fatalf("read updated postgres version: %v", err)
	}
	if after != before+1 {
		t.Fatalf("expected version %d, got %d", before+1, after)
	}
}
