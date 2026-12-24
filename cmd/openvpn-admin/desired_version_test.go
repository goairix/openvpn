package main

import (
	"context"
	"path/filepath"
	"testing"

	domain "github.com/goairix/openvpn/internal/infrastructure/persistence/statedoc"
	"github.com/goairix/openvpn/internal/infrastructure/persistence/store"
)

func TestReadDesiredVersion(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "state.db")
	db, err := store.Open(ctx, path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()

	if err := db.Commit(ctx, "test", "seed", func(state *domain.State, next uint64) (domain.Snapshot, error) {
		return domain.Snapshot{Version: next}, nil
	}); err != nil {
		t.Fatal(err)
	}

	version, err := readDesiredVersion(ctx, config{driver: "sqlite", database: path})
	if err != nil {
		t.Fatalf("read sqlite desired version: %v", err)
	}
	if version != 1 {
		t.Fatalf("expected version 1, got %d", version)
	}

	if _, err := readDesiredVersion(ctx, config{driver: "mysql"}); err == nil {
		t.Fatal("expected error for unsupported driver")
	}
	if _, err := readDesiredVersion(ctx, config{driver: "postgres", dsnFile: filepath.Join(t.TempDir(), "missing")}); err == nil {
		t.Fatal("expected error for missing postgres DSN file")
	}
}
