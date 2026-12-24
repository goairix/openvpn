package store

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

func TestMappingDefaultsDoNotRewriteLegacyState(t *testing.T) {
	for _, backend := range []string{"sqlite", "postgres"} {
		t.Run(backend, func(t *testing.T) {
			ctx := context.Background()
			var db *Store
			var err error
			if backend == "postgres" {
				dsn := os.Getenv("OPENVPN_TEST_POSTGRES_DSN")
				if dsn == "" {
					t.Skip("dedicated PostgreSQL required")
				}
				db, err = OpenPostgres(ctx, dsn)
			} else {
				db, err = Open(ctx, filepath.Join(t.TempDir(), "db"))
			}
			if err != nil {
				t.Fatal(err)
			}
			defer db.Close()
			var old []byte
			_ = db.db.QueryRowContext(ctx, "SELECT body FROM state WHERE id=1").Scan(&old)
			defer func() {
				if old == nil {
					_, _ = db.db.ExecContext(ctx, "DELETE FROM state WHERE id=1")
				} else {
					_, _ = db.db.ExecContext(ctx, db.bind("UPDATE state SET body=? WHERE id=1"), old)
				}
			}()
			// A pre-mapping payload must remain byte-identical after reads/default resolution.
			legacy := []byte(`{"WireGuard":{"Enabled":true,"Port":51820,"PublicHost":"vpn.example.test","TunnelNetwork":"10.68.0.0/24","MTU":1420},"Users":[{"ID":"local:alice","Username":"alice","Enabled":true}],"Resources":{"r":["192.168.10.10/32"]},"Grants":[{"Kind":"user","SubjectID":"local:alice","ResourceID":"r"}],"PasswordHashes":{"local:alice":"test-only-opaque-hash"}}`)
			if _, err = db.db.ExecContext(ctx, db.bind("INSERT INTO state(id,body) VALUES(1,?) ON CONFLICT(id) DO UPDATE SET body=excluded.body"), legacy); err != nil {
				t.Fatal(err)
			}
			state, err := db.State(ctx)
			if err != nil {
				t.Fatal(err)
			}
			ports := state.WireGuard.EffectiveMappingPorts()
			if ports.Start != 52000 || ports.End != 52199 || state.WireGuard.MappingPorts != nil {
				t.Fatal("legacy mapping default mutated state")
			}
			if len(state.Users) != 1 || len(state.Grants) != 1 || state.PasswordHashes["local:alice"] != "test-only-opaque-hash" {
				t.Fatal("legacy data lost")
			}
			encoded, err := json.Marshal(state.WireGuard)
			if err != nil {
				t.Fatal(err)
			}
			if bytes.Contains(encoded, []byte("MappingPorts")) {
				t.Fatal("legacy config digest shape changed")
			}
			var after []byte
			if err = db.db.QueryRowContext(ctx, "SELECT body FROM state WHERE id=1").Scan(&after); err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(after, legacy) {
				t.Fatal("read rewrote legacy payload")
			}
		})
	}
}
