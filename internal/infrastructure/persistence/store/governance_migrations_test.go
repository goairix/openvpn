package store

import (
	"context"
	"net/netip"
	"os"
	"path/filepath"
	"testing"
	"time"

	authmodel "github.com/goairix/openvpn/internal/domain/auth/model"
	gwmodel "github.com/goairix/openvpn/internal/domain/gateway/model"
	idmodel "github.com/goairix/openvpn/internal/domain/identity/model"
	obsmodel "github.com/goairix/openvpn/internal/domain/observability/model"
	domain "github.com/goairix/openvpn/internal/infrastructure/persistence/statedoc"
)

func TestGovernanceMigrations_IdempotentAndTablesExist(t *testing.T) {
	ctx := context.Background()
	dbPath := filepath.Join(t.TempDir(), "m1.db")

	db, err := Open(ctx, dbPath)
	if err != nil {
		t.Fatalf("first Open failed: %v", err)
	}
	if err := db.Close(); err != nil {
		t.Fatalf("close failed: %v", err)
	}

	// Re-opening must be idempotent.
	db, err = Open(ctx, dbPath)
	if err != nil {
		t.Fatalf("second Open failed: %v", err)
	}
	defer db.Close()

	for _, table := range []string{
		"geo_ip_ranges",
		"access_requests",
		"stepup_grants",
		"review_campaigns",
		"review_items",
		"api_tokens",
		"webauthn_credentials",
		"dns_query_logs",
	} {
		var name string
		if err := db.db.QueryRowContext(ctx, "SELECT name FROM sqlite_master WHERE type='table' AND name=?", table).Scan(&name); err != nil {
			t.Fatalf("expected table %q to exist: %v", table, err)
		}
	}
}

func TestStore_AppendDynamicSnapshot(t *testing.T) {
	ctx := context.Background()
	db, err := Open(ctx, filepath.Join(t.TempDir(), "dyn.db"))
	if err != nil {
		t.Fatalf("open sqlite: %v", err)
	}
	defer db.Close()

	if err := db.Commit(ctx, "admin", "init", func(state *domain.State, v uint64) (domain.Snapshot, error) {
		state.Users = []domain.User{{ID: "local:admin", Username: "admin", Enabled: true}}
		return domain.Snapshot{Version: v}, nil
	}); err != nil {
		t.Fatalf("seed commit: %v", err)
	}

	// No-op must NOT bump desired_policies.version or add audit rows.
	changed, ver, err := db.AppendDynamicSnapshot(ctx, "system", "policy.dynamic.sync", func(_ domain.State, latest domain.Snapshot, _ uint64) (domain.Snapshot, bool, error) {
		return latest, false, nil
	})
	if err != nil || changed || ver != 1 {
		t.Fatalf("expected unchanged version 1, got changed=%v ver=%d err=%v", changed, ver, err)
	}
	audits, _ := db.Audit(ctx)
	if len(audits) != 1 {
		t.Fatalf("expected 1 audit event after no-op, got %d", len(audits))
	}

	// Changed snapshot bumps version to 2 without altering state JSON.
	changed, ver, err = db.AppendDynamicSnapshot(ctx, "system", "policy.dynamic.sync reason=window", func(_ domain.State, _ domain.Snapshot, next uint64) (domain.Snapshot, bool, error) {
		return domain.Snapshot{Version: next, NAT: true}, true, nil
	})
	if err != nil || !changed || ver != 2 {
		t.Fatalf("expected changed version 2, got changed=%v ver=%d err=%v", changed, ver, err)
	}
	latest, err := db.Latest(ctx)
	if err != nil || latest.Version != 2 || !latest.NAT {
		t.Fatalf("unexpected latest snapshot: %+v err=%v", latest, err)
	}
	st, err := db.State(ctx)
	if err != nil || len(st.Users) != 1 || st.Users[0].ID != "local:admin" {
		t.Fatalf("state unexpectedly mutated: %+v err=%v", st, err)
	}
	audits, _ = db.Audit(ctx)
	if len(audits) != 2 {
		t.Fatalf("expected 2 audit events after dynamic append, got %d", len(audits))
	}
}

func TestPostgresMigrations004To006Contract(t *testing.T) {
	dsn := os.Getenv("OPENVPN_TEST_POSTGRES_DSN")
	if dsn == "" {
		t.Skip("set OPENVPN_TEST_POSTGRES_DSN to run PostgreSQL migration 004–006 contract test")
	}
	ctx := context.Background()
	db, err := OpenPostgres(ctx, dsn)
	if err != nil {
		t.Fatalf("first OpenPostgres: %v", err)
	}
	_ = db.Close()

	// Re-open must be idempotent across all 001–006 migrations.
	db, err = OpenPostgres(ctx, dsn)
	if err != nil {
		t.Fatalf("second OpenPostgres: %v", err)
	}
	defer db.Close()

	now := time.Now().UTC().Truncate(time.Second)
	// M2: fqdn_resolutions
	if err := db.UpsertFQDNResolutions(ctx, "pg.corp.internal", []netip.Addr{netip.MustParseAddr("10.40.0.10")}, now, now.Add(5*time.Minute)); err != nil {
		t.Fatalf("pg UpsertFQDNResolutions: %v", err)
	}
	res, err := db.LoadActiveFQDNResolutions(ctx, now)
	if err != nil || len(res) == 0 {
		t.Fatalf("pg LoadActiveFQDNResolutions: %+v err=%v", res, err)
	}

	// M2: flow_logs
	if err := db.UpsertFlowLogs(ctx, []obsmodel.FlowLogRecord{{
		GatewayID: "default", BucketStart: now.Truncate(time.Minute), Action: "deny", Protocol: "tcp",
		SrcTunnelIP: "10.8.0.2", DstIP: "10.40.0.99", DstPort: 5432, UserID: "local:alice", Username: "alice",
		Hits: 3, FirstSeen: now, LastSeen: now,
	}}); err != nil {
		t.Fatalf("pg UpsertFlowLogs: %v", err)
	}
	fp, err := db.QueryFlowLogs(ctx, obsmodel.FlowLogFilter{Action: "deny", DstIP: "10.40.0.99"})
	if err != nil || fp.Total == 0 {
		t.Fatalf("pg QueryFlowLogs: %+v err=%v", fp, err)
	}

	// M2: anomaly_events
	anmID := "anm-pg-" + now.Format("150405")
	if err := db.InsertAnomaly(ctx, obsmodel.AnomalyEvent{
		ID: anmID, GatewayID: "default", RuleKind: obsmodel.AnomalyRuleInternalScan, Severity: obsmodel.AnomalySeverityHigh,
		UserID: "local:alice", Username: "alice", DeviceID: "dev-1", TunnelIP: "10.8.0.2",
		Summary: "pg scan test", DetailJSON: "{}", AutoIsolated: true, Status: obsmodel.AnomalyStatusOpen, DetectedAt: now,
	}); err != nil {
		t.Fatalf("pg InsertAnomaly: %v", err)
	}
	if err := db.ResolveAnomaly(ctx, anmID, obsmodel.AnomalyStatusResolved, "admin", "ok", now); err != nil {
		t.Fatalf("pg ResolveAnomaly: %v", err)
	}

	// M3: gateways, gateway_groups, gateway_publish_state, backup_records
	if err := db.EnsureDefaultCluster(ctx, "/run/openvpn/gateway.sock", now); err != nil {
		t.Fatalf("pg EnsureDefaultCluster: %v", err)
	}
	if err := db.UpsertGatewayPublishState(ctx, gwmodel.GatewayPublishState{
		GatewayID: "default", DesiredVersion: 3, AppliedVersion: 3, AppliedDigest: "deadbeef",
		State: "applied", IsolatedCount: 0, UpdatedAt: now,
	}); err != nil {
		t.Fatalf("pg UpsertGatewayPublishState: %v", err)
	}
	bakID := "bak-pg-" + now.Format("150405")
	if err := db.InsertBackupRecord(ctx, obsmodel.BackupRecord{
		ID: bakID, Kind: "manual", Target: "local", Location: "/tmp/test.ovpnbackup",
		SizeBytes: 1024, SHA256: "abc", PolicyVersion: 3, Status: "completed", CreatedBy: "admin", CreatedAt: now,
	}); err != nil {
		t.Fatalf("pg InsertBackupRecord: %v", err)
	}
	if err := db.DeleteBackupRecord(ctx, bakID); err != nil {
		t.Fatalf("pg DeleteBackupRecord: %v", err)
	}

	// M4: api_tokens (007_automation_and_syslog.sql + 010_api_token_readonly.sql)
	tokID := "tok-pg-" + now.Format("150405")
	tokHash := "hash-pg-" + now.Format("150405")
	if err := db.CreateAPIToken(ctx, authmodel.APIToken{
		ID: tokID, Kind: authmodel.TokenKindServiceAccount, Name: "pg-ci",
		TokenPrefix: "gax_sa_pgtest", TokenHash: tokHash,
		Modules: []idmodel.Module{idmodel.ModuleResources}, ReadOnly: true, CreatedBy: "admin", CreatedAt: now,
	}); err != nil {
		t.Fatalf("pg CreateAPIToken: %v", err)
	}
	gotTok, found, err := db.LookupAPITokenByHash(ctx, tokHash)
	if err != nil || !found || gotTok.ID != tokID || len(gotTok.Modules) != 1 || !gotTok.ReadOnly {
		t.Fatalf("pg LookupAPITokenByHash: got=%+v found=%v err=%v", gotTok, found, err)
	}
	newHash := tokHash + "-rot"
	if err := db.RotateAPITokenHash(ctx, tokID, "gax_sa_rot", newHash); err != nil {
		t.Fatalf("pg RotateAPITokenHash: %v", err)
	}
	if err := db.TouchAPITokenUsage(ctx, tokID, now, "198.51.100.7"); err != nil {
		t.Fatalf("pg TouchAPITokenUsage: %v", err)
	}
	if err := db.RevokeAPIToken(ctx, tokID, now); err != nil {
		t.Fatalf("pg RevokeAPIToken: %v", err)
	}

	// M5: webauthn_credentials (008_webauthn_passkeys.sql)
	passkeyID := "pk-pg-" + now.Format("150405")
	credID := "cred-pg-" + now.Format("150405")
	if err := db.CreateWebAuthnCredential(ctx, authmodel.WebAuthnCredential{
		ID:            passkeyID,
		UserID:        "local:alice",
		Name:          "PG Touch ID",
		CredentialID:  credID,
		PublicKeyCOSE: "pQECAyY",
		Algorithm:     -7,
		SignCount:     1,
		Transports:    []string{"internal"},
		CreatedAt:     now,
	}); err != nil {
		t.Fatalf("pg CreateWebAuthnCredential: %v", err)
	}
	gotPK, found, err := db.GetWebAuthnCredentialByCredID(ctx, credID)
	if err != nil || !found || gotPK.ID != passkeyID || gotPK.Algorithm != -7 || len(gotPK.Transports) != 1 {
		t.Fatalf("pg GetWebAuthnCredentialByCredID: got=%+v found=%v err=%v", gotPK, found, err)
	}
	if err := db.UpdateWebAuthnSignCount(ctx, passkeyID, 2, now.Add(time.Second)); err != nil {
		t.Fatalf("pg UpdateWebAuthnSignCount: %v", err)
	}
	listed, err := db.ListUserWebAuthnCredentials(ctx, "local:alice")
	if err != nil || len(listed) == 0 || listed[0].SignCount != 2 || listed[0].LastUsedAt == nil {
		t.Fatalf("pg ListUserWebAuthnCredentials: listed=%+v err=%v", listed, err)
	}
	if n, err := db.CountAllWebAuthnCredentials(ctx); err != nil || n < 1 {
		t.Fatalf("pg CountAllWebAuthnCredentials: n=%d err=%v", n, err)
	}
	if err := db.DeleteWebAuthnCredential(ctx, passkeyID); err != nil {
		t.Fatalf("pg DeleteWebAuthnCredential: %v", err)
	}

	// M6: dns_query_logs (009_dns_proxy_and_network.sql)
	if err := db.UpsertDNSLogs(ctx, []obsmodel.DNSQueryLogRecord{{
		GatewayID:   "default",
		BucketStart: now.Truncate(time.Minute),
		SrcTunnelIP: "10.8.0.2",
		QName:       "pg-db.corp.internal",
		QType:       "A",
		Action:      "nxdomain",
		UserID:      "local:alice",
		Username:    "alice",
		DeviceID:    "dev-1",
		Hits:        2,
		FirstSeen:   now,
		LastSeen:    now,
	}}); err != nil {
		t.Fatalf("pg UpsertDNSLogs: %v", err)
	}
	dnsPage, err := db.QueryDNSLogs(ctx, obsmodel.DNSQueryLogFilter{Action: "nxdomain", QName: "pg-db.corp"})
	if err != nil || dnsPage.Total == 0 {
		t.Fatalf("pg QueryDNSLogs: %+v err=%v", dnsPage, err)
	}
	if err := db.PurgeOldDNSLogs(ctx, now.Add(time.Hour)); err != nil {
		t.Fatalf("pg PurgeOldDNSLogs: %v", err)
	}
}

func TestMigration011EdgeTablesIdempotent(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "m9-edge.db")
	db, err := Open(ctx, path)
	if err != nil {
		t.Fatalf("first Open failed: %v", err)
	}
	for _, tbl := range []string{"edge_connectors", "tunnel_services", "edge_access_logs"} {
		var name string
		if err := db.db.QueryRowContext(ctx, "SELECT name FROM sqlite_master WHERE type='table' AND name=?", tbl).Scan(&name); err != nil {
			t.Fatalf("expected table %s after migration 011: %v", tbl, err)
		}
	}
	if err := db.Close(); err != nil {
		t.Fatalf("close first db: %v", err)
	}
	// Re-open to verify migration 011 is strictly idempotent.
	db2, err := Open(ctx, path)
	if err != nil {
		t.Fatalf("second Open (idempotency) failed: %v", err)
	}
	_ = db2.Close()
}
