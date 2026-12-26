package store

import (
	"context"
	"database/sql"
	_ "embed"
	"errors"
	"fmt"
	"strings"

	_ "github.com/jackc/pgx/v5/stdlib"
)

//go:embed migrations/postgres/001_initial.sql
var postgresSchema string

//go:embed migrations/postgres/002_audit_and_mfa.sql
var postgresAuditAndMFASchema string

//go:embed migrations/postgres/003_session_history.sql
var postgresSessionHistorySchema string

//go:embed migrations/postgres/004_zero_trust_governance.sql
var postgresZeroTrustGovernanceSchema string

//go:embed migrations/postgres/005_flow_logs_and_anomalies.sql
var postgresFlowLogsAndAnomaliesSchema string

//go:embed migrations/postgres/006_multi_gateway_and_ha.sql
var postgresMultiGatewayAndHASchema string

//go:embed migrations/postgres/007_automation_and_syslog.sql
var postgresAutomationAndSyslogSchema string

//go:embed migrations/postgres/008_webauthn_passkeys.sql
var postgresWebauthnPasskeysSchema string

//go:embed migrations/postgres/009_dns_proxy_and_network.sql
var postgresDNSProxyAndNetworkSchema string

//go:embed migrations/postgres/010_api_token_readonly.sql
var postgresAPITokenReadOnlySchema string

//go:embed migrations/postgres/011_edge_mux_tunnel_proxy.sql
var postgresEdgeMuxTunnelProxySchema string

//go:embed migrations/postgres/012_sdwan_backbone_and_pbr.sql
var postgresSDWANBackboneAndPBRSchema string

var postgresMigrations = []string{
	postgresSchema,
	postgresAuditAndMFASchema,
	postgresSessionHistorySchema,
	postgresZeroTrustGovernanceSchema,
	postgresFlowLogsAndAnomaliesSchema,
	postgresMultiGatewayAndHASchema,
	postgresAutomationAndSyslogSchema,
	postgresWebauthnPasskeysSchema,
	postgresDNSProxyAndNetworkSchema,
	postgresAPITokenReadOnlySchema,
	postgresEdgeMuxTunnelProxySchema,
	postgresSDWANBackboneAndPBRSchema,
}

// OpenPostgres initializes the PostgreSQL repository in the configured database.
func OpenPostgres(ctx context.Context, dsn string) (*Store, error) {
	if strings.TrimSpace(dsn) == "" {
		return nil, errors.New("PostgreSQL DSN is required")
	}
	db, err := sql.Open("pgx", dsn)
	if err != nil {
		return nil, errors.New("invalid PostgreSQL connection configuration")
	}
	if err := initPostgres(ctx, db); err != nil {
		_ = db.Close()
		return nil, err
	}
	return &Store{db: db, postgres: true}, nil
}

// DesiredPolicyVersionPostgres reads the latest desired policy version from
// PostgreSQL in a read-only transaction without initializing schema or taking
// advisory locks. Error messages intentionally omit the raw DSN.
func DesiredPolicyVersionPostgres(ctx context.Context, dsn string) (uint64, error) {
	if strings.TrimSpace(dsn) == "" {
		return 0, errors.New("PostgreSQL DSN is required")
	}
	db, err := sql.Open("pgx", dsn)
	if err != nil {
		return 0, errors.New("invalid PostgreSQL connection configuration")
	}
	defer db.Close()
	db.SetMaxOpenConns(1)
	tx, err := db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return 0, errors.New("connect to PostgreSQL repository")
	}
	defer tx.Rollback()
	var version uint64
	if err := tx.QueryRowContext(ctx, "SELECT COALESCE(MAX(version), 0) FROM desired_policies").Scan(&version); err != nil {
		return 0, errors.New("query PostgreSQL desired policy version")
	}
	return version, nil
}

func initPostgres(ctx context.Context, db *sql.DB) error {
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return errors.New("connect to PostgreSQL repository")
	}
	defer tx.Rollback()
	// Serialize initialization when two processes start against a fresh database.
	if _, err := tx.ExecContext(ctx, "SELECT pg_advisory_xact_lock(616171024)"); err != nil {
		return err
	}
	for _, migration := range postgresMigrations {
		for _, statement := range strings.Split(migration, ";") {
			if strings.TrimSpace(statement) == "" {
				continue
			}
			if _, err := tx.ExecContext(ctx, statement); err != nil {
				return fmt.Errorf("initialize PostgreSQL repository: %w", err)
			}
		}
	}
	pgStore := &Store{db: db, postgres: true}
	if err := pgStore.normalizeAuditTimestamps(ctx, tx); err != nil {
		return fmt.Errorf("normalize PostgreSQL audit timestamps: %w", err)
	}
	return tx.Commit()
}

func (s *Store) bind(query string) string {
	if !s.postgres {
		return query
	}
	var builder strings.Builder
	index := 0
	for _, ch := range query {
		if ch == '?' {
			index++
			fmt.Fprintf(&builder, "$%d", index)
		} else {
			builder.WriteRune(ch)
		}
	}
	return builder.String()
}
