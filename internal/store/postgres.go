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
	for _, statement := range strings.Split(postgresSchema, ";") {
		if strings.TrimSpace(statement) == "" {
			continue
		}
		if _, err := tx.ExecContext(ctx, statement); err != nil {
			return fmt.Errorf("initialize PostgreSQL repository: %w", err)
		}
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
