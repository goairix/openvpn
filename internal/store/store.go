// Package store implements the SQL management repository.
package store

import (
	"context"
	"database/sql"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"path/filepath"
	"time"

	_ "modernc.org/sqlite"

	"github.com/goairix/openvpn/internal/domain"
)

//go:embed migrations/001_initial.sql
var initialSchema string

// Store owns the SQL connection pool and transaction dialect.
type Store struct {
	db       *sql.DB
	postgres bool
}

var _ domain.Repository = (*Store)(nil)

// Open initializes the database and applies the initial schema.
func Open(ctx context.Context, path string) (*Store, error) {
	absolute, err := filepath.Abs(path)
	if err != nil {
		return nil, err
	}
	dsn := url.URL{Scheme: "file", Path: absolute}
	dsn.RawQuery = "_pragma=busy_timeout%285000%29&_txlock=immediate"
	db, err := sql.Open("sqlite", dsn.String())
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1)
	if _, err := db.ExecContext(ctx, initialSchema); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("initialize database: %w", err)
	}
	return &Store{db: db}, nil
}

// DesiredPolicyVersion reads the latest desired policy version from a SQLite
// database in read-only mode without creating files or running migrations.
func DesiredPolicyVersion(ctx context.Context, path string) (uint64, error) {
	absolute, err := filepath.Abs(path)
	if err != nil {
		return 0, err
	}
	dsn := url.URL{Scheme: "file", Path: absolute}
	dsn.RawQuery = "mode=ro&_pragma=busy_timeout%282000%29"
	db, err := sql.Open("sqlite", dsn.String())
	if err != nil {
		return 0, err
	}
	defer db.Close()
	db.SetMaxOpenConns(1)
	var version uint64
	if err := db.QueryRowContext(ctx, "SELECT COALESCE(MAX(version), 0) FROM desired_policies").Scan(&version); err != nil {
		return 0, err
	}
	return version, nil
}

// Close closes the SQLite database.
func (s *Store) Close() error {
	return s.db.Close()
}

// State reads the current business state.
func (s *Store) State(ctx context.Context) (domain.State, error) {
	return readState(s.db.QueryRowContext(ctx, "SELECT body FROM state WHERE id = 1"))
}

func readState(row *sql.Row) (domain.State, error) {
	var state domain.State
	var body []byte
	err := row.Scan(&body)
	if errors.Is(err, sql.ErrNoRows) {
		return state, nil
	}
	if err != nil {
		return state, err
	}
	return state, json.Unmarshal(body, &state)
}

// Latest returns the newest desired policy or the empty bootstrap version.
func (s *Store) Latest(ctx context.Context) (domain.Snapshot, error) {
	var snapshot domain.Snapshot
	var body []byte
	err := s.db.QueryRowContext(ctx, "SELECT body FROM desired_policies ORDER BY version DESC LIMIT 1").Scan(&body)
	if errors.Is(err, sql.ErrNoRows) {
		return snapshot, nil
	}
	if err != nil {
		return snapshot, err
	}
	return snapshot, json.Unmarshal(body, &snapshot)
}

// Audit returns events in commit order.
func (s *Store) Audit(ctx context.Context) ([]domain.Event, error) {
	rows, err := s.db.QueryContext(ctx, "SELECT created_at, actor, action FROM audit ORDER BY id")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var events []domain.Event
	for rows.Next() {
		var event domain.Event
		if err := rows.Scan(&event.At, &event.Actor, &event.Action); err != nil {
			return nil, err
		}
		events = append(events, event)
	}
	return events, rows.Err()
}

// Commit persists business state, the new desired policy and its audit event together.
func (s *Store) Commit(ctx context.Context, actor, action string, change func(*domain.State, uint64) (domain.Snapshot, error)) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	query := "SELECT body FROM state WHERE id = 1"
	if s.postgres {
		// Lock the singleton before reading the state or assigning a policy version.
		query += " FOR UPDATE"
	}
	state, err := readState(tx.QueryRowContext(ctx, query))
	if err != nil {
		return err
	}
	var version uint64
	if err := tx.QueryRowContext(ctx, "SELECT COALESCE(MAX(version), 0) + 1 FROM desired_policies").Scan(&version); err != nil {
		return err
	}
	snapshot, err := change(&state, version)
	if err != nil {
		return err
	}
	body, err := json.Marshal(state)
	if err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, s.bind("INSERT INTO state VALUES (1, ?) ON CONFLICT(id) DO UPDATE SET body = excluded.body"), body); err != nil {
		return err
	}
	body, err = json.Marshal(snapshot)
	if err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, s.bind("INSERT INTO desired_policies VALUES (?, ?)"), version, body); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, s.bind("INSERT INTO audit (created_at, actor, action) VALUES (?, ?, ?)"), time.Now().UTC().Format(time.RFC3339Nano), actor, action); err != nil {
		return err
	}
	return tx.Commit()
}

// Policy reads a previously generated snapshot for recovery and revocation comparisons.
func (s *Store) Policy(ctx context.Context, version uint64) (domain.Snapshot, error) {
	var snapshot domain.Snapshot
	if version == 0 {
		return snapshot, nil
	}
	var body []byte
	if err := s.db.QueryRowContext(ctx, s.bind("SELECT body FROM desired_policies WHERE version = ?"), version).Scan(&body); err != nil {
		return snapshot, err
	}
	return snapshot, json.Unmarshal(body, &snapshot)
}

// Record appends an audit event for a read-side operation such as profile delivery.
func (s *Store) Record(ctx context.Context, actor, action string) error {
	_, err := s.db.ExecContext(ctx, s.bind("INSERT INTO audit (created_at, actor, action) VALUES (?, ?, ?)"), time.Now().UTC().Format(time.RFC3339Nano), actor, action)
	return err
}
