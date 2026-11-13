// Package store persists business state and policy versions in SQLite.
package store

import (
	"context"
	"database/sql"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"net/url"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	_ "modernc.org/sqlite"

	"openvpn-management/internal/gateway"
	"openvpn-management/internal/instance"
	"openvpn-management/internal/policy"
)

//go:embed migrations/001_initial.sql
var initialSchema string

var usernamePattern = regexp.MustCompile(`^[a-zA-Z0-9_.@-]{1,64}$`)

// User has a stable internal ID independent of usernames and directory identifiers.
type User struct {
	ID          string
	Username    string
	DisplayName string
	// Source and ExternalID are empty for locally managed accounts.
	Source     string
	ExternalID string
	Enabled    bool
	Eligible   bool
	// SourceDisabled holds the last explicit upstream account lock.
	SourceDisabled bool
	NeedsReview    bool
}

// State is the consistent business view used to build the next policy snapshot.
type State struct {
	Users             []User
	Devices           []policy.Device
	DepartmentParents map[string]string
	DepartmentNames   map[string]string
	Groups            map[string]string
	Memberships       map[string]Membership
	Resources         map[string]netip.Prefix
	Grants            []policy.Grant
	ResourceNames     map[string]string
	Instance          *instance.Config
}

// Membership holds internal IDs for one user's directory memberships.
type Membership struct {
	Departments []string
	Groups      []string
}

// Event records an administrative action without storing credentials.
type Event struct {
	At     string
	Actor  string
	Action string
}

// Store owns the SQLite connection pool.
type Store struct {
	db *sql.DB
}

// Open initializes the database and applies the initial schema.
func Open(ctx context.Context, path string) (*Store, error) {
	absolute, err := filepath.Abs(path)
	if err != nil {
		return nil, err
	}
	dsn := url.URL{Scheme: "file", Path: absolute}
	dsn.RawQuery = "_pragma=busy_timeout%285000%29"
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

// Close closes the SQLite database.
func (s *Store) Close() error {
	return s.db.Close()
}

// State reads the current business state.
func (s *Store) State(ctx context.Context) (State, error) {
	return readState(s.db.QueryRowContext(ctx, "SELECT body FROM state WHERE id = 1"))
}

func readState(row *sql.Row) (State, error) {
	var state State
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
func (s *Store) Latest(ctx context.Context) (gateway.Snapshot, error) {
	var snapshot gateway.Snapshot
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
func (s *Store) Audit(ctx context.Context) ([]Event, error) {
	rows, err := s.db.QueryContext(ctx, "SELECT created_at, actor, action FROM audit ORDER BY id")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var events []Event
	for rows.Next() {
		var event Event
		if err := rows.Scan(&event.At, &event.Actor, &event.Action); err != nil {
			return nil, err
		}
		events = append(events, event)
	}
	return events, rows.Err()
}

// Update commits business state, the new desired policy and its audit event together.
func (s *Store) Update(ctx context.Context, actor, action string, mutate func(*State) error) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	state, err := readState(tx.QueryRowContext(ctx, "SELECT body FROM state WHERE id = 1"))
	if err != nil {
		return err
	}
	if err := mutate(&state); err != nil {
		return err
	}
	var version uint64
	if err := tx.QueryRowContext(ctx, "SELECT COALESCE(MAX(version), 0) + 1 FROM desired_policies").Scan(&version); err != nil {
		return err
	}
	users := make([]policy.User, 0, len(state.Users))
	for _, user := range state.Users {
		membership := state.Memberships[user.ID]
		users = append(users, policy.User{ID: user.ID, Enabled: user.Enabled, Departments: membership.Departments, Groups: membership.Groups})
	}
	snapshot, err := policy.BuildSnapshot(version, policy.State{
		Users: users, Devices: state.Devices, DepartmentParents: state.DepartmentParents,
		Resources: state.Resources, Grants: state.Grants,
	})
	if err != nil {
		return err
	}
	body, err := json.Marshal(state)
	if err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, "INSERT INTO state VALUES (1, ?) ON CONFLICT(id) DO UPDATE SET body = excluded.body", body); err != nil {
		return err
	}
	body, err = json.Marshal(snapshot)
	if err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, "INSERT INTO desired_policies VALUES (?, ?)", version, body); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, "INSERT INTO audit (created_at, actor, action) VALUES (?, ?, ?)", time.Now().UTC().Format(time.RFC3339Nano), actor, action); err != nil {
		return err
	}
	return tx.Commit()
}

// CreateLocalUser saves an enabled local account with no initial eligibility.
func (s *Store) CreateLocalUser(ctx context.Context, username, displayName string) (User, error) {
	username, displayName = strings.TrimSpace(username), strings.TrimSpace(displayName)
	if !usernamePattern.MatchString(username) || displayName == "" || len(displayName) > 256 {
		return User{}, fmt.Errorf("invalid username or display name")
	}
	user := User{ID: "local:" + strings.ToLower(username), Username: username, DisplayName: displayName, Enabled: true}
	err := s.Update(ctx, "admin", "local-user.create "+user.ID, func(state *State) error {
		for _, existing := range state.Users {
			if existing.ID == user.ID {
				return fmt.Errorf("local username already exists")
			}
		}
		state.Users = append(state.Users, user)
		return nil
	})
	if err != nil {
		return User{}, err
	}
	return user, nil
}

// Policy reads a previously generated snapshot for recovery and revocation comparisons.
func (s *Store) Policy(ctx context.Context, version uint64) (gateway.Snapshot, error) {
	var snapshot gateway.Snapshot
	if version == 0 {
		return snapshot, nil
	}
	var body []byte
	if err := s.db.QueryRowContext(ctx, "SELECT body FROM desired_policies WHERE version = ?", version).Scan(&body); err != nil {
		return snapshot, err
	}
	return snapshot, json.Unmarshal(body, &snapshot)
}

// Record appends an audit event for a read-side operation such as profile delivery.
func (s *Store) Record(ctx context.Context, actor, action string) error {
	_, err := s.db.ExecContext(ctx, "INSERT INTO audit (created_at, actor, action) VALUES (?, ?, ?)", time.Now().UTC().Format(time.RFC3339Nano), actor, action)
	return err
}
