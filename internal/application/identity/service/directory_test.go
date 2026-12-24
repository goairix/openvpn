package service

import (
	"context"
	"errors"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	iderr "github.com/goairix/openvpn/internal/domain/identity/errors"
	idmodel "github.com/goairix/openvpn/internal/domain/identity/model"
	idsvc "github.com/goairix/openvpn/internal/domain/identity/service"
	sharedadapter "github.com/goairix/openvpn/internal/infrastructure/adapter/shared"
	idrepo "github.com/goairix/openvpn/internal/infrastructure/persistence/repository/identity"
	domain "github.com/goairix/openvpn/internal/infrastructure/persistence/statedoc"
	"github.com/goairix/openvpn/internal/infrastructure/persistence/store"
	"github.com/goairix/openvpn/internal/infrastructure/persistence/uow"
	"github.com/goairix/openvpn/internal/infrastructure/pkg/directory"
	"github.com/goairix/openvpn/internal/infrastructure/pkg/secretbox"
)

type blockingLDAPSource struct {
	started chan struct{}
	release chan struct{}
	snap    idmodel.DirectorySnapshot
	err     error
}

func (s *blockingLDAPSource) Validate(cfg idmodel.LDAPConfig) error {
	if cfg.URL == "" || cfg.BaseDN == "" || cfg.BindDN == "" {
		return errors.New("invalid ldap config")
	}
	return nil
}

func (s *blockingLDAPSource) Fetch(ctx context.Context, _ idmodel.LDAPConfig) (idmodel.DirectorySnapshot, error) {
	if s.started != nil {
		close(s.started)
	}
	if s.release != nil {
		select {
		case <-s.release:
		case <-ctx.Done():
			return idmodel.DirectorySnapshot{}, ctx.Err()
		}
	}
	return s.snap, s.err
}

func (s *blockingLDAPSource) Authenticate(context.Context, idmodel.LDAPConfig, string, string, string) error {
	return s.err
}

type spyDirAlert struct {
	mu     sync.Mutex
	count  int
	lastOp string
}

func (s *spyDirAlert) NotifyDirectorySyncFailed(_ context.Context, trigger string, _ error) {
	s.mu.Lock()
	s.count++
	s.lastOp = trigger
	s.mu.Unlock()
}

func setupDirectoryTestEnv(t *testing.T, source *blockingLDAPSource) (*DirectoryService, *spyDirAlert, *store.Store) {
	t.Helper()
	ctx := context.Background()
	db, err := store.Open(ctx, filepath.Join(t.TempDir(), "dir.db"))
	if err != nil {
		t.Fatalf("open sqlite: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })

	if err := db.Commit(ctx, "system", "init", func(state *domain.State, v uint64) (domain.Snapshot, error) {
		state.Users = []domain.User{
			{ID: "local:admin", Username: "admin", DisplayName: "Admin", Admin: true, SuperAdmin: true, Enabled: true},
		}
		return domain.Snapshot{Version: v}, nil
	}); err != nil {
		t.Fatalf("seed admin: %v", err)
	}

	box, _ := secretbox.New([]byte("0123456789abcdef0123456789abcdef"))
	committer := uow.NewPolicyCommitter(db, func(_ *domain.State, v uint64) (domain.Snapshot, error) {
		return domain.Snapshot{Version: v}, nil
	})
	alerts := &spyDirAlert{}
	svc := NewDirectoryService(
		idrepo.NewDirectoryRepository(committer, directory.LDAP{}),
		idrepo.NewUserRepository(committer),
		committer,
		idsvc.NewDirectorySyncPlanner(),
		source,
		sharedadapter.NewSecretCipher(box),
		sharedadapter.NewSystemClock(),
		nil,
		nil,
		nil,
		nil,
		alerts,
		nil,
	)
	return svc, alerts, db
}

func TestDirectorySyncConcurrentReturnsConflict(t *testing.T) {
	source := &blockingLDAPSource{
		started: make(chan struct{}),
		release: make(chan struct{}),
		snap: idmodel.DirectorySnapshot{
			Source:          "ldap",
			Departments:     map[string]string{"eng": ""},
			DepartmentNames: map[string]string{"eng": "Eng"},
			Groups:          map[string]string{},
			Users:           []idmodel.DirectoryUser{{ID: "u1", Username: "alice", DisplayName: "Alice", Departments: []string{"eng"}}},
		},
	}
	svc, _, _ := setupDirectoryTestEnv(t, source)
	ctx := context.Background()

	if _, err := svc.SaveConfig(ctx, "local:admin", idmodel.LDAPConfig{
		ID:       "ldap",
		URL:      "ldaps://ldap.example.com:636",
		BindDN:   "cn=reader,dc=example,dc=com",
		BaseDN:   "dc=example,dc=com",
		Password: "secret-password",
	}); err != nil {
		t.Fatalf("save ldap: %v", err)
	}

	done := make(chan error, 1)
	go func() {
		_, err := svc.Sync(ctx, "local:admin", "manual")
		done <- err
	}()
	<-source.started

	if _, err := svc.Sync(ctx, "local:admin", "manual"); !errors.Is(err, iderr.ErrSyncInProgress) {
		t.Fatalf("expected ErrSyncInProgress during concurrent sync, got %v", err)
	}

	close(source.release)
	if err := <-done; err != nil {
		t.Fatalf("first sync failed: %v", err)
	}
}

func TestDirectorySaveEncryptsBindPasswordAndMasksRead(t *testing.T) {
	source := &blockingLDAPSource{}
	svc, _, db := setupDirectoryTestEnv(t, source)
	ctx := context.Background()

	resp, err := svc.SaveConfig(ctx, "local:admin", idmodel.LDAPConfig{
		ID:       "ldap",
		URL:      "ldaps://ldap.example.com:636",
		BindDN:   "cn=reader,dc=example,dc=com",
		BaseDN:   "dc=example,dc=com",
		Password: "plain-bind-password",
	})
	if err != nil {
		t.Fatalf("save ldap: %v", err)
	}
	if !resp.HasPassword || !resp.PasswordEncrypted || resp.Config.Password != "" {
		t.Fatalf("unexpected sanitized response: %+v", resp)
	}
	st, _ := db.State(ctx)
	if strings.Contains(string(st.LDAPConfiguration), "plain-bind-password") {
		t.Fatal("plaintext bind password leaked into persisted state")
	}
}

func TestDirectorySyncFailureEmitsAlert(t *testing.T) {
	source := &blockingLDAPSource{err: errors.New("ldap connection refused")}
	svc, alerts, _ := setupDirectoryTestEnv(t, source)
	ctx := context.Background()

	if _, err := svc.SaveConfig(ctx, "local:admin", idmodel.LDAPConfig{
		ID:       "ldap",
		URL:      "ldaps://ldap.example.com:636",
		BindDN:   "cn=reader,dc=example,dc=com",
		BaseDN:   "dc=example,dc=com",
		Password: "secret-password",
	}); err != nil {
		t.Fatalf("save ldap: %v", err)
	}

	if _, err := svc.Sync(ctx, "local:admin", "scheduled"); err == nil {
		t.Fatal("expected sync failure")
	}
	status := svc.SyncStatus()
	if status.LastError == "" || status.Running {
		t.Fatalf("unexpected status after failure: %+v", status)
	}
	alerts.mu.Lock()
	defer alerts.mu.Unlock()
	if alerts.count != 1 || alerts.lastOp != "scheduled" {
		t.Fatalf("expected 1 ldap sync failed alert, got count=%d trigger=%q", alerts.count, alerts.lastOp)
	}
}
