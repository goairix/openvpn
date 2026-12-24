package service

import (
	"context"
	"errors"
	"net/netip"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"

	crederr "github.com/goairix/openvpn/internal/domain/credential/errors"
	"github.com/goairix/openvpn/internal/domain/shared/valueobject"
	credadapter "github.com/goairix/openvpn/internal/infrastructure/adapter/credential"
	legacyapp "github.com/goairix/openvpn/internal/infrastructure/persistence/facade"
	domain "github.com/goairix/openvpn/internal/infrastructure/persistence/statedoc"
	"github.com/goairix/openvpn/internal/infrastructure/persistence/store"
	"github.com/goairix/openvpn/internal/infrastructure/persistence/uow"
	"github.com/goairix/openvpn/internal/infrastructure/pkg/credential"
	gateway "github.com/goairix/openvpn/internal/infrastructure/runtime/firewall"
)

type stubOVPNIssuer struct{}

func (stubOVPNIssuer) IssueDevice(_ context.Context, cfg gateway.DeviceConfig) (string, error) {
	return "client\n# " + cfg.ID + "\n", nil
}
func (stubOVPNIssuer) RevokeDevice(context.Context, string) error { return nil }

func setupDeviceServiceTest(t *testing.T) (*DeviceService, *legacyapp.Service) {
	t.Helper()
	ctx := context.Background()
	db, err := store.Open(ctx, filepath.Join(t.TempDir(), "cred.db"))
	if err != nil {
		t.Fatalf("open sqlite: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })

	mgmt := legacyapp.New(db)
	if err := mgmt.BootstrapAdmin(ctx, "admin", "admin-password-1"); err != nil {
		t.Fatalf("bootstrap: %v", err)
	}
	alice, err := mgmt.CreateAccount(ctx, "local:admin", "alice", "Alice", "alice-password-1")
	if err != nil {
		t.Fatalf("create alice: %v", err)
	}
	bob, err := mgmt.CreateAccount(ctx, "local:admin", "bob", "Bob", "bob-password-1")
	if err != nil {
		t.Fatalf("create bob: %v", err)
	}
	if err := mgmt.Update(ctx, "local:admin", "seed", func(s *domain.State) error {
		s.Instance = &domain.Config{TunnelNetwork: netip.MustParsePrefix("10.8.0.0/24"), Port: 1194, PublicHost: "vpn.example.com"}
		s.Resources = map[string]domain.ResourceAddresses{"r1": {netip.MustParsePrefix("10.50.0.0/24")}}
		s.ResourceNames = map[string]string{"r1": "App"}
		s.Grants = []domain.Grant{
			{Kind: domain.UserSubject, SubjectID: alice.ID, ResourceID: "r1"},
			{Kind: domain.UserSubject, SubjectID: bob.ID, ResourceID: "r1"},
		}
		return nil
	}); err != nil {
		t.Fatalf("seed state: %v", err)
	}

	rawCred := &credential.Service{
		DB:  mgmt,
		VPN: stubOVPNIssuer{},
		Publish: func(context.Context) error {
			return nil
		},
	}
	committer := uow.NewStateUpdaterCommitter(mgmt)
	return NewDeviceService(
		credadapter.NewGatewayBackendAdapter(rawCred),
		credadapter.NewDeviceReadRepositoryAdapter(committer, mgmt, nil),
	), mgmt
}

func TestDeviceServiceConcurrentIssueNoIPCollisionAndRespectsCap(t *testing.T) {
	svc, mgmt := setupDeviceServiceTest(t)
	ctx := context.Background()

	const attempts = 8
	var okCount int32
	var wg sync.WaitGroup
	wg.Add(attempts)
	for i := 0; i < attempts; i++ {
		i := i
		go func() {
			defer wg.Done()
			_, err := svc.IssueOrDownloadUserDevice(ctx, "local:alice", valueobject.ProtocolOpenVPN, "", "laptop-"+string(rune('a'+i)), false)
			if err == nil {
				atomic.AddInt32(&okCount, 1)
			}
		}()
	}
	wg.Wait()

	if got := atomic.LoadInt32(&okCount); got != 3 {
		t.Fatalf("expected exactly 3 devices issued under default cap 3, got %d", got)
	}
	st, _ := mgmt.State(ctx)
	seenIPs := make(map[netip.Addr]bool)
	for _, d := range st.Devices {
		if d.UserID == "local:alice" && !d.Revoked {
			if seenIPs[d.TunnelIP] {
				t.Fatalf("duplicate tunnel IP allocated: %s", d.TunnelIP)
			}
			seenIPs[d.TunnelIP] = true
		}
	}
	if len(seenIPs) != 3 {
		t.Fatalf("expected 3 unique IPs, got %d", len(seenIPs))
	}
}

func TestDeviceServiceCannotRevokeOtherUsersDevice(t *testing.T) {
	svc, _ := setupDeviceServiceTest(t)
	ctx := context.Background()

	delivery, err := svc.IssueOrDownloadUserDevice(ctx, "local:alice", valueobject.ProtocolOpenVPN, "", "alice-mac", false)
	if err != nil {
		t.Fatalf("issue alice device: %v", err)
	}

	if err := svc.RevokeOwnDevice(ctx, "local:bob", delivery.DeviceID); !errors.Is(err, crederr.ErrDeviceNotFound) {
		t.Fatalf("expected bob revoking alice device to fail with ErrDeviceNotFound, got %v", err)
	}
}
