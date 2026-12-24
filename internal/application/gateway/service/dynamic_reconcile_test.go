package service

import (
	"context"
	"net/netip"
	"path/filepath"
	"sync"
	"testing"
	"time"

	gwmodel "github.com/goairix/openvpn/internal/domain/gateway/model"
	gwport "github.com/goairix/openvpn/internal/domain/gateway/port"
	"github.com/goairix/openvpn/internal/infrastructure/persistence/facade"
	domain "github.com/goairix/openvpn/internal/infrastructure/persistence/statedoc"
	"github.com/goairix/openvpn/internal/infrastructure/persistence/store"
)

func TestSyncDynamicPolicy_DigestGatedNoVersionStorm(t *testing.T) {
	ctx := context.Background()
	db, err := store.Open(ctx, filepath.Join(t.TempDir(), "dyn-reconcile.db"))
	if err != nil {
		t.Fatalf("open sqlite: %v", err)
	}
	defer db.Close()

	mgmt := facade.New(db)
	currentTime := time.Date(2026, 12, 21, 10, 0, 0, 0, time.UTC) // Monday 10:00 UTC
	mgmt.SetDynamicProvider(func(_ context.Context) facade.DynamicPolicyInputs {
		return facade.DynamicPolicyInputs{Now: currentTime}
	})

	if err := mgmt.Update(ctx, "local:admin", "seed", func(state *domain.State) error {
		state.Users = []domain.User{{ID: "local:alice", Username: "alice", Enabled: true}}
		state.Devices = []domain.Device{{ID: "dev1", UserID: "local:alice", TunnelIP: netip.MustParseAddr("10.8.0.2"), Enabled: true}}
		state.Resources = map[string]domain.ResourceAddresses{
			"res1": {netip.MustParsePrefix("10.10.0.10/32")},
		}
		state.Grants = []domain.Grant{
			{
				Kind:       domain.UserSubject,
				SubjectID:  "local:alice",
				ResourceID: "res1",
				Condition: &domain.AccessCondition{
					TimeWindows: []domain.TimeWindow{
						{Timezone: "UTC", Weekdays: []int{1}, StartMinute: 9 * 60, EndMinute: 18 * 60},
					},
				},
			},
		}
		return nil
	}); err != nil {
		t.Fatalf("seed update: %v", err)
	}

	// Still inside 09:00-18:00 window: repeated SyncDynamicPolicy must be a zero-write no-op.
	for i := 0; i < 5; i++ {
		changed, ver, err := mgmt.SyncDynamicPolicy(ctx, "system", "reconcile")
		if err != nil {
			t.Fatalf("sync #%d failed: %v", i, err)
		}
		if changed || ver != 1 {
			t.Fatalf("expected no-op at version 1, got changed=%v ver=%d", changed, ver)
		}
	}

	// Cross 18:00 boundary -> must bump version once and drop res1 from device destinations.
	currentTime = time.Date(2026, 12, 21, 18, 1, 0, 0, time.UTC)
	changed, ver, err := mgmt.SyncDynamicPolicy(ctx, "system", "reconcile")
	if err != nil || !changed || ver != 2 {
		t.Fatalf("expected single dynamic bump to v2, got changed=%v ver=%d err=%v", changed, ver, err)
	}
	latest, err := db.Latest(ctx)
	if err != nil {
		t.Fatalf("read latest: %v", err)
	}
	if len(latest.Devices) != 1 || len(latest.Devices[0].Destinations) != 0 {
		t.Fatalf("expected res1 stripped after 18:00, got %+v", latest.Devices)
	}

	// Subsequent reconcile outside window must again be a no-op at v2.
	changed, ver, err = mgmt.SyncDynamicPolicy(ctx, "system", "reconcile")
	if err != nil || changed || ver != 2 {
		t.Fatalf("expected no-op at v2, got changed=%v ver=%d err=%v", changed, ver, err)
	}
}

type blockingEndpointRuntime struct {
	started chan struct{}
	release chan struct{}
}

func (b *blockingEndpointRuntime) HasSessions() bool { return true }
func (b *blockingEndpointRuntime) Sessions(_ context.Context) ([]gwmodel.OpenVPNSession, error) {
	close(b.started)
	<-b.release
	return []gwmodel.OpenVPNSession{
		{CommonName: "dev1", RemoteAddress: "203.0.113.10:51234"},
	}, nil
}
func (b *blockingEndpointRuntime) HasDisconnect() bool { return false }
func (b *blockingEndpointRuntime) Disconnect(_ context.Context, _ gwmodel.SessionTarget) error {
	return nil
}
func (b *blockingEndpointRuntime) HasWireGuardPeers() bool { return false }
func (b *blockingEndpointRuntime) WireGuardPeers(_ context.Context) ([]gwmodel.WireGuardPeer, error) {
	return nil, nil
}
func (b *blockingEndpointRuntime) HasDiagnostics() bool { return false }
func (b *blockingEndpointRuntime) Diagnostics(_ context.Context) (gwmodel.GatewayDiagnostics, error) {
	return gwmodel.GatewayDiagnostics{}, nil
}

type stubRuntimeRepo struct{}

func (stubRuntimeRepo) ReadDeviceOwnerSnapshot(_ context.Context) (gwport.DeviceOwnerSnapshot, error) {
	return gwport.DeviceOwnerSnapshot{}, nil
}
func (stubRuntimeRepo) RecordAudit(_ context.Context, _, _ string) error { return nil }

func TestReconcile_DoesNotHoldMutationMuDuringEndpointRPC(t *testing.T) {
	var mu sync.Mutex
	rt := &blockingEndpointRuntime{
		started: make(chan struct{}),
		release: make(chan struct{}),
	}
	var observed map[string]netip.Addr
	svc := NewRuntimeService(rt, stubRuntimeRepo{}, nil, ReconcileCollaborators{
		MutationMu:               &mu,
		HasSourceConditionGrants: func(context.Context) (bool, error) { return true, nil },
		UpdateDeviceEndpoints: func(m map[string]netip.Addr) {
			observed = m
		},
	})

	done := make(chan error, 1)
	go func() {
		done <- svc.Reconcile(context.Background())
	}()

	<-rt.started
	// MutationMu MUST be acquirable while Sessions() RPC is blocked.
	if !mu.TryLock() {
		close(rt.release)
		t.Fatalf("MutationMu was held during gateway endpoint RPC")
	}
	mu.Unlock()
	close(rt.release)

	if err := <-done; err != nil {
		t.Fatalf("Reconcile returned error: %v", err)
	}
	if observed["dev1"] != netip.MustParseAddr("203.0.113.10") {
		t.Fatalf("expected parsed endpoint 203.0.113.10, got %v", observed)
	}
}
