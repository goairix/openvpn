package service_test

import (
	"context"
	"crypto/rand"
	"errors"
	"net/netip"
	"path/filepath"
	"sync"
	"testing"

	gwapp "github.com/goairix/openvpn/internal/application/gateway/service"
	accessmodel "github.com/goairix/openvpn/internal/domain/access/model"
	gwmodel "github.com/goairix/openvpn/internal/domain/gateway/model"
	gwport "github.com/goairix/openvpn/internal/domain/gateway/port"
	gwsvc "github.com/goairix/openvpn/internal/domain/gateway/service"
	gwadapter "github.com/goairix/openvpn/internal/infrastructure/adapter/gateway"
	sharedadapter "github.com/goairix/openvpn/internal/infrastructure/adapter/shared"
	gwrepo "github.com/goairix/openvpn/internal/infrastructure/persistence/repository/gateway"
	domain "github.com/goairix/openvpn/internal/infrastructure/persistence/statedoc"
	"github.com/goairix/openvpn/internal/infrastructure/persistence/store"
	"github.com/goairix/openvpn/internal/infrastructure/persistence/uow"
	"github.com/goairix/openvpn/internal/infrastructure/pkg/secretbox"
)

type fakeTransport struct {
	mu          sync.Mutex
	active      gwmodel.PolicyStatus
	failApply   bool
	isolatedIPs []netip.Addr
}

func (f *fakeTransport) SnapshotDigest(s accessmodel.PolicySnapshot) (string, error) {
	return "digest-" + string(rune('0'+s.Version)), nil
}

func (f *fakeTransport) ApplyPolicy(_ context.Context, s accessmodel.PolicySnapshot) (gwmodel.PolicyStatus, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.failApply {
		return f.active, errors.New("simulated remote apply failure")
	}
	d, _ := f.SnapshotDigest(s)
	f.active = gwmodel.PolicyStatus{Version: s.Version, Digest: d}
	return f.active, nil
}

func (f *fakeTransport) ReadPolicy(_ context.Context) (gwmodel.PolicyStatus, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.active, nil
}

func (f *fakeTransport) Isolate(_ context.Context, version uint64, addrs []netip.Addr) (gwmodel.PolicyStatus, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.isolatedIPs = append(f.isolatedIPs[:0], addrs...)
	f.active.Version = version
	f.active.Isolated = append([]netip.Addr(nil), addrs...)
	return f.active, nil
}

type fakeFactory struct {
	gwadapter.MTLSFactoryAdapter
	remoteTransport gwport.GatewayTransport
}

func (f fakeFactory) BuildMTLS(_ string, _, _, _ []byte) (gwport.GatewayTransport, error) {
	return f.remoteTransport, nil
}

func TestMultiGatewayClusterBundleAndFanOutIsolation(t *testing.T) {
	ctx := context.Background()
	db, err := store.Open(ctx, filepath.Join(t.TempDir(), "cluster.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()

	// Seed initial state; test committer retains active device rules until revoked flag is set.
	revoked := false
	committer := uow.NewPolicyCommitter(db, func(_ *domain.State, v uint64) (domain.Snapshot, error) {
		if revoked {
			return domain.Snapshot{Version: v}, nil
		}
		return domain.Snapshot{
			Version: v,
			Devices: []domain.DevicePolicy{
				{TunnelIP: netip.MustParseAddr("10.8.0.2"), Destinations: []netip.Prefix{netip.MustParsePrefix("10.20.0.0/24")}},
			},
		}, nil
	})
	rawKey := make([]byte, 32)
	_, _ = rand.Read(rawKey)
	box, err := secretbox.New(rawKey)
	if err != nil {
		t.Fatal(err)
	}
	cipher := sharedadapter.NewSecretCipher(box)
	ids := sharedadapter.NewCryptoIDGenerator()
	clock := sharedadapter.NewSystemClock()

	localTr := &fakeTransport{}
	remoteTr := &fakeTransport{}

	clusterRepo := gwrepo.NewClusterRepository(db, committer)
	snapRepo := gwrepo.NewSnapshotRepository(db)
	clusterSvc := gwapp.NewGatewayClusterService(
		clusterRepo,
		committer,
		cipher,
		fakeFactory{remoteTransport: remoteTr},
		localTr,
		"/run/openvpn/gateway.sock",
		nil,
		nil,
		ids,
		clock,
	)

	// Overview seeds default group and default gateway.
	ov, err := clusterSvc.Overview(ctx)
	if err != nil || len(ov.Groups) != 1 || len(ov.Gateways) != 1 {
		t.Fatalf("unexpected seeded overview: %+v err=%v", ov, err)
	}

	// Register a remote mTLS gateway and issue a one-time server cert bundle.
	remoteGW, err := clusterSvc.SaveGateway(ctx, "local:admin", gwmodel.GatewayNode{
		ID:         "gw-east",
		GroupID:    gwmodel.DefaultGatewayGroupID,
		Name:       "华东备网关",
		Transport:  gwmodel.GatewayTransportMTLS,
		Endpoint:   "https://10.0.0.20:9443",
		PublicHost: "east.vpn.example.com",
		Role:       gwmodel.GatewayRoleStandby,
		Priority:   20,
		Enabled:    true,
	})
	if err != nil {
		t.Fatalf("save remote gateway: %v", err)
	}
	bundle, err := clusterSvc.IssueGatewayBundle(ctx, "local:admin", remoteGW.ID, nil)
	if err != nil || bundle.CACertPEM == "" || bundle.ServerCertPEM == "" || bundle.ServerKeyPEM == "" {
		t.Fatalf("issue gateway bundle: %+v err=%v", bundle, err)
	}
	if bundle.AllowedClientCN != "openvpn-admin" {
		t.Fatalf("unexpected allowed client CN: %q", bundle.AllowedClientCN)
	}

	// Publish v1 to both gateways -> both succeed.
	coord := gwapp.NewPublishCoordinator(snapRepo, localTr, gwsvc.NewRevocationPlanner(), nil, nil)
	coord.SetClusterProvider(clusterSvc)
	res1 := coord.PublishLatest(ctx)
	if res1.State != "applied" {
		t.Fatalf("expected cluster v1 applied, got %+v", res1)
	}

	// Now commit next version (revoking alice's 10.8.0.2 access) while remote gateway fails ApplyPolicy.
	revoked = true
	if err := db.Commit(ctx, "local:admin", "revoke", func(_ *domain.State, v uint64) (domain.Snapshot, error) {
		return domain.Snapshot{Version: v}, nil
	}); err != nil {
		t.Fatal(err)
	}
	remoteTr.failApply = true
	res2 := coord.PublishLatest(ctx)
	if res2.State != "isolated" {
		t.Fatalf("expected cluster state=isolated on remote revocation failure, got %+v", res2)
	}
	if len(remoteTr.isolatedIPs) != 1 || remoteTr.isolatedIPs[0] != netip.MustParseAddr("10.8.0.2") {
		t.Fatalf("expected remote gateway to isolate 10.8.0.2, got %v", remoteTr.isolatedIPs)
	}
	if len(localTr.isolatedIPs) != 0 || localTr.active.Version != res2.DesiredVersion {
		t.Fatalf("local gateway should remain clean on v%d, got active=%+v isolated=%v", res2.DesiredVersion, localTr.active, localTr.isolatedIPs)
	}

	// Recover remote gateway and retry single-node publish -> clears isolation and confirms latest version!
	remoteTr.failApply = false
	tr, err := clusterSvc.TransportFor(ctx, remoteGW)
	if err != nil {
		t.Fatal(err)
	}
	retry := coord.PublishToGateway(ctx, remoteGW.ID, tr)
	if retry.State != "applied" || retry.Active.Version != res2.DesiredVersion {
		t.Fatalf("expected single-node retry applied on v%d, got %+v", res2.DesiredVersion, retry)
	}
	if err := clusterSvc.DeleteGroup(ctx, "local:admin", gwmodel.DefaultGatewayGroupID); err == nil {
		t.Fatalf("must not allow deleting default gateway group")
	}
	if err := clusterSvc.DeleteGateway(ctx, "local:admin", gwmodel.DefaultGatewayID); err == nil {
		t.Fatalf("must not allow deleting default gateway")
	}
}
