package service

import (
	"context"
	"errors"
	"net/netip"
	"testing"
	"time"

	accessmodel "github.com/goairix/openvpn/internal/domain/access/model"
	gwmodel "github.com/goairix/openvpn/internal/domain/gateway/model"
	gwsvc "github.com/goairix/openvpn/internal/domain/gateway/service"
)

type stubSnapshotRepo struct {
	snaps  map[uint64]accessmodel.PolicySnapshot
	latest uint64
}

func (s *stubSnapshotRepo) Latest(context.Context) (accessmodel.PolicySnapshot, error) {
	return s.snaps[s.latest], nil
}
func (s *stubSnapshotRepo) ByVersion(_ context.Context, v uint64) (accessmodel.PolicySnapshot, error) {
	return s.snaps[v], nil
}
func (s *stubSnapshotRepo) Prune(context.Context, int, uint64) (int64, error) { return 0, nil }

type stubTransport struct {
	applyErr    error
	readStatus  gwmodel.PolicyStatus
	isolateErr  error
	isolatedIPs []netip.Addr
}

func (t *stubTransport) SnapshotDigest(snap accessmodel.PolicySnapshot) (string, error) {
	return "digest-" + string(rune('0'+snap.Version)), nil
}
func (t *stubTransport) ApplyPolicy(context.Context, accessmodel.PolicySnapshot) (gwmodel.PolicyStatus, error) {
	if t.applyErr != nil {
		return gwmodel.PolicyStatus{}, t.applyErr
	}
	return t.readStatus, nil
}
func (t *stubTransport) ReadPolicy(context.Context) (gwmodel.PolicyStatus, error) {
	return t.readStatus, nil
}
func (t *stubTransport) Isolate(_ context.Context, version uint64, addrs []netip.Addr) (gwmodel.PolicyStatus, error) {
	t.isolatedIPs = addrs
	if t.isolateErr != nil {
		return gwmodel.PolicyStatus{}, t.isolateErr
	}
	st := t.readStatus
	st.Version = version
	st.Isolated = addrs
	return st, nil
}

type spyGatewayObserver struct {
	metricsApplied int
	metricsFailed  int
	isolatedAlerts int
	failedAlerts   int
}

func (s *spyGatewayObserver) RecordPublish(applied bool, _ time.Duration) {
	if applied {
		s.metricsApplied++
	} else {
		s.metricsFailed++
	}
}
func (s *spyGatewayObserver) NotifyDevicesIsolated(context.Context, uint64, int) { s.isolatedAlerts++ }
func (s *spyGatewayObserver) NotifyPolicyPublishFailed(context.Context, uint64, string, error) {
	s.failedAlerts++
}

func TestPublishCoordinatorIsolatesOnApplyFailureAndEmitsAlerts(t *testing.T) {
	ip := netip.MustParseAddr("10.8.0.2")
	repo := &stubSnapshotRepo{
		latest: 2,
		snaps: map[uint64]accessmodel.PolicySnapshot{
			1: {Version: 1, Devices: []accessmodel.DevicePolicy{{TunnelIP: ip, Destinations: []netip.Prefix{netip.MustParsePrefix("10.10.0.0/24")}}}},
			2: {Version: 2, Devices: []accessmodel.DevicePolicy{{TunnelIP: ip, Destinations: nil}}},
		},
	}
	transport := &stubTransport{
		applyErr:   errors.New("nft apply failed"),
		readStatus: gwmodel.PolicyStatus{Version: 1, Digest: "digest-1"},
	}
	obs := &spyGatewayObserver{}
	coord := NewPublishCoordinator(repo, transport, gwsvc.NewRevocationPlanner(), obs, obs)

	res := coord.PublishLatest(context.Background())
	if res.State != "isolated" {
		t.Fatalf("expected isolated state, got %+v", res)
	}
	if len(transport.isolatedIPs) != 1 || transport.isolatedIPs[0] != ip {
		t.Fatalf("expected %s isolated, got %v", ip, transport.isolatedIPs)
	}
	if obs.isolatedAlerts != 1 || obs.failedAlerts != 1 || obs.metricsFailed != 1 {
		t.Fatalf("expected isolation & failure alerts + failed metric, got %+v", obs)
	}

	// If Isolate itself also fails -> revocation-failed.
	transport.isolateErr = errors.New("isolate failed")
	res2 := coord.PublishLatest(context.Background())
	if res2.State != "revocation-failed" {
		t.Fatalf("expected revocation-failed, got %+v", res2)
	}
}

type canceledTransport struct {
	stubTransport
	cancel context.CancelFunc
}

func (t *canceledTransport) ApplyPolicy(ctx context.Context, _ accessmodel.PolicySnapshot) (gwmodel.PolicyStatus, error) {
	t.cancel()
	return gwmodel.PolicyStatus{}, ctx.Err()
}

func (t *canceledTransport) ReadPolicy(ctx context.Context) (gwmodel.PolicyStatus, error) {
	if err := ctx.Err(); err != nil {
		return gwmodel.PolicyStatus{}, err
	}
	return t.readStatus, nil
}

func TestPublishCoordinatorCanceledContextStillIsolates(t *testing.T) {
	ip := netip.MustParseAddr("10.8.0.2")
	repo := &stubSnapshotRepo{
		latest: 2,
		snaps: map[uint64]accessmodel.PolicySnapshot{
			1: {Version: 1, Devices: []accessmodel.DevicePolicy{{TunnelIP: ip, Destinations: []netip.Prefix{netip.MustParsePrefix("10.30.0.0/24")}}}},
			2: {Version: 2},
		},
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	transport := &canceledTransport{
		stubTransport: stubTransport{readStatus: gwmodel.PolicyStatus{Version: 1, Digest: "digest-1"}},
		cancel:        cancel,
	}
	coord := NewPublishCoordinator(repo, transport, gwsvc.NewRevocationPlanner(), nil, nil)
	res := coord.PublishLatest(ctx)
	if res.State != "isolated" || len(res.Active.Isolated) != 1 || res.Active.Isolated[0] != ip {
		t.Fatalf("canceled publish did not isolate device: %+v", res)
	}
}

func TestPublishCoordinatorWireGuardRuntimeConfirmation(t *testing.T) {
	desired := accessmodel.PolicySnapshot{
		Version: 2,
		WireGuard: &accessmodel.WireGuardPolicy{
			Config: accessmodel.WireGuardSettings{
				Enabled:       true,
				Port:          51820,
				PublicHost:    "vpn.example.com",
				TunnelNetwork: netip.MustParsePrefix("10.90.0.0/24"),
				MTU:           1420,
			},
		},
	}
	repo := &stubSnapshotRepo{latest: 2, snaps: map[uint64]accessmodel.PolicySnapshot{2: desired}}
	for _, tc := range []struct {
		name    string
		runtime *gwmodel.RuntimeStatus
		paused  bool
		applied bool
	}{
		{"old gateway", nil, false, false},
		{"pending", &gwmodel.RuntimeStatus{Version: 2, Digest: "digest-2", Pending: true}, false, false},
		{"barrier", &gwmodel.RuntimeStatus{Version: 2, Digest: "digest-2"}, true, false},
		{"complete", &gwmodel.RuntimeStatus{Version: 2, Digest: "digest-2"}, false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			transport := &stubTransport{
				applyErr:   errors.New("lost ack"),
				readStatus: gwmodel.PolicyStatus{Version: 2, Digest: "digest-2", Runtime: tc.runtime, ConfigPaused: tc.paused},
			}
			coord := NewPublishCoordinator(repo, transport, gwsvc.NewRevocationPlanner(), nil, nil)
			res := coord.PublishLatest(context.Background())
			if (res.State == "applied") != tc.applied {
				t.Fatalf("case %s: got %+v, want applied=%v", tc.name, res, tc.applied)
			}
		})
	}
}
