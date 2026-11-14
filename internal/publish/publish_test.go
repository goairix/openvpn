package publish

import (
	"context"
	"errors"
	"net/netip"
	"testing"

	"github.com/goairix/openvpn/internal/domain"
	"github.com/goairix/openvpn/internal/gateway"
)

type fakeGateway struct {
	status gateway.PolicyStatus
	mode   string
}

func (g *fakeGateway) ReadPolicy(context.Context) (gateway.PolicyStatus, error) {
	return g.status, nil
}

func (g *fakeGateway) ApplyPolicy(_ context.Context, snapshot gateway.Snapshot) (gateway.PolicyStatus, error) {
	if g.mode == "lost-ack" {
		_, status, err := gateway.PolicyBatch(gateway.Interfaces{OpenVPN: "tun-vpn"}, snapshot, false)
		if err != nil {
			return status, err
		}
		g.status = status
	}
	return gateway.PolicyStatus{}, errors.New("apply failed")
}

func (g *fakeGateway) Isolate(_ context.Context, _ uint64, ips []netip.Addr) (gateway.PolicyStatus, error) {
	if g.mode == "isolation-fails" {
		return g.status, errors.New("isolation failed")
	}
	g.status.Isolated = ips
	return g.status, nil
}

type snapshots map[uint64]gateway.Snapshot

func (s snapshots) Latest(context.Context) (gateway.Snapshot, error) {
	return s[2], nil
}

func (s snapshots) Policy(_ context.Context, version uint64) (gateway.Snapshot, error) {
	if snapshot, ok := s[version]; ok {
		return snapshot, nil
	}
	return gateway.Snapshot{}, errors.New("unknown version")
}

func TestPublishRecovery(t *testing.T) {
	ip := netip.MustParseAddr("10.8.0.2")
	old := gateway.Snapshot{Version: 1, Devices: []gateway.DevicePolicy{
		{TunnelIP: ip, Destinations: []netip.Prefix{netip.MustParsePrefix("10.30.0.0/24")}},
	}}
	_, status, err := gateway.PolicyBatch(gateway.Interfaces{OpenVPN: "tun-vpn"}, old, false)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct{ mode, want string }{
		{"lost-ack", "applied"},
		{"apply-fails", "isolated"},
		{"isolation-fails", "revocation-failed"},
	} {
		t.Run(tc.mode, func(t *testing.T) {
			peer := &fakeGateway{status: status, mode: tc.mode}
			pub := New(snapshots{1: old, 2: {Version: 2}}, peer)
			result := pub.PublishLatest(context.Background())
			if result.State != tc.want {
				t.Fatalf("got %+v, want %s", result, tc.want)
			}
			if tc.want == "isolated" && (len(peer.status.Isolated) != 1 || peer.status.Isolated[0] != ip) {
				t.Fatalf("did not isolate %s: %+v", ip, peer.status)
			}
		})
	}
}

type canceledApply struct {
	fakeGateway
	cancel context.CancelFunc
}

func (g *canceledApply) ApplyPolicy(ctx context.Context, _ gateway.Snapshot) (gateway.PolicyStatus, error) {
	g.cancel()
	return gateway.PolicyStatus{}, ctx.Err()
}

func (g *canceledApply) ReadPolicy(ctx context.Context) (gateway.PolicyStatus, error) {
	if err := ctx.Err(); err != nil {
		return gateway.PolicyStatus{}, err
	}
	return g.status, nil
}

func TestCanceledPublishStillIsolates(t *testing.T) {
	ip := netip.MustParseAddr("10.8.0.2")
	old := gateway.Snapshot{Version: 1, Devices: []gateway.DevicePolicy{
		{TunnelIP: ip, Destinations: []netip.Prefix{netip.MustParsePrefix("10.30.0.0/24")}},
	}}
	digest, err := gateway.SnapshotDigest(old)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	peer := &canceledApply{fakeGateway: fakeGateway{status: gateway.PolicyStatus{Version: 1, Digest: digest}}, cancel: cancel}
	result := New(snapshots{1: old, 2: {Version: 2}}, peer).PublishLatest(ctx)
	if result.State != "isolated" || len(result.Active.Isolated) != 1 || result.Active.Isolated[0] != ip {
		t.Fatalf("canceled publish did not isolate the device: %+v", result)
	}
}

func TestWireGuardLostAcknowledgement(t *testing.T) {
	desired := gateway.Snapshot{Version: 2, WireGuard: &domain.WireGuardPolicy{Config: domain.WireGuardConfig{Enabled: true, Port: 51820, PublicHost: "vpn.example.com", TunnelNetwork: netip.MustParsePrefix("10.90.0.0/24"), MTU: 1420}}}
	digest, err := gateway.SnapshotDigest(desired)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name    string
		runtime *gateway.RuntimeStatus
		paused  bool
		applied bool
	}{
		{"old gateway", nil, false, false}, {"pending", &gateway.RuntimeStatus{Version: 2, Digest: digest, Pending: true}, false, false}, {"barrier", &gateway.RuntimeStatus{Version: 2, Digest: digest}, true, false}, {"complete", &gateway.RuntimeStatus{Version: 2, Digest: digest}, false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			peer := &fakeGateway{status: gateway.PolicyStatus{Version: 2, Digest: digest, Runtime: tc.runtime, ConfigPaused: tc.paused}}
			result := New(snapshots{2: desired}, peer).PublishLatest(context.Background())
			if (result.State == "applied") != tc.applied {
				t.Fatalf("incorrect confirmation: %+v", result)
			}
		})
	}
}
