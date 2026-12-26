package service_test

import (
	"context"
	"net/netip"
	"testing"
	"time"

	gwapp "github.com/goairix/openvpn/internal/application/gateway/service"
	gwmodel "github.com/goairix/openvpn/internal/domain/gateway/model"
	gwport "github.com/goairix/openvpn/internal/domain/gateway/port"
	"github.com/goairix/openvpn/internal/domain/shared/valueobject"
)

type stubSitesRuntime struct {
	gwport.RuntimeQueryPort
	peers []gwmodel.WireGuardPeer
}

func (s stubSitesRuntime) HasSessions() bool { return false }
func (s stubSitesRuntime) Sessions(context.Context) ([]gwmodel.OpenVPNSession, error) {
	return nil, nil
}
func (s stubSitesRuntime) HasWireGuardPeers() bool { return true }
func (s stubSitesRuntime) WireGuardPeers(context.Context) ([]gwmodel.WireGuardPeer, error) {
	return s.peers, nil
}

type stubSitesRepo struct {
	snap gwport.DeviceOwnerSnapshot
}

func (r stubSitesRepo) ReadDeviceOwnerSnapshot(context.Context) (gwport.DeviceOwnerSnapshot, error) {
	return r.snap, nil
}
func (r stubSitesRepo) RecordAudit(context.Context, string, string) error { return nil }

func TestSitesStatusSetsWireGuardOnlineFromRecentHandshake(t *testing.T) {
	now := time.Now().UTC()
	repo := stubSitesRepo{
		snap: gwport.DeviceOwnerSnapshot{
			Sites: map[string]gwport.SiteSummary{
				"site-fresh": {ID: "site-fresh", Name: "Home Fresh", Protocol: valueobject.ProtocolWireGuard, Enabled: true},
				"site-stale": {ID: "site-stale", Name: "Home Stale", Protocol: valueobject.ProtocolWireGuard, Enabled: true},
			},
			Devices: []gwport.DeviceSummary{
				{ID: "dev-fresh", SiteID: "site-fresh", Protocol: valueobject.ProtocolWireGuard, TunnelIP: netip.MustParseAddr("10.68.0.2"), Enabled: true},
				{ID: "dev-stale", SiteID: "site-stale", Protocol: valueobject.ProtocolWireGuard, TunnelIP: netip.MustParseAddr("10.68.0.3"), Enabled: true},
			},
		},
	}
	rt := stubSitesRuntime{
		peers: []gwmodel.WireGuardPeer{
			{DeviceID: "dev-fresh", LastHandshake: now.Add(-70 * time.Second)},
			{DeviceID: "dev-stale", LastHandshake: now.Add(-10 * time.Minute)},
		},
	}

	svc := gwapp.NewRuntimeService(rt, repo, nil, gwapp.ReconcileCollaborators{})
	got, err := svc.SitesStatus(context.Background())
	if err != nil {
		t.Fatalf("SitesStatus: %v", err)
	}
	if len(got.Sites) != 2 {
		t.Fatalf("expected 2 sites, got %d", len(got.Sites))
	}
	byID := map[string]gwmodel.SiteStatusRow{}
	for _, row := range got.Sites {
		byID[row.ID] = row
	}
	if !byID["site-fresh"].Online {
		t.Fatalf("expected site-fresh (70s handshake) Online=true, got false")
	}
	if byID["site-stale"].Online {
		t.Fatalf("expected site-stale (10m handshake) Online=false, got true")
	}
}
