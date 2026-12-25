package service

import (
	"context"
	"testing"
	"time"

	idmodel "github.com/goairix/openvpn/internal/domain/identity/model"
	obsmodel "github.com/goairix/openvpn/internal/domain/observability/model"
)

type stubHostReader struct {
	snap obsmodel.HostSnapshot
}

func (s stubHostReader) Read(context.Context) (obsmodel.HostSnapshot, error) {
	return s.snap, nil
}

type stubPlatformSource struct {
	snap obsmodel.PlatformOverviewSnapshot
}

func (s stubPlatformSource) ReadPlatformOverview(context.Context, idmodel.User, bool) (obsmodel.PlatformOverviewSnapshot, error) {
	return s.snap, nil
}

type stubGatewayNetReader struct {
	overlay obsmodel.GatewayNetworkOverlay
	called  *int
}

func (s stubGatewayNetReader) ReadGatewayNetwork(context.Context) (obsmodel.GatewayNetworkOverlay, error) {
	if s.called != nil {
		*s.called++
	}
	return s.overlay, nil
}

type fixedClock struct{ now time.Time }

func (f fixedClock) Now() time.Time { return f.now }

func TestOverviewServiceReadComputesAttentionAndPublicHost(t *testing.T) {
	now := time.Date(2026, 12, 25, 13, 0, 0, 0, time.UTC)
	svc := NewOverviewService(
		stubHostReader{
			snap: obsmodel.HostSnapshot{
				Host: obsmodel.HostOverview{Hostname: "gw-1", OS: "Debian 13", DeployMode: "systemd"},
			},
		},
		stubPlatformSource{
			snap: obsmodel.PlatformOverviewSnapshot{
				PublicHost:  "vpn.example.com",
				CanDiagnose: true,
				CanPublish:  true,
				Services: []obsmodel.ServiceStatusItem{
					{Key: "openvpn", Name: "OpenVPN 服务", Status: "healthy"},
					{Key: "sites", Name: "接入节点", Status: "warning"},
					{Key: "policy", Name: "策略与防火墙", Status: "error"},
					{Key: "ipsec", Name: "IPsec / IKEv2", Status: "disabled"},
				},
			},
		},
		nil,
		fixedClock{now: now},
	)

	got, err := svc.Read(context.Background(), idmodel.User{Admin: true, SuperAdmin: true}, true)
	if err != nil {
		t.Fatalf("Read: %v", err)
	}
	if !got.ObservedAt.Equal(now) {
		t.Errorf("ObservedAt = %v, want %v", got.ObservedAt, now)
	}
	if got.Interfaces.PublicHost != "vpn.example.com" {
		t.Errorf("PublicHost = %q, want vpn.example.com", got.Interfaces.PublicHost)
	}
	if got.AttentionCount != 2 {
		t.Errorf("AttentionCount = %d, want 2", got.AttentionCount)
	}
	if got.Interfaces.Items == nil {
		t.Error("expected non-nil empty Interfaces.Items slice")
	}
}

func TestOverviewServiceOverlaysGatewayNetworkOnlyInContainerMode(t *testing.T) {
	now := time.Date(2026, 12, 25, 15, 0, 0, 0, time.UTC)
	gwOverlay := obsmodel.GatewayNetworkOverlay{
		Network: obsmodel.NetworkOverview{Available: true, RxBytesPerSec: 1234, TxBytesPerSec: 5678},
		Interfaces: []obsmodel.NetworkInterfaceItem{
			{Name: "eth0", Kind: "physical", IPv4: []string{"172.20.0.2/16"}},
			{Name: "tun-vpn", Kind: "openvpn", IPv4: []string{"10.8.0.1/24"}},
			{Name: "wg-vpn", Kind: "wireguard", IPv4: []string{"10.68.0.1/32"}},
		},
	}

	// 1. Docker container + authorized admin -> overlays gateway interfaces & sets Source="gateway"
	calls := 0
	svcDocker := NewOverviewService(
		stubHostReader{
			snap: obsmodel.HostSnapshot{
				Host: obsmodel.HostOverview{Hostname: "admin-ctr", DeployMode: "docker", DeployLabel: "Docker 容器"},
				Interfaces: obsmodel.NetworkInterfacesOverview{
					Items: []obsmodel.NetworkInterfaceItem{{Name: "eth0", Kind: "physical", IPv4: []string{"172.20.0.3/16"}}},
				},
			},
		},
		stubPlatformSource{snap: obsmodel.PlatformOverviewSnapshot{CanDiagnose: true, CanPublish: true}},
		stubGatewayNetReader{overlay: gwOverlay, called: &calls},
		fixedClock{now: now},
	)
	got, err := svcDocker.Read(context.Background(), idmodel.User{Admin: true, SuperAdmin: true}, true)
	if err != nil {
		t.Fatalf("Read docker: %v", err)
	}
	if calls != 1 {
		t.Fatalf("expected 1 gateway net call, got %d", calls)
	}
	if got.Interfaces.Source != "gateway" {
		t.Errorf("Interfaces.Source = %q, want gateway", got.Interfaces.Source)
	}
	if len(got.Interfaces.Items) != 3 || got.Interfaces.Items[1].Name != "tun-vpn" {
		t.Errorf("expected gateway interfaces including tun-vpn, got %+v", got.Interfaces.Items)
	}
	if got.Resources.Network.RxBytesPerSec != 1234 {
		t.Errorf("expected gateway RxBytesPerSec 1234, got %v", got.Resources.Network.RxBytesPerSec)
	}

	// 2. Native systemd binary -> does NOT call gateway net-metrics (shares host netns)
	calls = 0
	svcHost := NewOverviewService(
		stubHostReader{
			snap: obsmodel.HostSnapshot{
				Host: obsmodel.HostOverview{Hostname: "wg", DeployMode: "systemd", DeployLabel: "二进制 · systemd"},
				Interfaces: obsmodel.NetworkInterfacesOverview{
					Items: []obsmodel.NetworkInterfaceItem{{Name: "eth0", Kind: "physical"}},
				},
			},
		},
		stubPlatformSource{snap: obsmodel.PlatformOverviewSnapshot{CanDiagnose: true, CanPublish: true}},
		stubGatewayNetReader{overlay: gwOverlay, called: &calls},
		fixedClock{now: now},
	)
	gotHost, err := svcHost.Read(context.Background(), idmodel.User{Admin: true, SuperAdmin: true}, true)
	if err != nil {
		t.Fatalf("Read host: %v", err)
	}
	if calls != 0 {
		t.Errorf("expected 0 gateway net calls on native host, got %d", calls)
	}
	if gotHost.Interfaces.Source != "" {
		t.Errorf("expected empty Source on native host, got %q", gotHost.Interfaces.Source)
	}

	// 3. Docker container + audit-only admin (cannot diagnose or publish) -> does NOT query gateway net-metrics
	calls = 0
	svcRestricted := NewOverviewService(
		stubHostReader{
			snap: obsmodel.HostSnapshot{
				Host: obsmodel.HostOverview{Hostname: "admin-ctr", DeployMode: "docker"},
			},
		},
		stubPlatformSource{snap: obsmodel.PlatformOverviewSnapshot{CanDiagnose: false, CanPublish: false}},
		stubGatewayNetReader{overlay: gwOverlay, called: &calls},
		fixedClock{now: now},
	)
	if _, err := svcRestricted.Read(context.Background(), idmodel.User{Admin: true}, false); err != nil {
		t.Fatalf("Read restricted: %v", err)
	}
	if calls != 0 {
		t.Errorf("expected 0 gateway net calls for audit-only admin, got %d", calls)
	}
}
