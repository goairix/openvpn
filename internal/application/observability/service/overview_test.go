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

type fixedClock struct{ now time.Time }

func (f fixedClock) Now() time.Time { return f.now }

func TestOverviewServiceReadComputesAttentionAndPublicHost(t *testing.T) {
	now := time.Date(2026, 12, 25, 13, 0, 0, 0, time.UTC)
	svc := NewOverviewService(
		stubHostReader{
			snap: obsmodel.HostSnapshot{
				Host: obsmodel.HostOverview{Hostname: "gw-1", OS: "Debian 13"},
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
