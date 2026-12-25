package service

import (
	"context"
	"time"

	idmodel "github.com/goairix/openvpn/internal/domain/identity/model"
	obsmodel "github.com/goairix/openvpn/internal/domain/observability/model"
	obsport "github.com/goairix/openvpn/internal/domain/observability/port"
	sharedport "github.com/goairix/openvpn/internal/domain/shared/port"
)

// OverviewService assembles host metrics and RBAC-clipped platform status for GET /api/overview.
type OverviewService struct {
	host     obsport.HostMetricsReader
	platform obsport.PlatformOverviewSource
	gwNet    obsport.GatewayNetMetricsReader
	clock    sharedport.Clock
}

// NewOverviewService constructs an OverviewService. gwNet may be nil.
func NewOverviewService(
	host obsport.HostMetricsReader,
	platform obsport.PlatformOverviewSource,
	gwNet obsport.GatewayNetMetricsReader,
	clock sharedport.Clock,
) *OverviewService {
	return &OverviewService{
		host:     host,
		platform: platform,
		gwNet:    gwNet,
		clock:    clock,
	}
}

func isContainerDeployMode(mode string) bool {
	switch mode {
	case "kubernetes", "docker", "podman", "container":
		return true
	default:
		return false
	}
}

// Read computes the current SystemOverview scoped strictly to actor's granted modules.
func (s *OverviewService) Read(ctx context.Context, actor idmodel.User, canPublish bool) (obsmodel.SystemOverview, error) {
	now := time.Now().UTC()
	if s.clock != nil {
		now = s.clock.Now().UTC()
	}

	var hostSnap obsmodel.HostSnapshot
	if s.host != nil {
		snap, err := s.host.Read(ctx)
		if err != nil {
			return obsmodel.SystemOverview{}, err
		}
		hostSnap = snap
	}

	var platSnap obsmodel.PlatformOverviewSnapshot
	if s.platform != nil {
		snap, err := s.platform.ReadPlatformOverview(ctx, actor, canPublish)
		if err != nil {
			return obsmodel.SystemOverview{}, err
		}
		platSnap = snap
	}

	// In split-container deployments (Docker/K8s), admin runs in an isolated netns and only sees its own bridge NIC.
	// Fetch live VPN interfaces & throughput from openvpn-gateway over gateway.sock when authorized.
	if s.gwNet != nil && isContainerDeployMode(hostSnap.Host.DeployMode) && (platSnap.CanDiagnose || platSnap.CanPublish) {
		gwCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
		overlay, err := s.gwNet.ReadGatewayNetwork(gwCtx)
		cancel()
		if err == nil && (len(overlay.Interfaces) > 0 || overlay.Network.Available) {
			hostSnap.Resources.Network = overlay.Network
			hostSnap.Interfaces.Items = overlay.Interfaces
			hostSnap.Interfaces.Source = "gateway"
		}
	}

	if platSnap.PublicHost != "" {
		hostSnap.Interfaces.PublicHost = platSnap.PublicHost
	}
	if hostSnap.Interfaces.Items == nil {
		hostSnap.Interfaces.Items = []obsmodel.NetworkInterfaceItem{}
	}
	if platSnap.Services == nil {
		platSnap.Services = []obsmodel.ServiceStatusItem{}
	}

	attention := 0
	for _, svc := range platSnap.Services {
		if svc.Status == "warning" || svc.Status == "error" {
			attention++
		}
	}

	return obsmodel.SystemOverview{
		ObservedAt:     now,
		Host:           hostSnap.Host,
		Process:        hostSnap.Process,
		Resources:      hostSnap.Resources,
		Interfaces:     hostSnap.Interfaces,
		Services:       platSnap.Services,
		AttentionCount: attention,
		CanDiagnose:    platSnap.CanDiagnose,
		CanPublish:     platSnap.CanPublish,
		Policy:         platSnap.Policy,
	}, nil
}
