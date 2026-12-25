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
	clock    sharedport.Clock
}

// NewOverviewService constructs an OverviewService.
func NewOverviewService(
	host obsport.HostMetricsReader,
	platform obsport.PlatformOverviewSource,
	clock sharedport.Clock,
) *OverviewService {
	return &OverviewService{
		host:     host,
		platform: platform,
		clock:    clock,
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
