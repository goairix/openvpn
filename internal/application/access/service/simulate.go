package service

import (
	"context"
	"net/netip"
	"strings"
	"time"

	"github.com/goairix/openvpn/internal/application/access/dto/command"
	accesserr "github.com/goairix/openvpn/internal/domain/access/errors"
	accessmodel "github.com/goairix/openvpn/internal/domain/access/model"
	accessrepo "github.com/goairix/openvpn/internal/domain/access/repository"
	accesssvc "github.com/goairix/openvpn/internal/domain/access/service"
	sharedport "github.com/goairix/openvpn/internal/domain/shared/port"
)

// GatewayIsolationReader is the minimal consumer port providing currently isolated gateway tunnel IPs.
type GatewayIsolationReader interface {
	ReadIsolated(ctx context.Context) ([]netip.Addr, error)
}

// CountryLookupFunc resolves a public IP to its 2-letter ISO country code.
type CountryLookupFunc func(netip.Addr) string

// StepUpActiveReader supplies active user Step-Up expirations for policy simulation.
type StepUpActiveReader interface {
	ActiveMap(ctx context.Context) (map[string]time.Time, error)
}

// SimulateService orchestrates read-only access policy simulation with role-scoped field clipping.
type SimulateService struct {
	grants    accessrepo.GrantRepository
	isolation GatewayIsolationReader
	clock     sharedport.Clock
	geoip     *GeoIPService
	stepup    StepUpActiveReader
	fqdn      FQDNResolvedReader
}

// NewSimulateService constructs a SimulateService. isolation, geoip, stepup, and fqdn may be nil.
func NewSimulateService(
	grants accessrepo.GrantRepository,
	isolation GatewayIsolationReader,
	clock sharedport.Clock,
	geoip *GeoIPService,
	stepup StepUpActiveReader,
	fqdn FQDNResolvedReader,
) *SimulateService {
	return &SimulateService{
		grants:    grants,
		isolation: isolation,
		clock:     clock,
		geoip:     geoip,
		stepup:    stepup,
		fqdn:      fqdn,
	}
}

// Simulate executes a read-only access check and clips cross-module fields according to caller permissions.
func (s *SimulateService) Simulate(ctx context.Context, cmd command.SimulatePolicyCommand) (accessmodel.SimulationResult, error) {
	targetIP, err := netip.ParseAddr(strings.TrimSpace(cmd.TargetIP))
	if err != nil {
		return accessmodel.SimulationResult{}, accesserr.ErrInvalidTargetIP
	}
	targetIP = targetIP.Unmap()
	if !targetIP.Is4() && !targetIP.Is6() {
		return accessmodel.SimulationResult{}, accesserr.ErrInvalidTargetIP
	}
	simCtx, err := s.grants.LoadSimulationContext(ctx)
	if err != nil {
		return accessmodel.SimulationResult{}, err
	}

	var sourceIP netip.Addr
	if rawSrc := strings.TrimSpace(cmd.SourceIP); rawSrc != "" {
		parsed, parseErr := netip.ParseAddr(rawSrc)
		if parseErr != nil {
			return accessmodel.SimulationResult{}, accesserr.ErrInvalidCondition.WithMessage("模拟来源 IP 格式无效")
		}
		sourceIP = parsed.Unmap()
	}
	if s.geoip != nil {
		simCtx.CountryLookup = s.geoip.Lookup
	}
	if s.stepup != nil {
		if activeMap, err := s.stepup.ActiveMap(ctx); err == nil {
			simCtx.ActiveStepUp = activeMap
		}
	}
	if s.fqdn != nil {
		if resolved, err := s.fqdn.ActiveResolvedMap(ctx); err == nil {
			simCtx.ResolvedDomains = resolved
		}
	}

	var isolated []netip.Addr
	gatewayAvailable := false
	if cmd.CallerIsSuper && s.isolation != nil {
		if addrs, statusErr := s.isolation.ReadIsolated(ctx); statusErr == nil {
			isolated = addrs
			gatewayAvailable = true
		}
	}

	result, err := accesssvc.SimulateAccess(simCtx, accessmodel.SimulationRequest{
		UserID:   strings.TrimSpace(cmd.UserID),
		TargetIP: targetIP,
		Protocol: cmd.Protocol,
		Port:     cmd.Port,
		At:       cmd.At,
		SourceIP: sourceIP,
	}, s.clock.Now().UTC(), isolated)
	if err != nil {
		return accessmodel.SimulationResult{}, err
	}
	result.GatewayStatusAvailable = gatewayAvailable

	if !cmd.CallerCanAccounts {
		result.UserStatus = nil
		if result.AccountBlocked {
			result.AccountBlocked = false
			result.Reason = "拒绝：当前策略不允许访问目标地址"
		}
		if !cmd.CallerIsSuper {
			result.DeviceSummary = accessmodel.DeviceSummary{}
		}
	}
	if !cmd.CallerIsSuper {
		result.Devices = nil
		result.DeviceSummary.AnyIsolated = false
		result.GatewayStatusAvailable = false
	}
	return result, nil
}
