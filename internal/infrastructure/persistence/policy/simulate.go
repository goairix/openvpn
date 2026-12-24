package policy

import (
	"net/netip"
	"time"

	accessmodel "github.com/goairix/openvpn/internal/domain/access/model"
	accesssvc "github.com/goairix/openvpn/internal/domain/access/service"
	domain "github.com/goairix/openvpn/internal/infrastructure/persistence/statedoc"
)

type SimulationRequest = accessmodel.SimulationRequest
type SimulationUserStatus = accessmodel.SimulationUserStatus
type MatchedGrant = accessmodel.MatchedGrant
type RoutePathInfo = accessmodel.RoutePathInfo
type DeviceCheck = accessmodel.DeviceCheck
type DeviceSummary = accessmodel.DeviceSummary
type SimulationResult = accessmodel.SimulationResult

// SimulateAccess delegates to domain/access/service.SimulateAccess.
func SimulateAccess(state domain.State, req SimulationRequest, now time.Time, isolated []netip.Addr) (SimulationResult, error) {
	return accesssvc.SimulateAccess(stateToSimulationContext(state), req, now, isolated)
}
