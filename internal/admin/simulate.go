package admin

import (
	"errors"
	"net/http"
	"net/netip"
	"strings"
	"time"

	"github.com/goairix/openvpn/internal/domain"
	"github.com/goairix/openvpn/internal/policy"
)

func (a *app) simulatePolicy(w http.ResponseWriter, r *http.Request) {
	var input struct {
		UserID   string
		TargetIP string
		Protocol string
		Port     uint16
	}
	if !decode(w, r, &input) {
		return
	}
	targetIP, err := netip.ParseAddr(strings.TrimSpace(input.TargetIP))
	if err != nil || !targetIP.Is4() {
		fail(w, 400, errors.New("请输入有效的 IPv4 目标地址"))
		return
	}
	state, err := a.options.DB.State(r.Context())
	if err != nil {
		fail(w, 500, err)
		return
	}

	caller := principal(r)
	var isolated []netip.Addr
	gatewayAvailable := false
	if caller.IsSuperAdmin() && a.options.Publisher != nil {
		if active, statusErr := a.options.Publisher.Status(r.Context()); statusErr == nil {
			isolated = active.Isolated
			gatewayAvailable = true
		}
	}

	result, err := policy.SimulateAccess(state, policy.SimulationRequest{
		UserID:   strings.TrimSpace(input.UserID),
		TargetIP: targetIP,
		Protocol: input.Protocol,
		Port:     input.Port,
	}, time.Now().UTC(), isolated)
	if err != nil {
		fail(w, 400, err)
		return
	}
	result.GatewayStatusAvailable = gatewayAvailable

	// Clip cross-module fields strictly according to the caller's effective permissions.
	if !caller.Can(domain.ModuleAccounts) {
		result.UserStatus = nil
		if result.AccountBlocked {
			result.AccountBlocked = false
			result.Reason = "拒绝：当前策略不允许访问目标地址"
		}
		if !caller.IsSuperAdmin() {
			result.DeviceSummary = policy.DeviceSummary{}
		}
	}
	if !caller.IsSuperAdmin() {
		result.Devices = nil
		result.DeviceSummary.AnyIsolated = false
		result.GatewayStatusAvailable = false
	}

	write(w, 200, result)
}
