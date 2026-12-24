// Package service implements pure domain rules for device naming, caps, tunnel IP allocation, and route drift.
package service

import (
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"unicode/utf8"

	crederr "github.com/goairix/openvpn/internal/domain/credential/errors"
	"github.com/goairix/openvpn/internal/domain/credential/model"
	"github.com/goairix/openvpn/internal/domain/shared/valueobject"
)

// DeviceAllocator encapsulates pure credential naming, device limit, and tunnel IP allocation rules.
type DeviceAllocator struct{}

// NewDeviceAllocator constructs a stateless DeviceAllocator.
func NewDeviceAllocator() *DeviceAllocator {
	return &DeviceAllocator{}
}

// NormalizeDeviceName validates and trims a user-supplied device label (1..40 runes, single line, or empty).
func (a *DeviceAllocator) NormalizeDeviceName(name string) (string, error) {
	trimmed := strings.TrimSpace(name)
	if trimmed == "" {
		return "", nil
	}
	if utf8.RuneCountInString(trimmed) > 40 || strings.ContainsAny(trimmed, "\r\n\t") {
		return "", crederr.ErrInvalidDeviceName
	}
	return trimmed, nil
}

// CheckDeviceCap verifies whether issuing another device for proto stays within limit.
func (a *DeviceAllocator) CheckDeviceCap(activeCount, limit int, proto valueobject.VPNProtocol) error {
	if activeCount >= limit {
		label := "OpenVPN"
		if proto == valueobject.ProtocolWireGuard {
			label = "WireGuard"
		}
		return crederr.ErrDeviceLimitReached.WithMessage(fmt.Sprintf("%s 设备数量已达上限（最多 %d 台），请先吊销旧设备", label, limit))
	}
	return nil
}

// AllocateTunnelIP returns the lowest unused IPv4 host address inside network (excluding network, gateway, and broadcast).
func (a *DeviceAllocator) AllocateTunnelIP(network netip.Prefix, usedAddrs []netip.Addr) (netip.Addr, error) {
	network = network.Masked()
	if !network.Addr().Is4() || network.Bits() < 8 || network.Bits() > 29 {
		return netip.Addr{}, crederr.ErrTunnelPoolExhausted.WithMessage("invalid configured tunnel network")
	}
	used := make(map[netip.Addr]bool, len(usedAddrs))
	for _, addr := range usedAddrs {
		if addr.IsValid() {
			used[addr] = true
		}
	}
	for ip := network.Addr().Next().Next(); network.Contains(ip.Next()); ip = ip.Next() {
		if !used[ip] {
			return ip, nil
		}
	}
	return netip.Addr{}, crederr.ErrTunnelPoolExhausted
}

// WireGuardCredentialState summarizes a user's highest-priority WireGuard credential lifecycle state.
func (a *DeviceAllocator) WireGuardCredentialState(devices []model.Device, userID string) string {
	rank := 0
	status := "待签发"
	set := func(r int, label string) {
		if r > rank {
			rank = r
			status = label
		}
	}
	for _, d := range devices {
		if d.UserID != userID || d.SiteID != "" || d.Protocol != valueobject.ProtocolWireGuard {
			continue
		}
		switch {
		case d.Revoked:
			set(1, "已吊销")
		case !d.Enabled && !d.Pending:
			set(2, "待吊销")
		case d.Pending:
			set(3, "待发布")
		default:
			set(4, "有效")
		}
	}
	return status
}

// RoutesNeedUpdate reports whether a WireGuard device's exported AllowedIPs diverge from current ready routes.
func (a *DeviceAllocator) RoutesNeedUpdate(exported, current []netip.Prefix) bool {
	return !slices.Equal(exported, current)
}
