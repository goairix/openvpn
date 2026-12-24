package credential

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"net/netip"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/goairix/openvpn/internal/infrastructure/persistence/policy"
	domain "github.com/goairix/openvpn/internal/infrastructure/persistence/statedoc"
	gateway "github.com/goairix/openvpn/internal/infrastructure/runtime/firewall"
)

// ManagementStore reads and updates device lifecycle state.
type ManagementStore interface {
	State(context.Context) (domain.State, error)
	Update(context.Context, string, string, func(*domain.State) error) error
}

// DeviceGateway installs certificate bindings and revokes identities.
type DeviceGateway interface {
	IssueDevice(context.Context, gateway.DeviceConfig) (string, error)
	RevokeDevice(context.Context, string) error
}

// Delivery contains the private profile for immediate authenticated delivery.
type Delivery struct {
	Protocol domain.VPNProtocol
	DeviceID string
	Profile  string
}

// Service coordinates device addresses, gateway state and certificate operations.
type Service struct {
	DB        ManagementStore
	WireGuard WireGuardGateway
	VPN       DeviceGateway
	Publish   func(context.Context) error
	mu        sync.Mutex
}

func normalizeDeviceName(name string) (string, error) {
	trimmed := strings.TrimSpace(name)
	if trimmed == "" {
		return "", nil
	}
	if utf8.RuneCountInString(trimmed) > 40 || strings.ContainsAny(trimmed, "\r\n\t") {
		return "", fmt.Errorf("设备名称须为 1–40 个字符，且不含换行符")
	}
	return trimmed, nil
}

// DownloadForUser issues or returns the account's default OpenVPN profile after checking its effective grants.
func (s *Service) DownloadForUser(ctx context.Context, userID string) (Delivery, error) {
	return s.DownloadForUserDevice(ctx, userID, "", "")
}

// DownloadForUserDevice issues a new named OpenVPN device or re-downloads an existing one.
// When both deviceID and name are empty, it preserves legacy single-device behavior by reusing the
// user's first active OpenVPN device or creating one named "默认设备".
func (s *Service) DownloadForUserDevice(ctx context.Context, userID, deviceID, name string) (Delivery, error) {
	cleanName, err := normalizeDeviceName(name)
	if err != nil {
		return Delivery{}, err
	}
	deviceID = strings.TrimSpace(deviceID)
	s.mu.Lock()
	defer s.mu.Unlock()
	state, err := s.DB.State(ctx)
	if err != nil {
		return Delivery{}, err
	}
	if err := checkProfileAccess(state, userID); err != nil {
		return Delivery{}, err
	}
	var profile domain.Device
	if deviceID != "" {
		for _, item := range state.Devices {
			if item.ID == deviceID && item.Protocol.Effective() == domain.ProtocolOpenVPN && item.UserID == userID && item.SiteID == "" && !item.Revoked {
				if !item.Enabled && !item.Pending {
					return Delivery{}, fmt.Errorf("凭证正在吊销，请稍后重试")
				}
				profile = item
				break
			}
		}
		if profile.ID == "" {
			return Delivery{}, fmt.Errorf("未找到指定的 OpenVPN 设备")
		}
	} else if cleanName == "" {
		for _, item := range state.Devices {
			if item.Protocol.Effective() == domain.ProtocolOpenVPN && item.UserID == userID && item.SiteID == "" && item.AccountProfile && !item.Revoked {
				if !item.Enabled && !item.Pending {
					return Delivery{}, fmt.Errorf("凭证正在吊销，请稍后重试")
				}
				profile = item
				break
			}
		}
	}
	createdNew := false
	if profile.ID == "" {
		createdNew = true
		var random [16]byte
		if _, err := rand.Read(random[:]); err != nil {
			return Delivery{}, err
		}
		id := "dev-" + hex.EncodeToString(random[:])
		assignName := cleanName
		if assignName == "" {
			assignName = "默认设备"
		}
		err = s.DB.Update(ctx, userID, "profile.issue "+id, func(state *domain.State) error {
			if err := checkProfileAccess(*state, userID); err != nil {
				return err
			}
			activeCount := 0
			for _, item := range state.Devices {
				if item.Protocol.Effective() == domain.ProtocolOpenVPN && item.UserID == userID && item.SiteID == "" && !item.Revoked {
					if cleanName == "" && item.AccountProfile {
						return fmt.Errorf("账号凭证已存在，请重试")
					}
					activeCount++
				}
			}
			limit := state.EffectiveMaxDevicesPerProtocol()
			if activeCount >= limit {
				return fmt.Errorf("OpenVPN 设备数量已达上限（最多 %d 台），请先吊销旧设备", limit)
			}
			ip, err := allocate(state.Instance.TunnelNetwork, state.Devices)
			if err != nil {
				return err
			}
			profile = domain.Device{
				ID:             id,
				Name:           assignName,
				UserID:         userID,
				TunnelIP:       ip,
				AccountProfile: true,
				Pending:        true,
				CreatedAt:      time.Now().UTC(),
			}
			state.Devices = append(state.Devices, profile)
			return nil
		})
		if err != nil {
			return Delivery{}, err
		}
	}
	body, err := s.VPN.IssueDevice(ctx, gateway.DeviceConfig{ID: profile.ID, CommonName: profile.ID, TunnelIP: profile.TunnelIP, AccountProfile: true})
	if err != nil {
		if createdNew {
			s.abortPendingDevice(ctx, profile.ID, userID)
		}
		return Delivery{}, err
	}
	if profile.Pending {
		if err := s.DB.Update(ctx, userID, "profile.activate "+profile.ID, func(state *domain.State) error {
			if err := checkProfileAccess(*state, userID); err != nil {
				return err
			}
			for i := range state.Devices {
				item := &state.Devices[i]
				if item.ID == profile.ID && item.Pending && !item.Revoked {
					item.Enabled, item.Pending = true, false
					return nil
				}
			}
			return fmt.Errorf("凭证状态已变更，请重试")
		}); err != nil {
			if createdNew {
				s.abortPendingDevice(ctx, profile.ID, userID)
			}
			return Delivery{}, err
		}
	}
	if err := s.Publish(ctx); err != nil {
		return Delivery{}, err
	}
	return Delivery{DeviceID: profile.ID, Profile: body, Protocol: domain.ProtocolOpenVPN}, nil
}

func checkProfileAccess(state domain.State, userID string) error {
	for _, user := range state.Users {
		if user.ID != userID {
			continue
		}
		destinations, err := policy.UserDestinations(state, user)
		if err != nil {
			return err
		}
		if len(destinations) == 0 {
			break
		}
		if state.Instance == nil {
			return fmt.Errorf("OpenVPN 实例尚未配置")
		}
		return nil
	}
	return fmt.Errorf("账号尚未获得资源授权")
}

// Revoke removes the network authorization before revoking the certificate and session.
func (s *Service) Revoke(ctx context.Context, deviceID, actor string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	var protocol domain.VPNProtocol
	if err := s.DB.Update(ctx, actor, "device.revoke "+deviceID, func(state *domain.State) error {
		for i := range state.Devices {
			if state.Devices[i].ID == deviceID {
				protocol = state.Devices[i].Protocol
				state.Devices[i].Enabled = false
				state.Devices[i].Pending = false
				return nil
			}
		}
		return fmt.Errorf("unknown device %q", deviceID)
	}); err != nil {
		return err
	}
	if err := s.Publish(ctx); err != nil {
		return err
	}
	if protocol.Effective() == domain.ProtocolWireGuard {
		if s.WireGuard == nil {
			return fmt.Errorf("WireGuard 网关未配置")
		}
		if err := s.WireGuard.RemoveKey(ctx, deviceID); err != nil {
			return err
		}
	} else {
		if err := s.VPN.RevokeDevice(ctx, deviceID); err != nil {
			return err
		}
	}
	if err := s.DB.Update(ctx, actor, "device.revoked "+deviceID, func(state *domain.State) error {
		for i := range state.Devices {
			if state.Devices[i].ID == deviceID {
				state.Devices[i].Revoked = true
				return nil
			}
		}
		return fmt.Errorf("unknown device %q", deviceID)
	}); err != nil {
		return err
	}
	if s.Publish != nil {
		_ = s.Publish(ctx)
	}
	return nil
}

// abortPendingDevice marks an aborted newly-created pending device non-pending so Reconcile
// (and best-effort immediate gateway cleanup) releases its slot and tunnel IP.
func (s *Service) abortPendingDevice(ctx context.Context, deviceID, actor string) {
	cleanupCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer cancel()
	var proto domain.VPNProtocol
	_ = s.DB.Update(cleanupCtx, actor, "device.abort_pending "+deviceID, func(state *domain.State) error {
		for i := range state.Devices {
			if state.Devices[i].ID == deviceID && state.Devices[i].Pending && !state.Devices[i].Revoked {
				proto = state.Devices[i].Protocol
				state.Devices[i].Pending = false
				state.Devices[i].Enabled = false
				return nil
			}
		}
		return nil
	})
	var revokeErr error
	if proto.Effective() == domain.ProtocolWireGuard {
		if s.WireGuard != nil {
			revokeErr = s.WireGuard.RemoveKey(cleanupCtx, deviceID)
		}
	} else if s.VPN != nil {
		revokeErr = s.VPN.RevokeDevice(cleanupCtx, deviceID)
	}
	if revokeErr == nil {
		_ = s.DB.Update(cleanupCtx, actor, "device.revoked "+deviceID, func(state *domain.State) error {
			for i := range state.Devices {
				if state.Devices[i].ID == deviceID && !state.Devices[i].Enabled && !state.Devices[i].Pending {
					state.Devices[i].Revoked = true
					return nil
				}
			}
			return nil
		})
	}
}

func allocate(network netip.Prefix, devices []policy.Device) (netip.Addr, error) {
	return domain.AllocateTunnelIP(network, devices)
}
