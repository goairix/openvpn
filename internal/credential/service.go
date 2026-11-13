package credential

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"net/netip"
	"sync"

	"openvpn-management/internal/domain"
	"openvpn-management/internal/gateway"
	"openvpn-management/internal/policy"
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
	DeviceID string
	Profile  string
}

// Service coordinates device addresses, gateway state and certificate operations.
type Service struct {
	DB      ManagementStore
	VPN     DeviceGateway
	Publish func(context.Context) error
	mu      sync.Mutex
}

// DownloadForUser issues or returns the account's VPN profile after checking its effective grants.
func (s *Service) DownloadForUser(ctx context.Context, userID string) (Delivery, error) {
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
	for _, item := range state.Devices {
		if item.UserID == userID && item.AccountProfile && !item.Revoked {
			if !item.Enabled && !item.Pending {
				return Delivery{}, fmt.Errorf("凭证正在吊销，请稍后重试")
			}
			profile = item
			break
		}
	}
	if profile.ID == "" {
		var random [16]byte
		if _, err := rand.Read(random[:]); err != nil {
			return Delivery{}, err
		}
		id := "dev-" + hex.EncodeToString(random[:])
		err = s.DB.Update(ctx, userID, "profile.issue "+id, func(state *domain.State) error {
			if err := checkProfileAccess(*state, userID); err != nil {
				return err
			}
			for _, item := range state.Devices {
				if item.UserID == userID && item.AccountProfile && !item.Revoked {
					return fmt.Errorf("账号凭证已存在，请重试")
				}
			}
			ip, err := allocate(state.Instance.TunnelNetwork, state.Devices)
			if err != nil {
				return err
			}
			profile = domain.Device{ID: id, UserID: userID, TunnelIP: ip, AccountProfile: true, Pending: true}
			state.Devices = append(state.Devices, profile)
			return nil
		})
		if err != nil {
			return Delivery{}, err
		}
	}
	body, err := s.VPN.IssueDevice(ctx, gateway.DeviceConfig{ID: profile.ID, CommonName: profile.ID, TunnelIP: profile.TunnelIP, AccountProfile: true})
	if err != nil {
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
			return Delivery{}, err
		}
	}
	if err := s.Publish(ctx); err != nil {
		return Delivery{}, err
	}
	return Delivery{DeviceID: profile.ID, Profile: body}, nil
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
	if err := s.DB.Update(ctx, actor, "device.revoke "+deviceID, func(state *domain.State) error {
		for i := range state.Devices {
			if state.Devices[i].ID == deviceID {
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
	if err := s.VPN.RevokeDevice(ctx, deviceID); err != nil {
		return err
	}
	return s.DB.Update(ctx, actor, "device.revoked "+deviceID, func(state *domain.State) error {
		for i := range state.Devices {
			if state.Devices[i].ID == deviceID {
				state.Devices[i].Revoked = true
				return nil
			}
		}
		return fmt.Errorf("unknown device %q", deviceID)
	})
}

func allocate(network netip.Prefix, devices []policy.Device) (netip.Addr, error) {
	network = network.Masked()
	if !network.Addr().Is4() || network.Bits() < 8 || network.Bits() > 29 {
		return netip.Addr{}, fmt.Errorf("invalid configured tunnel network")
	}
	used := make(map[netip.Addr]bool)
	for _, device := range devices {
		if !device.Revoked {
			used[device.TunnelIP] = true
		}
	}
	// Skip the subnet address, server address, and broadcast address.
	for ip := network.Addr().Next().Next(); network.Contains(ip.Next()); ip = ip.Next() {
		if !used[ip] {
			return ip, nil
		}
	}
	return netip.Addr{}, fmt.Errorf("tunnel network has no available device addresses")
}
