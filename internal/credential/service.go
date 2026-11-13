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
	Network netip.Prefix
	Publish func(context.Context) error
	mu      sync.Mutex
}

// Issue allocates a device for an eligible user and publishes its access.
func (s *Service) Issue(ctx context.Context, userID, name, actor string) (Delivery, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	name = strings.TrimSpace(name)
	if name == "" || len(name) > 100 {
		return Delivery{}, fmt.Errorf("invalid device name")
	}
	var random [16]byte
	if _, err := rand.Read(random[:]); err != nil {
		return Delivery{}, err
	}
	id := "dev-" + hex.EncodeToString(random[:])
	var device policy.Device
	if err := s.DB.Update(ctx, actor, "device.issue "+id, func(state *domain.State) error {
		for _, user := range state.Users {
			if user.ID == userID && user.Enabled && user.Eligible && !user.SourceDisabled {
				ip, err := allocate(s.Network, state.Devices)
				if err != nil {
					return err
				}
				device = policy.Device{ID: id, Name: name, UserID: userID, TunnelIP: ip, Enabled: false, Pending: true, DeliveryUntil: time.Now().UTC().Add(15 * time.Minute)}
				state.Devices = append(state.Devices, device)
				return nil
			}
		}
		return fmt.Errorf("user is not eligible for a VPN credential")
	}); err != nil {
		return Delivery{}, err
	}
	profile, err := s.VPN.IssueDevice(ctx, gateway.DeviceConfig{ID: id, CommonName: id, TunnelIP: device.TunnelIP})
	if err != nil {
		return Delivery{DeviceID: id}, err
	}
	if err := s.activate(ctx, id, actor); err != nil {
		return Delivery{DeviceID: id}, err
	}
	return Delivery{DeviceID: id, Profile: profile}, nil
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

// Download retries delivery of an existing enabled device without allocating a new identity.
func (s *Service) Download(ctx context.Context, deviceID string) (Delivery, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	state, err := s.DB.State(ctx)
	if err != nil {
		return Delivery{}, err
	}
	for _, device := range state.Devices {
		if device.ID != deviceID || (!device.Enabled && !device.Pending) || device.Revoked || !time.Now().Before(device.DeliveryUntil) {
			continue
		}
		for _, user := range state.Users {
			if user.ID != device.UserID || !user.Enabled || !user.Eligible || user.SourceDisabled {
				continue
			}
			profile, err := s.VPN.IssueDevice(ctx, gateway.DeviceConfig{ID: device.ID, CommonName: device.ID, TunnelIP: device.TunnelIP})
			if err != nil {
				return Delivery{}, err
			}
			if device.Pending {
				if err := s.activate(ctx, device.ID, "admin"); err != nil {
					return Delivery{}, err
				}
			} else if err := s.Publish(ctx); err != nil {
				return Delivery{}, err
			}
			return Delivery{DeviceID: device.ID, Profile: profile}, nil
		}
	}
	return Delivery{}, fmt.Errorf("device is not eligible for delivery")
}

func (s *Service) activate(ctx context.Context, deviceID, actor string) error {
	if err := s.DB.Update(ctx, actor, "device.activate "+deviceID, func(state *domain.State) error {
		for i := range state.Devices {
			device := &state.Devices[i]
			if device.ID != deviceID || !device.Pending {
				continue
			}
			for _, user := range state.Users {
				if user.ID == device.UserID && user.Enabled && user.Eligible && !user.SourceDisabled {
					device.Enabled, device.Pending = true, false
					return nil
				}
			}
		}
		return fmt.Errorf("device activation no longer authorized")
	}); err != nil {
		return err
	}
	return s.Publish(ctx)
}
