package credential

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"net"
	"net/netip"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/goairix/openvpn/internal/domain/shared/valueobject"
	"github.com/goairix/openvpn/internal/infrastructure/persistence/policy"
	domain "github.com/goairix/openvpn/internal/infrastructure/persistence/statedoc"
	"github.com/goairix/openvpn/internal/infrastructure/runtime/wireguard"
)

// WireGuardGateway shares the restricted socket, keeping private keys out of the repository.
type WireGuardGateway interface {
	EnsureKey(context.Context, string) (string, error)
	RemoveKey(context.Context, string) error
	Profile(context.Context, wireguard.ProfileRequest) (string, error)
}

func (s *Service) DownloadForProtocol(ctx context.Context, userID string, protocol domain.VPNProtocol) (Delivery, error) {
	if protocol.Effective() == domain.ProtocolOpenVPN {
		return s.DownloadForUser(ctx, userID)
	}
	if protocol != domain.ProtocolWireGuard {
		return Delivery{}, fmt.Errorf("未知 VPN 协议")
	}
	return s.DownloadWireGuardDevice(ctx, userID, "", "", false)
}

// DownloadWireGuardDevice issues a new named WireGuard device or re-downloads an existing one.
func (s *Service) DownloadWireGuardDevice(ctx context.Context, userID, deviceID, name string, includeDNS bool) (Delivery, error) {
	cleanName, err := normalizeDeviceName(name)
	if err != nil {
		return Delivery{}, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.downloadWireGuardDeviceLocked(ctx, userID, userID, "", strings.TrimSpace(deviceID), cleanName, includeDNS)
}
func wireGuardRoutes(st domain.State, userID, actor, siteID string) ([]netip.Prefix, error) {
	if st.WireGuard == nil || !st.WireGuard.Enabled {
		return nil, fmt.Errorf("WireGuard 尚未启用")
	}
	if siteID != "" {
		if !st.User(actor).Can(domain.ModuleSites) {
			return nil, domain.ErrForbidden
		}
		site, ok := st.Sites[siteID]
		if !ok || !site.Enabled || site.Deleted || site.Protocol != domain.ProtocolWireGuard {
			return nil, fmt.Errorf("WireGuard 节点不可用")
		}
		routes := []netip.Prefix{st.WireGuard.TunnelNetwork}
		if st.Instance != nil {
			routes = append(routes, st.Instance.TunnelNetwork)
		}
		return routes, nil
	}
	routes, err := policy.UserReadyDestinations(st, st.User(userID))
	if err != nil {
		return nil, err
	}
	if len(routes) == 0 {
		return nil, fmt.Errorf("账号尚未获得可用资源授权（若资源归属接入节点，请先确认节点凭证已生效）")
	}
	if !st.WireGuard.TunnelNetworkV6.IsValid() {
		v4 := make([]netip.Prefix, 0, len(routes))
		for _, p := range routes {
			if p.Addr().Is4() {
				v4 = append(v4, p)
			}
		}
		routes = v4
		if len(routes) == 0 {
			return nil, fmt.Errorf("当前已授权资源仅包含 IPv6 地址，请先在 WireGuard 配置中启用 IPv6 隧道地址池")
		}
	}
	return routes, nil
}
func validateWireGuardSplitDNS(st domain.State, userID, siteID string, includeDNS bool) ([]netip.Addr, []string, error) {
	if siteID != "" || !includeDNS {
		return nil, nil, nil
	}
	if st.WireGuard == nil || len(st.WireGuard.SplitDNS) == 0 || len(st.WireGuard.SplitDNSDomains) == 0 {
		return nil, nil, fmt.Errorf("服务端尚未配置 WireGuard 内网 Split DNS")
	}
	if !policy.UserCanAccessDNS(st, st.User(userID), st.WireGuard.SplitDNS, time.Now().UTC()) {
		return nil, nil, fmt.Errorf("当前账号尚未获得内网 DNS 服务器（含 UDP 53）的访问授权，无法包含 Split DNS")
	}
	return slices.Clone(st.WireGuard.SplitDNS), slices.Clone(st.WireGuard.SplitDNSDomains), nil
}
func wireGuardRequest(st domain.State, userID, actor, siteID, id string, includeDNS bool) (wireguard.ProfileRequest, error) {
	routes, err := wireGuardRoutes(st, userID, actor, siteID)
	if err != nil {
		return wireguard.ProfileRequest{}, err
	}
	dnsIPs, dnsDomains, err := validateWireGuardSplitDNS(st, userID, siteID, includeDNS)
	if err != nil {
		return wireguard.ProfileRequest{}, err
	}
	for _, d := range st.Devices {
		if d.ID == id && d.Protocol == domain.ProtocolWireGuard && d.Enabled && !d.Pending && !d.Revoked && d.UserID == userID && d.SiteID == siteID {
			keepalive := 0
			if siteID != "" {
				keepalive = 25
			}
			port := st.WireGuard.Port
			if siteID != "" && len(st.Sites[siteID].Mappings) > 0 {
				port = st.Sites[siteID].MappingPort
			}
			addrV6, _ := valueobject.DeriveTunnelIPv6(st.WireGuard.TunnelNetworkV6, st.WireGuard.TunnelNetwork, d.TunnelIP)
			return wireguard.ProfileRequest{
				DeviceID:         id,
				PublicKey:        d.PublicKey,
				Address:          d.TunnelIP,
				AddressV6:        addrV6,
				Endpoint:         net.JoinHostPort(st.WireGuard.PublicHost, strconv.Itoa(int(port))),
				AllowedIPs:       routes,
				KeepaliveSeconds: keepalive,
				DNS:              dnsIPs,
				DNSDomains:       dnsDomains,
			}, nil
		}
	}
	return wireguard.ProfileRequest{}, fmt.Errorf("WireGuard 凭证状态已变更")
}
func (s *Service) downloadWireGuardLocked(ctx context.Context, userID, actor, siteID string) (Delivery, error) {
	return s.downloadWireGuardDeviceLocked(ctx, userID, actor, siteID, "", "", false)
}

func (s *Service) downloadWireGuardDeviceLocked(ctx context.Context, userID, actor, siteID, deviceID, cleanName string, includeDNS bool) (Delivery, error) {
	if s.WireGuard == nil {
		return Delivery{}, fmt.Errorf("WireGuard 网关未配置")
	}
	state, err := s.DB.State(ctx)
	if err != nil {
		return Delivery{}, err
	}
	if _, err = wireGuardRoutes(state, userID, actor, siteID); err != nil {
		return Delivery{}, err
	}
	if _, _, err = validateWireGuardSplitDNS(state, userID, siteID, includeDNS); err != nil {
		return Delivery{}, err
	}
	var binding domain.Device
	if siteID != "" {
		for _, d := range state.Devices {
			if d.Protocol == domain.ProtocolWireGuard && d.UserID == userID && d.SiteID == siteID && !d.Revoked {
				binding = d
				break
			}
		}
	} else if deviceID != "" {
		for _, d := range state.Devices {
			if d.ID == deviceID && d.Protocol == domain.ProtocolWireGuard && d.UserID == userID && d.SiteID == "" && !d.Revoked {
				binding = d
				break
			}
		}
		if binding.ID == "" {
			return Delivery{}, fmt.Errorf("未找到指定的 WireGuard 设备")
		}
	} else if cleanName == "" {
		for _, d := range state.Devices {
			if d.Protocol == domain.ProtocolWireGuard && d.UserID == userID && d.SiteID == "" && !d.Revoked {
				binding = d
				break
			}
		}
	}
	if binding.ID != "" && !binding.Enabled && !binding.Pending {
		return Delivery{}, fmt.Errorf("旧 WireGuard 凭证正在吊销，请稍后重试")
	}
	createdNew := false
	if binding.ID == "" {
		createdNew = true
		var random [16]byte
		if _, err = rand.Read(random[:]); err != nil {
			return Delivery{}, err
		}
		newID := "dev-" + hex.EncodeToString(random[:])
		assignName := cleanName
		if assignName == "" && siteID == "" {
			assignName = "默认设备"
		}
		err = s.DB.Update(ctx, actor, "wireguard.profile.issue "+newID, func(st *domain.State) error {
			if _, err := wireGuardRoutes(*st, userID, actor, siteID); err != nil {
				return err
			}
			if _, _, err := validateWireGuardSplitDNS(*st, userID, siteID, includeDNS); err != nil {
				return err
			}
			activeCount := 0
			for _, d := range st.Devices {
				if d.Protocol == domain.ProtocolWireGuard && d.UserID == userID && d.SiteID == siteID && !d.Revoked {
					if siteID != "" || cleanName == "" {
						return fmt.Errorf("WireGuard 凭证已存在，请重试")
					}
					activeCount++
				}
			}
			if siteID == "" {
				limit := st.EffectiveMaxDevicesPerProtocol()
				if activeCount >= limit {
					return fmt.Errorf("WireGuard 设备数量已达上限（最多 %d 台），请先吊销旧设备", limit)
				}
			}
			var ip netip.Addr
			var err error
			if siteID != "" {
				ip = st.Sites[siteID].TunnelAddress
			}
			if !ip.IsValid() {
				ip, err = domain.AllocateWireGuardIP(*st)
			}
			if err != nil {
				return err
			}
			binding = domain.Device{
				ID:             newID,
				Name:           assignName,
				Protocol:       domain.ProtocolWireGuard,
				UserID:         userID,
				SiteID:         siteID,
				TunnelIP:       ip,
				Pending:        true,
				AccountProfile: siteID == "",
				CreatedAt:      time.Now().UTC(),
			}
			st.Devices = append(st.Devices, binding)
			return nil
		})
		if err != nil {
			return Delivery{}, err
		}
	}
	public, err := s.WireGuard.EnsureKey(ctx, binding.ID)
	if err != nil {
		if createdNew {
			s.abortPendingDevice(ctx, binding.ID, actor)
		}
		return Delivery{}, err
	}
	if binding.Pending {
		err = s.DB.Update(ctx, actor, "wireguard.profile.activate "+binding.ID, func(st *domain.State) error {
			if _, err := wireGuardRoutes(*st, userID, actor, siteID); err != nil {
				return err
			}
			for i := range st.Devices {
				d := &st.Devices[i]
				if d.ID == binding.ID && d.Pending && !d.Revoked {
					d.PublicKey = public
					d.Enabled = true
					d.Pending = false
					return nil
				}
			}
			return fmt.Errorf("WireGuard 凭证状态已变更")
		})
		if err != nil {
			if createdNew {
				s.abortPendingDevice(ctx, binding.ID, actor)
			}
			return Delivery{}, err
		}
	} else if binding.PublicKey != public {
		return Delivery{}, fmt.Errorf("WireGuard 公钥与保存的身份不一致")
	}
	if err = s.Publish(ctx); err != nil {
		return Delivery{}, err
	}
	state, err = s.DB.State(ctx)
	if err != nil {
		return Delivery{}, err
	}
	request, err := wireGuardRequest(state, userID, actor, siteID, binding.ID, includeDNS)
	if err != nil {
		return Delivery{}, err
	}
	profile, err := s.WireGuard.Profile(ctx, request)
	if err != nil {
		return Delivery{}, err
	}
	// Recheck inside the transaction: a directory sync may revoke access during a slow export.
	err = s.DB.Update(ctx, actor, "wireguard.profile.download "+binding.ID, func(st *domain.State) error {
		current, err := wireGuardRequest(*st, userID, actor, siteID, binding.ID, includeDNS)
		if err != nil {
			return err
		}
		if !reflect.DeepEqual(current, request) {
			return fmt.Errorf("授权或连接配置已变化，请重新下载")
		}
		for i := range st.Devices {
			if st.Devices[i].ID == binding.ID {
				st.Devices[i].ExportedRoutes = slices.Clone(request.AllowedIPs)
			}
		}
		return nil
	})
	if err != nil {
		return Delivery{}, err
	}
	// Metadata uses the existing state transaction and therefore has a new policy version.
	if err = s.Publish(ctx); err != nil {
		return Delivery{}, err
	}
	state, err = s.DB.State(ctx)
	if err != nil {
		return Delivery{}, err
	}
	current, err := wireGuardRequest(state, userID, actor, siteID, binding.ID, includeDNS)
	if err != nil {
		return Delivery{}, err
	}
	if !reflect.DeepEqual(current, request) {
		return Delivery{}, fmt.Errorf("授权或连接配置已变化，请重新下载")
	}
	return Delivery{DeviceID: binding.ID, Profile: profile, Protocol: domain.ProtocolWireGuard}, nil
}

// WireGuardRoutesNeedUpdate compares generated routes, never claims to know what the client imported.
func WireGuardRoutesNeedUpdate(st domain.State, userID string) bool {
	for _, d := range st.Devices {
		if d.UserID == userID && d.SiteID == "" && d.Protocol == domain.ProtocolWireGuard && !d.Revoked {
			if WireGuardDeviceRoutesNeedUpdate(st, userID, d.ID) {
				return true
			}
		}
	}
	return false
}

// WireGuardDeviceRoutesNeedUpdate checks whether one specific WireGuard device's exported routes cover all current grants.
func WireGuardDeviceRoutesNeedUpdate(st domain.State, userID, deviceID string) bool {
	routes, err := policy.UserReadyDestinations(st, st.User(userID))
	if err != nil {
		return false
	}
	for _, d := range st.Devices {
		if d.ID == deviceID && d.UserID == userID && d.SiteID == "" && d.Protocol == domain.ProtocolWireGuard && !d.Revoked {
			for _, p := range routes {
				covered := false
				for _, old := range d.ExportedRoutes {
					if old.Bits() <= p.Bits() && old.Contains(p.Addr()) {
						covered = true
						break
					}
				}
				if !covered {
					return true
				}
			}
			return false
		}
	}
	return false
}
