package wireguard

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	"github.com/goairix/openvpn/internal/domain"
)

// ProfileRequest carries a public binding and already-authorized client routes, never private keys.
type ProfileRequest struct {
	DeviceID, PublicKey string
	Address             netip.Addr
	Endpoint            string
	AllowedIPs          []netip.Prefix
	KeepaliveSeconds    int
}

func (r *Runtime) readApplied() (*domain.WireGuardPolicy, error) {
	var desired *domain.WireGuardPolicy
	data, err := os.ReadFile(filepath.Join(r.dir, "applied.json"))
	if err != nil {
		return nil, err
	}
	if err = json.Unmarshal(data, &desired); err != nil {
		return nil, err
	}
	return desired, nil
}
func (r *Runtime) Profile(ctx context.Context, q ProfileRequest) (string, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if !identityName.MatchString(q.DeviceID) {
		return "", fmt.Errorf("invalid identity")
	}
	desired, err := r.readApplied()
	if err != nil {
		return "", err
	}
	if desired == nil || !desired.Config.Enabled {
		return "", fmt.Errorf("WireGuard 尚未生效")
	}
	index := slices.IndexFunc(desired.Peers, func(p domain.WireGuardPeer) bool {
		return p.DeviceID == q.DeviceID && p.PublicKey == q.PublicKey && p.TunnelIP == q.Address
	})
	if index < 0 {
		return "", fmt.Errorf("WireGuard 凭证绑定尚未生效")
	}
	port := desired.Config.Port
	if len(desired.Peers[index].Mappings) > 0 {
		port = desired.Peers[index].MappingPort
	}
	endpoint := net.JoinHostPort(desired.Config.PublicHost, strconv.Itoa(int(port)))
	if q.Endpoint != endpoint || len(q.AllowedIPs) == 0 || len(q.AllowedIPs) > 4096 || q.KeepaliveSeconds != 0 && q.KeepaliveSeconds != 25 {
		return "", fmt.Errorf("invalid profile routes or endpoint")
	}
	peer := desired.Peers[index]
	endpointIP, _ := netip.ParseAddr(desired.Config.PublicHost)
	routes := slices.Clone(q.AllowedIPs)
	for _, p := range routes {
		if !p.IsValid() || !p.Addr().Is4() || p.Bits() == 0 || p != p.Masked() || p.Contains(endpointIP) {
			return "", fmt.Errorf("客户端路由包含默认路由、无效地址或公网端点")
		}
		if peer.SiteID == "" {
			authorized := false
			for _, grant := range peer.Destinations {
				if grant.Bits() <= p.Bits() && grant.Contains(p.Addr()) {
					authorized = true
					break
				}
			}
			if !authorized {
				return "", fmt.Errorf("请求路由超出当前用户授权")
			}
			if p.Overlaps(desired.Config.TunnelNetwork) {
				node := slices.ContainsFunc(desired.Peers, func(n domain.WireGuardPeer) bool {
					return n.SiteID != "" && n.AccessMode == domain.SiteAccessTunnel && p == netip.PrefixFrom(n.TunnelIP, 32)
				})
				if !node {
					return "", fmt.Errorf("隧道目标必须为专用接入节点")
				}
			}
		}
		for _, lan := range peer.SitePrefixes {
			if p.Overlaps(lan) {
				return "", fmt.Errorf("节点配置不得将本站 LAN 路由回 VPN")
			}
		}
	}
	slices.SortFunc(routes, func(a, b netip.Prefix) int {
		if c := a.Addr().Compare(b.Addr()); c != 0 {
			return c
		}
		return a.Bits() - b.Bits()
	})
	routes = slices.Compact(routes)
	private, public, err := r.key(q.DeviceID, false)
	if err != nil {
		return "", err
	}
	if public != q.PublicKey {
		return "", fmt.Errorf("stored identity mismatch")
	}
	_, serverPublic, err := r.key("server", false)
	if err != nil {
		return "", err
	}
	var b strings.Builder
	fmt.Fprintf(&b, "[Interface]\nPrivateKey = %s\nAddress = %s/32\nMTU = %d\n\n[Peer]\nPublicKey = %s\nEndpoint = %s\nAllowedIPs = ", private, q.Address, desired.Config.MTU, serverPublic, endpoint)
	for i, p := range routes {
		if i > 0 {
			b.WriteString(", ")
		}
		b.WriteString(p.String())
	}
	b.WriteByte('\n')
	if q.KeepaliveSeconds != 0 {
		fmt.Fprintf(&b, "PersistentKeepalive = %d\n", q.KeepaliveSeconds)
	}
	return b.String(), nil
}
