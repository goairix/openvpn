package statedoc

import (
	"encoding/base64"
	"fmt"
	"net/netip"
	"slices"
	"strings"

	"github.com/goairix/openvpn/internal/domain/shared/valueobject"
)

// VPNProtocol separates credential identities; it is not an OpenVPN TCP/UDP selector.
type VPNProtocol string

const (
	ProtocolOpenVPN   VPNProtocol = "openvpn"   // Certificate-backed TUN identity.
	ProtocolWireGuard VPNProtocol = "wireguard" // Public-key-backed WireGuard peer.
	ProtocolIPsec     VPNProtocol = "ipsec"     // Native IPsec/IKEv2 XFRM identity.
)

func (p VPNProtocol) Effective() VPNProtocol {
	if p == "" {
		return ProtocolOpenVPN
	}
	return p
}
func (p VPNProtocol) Valid() bool {
	return p.Effective() == ProtocolOpenVPN || p == ProtocolWireGuard || p == ProtocolIPsec
}

// WireGuardConfig excludes default routes; optional SplitDNS/SplitDNSDomains are only emitted
// on opt-in user profiles when the user is authorized to reach every configured DNS server.
type WireGuardConfig struct {
	MappingPorts    *UDPPortRange `json:",omitempty"` // Nil keeps old snapshots byte-compatible; effective default is 52000–52199.
	Enabled         bool
	Port            uint16 // UDP listen port; zero is not a configured listener.
	PublicHost      string // IPv4 literal or DNS hostname, without scheme or port.
	TunnelNetwork   netip.Prefix
	TunnelNetworkV6 netip.Prefix `json:",omitzero"` // Optional IPv6 dual-stack tunnel pool (/48–/96).
	MTU             int          // Bytes; initially 1420, adjustable from 1280 to 1500.
	SplitDNS        []netip.Addr `json:",omitempty"` // Optional internal DNS servers (1–3) paired with SplitDNSDomains.
	SplitDNSDomains []string     `json:",omitempty"` // Optional private domain suffixes (1–16) paired with SplitDNS.
	EnablePSK       bool         `json:",omitempty"` // Enable gateway-local per-peer post-quantum PresharedKey.
	PSKGeneration   uint64       `json:",omitempty"` // Monotonic generation incremented on PSK rotation.
	WSTunnelEnabled bool         `json:",omitempty"` // Enable WireGuard-over-TLS WebSocket encapsulation listener.
	WSTunnelPort    uint16       `json:",omitempty"` // TLS listen port for WSTunnel (default 443).
	WSTunnelPath    string       `json:",omitempty"` // HTTP upgrade path for WSTunnel (default "/wg-tunnel").
}

// NormalizeSplitDNS deduplicates, lowercases, and normalizes empty Split DNS slices to nil
// so reflect.DeepEqual matches on-disk JSON round-trips.
func (c *WireGuardConfig) NormalizeSplitDNS() {
	if len(c.SplitDNS) == 0 {
		c.SplitDNS = nil
	} else {
		out := make([]netip.Addr, 0, len(c.SplitDNS))
		for _, ip := range c.SplitDNS {
			if ip.IsValid() && !slices.Contains(out, ip) {
				out = append(out, ip)
			}
		}
		if len(out) == 0 {
			c.SplitDNS = nil
		} else {
			c.SplitDNS = out
		}
	}
	if len(c.SplitDNSDomains) == 0 {
		c.SplitDNSDomains = nil
	} else {
		out := make([]string, 0, len(c.SplitDNSDomains))
		for _, d := range c.SplitDNSDomains {
			d = strings.ToLower(strings.TrimSpace(d))
			if d != "" && !slices.Contains(out, d) {
				out = append(out, d)
			}
		}
		if len(out) == 0 {
			c.SplitDNSDomains = nil
		} else {
			c.SplitDNSDomains = out
		}
	}
}

// WireGuardPeer is the desired source binding, containing only public identity data.
type WireGuardPeer struct {
	Mappings            []PrefixMapping `json:",omitempty"`
	MappingPort         uint16          `json:",omitempty"`
	SiteID              string          `json:",omitempty"` // Explicit dedicated node identity; empty means user.
	AccessMode          SiteAccessMode  `json:",omitempty"`
	Destinations        []netip.Prefix  `json:",omitempty"` // Authorized export routes, not peer source AllowedIPs.
	DeviceID, PublicKey string
	TunnelIP            netip.Addr
	TunnelIPv6          netip.Addr     `json:",omitzero"`
	SitePrefixes        []netip.Prefix `json:",omitempty"`
}

// WireGuardPolicy is published with the same version as the authorization rules.
type WireGuardPolicy struct {
	Config WireGuardConfig
	Peers  []WireGuardPeer
}

func ValidWireGuardKey(key string) bool {
	b, e := base64.StdEncoding.DecodeString(key)
	if e != nil || len(b) != 32 {
		return false
	}
	var nonzero byte
	for _, v := range b {
		nonzero |= v
	}
	return nonzero != 0 && base64.StdEncoding.EncodeToString(b) == key
}

func (c WireGuardConfig) Validate() error {
	ports := c.EffectiveMappingPorts()
	if ports.Start < 1024 || ports.Start > ports.End {
		return fmt.Errorf("映射 UDP 端口范围必须在 1024–65535 内且起始不大于结束")
	}
	p := c.TunnelNetwork
	if !p.IsValid() || !p.Addr().Is4() || p != p.Masked() || p.Bits() < 8 || p.Bits() > 29 || p.Addr().IsUnspecified() || p.Addr().IsMulticast() || p.Addr().IsLoopback() {
		return fmt.Errorf("WireGuard 地址池必须为规范 IPv4 CIDR（/8–/29）")
	}
	if err := valueobject.ValidateTunnelNetworkV6(c.TunnelNetworkV6); err != nil {
		return err
	}
	if c.Port == 0 || c.MTU < 1280 || c.MTU > 1500 {
		return fmt.Errorf("WireGuard 端口不得为零，MTU 必须在 1280–1500 之间")
	}
	if !validWireGuardHost(c.PublicHost) {
		return fmt.Errorf("WireGuard 公网端点必须为域名或 IPv4 地址，不含协议和端口")
	}
	if ip, err := netip.ParseAddr(c.PublicHost); err == nil && p.Contains(ip) {
		return fmt.Errorf("公网端点不得位于 WireGuard 地址池")
	}
	c.NormalizeSplitDNS()
	if (len(c.SplitDNS) == 0) != (len(c.SplitDNSDomains) == 0) {
		return fmt.Errorf("WireGuard Split DNS 服务器与私有域名后缀必须同时配置或同时留空")
	}
	if len(c.SplitDNS) > 3 {
		return fmt.Errorf("WireGuard Split DNS 服务器最多配置 3 个")
	}
	if len(c.SplitDNSDomains) > 16 {
		return fmt.Errorf("WireGuard Split DNS 私有域名后缀最多配置 16 个")
	}
	pubIP, _ := netip.ParseAddr(c.PublicHost)
	for _, dnsIP := range c.SplitDNS {
		if !dnsIP.IsValid() || !dnsIP.Is4() || dnsIP.IsUnspecified() || dnsIP.IsLoopback() || dnsIP.IsLinkLocalUnicast() || dnsIP.IsMulticast() || dnsIP == netip.AddrFrom4([4]byte{255, 255, 255, 255}) {
			return fmt.Errorf("WireGuard Split DNS 包含无效的 IPv4 地址 %s", dnsIP)
		}
		if pubIP.IsValid() && dnsIP == pubIP {
			return fmt.Errorf("WireGuard Split DNS 地址不得与公网端点相同")
		}
		if p.Contains(dnsIP) {
			return fmt.Errorf("WireGuard Split DNS 地址不得位于 WireGuard 地址池内")
		}
	}
	for _, suffix := range c.SplitDNSDomains {
		if !validWireGuardHost(suffix) {
			return fmt.Errorf("WireGuard Split DNS 包含无效的域名后缀 %q", suffix)
		}
		if _, err := netip.ParseAddr(suffix); err == nil {
			return fmt.Errorf("WireGuard Split DNS 域名后缀不能为 IP 地址 %q", suffix)
		}
	}
	return nil
}
func validWireGuardHost(host string) bool {
	if ip, e := netip.ParseAddr(host); e == nil {
		return ip.Is4() && !ip.IsUnspecified() && !ip.IsMulticast()
	}
	if len(host) == 0 || len(host) > 253 {
		return false
	}
	for _, label := range strings.Split(host, ".") {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for _, c := range label {
			if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-') {
				return false
			}
		}
	}
	return true
}

// ValidateVPNs protects shared ownership on every state transaction, including non-VPN mutations.
func (s State) ValidateVPNs() error {
	if err := s.ValidateSites(); err != nil {
		return err
	}
	if s.WireGuard != nil {
		if err := s.WireGuard.Validate(); err != nil {
			return err
		}
		if s.Instance != nil && s.WireGuard.TunnelNetwork.Overlaps(s.Instance.TunnelNetwork) {
			return fmt.Errorf("OpenVPN 与 WireGuard 地址池重叠")
		}
		if s.Instance != nil && s.WireGuard.TunnelNetworkV6.IsValid() && s.Instance.TunnelNetworkV6.IsValid() && s.WireGuard.TunnelNetworkV6.Overlaps(s.Instance.TunnelNetworkV6) {
			return fmt.Errorf("OpenVPN 与 WireGuard IPv6 地址池重叠")
		}
	}
	reservations := map[netip.Addr]string{}
	deployments := map[string]bool{}
	for id, site := range s.Sites {
		if site.DeploymentID != "" {
			if !ValidDeploymentID(site.DeploymentID) || deployments[site.DeploymentID] {
				return fmt.Errorf("节点部署标识无效或重复")
			}
			deployments[site.DeploymentID] = true
		}
		if ip := site.TunnelAddress; ip.IsValid() {
			if s.WireGuard == nil || !ip.Is4() || !s.WireGuard.TunnelNetwork.Contains(ip) || ip == s.WireGuard.TunnelNetwork.Addr() || ip == s.WireGuard.TunnelNetwork.Addr().Next() || !s.WireGuard.TunnelNetwork.Contains(ip.Next()) || reservations[ip] != "" {
				return fmt.Errorf("节点预约地址无效或重复")
			}
			reservations[ip] = id
		}
		if !site.Protocol.Valid() {
			return fmt.Errorf("未知节点协议")
		}
		if site.Deleted {
			continue
		}
		for _, p := range site.Prefixes {
			if s.WireGuard != nil && p.Overlaps(s.WireGuard.TunnelNetwork) {
				return fmt.Errorf("节点网段与 WireGuard 地址池重叠")
			}
		}
	}
	keys := map[string]bool{}
	ips := map[netip.Addr]bool{}
	for _, d := range s.Devices {
		if !d.Protocol.Valid() {
			return fmt.Errorf("未知凭证协议")
		}
		if d.Revoked {
			continue
		}
		if d.SiteID != "" && d.Protocol.Effective() != s.Sites[d.SiteID].Protocol.Effective() {
			return fmt.Errorf("节点协议与凭证不一致")
		}
		if d.Protocol.Effective() != ProtocolWireGuard {
			continue
		}
		if s.WireGuard == nil || !s.WireGuard.TunnelNetwork.Contains(d.TunnelIP) || d.TunnelIP == s.WireGuard.TunnelNetwork.Addr() || d.TunnelIP == s.WireGuard.TunnelNetwork.Addr().Next() || !s.WireGuard.TunnelNetwork.Contains(d.TunnelIP.Next()) || ips[d.TunnelIP] {
			return fmt.Errorf("WireGuard 凭证地址无效或重复")
		}
		if owner := reservations[d.TunnelIP]; owner != "" && owner != d.SiteID {
			return fmt.Errorf("凭证占用了其他节点预约地址")
		}
		if d.SiteID != "" && s.Sites[d.SiteID].TunnelAddress.IsValid() && s.Sites[d.SiteID].TunnelAddress != d.TunnelIP {
			return fmt.Errorf("节点凭证与预约地址不一致")
		}
		ips[d.TunnelIP] = true
		// A cancelled reservation may never have reached key generation. It still reserves its IP until revocation confirms cleanup.
		if d.PublicKey == "" && !d.Enabled {
			continue
		}
		if !ValidWireGuardKey(d.PublicKey) || keys[d.PublicKey] {
			return fmt.Errorf("WireGuard 公钥无效或重复")
		}
		keys[d.PublicKey] = true
	}
	return nil
}
