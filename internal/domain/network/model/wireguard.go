package model

import (
	"fmt"
	"net/netip"
	"slices"
	"strings"

	neterr "github.com/goairix/openvpn/internal/domain/network/errors"
	"github.com/goairix/openvpn/internal/domain/shared/valueobject"
)

// WireGuardConfig holds the independent IPv4 WireGuard tunnel instance settings.
type WireGuardConfig struct {
	MappingPorts    *valueobject.UDPPortRange `json:",omitempty"`
	Enabled         bool
	Port            uint16
	PublicHost      string
	TunnelNetwork   netip.Prefix
	TunnelNetworkV6 netip.Prefix `json:",omitzero"`
	MTU             int
	SplitDNS        []netip.Addr `json:",omitempty"`
	SplitDNSDomains []string     `json:",omitempty"`
	// EnablePSK activates per-peer post-quantum PresharedKey generation on the gateway (never stored in control plane DB).
	EnablePSK bool `json:",omitempty"`
	// PSKGeneration monotonically increments on each admin-triggered PSK rotation to force gateway sync & client re-download.
	PSKGeneration uint64 `json:",omitempty"`
	// WSTunnelEnabled enables the gateway's WireGuard-over-TLS WebSocket encapsulation listener for UDP-blocked networks.
	WSTunnelEnabled bool `json:",omitempty"`
	// WSTunnelPort sets the TLS listen port for WSTunnel (default 443 when enabled).
	WSTunnelPort uint16 `json:",omitempty"`
	// WSTunnelPath sets the HTTP upgrade path for WSTunnel (default "/wg-tunnel").
	WSTunnelPath string `json:",omitempty"`
}

// EffectiveMappingPorts returns the configured mapping UDP port pool or default 52000–52199.
func (c WireGuardConfig) EffectiveMappingPorts() valueobject.UDPPortRange {
	if c.MappingPorts == nil {
		return valueobject.UDPPortRange{Start: 52000, End: 52199}
	}
	return *c.MappingPorts
}

// NormalizeSplitDNS deduplicates, lowercases, and normalizes empty Split DNS slices to nil.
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

// Validate checks WireGuard tunnel pool, listener port, MTU, public host, mapping port range, and Split DNS rules.
func (c WireGuardConfig) Validate() error {
	ports := c.EffectiveMappingPorts()
	if ports.Start < 1024 || ports.Start > ports.End {
		return neterr.ErrInvalidWireGuardConfig.WithMessage("映射 UDP 端口范围必须在 1024–65535 内且起始不大于结束")
	}
	p := c.TunnelNetwork
	if !p.IsValid() || !p.Addr().Is4() || p != p.Masked() || p.Bits() < 8 || p.Bits() > 29 ||
		p.Addr().IsUnspecified() || p.Addr().IsMulticast() || p.Addr().IsLoopback() {
		return neterr.ErrInvalidWireGuardConfig.WithMessage("WireGuard 地址池必须为规范 IPv4 CIDR（/8–/29）")
	}
	if err := valueobject.ValidateTunnelNetworkV6(c.TunnelNetworkV6); err != nil {
		return neterr.ErrInvalidWireGuardConfig.WithMessage(err.Error())
	}
	if c.Port == 0 || c.MTU < 1280 || c.MTU > 1500 {
		return neterr.ErrInvalidWireGuardConfig.WithMessage("WireGuard 端口不得为零，MTU 必须在 1280–1500 之间")
	}
	if !validWireGuardHost(c.PublicHost) {
		return neterr.ErrInvalidWireGuardConfig.WithMessage("WireGuard 公网端点必须为域名或 IPv4 地址，不含协议和端口")
	}
	if ip, err := netip.ParseAddr(c.PublicHost); err == nil && p.Contains(ip) {
		return neterr.ErrInvalidWireGuardConfig.WithMessage("公网端点不得位于 WireGuard 地址池")
	}
	c.NormalizeSplitDNS()
	if (len(c.SplitDNS) == 0) != (len(c.SplitDNSDomains) == 0) {
		return neterr.ErrInvalidWireGuardConfig.WithMessage("WireGuard Split DNS 服务器与私有域名后缀必须同时配置或同时留空")
	}
	if len(c.SplitDNS) > 3 {
		return neterr.ErrInvalidWireGuardConfig.WithMessage("WireGuard Split DNS 服务器最多配置 3 个")
	}
	if len(c.SplitDNSDomains) > 16 {
		return neterr.ErrInvalidWireGuardConfig.WithMessage("WireGuard Split DNS 私有域名后缀最多配置 16 个")
	}
	pubIP, _ := netip.ParseAddr(c.PublicHost)
	for _, dnsIP := range c.SplitDNS {
		if !dnsIP.IsValid() || !dnsIP.Is4() || dnsIP.IsUnspecified() || dnsIP.IsLoopback() ||
			dnsIP.IsLinkLocalUnicast() || dnsIP.IsMulticast() || dnsIP == netip.AddrFrom4([4]byte{255, 255, 255, 255}) {
			return neterr.ErrInvalidWireGuardConfig.WithMessage(fmt.Sprintf("WireGuard Split DNS 包含无效的 IPv4 地址 %s", dnsIP))
		}
		if pubIP.IsValid() && dnsIP == pubIP {
			return neterr.ErrInvalidWireGuardConfig.WithMessage("WireGuard Split DNS 地址不得与公网端点相同")
		}
		if p.Contains(dnsIP) {
			return neterr.ErrInvalidWireGuardConfig.WithMessage("WireGuard Split DNS 地址不得位于 WireGuard 地址池内")
		}
	}
	for _, suffix := range c.SplitDNSDomains {
		if !validWireGuardHost(suffix) {
			return neterr.ErrInvalidWireGuardConfig.WithMessage(fmt.Sprintf("WireGuard Split DNS 包含无效的域名后缀 %q", suffix))
		}
		if _, err := netip.ParseAddr(suffix); err == nil {
			return neterr.ErrInvalidWireGuardConfig.WithMessage(fmt.Sprintf("WireGuard Split DNS 域名后缀不能为 IP 地址 %q", suffix))
		}
	}
	if c.WSTunnelEnabled {
		if c.WSTunnelPort == 0 {
			return neterr.ErrInvalidWireGuardConfig.WithMessage("启用 WG-over-TLS 时监听端口不得为零")
		}
		if c.WSTunnelPath != "" && (!strings.HasPrefix(c.WSTunnelPath, "/") || strings.ContainsAny(c.WSTunnelPath, " \t\r\n?#")) {
			return neterr.ErrInvalidWireGuardConfig.WithMessage("WG-over-TLS 路径必须以 / 开头且不含空白或查询符")
		}
	}
	return nil
}

func validWireGuardHost(host string) bool {
	if ip, err := netip.ParseAddr(host); err == nil {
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
