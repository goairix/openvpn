package model

import (
	"net/netip"
	"slices"
	"strings"

	neterr "github.com/goairix/openvpn/internal/domain/network/errors"
	"github.com/goairix/openvpn/internal/domain/shared/valueobject"
)

const (
	DefaultIPsecInterface = "xfrm-vpn"
	DefaultIPsecXFRMID    = 42
	DefaultIPsecMTU       = 1400
)

// IPsecConfig configures the native IPsec/IKEv2 strongSwan + Linux XFRM gateway instance.
type IPsecConfig struct {
	Enabled         bool         `json:"Enabled"`
	PublicHost      string       `json:"PublicHost"`
	ServerID        string       `json:"ServerID,omitempty"`
	IKEPort         uint16       `json:"IKEPort"`
	NATTPort        uint16       `json:"NATTPort"`
	TunnelNetwork   netip.Prefix `json:"TunnelNetwork"`
	TunnelNetworkV6 netip.Prefix `json:"TunnelNetworkV6,omitzero"`
	InterfaceName   string       `json:"InterfaceName"`
	XFRMInterfaceID uint32       `json:"XFRMInterfaceID"`
	MTU             int          `json:"MTU"`
	DNS             []netip.Addr `json:"DNS,omitempty"`
	DNSDomains      []string     `json:"DNSDomains,omitempty"`
}

// Normalize applies defaults and deduplicates DNS fields.
func (c *IPsecConfig) Normalize() {
	c.PublicHost = strings.TrimSpace(c.PublicHost)
	c.ServerID = strings.TrimSpace(c.ServerID)
	if c.ServerID == "" {
		c.ServerID = c.PublicHost
	}
	if c.IKEPort == 0 {
		c.IKEPort = 500
	}
	if c.NATTPort == 0 {
		c.NATTPort = 4500
	}
	if strings.TrimSpace(c.InterfaceName) == "" {
		c.InterfaceName = DefaultIPsecInterface
	}
	if c.XFRMInterfaceID == 0 {
		c.XFRMInterfaceID = DefaultIPsecXFRMID
	}
	if c.MTU == 0 {
		c.MTU = DefaultIPsecMTU
	}
	if len(c.DNS) == 0 {
		c.DNS = nil
	} else {
		var out []netip.Addr
		for _, ip := range c.DNS {
			if ip.IsValid() && !slices.Contains(out, ip) {
				out = append(out, ip)
			}
		}
		c.DNS = out
	}
	if len(c.DNSDomains) == 0 {
		c.DNSDomains = nil
	} else {
		var out []string
		for _, d := range c.DNSDomains {
			d = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(d), "."))
			if d != "" && !slices.Contains(out, d) {
				out = append(out, d)
			}
		}
		c.DNSDomains = out
	}
}

// Validate checks IPsec/IKEv2 parameters.
func (c IPsecConfig) Validate() error {
	c.Normalize()
	if !c.Enabled && !c.TunnelNetwork.IsValid() && c.PublicHost == "" {
		return nil
	}
	if !validWireGuardHost(c.PublicHost) {
		return neterr.ErrInvalidWireGuardConfig.WithMessage("IPsec/IKEv2 公网端点必须为合法域名或 IPv4 地址")
	}
	p := c.TunnelNetwork
	if !p.IsValid() || !p.Addr().Is4() || p != p.Masked() || p.Bits() < 8 || p.Bits() > 29 ||
		p.Addr().IsUnspecified() || p.Addr().IsMulticast() || p.Addr().IsLoopback() {
		return neterr.ErrInvalidWireGuardConfig.WithMessage("IPsec 隧道地址池必须为规范 IPv4 CIDR（/8–/29）")
	}
	if err := valueobject.ValidateTunnelNetworkV6(c.TunnelNetworkV6); err != nil {
		return neterr.ErrInvalidWireGuardConfig.WithMessage(err.Error())
	}
	if c.MTU < 1280 || c.MTU > 1500 {
		return neterr.ErrInvalidWireGuardConfig.WithMessage("IPsec 隧道 MTU 必须在 1280–1500 之间")
	}
	if c.InterfaceName != DefaultIPsecInterface {
		return neterr.ErrInvalidWireGuardConfig.WithMessage("IPsec XFRM 接口名必须为 xfrm-vpn")
	}
	return nil
}
