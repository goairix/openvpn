package model

import (
	"fmt"
	"net"
	"net/netip"
	"regexp"
	"strconv"
	"strings"

	sharederr "github.com/goairix/openvpn/internal/domain/shared/errors"
)

const (
	SNIDeployUnified     = "unified"
	SNIDeployEdgeGateway = "edge_gateway"

	SNITargetDirect        = "direct"
	SNITargetConnector     = "connector"
	SNITargetLocalWSTunnel = "local_wstunnel"
	SNITargetLocalOpenVPN  = "local_openvpn"

	DefaultSNIHandshakeTimeoutSec = 3
	DefaultSNIMaxHelloBytes       = 16384
	MaxSNIHandshakeTimeoutSec     = 15
	MaxSNIHelloBytesCap           = 65536
)

var (
	edgeSlugPattern     = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,63}$`)
	sniHostLabelPattern = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$`)
)

// EdgeMuxGatewayListener describes one online gateway started with --edge-listen.
type EdgeMuxGatewayListener struct {
	GatewayID  string `json:"GatewayID"`
	Name       string `json:"Name"`
	ListenAddr string `json:"ListenAddr"`
}

// SNIMuxRuntimeStatus reports which port-443 SNI mux deployment modes are backed by
// active process startup flags (-enable-sni-mux on openvpn-admin vs --edge-listen on openvpn-gateway).
type SNIMuxRuntimeStatus struct {
	UnifiedReady      bool                     `json:"UnifiedReady"`
	UnifiedListenAddr string                   `json:"UnifiedListenAddr,omitempty"`
	UnifiedReason     string                   `json:"UnifiedReason,omitempty"`
	EdgeGatewayReady  bool                     `json:"EdgeGatewayReady"`
	EdgeGateways      []EdgeMuxGatewayListener `json:"EdgeGateways,omitempty"`
	EdgeGatewayReason string                   `json:"EdgeGatewayReason,omitempty"`
	// LockedMode is non-empty ("unified" or "edge_gateway") when startup flags leave exactly one runnable mode.
	LockedMode string `json:"LockedMode,omitempty"`
}

// SNIMuxConfig controls the pure-Go port-443 TLS SNI transparent multiplexer.
type SNIMuxConfig struct {
	Enabled             bool                 `json:"Enabled"`
	DeployMode          string               `json:"DeployMode"` // "unified" or "edge_gateway"
	HandshakeTimeoutSec int                  `json:"HandshakeTimeoutSec"`
	MaxHelloBytes       int                  `json:"MaxHelloBytes"`
	LocalWSTunnelAddr   string               `json:"LocalWSTunnelAddr,omitempty"`
	LocalOpenVPNAddr    string               `json:"LocalOpenVPNAddr,omitempty"`
	Runtime             *SNIMuxRuntimeStatus `json:"Runtime,omitempty"`
}

// NormalizeAndValidate canonicalizes and checks SNIMuxConfig bounds.
func (c *SNIMuxConfig) NormalizeAndValidate() error {
	c.DeployMode = strings.ToLower(strings.TrimSpace(c.DeployMode))
	if c.DeployMode == "" {
		c.DeployMode = SNIDeployUnified
	}
	if c.DeployMode != SNIDeployUnified && c.DeployMode != SNIDeployEdgeGateway {
		return sharederr.ErrValidation.WithMessage("部署形态仅支持 unified 或 edge_gateway")
	}
	if c.HandshakeTimeoutSec <= 0 {
		c.HandshakeTimeoutSec = DefaultSNIHandshakeTimeoutSec
	}
	if c.HandshakeTimeoutSec > MaxSNIHandshakeTimeoutSec {
		return sharederr.ErrValidation.WithMessage(fmt.Sprintf("首包握手超时不能超过 %d 秒", MaxSNIHandshakeTimeoutSec))
	}
	if c.MaxHelloBytes <= 0 {
		c.MaxHelloBytes = DefaultSNIMaxHelloBytes
	}
	if c.MaxHelloBytes < 512 || c.MaxHelloBytes > MaxSNIHelloBytesCap {
		return sharederr.ErrValidation.WithMessage(fmt.Sprintf("ClientHello 缓冲上限须在 512–%d 字节之间", MaxSNIHelloBytesCap))
	}
	c.LocalWSTunnelAddr = strings.TrimSpace(c.LocalWSTunnelAddr)
	if c.LocalWSTunnelAddr != "" {
		if err := validateLoopbackHostPort(c.LocalWSTunnelAddr); err != nil {
			return sharederr.ErrValidation.WithMessage("本机 WSTunnel 地址无效: " + err.Error())
		}
	}
	c.LocalOpenVPNAddr = strings.TrimSpace(c.LocalOpenVPNAddr)
	if c.LocalOpenVPNAddr != "" {
		if err := validateLoopbackHostPort(c.LocalOpenVPNAddr); err != nil {
			return sharederr.ErrValidation.WithMessage("本机 OpenVPN TCP 地址无效: " + err.Error())
		}
	}
	return nil
}

// TLSPassthroughRoute defines one SNI-matched L4 transparent TLS routing rule on port 443.
type TLSPassthroughRoute struct {
	ID             string   `json:"ID"`
	Name           string   `json:"Name"`
	SNIHost        string   `json:"SNIHost"`
	TargetKind     string   `json:"TargetKind"` // "direct", "connector", "local_wstunnel", "local_openvpn"
	TargetAddr     string   `json:"TargetAddr,omitempty"`
	ConnectorID    string   `json:"ConnectorID,omitempty"`
	AllowedCIDRs   []string `json:"AllowedCIDRs,omitempty"`
	MaxConnections int      `json:"MaxConnections,omitempty"`
	Enabled        bool     `json:"Enabled"`
	Description    string   `json:"Description,omitempty"`
}

// NormalizeAndValidate validates one SNI passthrough route and rejects unsafe SSRF targets.
func (r *TLSPassthroughRoute) NormalizeAndValidate() error {
	r.ID = strings.ToLower(strings.TrimSpace(r.ID))
	r.Name = strings.TrimSpace(r.Name)
	r.SNIHost = NormalizeSNIHost(r.SNIHost)
	r.TargetKind = strings.ToLower(strings.TrimSpace(r.TargetKind))
	r.TargetAddr = strings.TrimSpace(r.TargetAddr)
	r.ConnectorID = strings.ToLower(strings.TrimSpace(r.ConnectorID))
	r.Description = strings.TrimSpace(r.Description)

	if r.ID != "" && !edgeSlugPattern.MatchString(r.ID) {
		return sharederr.ErrValidation.WithMessage("SNI 路由 ID 仅支持小写字母、数字、横线与下划线")
	}
	if r.Name == "" || len(r.Name) > 80 {
		return sharederr.ErrValidation.WithMessage("SNI 路由名称不能为空且不超过 80 字符")
	}
	if err := ValidateSNIHost(r.SNIHost); err != nil {
		return err
	}
	if len(r.Description) > 256 {
		r.Description = r.Description[:256]
	}
	if r.MaxConnections < 0 || r.MaxConnections > 65535 {
		return sharederr.ErrValidation.WithMessage("并发连接上限须在 0–65535 之间")
	}

	switch r.TargetKind {
	case SNITargetDirect:
		if err := ValidateSafeHostPort(r.TargetAddr, false); err != nil {
			return sharederr.ErrValidation.WithMessage("直连透传目标无效: " + err.Error())
		}
		r.ConnectorID = ""
	case SNITargetConnector:
		if r.ConnectorID == "" || !edgeSlugPattern.MatchString(r.ConnectorID) {
			return sharederr.ErrValidation.WithMessage("反向连接器透传必须指定合法的连接器 ID")
		}
		if err := ValidateSafeHostPort(r.TargetAddr, true); err != nil {
			return sharederr.ErrValidation.WithMessage("连接器内网目标无效: " + err.Error())
		}
	case SNITargetLocalWSTunnel, SNITargetLocalOpenVPN:
		if r.TargetAddr != "" {
			if err := validateLoopbackHostPort(r.TargetAddr); err != nil {
				return sharederr.ErrValidation.WithMessage("本机隧道回环目标无效: " + err.Error())
			}
		}
		r.ConnectorID = ""
	default:
		return sharederr.ErrValidation.WithMessage("转发类型仅支持 direct、connector、local_wstunnel 或 local_openvpn")
	}

	cleaned := make([]string, 0, len(r.AllowedCIDRs))
	for _, raw := range r.AllowedCIDRs {
		raw = strings.TrimSpace(raw)
		if raw == "" {
			continue
		}
		p, err := netip.ParsePrefix(raw)
		if err != nil {
			addr, addrErr := netip.ParseAddr(raw)
			if addrErr != nil {
				return sharederr.ErrValidation.WithMessage(fmt.Sprintf("来源 CIDR %q 格式无效", raw))
			}
			p = netip.PrefixFrom(addr.Unmap(), addr.Unmap().BitLen())
		}
		cleaned = append(cleaned, p.Masked().String())
	}
	r.AllowedCIDRs = cleaned
	return nil
}

// NormalizeSNIHost canonicalizes an SNI hostname.
func NormalizeSNIHost(raw string) string {
	return strings.TrimSuffix(strings.ToLower(strings.TrimSpace(raw)), ".")
}

// ValidateSNIHost checks that host is a strict RFC DNS hostname (no scheme, port, wildcard, or IP).
func ValidateSNIHost(host string) error {
	if host == "" || len(host) > 253 || strings.ContainsAny(host, ":/\\ \t\r\n*?") {
		return sharederr.ErrValidation.WithMessage("SNI 域名仅支持纯域名（如 mqtt.iot.example.com），不能含协议、端口或通配符")
	}
	if host == "localhost" || strings.HasSuffix(host, ".localhost") {
		return sharederr.ErrValidation.WithMessage("SNI 域名不能使用 localhost")
	}
	if _, err := netip.ParseAddr(host); err == nil {
		return sharederr.ErrValidation.WithMessage("SNI 域名不能为 IP 地址")
	}
	labels := strings.Split(host, ".")
	if len(labels) < 2 {
		return sharederr.ErrValidation.WithMessage("SNI 域名须为完整多级域名")
	}
	for _, label := range labels {
		if !sniHostLabelPattern.MatchString(label) {
			return sharederr.ErrValidation.WithMessage("SNI 域名格式无效，仅支持小写字母、数字和横线")
		}
	}
	return nil
}

// ValidateSafeHostPort validates host:port targets and blocks cloud metadata / link-local / (optionally) loopback addresses.
func ValidateSafeHostPort(target string, allowLoopback bool) error {
	host, portStr, err := net.SplitHostPort(strings.TrimSpace(target))
	if err != nil {
		return fmt.Errorf("须为 host:port 格式")
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 1 || port > 65535 {
		return fmt.Errorf("端口须在 1–65535 之间")
	}
	host = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(host)), ".")
	if host == "" {
		return fmt.Errorf("主机不能为空")
	}
	if !allowLoopback && (host == "localhost" || strings.HasSuffix(host, ".localhost")) {
		return fmt.Errorf("禁止指向本机回环地址")
	}
	if ip, err := netip.ParseAddr(host); err == nil {
		ip = ip.Unmap()
		if !IsSafeEdgeTargetIP(ip, allowLoopback) {
			return fmt.Errorf("目标 IP %s 属于受禁用的元数据、链路本地或非法地址", ip)
		}
	}
	return nil
}

// IsSafeEdgeTargetIP rejects unspecified, 0.0.0.0/8, 240.0.0.0/4, link-local (including 169.254.169.254),
// cloud IMDS (100.100.100.200/32, fd00:ec2::254/128), NAT64 well-known prefix (64:ff9b::/96),
// multicast, and optionally loopback addresses.
func IsSafeEdgeTargetIP(ip netip.Addr, allowLoopback bool) bool {
	if !ip.IsValid() {
		return false
	}
	ip = ip.Unmap()
	if ip.IsUnspecified() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsMulticast() {
		return false
	}
	if ip.IsLoopback() && !allowLoopback {
		return false
	}
	if ip.Is4() {
		if ip == netip.AddrFrom4([4]byte{255, 255, 255, 255}) {
			return false
		}
		for _, blocked := range blockedEdgeIPv4Prefixes {
			if blocked.Contains(ip) {
				return false
			}
		}
	} else {
		for _, blocked := range blockedEdgeIPv6Prefixes {
			if blocked.Contains(ip) {
				return false
			}
		}
	}
	return true
}

var (
	blockedEdgeIPv4Prefixes = []netip.Prefix{
		netip.MustParsePrefix("0.0.0.0/8"),
		netip.MustParsePrefix("100.100.100.200/32"), // Alibaba Cloud IMDS
		netip.MustParsePrefix("240.0.0.0/4"),        // Reserved / broadcast
	}
	blockedEdgeIPv6Prefixes = []netip.Prefix{
		netip.MustParsePrefix("fd00:ec2::254/128"), // AWS EC2 IPv6 IMDS
		netip.MustParsePrefix("64:ff9b::/96"),      // NAT64 well-known prefix
	}
)

func validateLoopbackHostPort(target string) error {
	host, portStr, err := net.SplitHostPort(strings.TrimSpace(target))
	if err != nil {
		return fmt.Errorf("须为 host:port 格式")
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 1 || port > 65535 {
		return fmt.Errorf("端口须在 1–65535 之间")
	}
	if strings.EqualFold(host, "localhost") {
		return nil
	}
	ip, err := netip.ParseAddr(host)
	if err != nil || !ip.Unmap().IsLoopback() {
		return fmt.Errorf("本机隧道转发目标必须为回环地址（如 127.0.0.1:8443）")
	}
	return nil
}

// SNIMuxTestResult reports the simulated matching outcome for a test SNI hostname.
type SNIMuxTestResult struct {
	SNIHost        string               `json:"SNIHost"`
	MuxEnabled     bool                 `json:"MuxEnabled"`
	Matched        bool                 `json:"Matched"`
	Route          *TLSPassthroughRoute `json:"Route,omitempty"`
	FallbackAction string               `json:"FallbackAction"`
}
