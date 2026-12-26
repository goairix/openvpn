package model

import (
	"fmt"
	"net/netip"
	"strings"
	"time"

	sharederr "github.com/goairix/openvpn/internal/domain/shared/errors"
)

const (
	TunnelProtoHTTP  = "http"
	TunnelProtoHTTPS = "https"
	TunnelProtoTCP   = "tcp"
	TunnelProtoUDP   = "udp"

	TunnelAccessZeroTrust = "zero_trust"
	TunnelAccessPublic    = "public"

	DefaultTunnelPortStart uint16 = 30000
	DefaultTunnelPortEnd   uint16 = 39999

	EdgeLogKindTunnelL7   = "tunnel_l7"
	EdgeLogKindTunnelL4   = "tunnel_l4"
	EdgeLogKindProxyHTTP  = "proxy_http"
	EdgeLogKindProxySOCKS = "proxy_socks5"
)

// EdgeTunnelPolicy governs platform-wide safety limits for outbound reverse tunnel publishing.
type EdgeTunnelPolicy struct {
	AllowPublicTunnels bool   `json:"AllowPublicTunnels"`
	PortRangeStart     uint16 `json:"PortRangeStart"`
	PortRangeEnd       uint16 `json:"PortRangeEnd"`
}

// NormalizeAndValidate checks EdgeTunnelPolicy port bounds.
func (p *EdgeTunnelPolicy) NormalizeAndValidate() error {
	if p.PortRangeStart == 0 {
		p.PortRangeStart = DefaultTunnelPortStart
	}
	if p.PortRangeEnd == 0 {
		p.PortRangeEnd = DefaultTunnelPortEnd
	}
	if p.PortRangeStart < 1024 || p.PortRangeEnd < p.PortRangeStart {
		return sharederr.ErrValidation.WithMessage("受控穿透端口范围须在 1024–65535 之间且起始端口不大于结束端口")
	}
	return nil
}

// EdgeConnector represents one zero-public-IP outbound reverse tunnel agent (`openvpn-sync connector`).
type EdgeConnector struct {
	ID           string     `json:"ID"`
	Name         string     `json:"Name"`
	GatewayID    string     `json:"GatewayID"`
	TokenPrefix  string     `json:"TokenPrefix"`
	TokenHash    string     `json:"-"`
	Enabled      bool       `json:"Enabled"`
	Description  string     `json:"Description,omitempty"`
	LastRemoteIP string     `json:"LastRemoteIP,omitempty"`
	LastVersion  string     `json:"LastVersion,omitempty"`
	LastSeenAt   *time.Time `json:"LastSeenAt,omitempty"`
	CreatedAt    time.Time  `json:"CreatedAt"`
	UpdatedAt    time.Time  `json:"UpdatedAt"`

	// Live hub telemetry populated on read (never persisted).
	Online        bool  `json:"Online"`
	RTTMs         int64 `json:"RTTMs"`
	ActiveStreams int   `json:"ActiveStreams"`
}

// NormalizeAndValidate validates connector registration fields.
func (c *EdgeConnector) NormalizeAndValidate() error {
	c.ID = strings.ToLower(strings.TrimSpace(c.ID))
	c.Name = strings.TrimSpace(c.Name)
	c.GatewayID = strings.ToLower(strings.TrimSpace(c.GatewayID))
	c.Description = strings.TrimSpace(c.Description)
	if c.GatewayID == "" {
		c.GatewayID = "default"
	}
	if c.ID != "" && !edgeSlugPattern.MatchString(c.ID) {
		return sharederr.ErrValidation.WithMessage("连接器 ID 仅支持小写字母、数字、横线与下划线")
	}
	if c.Name == "" || len(c.Name) > 80 {
		return sharederr.ErrValidation.WithMessage("连接器名称不能为空且不超过 80 字符")
	}
	if len(c.Description) > 256 {
		c.Description = c.Description[:256]
	}
	return nil
}

// IssuedEdgeConnector returns a newly created or rotated connector alongside its one-time raw token.
type IssuedEdgeConnector struct {
	Connector EdgeConnector `json:"Connector"`
	Token     string        `json:"Token"`
}

// TunnelService publishes one internal L7 (HTTP/HTTPS) or L4 (TCP/UDP) service through an EdgeConnector.
type TunnelService struct {
	ID                 string     `json:"ID"`
	Name               string     `json:"Name"`
	ConnectorID        string     `json:"ConnectorID"`
	Protocol           string     `json:"Protocol"`    // "http", "https", "tcp", "udp"
	LocalTarget        string     `json:"LocalTarget"` // e.g. "10.60.1.20:3000" or "127.0.0.1:8080"
	AccessMode         string     `json:"AccessMode"`  // "zero_trust" or "public"
	ResourceID         string     `json:"ResourceID,omitempty"`
	PublicHost         string     `json:"PublicHost,omitempty"`
	ListenPort         uint16     `json:"ListenPort,omitempty"`
	AllowedSourceCIDRs []string   `json:"AllowedSourceCIDRs,omitempty"`
	RateLimitRPS       int        `json:"RateLimitRPS,omitempty"`
	RateLimitBurst     int        `json:"RateLimitBurst,omitempty"`
	MaxConnections     int        `json:"MaxConnections,omitempty"`
	ExpiresAt          *time.Time `json:"ExpiresAt,omitempty"`
	ExitProfileID      string     `json:"ExitProfileID,omitempty"`
	Enabled            bool       `json:"Enabled"`
	Description        string     `json:"Description,omitempty"`
	CreatedAt          time.Time  `json:"CreatedAt"`
	UpdatedAt          time.Time  `json:"UpdatedAt"`
}

// IsL7 reports whether this service uses HTTP or HTTPS reverse proxying.
func (s TunnelService) IsL7() bool {
	return s.Protocol == TunnelProtoHTTP || s.Protocol == TunnelProtoHTTPS
}

// NormalizeAndValidate validates TunnelService fields and enforces access-mode safety invariants.
func (s *TunnelService) NormalizeAndValidate(policy EdgeTunnelPolicy) error {
	s.ID = strings.ToLower(strings.TrimSpace(s.ID))
	s.Name = strings.TrimSpace(s.Name)
	s.ConnectorID = strings.ToLower(strings.TrimSpace(s.ConnectorID))
	s.Protocol = strings.ToLower(strings.TrimSpace(s.Protocol))
	s.LocalTarget = strings.TrimSpace(s.LocalTarget)
	s.AccessMode = strings.ToLower(strings.TrimSpace(s.AccessMode))
	s.ResourceID = strings.TrimSpace(s.ResourceID)
	s.PublicHost = NormalizeSNIHost(s.PublicHost)
	s.ExitProfileID = strings.TrimSpace(s.ExitProfileID)
	s.Description = strings.TrimSpace(s.Description)

	if s.ID != "" && !edgeSlugPattern.MatchString(s.ID) {
		return sharederr.ErrValidation.WithMessage("穿透服务 ID 仅支持小写字母、数字、横线与下划线")
	}
	if s.Name == "" || len(s.Name) > 80 {
		return sharederr.ErrValidation.WithMessage("穿透服务名称不能为空且不超过 80 字符")
	}
	if s.ConnectorID == "" || !edgeSlugPattern.MatchString(s.ConnectorID) {
		return sharederr.ErrValidation.WithMessage("必须指定有效的所属连接器")
	}
	switch s.Protocol {
	case TunnelProtoHTTP, TunnelProtoHTTPS, TunnelProtoTCP, TunnelProtoUDP:
	default:
		return sharederr.ErrValidation.WithMessage("穿透协议仅支持 http、https、tcp 或 udp")
	}
	if err := ValidateSafeHostPort(s.LocalTarget, true); err != nil {
		return sharederr.ErrValidation.WithMessage("连接器内网目标无效: " + err.Error())
	}
	if s.AccessMode == "" {
		s.AccessMode = TunnelAccessZeroTrust
	}
	switch s.AccessMode {
	case TunnelAccessZeroTrust:
		if s.ResourceID == "" {
			return sharederr.ErrValidation.WithMessage("零信任穿透服务必须绑定一个受管资源以继承权限策略")
		}
	case TunnelAccessPublic:
		if !policy.AllowPublicTunnels {
			return sharederr.ErrValidation.WithMessage("平台全局公开穿透开关已关闭，请先开启或改用零信任鉴权模式")
		}
		if s.RateLimitRPS < 0 || s.RateLimitRPS > 10000 {
			return sharederr.ErrValidation.WithMessage("公开服务限流 RPS 须在 0–10000 之间")
		}
		if s.RateLimitBurst < 0 || s.RateLimitBurst > 20000 {
			return sharederr.ErrValidation.WithMessage("公开服务突发上限须在 0–20000 之间")
		}
		if s.RateLimitRPS > 0 && s.RateLimitBurst == 0 {
			s.RateLimitBurst = s.RateLimitRPS * 2
		}
	default:
		return sharederr.ErrValidation.WithMessage("访问模式仅支持 zero_trust 或 public")
	}
	if s.PublicHost != "" {
		if !s.IsL7() {
			return sharederr.ErrValidation.WithMessage("仅 L7 HTTP/HTTPS 服务可绑定独立公网域名")
		}
		if err := ValidateSNIHost(s.PublicHost); err != nil {
			return err
		}
	}
	if s.ListenPort != 0 {
		if s.IsL7() {
			return sharederr.ErrValidation.WithMessage("L7 HTTP/HTTPS 服务复用 443 入口，无需配置独立监听端口")
		}
		_ = policy.NormalizeAndValidate()
		if s.ListenPort < policy.PortRangeStart || s.ListenPort > policy.PortRangeEnd {
			return sharederr.ErrValidation.WithMessage(fmt.Sprintf("受控监听端口须在允许范围 %d–%d 内", policy.PortRangeStart, policy.PortRangeEnd))
		}
	}
	if s.MaxConnections < 0 || s.MaxConnections > 65535 {
		return sharederr.ErrValidation.WithMessage("最大并发连接数须在 0–65535 之间")
	}
	cleaned := make([]string, 0, len(s.AllowedSourceCIDRs))
	for _, raw := range s.AllowedSourceCIDRs {
		raw = strings.TrimSpace(raw)
		if raw == "" {
			continue
		}
		p, err := netip.ParsePrefix(raw)
		if err != nil {
			addr, addrErr := netip.ParseAddr(raw)
			if addrErr != nil {
				return sharederr.ErrValidation.WithMessage(fmt.Sprintf("来源白名单 CIDR %q 无效", raw))
			}
			p = netip.PrefixFrom(addr.Unmap(), addr.Unmap().BitLen())
		}
		cleaned = append(cleaned, p.Masked().String())
	}
	s.AllowedSourceCIDRs = cleaned
	if len(s.Description) > 256 {
		s.Description = s.Description[:256]
	}
	return nil
}

// PersonalTunnelService is the sanitized self-service view returned by GET /api/me/tunnels (omits LocalTarget).
type PersonalTunnelService struct {
	ID              string `json:"ID"`
	Name            string `json:"Name"`
	Protocol        string `json:"Protocol"`
	ResourceID      string `json:"ResourceID,omitempty"`
	ResourceName    string `json:"ResourceName,omitempty"`
	PublicHost      string `json:"PublicHost,omitempty"`
	LaunchURL       string `json:"LaunchURL,omitempty"`
	ForwardCommand  string `json:"ForwardCommand,omitempty"`
	ConnectorOnline bool   `json:"ConnectorOnline"`
	StepUpRequired  bool   `json:"StepUpRequired"`
	StepUpActive    bool   `json:"StepUpActive"`
	Description     string `json:"Description,omitempty"`
}

// EdgeAccessLog records one aggregated L7/L4 tunnel or managed proxy access decision.
type EdgeAccessLog struct {
	ID        int64     `json:"ID"`
	GatewayID string    `json:"GatewayID"`
	CreatedAt time.Time `json:"CreatedAt"`
	Kind      string    `json:"Kind"`
	Actor     string    `json:"Actor"`
	SourceIP  string    `json:"SourceIP"`
	Protocol  string    `json:"Protocol"`
	Target    string    `json:"Target"`
	Action    string    `json:"Action"` // "allow" or "deny"
	Reason    string    `json:"Reason,omitempty"`
	BytesIn   int64     `json:"BytesIn"`
	BytesOut  int64     `json:"BytesOut"`
}

// EdgeAccessLogFilter filters edge_access_logs queries.
type EdgeAccessLogFilter struct {
	Kind   string
	Action string
	Actor  string
	Limit  int
}
