package model

import (
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strings"
	"time"

	sharederr "github.com/goairix/openvpn/internal/domain/shared/errors"
)

const (
	// DefaultDNSProxyPort is the standard UDP/TCP DNS listen port on gateway tunnel interfaces.
	DefaultDNSProxyPort uint16 = 53
	// DefaultDNSLogRetentionDays is the default number of days DNS query logs are kept.
	DefaultDNSLogRetentionDays = 14
	// MaxDNSLogRetentionDays caps DNS query log retention to one year.
	MaxDNSLogRetentionDays = 365
)

// DNSProxyConfig configures the gateway-embedded permission-aware private DNS proxy.
type DNSProxyConfig struct {
	Enabled              bool     `json:"Enabled"`
	ListenPort           uint16   `json:"ListenPort"`
	Upstreams            []string `json:"Upstreams"`
	PrivateDomains       []string `json:"PrivateDomains"`
	EnforceAuthorization bool     `json:"EnforceAuthorization"`
	RetentionDays        int      `json:"RetentionDays"`
}

// NormalizeAndValidate canonicalizes DNSProxyConfig fields and rejects malformed upstreams or domains.
func (c *DNSProxyConfig) NormalizeAndValidate() error {
	if c.ListenPort == 0 {
		c.ListenPort = DefaultDNSProxyPort
	}
	if c.RetentionDays == 0 {
		c.RetentionDays = DefaultDNSLogRetentionDays
	}
	if c.RetentionDays < 1 || c.RetentionDays > MaxDNSLogRetentionDays {
		return sharederr.ErrValidation.WithMessage("DNS 日志保留天数必须在 1 到 365 之间")
	}
	seenUpstreams := map[string]bool{}
	upstreams := make([]string, 0, len(c.Upstreams))
	for _, raw := range c.Upstreams {
		s := strings.TrimSpace(raw)
		if s == "" {
			continue
		}
		if ip, err := netip.ParseAddr(s); err == nil {
			s = net.JoinHostPort(ip.String(), "53")
		} else {
			host, portStr, err := net.SplitHostPort(s)
			if err != nil {
				return sharederr.ErrValidation.WithMessage(fmt.Sprintf("无效的上游 DNS 地址 %q（需为 IP 或 IP:端口）", raw))
			}
			ip, err := netip.ParseAddr(host)
			if err != nil {
				return sharederr.ErrValidation.WithMessage(fmt.Sprintf("上游 DNS 主机必须是 IP 地址: %q", raw))
			}
			p, err := net.LookupPort("udp", portStr)
			if err != nil || p < 1 || p > 65535 {
				return sharederr.ErrValidation.WithMessage(fmt.Sprintf("无效的上游 DNS 端口: %q", raw))
			}
			s = net.JoinHostPort(ip.String(), fmt.Sprintf("%d", p))
		}
		if !seenUpstreams[s] {
			seenUpstreams[s] = true
			upstreams = append(upstreams, s)
		}
	}
	if len(upstreams) > 4 {
		return sharederr.ErrValidation.WithMessage("上游 DNS 服务器最多配置 4 个")
	}
	c.Upstreams = upstreams

	seenDomains := map[string]bool{}
	domains := make([]string, 0, len(c.PrivateDomains))
	for _, raw := range c.PrivateDomains {
		d := strings.ToLower(strings.TrimSpace(raw))
		d = strings.TrimSuffix(d, ".")
		d = strings.TrimPrefix(d, "*.")
		d = strings.TrimPrefix(d, ".")
		if d == "" {
			continue
		}
		if len(d) > 253 || strings.ContainsAny(d, " \t\r\n/\\:@") {
			return sharederr.ErrValidation.WithMessage(fmt.Sprintf("无效的私有域名后缀 %q", raw))
		}
		if !seenDomains[d] {
			seenDomains[d] = true
			domains = append(domains, d)
		}
	}
	slices.Sort(domains)
	c.PrivateDomains = domains
	if c.Enabled && len(c.Upstreams) == 0 {
		return sharederr.ErrValidation.WithMessage("启用网关内置 DNS 代理前请至少配置 1 个上游 DNS 服务器")
	}
	return nil
}

// GatewayDNSEvent is one incremental minute-bucketed DNS query event polled from the gateway.
type GatewayDNSEvent struct {
	Seq         uint64    `json:"Seq"`
	BucketStart time.Time `json:"BucketStart"`
	SrcIP       string    `json:"SrcIP"`
	QName       string    `json:"QName"`
	QType       string    `json:"QType"`
	Action      string    `json:"Action"`
	Answer      string    `json:"Answer,omitempty"`
	Hits        uint32    `json:"Hits"`
	FirstSeen   time.Time `json:"FirstSeen"`
	LastSeen    time.Time `json:"LastSeen"`
}

// DNSQueryLogRecord is one persisted, identity-enriched DNS query audit row.
type DNSQueryLogRecord struct {
	ID          int64     `json:"ID"`
	GatewayID   string    `json:"GatewayID"`
	BucketStart time.Time `json:"BucketStart"`
	SrcTunnelIP string    `json:"SrcTunnelIP"`
	QName       string    `json:"QName"`
	QType       string    `json:"QType"`
	Action      string    `json:"Action"`
	Answer      string    `json:"Answer,omitempty"`
	DeviceID    string    `json:"DeviceID,omitempty"`
	UserID      string    `json:"UserID,omitempty"`
	Username    string    `json:"Username,omitempty"`
	DeviceName  string    `json:"DeviceName,omitempty"`
	Hits        uint32    `json:"Hits"`
	FirstSeen   time.Time `json:"FirstSeen"`
	LastSeen    time.Time `json:"LastSeen"`
}

// DNSQueryLogFilter specifies query parameters for paginated DNS audit log listing.
type DNSQueryLogFilter struct {
	Action   string
	QName    string
	UserID   string
	From     time.Time
	To       time.Time
	Page     int
	PageSize int
}

// DNSQueryLogPage is a paginated response of DNSQueryLogRecord rows.
type DNSQueryLogPage struct {
	Items    []DNSQueryLogRecord `json:"Items"`
	Total    int                 `json:"Total"`
	Page     int                 `json:"Page"`
	PageSize int                 `json:"PageSize"`
}
