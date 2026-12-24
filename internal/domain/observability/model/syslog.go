package model

import (
	"crypto/x509"
	"fmt"
	"slices"
	"strings"
	"time"

	sharederr "github.com/goairix/openvpn/internal/domain/shared/errors"
)

const (
	SyslogCategoryAudit   = "audit"
	SyslogCategoryFlow    = "flow"
	SyslogCategoryAnomaly = "anomaly"
	SyslogCategoryAlert   = "alert"

	// RFC 5424 severities.
	SyslogSeverityError   = 3
	SyslogSeverityWarning = 4
	SyslogSeverityNotice  = 5
	SyslogSeverityInfo    = 6
)

// SyslogConfig configures RFC 5424 real-time SIEM forwarding over TLS, TCP, or UDP.
type SyslogConfig struct {
	Enabled            bool     `json:"Enabled"`
	Protocol           string   `json:"Protocol"` // "tls", "tcp", "udp"
	Host               string   `json:"Host"`
	Port               uint16   `json:"Port"`
	Facility           int      `json:"Facility"` // 0..23, default 16 (local0)
	AppName            string   `json:"AppName"`
	TLSServerName      string   `json:"TLSServerName,omitempty"`
	CACertPEM          string   `json:"CACertPEM,omitempty"`
	InsecureSkipVerify bool     `json:"InsecureSkipVerify,omitempty"`
	Categories         []string `json:"Categories"`
}

// NormalizeAndValidate applies safe defaults and validates protocol, endpoint, facility, CA PEM, and categories.
func (c *SyslogConfig) NormalizeAndValidate() error {
	c.Protocol = strings.ToLower(strings.TrimSpace(c.Protocol))
	if c.Protocol == "" {
		c.Protocol = "tls"
	}
	if c.Protocol != "tls" && c.Protocol != "tcp" && c.Protocol != "udp" {
		return sharederr.ErrValidation.WithMessage("Syslog 协议仅支持 tls、tcp 或 udp")
	}
	c.Host = strings.TrimSpace(c.Host)
	if strings.ContainsAny(c.Host, " \t\r\n/:") && !strings.HasPrefix(c.Host, "[") {
		// Allow raw IPv6 literals while rejecting scheme/path/whitespace.
		if strings.ContainsAny(c.Host, " \t\r\n/") {
			return sharederr.ErrValidation.WithMessage("Syslog 主机地址格式无效")
		}
	}
	if c.Port == 0 {
		if c.Protocol == "tls" {
			c.Port = 6514
		} else {
			c.Port = 514
		}
	}
	if c.Facility < 0 || c.Facility > 23 {
		return sharederr.ErrValidation.WithMessage("Syslog Facility 须在 0–23 之间（默认 16=local0）")
	}
	c.AppName = strings.TrimSpace(c.AppName)
	if c.AppName == "" {
		c.AppName = "openvpn-admin"
	}
	if len(c.AppName) > 48 || strings.ContainsAny(c.AppName, " \t\r\n") {
		return sharederr.ErrValidation.WithMessage("Syslog AppName 长度须为 1–48 且不能包含空白字符")
	}
	c.TLSServerName = strings.TrimSpace(c.TLSServerName)
	c.CACertPEM = strings.TrimSpace(c.CACertPEM)
	if c.CACertPEM != "" {
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM([]byte(c.CACertPEM)) {
			return sharederr.ErrValidation.WithMessage("Syslog 自定义 CA 证书 PEM 解析失败")
		}
	}
	validCats := []string{SyslogCategoryAudit, SyslogCategoryFlow, SyslogCategoryAnomaly, SyslogCategoryAlert}
	cats := make([]string, 0, len(c.Categories))
	for _, raw := range c.Categories {
		cat := strings.ToLower(strings.TrimSpace(raw))
		if cat == "" {
			continue
		}
		if !slices.Contains(validCats, cat) {
			return sharederr.ErrValidation.WithMessage(fmt.Sprintf("不支持的 Syslog 事件类别 %q", raw))
		}
		if !slices.Contains(cats, cat) {
			cats = append(cats, cat)
		}
	}
	c.Categories = cats
	if c.Enabled {
		if c.Host == "" {
			return sharederr.ErrValidation.WithMessage("启用 Syslog 时必须填写目标主机地址")
		}
		if len(c.Categories) == 0 {
			return sharederr.ErrValidation.WithMessage("启用 Syslog 时至少需要勾选一个外发事件类别")
		}
	}
	return nil
}

// Accepts reports whether category is subscribed when Syslog is enabled.
func (c SyslogConfig) Accepts(category string) bool {
	return c.Enabled && slices.Contains(c.Categories, category)
}

// SyslogEvent describes one structured RFC 5424 event to emit.
type SyslogEvent struct {
	Category string
	Severity int
	MsgID    string
	Message  string
	Fields   map[string]string
	At       time.Time
}

// SyslogStats reports live asynchronous delivery metrics.
type SyslogStats struct {
	Queued    int    `json:"Queued"`
	Sent      uint64 `json:"Sent"`
	Dropped   uint64 `json:"Dropped"`
	Errors    uint64 `json:"Errors"`
	LastError string `json:"LastError,omitempty"`
}

// SyslogStatusResponse bundles persisted Syslog settings with live dispatcher counters.
type SyslogStatusResponse struct {
	Config SyslogConfig `json:"Config"`
	Stats  SyslogStats  `json:"Stats"`
}
