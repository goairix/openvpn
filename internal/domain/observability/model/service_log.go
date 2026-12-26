package model

import (
	"fmt"
	"strings"
	"time"

	sharederr "github.com/goairix/openvpn/internal/domain/shared/errors"
)

// ServiceLogMeta describes one allowlisted platform daemon whose runtime logs can be inspected.
type ServiceLogMeta struct {
	ID          string `json:"ID"`
	Name        string `json:"Name"`
	Unit        string `json:"Unit"`
	Description string `json:"Description"`
}

// ServiceLogQuery specifies bounded, validated filters for reading service logs.
type ServiceLogQuery struct {
	Service string
	Lines   int
	Since   string // "", "15m", "1h", "6h", "24h", "7d"
	Level   string // "all", "warn", "error"
	Query   string // in-memory case-insensitive substring filter
}

// ServiceLogEntry is one sanitized, parsed log line returned to super administrators.
type ServiceLogEntry struct {
	Timestamp string `json:"Timestamp,omitempty"`
	Level     string `json:"Level"` // "error" | "warn" | "info"
	Message   string `json:"Message"`
	Raw       string `json:"Raw"`
}

// ServiceLogsResult is the structured payload returned by GET /api/service-logs.
type ServiceLogsResult struct {
	Service    string            `json:"Service"`
	Unit       string            `json:"Unit"`
	Source     string            `json:"Source"` // "journald" | "file" | "memory" | "unavailable"
	Available  bool              `json:"Available"`
	Note       string            `json:"Note,omitempty"`
	ObservedAt time.Time         `json:"ObservedAt"`
	TotalLines int               `json:"TotalLines"`
	Entries    []ServiceLogEntry `json:"Entries"`
	Services   []ServiceLogMeta  `json:"Services"`
}

// AllowedLogServices returns the fixed allowlist of inspectable platform services.
func AllowedLogServices() []ServiceLogMeta {
	return []ServiceLogMeta{
		{
			ID:          "openvpn-admin",
			Name:        "管理后台 (openvpn-admin)",
			Unit:        "openvpn-admin.service",
			Description: "控制面 HTTP/HTTPS API、门户、认证、目录同步与 ZTNA 代理日志",
		},
		{
			ID:          "openvpn-gateway",
			Name:        "网关数据面 (openvpn-gateway)",
			Unit:        "openvpn-gateway.service",
			Description: "nftables 防火墙策略发布、WireGuard、私有 DNS 与 WSS 隧道日志",
		},
		{
			ID:          "openvpn-managed",
			Name:        "OpenVPN 实例 (openvpn-managed)",
			Unit:        "openvpn-managed.service",
			Description: "OpenVPN 守护进程握手、客户端连接、证书与路由日志",
		},
		{
			ID:          "strongswan",
			Name:        "原生 IPsec (strongswan)",
			Unit:        "strongswan.service",
			Description: "strongSwan charon IKEv2 协商与 XFRM 隧道日志",
		},
	}
}

// FindAllowedLogService looks up a service by its fixed allowlisted ID.
func FindAllowedLogService(id string) (ServiceLogMeta, bool) {
	norm := strings.ToLower(strings.TrimSpace(id))
	for _, svc := range AllowedLogServices() {
		if svc.ID == norm {
			return svc, true
		}
	}
	return ServiceLogMeta{}, false
}

// NormalizeServiceLogQuery validates and bounds query parameters against fixed allowlists.
func NormalizeServiceLogQuery(q ServiceLogQuery) (ServiceLogQuery, ServiceLogMeta, error) {
	if strings.TrimSpace(q.Service) == "" {
		q.Service = "openvpn-admin"
	}
	meta, ok := FindAllowedLogService(q.Service)
	if !ok {
		return ServiceLogQuery{}, ServiceLogMeta{}, sharederr.ErrValidation.WithMessage(
			fmt.Sprintf("不支持的服务日志标识：%s", strings.TrimSpace(q.Service)),
		)
	}
	q.Service = meta.ID

	if q.Lines <= 0 {
		q.Lines = 200
	}
	if q.Lines < 10 {
		q.Lines = 10
	}
	if q.Lines > 1000 {
		q.Lines = 1000
	}

	q.Since = strings.ToLower(strings.TrimSpace(q.Since))
	switch q.Since {
	case "", "all":
		q.Since = ""
	case "15m", "1h", "6h", "24h", "7d":
	default:
		return ServiceLogQuery{}, ServiceLogMeta{}, sharederr.ErrValidation.WithMessage("无效的时间范围参数")
	}

	q.Level = strings.ToLower(strings.TrimSpace(q.Level))
	switch q.Level {
	case "", "all":
		q.Level = "all"
	case "warn", "error":
	default:
		return ServiceLogQuery{}, ServiceLogMeta{}, sharederr.ErrValidation.WithMessage("无效的日志级别筛选参数")
	}

	q.Query = strings.TrimSpace(q.Query)
	if len(q.Query) > 128 {
		q.Query = q.Query[:128]
	}
	return q, meta, nil
}
