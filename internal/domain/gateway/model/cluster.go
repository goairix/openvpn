package model

import (
	"fmt"
	"net/url"
	"regexp"
	"strings"
	"time"

	sharederr "github.com/goairix/openvpn/internal/domain/shared/errors"
)

const (
	DefaultGatewayGroupID = "default"
	DefaultGatewayID      = "default"

	GatewayModeActiveStandby = "active_standby"
	GatewayModeActiveActive  = "active_active"

	GatewayTransportUnixSocket = "unix_socket"
	GatewayTransportMTLS       = "mtls"

	GatewayRolePrimary = "primary"
	GatewayRoleStandby = "standby"

	GatewayStatusOnline   = "online"
	GatewayStatusDegraded = "degraded"
	GatewayStatusOffline  = "offline"
	GatewayStatusUnknown  = "unknown"
)

var slugPattern = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,63}$`)

// GatewayGroup organizes one or more gateways in a region or active-standby pair.
type GatewayGroup struct {
	ID          string
	Name        string
	Region      string
	Mode        string
	Description string
	CreatedAt   time.Time
	UpdatedAt   time.Time
}

// NormalizeAndValidate validates GatewayGroup fields.
func (g *GatewayGroup) NormalizeAndValidate() error {
	g.ID = strings.ToLower(strings.TrimSpace(g.ID))
	g.Name = strings.TrimSpace(g.Name)
	g.Region = strings.TrimSpace(g.Region)
	g.Mode = strings.ToLower(strings.TrimSpace(g.Mode))
	g.Description = strings.TrimSpace(g.Description)
	if g.ID != "" && !slugPattern.MatchString(g.ID) {
		return sharederr.ErrValidation.WithMessage("网关组 ID 仅支持小写字母、数字、横线与下划线（最长 64 字符）")
	}
	if g.Name == "" || len(g.Name) > 80 {
		return sharederr.ErrValidation.WithMessage("网关组名称不能为空且不超过 80 字符")
	}
	if g.Mode == "" {
		g.Mode = GatewayModeActiveStandby
	}
	if g.Mode != GatewayModeActiveStandby && g.Mode != GatewayModeActiveActive {
		return sharederr.ErrValidation.WithMessage("网关组模式须为 active_standby 或 active_active")
	}
	if len(g.Description) > 256 {
		g.Description = g.Description[:256]
	}
	return nil
}

// GatewayNode represents one local Unix Socket or remote mTLS VPN gateway managed by the control plane.
type GatewayNode struct {
	ID              string
	GroupID         string
	Name            string
	Transport       string
	Endpoint        string
	PublicHost      string
	Role            string
	Priority        int
	Enabled         bool
	CertFingerprint string
	CertExpiresAt   *time.Time `json:",omitempty"`
	Status          string
	LastSeenAt      *time.Time `json:",omitempty"`
	LastError       string
	CreatedAt       time.Time
	UpdatedAt       time.Time
}

// NormalizeAndValidate validates GatewayNode fields.
func (n *GatewayNode) NormalizeAndValidate() error {
	n.ID = strings.ToLower(strings.TrimSpace(n.ID))
	n.GroupID = strings.ToLower(strings.TrimSpace(n.GroupID))
	if n.GroupID == "" {
		n.GroupID = DefaultGatewayGroupID
	}
	n.Name = strings.TrimSpace(n.Name)
	n.Transport = strings.ToLower(strings.TrimSpace(n.Transport))
	n.Endpoint = strings.TrimSpace(n.Endpoint)
	n.PublicHost = strings.TrimSpace(n.PublicHost)
	n.Role = strings.ToLower(strings.TrimSpace(n.Role))
	if n.ID != "" && !slugPattern.MatchString(n.ID) {
		return sharederr.ErrValidation.WithMessage("网关 ID 仅支持小写字母、数字、横线与下划线")
	}
	if n.Name == "" || len(n.Name) > 80 {
		return sharederr.ErrValidation.WithMessage("网关名称不能为空且不超过 80 字符")
	}
	if n.Transport == "" {
		if n.ID == DefaultGatewayID {
			n.Transport = GatewayTransportUnixSocket
		} else {
			n.Transport = GatewayTransportMTLS
		}
	}
	switch n.Transport {
	case GatewayTransportUnixSocket:
		if n.Endpoint == "" {
			return sharederr.ErrValidation.WithMessage("本机网关 Socket 路径不能为空")
		}
	case GatewayTransportMTLS:
		u, err := url.Parse(n.Endpoint)
		if err != nil || u.Scheme != "https" || u.Host == "" {
			return sharederr.ErrValidation.WithMessage(fmt.Sprintf("远程 mTLS 网关地址无效 %q（须为 https://host:port）", n.Endpoint))
		}
	default:
		return sharederr.ErrValidation.WithMessage("传输方式仅支持 unix_socket 或 mtls")
	}
	if n.Role == "" {
		n.Role = GatewayRolePrimary
	}
	if n.Role != GatewayRolePrimary && n.Role != GatewayRoleStandby {
		return sharederr.ErrValidation.WithMessage("网关角色须为 primary 或 standby")
	}
	if n.Priority <= 0 {
		n.Priority = 100
	}
	if n.Priority > 1000 {
		n.Priority = 1000
	}
	if n.Status == "" {
		n.Status = GatewayStatusUnknown
	}
	return nil
}

// GatewayPublishState tracks per-gateway monotonic policy publication receipts.
type GatewayPublishState struct {
	GatewayID      string
	DesiredVersion uint64
	AppliedVersion uint64
	AppliedDigest  string
	State          string
	IsolatedCount  int
	LastError      string
	UpdatedAt      time.Time
}

// ManagementPKIRecord stores the encrypted management-plane mTLS CA and client credentials.
type ManagementPKIRecord struct {
	CACertPEM          string
	EncryptedCAKey     string
	ClientCertPEM      string
	EncryptedClientKey string
}

// GatewayBundle is the one-time mTLS enrollment certificate package returned when issuing a remote gateway cert.
type GatewayBundle struct {
	GatewayID       string
	CACertPEM       string
	ServerCertPEM   string
	ServerKeyPEM    string
	CertFingerprint string
	CertExpiresAt   time.Time
	AllowedClientCN string
}

// GatewayProbeResult reports the outcome of a live connectivity check against one gateway node.
type GatewayProbeResult struct {
	GatewayID string
	Reachable bool
	LatencyMs int64
	Version   uint64
	Digest    string
	Isolated  int
	Error     string `json:",omitempty"`
}

// ClusterOverview aggregates gateway groups, nodes, publish receipts, and management PKI readiness.
type ClusterOverview struct {
	Groups               []GatewayGroup
	Gateways             []GatewayNode
	PublishStates        []GatewayPublishState
	EncryptionConfigured bool
	HasManagementCA      bool
}
