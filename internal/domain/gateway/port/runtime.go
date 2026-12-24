package port

import (
	"context"
	"net/netip"
	"time"

	gwmodel "github.com/goairix/openvpn/internal/domain/gateway/model"
	"github.com/goairix/openvpn/internal/domain/shared/valueobject"
)

// RuntimeQueryPort queries live gateway sessions, WireGuard peers, diagnostics, and disconnects sessions.
type RuntimeQueryPort interface {
	HasSessions() bool
	Sessions(ctx context.Context) ([]gwmodel.OpenVPNSession, error)
	HasDisconnect() bool
	Disconnect(ctx context.Context, target gwmodel.SessionTarget) error
	HasWireGuardPeers() bool
	WireGuardPeers(ctx context.Context) ([]gwmodel.WireGuardPeer, error)
	HasDiagnostics() bool
	Diagnostics(ctx context.Context) (gwmodel.GatewayDiagnostics, error)
}

// DeviceOwnerSnapshot provides the sanitized device, user, and site metadata needed to enrich runtime views.
type DeviceOwnerSnapshot struct {
	Users        map[string]UserSummary
	Sites        map[string]SiteSummary
	Devices      []DeviceSummary
	MappingPorts valueobject.UDPPortRange
}

// UserSummary holds minimal user identity fields for runtime session/peer rows.
type UserSummary struct {
	ID          string
	Username    string
	DisplayName string
}

// SiteSummary holds site fields for runtime status rows.
type SiteSummary struct {
	ID            string
	Name          string
	DeploymentID  string
	Protocol      valueobject.VPNProtocol
	AccessMode    valueobject.SiteAccessMode
	Prefixes      []netip.Prefix
	Mappings      []valueobject.PrefixMapping
	MappingPort   uint16
	TunnelAddress netip.Addr
	HAGroupID     string
	HAPriority    int
	Enabled       bool
	Deleted       bool
}

// DeviceSummary holds device fields for runtime status enrichment and stale-device reconciliation.
type DeviceSummary struct {
	ID             string
	Name           string
	Protocol       valueobject.VPNProtocol
	UserID         string
	SiteID         string
	TunnelIP       netip.Addr
	Enabled        bool
	AccountProfile bool
	Pending        bool
	DeliveryUntil  time.Time
	Revoked        bool
	CreatedAt      time.Time
}

// RuntimeReadRepository reads device/site/user metadata and appends disconnect audit entries.
type RuntimeReadRepository interface {
	ReadDeviceOwnerSnapshot(ctx context.Context) (DeviceOwnerSnapshot, error)
	RecordAudit(ctx context.Context, actor, action string) error
}
