package model

import (
	"time"

	"github.com/goairix/openvpn/internal/domain/shared/valueobject"
)

// SessionHistoryRecord records one observed user VPN session lifecycle and traffic summary.
type SessionHistoryRecord struct {
	ID              int64
	SessionKey      string
	Protocol        valueobject.VPNProtocol
	DeviceID        string
	UserID          string
	Username        string
	DeviceName      string
	TunnelIP        string
	RemoteAddr      string
	ConnectedAt     time.Time
	LastSeenAt      time.Time
	DisconnectedAt  *time.Time `json:",omitempty"`
	DurationSeconds int64
	BytesRx         uint64
	BytesTx         uint64
}

// SessionHistoryFilter selects historical VPN sessions by protocol, user, UTC window, and page window.
type SessionHistoryFilter struct {
	Protocol string
	UserID   string
	From     time.Time
	To       time.Time
	Limit    int
	Offset   int
}

// MetricsSnapshot holds the cached Prometheus gauge and counter values refreshed by the background sampler.
type MetricsSnapshot struct {
	OpenVPNActiveSessions      int
	WireGuardActivePeers       int
	UsersEnabled               int
	UsersDisabled              int
	DevicesOpenVPNActive       int
	DevicesOpenVPNRevoked      int
	DevicesWireGuardActive     int
	DevicesWireGuardRevoked    int
	PolicyDesiredVersion       uint64
	PolicyActiveVersion        uint64
	PolicyApplied              int
	IsolatedDevices            int
	GatewayHealthy             int
	ServerCertExpirySeconds    float64
	HasServerCertExpiry        bool
	DirectoryLastSyncSuccess   int
	DirectoryLastSyncTimestamp float64
	PublishAppliedTotal        uint64
	PublishFailedTotal         uint64
	PublishDurationSum         float64
	PublishDurationCount       uint64
}
