package model

import (
	"fmt"
	"net/netip"
	"strings"
	"time"

	"github.com/goairix/openvpn/internal/domain/shared/valueobject"
)

// OpenVPNSession is a live OpenVPN client session reported by the gateway management socket.
type OpenVPNSession struct {
	CommonName    string
	ClientID      string
	TunnelIP      string
	RemoteAddress string
	ConnectedAt   time.Time
	BytesReceived uint64
	BytesSent     uint64
}

// SessionTarget uniquely identifies an OpenVPN session to disconnect.
type SessionTarget struct {
	ClientID      string
	CommonName    string
	RemoteAddress string
	ConnectedAt   time.Time
}

// Validate checks that all identifying fields of SessionTarget are present and well-formed.
func (t SessionTarget) Validate() error {
	if strings.TrimSpace(t.ClientID) == "" || strings.TrimSpace(t.CommonName) == "" ||
		strings.TrimSpace(t.RemoteAddress) == "" || t.ConnectedAt.IsZero() {
		return fmt.Errorf("会话标识信息不完整")
	}
	for _, r := range t.ClientID {
		if r < '0' || r > '9' {
			return fmt.Errorf("无效的会话客户端编号")
		}
	}
	return nil
}

// OpenVPNSessionRow enriches an OpenVPN session with user/site ownership metadata.
type OpenVPNSessionRow struct {
	OpenVPNSession
	UserID      string
	Username    string
	DisplayName string
	DeviceName  string
	SiteID      string
}

// OpenVPNSessionsStatus is the JSON view returned by GET /api/sessions.
type OpenVPNSessionsStatus struct {
	Available   bool                `json:"Available"`
	ObservedAt  time.Time           `json:"ObservedAt"`
	Sessions    []OpenVPNSessionRow `json:"Sessions,omitempty"`
	OnlineUsers int                 `json:"OnlineUsers,omitempty"`
}

// WireGuardPeer is a WireGuard peer runtime observation from the gateway.
type WireGuardPeer struct {
	DeviceID      string
	Endpoint      string `json:",omitempty"`
	LastHandshake time.Time
	ReceiveBytes  uint64
	TransmitBytes uint64
}

// WireGuardPeerRow enriches a WireGuard peer observation with user/site metadata.
type WireGuardPeerRow struct {
	WireGuardPeer
	Name       string
	Username   string
	SiteID     string
	TunnelIP   string
	DeviceName string
}

// WireGuardPeersStatus is the JSON view returned by GET /api/wireguard/peers.
type WireGuardPeersStatus struct {
	Available bool               `json:"Available"`
	Peers     []WireGuardPeerRow `json:"Peers"`
}

// SiteStatusRow combines a site's configuration with its live credential and connection state.
type SiteStatusRow struct {
	ID              string                      `json:"ID"`
	Name            string                      `json:"Name"`
	DeploymentID    string                      `json:"DeploymentID,omitempty"`
	Protocol        valueobject.VPNProtocol     `json:"Protocol,omitempty"`
	AccessMode      valueobject.SiteAccessMode  `json:"AccessMode,omitempty"`
	Prefixes        []netip.Prefix              `json:"Prefixes"`
	Mappings        []valueobject.PrefixMapping `json:"Mappings,omitempty"`
	MappingPort     uint16                      `json:"MappingPort,omitempty"`
	TunnelAddress   netip.Addr                  `json:"TunnelAddress,omitempty"`
	HAGroupID       string                      `json:"HAGroupID,omitempty"`
	HAPriority      int                         `json:"HAPriority,omitempty"`
	Enabled         bool                        `json:"Enabled"`
	Deleted         bool                        `json:"Deleted,omitempty"`
	TunnelIP        string                      `json:"TunnelIP"`
	CredentialState string                      `json:"CredentialState"`
	Online          bool                        `json:"Online"`
	Available       bool                        `json:"Available"`
	LastHandshake   time.Time                   `json:"LastHandshake"`
	ReceiveBytes    uint64                      `json:"ReceiveBytes"`
	TransmitBytes   uint64                      `json:"TransmitBytes"`
}

// SitesStatus is the JSON view returned by GET /api/sites.
type SitesStatus struct {
	Sites        []SiteStatusRow          `json:"Sites"`
	Available    bool                     `json:"Available"`
	MappingPorts valueobject.UDPPortRange `json:"MappingPorts"`
}

// GatewayDiagnostics is the read-only health snapshot returned by GET /api/diagnostics.
type GatewayDiagnostics struct {
	ObservedAt time.Time            `json:"ObservedAt"`
	OpenVPN    OpenVPNDiagnostics   `json:"OpenVPN"`
	WireGuard  WireGuardDiagnostics `json:"WireGuard"`
	Firewall   FirewallDiagnostics  `json:"Firewall"`
	Kernel     KernelDiagnostics    `json:"Kernel"`
}

// OpenVPNDiagnostics describes the managed OpenVPN instance listener and server certificate state.
type OpenVPNDiagnostics struct {
	Configured       bool   `json:"Configured"`
	Ready            bool   `json:"Ready"`
	Protocol         string `json:"Protocol,omitempty"`
	ListenIP         string `json:"ListenIP,omitempty"`
	Port             uint16 `json:"Port,omitempty"`
	Forwarding       string `json:"Forwarding,omitempty"`
	TunnelNetwork    string `json:"TunnelNetwork,omitempty"`
	ServerCertExpiry string `json:"ServerCertExpiry,omitempty"`
	ServerCertDays   int    `json:"ServerCertDays,omitempty"`
}

// WireGuardDiagnostics reports host WireGuard module and interface readiness.
type WireGuardDiagnostics struct {
	InterfacePresent bool `json:"InterfacePresent"`
	ModuleLoaded     bool `json:"ModuleLoaded"`
}

// FirewallDiagnostics summarizes active nftables policy version and rule counts.
type FirewallDiagnostics struct {
	Version           uint64 `json:"Version"`
	Blocked           bool   `json:"Blocked"`
	ConfigPaused      bool   `json:"ConfigPaused"`
	IsolatedCount     int    `json:"IsolatedCount"`
	AuthorizedDevices int    `json:"AuthorizedDevices"`
	NAT               bool   `json:"NAT"`
}

// KernelDiagnostics reports Linux kernel prerequisites inside the gateway network namespace.
type KernelDiagnostics struct {
	TUNDevice   bool `json:"TUNDevice"`
	IPv4Forward bool `json:"IPv4Forward"`
}
