package model

import (
	"net/netip"
	"time"

	"github.com/goairix/openvpn/internal/domain/shared/valueobject"
)

// DevicePolicy grants a user credential's tunnel IP(s) access to L3 destinations and L4 port rules.
type DevicePolicy struct {
	Protocol         valueobject.VPNProtocol `json:",omitempty"`
	TunnelIP         netip.Addr
	TunnelIPv6       netip.Addr `json:",omitzero"`
	Destinations     []netip.Prefix
	PortRules        []valueobject.PortDestination `json:",omitempty"`
	ICMPDestinations []netip.Prefix                `json:",omitempty"`
	AllowedDomains   []string                      `json:",omitempty"`
	AllowExitNode    bool                          `json:",omitempty"`
	AllowExitNodeV6  bool                          `json:",omitempty"`
	DownlinkKbps     uint32                        `json:",omitempty"`
	UplinkKbps       uint32                        `json:",omitempty"`
}

// SiteRoutePolicy carries one compiled active Site-to-Site forwarding policy in a gateway snapshot.
type SiteRoutePolicy struct {
	ID            string                 `json:",omitempty"`
	SourceSiteID  string                 `json:",omitempty"`
	DestSiteID    string                 `json:",omitempty"`
	Ports         []valueobject.PortRule `json:",omitempty"`
	Bidirectional bool                   `json:",omitempty"`
}

// DNSProxyPolicy carries compiled gateway-embedded DNS proxy settings in a policy snapshot.
type DNSProxyPolicy struct {
	Enabled              bool         `json:",omitempty"`
	ListenPort           uint16       `json:",omitempty"`
	Upstreams            []string     `json:",omitempty"`
	PrivateDomains       []string     `json:",omitempty"`
	EnforceAuthorization bool         `json:",omitempty"`
	TunnelGateways       []netip.Addr `json:",omitempty"`
}

// SitePolicy describes an active dedicated access node and its advertised/mapped networks.
type SitePolicy struct {
	Mappings    []valueobject.PrefixMapping `json:",omitempty"`
	MappingPort uint16                      `json:",omitempty"`
	Protocol    valueobject.VPNProtocol     `json:",omitempty"`
	AccessMode  SiteAccessMode              `json:",omitempty"`
	ID          string
	DeviceID    string
	TunnelIP    netip.Addr
	Prefixes    []netip.Prefix
}

// WireGuardPeer is the desired public WireGuard peer binding published alongside firewall rules.
type WireGuardPeer struct {
	Mappings     []valueobject.PrefixMapping `json:",omitempty"`
	MappingPort  uint16                      `json:",omitempty"`
	SiteID       string                      `json:",omitempty"`
	AccessMode   SiteAccessMode              `json:",omitempty"`
	Destinations []netip.Prefix              `json:",omitempty"`
	DeviceID     string
	PublicKey    string
	TunnelIP     netip.Addr
	TunnelIPv6   netip.Addr     `json:",omitzero"`
	SitePrefixes []netip.Prefix `json:",omitempty"`
}

// WireGuardPolicy carries the WireGuard instance config and desired peer bindings for a policy version.
type WireGuardPolicy struct {
	Config WireGuardSettings
	Peers  []WireGuardPeer
}

// IPsecSettings carries native IPsec/IKEv2 configuration inside published policy snapshots.
type IPsecSettings struct {
	Enabled         bool         `json:",omitempty"`
	PublicHost      string       `json:",omitempty"`
	ServerID        string       `json:",omitempty"`
	IKEPort         uint16       `json:",omitempty"`
	NATTPort        uint16       `json:",omitempty"`
	TunnelNetwork   netip.Prefix `json:",omitzero"`
	TunnelNetworkV6 netip.Prefix `json:",omitzero"`
	InterfaceName   string       `json:",omitempty"`
	XFRMInterfaceID uint32       `json:",omitempty"`
	MTU             int          `json:",omitempty"`
	DNS             []netip.Addr `json:",omitempty"`
	DNSDomains      []string     `json:",omitempty"`
}

// IPsecPolicy carries compiled IPsec/IKEv2 policy in a snapshot.
type IPsecPolicy struct {
	Config IPsecSettings `json:",omitempty"`
}

// ZTNATargetPolicy authorizes gateway-local Clientless ZTNA reverse proxy TCP egress to one registered upstream target.
type ZTNATargetPolicy struct {
	Prefix netip.Prefix
	Port   uint16
}

// EdgeMuxRoutePolicy carries one compiled SNI passthrough route inside a published gateway snapshot.
type EdgeMuxRoutePolicy struct {
	ID             string   `json:",omitempty"`
	Name           string   `json:",omitempty"`
	SNIHost        string   `json:",omitempty"`
	TargetKind     string   `json:",omitempty"`
	TargetAddr     string   `json:",omitempty"`
	ConnectorID    string   `json:",omitempty"`
	AllowedCIDRs   []string `json:",omitempty"`
	MaxConnections int      `json:",omitempty"`
	Enabled        bool     `json:",omitempty"`
}

// EdgeMuxPolicy carries compiled port-443 TLS SNI multiplexer configuration in a snapshot.
type EdgeMuxPolicy struct {
	Enabled             bool                 `json:",omitempty"`
	DeployMode          string               `json:",omitempty"`
	HandshakeTimeoutSec int                  `json:",omitempty"`
	MaxHelloBytes       int                  `json:",omitempty"`
	LocalWSTunnelAddr   string               `json:",omitempty"`
	LocalOpenVPNAddr    string               `json:",omitempty"`
	Routes              []EdgeMuxRoutePolicy `json:",omitempty"`
}

// MeshPeerPolicy carries one remote gateway peer in a compiled wg-mesh snapshot.
type MeshPeerPolicy struct {
	GatewayID  string         `json:",omitempty"`
	PublicKey  string         `json:",omitempty"`
	Endpoint   string         `json:",omitempty"`
	ProbeAddr  string         `json:",omitempty"`
	MeshIP     netip.Addr     `json:",omitzero"`
	MeshIPv6   netip.Addr     `json:",omitzero"`
	AllowedIPs []netip.Prefix `json:",omitempty"`
}

// CrossGatewayRoutePolicy describes one cross-gateway destination routed over wg-mesh.
type CrossGatewayRoutePolicy struct {
	Destination netip.Prefix `json:",omitzero"`
	ViaMeshIP   netip.Addr   `json:",omitzero"`
}

// MeshBackbonePolicy carries compiled wg-mesh backbone configuration in a snapshot.
type MeshBackbonePolicy struct {
	Enabled            bool                      `json:",omitempty"`
	ListenPort         uint16                    `json:",omitempty"`
	MTU                int                       `json:",omitempty"`
	CIDRV4             netip.Prefix              `json:",omitzero"`
	CIDRV6             netip.Prefix              `json:",omitzero"`
	LocalIP            netip.Addr                `json:",omitzero"`
	LocalIPv6          netip.Addr                `json:",omitzero"`
	Peers              []MeshPeerPolicy          `json:",omitempty"`
	CrossGatewayRoutes []CrossGatewayRoutePolicy `json:",omitempty"`
}

// PBRExitTarget carries one compiled ExitProfile's fwmark, routing table, static CIDRs, and domain suffixes.
type PBRExitTarget struct {
	ID            string         `json:",omitempty"`
	SetKey        string         `json:",omitempty"`
	FWMark        uint32         `json:",omitempty"`
	RouteTableID  int            `json:",omitempty"`
	ViaMeshIP     netip.Addr     `json:",omitzero"`
	ProbeTarget   string         `json:",omitempty"`
	SrcV4         []netip.Addr   `json:",omitempty"`
	SrcV6         []netip.Addr   `json:",omitempty"`
	StaticCIDRsV4 []netip.Prefix `json:",omitempty"`
	StaticCIDRsV6 []netip.Prefix `json:",omitempty"`
	DomainSuffix  []string       `json:",omitempty"`
	Direct        bool           `json:",omitempty"`
	Block         bool           `json:",omitempty"`
}

// PBRPolicy carries compiled gateway-level Policy-Based Routing configuration.
type PBRPolicy struct {
	Enabled bool            `json:",omitempty"`
	Exits   []PBRExitTarget `json:",omitempty"`
}

// PolicySnapshot is the complete desired gateway authorization snapshot for a monotonic policy version.
type PolicySnapshot struct {
	WireGuard     *WireGuardPolicy `json:",omitempty"`
	IPsec         *IPsecPolicy     `json:",omitempty"`
	Sites         []SitePolicy     `json:",omitempty"`
	Version       uint64
	Devices       []DevicePolicy
	NAT           bool                `json:",omitempty"`
	FlowAuditMode string              `json:",omitempty"`
	DNSProxy      *DNSProxyPolicy     `json:",omitempty"`
	SiteRoutes    []SiteRoutePolicy   `json:",omitempty"`
	ZTNATargets   []ZTNATargetPolicy  `json:",omitempty"`
	EdgeMux       *EdgeMuxPolicy      `json:",omitempty"`
	MeshBackbone  *MeshBackbonePolicy `json:",omitempty"`
	PBR           *PBRPolicy          `json:",omitempty"`
}

// SimulationUser holds user identity and lifecycle attributes for read-only policy simulation.
type SimulationUser struct {
	ID             string
	Username       string
	DisplayName    string
	Enabled        bool
	SourceDisabled bool
	NeedsReview    bool
	Deleted        bool
	Departments    []string
	Groups         []string
}

// SimulationContext provides the pure read-only domain view required by SimulateAccess.
type SimulationContext struct {
	OpenVPNTunnelNetwork   netip.Prefix
	OpenVPNTunnelNetworkV6 netip.Prefix
	OpenVPNConfigured      bool
	WireGuard              *WireGuardSettings
	Sites                  map[string]SiteView
	ResourceSites          map[string]string
	Users                  []SimulationUser
	Devices                []PolicyDevice
	DepartmentParents      map[string]string
	DepartmentNames        map[string]string
	Groups                 map[string]string
	Resources              map[string]valueobject.ResourceAddresses
	ResourceDomains        map[string][]string
	ResourceNames          map[string]string
	ResourcePorts          map[string][]valueobject.PortRule
	ResourceGroups         map[string]ResourceGroup
	ResourceMetadata       map[string]ResourceMeta
	ResolvedDomains        map[string][]netip.Prefix
	Grants                 []Grant
	CountryLookup          func(netip.Addr) string
	GlobalRequireStepUp    bool
	ActiveStepUp           map[string]time.Time
}

// SimulationRequest describes a read-only access check for one user and IPv4 target.
type SimulationRequest struct {
	UserID   string
	TargetIP netip.Addr
	Protocol string
	Port     uint16
	At       *time.Time `json:",omitempty"`
	SourceIP netip.Addr `json:",omitempty"`
}

// SimulationUserStatus exposes account lifecycle flags to authorized callers.
type SimulationUserStatus struct {
	UserID         string
	Username       string
	DisplayName    string
	Enabled        bool
	SourceDisabled bool
	NeedsReview    bool
	Deleted        bool
}

// MatchedGrant describes one non-expired authorization path matching the simulated target.
type MatchedGrant struct {
	ResourceID       string
	ResourceName     string
	GroupID          string `json:",omitempty"`
	GroupName        string `json:",omitempty"`
	SubjectKind      SubjectKind
	SubjectID        string
	SubjectLabel     string
	DepartmentChain  []string               `json:",omitempty"`
	ExpiresAt        *time.Time             `json:",omitempty"`
	Ports            []valueobject.PortRule `json:",omitempty"`
	AccessPrefix     string
	RealPrefix       string `json:",omitempty"`
	PortMatched      bool
	SiteID           string `json:",omitempty"`
	SiteName         string `json:",omitempty"`
	SiteReady        bool
	ConditionMatched bool
	ConditionReason  string `json:",omitempty"`
	StepUpRequired   bool   `json:",omitempty"`
	StepUpActive     bool   `json:",omitempty"`
}

// RoutePathInfo explains how traffic to TargetIP exits the gateway.
type RoutePathInfo struct {
	Kind       string                  // "direct", "site", "tunnel_blocked", or "none"
	SiteID     string                  `json:",omitempty"`
	SiteName   string                  `json:",omitempty"`
	Protocol   valueobject.VPNProtocol `json:",omitempty"`
	AccessMode SiteAccessMode          `json:",omitempty"`
	Mapped     bool                    `json:",omitempty"`
	SiteReady  bool                    `json:",omitempty"`
	MappedHint string                  `json:",omitempty"`
}

// DeviceCheck summarizes one non-revoked credential belonging to the target user.
type DeviceCheck struct {
	DeviceID      string
	Name          string
	Protocol      valueobject.VPNProtocol
	TunnelIP      string
	Enabled       bool
	Isolated      bool
	RoutesCovered bool
}

// DeviceSummary provides a module-safe readiness summary without exposing device identifiers or tunnel IPs.
type DeviceSummary struct {
	HasOpenVPN             bool
	HasWireGuard           bool
	WireGuardRoutesCovered bool
	AnyIsolated            bool `json:",omitempty"`
}

// SimulationResult is the complete diagnostic outcome for one access simulation query.
type SimulationResult struct {
	Allowed                bool
	PortRestricted         bool
	Reason                 string
	AccountBlocked         bool
	GatewayStatusAvailable bool
	AllowedPorts           []valueobject.PortRule `json:",omitempty"`
	UserStatus             *SimulationUserStatus  `json:",omitempty"`
	MatchedGrants          []MatchedGrant
	RoutePath              RoutePathInfo
	Devices                []DeviceCheck `json:",omitempty"`
	DeviceSummary          DeviceSummary
}
