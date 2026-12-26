// Package domain contains the management state shared by application use cases.
package statedoc

import (
	"net/netip"
	"time"
)

// User has a stable internal ID independent of usernames and directory identifiers.
type User struct {
	ID          string
	Username    string
	DisplayName string
	// Admin identifies an administrator; module grants determine ordinary administrator access.
	Admin bool
	// SuperAdmin bypasses module grants and exclusively controls administrator roles.
	SuperAdmin bool
	// Modules contains explicitly granted management capabilities.
	Modules []Module
	// Source and ExternalID are empty for locally managed accounts.
	Source     string
	ExternalID string
	Enabled    bool
	// SourceDisabled holds the last explicit upstream account lock.
	SourceDisabled bool
	NeedsReview    bool
	// Deleted retains the identity while credentials are revoked and prevents directory resurrection.
	Deleted bool
	// MustChangePassword restricts a local account until it completes a self-service password change.
	MustChangePassword bool `json:",omitempty"`
}

// State is the consistent business view used to build the next policy snapshot.
type State struct {
	// NodeVersion triggers a one-time policy refresh for explicit WireGuard identities and export routes.
	NodeVersion int `json:",omitempty"`
	// WireGuard is the optional independent IPv4 tunnel instance.
	WireGuard *WireGuardConfig `json:",omitempty"`
	// IPsec is the optional independent native IPsec/IKEv2 XFRM tunnel instance.
	IPsec *IPsecConfig `json:",omitempty"`
	// Sites and ResourceSites preserve remote network ownership independently of user accounts.
	Sites         map[string]Site   `json:",omitempty"`
	ResourceSites map[string]string `json:",omitempty"`
	// AccessVersion marks the one-time migration from unrestricted administrators.
	AccessVersion     int
	Users             []User
	Devices           []Device
	DepartmentParents map[string]string
	DepartmentNames   map[string]string
	Groups            map[string]string
	Memberships       map[string]Membership
	Resources         map[string]ResourceAddresses
	ResourceDomains   map[string][]string       `json:",omitempty"`
	ResourcePorts     map[string][]PortRule     `json:",omitempty"`
	ResourceMetadata  map[string]ResourceMeta   `json:",omitempty"`
	ResourceGroups    map[string]ResourceGroup  `json:",omitempty"`
	AccessTemplates   map[string]AccessTemplate `json:",omitempty"`
	FQDN              *FQDNConfig               `json:",omitempty"`
	QoS               *QoSPolicy                `json:",omitempty"`
	FlowAudit         *FlowAuditConfig          `json:",omitempty"`
	AnomalyPolicy     *AnomalyPolicy            `json:",omitempty"`
	Grants            []Grant
	ResourceNames     map[string]string
	Instance          *Config
	// PasswordHashes stores salted local credentials keyed by internal user ID.
	PasswordHashes map[string]string `json:",omitempty"`
	// LDAPConfiguration is the stored LDAP settings, including the service bind credential.
	LDAPConfiguration []byte `json:",omitempty"`
	// SecurityPolicy holds platform-wide authentication requirements.
	SecurityPolicy SecurityPolicy `json:",omitempty"`
	// MaxDevicesPerProtocol caps active named credentials per user per VPN protocol (0 means default 3).
	MaxDevicesPerProtocol int `json:",omitempty"`
	// OIDC holds optional OpenID Connect single sign-on provider settings.
	OIDC *OIDCConfig `json:",omitempty"`
	// Alerts holds configured outbound webhook alert destinations.
	Alerts []AlertWebhook `json:",omitempty"`
	// ManagementPKI holds the isolated control-plane mTLS CA and client credentials (keys AES-256-GCM sealed).
	ManagementPKI *ManagementPKI `json:",omitempty"`
	// SiteHA holds global failover/failback timing parameters for dedicated access node HA groups.
	SiteHA *SiteHAConfig `json:",omitempty"`
	// Backup holds scheduled encrypted backup & optional S3-compatible object storage settings.
	Backup *BackupConfig `json:",omitempty"`
	// Syslog holds optional RFC 5424 SIEM/SOC real-time log forwarding settings.
	Syslog *SyslogConfig `json:",omitempty"`
	// CloudDirectories holds optional Feishu / WeCom / DingTalk enterprise directory sync configurations.
	CloudDirectories []CloudDirectoryConfig `json:",omitempty"`
	// SCIM holds optional SCIM 2.0 (RFC 7643/7644) provisioning server configuration.
	SCIM *SCIMConfig `json:",omitempty"`
	// DNSProxy holds optional gateway-embedded private DNS proxy configuration.
	DNSProxy *DNSProxyConfig `json:",omitempty"`
	// ExitNode holds optional controlled public-egress Exit Node allowlist configuration.
	ExitNode *ExitNodeConfig `json:",omitempty"`
	// SiteRoutes holds optional explicit Site-to-Site forwarding policies between dedicated access nodes.
	SiteRoutes []SiteRoute `json:",omitempty"`
	// ZTNAApps holds optional clientless browser ZTNA reverse proxy application registrations.
	ZTNAApps []ZTNAApp `json:",omitempty"`
	// SNIMux holds optional port-443 TLS SNI transparent multiplexer configuration (M9-P1).
	SNIMux *SNIMuxConfig `json:",omitempty"`
	// TLSPassthroughRoutes holds SNI-matched L4 TLS transparent routing rules (M9-P1).
	TLSPassthroughRoutes []TLSPassthroughRoute `json:",omitempty"`
	// EdgeTunnelPolicy holds global safety settings for outbound reverse tunnel publishing (M9-P2).
	EdgeTunnelPolicy *EdgeTunnelPolicy `json:",omitempty"`
	// ManagedProxy holds optional zero-trust HTTP CONNECT / SOCKS5 egress proxy configuration (M9-P3).
	ManagedProxy *ManagedProxyConfig `json:",omitempty"`
	// MeshBackbone holds optional Gateway-to-Gateway wg-mesh configuration (M10-P1).
	MeshBackbone *MeshBackboneConfig `json:",omitempty"`
	// ExitProfiles holds named public-egress exit profiles (M10-P2).
	ExitProfiles []ExitProfile `json:",omitempty"`
	// EgressRules holds priority-ordered Policy-Based Routing rules (M10-P2).
	EgressRules []EgressRouteRule `json:",omitempty"`
	// SLAPolicy holds active link quality probe thresholds and cooldown settings (M10-P3).
	SLAPolicy *SLAPolicy `json:",omitempty"`
}

const (
	// DefaultMaxDevicesPerProtocol is the per-user per-protocol named device limit when unset.
	DefaultMaxDevicesPerProtocol = 3
	// MaxAllowedDevicesPerProtocol bounds administrator configuration of MaxDevicesPerProtocol.
	MaxAllowedDevicesPerProtocol = 10
)

// EffectiveMaxDevicesPerProtocol returns the active per-user per-protocol device cap.
func (s State) EffectiveMaxDevicesPerProtocol() int {
	if s.MaxDevicesPerProtocol <= 0 {
		return DefaultMaxDevicesPerProtocol
	}
	return s.MaxDevicesPerProtocol
}

// FQDNConfig governs domain-based resource DNS resolution and grace retention.
type FQDNConfig struct {
	DNSServers             []netip.Addr `json:",omitempty"`
	RefreshIntervalSeconds int          `json:",omitempty"`
	GraceSeconds           int          `json:",omitempty"`
	EnableIPv6             bool         `json:",omitempty"`
}

// SecurityPolicy governs global authentication hardening rules.
type SecurityPolicy struct {
	// RequireAdminMFA enforces TOTP 2FA enrollment for all administrator accounts.
	RequireAdminMFA bool `json:",omitempty"`
	// DataPlaneReAuthHours enforces periodic Step-Up re-authentication for all resources (0=disabled, 1..168).
	DataPlaneReAuthHours int `json:",omitempty"`
	// StepUpTTLHours configures Step-Up pass lifetime in hours (0=default 8, 1..72).
	StepUpTTLHours int `json:",omitempty"`
	// StepUpRequireMFA requires TOTP 2FA enrollment before activating data-plane Step-Up.
	StepUpRequireMFA bool `json:",omitempty"`
}

// OIDCConfig stores OpenID Connect provider settings. EncryptedClientSecret is AES-256-GCM sealed.
type OIDCConfig struct {
	Enabled               bool     `json:",omitempty"`
	DisplayName           string   `json:",omitempty"`
	IssuerURL             string   `json:",omitempty"`
	ClientID              string   `json:",omitempty"`
	EncryptedClientSecret string   `json:",omitempty"`
	RedirectURL           string   `json:",omitempty"`
	Scopes                []string `json:",omitempty"`
	UsernameClaim         string   `json:",omitempty"` // "preferred_username", "email", "sub", or custom claim
	AllowedSources        []string `json:",omitempty"` // empty = all sources; "local" = local only; or directory source IDs
}

// AlertEvent identifies one subscribable platform alert category.
type AlertEvent string

const (
	AlertPolicyPublishFailed AlertEvent = "policy.publish_failed"
	AlertDeviceIsolated      AlertEvent = "device.isolated"
	AlertGatewayUnhealthy    AlertEvent = "gateway.unhealthy"
	AlertCertExpiring        AlertEvent = "cert.expiring"
	AlertLDAPSyncFailed      AlertEvent = "ldap.sync_failed"
	AlertAdminRoleChanged    AlertEvent = "admin.role_changed"
	AlertAccessRequestNew    AlertEvent = "access_request.created"
	AlertAccessRequestDecide AlertEvent = "access_request.decided"
	AlertReviewStarted       AlertEvent = "review.campaign_started"
	AlertReviewDueSoon       AlertEvent = "review.campaign_due_soon"
	AlertReviewOverdue       AlertEvent = "review.campaign_overdue"
	AlertSecurityAnomaly     AlertEvent = "security.anomaly_detected"
	AlertGatewayNodeOffline  AlertEvent = "gateway.node_offline"
	AlertSiteHAFailover      AlertEvent = "site.ha_failover"
	AlertBackupFailed        AlertEvent = "backup.failed"
)

// ManagementPKI stores the isolated control-plane mTLS CA and client certificate (private keys encrypted at rest).
type ManagementPKI struct {
	CACertPEM          string `json:",omitempty"`
	EncryptedCAKey     string `json:",omitempty"`
	ClientCertPEM      string `json:",omitempty"`
	EncryptedClientKey string `json:",omitempty"`
}

// SiteHAConfig configures failover and optional failback timing for dedicated access node HA groups.
type SiteHAConfig struct {
	FailoverSeconds         int  `json:",omitempty"`
	AutoFailback            bool `json:",omitempty"`
	FailbackCooldownSeconds int  `json:",omitempty"`
}

// BackupConfig configures automated encrypted local/S3 backups.
type BackupConfig struct {
	Enabled             bool   `json:",omitempty"`
	Schedule            string `json:",omitempty"` // "off", "daily", "weekly"
	LocalDir            string `json:",omitempty"`
	RetentionCount      int    `json:",omitempty"`
	IncludeGatewayPKI   bool   `json:",omitempty"`
	EncryptedPassphrase string `json:",omitempty"`
	S3Enabled           bool   `json:",omitempty"`
	S3Endpoint          string `json:",omitempty"`
	S3Region            string `json:",omitempty"`
	S3Bucket            string `json:",omitempty"`
	S3Prefix            string `json:",omitempty"`
	S3AccessKeyID       string `json:",omitempty"`
	S3EncryptedSecret   string `json:",omitempty"`
	S3PathStyle         bool   `json:",omitempty"`
}

// CloudDirectoryConfig configures one Feishu, WeCom, or DingTalk directory synchronization source.
type CloudDirectoryConfig struct {
	ID                  string `json:",omitempty"`
	Provider            string `json:",omitempty"` // "feishu", "wecom", "dingtalk"
	Name                string `json:",omitempty"`
	Enabled             bool   `json:",omitempty"`
	AppID               string `json:",omitempty"`
	EncryptedAppSecret  string `json:",omitempty"`
	BaseURL             string `json:",omitempty"`
	RootDepartmentID    string `json:",omitempty"`
	SyncIntervalMinutes int    `json:",omitempty"`
}

// SCIMConfig configures the SCIM 2.0 inbound provisioning endpoint (token stored as SHA-256 hex only).
type SCIMConfig struct {
	Enabled     bool   `json:",omitempty"`
	SourceID    string `json:",omitempty"`
	TokenPrefix string `json:",omitempty"`
	TokenHash   string `json:",omitempty"`
}

// SyslogConfig configures RFC 5424 real-time event forwarding to an external SIEM/SOC collector.
type SyslogConfig struct {
	Enabled            bool     `json:",omitempty"`
	Protocol           string   `json:",omitempty"` // "tls", "tcp", "udp"
	Host               string   `json:",omitempty"`
	Port               uint16   `json:",omitempty"`
	Facility           int      `json:",omitempty"` // RFC 5424 facility 0..23 (default 16=local0)
	AppName            string   `json:",omitempty"`
	TLSServerName      string   `json:",omitempty"`
	CACertPEM          string   `json:",omitempty"`
	InsecureSkipVerify bool     `json:",omitempty"`
	Categories         []string `json:",omitempty"` // "audit", "flow", "anomaly", "alert"
}

// AlertWebhook configures one outbound webhook notification target.
type AlertWebhook struct {
	ID              string       `json:",omitempty"`
	Name            string       `json:",omitempty"`
	URL             string       `json:",omitempty"`
	Format          string       `json:",omitempty"` // generic, feishu, dingtalk, wecom, slack
	EncryptedSecret string       `json:",omitempty"`
	Events          []AlertEvent `json:",omitempty"`
	Enabled         bool         `json:",omitempty"`
}

// Membership holds internal IDs for one user's directory memberships.
type Membership struct {
	Departments []string
	Groups      []string
}

// Event records an administrative action without storing credentials.
type Event struct {
	At     string
	Actor  string
	Action string
}

// RemoteEndpoint defines an additional OpenVPN client fallback endpoint rendered as a <connection> block.
type RemoteEndpoint struct {
	Host     string
	Port     uint16
	Protocol string
}

// Config holds the administrator-editable OpenVPN settings.
type Config struct {
	ListenIP        netip.Addr
	Port            uint16
	TunnelNetwork   netip.Prefix
	TunnelNetworkV6 netip.Prefix `json:",omitzero"`
	Routes          []netip.Prefix
	DNS             []netip.Addr
	// Protocol selects UDP or TCP for both the listener and exported profiles.
	Protocol   string
	PublicHost string
	// Forwarding selects routed forwarding or IPv4 masquerading.
	Forwarding  string
	DNSSearch   []string
	TLSMinimum  string
	DataCiphers []string
	// Timeout and interval values are in seconds.
	KeepaliveInterval int
	KeepaliveTimeout  int
	SessionTimeout    int
	MaxClients        int
	// MTU is the tunnel interface size in bytes.
	MTU int
	// TLSCryptV2 enables OpenVPN 2.6 tls-crypt-v2 control channel encryption with per-device keys.
	TLSCryptV2 bool `json:",omitempty"`
	// ExtraRemotes appends fallback <connection> entries to exported client .ovpn profiles.
	ExtraRemotes []RemoteEndpoint `json:",omitempty"`
}

// SubjectKind identifies the type of principal receiving a resource grant.
type SubjectKind string

const (
	// UserSubject grants access directly to a VPN user.
	UserSubject SubjectKind = "user"
	// DepartmentSubject grants access to members of the department and its descendants.
	DepartmentSubject SubjectKind = "department"
	// GroupSubject grants access to members of a directory group.
	GroupSubject SubjectKind = "group"
)

// TargetKind identifies whether a grant addresses a single resource or a resource group.
type TargetKind string

const (
	TargetResource TargetKind = "resource"
	TargetGroup    TargetKind = "group"
)

// Effective treats empty legacy TargetKind values as TargetResource.
func (k TargetKind) Effective() TargetKind {
	if k == "" {
		return TargetResource
	}
	return k
}

// ResourceMeta attaches zero-trust governance metadata to one resource.
type ResourceMeta struct {
	Description      string   `json:",omitempty"`
	Tags             []string `json:",omitempty"`
	OwnerIDs         []string `json:",omitempty"`
	Requestable      bool     `json:",omitempty"`
	MaxGrantTTLHours int      `json:",omitempty"`
	RequireStepUp    bool     `json:",omitempty"`
	GatewayGroupID   string   `json:",omitempty"`
	AllowICMP        bool     `json:",omitempty"`
}

// ResourceGroup groups multiple resources into one flat authorizable unit.
type ResourceGroup struct {
	ID               string   `json:"ID"`
	Name             string   `json:"Name"`
	Description      string   `json:",omitempty"`
	ResourceIDs      []string `json:",omitempty"`
	Tags             []string `json:",omitempty"`
	OwnerIDs         []string `json:",omitempty"`
	Requestable      bool     `json:",omitempty"`
	MaxGrantTTLHours int      `json:",omitempty"`
	RequireStepUp    bool     `json:",omitempty"`
	GatewayGroupID   string   `json:",omitempty"`
	AllowICMP        bool     `json:",omitempty"`
}

// TimeWindow restricts when an authorization is active in a named IANA timezone.
type TimeWindow struct {
	Timezone    string `json:",omitempty"`
	Weekdays    []int  `json:",omitempty"`
	StartMinute int    `json:"StartMinute"`
	EndMinute   int    `json:"EndMinute"`
}

// AccessCondition attaches dynamic time-window and source network/geography restrictions.
type AccessCondition struct {
	TimeWindows        []TimeWindow   `json:",omitempty"`
	AllowedSourceCIDRs []netip.Prefix `json:",omitempty"`
	DeniedSourceCIDRs  []netip.Prefix `json:",omitempty"`
	AllowedCountries   []string       `json:",omitempty"`
	DeniedCountries    []string       `json:",omitempty"`
}

// AccessTemplate defines a reusable grant bundle applied to a principal.
type AccessTemplate struct {
	ID              string           `json:"ID"`
	Name            string           `json:"Name"`
	Description     string           `json:",omitempty"`
	ResourceIDs     []string         `json:",omitempty"`
	GroupIDs        []string         `json:",omitempty"`
	DefaultTTLHours int              `json:",omitempty"`
	Condition       *AccessCondition `json:",omitempty"`
}

// Grant relates a principal to a resource or resource group by stable IDs.
type Grant struct {
	Kind       SubjectKind
	SubjectID  string
	TargetKind TargetKind `json:",omitempty"`
	ResourceID string
	// ExpiresAt bounds temporary access in UTC; nil represents a permanent grant.
	ExpiresAt  *time.Time       `json:",omitempty"`
	TemplateID string           `json:",omitempty"`
	Condition  *AccessCondition `json:",omitempty"`
}

// SameKey reports whether two grants address the same (Kind, SubjectID, TargetKind, ResourceID) tuple.
func (g Grant) SameKey(other Grant) bool {
	return g.Kind == other.Kind &&
		g.SubjectID == other.SubjectID &&
		g.TargetKind.Effective() == other.TargetKind.Effective() &&
		g.ResourceID == other.ResourceID
}

// IsExpired reports whether the grant has reached or passed its expiration timestamp.
func (g Grant) IsExpired(now time.Time) bool {
	return g.ExpiresAt != nil && !g.ExpiresAt.After(now)
}

// Device is a user's credential binding and assigned tunnel address.
type Device struct {
	// Protocol is empty for legacy OpenVPN identities; PublicKey never contains private key material.
	Protocol  VPNProtocol `json:",omitempty"`
	PublicKey string      `json:",omitempty"`
	// ExportedRoutes is the most recently generated WG route set, not a client import acknowledgement.
	ExportedRoutes []netip.Prefix `json:",omitempty"`
	// SiteID marks a site credential; its UserID must remain empty.
	SiteID   string `json:",omitempty"`
	UserID   string
	TunnelIP netip.Addr
	Enabled  bool
	ID       string
	Name     string
	// AccountProfile identifies the reusable credential issued directly to a user.
	AccountProfile bool
	// Pending marks reserved addresses whose credential binding has not completed.
	Pending bool
	// DeliveryUntil bounds the time an administrator can retrieve a newly issued profile.
	DeliveryUntil time.Time
	// Revoked records completion of both gateway and certificate revocation.
	Revoked bool
	// CreatedAt records when this credential binding was issued (optional for legacy devices).
	CreatedAt time.Time `json:",omitempty"`
}

// BandwidthLimit caps per-device downlink and uplink rates in kbps (0 = unlimited).
type BandwidthLimit struct {
	DownlinkKbps uint32 `json:",omitempty"`
	UplinkKbps   uint32 `json:",omitempty"`
}

// QoSPolicy configures global default and per-user bandwidth caps; dedicated sites are exempt.
type QoSPolicy struct {
	Enabled       bool                      `json:",omitempty"`
	DefaultLimit  *BandwidthLimit           `json:",omitempty"`
	UserOverrides map[string]BandwidthLimit `json:",omitempty"`
}

// DevicePolicy grants a device's assigned tunnel IP(s) access to the listed destinations.
type DevicePolicy struct {
	Protocol         VPNProtocol `json:",omitempty"`
	TunnelIP         netip.Addr
	TunnelIPv6       netip.Addr `json:",omitzero"`
	Destinations     []netip.Prefix
	PortRules        []PortDestination `json:",omitempty"`
	ICMPDestinations []netip.Prefix    `json:",omitempty"`
	AllowedDomains   []string          `json:",omitempty"`
	AllowExitNode    bool              `json:",omitempty"`
	AllowExitNodeV6  bool              `json:",omitempty"`
	DownlinkKbps     uint32            `json:",omitempty"`
	UplinkKbps       uint32            `json:",omitempty"`
}

// ExitNodeConfig controls which users/departments/groups may route public internet traffic through the gateway.
type ExitNodeConfig struct {
	Enabled            bool     `json:",omitempty"`
	AllowedUsers       []string `json:",omitempty"`
	AllowedDepartments []string `json:",omitempty"`
	AllowedGroups      []string `json:",omitempty"`
	EnableIPv6         bool     `json:",omitempty"`
}

// SiteRoute defines an explicit L3/L4 Site-to-Site forwarding rule between two dedicated access nodes.
type SiteRoute struct {
	ID            string     `json:",omitempty"`
	Name          string     `json:",omitempty"`
	SourceSiteID  string     `json:",omitempty"`
	DestSiteID    string     `json:",omitempty"`
	Ports         []PortRule `json:",omitempty"`
	Bidirectional bool       `json:",omitempty"`
	Enabled       bool       `json:",omitempty"`
	Description   string     `json:",omitempty"`
}

// SiteRoutePolicy is one compiled active Site-to-Site rule embedded in published gateway snapshots.
type SiteRoutePolicy struct {
	ID            string     `json:",omitempty"`
	SourceSiteID  string     `json:",omitempty"`
	DestSiteID    string     `json:",omitempty"`
	Ports         []PortRule `json:",omitempty"`
	Bidirectional bool       `json:",omitempty"`
}

// ZTNAApp stores one clientless browser reverse-proxy application bound to an existing resource.
type ZTNAApp struct {
	ID                    string `json:",omitempty"`
	Name                  string `json:",omitempty"`
	ResourceID            string `json:",omitempty"`
	UpstreamURL           string `json:",omitempty"`
	PublicHost            string `json:",omitempty"`
	AllowWebSocket        bool   `json:",omitempty"`
	InsecureSkipVerify    bool   `json:",omitempty"`
	StripPrefix           bool   `json:",omitempty"`
	DisableSubpathRewrite bool   `json:",omitempty"`
	InjectIdentityHeaders bool   `json:",omitempty"`
	Enabled               bool   `json:",omitempty"`
	Description           string `json:",omitempty"`
}

// DNSProxyConfig stores administrator-configured gateway private DNS proxy settings.
type DNSProxyConfig struct {
	Enabled              bool     `json:",omitempty"`
	ListenPort           uint16   `json:",omitempty"`
	Upstreams            []string `json:",omitempty"`
	PrivateDomains       []string `json:",omitempty"`
	EnforceAuthorization bool     `json:",omitempty"`
	RetentionDays        int      `json:",omitempty"`
}

// DNSProxyPolicy is the compiled DNS proxy policy embedded in published gateway snapshots.
type DNSProxyPolicy struct {
	Enabled              bool         `json:",omitempty"`
	ListenPort           uint16       `json:",omitempty"`
	Upstreams            []string     `json:",omitempty"`
	PrivateDomains       []string     `json:",omitempty"`
	EnforceAuthorization bool         `json:",omitempty"`
	TunnelGateways       []netip.Addr `json:",omitempty"`
}

// FlowAuditConfig controls nftables NFLOG connection-level flow logging.
type FlowAuditConfig struct {
	Mode          string `json:",omitempty"` // "off", "deny", "all"
	RetentionDays int    `json:",omitempty"`
}

// AnomalyPolicy configures behavioral anomaly detection and optional automatic device isolation.
type AnomalyPolicy struct {
	Enabled             bool   `json:",omitempty"`
	ScanDenyThreshold   int    `json:",omitempty"`
	ScanWindowMinutes   int    `json:",omitempty"`
	TravelWindowMinutes int    `json:",omitempty"`
	OffHoursEnabled     bool   `json:",omitempty"`
	OffHoursTimezone    string `json:",omitempty"`
	WorkStartHour       int    `json:",omitempty"`
	WorkEndHour         int    `json:",omitempty"`
	OffHoursMBThreshold int    `json:",omitempty"`
	AutoIsolateOnScan   bool   `json:",omitempty"`
	AutoIsolateOnTravel bool   `json:",omitempty"`
}

// IPsecConfig stores native IPsec/IKEv2 strongSwan + Linux XFRM instance settings.
type IPsecConfig struct {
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

// IPsecPolicy carries the compiled IPsec/IKEv2 instance config embedded in published gateway snapshots.
type IPsecPolicy struct {
	Config IPsecConfig `json:",omitempty"`
}

// ZTNATargetPolicy authorizes gateway-local Clientless ZTNA reverse proxy TCP egress to one registered upstream target.
type ZTNATargetPolicy struct {
	Prefix netip.Prefix
	Port   uint16
}

// SNIMuxConfig stores port-443 TLS SNI transparent multiplexer configuration.
type SNIMuxConfig struct {
	Enabled             bool   `json:",omitempty"`
	DeployMode          string `json:",omitempty"`
	HandshakeTimeoutSec int    `json:",omitempty"`
	MaxHelloBytes       int    `json:",omitempty"`
	LocalWSTunnelAddr   string `json:",omitempty"`
	LocalOpenVPNAddr    string `json:",omitempty"`
}

// TLSPassthroughRoute stores one SNI-matched L4 TLS routing rule.
type TLSPassthroughRoute struct {
	ID             string   `json:",omitempty"`
	Name           string   `json:",omitempty"`
	SNIHost        string   `json:",omitempty"`
	TargetKind     string   `json:",omitempty"`
	TargetAddr     string   `json:",omitempty"`
	ConnectorID    string   `json:",omitempty"`
	AllowedCIDRs   []string `json:",omitempty"`
	MaxConnections int      `json:",omitempty"`
	Enabled        bool     `json:",omitempty"`
	Description    string   `json:",omitempty"`
}

// EdgeMuxPolicy carries compiled port-443 SNI routing rules in gateway snapshots.
type EdgeMuxPolicy struct {
	Enabled             bool                  `json:",omitempty"`
	DeployMode          string                `json:",omitempty"`
	HandshakeTimeoutSec int                   `json:",omitempty"`
	MaxHelloBytes       int                   `json:",omitempty"`
	LocalWSTunnelAddr   string                `json:",omitempty"`
	LocalOpenVPNAddr    string                `json:",omitempty"`
	Routes              []TLSPassthroughRoute `json:",omitempty"`
}

// EdgeTunnelPolicy governs global safety switches for outbound reverse tunnel services.
type EdgeTunnelPolicy struct {
	AllowPublicTunnels bool   `json:",omitempty"`
	PortRangeStart     uint16 `json:",omitempty"`
	PortRangeEnd       uint16 `json:",omitempty"`
}

// ManagedProxyConfig stores zero-trust HTTP CONNECT and SOCKS5 proxy settings.
type ManagedProxyConfig struct {
	HTTPEnabled          bool   `json:",omitempty"`
	HTTPListenAddr       string `json:",omitempty"`
	SOCKS5Enabled        bool   `json:",omitempty"`
	SOCKS5ListenAddr     string `json:",omitempty"`
	AllowPersonalToken   bool   `json:",omitempty"`
	AllowServiceToken    bool   `json:",omitempty"`
	MaxConnsPerUser      int    `json:",omitempty"`
	IdleTimeoutSec       int    `json:",omitempty"`
	DefaultExitProfileID string `json:",omitempty"`
}

// MeshBackboneConfig stores Gateway-to-Gateway encrypted wg-mesh configuration.
type MeshBackboneConfig struct {
	Enabled    bool   `json:",omitempty"`
	CIDRV4     string `json:",omitempty"`
	CIDRV6     string `json:",omitempty"`
	ListenPort uint16 `json:",omitempty"`
	MTU        int    `json:",omitempty"`
}

// ExitProfile stores one named public egress exit profile.
type ExitProfile struct {
	ID           string `json:",omitempty"`
	Name         string `json:",omitempty"`
	GatewayID    string `json:",omitempty"`
	TargetType   string `json:",omitempty"`
	SiteID       string `json:",omitempty"`
	RouteTableID int    `json:",omitempty"`
	FWMark       uint32 `json:",omitempty"`
	EnableIPv6   bool   `json:",omitempty"`
	Priority     int    `json:",omitempty"`
	FallbackID   string `json:",omitempty"`
	ProbeTarget  string `json:",omitempty"`
	Enabled      bool   `json:",omitempty"`
	Description  string `json:",omitempty"`
}

// EgressRouteRule stores one priority-ordered PBR rule.
type EgressRouteRule struct {
	ID            string   `json:",omitempty"`
	Priority      int      `json:",omitempty"`
	Name          string   `json:",omitempty"`
	MatchType     string   `json:",omitempty"`
	MatchValues   []string `json:",omitempty"`
	Users         []string `json:",omitempty"`
	Departments   []string `json:",omitempty"`
	Groups        []string `json:",omitempty"`
	Action        string   `json:",omitempty"`
	ExitProfileID string   `json:",omitempty"`
	Enabled       bool     `json:",omitempty"`
	Description   string   `json:",omitempty"`
}

// SLAPolicy stores active link probing and hysteresis failover thresholds.
type SLAPolicy struct {
	Enabled             bool    `json:",omitempty"`
	ProbeIntervalSec    int     `json:",omitempty"`
	RTTThresholdMs      int     `json:",omitempty"`
	LossThresholdPct    float64 `json:",omitempty"`
	ConsecutiveFailures int     `json:",omitempty"`
	ConsecutiveHealthy  int     `json:",omitempty"`
	CooldownSec         int     `json:",omitempty"`
	AutoFailback        bool    `json:",omitempty"`
	FailbackMarginPct   int     `json:",omitempty"`
	RetentionDays       int     `json:",omitempty"`
}

// MeshPeerPolicy describes one remote gateway peer in a compiled wg-mesh snapshot.
type MeshPeerPolicy struct {
	GatewayID  string         `json:",omitempty"`
	PublicKey  string         `json:",omitempty"`
	Endpoint   string         `json:",omitempty"`
	ProbeAddr  string         `json:",omitempty"`
	MeshIP     netip.Addr     `json:",omitzero"`
	MeshIPv6   netip.Addr     `json:",omitzero"`
	AllowedIPs []netip.Prefix `json:",omitempty"`
}

// CrossGatewayRoutePolicy describes one cross-gateway prefix routed over wg-mesh.
type CrossGatewayRoutePolicy struct {
	Destination netip.Prefix `json:",omitzero"`
	ViaMeshIP   netip.Addr   `json:",omitzero"`
}

// MeshBackbonePolicy carries compiled wg-mesh state inside a published gateway snapshot.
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

// PBRExitTarget carries one compiled ExitProfile's fwmark, routing table, and static/dynamic domain sets.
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

// PBRPolicy carries compiled gateway-level Policy-Based Routing sets and rules.
type PBRPolicy struct {
	Enabled bool            `json:",omitempty"`
	Exits   []PBRExitTarget `json:",omitempty"`
}

// Snapshot describes the complete desired policy. Version zero is reserved for bootstrap.
type Snapshot struct {
	WireGuard *WireGuardPolicy `json:",omitempty"`
	IPsec     *IPsecPolicy     `json:",omitempty"`
	Sites     []SitePolicy     `json:",omitempty"`
	Version   uint64
	Devices   []DevicePolicy
	// NAT applies IPv4 masquerading to authorized tunneled traffic.
	NAT           bool                `json:",omitempty"`
	FlowAuditMode string              `json:",omitempty"`
	DNSProxy      *DNSProxyPolicy     `json:",omitempty"`
	SiteRoutes    []SiteRoutePolicy   `json:",omitempty"`
	ZTNATargets   []ZTNATargetPolicy  `json:",omitempty"`
	EdgeMux       *EdgeMuxPolicy      `json:",omitempty"`
	MeshBackbone  *MeshBackbonePolicy `json:",omitempty"`
	PBR           *PBRPolicy          `json:",omitempty"`
}
