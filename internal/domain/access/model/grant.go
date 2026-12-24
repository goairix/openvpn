package model

import (
	"net/netip"
	"time"

	"github.com/goairix/openvpn/internal/domain/shared/valueobject"
)

// SubjectKind identifies the principal category receiving a resource grant.
type SubjectKind string

const (
	// UserSubject grants access directly to a VPN user.
	UserSubject SubjectKind = "user"
	// DepartmentSubject grants access to members of the department and all its descendants.
	DepartmentSubject SubjectKind = "department"
	// GroupSubject grants access to members of a directory group.
	GroupSubject SubjectKind = "group"
)

// Grant relates a principal to a resource or resource group by stable internal IDs with optional UTC expiration.
type Grant struct {
	Kind       SubjectKind
	SubjectID  string
	TargetKind TargetKind `json:",omitempty"`
	ResourceID string
	// ExpiresAt bounds temporary access in UTC; nil represents a permanent grant.
	ExpiresAt *time.Time `json:",omitempty"`
	// TemplateID records the AccessTemplate that originated this grant, when applicable.
	TemplateID string `json:",omitempty"`
	// Condition optionally restricts when or from which public network/country the grant takes effect.
	Condition *AccessCondition `json:",omitempty"`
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

// PolicyUser holds the policy-relevant identity and group/department memberships of one VPN account.
type PolicyUser struct {
	ID          string
	Enabled     bool
	Departments []string
	Groups      []string
}

// PolicyDevice holds the policy-relevant credential attributes of one user or site device.
type PolicyDevice struct {
	ID             string
	Name           string
	UserID         string
	SiteID         string
	Protocol       valueobject.VPNProtocol
	PublicKey      string
	TunnelIP       netip.Addr
	ExportedRoutes []netip.Prefix
	Enabled        bool
	Pending        bool
	Revoked        bool
}

// WireGuardSettings carries WireGuard instance configuration embedded into published WireGuard policies.
type WireGuardSettings struct {
	MappingPorts    *valueobject.UDPPortRange `json:",omitempty"`
	Enabled         bool
	Port            uint16
	PublicHost      string
	TunnelNetwork   netip.Prefix
	TunnelNetworkV6 netip.Prefix `json:",omitzero"`
	MTU             int
	SplitDNS        []netip.Addr `json:",omitempty"`
	SplitDNSDomains []string     `json:",omitempty"`
	EnablePSK       bool         `json:",omitempty"`
	PSKGeneration   uint64       `json:",omitempty"`
	WSTunnelEnabled bool         `json:",omitempty"`
	WSTunnelPort    uint16       `json:",omitempty"`
	WSTunnelPath    string       `json:",omitempty"`
}

// BandwidthLimit caps per-device downlink and uplink rates in kbps (0 = unlimited).
type BandwidthLimit struct {
	DownlinkKbps uint32
	UplinkKbps   uint32
}

// QoSSettings carries global default and per-user bandwidth overrides into policy compilation.
type QoSSettings struct {
	Enabled       bool
	DefaultLimit  *BandwidthLimit
	UserOverrides map[string]BandwidthLimit
}

// ExitNodePolicy carries Exit Node authorization allowlists into policy compilation.
type ExitNodePolicy struct {
	Enabled            bool
	AllowedUsers       []string
	AllowedDepartments []string
	AllowedGroups      []string
	EnableIPv6         bool
}

// SiteRouteInput carries one configured Site-to-Site route into policy compilation.
type SiteRouteInput struct {
	ID            string
	SourceSiteID  string
	DestSiteID    string
	Ports         []valueobject.PortRule
	Bidirectional bool
	Enabled       bool
}

// CompileInput supplies the complete consistent view required to compile an authorization snapshot.
type CompileInput struct {
	// Now overrides the clock used to filter expired grants; zero defaults to time.Now().UTC().
	Now                    time.Time
	OpenVPNTunnelNetwork   netip.Prefix
	OpenVPNTunnelNetworkV6 netip.Prefix
	WireGuard              *WireGuardSettings
	QoS                    *QoSSettings
	ExitNode               *ExitNodePolicy
	SiteRoutes             []SiteRouteInput
	ActiveHASites          map[string]string
	Sites                  map[string]SiteView
	ResourceSites          map[string]string
	Users                  []PolicyUser
	Devices                []PolicyDevice
	DepartmentParents      map[string]string
	Resources              map[string]valueobject.ResourceAddresses
	ResourceDomains        map[string][]string
	ResourcePorts          map[string][]valueobject.PortRule
	ResourceGroups         map[string]ResourceGroup
	ResourceMetadata       map[string]ResourceMeta
	ResolvedDomains        map[string][]netip.Prefix
	Grants                 []Grant
	// DeviceEndpoints maps active device IDs to their observed public remote IP for source-IP/geo conditions.
	DeviceEndpoints map[string]netip.Addr
	// CountryLookup resolves a public IP to its 2-letter uppercase ISO country code.
	CountryLookup func(netip.Addr) string
	// GlobalRequireStepUp enforces active Step-Up re-authentication across all resources.
	GlobalRequireStepUp bool
	// ActiveStepUp maps userID to the latest active Step-Up expiration timestamp.
	ActiveStepUp map[string]time.Time
	NAT          bool
}
