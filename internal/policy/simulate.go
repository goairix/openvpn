package policy

import (
	"encoding/binary"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/goairix/openvpn/internal/domain"
)

// SimulationRequest describes a read-only access check for one user and IPv4 target.
type SimulationRequest struct {
	UserID   string
	TargetIP netip.Addr
	// Protocol is optional: "", "tcp", "udp", or "icmp".
	Protocol string
	// Port is 1..65535 when Protocol is "tcp" or "udp", and 0 otherwise.
	Port uint16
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
	ResourceID      string
	ResourceName    string
	SubjectKind     domain.SubjectKind
	SubjectID       string
	SubjectLabel    string
	DepartmentChain []string          `json:",omitempty"`
	ExpiresAt       *time.Time        `json:",omitempty"`
	Ports           []domain.PortRule `json:",omitempty"`
	AccessPrefix    string
	RealPrefix      string `json:",omitempty"`
	PortMatched     bool
	SiteID          string `json:",omitempty"`
	SiteName        string `json:",omitempty"`
	SiteReady       bool
}

// RoutePathInfo explains how traffic to TargetIP exits the gateway.
type RoutePathInfo struct {
	Kind       string                // "direct", "site", "tunnel_blocked", or "none"
	SiteID     string                `json:",omitempty"`
	SiteName   string                `json:",omitempty"`
	Protocol   domain.VPNProtocol    `json:",omitempty"`
	AccessMode domain.SiteAccessMode `json:",omitempty"`
	Mapped     bool                  `json:",omitempty"`
	SiteReady  bool                  `json:",omitempty"`
	MappedHint string                `json:",omitempty"`
}

// DeviceCheck summarizes one non-revoked credential belonging to the target user.
type DeviceCheck struct {
	DeviceID      string
	Name          string
	Protocol      domain.VPNProtocol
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
	AllowedPorts           []domain.PortRule     `json:",omitempty"`
	UserStatus             *SimulationUserStatus `json:",omitempty"`
	MatchedGrants          []MatchedGrant
	RoutePath              RoutePathInfo
	Devices                []DeviceCheck `json:",omitempty"`
	DeviceSummary          DeviceSummary
}

// SimulateAccess evaluates whether req.UserID can reach req.TargetIP (and optional L4 protocol/port)
// under the supplied state at timestamp now, without modifying any state.
func SimulateAccess(state domain.State, req SimulationRequest, now time.Time, isolated []netip.Addr) (SimulationResult, error) {
	if now.IsZero() {
		now = time.Now().UTC()
	}
	if !req.TargetIP.IsValid() || !req.TargetIP.Is4() {
		return SimulationResult{}, fmt.Errorf("请输入有效的 IPv4 目标地址")
	}
	proto := strings.ToLower(strings.TrimSpace(req.Protocol))
	switch proto {
	case "", "icmp":
		if req.Port != 0 {
			return SimulationResult{}, fmt.Errorf("仅 TCP/UDP 协议支持指定端口号")
		}
	case "tcp", "udp":
		if req.Port == 0 {
			return SimulationResult{}, fmt.Errorf("TCP/UDP 协议需要填写 1–65535 端口号")
		}
	default:
		return SimulationResult{}, fmt.Errorf("不支持的协议 %q（仅支持 tcp、udp、icmp 或留空）", req.Protocol)
	}

	userIdx := slices.IndexFunc(state.Users, func(u domain.User) bool { return u.ID == req.UserID && !u.Deleted })
	if userIdx < 0 {
		return SimulationResult{}, fmt.Errorf("账号不存在")
	}
	user := state.Users[userIdx]

	result := SimulationResult{
		UserStatus: &SimulationUserStatus{
			UserID:         user.ID,
			Username:       user.Username,
			DisplayName:    user.DisplayName,
			Enabled:        user.Enabled,
			SourceDisabled: user.SourceDisabled,
			NeedsReview:    user.NeedsReview,
			Deleted:        user.Deleted,
		},
		MatchedGrants: make([]MatchedGrant, 0),
		RoutePath:     RoutePathInfo{Kind: "none"},
	}

	// Build user device readiness and isolation checks.
	isolatedSet := make(map[netip.Addr]bool, len(isolated))
	for _, addr := range isolated {
		isolatedSet[addr] = true
	}
	wgEnabled := state.WireGuard != nil && state.WireGuard.Enabled
	wgChecked := 0
	wgCovered := 0
	for _, d := range state.Devices {
		if d.SiteID != "" || d.UserID != user.ID || d.Revoked {
			continue
		}
		p := d.Protocol.Effective()
		iso := isolatedSet[d.TunnelIP]
		covered := true
		if p == domain.ProtocolWireGuard {
			covered = false
			for _, route := range d.ExportedRoutes {
				if route.Contains(req.TargetIP) {
					covered = true
					break
				}
			}
			if d.Enabled && !d.Pending && wgEnabled {
				result.DeviceSummary.HasWireGuard = true
				wgChecked++
				if covered {
					wgCovered++
				}
			}
		} else if d.Enabled && !d.Pending && state.Instance != nil {
			result.DeviceSummary.HasOpenVPN = true
		}
		if iso {
			result.DeviceSummary.AnyIsolated = true
		}
		result.Devices = append(result.Devices, DeviceCheck{
			DeviceID:      d.ID,
			Name:          d.Name,
			Protocol:      p,
			TunnelIP:      d.TunnelIP.String(),
			Enabled:       d.Enabled && !d.Pending,
			Isolated:      iso,
			RoutesCovered: covered,
		})
	}
	if wgChecked > 0 {
		result.DeviceSummary.WireGuardRoutesCovered = wgCovered == wgChecked
	}

	// Check if target is inside a VPN tunnel pool (blocked unless it is a tunnel-mode dedicated node /32).
	if inTunnelPool(state, req.TargetIP) && !isTunnelModeSiteAddr(state, req.TargetIP) {
		result.RoutePath = RoutePathInfo{Kind: "tunnel_blocked"}
		result.Reason = "拒绝：目标地址位于 VPN 隧道地址池内，平台防火墙禁止客户端之间互访（仅隧道模式专用接入节点 /32 可作为授权目标）"
		if !user.Enabled || user.SourceDisabled {
			result.AccountBlocked = true
		}
		return result, nil
	}

	if !user.Enabled || user.SourceDisabled {
		result.AccountBlocked = true
		result.Reason = "拒绝：目标账号已被停用或被企业目录锁定，所有 VPN 流量均会被防火墙拦截"
		return result, nil
	}

	// Determine active (ready) dedicated sites matching BuildSnapshot semantics.
	readySites := make(map[string]bool)
	for _, d := range state.Devices {
		if d.SiteID == "" || !d.Enabled || d.Pending || d.Revoked {
			continue
		}
		if d.Protocol == domain.ProtocolWireGuard && !wgEnabled {
			continue
		}
		site := state.Sites[d.SiteID]
		if site.Enabled && !site.Deleted {
			readySites[d.SiteID] = true
		}
	}

	// Index user's department inheritance chains (granted ancestor -> leaf user department).
	membership := state.Memberships[user.ID]
	deptChains := make(map[string][]string)
	for _, leaf := range membership.Departments {
		var path []string
		if err := walkDepartments(state.DepartmentParents, leaf, func(id string) {
			path = append(path, id)
		}); err != nil {
			return SimulationResult{}, err
		}
		for i, ancestorID := range path {
			if _, exists := deptChains[ancestorID]; exists {
				continue
			}
			chain := make([]string, 0, i+1)
			for j := i; j >= 0; j-- {
				name := state.DepartmentNames[path[j]]
				if name == "" {
					name = path[j]
				}
				chain = append(chain, name)
			}
			deptChains[ancestorID] = chain
		}
	}
	groupSet := make(map[string]bool, len(membership.Groups))
	for _, g := range membership.Groups {
		groupSet[g] = true
	}

	var (
		l3Open       bool
		l4Matched    bool
		allowedPorts []domain.PortRule
		mappedHint   string
		mappedSite   domain.Site
		unreadySite  *domain.Site
	)

	for _, g := range state.Grants {
		if g.IsExpired(now) {
			continue
		}
		var subjectLabel string
		var chain []string
		switch g.Kind {
		case domain.UserSubject:
			if g.SubjectID != user.ID {
				continue
			}
			subjectLabel = user.Username
			if user.DisplayName != "" && user.DisplayName != user.Username {
				subjectLabel = user.DisplayName + "（" + user.Username + "）"
			}
		case domain.GroupSubject:
			if !groupSet[g.SubjectID] {
				continue
			}
			subjectLabel = state.Groups[g.SubjectID]
			if subjectLabel == "" {
				subjectLabel = g.SubjectID
			}
		case domain.DepartmentSubject:
			c, ok := deptChains[g.SubjectID]
			if !ok {
				continue
			}
			chain = c
			subjectLabel = state.DepartmentNames[g.SubjectID]
			if subjectLabel == "" {
				subjectLabel = g.SubjectID
			}
		default:
			continue
		}

		addrs := state.Resources[g.ResourceID]
		if len(addrs) == 0 {
			continue
		}
		resName := state.ResourceNames[g.ResourceID]
		if resName == "" {
			resName = g.ResourceID
		}
		siteID := state.ResourceSites[g.ResourceID]
		site := state.Sites[siteID]
		siteReady := siteID == "" || readySites[siteID]
		rules := state.ResourcePorts[g.ResourceID]

		for _, real := range addrs {
			access := real
			if siteID != "" {
				var err error
				access, err = site.AccessPrefix(real)
				if err != nil {
					continue
				}
			}
			if !access.Contains(req.TargetIP) {
				// If user queried the real LAN IP behind a mapped site, compute the VPN access IP hint.
				if siteID != "" && len(site.Mappings) > 0 && real.Contains(req.TargetIP) && mappedHint == "" {
					if translated, ok := translateMappedIP(site.Mappings, req.TargetIP); ok {
						mappedHint = translated.String()
						mappedSite = site
					}
				}
				continue
			}

			portMatched := matchPortRules(rules, proto, req.Port)
			mg := MatchedGrant{
				ResourceID:      g.ResourceID,
				ResourceName:    resName,
				SubjectKind:     g.Kind,
				SubjectID:       g.SubjectID,
				SubjectLabel:    subjectLabel,
				DepartmentChain: chain,
				ExpiresAt:       g.ExpiresAt,
				Ports:           slices.Clone(rules),
				AccessPrefix:    access.String(),
				PortMatched:     portMatched,
				SiteID:          siteID,
				SiteName:        site.Name,
				SiteReady:       siteReady,
			}
			if access != real {
				mg.RealPrefix = real.String()
			}
			result.MatchedGrants = append(result.MatchedGrants, mg)

			if !siteReady {
				s := site
				unreadySite = &s
				continue
			}
			if siteID == "" {
				result.RoutePath = RoutePathInfo{Kind: "direct", SiteReady: true}
			} else {
				result.RoutePath = RoutePathInfo{
					Kind:       "site",
					SiteID:     siteID,
					SiteName:   site.Name,
					Protocol:   site.Protocol.Effective(),
					AccessMode: site.AccessMode.Effective(),
					Mapped:     len(site.Mappings) > 0,
					SiteReady:  true,
				}
			}

			if len(rules) == 0 {
				l3Open = true
			} else {
				for _, r := range rules {
					if !slices.Contains(allowedPorts, r) {
						allowedPorts = append(allowedPorts, r)
					}
				}
				if portMatched {
					l4Matched = true
				}
			}
		}
	}

	if len(result.MatchedGrants) == 0 {
		if mappedHint != "" {
			result.RoutePath = RoutePathInfo{
				Kind:       "site",
				SiteID:     mappedSite.ID,
				SiteName:   mappedSite.Name,
				Protocol:   mappedSite.Protocol.Effective(),
				AccessMode: mappedSite.AccessMode.Effective(),
				Mapped:     true,
				SiteReady:  readySites[mappedSite.ID],
				MappedHint: mappedHint,
			}
			result.Reason = fmt.Sprintf("拒绝：目标地址位于地址映射节点「%s」后方，请使用映射后的 VPN 访问地址 %s 访问", mappedSite.Name, mappedHint)
			return result, nil
		}
		result.Reason = "拒绝：该用户未获得包含此目标 IPv4 的有效资源授权"
		return result, nil
	}

	// All matched grants belong to unready sites.
	if result.RoutePath.Kind == "none" && unreadySite != nil {
		result.RoutePath = RoutePathInfo{
			Kind:       "site",
			SiteID:     unreadySite.ID,
			SiteName:   unreadySite.Name,
			Protocol:   unreadySite.Protocol.Effective(),
			AccessMode: unreadySite.AccessMode.Effective(),
			Mapped:     len(unreadySite.Mappings) > 0,
			SiteReady:  false,
		}
		result.Reason = fmt.Sprintf("拒绝：已命中资源授权，但关联接入节点「%s」未启用或尚未签发激活凭证", unreadySite.Name)
		return result, nil
	}

	slices.SortFunc(allowedPorts, func(a, b domain.PortRule) int {
		if c := strings.Compare(a.Protocol, b.Protocol); c != 0 {
			return c
		}
		if a.From != b.From {
			return int(a.From) - int(b.From)
		}
		return int(a.To) - int(b.To)
	})

	switch proto {
	case "":
		if l3Open {
			result.Allowed = true
			result.Reason = "放行：命中全协议与端口资源授权"
		} else {
			result.Allowed = true
			result.PortRestricted = true
			result.AllowedPorts = allowedPorts
			result.Reason = "受限放行：命中资源配置了 L4 端口白名单（未填写协议与端口，请补充协议/端口以做精确核验）"
		}
	case "icmp":
		if l3Open {
			result.Allowed = true
			result.Reason = "放行：命中全协议资源授权（包含 ICMP）"
		} else {
			result.Allowed = false
			result.AllowedPorts = allowedPorts
			result.Reason = "拒绝：目标地址仅放行指定 TCP/UDP 端口，不包含 ICMP"
		}
	case "tcp", "udp":
		if l3Open {
			result.Allowed = true
			result.Reason = fmt.Sprintf("放行：命中全协议与端口资源授权（允许 %s:%d）", proto, req.Port)
		} else if l4Matched {
			result.Allowed = true
			result.AllowedPorts = allowedPorts
			result.Reason = fmt.Sprintf("放行：命中资源 L4 端口规则（允许 %s:%d）", proto, req.Port)
		} else {
			result.Allowed = false
			result.AllowedPorts = allowedPorts
			result.Reason = fmt.Sprintf("拒绝：目标地址已授权，但 %s:%d 不在资源的 L4 端口放行范围内", proto, req.Port)
		}
	}

	if result.Allowed && result.DeviceSummary.HasWireGuard && !result.DeviceSummary.WireGuardRoutesCovered {
		result.Reason += "；提示：该用户 WireGuard 配置的导出路由尚未覆盖此目标，请重新下载并导入配置"
	}
	return result, nil
}

func matchPortRules(rules []domain.PortRule, proto string, port uint16) bool {
	if len(rules) == 0 {
		return true
	}
	if proto == "" {
		return true
	}
	if proto == "icmp" {
		return false
	}
	for _, r := range rules {
		if r.Protocol == proto && port >= r.From && port <= r.To {
			return true
		}
	}
	return false
}

func inTunnelPool(state domain.State, ip netip.Addr) bool {
	if state.Instance != nil && state.Instance.TunnelNetwork.Contains(ip) {
		return true
	}
	if state.WireGuard != nil && state.WireGuard.TunnelNetwork.Contains(ip) {
		return true
	}
	return false
}

func isTunnelModeSiteAddr(state domain.State, ip netip.Addr) bool {
	for _, site := range state.Sites {
		if !site.Deleted && site.AccessMode == domain.SiteAccessTunnel && site.TunnelAddress == ip {
			return true
		}
	}
	return false
}

func translateMappedIP(mappings []domain.PrefixMapping, realIP netip.Addr) (netip.Addr, bool) {
	if !realIP.Is4() {
		return netip.Addr{}, false
	}
	raw := realIP.As4()
	ipVal := binary.BigEndian.Uint32(raw[:])
	for _, m := range mappings {
		if !m.Real.Contains(realIP) || m.Real.Bits() != m.Access.Bits() {
			continue
		}
		bits := m.Real.Bits()
		hostMask := uint32(0)
		if bits < 32 {
			hostMask = (uint32(1) << (32 - bits)) - 1
		}
		accessRaw := m.Access.Masked().Addr().As4()
		accessBase := binary.BigEndian.Uint32(accessRaw[:])
		mapped := accessBase | (ipVal & hostMask)
		var out [4]byte
		binary.BigEndian.PutUint32(out[:], mapped)
		return netip.AddrFrom4(out), true
	}
	return netip.Addr{}, false
}
