package service

import (
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"time"

	accesserr "github.com/goairix/openvpn/internal/domain/access/errors"
	"github.com/goairix/openvpn/internal/domain/access/model"
	"github.com/goairix/openvpn/internal/domain/shared/valueobject"
)

// SimulateAccess evaluates whether req.UserID can reach req.TargetIP (and optional L4 protocol/port)
// under simCtx at timestamp now without modifying any state.
func SimulateAccess(
	simCtx model.SimulationContext,
	req model.SimulationRequest,
	now time.Time,
	isolated []netip.Addr,
) (model.SimulationResult, error) {
	if req.At != nil && !req.At.IsZero() {
		now = req.At.UTC()
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	if !req.TargetIP.IsValid() || (!req.TargetIP.Is4() && !req.TargetIP.Is6()) {
		return model.SimulationResult{}, accesserr.ErrInvalidTargetIP
	}
	proto := strings.ToLower(strings.TrimSpace(req.Protocol))
	if proto == "icmpv6" {
		proto = "icmp"
	}
	switch proto {
	case "", "icmp":
		if req.Port != 0 {
			return model.SimulationResult{}, accesserr.ErrInvalidSimulationProtocol.WithMessage("仅 TCP/UDP 协议支持指定端口号")
		}
	case "tcp", "udp":
		if req.Port == 0 {
			return model.SimulationResult{}, accesserr.ErrInvalidSimulationProtocol.WithMessage("TCP/UDP 协议需要填写 1–65535 端口号")
		}
	default:
		return model.SimulationResult{}, accesserr.ErrInvalidSimulationProtocol.WithMessage(
			fmt.Sprintf("不支持的协议 %q（仅支持 tcp、udp、icmp 或留空）", req.Protocol),
		)
	}

	userIdx := slices.IndexFunc(simCtx.Users, func(u model.SimulationUser) bool { return u.ID == req.UserID && !u.Deleted })
	if userIdx < 0 {
		return model.SimulationResult{}, accesserr.ErrAccountNotFound
	}
	user := simCtx.Users[userIdx]

	result := model.SimulationResult{
		UserStatus: &model.SimulationUserStatus{
			UserID:         user.ID,
			Username:       user.Username,
			DisplayName:    user.DisplayName,
			Enabled:        user.Enabled,
			SourceDisabled: user.SourceDisabled,
			NeedsReview:    user.NeedsReview,
			Deleted:        user.Deleted,
		},
		MatchedGrants: make([]model.MatchedGrant, 0),
		RoutePath:     model.RoutePathInfo{Kind: "none"},
	}

	isolatedSet := make(map[netip.Addr]bool, len(isolated))
	for _, addr := range isolated {
		isolatedSet[addr] = true
	}
	wgEnabled := simCtx.WireGuard != nil && simCtx.WireGuard.Enabled
	wgChecked := 0
	wgCovered := 0
	for _, d := range simCtx.Devices {
		if d.SiteID != "" || d.UserID != user.ID || d.Revoked {
			continue
		}
		p := d.Protocol.Effective()
		iso := isolatedSet[d.TunnelIP]
		covered := true
		if p == valueobject.ProtocolWireGuard {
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
		} else if d.Enabled && !d.Pending && simCtx.OpenVPNConfigured {
			result.DeviceSummary.HasOpenVPN = true
		}
		if iso {
			result.DeviceSummary.AnyIsolated = true
		}
		result.Devices = append(result.Devices, model.DeviceCheck{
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

	if inTunnelPool(simCtx, req.TargetIP) && !isTunnelModeSiteAddr(simCtx, req.TargetIP) {
		result.RoutePath = model.RoutePathInfo{Kind: "tunnel_blocked"}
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

	readySites := readySitesFromContext(simCtx)

	deptChains := make(map[string][]string)
	for _, leaf := range user.Departments {
		var path []string
		if err := walkDepartments(simCtx.DepartmentParents, leaf, func(id string) {
			path = append(path, id)
		}); err != nil {
			return model.SimulationResult{}, err
		}
		for i, ancestorID := range path {
			if _, exists := deptChains[ancestorID]; exists {
				continue
			}
			chain := make([]string, 0, i+1)
			for j := i; j >= 0; j-- {
				name := simCtx.DepartmentNames[path[j]]
				if name == "" {
					name = path[j]
				}
				chain = append(chain, name)
			}
			deptChains[ancestorID] = chain
		}
	}
	groupSet := make(map[string]bool, len(user.Groups))
	for _, g := range user.Groups {
		groupSet[g] = true
	}

	var (
		l3Open            bool
		l4Matched         bool
		icmpAllowed       bool
		allowedPorts      []valueobject.PortRule
		mappedHint        string
		mappedSite        model.SiteView
		unreadySite       *model.SiteView
		conditionRejected string
		anyConditionOK    bool
		stepUpBlocked     bool
		anyStepUpOK       bool
	)
	userStepUpActive := simCtx.ActiveStepUp[user.ID].After(now)

	for _, g := range simCtx.Grants {
		if g.IsExpired(now) {
			continue
		}
		var subjectLabel string
		var chain []string
		switch g.Kind {
		case model.UserSubject:
			if g.SubjectID != user.ID {
				continue
			}
			subjectLabel = user.Username
			if user.DisplayName != "" && user.DisplayName != user.Username {
				subjectLabel = user.DisplayName + "（" + user.Username + "）"
			}
		case model.GroupSubject:
			if !groupSet[g.SubjectID] {
				continue
			}
			subjectLabel = simCtx.Groups[g.SubjectID]
			if subjectLabel == "" {
				subjectLabel = g.SubjectID
			}
		case model.DepartmentSubject:
			c, ok := deptChains[g.SubjectID]
			if !ok {
				continue
			}
			chain = c
			subjectLabel = simCtx.DepartmentNames[g.SubjectID]
			if subjectLabel == "" {
				subjectLabel = g.SubjectID
			}
		default:
			continue
		}

		var (
			targetResourceIDs []string
			groupID           string
			groupName         string
			groupRequireStep  bool
		)
		switch g.TargetKind.Effective() {
		case model.TargetResource:
			targetResourceIDs = []string{g.ResourceID}
		case model.TargetGroup:
			grp, ok := simCtx.ResourceGroups[g.ResourceID]
			if !ok {
				continue
			}
			groupID = grp.ID
			groupName = grp.Name
			if groupName == "" {
				groupName = grp.ID
			}
			groupRequireStep = grp.RequireStepUp
			targetResourceIDs = grp.ResourceIDs
		default:
			continue
		}

		for _, resID := range targetResourceIDs {
			siteID := simCtx.ResourceSites[resID]
			site := simCtx.Sites[siteID]
			addrs := effectiveResourcePrefixes(resID, simCtx.Resources, simCtx.ResourceDomains, simCtx.ResolvedDomains, siteID, site)
			if len(addrs) == 0 {
				continue
			}
			resName := simCtx.ResourceNames[resID]
			if resName == "" {
				resName = resID
			}
			siteReady := siteID == "" || readySites[siteID]
			rules := simCtx.ResourcePorts[resID]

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
					if siteID != "" && len(site.Mappings) > 0 && real.Contains(req.TargetIP) && mappedHint == "" {
						if translated, ok := site.TranslateMappedIP(req.TargetIP); ok {
							mappedHint = translated.String()
							mappedSite = site
						}
					}
					continue
				}

				allowICMP := simCtx.ResourceMetadata[resID].AllowICMP
				portMatched := matchPortRules(rules, proto, req.Port) || (proto == "icmp" && allowICMP)
				condOK, condReason := EvaluateCondition(g.Condition, now, req.SourceIP, simCtx.CountryLookup)
				stepUpReq := simCtx.GlobalRequireStepUp || groupRequireStep || simCtx.ResourceMetadata[resID].RequireStepUp
				mg := model.MatchedGrant{
					ResourceID:       resID,
					ResourceName:     resName,
					GroupID:          groupID,
					GroupName:        groupName,
					SubjectKind:      g.Kind,
					SubjectID:        g.SubjectID,
					SubjectLabel:     subjectLabel,
					DepartmentChain:  chain,
					ExpiresAt:        g.ExpiresAt,
					Ports:            slices.Clone(rules),
					AccessPrefix:     access.String(),
					PortMatched:      portMatched,
					SiteID:           siteID,
					SiteName:         site.Name,
					SiteReady:        siteReady,
					ConditionMatched: condOK,
					ConditionReason:  condReason,
					StepUpRequired:   stepUpReq,
					StepUpActive:     !stepUpReq || userStepUpActive,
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
				if !condOK {
					if conditionRejected == "" {
						conditionRejected = condReason
					}
					continue
				}
				anyConditionOK = true
				if stepUpReq && !userStepUpActive {
					stepUpBlocked = true
					continue
				}
				anyStepUpOK = true
				if siteID == "" {
					result.RoutePath = model.RoutePathInfo{Kind: "direct", SiteReady: true}
				} else {
					result.RoutePath = model.RoutePathInfo{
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
					if allowICMP {
						icmpAllowed = true
					}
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
	}

	if len(result.MatchedGrants) == 0 {
		if mappedHint != "" {
			result.RoutePath = model.RoutePathInfo{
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
		result.Reason = "拒绝：该用户未获得包含此目标地址的有效资源授权"
		return result, nil
	}

	if result.RoutePath.Kind == "none" && unreadySite != nil {
		result.RoutePath = model.RoutePathInfo{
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

	if !anyConditionOK && conditionRejected != "" {
		result.Reason = "拒绝：" + conditionRejected
		return result, nil
	}
	if !anyStepUpOK && stepUpBlocked {
		result.Reason = "拒绝：该资源要求数据面重认证（Step-Up），用户当前缺少有效重认证通行证，请先在个人门户完成验证"
		return result, nil
	}

	slices.SortFunc(allowedPorts, func(a, b valueobject.PortRule) int {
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
		} else if icmpAllowed {
			result.Allowed = true
			result.AllowedPorts = allowedPorts
			result.Reason = "放行：命中资源显式开启的 ICMP/Ping 诊断策略"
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

	if result.Allowed && req.TargetIP.Is6() {
		ovpnV6 := simCtx.OpenVPNConfigured && simCtx.OpenVPNTunnelNetworkV6.IsValid()
		wgV6 := simCtx.WireGuard != nil && simCtx.WireGuard.Enabled && simCtx.WireGuard.TunnelNetworkV6.IsValid()
		if !ovpnV6 && !wgV6 {
			result.Reason += "；提示：OpenVPN 与 WireGuard 均未配置 IPv6 隧道地址池，数据面暂不会下发 IPv6 转发规则"
		}
	}
	if result.Allowed && result.DeviceSummary.HasWireGuard && !result.DeviceSummary.WireGuardRoutesCovered {
		result.Reason += "；提示：该用户 WireGuard 配置的导出路由尚未覆盖此目标，请重新下载并导入配置"
	}
	return result, nil
}

func matchPortRules(rules []valueobject.PortRule, proto string, port uint16) bool {
	if len(rules) == 0 || proto == "" {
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

func inTunnelPool(simCtx model.SimulationContext, ip netip.Addr) bool {
	if simCtx.OpenVPNConfigured && simCtx.OpenVPNTunnelNetwork.Contains(ip) {
		return true
	}
	if simCtx.OpenVPNConfigured && simCtx.OpenVPNTunnelNetworkV6.IsValid() && simCtx.OpenVPNTunnelNetworkV6.Contains(ip) {
		return true
	}
	if simCtx.WireGuard != nil && simCtx.WireGuard.TunnelNetwork.Contains(ip) {
		return true
	}
	if simCtx.WireGuard != nil && simCtx.WireGuard.TunnelNetworkV6.IsValid() && simCtx.WireGuard.TunnelNetworkV6.Contains(ip) {
		return true
	}
	return false
}

func isTunnelModeSiteAddr(simCtx model.SimulationContext, ip netip.Addr) bool {
	for _, site := range simCtx.Sites {
		if !site.Deleted && site.AccessMode == model.SiteAccessTunnel && site.TunnelAddress == ip {
			return true
		}
	}
	return false
}
