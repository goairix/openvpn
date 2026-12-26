package observability

import (
	"context"
	"fmt"
	"strings"
	"time"

	gwapp "github.com/goairix/openvpn/internal/application/gateway/service"
	idapp "github.com/goairix/openvpn/internal/application/identity/service"
	accessmodel "github.com/goairix/openvpn/internal/domain/access/model"
	accessrepo "github.com/goairix/openvpn/internal/domain/access/repository"
	gwmodel "github.com/goairix/openvpn/internal/domain/gateway/model"
	gwport "github.com/goairix/openvpn/internal/domain/gateway/port"
	gwrepo "github.com/goairix/openvpn/internal/domain/gateway/repository"
	idmodel "github.com/goairix/openvpn/internal/domain/identity/model"
	obsmodel "github.com/goairix/openvpn/internal/domain/observability/model"
	obsport "github.com/goairix/openvpn/internal/domain/observability/port"
	obsrepo "github.com/goairix/openvpn/internal/domain/observability/repository"
	sharedport "github.com/goairix/openvpn/internal/domain/shared/port"
	domain "github.com/goairix/openvpn/internal/infrastructure/persistence/statedoc"
	"github.com/goairix/openvpn/internal/infrastructure/persistence/uow"
)

// PlatformOverviewAdapter implements obsport.PlatformOverviewSource by aggregating
// control-plane state and live gateway runtime status strictly filtered by actor RBAC.
type PlatformOverviewAdapter struct {
	committer   *uow.PolicyCommitter
	coordinator *gwapp.PublishCoordinator
	runtime     gwport.RuntimeQueryPort
	directory   *idapp.DirectoryService
	anomalies   obsrepo.AnomalyRepository
	cluster     gwrepo.ClusterRepository
	requests    accessrepo.AccessRequestRepository
	reviews     accessrepo.ReviewRepository
	clock       sharedport.Clock
}

var _ obsport.PlatformOverviewSource = (*PlatformOverviewAdapter)(nil)

// NewPlatformOverviewAdapter constructs a PlatformOverviewAdapter.
func NewPlatformOverviewAdapter(
	committer *uow.PolicyCommitter,
	coordinator *gwapp.PublishCoordinator,
	runtime gwport.RuntimeQueryPort,
	directory *idapp.DirectoryService,
	anomalies obsrepo.AnomalyRepository,
	cluster gwrepo.ClusterRepository,
	requests accessrepo.AccessRequestRepository,
	reviews accessrepo.ReviewRepository,
	clock sharedport.Clock,
) *PlatformOverviewAdapter {
	return &PlatformOverviewAdapter{
		committer:   committer,
		coordinator: coordinator,
		runtime:     runtime,
		directory:   directory,
		anomalies:   anomalies,
		cluster:     cluster,
		requests:    requests,
		reviews:     reviews,
		clock:       clock,
	}
}

// ReadPlatformOverview builds RBAC-clipped service summaries and policy state for actor.
func (a *PlatformOverviewAdapter) ReadPlatformOverview(
	ctx context.Context,
	actor idmodel.User,
	canPublish bool,
) (obsmodel.PlatformOverviewSnapshot, error) {
	now := time.Now().UTC()
	if a.clock != nil {
		now = a.clock.Now().UTC()
	}

	state, err := a.committer.ReadState(ctx)
	if err != nil {
		return obsmodel.PlatformOverviewSnapshot{}, err
	}

	canVPN := actor.Can(idmodel.ModuleVPN)
	canWG := actor.Can(idmodel.ModuleWireGuard)
	canSessions := actor.Can(idmodel.ModuleSessions)
	canSites := actor.Can(idmodel.ModuleSites)
	canAccounts := actor.Can(idmodel.ModuleAccounts)
	canResources := actor.Can(idmodel.ModuleResources)
	canDirectory := actor.Can(idmodel.ModuleDirectory)
	canAudit := actor.Can(idmodel.ModuleAudit)
	isSuper := actor.IsSuperAdmin()
	canDiagnose := canSessions || canVPN

	out := obsmodel.PlatformOverviewSnapshot{
		CanDiagnose: canDiagnose,
		CanPublish:  canPublish,
		Services:    make([]obsmodel.ServiceStatusItem, 0, 12),
	}

	if canVPN || canWG || canSessions {
		if state.Instance != nil && strings.TrimSpace(state.Instance.PublicHost) != "" {
			out.PublicHost = strings.TrimSpace(state.Instance.PublicHost)
		} else if state.WireGuard != nil && strings.TrimSpace(state.WireGuard.PublicHost) != "" {
			out.PublicHost = strings.TrimSpace(state.WireGuard.PublicHost)
		} else if state.IPsec != nil && strings.TrimSpace(state.IPsec.PublicHost) != "" {
			out.PublicHost = strings.TrimSpace(state.IPsec.PublicHost)
		}
	}

	// Best-effort live gateway queries only when actor has permission to inspect them.
	var (
		hasDiag       bool
		diag          gwmodel.GatewayDiagnostics
		hasSessions   bool
		liveSessions  []gwmodel.OpenVPNSession
		hasWGPeers    bool
		liveWGPeers   []gwmodel.WireGuardPeer
		policySummary *obsmodel.PolicySummary
	)

	if canPublish && a.coordinator != nil {
		if raw, pErr := a.coordinator.PolicyOverview(ctx, isSuper); pErr == nil {
			policySummary = parsePolicySummary(raw)
			out.Policy = policySummary
		}
	}
	if a.runtime != nil {
		if canDiagnose && a.runtime.HasDiagnostics() {
			if d, dErr := a.runtime.Diagnostics(ctx); dErr == nil {
				diag = d
				hasDiag = true
			}
		}
		if (canSessions || canVPN || canSites) && a.runtime.HasSessions() {
			if s, sErr := a.runtime.Sessions(ctx); sErr == nil {
				liveSessions = s
				hasSessions = true
			}
		}
		if (canSessions || canWG || canSites) && a.runtime.HasWireGuardPeers() {
			if p, pErr := a.runtime.WireGuardPeers(ctx); pErr == nil {
				liveWGPeers = p
				hasWGPeers = true
			}
		}
	}

	// 1. 网关与防火墙策略
	if canPublish || canDiagnose {
		out.Services = append(out.Services, buildPolicyService(policySummary, hasDiag, diag, canSessions))
	}

	// 2. OpenVPN 服务
	if canVPN || canSessions {
		out.Services = append(out.Services, buildOpenVPNService(state, hasDiag, diag, hasSessions, liveSessions, canVPN))
	}

	// 3. WireGuard 隧道
	if canWG || canSessions {
		out.Services = append(out.Services, buildWireGuardService(state, hasDiag, diag, hasWGPeers, liveWGPeers, now, canWG))
	}

	// 4. IPsec / IKEv2
	if canVPN {
		out.Services = append(out.Services, buildIPsecService(state))
	}

	// 5. 接入节点
	if canSites {
		out.Services = append(out.Services, buildSitesService(state, hasSessions, liveSessions, hasWGPeers, liveWGPeers, now))
	}

	// 6. 用户与终端设备
	if canAccounts {
		out.Services = append(out.Services, buildUsersService(state))
	}

	// 7. 资源与授权
	if canResources {
		var pendingReqs, openReviews int
		if a.requests != nil {
			if page, rErr := a.requests.List(ctx, accessmodel.AccessRequestFilter{
				Status:   accessmodel.RequestPending,
				Page:     1,
				PageSize: 1,
			}); rErr == nil {
				pendingReqs = page.Total
			}
		}
		if a.reviews != nil {
			if campaigns, cErr := a.reviews.ListOpenCampaigns(ctx); cErr == nil {
				openReviews = len(campaigns)
			}
		}
		out.Services = append(out.Services, buildResourcesService(state, now, pendingReqs, openReviews))
	}

	// 8. ZTNA 无客户端应用
	if canResources {
		out.Services = append(out.Services, buildZTNAService(state))
	}

	// 9. 私有 DNS 代理
	if isSuper || canVPN || canSessions {
		out.Services = append(out.Services, buildDNSProxyService(state, canVPN, canSessions))
	}

	// 10. 身份目录同步
	if canDirectory {
		out.Services = append(out.Services, buildDirectoryService(state, a.directory))
	}

	// 11. 安全异常与告警
	if isSuper || canSessions || canAudit {
		openAnomalies := 0
		if a.anomalies != nil {
			if page, aErr := a.anomalies.QueryAnomalies(ctx, obsmodel.AnomalyFilter{
				Status:   obsmodel.AnomalyStatusOpen,
				Page:     1,
				PageSize: 1,
			}); aErr == nil {
				openAnomalies = page.Total
			}
		}
		out.Services = append(out.Services, buildSecurityService(state, openAnomalies, isSuper, canSessions))
	}

	// 12. 集群与灾备 (SuperAdmin only)
	if isSuper {
		var gateways []gwmodel.GatewayNode
		if a.cluster != nil {
			if list, cErr := a.cluster.ListGateways(ctx); cErr == nil {
				gateways = list
			}
		}
		out.Services = append(out.Services, buildClusterBackupService(state, gateways))
	}

	return out, nil
}

func parsePolicySummary(raw map[string]any) *obsmodel.PolicySummary {
	if raw == nil {
		return nil
	}
	ps := &obsmodel.PolicySummary{}
	if v, ok := raw["State"].(string); ok {
		ps.State = v
	}
	if v, ok := raw["DesiredVersion"].(uint64); ok {
		ps.DesiredVersion = v
	}
	if v, ok := raw["Error"].(string); ok {
		ps.Error = v
	}
	switch active := raw["Active"].(type) {
	case gwmodel.PolicyStatus:
		ps.ActiveVersion = active.Version
		ps.IsolatedCount = len(active.Isolated)
	case map[string]any:
		switch v := active["Version"].(type) {
		case uint64:
			ps.ActiveVersion = v
		case int:
			if v > 0 {
				ps.ActiveVersion = uint64(v)
			}
		case float64:
			if v > 0 {
				ps.ActiveVersion = uint64(v)
			}
		}
	}
	return ps
}

func buildPolicyService(policy *obsmodel.PolicySummary, hasDiag bool, diag gwmodel.GatewayDiagnostics, canSessions bool) obsmodel.ServiceStatusItem {
	item := obsmodel.ServiceStatusItem{
		Key:   "policy",
		Name:  "策略与防火墙",
		Route: "sessions",
	}
	if !canSessions {
		item.Route = "openvpn"
	}
	if policy == nil && !hasDiag {
		item.Status = "warning"
		item.Highlights = []obsmodel.ServiceHighlight{{Value: "网关状态未知", Tone: "warning"}}
		return item
	}

	state := ""
	if policy != nil {
		state = policy.State
	}
	switch state {
	case "applied":
		item.Status = "healthy"
		item.Highlights = append(item.Highlights, obsmodel.ServiceHighlight{
			Label: "已生效",
			Value: fmt.Sprintf("v%d", policy.ActiveVersion),
			Tone:  "success",
		})
	case "pending", "config-paused":
		item.Status = "warning"
		label := "发布中"
		if state == "config-paused" {
			label = "转发已暂停"
		}
		item.Highlights = append(item.Highlights, obsmodel.ServiceHighlight{
			Label: label,
			Value: fmt.Sprintf("v%d/%d", policy.ActiveVersion, policy.DesiredVersion),
			Tone:  "warning",
		})
	case "isolated", "revocation-failed", "failed", "unavailable", "degraded":
		item.Status = "error"
		label := "发布异常"
		switch state {
		case "isolated":
			label = "已隔离"
		case "revocation-failed":
			label = "撤权未生效"
		case "unavailable":
			label = "网关不可用"
		case "degraded":
			label = "部分未同步"
		}
		item.Highlights = append(item.Highlights, obsmodel.ServiceHighlight{
			Label: label,
			Value: fmt.Sprintf("v%d/%d", policy.ActiveVersion, policy.DesiredVersion),
			Tone:  "error",
		})
	default:
		if hasDiag {
			item.Status = "healthy"
			if diag.Firewall.Blocked || diag.Firewall.ConfigPaused {
				item.Status = "warning"
			}
			item.Highlights = append(item.Highlights, obsmodel.ServiceHighlight{
				Label: "规则版本",
				Value: fmt.Sprintf("v%d", diag.Firewall.Version),
				Tone:  "success",
			})
		}
	}

	if hasDiag {
		item.Highlights = append(item.Highlights, obsmodel.ServiceHighlight{
			Label: "放行设备",
			Value: fmt.Sprintf("%d", diag.Firewall.AuthorizedDevices),
			Tone:  "default",
		})
		if diag.Firewall.IsolatedCount > 0 {
			item.Status = "warning"
			item.Highlights = append(item.Highlights, obsmodel.ServiceHighlight{
				Label: "隔离",
				Value: fmt.Sprintf("%d", diag.Firewall.IsolatedCount),
				Tone:  "error",
			})
		}
	} else if policy != nil && policy.IsolatedCount > 0 {
		item.Highlights = append(item.Highlights, obsmodel.ServiceHighlight{
			Label: "隔离",
			Value: fmt.Sprintf("%d", policy.IsolatedCount),
			Tone:  "error",
		})
	}
	return item
}

func buildOpenVPNService(
	state domain.State,
	hasDiag bool,
	diag gwmodel.GatewayDiagnostics,
	hasSessions bool,
	liveSessions []gwmodel.OpenVPNSession,
	canVPN bool,
) obsmodel.ServiceStatusItem {
	item := obsmodel.ServiceStatusItem{
		Key:   "openvpn",
		Name:  "OpenVPN 服务",
		Route: "openvpn",
	}
	if !canVPN {
		item.Route = "sessions"
	}
	if state.Instance == nil {
		item.Status = "disabled"
		item.Highlights = []obsmodel.ServiceHighlight{{Label: "状态", Value: "未配置", Tone: "muted"}}
		return item
	}

	proto := strings.ToUpper(strings.TrimSpace(state.Instance.Protocol))
	if proto == "" {
		proto = "UDP"
	}
	item.Status = "healthy"
	if hasDiag {
		if diag.OpenVPN.Ready {
			item.Highlights = append(item.Highlights, obsmodel.ServiceHighlight{
				Label: "运行中",
				Value: fmt.Sprintf("%s :%d", proto, state.Instance.Port),
				Tone:  "success",
			})
		} else {
			item.Status = "error"
			item.Highlights = append(item.Highlights, obsmodel.ServiceHighlight{
				Label: "未就绪",
				Value: fmt.Sprintf("%s :%d", proto, state.Instance.Port),
				Tone:  "error",
			})
		}
	} else {
		item.Status = "warning"
		item.Highlights = append(item.Highlights, obsmodel.ServiceHighlight{
			Label: "已配置",
			Value: fmt.Sprintf("%s :%d", proto, state.Instance.Port),
			Tone:  "warning",
		})
	}

	if hasSessions {
		item.Highlights = append(item.Highlights, obsmodel.ServiceHighlight{
			Label: "在线会话",
			Value: fmt.Sprintf("%d", len(liveSessions)),
			Tone:  "default",
		})
	}
	if hasDiag && diag.OpenVPN.ServerCertExpiry != "" {
		tone := "success"
		if diag.OpenVPN.ServerCertDays < 30 {
			tone = "error"
			item.Status = "error"
		} else if diag.OpenVPN.ServerCertDays < 90 {
			tone = "warning"
			if item.Status == "healthy" {
				item.Status = "warning"
			}
		}
		item.Highlights = append(item.Highlights, obsmodel.ServiceHighlight{
			Label: "证书剩余",
			Value: fmt.Sprintf("%d 天", diag.OpenVPN.ServerCertDays),
			Tone:  tone,
		})
	}
	return item
}

func buildWireGuardService(
	state domain.State,
	hasDiag bool,
	diag gwmodel.GatewayDiagnostics,
	hasPeers bool,
	livePeers []gwmodel.WireGuardPeer,
	now time.Time,
	canWG bool,
) obsmodel.ServiceStatusItem {
	item := obsmodel.ServiceStatusItem{
		Key:   "wireguard",
		Name:  "WireGuard 隧道",
		Route: "wireguard",
	}
	if !canWG {
		item.Route = "sessions"
	}
	if state.WireGuard == nil || !state.WireGuard.Enabled {
		item.Status = "disabled"
		item.Highlights = []obsmodel.ServiceHighlight{{Label: "状态", Value: "未启用", Tone: "muted"}}
		return item
	}

	activeDevices := 0
	for _, d := range state.Devices {
		if d.Protocol.Effective() == domain.ProtocolWireGuard && d.Enabled && !d.Revoked && d.SiteID == "" {
			activeDevices++
		}
	}

	item.Status = "healthy"
	if hasDiag && !diag.WireGuard.InterfacePresent {
		item.Status = "warning"
		item.Highlights = append(item.Highlights, obsmodel.ServiceHighlight{
			Label: "接口未启动",
			Value: fmt.Sprintf("UDP :%d", state.WireGuard.Port),
			Tone:  "warning",
		})
	} else {
		item.Highlights = append(item.Highlights, obsmodel.ServiceHighlight{
			Label: "运行中",
			Value: fmt.Sprintf("UDP :%d", state.WireGuard.Port),
			Tone:  "success",
		})
	}

	if hasPeers {
		online := 0
		for _, p := range livePeers {
			if !p.LastHandshake.IsZero() && now.Sub(p.LastHandshake) <= 3*time.Minute {
				online++
			}
		}
		item.Highlights = append(item.Highlights, obsmodel.ServiceHighlight{
			Label: "活跃 Peer",
			Value: fmt.Sprintf("%d/%d", online, len(livePeers)),
			Tone:  "default",
		})
	} else {
		item.Highlights = append(item.Highlights, obsmodel.ServiceHighlight{
			Label: "设备数",
			Value: fmt.Sprintf("%d", activeDevices),
			Tone:  "default",
		})
	}
	if state.WireGuard.WSTunnelEnabled {
		item.Highlights = append(item.Highlights, obsmodel.ServiceHighlight{
			Label: "WSTunnel",
			Value: fmt.Sprintf(":%d", state.WireGuard.WSTunnelPort),
			Tone:  "success",
		})
	}
	return item
}

func buildIPsecService(state domain.State) obsmodel.ServiceStatusItem {
	item := obsmodel.ServiceStatusItem{
		Key:   "ipsec",
		Name:  "IPsec / IKEv2",
		Route: "openvpn",
	}
	if state.IPsec == nil || !state.IPsec.Enabled {
		item.Status = "disabled"
		item.Highlights = []obsmodel.ServiceHighlight{{Label: "状态", Value: "未启用", Tone: "muted"}}
		return item
	}
	item.Status = "healthy"
	ikePort := state.IPsec.IKEPort
	if ikePort == 0 {
		ikePort = 500
	}
	nattPort := state.IPsec.NATTPort
	if nattPort == 0 {
		nattPort = 4500
	}
	item.Highlights = append(item.Highlights, obsmodel.ServiceHighlight{
		Label: "已启用",
		Value: fmt.Sprintf("UDP %d/%d", ikePort, nattPort),
		Tone:  "success",
	})
	if state.IPsec.TunnelNetwork.IsValid() {
		item.Highlights = append(item.Highlights, obsmodel.ServiceHighlight{
			Label: "网段",
			Value: state.IPsec.TunnelNetwork.String(),
			Tone:  "default",
		})
	}
	return item
}

func buildSitesService(
	state domain.State,
	hasSessions bool,
	liveSessions []gwmodel.OpenVPNSession,
	hasWGPeers bool,
	liveWGPeers []gwmodel.WireGuardPeer,
	now time.Time,
) obsmodel.ServiceStatusItem {
	item := obsmodel.ServiceStatusItem{
		Key:   "sites",
		Name:  "接入节点",
		Route: "access-nodes",
	}
	total, enabled := 0, 0
	for _, s := range state.Sites {
		if s.Deleted {
			continue
		}
		total++
		if s.Enabled {
			enabled++
		}
	}
	if total == 0 {
		item.Status = "disabled"
		item.Highlights = []obsmodel.ServiceHighlight{{Label: "节点", Value: "未配置", Tone: "muted"}}
		return item
	}

	ovpnOnline := map[string]bool{}
	for _, sess := range liveSessions {
		ovpnOnline[sess.CommonName] = true
	}
	wgOnline := map[string]bool{}
	for _, p := range liveWGPeers {
		if !p.LastHandshake.IsZero() && now.Sub(p.LastHandshake) <= 3*time.Minute {
			wgOnline[p.DeviceID] = true
		}
	}
	siteOnline := map[string]bool{}
	for _, d := range state.Devices {
		if d.SiteID == "" || d.Revoked || !d.Enabled {
			continue
		}
		if d.Protocol.Effective() == domain.ProtocolWireGuard {
			if wgOnline[d.ID] {
				siteOnline[d.SiteID] = true
			}
		} else if ovpnOnline[d.ID] {
			siteOnline[d.SiteID] = true
		}
	}

	onlineCount := 0
	for id, s := range state.Sites {
		if !s.Deleted && s.Enabled && siteOnline[id] {
			onlineCount++
		}
	}

	item.Status = "healthy"
	if hasSessions || hasWGPeers {
		tone := "success"
		if enabled > 0 && onlineCount < enabled {
			item.Status = "warning"
			tone = "warning"
		}
		item.Highlights = append(item.Highlights, obsmodel.ServiceHighlight{
			Label: "在线",
			Value: fmt.Sprintf("%d/%d", onlineCount, enabled),
			Tone:  tone,
		})
	} else {
		item.Highlights = append(item.Highlights, obsmodel.ServiceHighlight{
			Label: "已启用",
			Value: fmt.Sprintf("%d/%d", enabled, total),
			Tone:  "default",
		})
	}
	if len(state.SiteRoutes) > 0 {
		enabledRoutes := 0
		for _, r := range state.SiteRoutes {
			if r.Enabled {
				enabledRoutes++
			}
		}
		item.Highlights = append(item.Highlights, obsmodel.ServiceHighlight{
			Label: "互联路由",
			Value: fmt.Sprintf("%d", enabledRoutes),
			Tone:  "default",
		})
	}
	return item
}

func buildUsersService(state domain.State) obsmodel.ServiceStatusItem {
	item := obsmodel.ServiceStatusItem{
		Key:   "users",
		Name:  "用户与设备",
		Route: "users",
	}
	enabledUsers, disabledUsers, reviewUsers := 0, 0, 0
	for _, u := range state.Users {
		if u.Deleted {
			continue
		}
		if u.NeedsReview {
			reviewUsers++
		}
		if u.Enabled && !u.SourceDisabled {
			enabledUsers++
		} else {
			disabledUsers++
		}
	}
	activeDevices := 0
	for _, d := range state.Devices {
		if d.SiteID == "" && d.Enabled && !d.Revoked {
			activeDevices++
		}
	}

	item.Status = "healthy"
	item.Highlights = append(item.Highlights,
		obsmodel.ServiceHighlight{Label: "启用账号", Value: fmt.Sprintf("%d", enabledUsers), Tone: "success"},
		obsmodel.ServiceHighlight{Label: "活跃设备", Value: fmt.Sprintf("%d", activeDevices), Tone: "default"},
	)
	if reviewUsers > 0 {
		item.Status = "warning"
		item.Highlights = append(item.Highlights, obsmodel.ServiceHighlight{
			Label: "待复核",
			Value: fmt.Sprintf("%d", reviewUsers),
			Tone:  "warning",
		})
	} else if disabledUsers > 0 {
		item.Highlights = append(item.Highlights, obsmodel.ServiceHighlight{
			Label: "停用",
			Value: fmt.Sprintf("%d", disabledUsers),
			Tone:  "muted",
		})
	}
	return item
}

func buildResourcesService(state domain.State, now time.Time, pendingReqs, openReviews int) obsmodel.ServiceStatusItem {
	item := obsmodel.ServiceStatusItem{
		Key:   "resources",
		Name:  "资源与授权",
		Route: "resources",
	}
	activeGrants := 0
	for _, g := range state.Grants {
		if !g.IsExpired(now) {
			activeGrants++
		}
	}
	item.Status = "healthy"
	item.Highlights = append(item.Highlights,
		obsmodel.ServiceHighlight{Label: "资源", Value: fmt.Sprintf("%d", len(state.Resources)), Tone: "success"},
		obsmodel.ServiceHighlight{Label: "有效授权", Value: fmt.Sprintf("%d", activeGrants), Tone: "default"},
	)
	if pendingReqs > 0 {
		item.Status = "warning"
		item.Route = "governance"
		item.Highlights = append(item.Highlights, obsmodel.ServiceHighlight{
			Label: "待审批",
			Value: fmt.Sprintf("%d", pendingReqs),
			Tone:  "warning",
		})
	}
	if openReviews > 0 {
		item.Highlights = append(item.Highlights, obsmodel.ServiceHighlight{
			Label: "复核中",
			Value: fmt.Sprintf("%d", openReviews),
			Tone:  "warning",
		})
	}
	return item
}

func buildZTNAService(state domain.State) obsmodel.ServiceStatusItem {
	item := obsmodel.ServiceStatusItem{
		Key:   "ztna",
		Name:  "ZTNA 应用代理",
		Route: "resources",
	}
	if len(state.ZTNAApps) == 0 {
		item.Status = "disabled"
		item.Highlights = []obsmodel.ServiceHighlight{{Label: "应用", Value: "未配置", Tone: "muted"}}
		return item
	}
	enabled := 0
	for _, app := range state.ZTNAApps {
		if app.Enabled {
			enabled++
		}
	}
	if enabled == 0 {
		item.Status = "disabled"
	} else {
		item.Status = "healthy"
	}
	item.Highlights = append(item.Highlights, obsmodel.ServiceHighlight{
		Label: "已启用",
		Value: fmt.Sprintf("%d/%d", enabled, len(state.ZTNAApps)),
		Tone:  "success",
	})
	return item
}

func buildDNSProxyService(state domain.State, canVPN, canSessions bool) obsmodel.ServiceStatusItem {
	item := obsmodel.ServiceStatusItem{
		Key:   "dns_proxy",
		Name:  "私有 DNS 代理",
		Route: "openvpn",
	}
	if !canVPN && canSessions {
		item.Route = "sessions"
	}
	if state.DNSProxy == nil || !state.DNSProxy.Enabled {
		item.Status = "disabled"
		item.Highlights = []obsmodel.ServiceHighlight{{Label: "状态", Value: "未启用", Tone: "muted"}}
		return item
	}
	port := state.DNSProxy.ListenPort
	if port == 0 {
		port = 5353
	}
	item.Status = "healthy"
	item.Highlights = append(item.Highlights,
		obsmodel.ServiceHighlight{Label: "运行中", Value: fmt.Sprintf(":%d", port), Tone: "success"},
		obsmodel.ServiceHighlight{Label: "私有域", Value: fmt.Sprintf("%d 个", len(state.DNSProxy.PrivateDomains)), Tone: "default"},
	)
	return item
}

func buildDirectoryService(state domain.State, dirSvc *idapp.DirectoryService) obsmodel.ServiceStatusItem {
	item := obsmodel.ServiceStatusItem{
		Key:   "directory",
		Name:  "身份目录集成",
		Route: "directory",
	}
	ldapConfigured := len(state.LDAPConfiguration) > 0
	cloudEnabled := 0
	for _, c := range state.CloudDirectories {
		if c.Enabled {
			cloudEnabled++
		}
	}
	scimEnabled := state.SCIM != nil && state.SCIM.Enabled

	if !ldapConfigured && cloudEnabled == 0 && !scimEnabled {
		item.Status = "disabled"
		item.Highlights = []obsmodel.ServiceHighlight{{Label: "状态", Value: "未配置", Tone: "muted"}}
		return item
	}

	item.Status = "healthy"
	if ldapConfigured {
		tone := "success"
		val := "已配置"
		if dirSvc != nil {
			st := dirSvc.SyncStatus()
			if st.LastError != "" {
				item.Status = "warning"
				tone = "warning"
				val = "同步异常"
			} else if st.LastSuccessAt != "" {
				val = "同步正常"
			}
		}
		item.Highlights = append(item.Highlights, obsmodel.ServiceHighlight{Label: "LDAP", Value: val, Tone: tone})
	}
	if cloudEnabled > 0 {
		item.Highlights = append(item.Highlights, obsmodel.ServiceHighlight{
			Label: "云目录",
			Value: fmt.Sprintf("%d 个", cloudEnabled),
			Tone:  "success",
		})
	}
	if scimEnabled {
		item.Highlights = append(item.Highlights, obsmodel.ServiceHighlight{
			Label: "SCIM",
			Value: "已启用",
			Tone:  "success",
		})
	}
	return item
}

func buildSecurityService(state domain.State, openAnomalies int, isSuper, canSessions bool) obsmodel.ServiceStatusItem {
	item := obsmodel.ServiceStatusItem{
		Key:   "security",
		Name:  "安全与异常监测",
		Route: "security",
	}
	if !isSuper {
		item.Route = "sessions"
	}

	item.Status = "healthy"
	if openAnomalies > 0 {
		item.Status = "warning"
		item.Highlights = append(item.Highlights, obsmodel.ServiceHighlight{
			Label: "待处理异常",
			Value: fmt.Sprintf("%d", openAnomalies),
			Tone:  "warning",
		})
	} else {
		item.Highlights = append(item.Highlights, obsmodel.ServiceHighlight{
			Label: "异常",
			Value: "0",
			Tone:  "success",
		})
	}

	if isSuper {
		enabledHooks := 0
		for _, h := range state.Alerts {
			if h.Enabled {
				enabledHooks++
			}
		}
		item.Highlights = append(item.Highlights, obsmodel.ServiceHighlight{
			Label: "告警通道",
			Value: fmt.Sprintf("%d", enabledHooks),
			Tone:  "default",
		})
		if state.SecurityPolicy.RequireAdminMFA {
			item.Highlights = append(item.Highlights, obsmodel.ServiceHighlight{
				Label: "2FA",
				Value: "强制",
				Tone:  "success",
			})
		}
	} else if canSessions && state.FlowAudit != nil && state.FlowAudit.Mode != "" && state.FlowAudit.Mode != "off" {
		item.Highlights = append(item.Highlights, obsmodel.ServiceHighlight{
			Label: "流审计",
			Value: state.FlowAudit.Mode,
			Tone:  "default",
		})
	}
	return item
}

func buildClusterBackupService(state domain.State, gateways []gwmodel.GatewayNode) obsmodel.ServiceStatusItem {
	item := obsmodel.ServiceStatusItem{
		Key:   "cluster",
		Name:  "集群与备份灾备",
		Route: "gateways",
	}
	enabledGW, healthyGW := 0, 0
	for _, g := range gateways {
		if !g.Enabled {
			continue
		}
		enabledGW++
		if g.Status == "" || g.Status == "healthy" || g.Status == "online" || g.Status == "unknown" {
			healthyGW++
		}
	}
	item.Status = "healthy"
	if enabledGW > 0 {
		tone := "success"
		if healthyGW < enabledGW {
			item.Status = "warning"
			tone = "warning"
		}
		item.Highlights = append(item.Highlights, obsmodel.ServiceHighlight{
			Label: "网关节点",
			Value: fmt.Sprintf("%d/%d", healthyGW, enabledGW),
			Tone:  tone,
		})
	} else {
		item.Highlights = append(item.Highlights, obsmodel.ServiceHighlight{
			Label: "部署模式",
			Value: "单网关",
			Tone:  "default",
		})
	}

	backupEnabled := state.Backup != nil && state.Backup.Enabled && state.Backup.Schedule != "" && state.Backup.Schedule != "off"
	if backupEnabled {
		sched := "每日"
		if state.Backup.Schedule == "weekly" {
			sched = "每周"
		}
		item.Highlights = append(item.Highlights, obsmodel.ServiceHighlight{
			Label: "自动备份",
			Value: sched,
			Tone:  "success",
		})
	} else {
		item.Highlights = append(item.Highlights, obsmodel.ServiceHighlight{
			Label: "自动备份",
			Value: "未启用",
			Tone:  "muted",
		})
	}
	return item
}
