package model

import (
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"time"

	sharederr "github.com/goairix/openvpn/internal/domain/shared/errors"
)

const (
	DefaultMeshCIDRV4 = "100.127.0.0/16"
	DefaultMeshCIDRV6 = "fd00:b0::/48"
	DefaultMeshPort   = uint16(51821)
	DefaultMeshMTU    = 1420

	ExitTargetGatewayNAT = "gateway_nat"
	ExitTargetSiteEgress = "site_egress"

	PBRMatchDomainSuffix = "domain_suffix"
	PBRMatchGeoIPCountry = "geoip_country"
	PBRMatchCIDR         = "cidr"
	PBRMatchDefault      = "default"

	PBRActionDirect      = "direct"
	PBRActionExitProfile = "exit_profile"
	PBRActionBlock       = "block"

	MinExitTableID = 101
	MaxExitTableID = 249

	LinkKindMesh = "mesh"
	LinkKindSite = "site"
	LinkKindExit = "exit"
)

// MeshBackboneConfig governs the Gateway-to-Gateway WireGuard encrypted mesh backbone (wg-mesh).
type MeshBackboneConfig struct {
	Enabled    bool   `json:"Enabled"`
	CIDRV4     string `json:"CIDRV4"`
	CIDRV6     string `json:"CIDRV6,omitempty"`
	ListenPort uint16 `json:"ListenPort"`
	MTU        int    `json:"MTU"`
}

// NormalizeAndValidate canonicalizes and validates MeshBackboneConfig.
func (c *MeshBackboneConfig) NormalizeAndValidate() error {
	c.CIDRV4 = strings.TrimSpace(c.CIDRV4)
	if c.CIDRV4 == "" {
		c.CIDRV4 = DefaultMeshCIDRV4
	}
	p4, err := netip.ParsePrefix(c.CIDRV4)
	if err != nil || !p4.Addr().Is4() || p4.Bits() > 24 {
		return sharederr.ErrValidation.WithMessage("骨干 IPv4 网段无效（须为前缀长度 <= /24 的合法 IPv4 CIDR）")
	}
	c.CIDRV4 = p4.Masked().String()

	c.CIDRV6 = strings.TrimSpace(c.CIDRV6)
	if c.CIDRV6 != "" {
		p6, err := netip.ParsePrefix(c.CIDRV6)
		if err != nil || !p6.Addr().Is6() || p6.Bits() > 64 {
			return sharederr.ErrValidation.WithMessage("骨干 IPv6 网段无效（须为前缀长度 <= /64 的合法 IPv6 CIDR）")
		}
		c.CIDRV6 = p6.Masked().String()
	}
	if c.ListenPort == 0 {
		c.ListenPort = DefaultMeshPort
	}
	if c.ListenPort < 1024 {
		return sharederr.ErrValidation.WithMessage("wg-mesh 监听端口须在 1024–65535 之间")
	}
	if c.MTU == 0 {
		c.MTU = DefaultMeshMTU
	}
	if c.MTU < 1280 || c.MTU > 9000 {
		return sharederr.ErrValidation.WithMessage("wg-mesh MTU 须在 1280–9000 之间")
	}
	return nil
}

// ExitProfile defines one named public-internet egress endpoint (local gateway NAT or remote via wg-mesh).
type ExitProfile struct {
	ID           string `json:"ID"`
	Name         string `json:"Name"`
	GatewayID    string `json:"GatewayID"`
	TargetType   string `json:"TargetType"` // "gateway_nat" or "site_egress"
	SiteID       string `json:"SiteID,omitempty"`
	RouteTableID int    `json:"RouteTableID"` // unique in [101, 249]
	FWMark       uint32 `json:"FWMark"`       // unique mark, default 0x100 + (RouteTableID - 100)
	EnableIPv6   bool   `json:"EnableIPv6"`
	Priority     int    `json:"Priority"`
	FallbackID   string `json:"FallbackID,omitempty"`
	ProbeTarget  string `json:"ProbeTarget,omitempty"` // optional TCP host:port health probe
	Enabled      bool   `json:"Enabled"`
	Description  string `json:"Description,omitempty"`
}

// NormalizeAndValidate checks ExitProfile invariants.
func (e *ExitProfile) NormalizeAndValidate() error {
	e.ID = strings.ToLower(strings.TrimSpace(e.ID))
	e.Name = strings.TrimSpace(e.Name)
	e.GatewayID = strings.ToLower(strings.TrimSpace(e.GatewayID))
	e.TargetType = strings.ToLower(strings.TrimSpace(e.TargetType))
	e.SiteID = strings.TrimSpace(e.SiteID)
	e.FallbackID = strings.ToLower(strings.TrimSpace(e.FallbackID))
	e.ProbeTarget = strings.TrimSpace(e.ProbeTarget)
	e.Description = strings.TrimSpace(e.Description)

	if e.ID != "" && !edgeSlugPattern.MatchString(e.ID) {
		return sharederr.ErrValidation.WithMessage("出口 ID 仅支持小写字母、数字、横线与下划线")
	}
	if e.Name == "" || len(e.Name) > 80 {
		return sharederr.ErrValidation.WithMessage("出口名称不能为空且不超过 80 字符")
	}
	if e.GatewayID == "" {
		e.GatewayID = "default"
	}
	if e.TargetType == "" {
		e.TargetType = ExitTargetGatewayNAT
	}
	if e.TargetType != ExitTargetGatewayNAT && e.TargetType != ExitTargetSiteEgress {
		return sharederr.ErrValidation.WithMessage("出口类型仅支持 gateway_nat 或 site_egress")
	}
	if e.TargetType == ExitTargetSiteEgress && e.SiteID == "" {
		return sharederr.ErrValidation.WithMessage("站点出口类型必须指定目标接入节点 SiteID")
	}
	if e.RouteTableID != 0 && (e.RouteTableID < MinExitTableID || e.RouteTableID > MaxExitTableID) {
		return sharederr.ErrValidation.WithMessage(fmt.Sprintf("策略路由表号须在 %d–%d 之间", MinExitTableID, MaxExitTableID))
	}
	if e.FWMark == 0x1ff {
		return sharederr.ErrValidation.WithMessage("FWMark 0x1ff 为内置阻断保留标记，请使用其他值或留空自动分配")
	}
	if e.Priority <= 0 {
		e.Priority = 100
	}
	if e.FallbackID != "" && e.FallbackID == e.ID {
		return sharederr.ErrValidation.WithMessage("备用出口不能指向自身")
	}
	if e.ProbeTarget != "" {
		if err := ValidateSafeHostPort(e.ProbeTarget, false); err != nil {
			return sharederr.ErrValidation.WithMessage("健康探测目标无效: " + err.Error())
		}
	}
	if len(e.Description) > 256 {
		e.Description = e.Description[:256]
	}
	return nil
}

// AllocateExitTableAndMark assigns the lowest unused RouteTableID in [101, 249] and matching FWMark.
func AllocateExitTableAndMark(existing []ExitProfile) (int, uint32, error) {
	usedTable := make(map[int]bool, len(existing))
	usedMark := make(map[uint32]bool, len(existing))
	for _, ep := range existing {
		usedTable[ep.RouteTableID] = true
		usedMark[ep.FWMark] = true
	}
	for tbl := MinExitTableID; tbl <= MaxExitTableID; tbl++ {
		mark := uint32(0x100 + (tbl - 100))
		if !usedTable[tbl] && !usedMark[mark] {
			return tbl, mark, nil
		}
	}
	return 0, 0, sharederr.ErrConflict.WithMessage("命名出口策略路由表号已耗尽（上限 149 个）")
}

// EgressRouteRule defines one priority-ordered gateway-level Policy-Based Routing rule.
type EgressRouteRule struct {
	ID            string   `json:"ID"`
	Priority      int      `json:"Priority"`
	Name          string   `json:"Name"`
	MatchType     string   `json:"MatchType"`   // "domain_suffix", "geoip_country", "cidr", "default"
	MatchValues   []string `json:"MatchValues"` // e.g. [".openai.com", ".github.com"] or ["US", "SG"] or ["1.1.1.0/24"]
	Users         []string `json:"Users,omitempty"`
	Departments   []string `json:"Departments,omitempty"`
	Groups        []string `json:"Groups,omitempty"`
	Action        string   `json:"Action"` // "direct", "exit_profile", "block"
	ExitProfileID string   `json:"ExitProfileID,omitempty"`
	Enabled       bool     `json:"Enabled"`
	Description   string   `json:"Description,omitempty"`
}

// NormalizeAndValidate checks an EgressRouteRule and prevents private CIDR rules from bypassing resource grants.
func (r *EgressRouteRule) NormalizeAndValidate() error {
	r.ID = strings.ToLower(strings.TrimSpace(r.ID))
	r.Name = strings.TrimSpace(r.Name)
	r.MatchType = strings.ToLower(strings.TrimSpace(r.MatchType))
	r.Action = strings.ToLower(strings.TrimSpace(r.Action))
	r.ExitProfileID = strings.ToLower(strings.TrimSpace(r.ExitProfileID))
	r.Description = strings.TrimSpace(r.Description)

	if r.ID != "" && !edgeSlugPattern.MatchString(r.ID) {
		return sharederr.ErrValidation.WithMessage("策略路由规则 ID 格式无效")
	}
	if r.Name == "" || len(r.Name) > 80 {
		return sharederr.ErrValidation.WithMessage("策略路由规则名称不能为空且不超过 80 字符")
	}
	if r.Priority <= 0 || r.Priority > 10000 {
		return sharederr.ErrValidation.WithMessage("规则优先级须在 1–10000 之间")
	}

	cleaned := make([]string, 0, len(r.MatchValues))
	for _, raw := range r.MatchValues {
		v := strings.TrimSpace(raw)
		if v == "" {
			continue
		}
		switch r.MatchType {
		case PBRMatchDomainSuffix:
			v = strings.TrimSuffix(strings.ToLower(v), ".")
			v = strings.TrimPrefix(v, "*.")
			if strings.ContainsAny(v, ":/\\ \t*?!") || len(v) < 2 {
				return sharederr.ErrValidation.WithMessage(fmt.Sprintf("域名后缀 %q 格式无效", raw))
			}
			cleaned = append(cleaned, v)
		case PBRMatchGeoIPCountry:
			v = strings.ToUpper(v)
			if len(v) != 2 {
				return sharederr.ErrValidation.WithMessage(fmt.Sprintf("GeoIP 国家代码 %q 须为 2 位 ISO 字母（如 US、CN）", raw))
			}
			cleaned = append(cleaned, v)
		case PBRMatchCIDR:
			p, err := netip.ParsePrefix(v)
			if err != nil {
				addr, aerr := netip.ParseAddr(v)
				if aerr != nil {
					return sharederr.ErrValidation.WithMessage(fmt.Sprintf("目标 CIDR %q 格式无效", raw))
				}
				p = netip.PrefixFrom(addr.Unmap(), addr.Unmap().BitLen())
			}
			if IsPrivateOrReservedPrefix(p) {
				return sharederr.ErrValidation.WithMessage(fmt.Sprintf("禁止在出口策略路由中配置私网保留网段 %s（内网访问必须走资源授权）", p))
			}
			cleaned = append(cleaned, p.Masked().String())
		case PBRMatchDefault:
		default:
			return sharederr.ErrValidation.WithMessage("匹配维度仅支持 domain_suffix、geoip_country、cidr 或 default")
		}
	}
	if r.MatchType != PBRMatchDefault && len(cleaned) == 0 {
		return sharederr.ErrValidation.WithMessage("非默认分流规则必须至少填写一个匹配值")
	}
	slices.Sort(cleaned)
	r.MatchValues = slices.Compact(cleaned)
	r.Users = normalizeIDList(r.Users)
	r.Departments = normalizeIDList(r.Departments)
	r.Groups = normalizeIDList(r.Groups)

	switch r.Action {
	case PBRActionDirect, PBRActionBlock:
		r.ExitProfileID = ""
	case PBRActionExitProfile:
		if r.ExitProfileID == "" {
			return sharederr.ErrValidation.WithMessage("指定出口动作必须选择目标 ExitProfileID")
		}
	default:
		return sharederr.ErrValidation.WithMessage("路由动作仅支持 direct、exit_profile 或 block")
	}
	return nil
}

// IsPrivateOrReservedPrefix reports whether p overlaps any RFC 1918, CGNAT, loopback,
// link-local, unspecified, reserved, NAT64, multicast, or ULA range (including supernets covering them).
func IsPrivateOrReservedPrefix(p netip.Prefix) bool {
	if !p.IsValid() {
		return true
	}
	p = p.Masked()
	if p.Addr().Is4In6() {
		v4 := p.Addr().Unmap()
		bits := p.Bits() - 96
		if bits < 0 {
			return true
		}
		p = netip.PrefixFrom(v4, bits).Masked()
	}
	if p.Addr().Is4() {
		for _, r := range reservedIPv4Prefixes {
			if r.Overlaps(p) {
				return true
			}
		}
		return false
	}
	for _, r := range reservedIPv6Prefixes {
		if r.Overlaps(p) {
			return true
		}
	}
	return false
}

var (
	reservedIPv4Prefixes = []netip.Prefix{
		netip.MustParsePrefix("0.0.0.0/8"),
		netip.MustParsePrefix("10.0.0.0/8"),
		netip.MustParsePrefix("100.64.0.0/10"),
		netip.MustParsePrefix("127.0.0.0/8"),
		netip.MustParsePrefix("169.254.0.0/16"),
		netip.MustParsePrefix("172.16.0.0/12"),
		netip.MustParsePrefix("192.168.0.0/16"),
		netip.MustParsePrefix("224.0.0.0/4"),
		netip.MustParsePrefix("240.0.0.0/4"),
	}
	reservedIPv6Prefixes = []netip.Prefix{
		netip.MustParsePrefix("::/128"),
		netip.MustParsePrefix("::1/128"),
		netip.MustParsePrefix("64:ff9b::/96"),
		netip.MustParsePrefix("fc00::/7"),
		netip.MustParsePrefix("fe80::/10"),
		netip.MustParsePrefix("ff00::/8"),
	}
)

// SLAPolicy configures active link probing thresholds and hysteresis cooldown for smart failover.
type SLAPolicy struct {
	Enabled             bool    `json:"Enabled"`
	ProbeIntervalSec    int     `json:"ProbeIntervalSec"`
	RTTThresholdMs      int     `json:"RTTThresholdMs"`
	LossThresholdPct    float64 `json:"LossThresholdPct"`
	ConsecutiveFailures int     `json:"ConsecutiveFailures"`
	ConsecutiveHealthy  int     `json:"ConsecutiveHealthy"`
	CooldownSec         int     `json:"CooldownSec"`
	AutoFailback        bool    `json:"AutoFailback"`
	FailbackMarginPct   int     `json:"FailbackMarginPct"` // primary must be at least N% better than standby RTT
	RetentionDays       int     `json:"RetentionDays"`
}

// NormalizeAndValidate applies safe defaults and checks SLAPolicy bounds.
func (p *SLAPolicy) NormalizeAndValidate() error {
	if p.ProbeIntervalSec <= 0 {
		p.ProbeIntervalSec = 10
	}
	if p.ProbeIntervalSec < 5 || p.ProbeIntervalSec > 300 {
		return sharederr.ErrValidation.WithMessage("链路探测周期须在 5–300 秒之间")
	}
	if p.RTTThresholdMs <= 0 {
		p.RTTThresholdMs = 300
	}
	if p.RTTThresholdMs < 20 || p.RTTThresholdMs > 5000 {
		return sharederr.ErrValidation.WithMessage("高延迟劣化阈值须在 20–5000 ms 之间")
	}
	if p.LossThresholdPct <= 0 {
		p.LossThresholdPct = 5.0
	}
	if p.LossThresholdPct < 0.5 || p.LossThresholdPct > 100 {
		return sharederr.ErrValidation.WithMessage("丢包劣化阈值须在 0.5%–100% 之间")
	}
	if p.ConsecutiveFailures <= 0 {
		p.ConsecutiveFailures = 3
	}
	if p.ConsecutiveFailures > 20 {
		return sharederr.ErrValidation.WithMessage("连续劣化采样次数不能超过 20")
	}
	if p.ConsecutiveHealthy <= 0 {
		p.ConsecutiveHealthy = 5
	}
	if p.ConsecutiveHealthy > 30 {
		return sharederr.ErrValidation.WithMessage("连续健康回切次数不能超过 30")
	}
	if p.CooldownSec <= 0 {
		p.CooldownSec = 120
	}
	if p.CooldownSec < 10 || p.CooldownSec > 3600 {
		return sharederr.ErrValidation.WithMessage("防抖冷却期须在 10–3600 秒之间")
	}
	if p.FailbackMarginPct < 0 || p.FailbackMarginPct > 80 {
		return sharederr.ErrValidation.WithMessage("回切延迟裕量须在 0%–80% 之间")
	}
	if p.RetentionDays <= 0 {
		p.RetentionDays = 7
	}
	if p.RetentionDays > 90 {
		return sharederr.ErrValidation.WithMessage("链路质量采样保留天数不能超过 90 天")
	}
	return nil
}

// LinkQualitySample stores one gateway-measured RTT, jitter, and packet loss observation.
type LinkQualitySample struct {
	ID         int64     `json:"ID"`
	GatewayID  string    `json:"GatewayID"`
	TargetKind string    `json:"TargetKind"` // "mesh", "site", "exit"
	TargetID   string    `json:"TargetID"`
	TargetAddr string    `json:"TargetAddr"`
	SampledAt  time.Time `json:"SampledAt"`
	RTTMs      float64   `json:"RTTMs"`
	JitterMs   float64   `json:"JitterMs"`
	LossPct    float64   `json:"LossPct"`
	Reachable  bool      `json:"Reachable"`
	Status     string    `json:"Status"` // "healthy", "degraded", "down"
}

// LinkFailoverEvent records one automatic or manual SD-WAN route switch event.
type LinkFailoverEvent struct {
	ID        int64     `json:"ID"`
	CreatedAt time.Time `json:"CreatedAt"`
	Scope     string    `json:"Scope"` // e.g. "exit:exit-hk", "site_ha:grp-hq", "mesh:default"
	FromID    string    `json:"FromID"`
	ToID      string    `json:"ToID"`
	Kind      string    `json:"Kind"` // "failover", "failback", "manual"
	Reason    string    `json:"Reason"`
	Actor     string    `json:"Actor"`
}

// EgressSimulationResult explains how a user's destination domain or IP is routed by the PBR engine.
type EgressSimulationResult struct {
	Target          string           `json:"Target"`
	UserID          string           `json:"UserID,omitempty"`
	PrivateBypassed bool             `json:"PrivateBypassed"`
	MatchedRule     *EgressRouteRule `json:"MatchedRule,omitempty"`
	Action          string           `json:"Action"`
	ExitProfile     *ExitProfile     `json:"ExitProfile,omitempty"`
	Country         string           `json:"Country,omitempty"`
	Reason          string           `json:"Reason"`
}
