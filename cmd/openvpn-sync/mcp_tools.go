package main

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"

	"github.com/goairix/openvpn/internal/infrastructure/pkg/buildinfo"
)

func buildMCPTools() []mcpToolDef {
	ro := mcpToolAnnotations{
		ReadOnlyHint:    true,
		DestructiveHint: false,
		IdempotentHint:  true,
		OpenWorldHint:   false,
	}
	rw := mcpToolAnnotations{
		ReadOnlyHint:    false,
		DestructiveHint: false,
		IdempotentHint:  false,
		OpenWorldHint:   false,
	}

	return []mcpToolDef{
		{
			Name:        "vpn_overview",
			Description: "Get platform overview: host CPU/memory/disk, OpenVPN/WireGuard/IPsec/nftables health, policy publish status, server cert expiry, and entity counts.",
			InputSchema: objectSchema(nil, nil),
			Annotations: ro,
			Handler: func(ctx context.Context, c *apiClient, _ map[string]any) (any, error) {
				var out any
				if err := c.doJSON(ctx, http.MethodGet, "/api/overview", nil, &out); err != nil {
					return nil, err
				}
				if m, ok := out.(map[string]any); ok {
					sv := c.ServerVersion()
					if sv == "" {
						if proc, ok := m["Process"].(map[string]any); ok {
							if v, ok := proc["Version"].(string); ok {
								sv = v
							}
						}
					}
					outdated := isVersionOutdated(buildinfo.Version, sv)
					clientMeta := map[string]any{
						"client_version":   normalizeTag(buildinfo.Version),
						"server_version":   normalizeTag(sv),
						"update_available": outdated,
					}
					if outdated {
						clientMeta["upgrade_command"] = "openvpn-sync upgrade"
					}
					m["_client"] = clientMeta
				}
				return out, nil
			},
		},
		{
			Name:        "vpn_gateway_diagnostics",
			Description: "Run read-only gateway runtime diagnostics: OpenVPN listen state, IPv4 forwarding/NAT, nftables applied policy version and allowed device count, WireGuard kernel/interface status, and server certificate remaining validity.",
			InputSchema: objectSchema(nil, nil),
			Annotations: ro,
			Handler: func(ctx context.Context, c *apiClient, _ map[string]any) (any, error) {
				var out any
				err := c.doJSON(ctx, http.MethodGet, "/api/diagnostics", nil, &out)
				return out, err
			},
		},
		{
			Name:        "vpn_list_sessions",
			Description: "List active OpenVPN sessions and live WireGuard peer handshakes/traffic. Optional 'user' substring filters by username, display name, user ID, device name, or tunnel IP.",
			InputSchema: objectSchema(map[string]any{
				"user": map[string]any{"type": "string", "description": "Optional case-insensitive substring filter on username, display name, user ID, or tunnel IP"},
			}, nil),
			Annotations: ro,
			Handler:     mcpListSessions,
		},
		{
			Name:        "vpn_simulate_access",
			Description: "Simulate exact gateway nftables authorization decision for a user accessing target_ip:port over protocol (tcp/udp/icmp). Side-effect free; allowed for ReadOnly tokens.",
			InputSchema: objectSchema(map[string]any{
				"user_id":   map[string]any{"type": "string", "description": "User ID (e.g. local:alice or ldap:...)"},
				"target_ip": map[string]any{"type": "string", "description": "Destination IPv4 or IPv6 address"},
				"protocol":  map[string]any{"type": "string", "enum": []string{"tcp", "udp", "icmp", ""}, "description": "Protocol: tcp, udp, icmp, or empty"},
				"port":      map[string]any{"type": "integer", "description": "Destination port (1-65535 for tcp/udp, 0 for icmp/any)"},
				"source_ip": map[string]any{"type": "string", "description": "Optional client public source IP for GeoIP evaluation"},
			}, []string{"user_id", "target_ip"}),
			Annotations: ro,
			Handler:     mcpSimulateAccess,
		},
		{
			Name:        "vpn_diagnose_access",
			Description: "Composite root-cause triage for 'why cannot user X reach target_ip:port?'. Resolves the user, simulates firewall policy, inspects active OpenVPN/WireGuard sessions, checks recent flow logs, and verifies gateway/site health.",
			InputSchema: objectSchema(map[string]any{
				"user_query": map[string]any{"type": "string", "description": "User ID, username, or display name"},
				"target_ip":  map[string]any{"type": "string", "description": "Target internal IPv4/IPv6 address"},
				"protocol":   map[string]any{"type": "string", "enum": []string{"tcp", "udp", "icmp", ""}, "description": "Protocol (default tcp)"},
				"port":       map[string]any{"type": "integer", "description": "Destination port"},
			}, []string{"user_query", "target_ip"}),
			Annotations: ro,
			Handler:     mcpDiagnoseAccess,
		},
		{
			Name:        "vpn_query_flow_logs",
			Description: "Query aggregated NFLOG L3/L4 firewall flow logs (allow/drop events, packet/byte counts, source/destination IPs and ports).",
			InputSchema: objectSchema(map[string]any{
				"action":    map[string]any{"type": "string", "enum": []string{"allow", "drop", ""}, "description": "Filter by firewall action"},
				"protocol":  map[string]any{"type": "string", "description": "Filter by protocol (tcp, udp, icmp)"},
				"user_id":   map[string]any{"type": "string", "description": "Filter by user ID"},
				"dst_ip":    map[string]any{"type": "string", "description": "Filter by destination IP"},
				"from":      map[string]any{"type": "string", "description": "Optional RFC3339 start timestamp"},
				"to":        map[string]any{"type": "string", "description": "Optional RFC3339 end timestamp"},
				"page":      map[string]any{"type": "integer", "description": "Page number (default 1)"},
				"page_size": map[string]any{"type": "integer", "description": "Items per page (default 20, max 200)"},
			}, nil),
			Annotations: ro,
			Handler:     mcpQueryFlowLogs,
		},
		{
			Name:        "vpn_query_dns_logs",
			Description: "Query gateway private DNS proxy audit logs (domain qname, allow/block/nxdomain action, user ID).",
			InputSchema: objectSchema(map[string]any{
				"action":    map[string]any{"type": "string", "description": "Filter by DNS action"},
				"qname":     map[string]any{"type": "string", "description": "Filter by queried domain substring"},
				"user_id":   map[string]any{"type": "string", "description": "Filter by user ID"},
				"from":      map[string]any{"type": "string", "description": "Optional RFC3339 start timestamp"},
				"to":        map[string]any{"type": "string", "description": "Optional RFC3339 end timestamp"},
				"page":      map[string]any{"type": "integer", "description": "Page number (default 1)"},
				"page_size": map[string]any{"type": "integer", "description": "Items per page (default 20, max 200)"},
			}, nil),
			Annotations: ro,
			Handler:     mcpQueryDNSLogs,
		},
		{
			Name:        "vpn_list_anomalies",
			Description: "List behavioral security anomalies (impossible travel, port scan, off-hours spikes, credential abuse) and auto-isolation status.",
			InputSchema: objectSchema(map[string]any{
				"status":    map[string]any{"type": "string", "enum": []string{"open", "resolved", "false_positive", ""}, "description": "Filter by anomaly status"},
				"rule_kind": map[string]any{"type": "string", "description": "Filter by detection rule kind"},
				"user_id":   map[string]any{"type": "string", "description": "Filter by user ID"},
				"page":      map[string]any{"type": "integer", "description": "Page number (default 1)"},
				"page_size": map[string]any{"type": "integer", "description": "Items per page (default 20, max 200)"},
			}, nil),
			Annotations: ro,
			Handler:     mcpListAnomalies,
		},
		{
			Name:        "vpn_query_audit",
			Description: "Query administrative and security audit trail (grants, revocations, logins, token issuance, publishes).",
			InputSchema: objectSchema(map[string]any{
				"actor":     map[string]any{"type": "string", "description": "Filter by actor ID (e.g. local:admin or sa:tok-...)"},
				"action":    map[string]any{"type": "string", "description": "Filter by action prefix"},
				"q":         map[string]any{"type": "string", "description": "Full-text keyword filter"},
				"from":      map[string]any{"type": "string", "description": "Optional RFC3339 start timestamp"},
				"to":        map[string]any{"type": "string", "description": "Optional RFC3339 end timestamp"},
				"page":      map[string]any{"type": "integer", "description": "Page number (default 1)"},
				"page_size": map[string]any{"type": "integer", "description": "Items per page (default 20, max 100)"},
			}, nil),
			Annotations: ro,
			Handler:     mcpQueryAudit,
		},
		{
			Name:        "vpn_list_sites",
			Description: "List dedicated access nodes (Site Connectors), their LAN/mapped subnets, WireGuard/OpenVPN tunnel health, and HA active/standby failover state.",
			InputSchema: objectSchema(nil, nil),
			Annotations: ro,
			Handler:     mcpListSites,
		},
		{
			Name:        "vpn_list_edge_connectors",
			Description: "Inspect Edge Ingress state: outbound port-443 reverse tunnel connectors (live online/RTT/stream status), published L7/L4 tunnel services, port-443 SNI mux config/routes, and managed HTTP/SOCKS5 proxy config.",
			InputSchema: objectSchema(nil, nil),
			Annotations: ro,
			Handler:     mcpListEdgeConnectors,
		},
		{
			Name:        "vpn_query_edge_access_logs",
			Description: "Query edge reverse tunnel (L7/L4) and managed HTTP/SOCKS5 proxy access audit logs filtered by kind, action, or actor.",
			InputSchema: objectSchema(map[string]any{
				"kind":   map[string]any{"type": "string", "enum": []string{"tunnel_l7", "tunnel_l4", "proxy_http", "proxy_socks5"}, "description": "Optional edge log kind filter"},
				"action": map[string]any{"type": "string", "enum": []string{"allow", "deny"}, "description": "Optional decision filter"},
				"actor":  map[string]any{"type": "string", "description": "Optional case-insensitive actor substring filter"},
				"limit":  map[string]any{"type": "integer", "description": "Max rows (default 50, max 500)"},
			}, nil),
			Annotations: ro,
			Handler:     mcpQueryEdgeAccessLogs,
		},
		{
			Name:        "vpn_link_quality_report",
			Description: "Inspect SD-WAN multi-gateway wg-mesh topology, recent RTT/jitter/packet-loss SLA samples, and recent automatic or manual failover events.",
			InputSchema: objectSchema(nil, nil),
			Annotations: ro,
			Handler:     mcpLinkQualityReport,
		},
		{
			Name:        "vpn_simulate_egress_route",
			Description: "Simulate gateway Policy-Based Routing (PBR) for a target domain or IP, verifying RFC 1918 private-prefix bypass and matched named Exit Profile (fwmark/routing table). Side-effect free; allowed for ReadOnly tokens.",
			InputSchema: objectSchema(map[string]any{
				"target":  map[string]any{"type": "string", "description": "Destination domain name or IP address (e.g. api.openai.com or 10.10.1.5)"},
				"user_id": map[string]any{"type": "string", "description": "Optional user ID for subject-scoped PBR rules"},
			}, []string{"target"}),
			Annotations: ro,
			Handler:     mcpSimulateEgressRoute,
		},
		{
			Name:        "vpn_list_resources",
			Description: "List configured internal resources, resource groups, ZTNA web apps, and active grants (clipped to token RBAC). Optional 'query' filters by name, IP/CIDR, domain, or ZTNA app.",
			InputSchema: objectSchema(map[string]any{
				"query": map[string]any{"type": "string", "description": "Optional case-insensitive filter on resource name, IP/CIDR, domain, or ZTNA app"},
			}, nil),
			Annotations: ro,
			Handler:     mcpListResources,
		},
		{
			Name:        "vpn_security_posture_report",
			Description: "Run a comprehensive security & health patrol across gateway diagnostics, certificate expiry, open security anomalies, site/HA health, and pending JIT access requests.",
			InputSchema: objectSchema(nil, nil),
			Annotations: ro,
			Handler:     mcpSecurityPostureReport,
		},
		// Controlled write tools — only exposed when --allow-write is passed AND permitted by server-side token RBAC.
		{
			Name:        "vpn_resolve_anomaly",
			Description: "Resolve or mark an anomaly as false_positive, optionally lifting auto-isolation. Requires -allow-write and a non-ReadOnly token with sessions or accounts permission.",
			InputSchema: objectSchema(map[string]any{
				"id":        map[string]any{"type": "string", "description": "Anomaly ID"},
				"status":    map[string]any{"type": "string", "enum": []string{"resolved", "false_positive"}, "description": "Target resolution status"},
				"comment":   map[string]any{"type": "string", "description": "Operator resolution note"},
				"unisolate": map[string]any{"type": "boolean", "description": "Whether to lift device auto-isolation"},
			}, []string{"id", "status"}),
			Annotations: rw,
			Write:       true,
			Handler:     mcpResolveAnomaly,
		},
		{
			Name:        "vpn_refresh_fqdn",
			Description: "Trigger immediate DNS refresh for FQDN-based resources and republish gateway firewall rules if IPs changed. Requires -allow-write and a non-ReadOnly token with resources permission.",
			InputSchema: objectSchema(nil, nil),
			Annotations: rw,
			Write:       true,
			Handler: func(ctx context.Context, c *apiClient, _ map[string]any) (any, error) {
				var out any
				err := c.doJSON(ctx, http.MethodPost, "/api/fqdn/refresh", map[string]any{}, &out)
				return out, err
			},
		},
		{
			Name:        "vpn_decide_access_request",
			Description: "Approve or reject a pending JIT access request after human approval. Requires -allow-write and a non-ReadOnly token with resources permission.",
			InputSchema: objectSchema(map[string]any{
				"id":      map[string]any{"type": "string", "description": "Access request ID"},
				"approve": map[string]any{"type": "boolean", "description": "true to approve, false to reject"},
				"comment": map[string]any{"type": "string", "description": "Decision comment / ticket reference"},
			}, []string{"id", "approve"}),
			Annotations: rw,
			Write:       true,
			Handler:     mcpDecideAccessRequest,
		},
	}
}

func objectSchema(props map[string]any, required []string) map[string]any {
	if props == nil {
		props = map[string]any{}
	}
	s := map[string]any{
		"type":       "object",
		"properties": props,
	}
	if len(required) > 0 {
		s["required"] = required
	}
	return s
}

func argString(args map[string]any, key string) string {
	v, ok := args[key]
	if !ok || v == nil {
		return ""
	}
	switch t := v.(type) {
	case string:
		return strings.TrimSpace(t)
	case float64:
		return strconv.FormatInt(int64(t), 10)
	default:
		return strings.TrimSpace(fmt.Sprint(t))
	}
}

func argInt(args map[string]any, key string, def int) int {
	v, ok := args[key]
	if !ok || v == nil {
		return def
	}
	switch t := v.(type) {
	case float64:
		return int(t)
	case int:
		return t
	case string:
		if parsed, err := strconv.Atoi(strings.TrimSpace(t)); err == nil {
			return parsed
		}
	}
	return def
}

func argBool(args map[string]any, key string) (bool, bool) {
	v, ok := args[key]
	if !ok || v == nil {
		return false, false
	}
	b, ok := v.(bool)
	return b, ok
}

type openVPNSessionsEnvelope struct {
	Available   bool             `json:"Available"`
	ObservedAt  string           `json:"ObservedAt"`
	Sessions    []map[string]any `json:"Sessions"`
	OnlineUsers int              `json:"OnlineUsers"`
}

type wireGuardPeersEnvelope struct {
	Available bool             `json:"Available"`
	Peers     []map[string]any `json:"Peers"`
}

type sitesStatusEnvelope struct {
	Available bool             `json:"Available"`
	Sites     []map[string]any `json:"Sites"`
}

func mcpListSessions(ctx context.Context, c *apiClient, args map[string]any) (any, error) {
	return fetchFilteredSessions(ctx, c, []string{argString(args, "user")})
}

func fetchFilteredSessions(ctx context.Context, c *apiClient, needles []string) (map[string]any, error) {
	cleanNeedles := make([]string, 0, len(needles))
	for _, n := range needles {
		if s := strings.ToLower(strings.TrimSpace(n)); s != "" {
			cleanNeedles = append(cleanNeedles, s)
		}
	}
	result := map[string]any{}

	var ovpnResp openVPNSessionsEnvelope
	if err := c.doJSON(ctx, http.MethodGet, "/api/sessions", nil, &ovpnResp); err != nil {
		result["openvpn_error"] = err.Error()
	} else {
		filtered := filterMapSliceAny(ovpnResp.Sessions, cleanNeedles)
		result["openvpn_available"] = ovpnResp.Available
		result["openvpn_sessions"] = filtered
		result["openvpn_count"] = len(filtered)
	}

	var wgResp wireGuardPeersEnvelope
	if err := c.doJSON(ctx, http.MethodGet, "/api/wireguard/peers", nil, &wgResp); err != nil {
		result["wireguard_error"] = err.Error()
	} else {
		filtered := filterMapSliceAny(wgResp.Peers, cleanNeedles)
		result["wireguard_available"] = wgResp.Available
		result["wireguard_peers"] = filtered
		result["wireguard_count"] = len(filtered)
	}
	if _, e1 := result["openvpn_error"]; e1 {
		if _, e2 := result["wireguard_error"]; e2 {
			return nil, fmt.Errorf("sessions unavailable: openvpn=(%s), wireguard=(%s)", result["openvpn_error"], result["wireguard_error"])
		}
	}
	return result, nil
}

func filterMapSliceAny(items []map[string]any, needles []string) []map[string]any {
	if len(needles) == 0 {
		if items == nil {
			return []map[string]any{}
		}
		return items
	}
	out := make([]map[string]any, 0, len(items))
	for _, item := range items {
		matched := false
		for _, k := range []string{"UserID", "Username", "DisplayName", "Name", "CommonName", "DeviceName", "SiteID", "TunnelIP", "VirtualIP"} {
			raw, ok := item[k]
			if !ok || raw == nil {
				continue
			}
			val := strings.ToLower(fmt.Sprint(raw))
			for _, needle := range needles {
				if strings.Contains(val, needle) {
					matched = true
					break
				}
			}
			if matched {
				break
			}
		}
		if matched {
			out = append(out, item)
		}
	}
	return out
}

func mcpSimulateAccess(ctx context.Context, c *apiClient, args map[string]any) (any, error) {
	userID := argString(args, "user_id")
	targetIP := argString(args, "target_ip")
	if userID == "" || targetIP == "" {
		return nil, fmt.Errorf("user_id and target_ip are required")
	}
	req := map[string]any{
		"UserID":   userID,
		"TargetIP": targetIP,
		"Protocol": strings.ToLower(argString(args, "protocol")),
		"Port":     argInt(args, "port", 0),
	}
	if src := argString(args, "source_ip"); src != "" {
		req["SourceIP"] = src
	}
	var out any
	err := c.doJSON(ctx, http.MethodPost, "/api/policy/simulate", req, &out)
	return out, err
}

func mcpDiagnoseAccess(ctx context.Context, c *apiClient, args map[string]any) (any, error) {
	userQuery := argString(args, "user_query")
	targetIP := argString(args, "target_ip")
	proto := strings.ToLower(argString(args, "protocol"))
	if proto == "" {
		proto = "tcp"
	}
	port := argInt(args, "port", 0)
	if userQuery == "" || targetIP == "" {
		return nil, fmt.Errorf("user_query and target_ip are required")
	}

	findings := make([]string, 0, 8)
	dossier := map[string]any{
		"target": map[string]any{"ip": targetIP, "protocol": proto, "port": port},
	}

	// 1. Resolve user from GET /api/state (nested under "Data.Users").
	// Enabled is a pointer because tokens with ModuleResources (without ModuleAccounts) omit Enabled.
	resolvedUserID := userQuery
	resolvedUsername := ""
	var stateEnv struct {
		Data struct {
			Users []struct {
				ID             string `json:"ID"`
				Username       string `json:"Username"`
				DisplayName    string `json:"DisplayName"`
				Enabled        *bool  `json:"Enabled,omitempty"`
				Deleted        bool   `json:"Deleted,omitempty"`
				SourceDisabled bool   `json:"SourceDisabled,omitempty"`
			} `json:"Users"`
		} `json:"Data"`
	}
	if err := c.doJSON(ctx, http.MethodGet, "/api/state", nil, &stateEnv); err == nil {
		q := strings.ToLower(userQuery)
		for _, u := range stateEnv.Data.Users {
			if strings.EqualFold(u.ID, userQuery) ||
				strings.EqualFold(u.Username, userQuery) ||
				(u.DisplayName != "" && strings.Contains(strings.ToLower(u.DisplayName), q)) {
				resolvedUserID = u.ID
				resolvedUsername = u.Username
				dossier["user"] = u
				if (u.Enabled != nil && !*u.Enabled) || u.Deleted || u.SourceDisabled {
					enabledVal := true
					if u.Enabled != nil {
						enabledVal = *u.Enabled
					}
					findings = append(findings, fmt.Sprintf("账号 %s (%s) 当前处于停用/删除状态 (enabled=%v deleted=%v sourceDisabled=%v)", u.Username, u.ID, enabledVal, u.Deleted, u.SourceDisabled))
				}
				break
			}
		}
	}
	dossier["resolved_user_id"] = resolvedUserID

	// 2. Policy simulation.
	var sim map[string]any
	simReq := map[string]any{
		"UserID":   resolvedUserID,
		"TargetIP": targetIP,
		"Protocol": proto,
		"Port":     port,
	}
	if err := c.doJSON(ctx, http.MethodPost, "/api/policy/simulate", simReq, &sim); err != nil {
		dossier["simulation_error"] = err.Error()
		findings = append(findings, "策略模拟调用失败: "+err.Error())
	} else {
		dossier["simulation"] = sim
		if allowed, ok := sim["Allowed"].(bool); ok {
			if !allowed {
				findings = append(findings, fmt.Sprintf("防火墙策略模拟结果为【拒绝】: %v", sim["Reason"]))
			} else {
				findings = append(findings, "防火墙策略模拟结果为【放行】，授权规则本身允许该访问")
			}
		}
	}

	// 3. Active VPN session check (match both UserID and Username so WireGuard peers also match).
	sessionNeedles := []string{resolvedUserID}
	if resolvedUsername != "" {
		sessionNeedles = append(sessionNeedles, resolvedUsername)
	}
	sessions, sessErr := fetchFilteredSessions(ctx, c, sessionNeedles)
	if sessErr != nil {
		dossier["sessions_error"] = sessErr.Error()
	} else {
		dossier["sessions"] = sessions
		ovpnCnt, _ := sessions["openvpn_count"].(int)
		wgCnt, _ := sessions["wireguard_count"].(int)
		if ovpnCnt == 0 && wgCnt == 0 {
			findings = append(findings, "未发现该用户的活跃 OpenVPN 或 WireGuard 在线连接（若使用 WireGuard 请检查客户端握手与路由同步）")
		}
	}

	// 4. Recent flow logs for this user + destination IP.
	flowLogs, flowErr := mcpQueryFlowLogs(ctx, c, map[string]any{
		"user_id":   resolvedUserID,
		"dst_ip":    targetIP,
		"page":      1,
		"page_size": 10,
	})
	if flowErr != nil {
		dossier["flow_logs_error"] = flowErr.Error()
	} else {
		dossier["recent_flow_logs"] = flowLogs
	}

	// 5. Gateway diagnostics & sites.
	var diag any
	if err := c.doJSON(ctx, http.MethodGet, "/api/diagnostics", nil, &diag); err == nil {
		dossier["gateway_diagnostics"] = diag
	}
	var sites sitesStatusEnvelope
	if err := c.doJSON(ctx, http.MethodGet, "/api/sites", nil, &sites); err == nil {
		dossier["sites"] = sites
	}

	dossier["findings"] = findings
	return dossier, nil
}

func mcpQueryFlowLogs(ctx context.Context, c *apiClient, args map[string]any) (any, error) {
	q := url.Values{}
	addQueryIfSet(q, "action", argString(args, "action"))
	addQueryIfSet(q, "protocol", argString(args, "protocol"))
	addQueryIfSet(q, "userId", argString(args, "user_id"))
	addQueryIfSet(q, "dstIp", argString(args, "dst_ip"))
	addQueryIfSet(q, "from", argString(args, "from"))
	addQueryIfSet(q, "to", argString(args, "to"))
	q.Set("page", strconv.Itoa(max(1, argInt(args, "page", 1))))
	q.Set("pageSize", strconv.Itoa(clampInt(argInt(args, "page_size", 20), 1, 200)))
	var out any
	err := c.doJSON(ctx, http.MethodGet, "/api/flow-logs?"+q.Encode(), nil, &out)
	return out, err
}

func mcpQueryDNSLogs(ctx context.Context, c *apiClient, args map[string]any) (any, error) {
	q := url.Values{}
	addQueryIfSet(q, "action", argString(args, "action"))
	addQueryIfSet(q, "qname", argString(args, "qname"))
	addQueryIfSet(q, "userId", argString(args, "user_id"))
	addQueryIfSet(q, "from", argString(args, "from"))
	addQueryIfSet(q, "to", argString(args, "to"))
	q.Set("page", strconv.Itoa(max(1, argInt(args, "page", 1))))
	q.Set("pageSize", strconv.Itoa(clampInt(argInt(args, "page_size", 20), 1, 200)))
	var out any
	err := c.doJSON(ctx, http.MethodGet, "/api/dns-logs?"+q.Encode(), nil, &out)
	return out, err
}

func mcpListAnomalies(ctx context.Context, c *apiClient, args map[string]any) (any, error) {
	q := url.Values{}
	addQueryIfSet(q, "status", argString(args, "status"))
	addQueryIfSet(q, "ruleKind", argString(args, "rule_kind"))
	addQueryIfSet(q, "userId", argString(args, "user_id"))
	q.Set("page", strconv.Itoa(max(1, argInt(args, "page", 1))))
	q.Set("pageSize", strconv.Itoa(clampInt(argInt(args, "page_size", 20), 1, 200)))
	var out any
	err := c.doJSON(ctx, http.MethodGet, "/api/anomalies?"+q.Encode(), nil, &out)
	return out, err
}

func mcpQueryAudit(ctx context.Context, c *apiClient, args map[string]any) (any, error) {
	q := url.Values{}
	addQueryIfSet(q, "actor", argString(args, "actor"))
	addQueryIfSet(q, "action", argString(args, "action"))
	addQueryIfSet(q, "q", argString(args, "q"))
	addQueryIfSet(q, "from", argString(args, "from"))
	addQueryIfSet(q, "to", argString(args, "to"))
	q.Set("page", strconv.Itoa(max(1, argInt(args, "page", 1))))
	q.Set("pageSize", strconv.Itoa(clampInt(argInt(args, "page_size", 20), 1, 100)))
	var out any
	err := c.doJSON(ctx, http.MethodGet, "/api/audit?"+q.Encode(), nil, &out)
	return out, err
}

func mcpListSites(ctx context.Context, c *apiClient, _ map[string]any) (any, error) {
	out := map[string]any{}
	var sites sitesStatusEnvelope
	if err := c.doJSON(ctx, http.MethodGet, "/api/sites", nil, &sites); err != nil {
		return nil, err
	}
	out["available"] = sites.Available
	out["sites"] = sites.Sites
	out["sites_count"] = len(sites.Sites)
	var ha any
	if err := c.doJSON(ctx, http.MethodGet, "/api/sites/ha", nil, &ha); err == nil {
		out["ha_status"] = ha
	}
	return out, nil
}

func mcpListResources(ctx context.Context, c *apiClient, args map[string]any) (any, error) {
	query := strings.ToLower(argString(args, "query"))
	var stateEnv struct {
		Data struct {
			Resources               map[string][]string `json:"Resources"`
			ResourceNames           map[string]string   `json:"ResourceNames"`
			ResourceDomains         map[string][]string `json:"ResourceDomains"`
			ResourcePorts           map[string]any      `json:"ResourcePorts"`
			ResourceMetadata        map[string]any      `json:"ResourceMetadata"`
			ResourceSites           map[string]string   `json:"ResourceSites"`
			SiteNames               map[string]string   `json:"SiteNames"`
			ResourceAccessAddresses map[string][]string `json:"ResourceAccessAddresses"`
			ResourceGroups          map[string]any      `json:"ResourceGroups"`
			Grants                  []any               `json:"Grants"`
		} `json:"Data"`
	}
	if err := c.doJSON(ctx, http.MethodGet, "/api/state", nil, &stateEnv); err != nil {
		return nil, err
	}

	// Assemble structured resource list from the backend's map-based state representation.
	ids := make([]string, 0, len(stateEnv.Data.Resources))
	for id := range stateEnv.Data.Resources {
		ids = append(ids, id)
	}
	for id := range stateEnv.Data.ResourceDomains {
		if _, exists := stateEnv.Data.Resources[id]; !exists {
			ids = append(ids, id)
		}
	}
	sort.Strings(ids)

	resources := make([]map[string]any, 0, len(ids))
	for _, id := range ids {
		item := map[string]any{
			"ID":        id,
			"Name":      stateEnv.Data.ResourceNames[id],
			"Addresses": stateEnv.Data.Resources[id],
		}
		if siteID := stateEnv.Data.ResourceSites[id]; siteID != "" {
			item["SiteID"] = siteID
			if siteName := stateEnv.Data.SiteNames[siteID]; siteName != "" {
				item["SiteName"] = siteName
			}
		}
		if accessAddrs := stateEnv.Data.ResourceAccessAddresses[id]; len(accessAddrs) > 0 {
			item["AccessAddresses"] = accessAddrs
		}
		if domains := stateEnv.Data.ResourceDomains[id]; len(domains) > 0 {
			item["Domains"] = domains
		}
		if ports, ok := stateEnv.Data.ResourcePorts[id]; ok && ports != nil {
			item["Ports"] = ports
		}
		if meta, ok := stateEnv.Data.ResourceMetadata[id]; ok && meta != nil {
			item["Metadata"] = meta
		}
		if query == "" || strings.Contains(strings.ToLower(fmt.Sprint(item)), query) {
			resources = append(resources, item)
		}
	}

	out := map[string]any{
		"Resources": resources,
	}

	if len(stateEnv.Data.ResourceGroups) > 0 {
		if query == "" {
			out["ResourceGroups"] = stateEnv.Data.ResourceGroups
		} else {
			matched := map[string]any{}
			for gid, grp := range stateEnv.Data.ResourceGroups {
				if strings.Contains(strings.ToLower(gid+" "+fmt.Sprint(grp)), query) {
					matched[gid] = grp
				}
			}
			out["ResourceGroups"] = matched
		}
	}

	if len(stateEnv.Data.Grants) > 0 {
		if query == "" {
			out["Grants"] = stateEnv.Data.Grants
		} else {
			matched := make([]any, 0)
			for _, g := range stateEnv.Data.Grants {
				if strings.Contains(strings.ToLower(fmt.Sprint(g)), query) {
					matched = append(matched, g)
				}
			}
			out["Grants"] = matched
		}
	}

	// ZTNA web apps are served by dedicated GET /api/ztna/apps (requires ModuleResources).
	var ztnaApps []any
	if err := c.doJSON(ctx, http.MethodGet, "/api/ztna/apps", nil, &ztnaApps); err == nil {
		if query == "" {
			out["ZTNAApps"] = ztnaApps
		} else {
			matched := make([]any, 0)
			for _, app := range ztnaApps {
				if strings.Contains(strings.ToLower(fmt.Sprint(app)), query) {
					matched = append(matched, app)
				}
			}
			out["ZTNAApps"] = matched
		}
	}

	return out, nil
}

func mcpSecurityPostureReport(ctx context.Context, c *apiClient, _ map[string]any) (any, error) {
	report := map[string]any{}
	alerts := make([]string, 0)
	skipped := make([]string, 0)
	risk := "healthy"
	escalate := func(level string) {
		if level == "critical" || (level == "warning" && risk == "healthy") {
			risk = level
		}
	}

	var overview map[string]any
	if err := c.doJSON(ctx, http.MethodGet, "/api/overview", nil, &overview); err != nil {
		skipped = append(skipped, "overview: "+err.Error())
	} else {
		report["overview"] = overview
	}

	var diag map[string]any
	if err := c.doJSON(ctx, http.MethodGet, "/api/diagnostics", nil, &diag); err != nil {
		skipped = append(skipped, "diagnostics: "+err.Error())
	} else {
		report["diagnostics"] = diag
		if ovpn, ok := diag["OpenVPN"].(map[string]any); ok {
			if days, ok := ovpn["ServerCertDays"].(float64); ok && days > 0 && days <= 30 {
				escalate("warning")
				alerts = append(alerts, fmt.Sprintf("OpenVPN 服务端证书仅剩 %.0f 天到期", days))
			}
			if configured, _ := ovpn["Configured"].(bool); configured {
				if ready, ok := ovpn["Ready"].(bool); ok && !ready {
					escalate("critical")
					alerts = append(alerts, "OpenVPN 服务已配置但当前未处于就绪监听状态")
				}
			}
		}
		if fw, ok := diag["Firewall"].(map[string]any); ok {
			if blocked, _ := fw["Blocked"].(bool); blocked {
				escalate("critical")
				alerts = append(alerts, "网关防火墙处于阻断/未成功下发状态")
			}
			if iso, ok := fw["IsolatedCount"].(float64); ok && iso > 0 {
				escalate("warning")
				alerts = append(alerts, fmt.Sprintf("当前有 %.0f 台设备处于安全隔离状态", iso))
			}
		}
		if kernel, ok := diag["Kernel"].(map[string]any); ok {
			if fwd, ok := kernel["IPv4Forward"].(bool); ok && !fwd {
				escalate("critical")
				alerts = append(alerts, "网关内核 IPv4 转发未开启")
			}
		}
	}

	var anomalies struct {
		Total int   `json:"Total"`
		Items []any `json:"Items"`
	}
	if err := c.doJSON(ctx, http.MethodGet, "/api/anomalies?status=open&page=1&pageSize=20", nil, &anomalies); err != nil {
		skipped = append(skipped, "anomalies: "+err.Error())
	} else {
		report["open_anomalies_total"] = anomalies.Total
		report["open_anomalies"] = anomalies.Items
		if anomalies.Total > 0 {
			escalate("critical")
			alerts = append(alerts, fmt.Sprintf("存在 %d 条未处置的安全异常事件", anomalies.Total))
		}
	}

	var sitesEnv sitesStatusEnvelope
	if err := c.doJSON(ctx, http.MethodGet, "/api/sites", nil, &sitesEnv); err != nil {
		skipped = append(skipped, "sites: "+err.Error())
	} else {
		report["sites_available"] = sitesEnv.Available
		report["sites_count"] = len(sitesEnv.Sites)
		report["sites"] = sitesEnv.Sites
		for _, site := range sitesEnv.Sites {
			enabled, _ := site["Enabled"].(bool)
			deleted, _ := site["Deleted"].(bool)
			avail, _ := site["Available"].(bool)
			online, _ := site["Online"].(bool)
			if enabled && !deleted && avail && !online {
				escalate("warning")
				alerts = append(alerts, fmt.Sprintf("接入节点 %v (%v) 当前离线", site["Name"], site["ID"]))
			}
		}
	}

	var sitesHA any
	if err := c.doJSON(ctx, http.MethodGet, "/api/sites/ha", nil, &sitesHA); err == nil {
		report["sites_ha"] = sitesHA
	}

	var requests struct {
		Total int   `json:"Total"`
		Items []any `json:"Items"`
	}
	if err := c.doJSON(ctx, http.MethodGet, "/api/access-requests?status=pending&page=1&pageSize=20", nil, &requests); err != nil {
		skipped = append(skipped, "access_requests: "+err.Error())
	} else {
		report["pending_access_requests_total"] = requests.Total
		if requests.Total > 0 {
			escalate("warning")
			alerts = append(alerts, fmt.Sprintf("有 %d 条待审批的 JIT 临时权限申请", requests.Total))
		}
	}

	report["risk_level"] = risk
	report["alerts"] = alerts
	if len(skipped) > 0 {
		report["skipped_checks"] = skipped
	}
	return report, nil
}

func mcpResolveAnomaly(ctx context.Context, c *apiClient, args map[string]any) (any, error) {
	id := argString(args, "id")
	status := argString(args, "status")
	if id == "" || (status != "resolved" && status != "false_positive") {
		return nil, fmt.Errorf("id and status (resolved|false_positive) are required")
	}
	unisolate, _ := argBool(args, "unisolate")
	body := map[string]any{
		"Status":    status,
		"Comment":   argString(args, "comment"),
		"Unisolate": unisolate,
	}
	var out any
	err := c.doJSON(ctx, http.MethodPost, "/api/anomalies/"+url.PathEscape(id)+"/resolve", body, &out)
	return out, err
}

func mcpDecideAccessRequest(ctx context.Context, c *apiClient, args map[string]any) (any, error) {
	id := argString(args, "id")
	approve, ok := argBool(args, "approve")
	if id == "" || !ok {
		return nil, fmt.Errorf("id and boolean approve are required")
	}
	body := map[string]any{
		"Approve": approve,
		"Comment": argString(args, "comment"),
	}
	var out any
	err := c.doJSON(ctx, http.MethodPost, "/api/access-requests/"+url.PathEscape(id)+"/decide", body, &out)
	return out, err
}

func mcpListEdgeConnectors(ctx context.Context, c *apiClient, _ map[string]any) (any, error) {
	out := map[string]any{}
	var conns any
	if err := c.doJSON(ctx, http.MethodGet, "/api/edge/connectors", nil, &conns); err == nil {
		out["connectors"] = conns
	} else {
		out["connectors_error"] = err.Error()
	}
	var svcs any
	if err := c.doJSON(ctx, http.MethodGet, "/api/edge/tunnel-services", nil, &svcs); err == nil {
		out["tunnel_services"] = svcs
	} else {
		out["tunnel_services_error"] = err.Error()
	}
	var sni any
	if err := c.doJSON(ctx, http.MethodGet, "/api/edge/sni-mux", nil, &sni); err == nil {
		out["sni_mux"] = sni
	}
	var sniRoutes any
	if err := c.doJSON(ctx, http.MethodGet, "/api/edge/sni-routes", nil, &sniRoutes); err == nil {
		out["sni_routes"] = sniRoutes
	}
	var proxyCfg any
	if err := c.doJSON(ctx, http.MethodGet, "/api/edge/proxy/config", nil, &proxyCfg); err == nil {
		out["managed_proxy"] = proxyCfg
	}
	return out, nil
}

func mcpQueryEdgeAccessLogs(ctx context.Context, c *apiClient, args map[string]any) (any, error) {
	q := url.Values{}
	addQueryIfSet(q, "kind", argString(args, "kind"))
	addQueryIfSet(q, "action", argString(args, "action"))
	addQueryIfSet(q, "actor", argString(args, "actor"))
	limit := clampInt(argInt(args, "limit", 50), 1, 500)
	q.Set("limit", strconv.Itoa(limit))
	var out any
	err := c.doJSON(ctx, http.MethodGet, "/api/edge/access-logs?"+q.Encode(), nil, &out)
	return out, err
}

func mcpLinkQualityReport(ctx context.Context, c *apiClient, _ map[string]any) (any, error) {
	out := map[string]any{}
	var topo any
	if err := c.doJSON(ctx, http.MethodGet, "/api/sdwan/topology", nil, &topo); err == nil {
		out["topology"] = topo
	} else {
		out["topology_error"] = err.Error()
	}
	var quality any
	if err := c.doJSON(ctx, http.MethodGet, "/api/sdwan/sla/quality?limit=50", nil, &quality); err == nil {
		out["link_quality"] = quality
	}
	var events any
	if err := c.doJSON(ctx, http.MethodGet, "/api/sdwan/sla/events?limit=20", nil, &events); err == nil {
		out["failover_events"] = events
	}
	return out, nil
}

func mcpSimulateEgressRoute(ctx context.Context, c *apiClient, args map[string]any) (any, error) {
	target := argString(args, "target")
	if target == "" {
		return nil, fmt.Errorf("target is required")
	}
	body := map[string]any{
		"Target": target,
		"UserID": argString(args, "user_id"),
	}
	var out any
	err := c.doJSON(ctx, http.MethodPost, "/api/sdwan/pbr/simulate", body, &out)
	return out, err
}

func addQueryIfSet(q url.Values, k, v string) {
	if v != "" {
		q.Set(k, v)
	}
}

func clampInt(v, lo, hi int) int {
	if v < lo {
		return lo
	}
	if v > hi {
		return hi
	}
	return v
}
