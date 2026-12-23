package admin

import (
	"context"
	"encoding/csv"
	"encoding/json"
	"errors"
	"net/http"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/goairix/openvpn/internal/domain"
)

// auditEntry is a read-only presentation; original identifiers/actions remain available as evidence.
type auditEntry struct {
	domain.Event
	ActorName string
	Operation string
	Target    string
	Detail    string
	Result    string // recorded is a persisted change, not proof of gateway enforcement.
}

var auditParameter = regexp.MustCompile(`([a-z_]+)=("(?:\\.|[^"\\])*"|[^\s]+)`)

func auditEntries(events []domain.Event, state domain.State) []auditEntry {
	users := make(map[string]string, len(state.Users))
	for _, user := range state.Users {
		name := user.Username
		if user.DisplayName != "" && user.DisplayName != name {
			name = user.DisplayName + "（" + name + "）"
		}
		users[user.ID] = name
	}
	userName := func(id string) string {
		if id == "system" {
			return "系统"
		}
		if name := users[id]; name != "" {
			return name
		}
		if strings.HasPrefix(id, "local:") {
			return strings.TrimPrefix(id, "local:")
		}
		if id == "admin" {
			return "管理员"
		}
		return "用户（名称未留存）"
	}
	resources := make(map[string]string, len(state.ResourceNames))
	for id, name := range state.ResourceNames {
		resources[id] = name
	}
	resourceName := func(id string) string {
		if name := resources[id]; name != "" {
			return name
		}
		return "资源（名称未留存）"
	}
	credentialOwner := func(id string) string {
		for _, device := range state.Devices {
			if device.ID == id {
				if device.SiteID != "" {
					return "节点：" + state.Sites[device.SiteID].Name
				}
				return userName(device.UserID)
			}
		}
		return "VPN 凭证（账号未留存）"
	}
	moduleNames := map[string]string{"wireguard": "WireGuard 配置", "sites": "接入节点", "accounts": "用户管理", "resources": "资源授权", "sessions": "在线会话", "vpn": "VPN 配置", "directory": "身份集成", "audit": "操作审计"}
	result := make([]auditEntry, 0, len(events))
	for _, event := range events {
		entry := auditEntry{Event: event, ActorName: userName(event.Actor), Operation: "其他操作", Target: "—", Result: "recorded"}
		fields := strings.Fields(event.Action)
		code, id := "", ""
		if len(fields) > 0 {
			code = fields[0]
		}
		if len(fields) > 1 {
			id = fields[1]
		}
		params := make(map[string]string)
		for _, match := range auditParameter.FindAllStringSubmatch(event.Action, -1) {
			value := match[2]
			if strings.HasPrefix(value, `"`) {
				decoded, err := strconv.Unquote(value)
				if err != nil {
					continue
				}
				value = decoded
			}
			params[match[1]] = value
		}
		switch code {
		case "site.save", "site.delete", "site.profile.issue", "site.profile.activate", "site.profile.download", "site.profile.revoke", "node.address.release":
			entry.Operation = map[string]string{"site.save": "保存节点", "site.delete": "删除节点", "site.profile.issue": "签发节点凭证", "site.profile.activate": "启用节点凭证", "site.profile.download": "下载节点配置", "site.profile.revoke": "吊销节点凭证", "node.address.release": "释放节点隧道地址"}[code]
			entry.Target = state.Sites[id].Name
			if params["name"] != "" {
				entry.Target = params["name"]
			}
			if entry.Target == "" {
				entry.Target = "节点（名称未留存）"
			}
			if code == "site.save" && params["mapping"] != "" {
				entry.Detail = "地址映射：关闭"
				if params["mapping"] == "true" {
					entry.Detail = "地址映射：开启；节点 UDP 端口：" + params["mapping_port"] + "；真实网段 → 访问网段：" + params["mappings"]
				}
			}
		case "local-user.bootstrap", "local-user.create", "local-user.password", "user.delete":
			entry.Operation = map[string]string{"local-user.bootstrap": "初始化本地管理员", "local-user.create": "创建本地账号", "local-user.password": "重置登录密码", "user.delete": "删除用户"}[code]
			entry.Target = userName(id)
		case "account.password.change":
			entry.Operation = "修改个人密码"
			entry.Target = userName(event.Actor)
		case "mfa.enable", "mfa.disable", "mfa.recovery.rotate", "mfa.recovery.used":
			entry.Operation = map[string]string{
				"mfa.enable":          "启用两步验证（2FA）",
				"mfa.disable":         "关闭两步验证（2FA）",
				"mfa.recovery.rotate": "重新生成 2FA 恢复码",
				"mfa.recovery.used":   "使用 2FA 恢复码登录",
			}[code]
			entry.Target = userName(event.Actor)
		case "mfa.reset":
			entry.Operation = "重置用户两步验证（2FA）"
			entry.Target = userName(id)
		case "security.policy":
			entry.Operation = "更新全局安全策略"
			entry.Target = "安全策略"
		case "oidc.configure":
			entry.Operation = "更新 OIDC 单点登录配置"
			entry.Target = "OIDC 登录"
		case "oidc.login":
			entry.Operation = "OIDC 单点登录"
			entry.Target = userName(event.Actor)
		case "alerts.configure":
			entry.Operation = "更新 Webhook 告警配置"
			entry.Target = "告警配置"
		case "user.update":
			changes := []string{}
			if params["enabled"] == "true" {
				changes = append(changes, "启用账号")
			} else if params["enabled"] == "false" {
				changes = append(changes, "停用账号")
			}
			if params["admin"] == "true" {
				changes = append(changes, "设为普通管理员")
			} else if params["admin"] == "false" {
				changes = append(changes, "设为普通用户")
			}
			entry.Operation, entry.Target = "更新账号", userName(id)
			if len(changes) > 0 {
				entry.Operation = strings.Join(changes, "、")
			}
		case "user.modules":
			entry.Operation, entry.Target = "调整管理权限", userName(id)
			modules := []string{}
			if len(fields) > 2 {
				for _, module := range strings.Fields(strings.Trim(strings.Join(fields[2:], " "), "[]")) {
					name := moduleNames[module]
					if name == "" {
						name = "未识别模块"
					}
					modules = append(modules, name)
				}
			}
			entry.Detail = "清空管理模块权限"
			if len(fields) < 3 {
				entry.Detail = "原记录未保存模块清单"
			} else if len(modules) > 0 {
				entry.Detail = "管理模块：" + strings.Join(modules, "、")
			}
		case "user.resources":
			entry.Operation, entry.Target, entry.Detail = "调整资源授权", userName(id), "原记录未保存具体资源清单"
			var ids []string
			if raw, ok := params["resources"]; ok && json.Unmarshal([]byte(raw), &ids) == nil {
				names := make([]string, 0, len(ids))
				for _, resource := range ids {
					names = append(names, resourceName(resource))
				}
				entry.Detail = "清空直接授权；部门和目录组继承授权不变"
				if len(names) > 0 {
					entry.Detail = "直接授权：" + strings.Join(names, "、") + "；继承授权不变"
				}
			}
		case "resource.save", "resource.remove":
			// Walk in commit order so a newly recorded resource name survives later deletion/renaming.
			if code == "resource.save" && params["name"] != "" {
				resources[id] = params["name"]
			}
			entry.Operation = map[string]string{"resource.save": "保存资源", "resource.remove": "删除资源"}[code]
			entry.Target = resourceName(id)
		case "grant.add", "grant.remove":
			entry.Operation = map[string]string{"grant.add": "授予资源访问", "grant.remove": "撤销资源访问"}[code]
			entry.Target, entry.Detail = resourceName(id), "原记录未保存授权对象"
			subject := params["subject"]
			if subject != "" {
				switch params["kind"] {
				case "user":
					entry.Detail = "授权对象：用户「" + userName(subject) + "」"
				case "department":
					name := state.DepartmentNames[subject]
					if name == "" {
						name = "名称未留存"
					}
					entry.Detail = "授权对象：部门「" + name + "」（包含子部门）"
				case "group":
					name := state.Groups[subject]
					if name == "" {
						name = "名称未留存"
					}
					entry.Detail = "授权对象：目录组「" + name + "」"
				}
			}
			if code == "grant.add" && params["expires"] != "" {
				entry.Detail += "；有效期至：" + params["expires"]
			}
		case "grant.expire":
			entry.Operation = "限时授权到期自动撤销"
			entry.Target = "资源授权"
			if params["count"] != "" {
				entry.Detail = "已自动撤销 " + params["count"] + " 条到期授权"
			} else {
				entry.Detail = "系统自动撤销已到期限时授权"
			}
		case "directory.configure", "directory.sync":
			entry.Operation = map[string]string{"directory.configure": "更新 LDAP 设置", "directory.sync": "同步目录用户"}[code]
			entry.Target = "身份集成"
		case "wireguard.configure":
			entry.Operation, entry.Target, entry.Detail = "保存 WireGuard 配置", "WireGuard 配置", "请以网关确认的发布状态为准"
		case "wireguard.profile.issue", "wireguard.profile.activate", "wireguard.profile.download":
			entry.Operation = map[string]string{"wireguard.profile.issue": "申请 WireGuard 凭证", "wireguard.profile.activate": "启用 WireGuard 凭证", "wireguard.profile.download": "生成 WireGuard 配置"}[code]
			entry.Target = credentialOwner(id)
		case "openvpn.configure", "openvpn.rollback", "openvpn.reconcile":
			entry.Operation = map[string]string{"openvpn.configure": "保存 VPN 配置", "openvpn.rollback": "回滚 VPN 配置", "openvpn.reconcile": "同步网关配置"}[code]
			entry.Target, entry.Detail = "VPN 配置", "此记录不代表网关最终生效状态，请以当前 VPN 状态为准"
		case "access.migrate":
			entry.Operation, entry.Target = "升级管理员权限规则", "系统"
		case "node.migrate":
			entry.Operation, entry.Target = "升级接入节点配置", "系统"
		case "profile.issue", "profile.activate", "profile.download", "device.revoke", "device.revoked":
			entry.Operation = map[string]string{"profile.issue": "申请 VPN 凭证", "profile.activate": "启用 VPN 凭证", "profile.download": "下载 VPN 配置", "device.revoke": "请求吊销 VPN 凭证", "device.revoked": "完成吊销 VPN 凭证"}[code]
			entry.Target = credentialOwner(id)
		case "session.disconnect.requested", "session.disconnect.succeeded", "session.disconnect.unconfirmed":
			entry.Operation = "断开连接"
			entry.Target = params["remote"]
			if entry.Target == "" {
				entry.Target = "VPN 会话"
			}
			entry.Detail = "会话 " + params["client"]
			switch code {
			case "session.disconnect.requested":
				entry.Operation, entry.Result = "请求断开连接", "requested"
			case "session.disconnect.succeeded":
				entry.Result = "succeeded"
			case "session.disconnect.unconfirmed":
				entry.Result = "unconfirmed"
				entry.Detail += "；请查看当前在线会话，确认是否已断开"
			}
		default:
			entry.Result, entry.Detail = "unknown", "暂未识别此事件，请查看原始记录"
		}
		result = append(result, entry)
	}
	return result
}

const maxAuditExportRows = 50000

func parseAuditRequestFilter(r *http.Request) (domain.AuditFilter, string, error) {
	q := r.URL.Query()
	filter := domain.AuditFilter{
		Actor:        strings.TrimSpace(q.Get("actor")),
		ActionPrefix: strings.TrimSpace(q.Get("action")),
	}
	if raw := strings.TrimSpace(q.Get("from")); raw != "" {
		parsed, err := time.Parse(time.RFC3339Nano, raw)
		if err != nil {
			return domain.AuditFilter{}, "", errors.New("起始时间格式无效，请使用 RFC3339 格式")
		}
		filter.From = parsed.UTC()
	}
	if raw := strings.TrimSpace(q.Get("to")); raw != "" {
		parsed, err := time.Parse(time.RFC3339Nano, raw)
		if err != nil {
			return domain.AuditFilter{}, "", errors.New("结束时间格式无效，请使用 RFC3339 格式")
		}
		filter.To = parsed.UTC()
	}
	if !filter.From.IsZero() && !filter.To.IsZero() && filter.From.After(filter.To) {
		return domain.AuditFilter{}, "", errors.New("起始时间不能晚于结束时间")
	}
	return filter, strings.ToLower(strings.TrimSpace(q.Get("q"))), nil
}

func filterAuditEntriesByQuery(entries []auditEntry, query string) []auditEntry {
	if query == "" {
		return entries
	}
	filtered := make([]auditEntry, 0, len(entries))
	for _, entry := range entries {
		if strings.Contains(strings.ToLower(entry.ActorName), query) ||
			strings.Contains(strings.ToLower(entry.Operation), query) ||
			strings.Contains(strings.ToLower(entry.Target), query) ||
			strings.Contains(strings.ToLower(entry.Detail), query) ||
			strings.Contains(strings.ToLower(entry.Actor), query) ||
			strings.Contains(strings.ToLower(entry.Action), query) {
			filtered = append(filtered, entry)
		}
	}
	return filtered
}

func (a *app) queryAuditEntries(ctx context.Context, state domain.State, filter domain.AuditFilter, query string, page, pageSize int, exportLimit int) ([]auditEntry, int, error) {
	querier, hasSQL := a.options.DB.(interface {
		AuditQuery(context.Context, domain.AuditFilter) ([]domain.Event, int, error)
	})
	if query == "" && hasSQL {
		sqlFilter := filter
		if exportLimit > 0 {
			sqlFilter.Limit = exportLimit
			sqlFilter.Offset = 0
		} else {
			sqlFilter.Limit = pageSize
			sqlFilter.Offset = (page - 1) * pageSize
		}
		descEvents, total, err := querier.AuditQuery(ctx, sqlFilter)
		if err != nil {
			return nil, 0, err
		}
		slices.Reverse(descEvents)
		items := auditEntries(descEvents, state)
		slices.Reverse(items)
		return items, total, nil
	}

	var events []domain.Event
	var err error
	if hasSQL {
		const (
			auditScanBatch   = 1000
			maxAuditScanRows = 50000
		)
		filtered := make([]auditEntry, 0, min(max(pageSize, exportLimit), 256))
		totalMatched := 0
		scanned := 0
		for offset := 0; scanned < maxAuditScanRows; offset += auditScanBatch {
			batchLimit := min(auditScanBatch, maxAuditScanRows-scanned)
			sqlFilter := filter
			sqlFilter.Limit = batchLimit
			sqlFilter.Offset = offset
			descBatch, _, qErr := querier.AuditQuery(ctx, sqlFilter)
			if qErr != nil {
				return nil, 0, qErr
			}
			if len(descBatch) == 0 {
				break
			}
			scanned += len(descBatch)
			slices.Reverse(descBatch)
			batchEntries := auditEntries(descBatch, state)
			slices.Reverse(batchEntries)
			matched := filterAuditEntriesByQuery(batchEntries, query)
			for _, item := range matched {
				totalMatched++
				if exportLimit > 0 {
					if len(filtered) < exportLimit {
						filtered = append(filtered, item)
					}
				} else {
					start := (page - 1) * pageSize
					if totalMatched-1 >= start && len(filtered) < pageSize {
						filtered = append(filtered, item)
					}
				}
			}
			if exportLimit > 0 && len(filtered) >= exportLimit {
				break
			}
			if len(descBatch) < batchLimit {
				break
			}
		}
		return filtered, totalMatched, nil
	} else {
		events, err = a.options.DB.Audit(ctx)
		if err != nil {
			return nil, 0, err
		}
	}

	entries := auditEntries(events, state)
	slices.Reverse(entries)
	filtered := filterAuditEntriesByQuery(entries, query)
	total := len(filtered)
	if exportLimit > 0 {
		if len(filtered) > exportLimit {
			filtered = filtered[:exportLimit]
		}
		return filtered, total, nil
	}
	if total == 0 || page-1 > (total-1)/pageSize {
		return []auditEntry{}, total, nil
	}
	start := (page - 1) * pageSize
	end := min(start+pageSize, total)
	return filtered[start:end], total, nil
}

func (a *app) readAudit(w http.ResponseWriter, r *http.Request) {
	page := 1
	if raw := strings.TrimSpace(r.URL.Query().Get("page")); raw != "" {
		if parsed, err := strconv.Atoi(raw); err == nil && parsed > 0 {
			page = parsed
		}
	}
	pageSize := 20
	if raw := strings.TrimSpace(r.URL.Query().Get("pageSize")); raw != "" {
		if parsed, err := strconv.Atoi(raw); err == nil && parsed > 0 {
			pageSize = min(parsed, 100)
		}
	}
	filter, query, err := parseAuditRequestFilter(r)
	if err != nil {
		fail(w, 400, err)
		return
	}

	state, err := a.options.DB.State(r.Context())
	if err != nil {
		fail(w, 500, err)
		return
	}

	items, total, err := a.queryAuditEntries(r.Context(), state, filter, query, page, pageSize, 0)
	if err != nil {
		fail(w, 500, err)
		return
	}
	write(w, 200, map[string]any{
		"Items":    items,
		"Total":    total,
		"Page":     page,
		"PageSize": pageSize,
	})
}

func sanitizeCSVCell(value string) string {
	trimmed := strings.TrimLeft(value, " \t\r\n")
	if trimmed != "" {
		switch trimmed[0] {
		case '=', '+', '-', '@':
			return "'" + value
		}
	}
	if value != "" {
		switch value[0] {
		case '=', '+', '-', '@', '\t', '\r', '\n':
			return "'" + value
		}
	}
	return value
}

func (a *app) exportAudit(w http.ResponseWriter, r *http.Request) {
	format := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("format")))
	if format == "" {
		format = "csv"
	}
	if format != "csv" && format != "json" {
		fail(w, 400, errors.New("仅支持导出 csv 或 json 格式"))
		return
	}
	filter, query, err := parseAuditRequestFilter(r)
	if err != nil {
		fail(w, 400, err)
		return
	}
	state, err := a.options.DB.State(r.Context())
	if err != nil {
		fail(w, 500, err)
		return
	}
	items, _, err := a.queryAuditEntries(r.Context(), state, filter, query, 1, maxAuditExportRows, maxAuditExportRows)
	if err != nil {
		fail(w, 500, err)
		return
	}
	timestamp := time.Now().UTC().Format("20060102-150405")
	if format == "json" {
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.Header().Set("Content-Disposition", `attachment; filename="audit-`+timestamp+`.json"`)
		_ = json.NewEncoder(w).Encode(items)
		return
	}
	w.Header().Set("Content-Type", "text/csv; charset=utf-8")
	w.Header().Set("Content-Disposition", `attachment; filename="audit-`+timestamp+`.csv"`)
	// UTF-8 BOM ensures Excel opens Chinese headers without garbled text.
	_, _ = w.Write([]byte("\xef\xbb\xbf"))
	writer := csv.NewWriter(w)
	_ = writer.Write([]string{"时间(UTC)", "操作人", "操作人ID", "操作类型", "目标对象", "详情", "结果", "原始动作"})
	for _, item := range items {
		_ = writer.Write([]string{
			sanitizeCSVCell(item.At),
			sanitizeCSVCell(item.ActorName),
			sanitizeCSVCell(item.Actor),
			sanitizeCSVCell(item.Operation),
			sanitizeCSVCell(item.Target),
			sanitizeCSVCell(item.Detail),
			sanitizeCSVCell(item.Result),
			sanitizeCSVCell(item.Action),
		})
	}
	writer.Flush()
}
