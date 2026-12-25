// Package service provides pure domain services for the observability bounded context.
package service

import (
	"bytes"
	"encoding/csv"
	"encoding/json"
	"regexp"
	"strconv"
	"strings"

	"github.com/goairix/openvpn/internal/domain/observability/model"
)

var auditParameterPattern = regexp.MustCompile(`([a-z_]+)=("(?:\\.|[^"\\])*"|[^\s]+)`)

var moduleDisplayNames = map[string]string{
	"wireguard": "WireGuard 配置",
	"sites":     "接入节点",
	"accounts":  "用户管理",
	"resources": "资源授权",
	"sessions":  "在线会话",
	"vpn":       "VPN 配置",
	"directory": "身份集成",
	"audit":     "操作审计",
}

// AuditFormatter translates raw audit action strings into human-readable Chinese entries and CSV exports.
type AuditFormatter struct{}

// NewAuditFormatter creates a stateless AuditFormatter.
func NewAuditFormatter() *AuditFormatter {
	return &AuditFormatter{}
}

// Format converts events in chronological commit order into human-readable entries.
func (f *AuditFormatter) Format(events []model.AuditEvent, catalog model.AuditCatalog) []model.FormattedAuditEvent {
	userName := func(id string) string {
		if id == "system" {
			return "系统"
		}
		if name := catalog.UserNames[id]; name != "" {
			return name
		}
		if strings.HasPrefix(id, "local:") {
			return strings.TrimPrefix(id, "local:")
		}
		if strings.HasPrefix(id, "scim:") {
			return "SCIM (" + strings.TrimPrefix(id, "scim:") + ")"
		}
		if strings.HasPrefix(id, "sa:") {
			return "服务账号 (" + strings.TrimPrefix(id, "sa:") + ")"
		}
		if id == "admin" {
			return "管理员"
		}
		return "用户（名称未留存）"
	}

	resources := make(map[string]string, len(catalog.ResourceNames))
	for id, name := range catalog.ResourceNames {
		resources[id] = name
	}
	resourceName := func(id string) string {
		if name := resources[id]; name != "" {
			return name
		}
		return "资源（名称未留存）"
	}

	credentialOwner := func(id string) string {
		if owner := catalog.DeviceOwners[id]; owner != "" {
			return owner
		}
		return "VPN 凭证（账号未留存）"
	}

	result := make([]model.FormattedAuditEvent, 0, len(events))
	for _, event := range events {
		entry := model.FormattedAuditEvent{
			AuditEvent: event,
			ActorName:  userName(event.Actor),
			Operation:  "其他操作",
			Target:     "—",
			Result:     "recorded",
		}
		fields := strings.Fields(event.Action)
		code, id := "", ""
		if len(fields) > 0 {
			code = fields[0]
		}
		if len(fields) > 1 {
			id = fields[1]
		}
		params := make(map[string]string)
		for _, match := range auditParameterPattern.FindAllStringSubmatch(event.Action, -1) {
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
			entry.Operation = map[string]string{
				"site.save":             "保存节点",
				"site.delete":           "删除节点",
				"site.profile.issue":    "签发节点凭证",
				"site.profile.activate": "启用节点凭证",
				"site.profile.download": "下载节点配置",
				"site.profile.revoke":   "吊销节点凭证",
				"node.address.release":  "释放节点隧道地址",
			}[code]
			entry.Target = catalog.SiteNames[id]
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
		case "site.ha.switch", "site.ha.failover", "site.ha.configure":
			entry.Operation = map[string]string{
				"site.ha.switch":    "手动切换接入节点 HA 主备",
				"site.ha.failover":  "接入节点 HA 自动故障切换",
				"site.ha.configure": "更新接入节点 HA 切换参数",
			}[code]
			entry.Target = id
			if entry.Target == "" {
				entry.Target = "接入节点 HA"
			}
			if params["to"] != "" {
				entry.Detail = "切换：" + params["from"] + " → " + params["to"]
			}
		case "local-user.bootstrap", "local-user.create", "local-user.password", "user.delete":
			entry.Operation = map[string]string{
				"local-user.bootstrap": "初始化本地管理员",
				"local-user.create":    "创建本地账号",
				"local-user.password":  "重置登录密码",
				"user.delete":          "删除用户",
			}[code]
			entry.Target = userName(id)
		case "account.password.change", "user.password.change":
			entry.Operation = "修改个人密码"
			if id != "" {
				entry.Target = userName(id)
			} else {
				entry.Target = userName(event.Actor)
			}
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
		case "stepup.verify", "stepup.revoke":
			entry.Operation = map[string]string{
				"stepup.verify": "完成数据面重认证（Step-Up）",
				"stepup.revoke": "吊销数据面重认证通行证",
			}[code]
			entry.Target = userName(id)
			if code == "stepup.verify" && params["method"] != "" {
				entry.Detail = "认证方式：" + params["method"]
				if params["ttl"] != "" {
					entry.Detail += "；有效期：" + params["ttl"]
				}
			}
		case "security.policy":
			entry.Operation = "更新全局安全策略"
			entry.Target = "安全策略"
		case "geoip.import":
			entry.Operation = "导入离线地域 IP 库"
			entry.Target = "离线地域 IP 库"
			if params["count"] != "" {
				entry.Detail = "导入 " + params["count"] + " 条网段，覆盖 " + params["countries"] + " 个国家/地区"
			}
		case "policy.dynamic.sync":
			entry.Operation = "动态策略状态同步"
			entry.Target = "网关访问策略"
			if params["reason"] != "" {
				entry.Detail = "触发原因：" + params["reason"]
			}
		case "access_request.create", "access_request.cancel", "access_request.approve", "access_request.reject", "access_request.expire":
			entry.Operation = map[string]string{
				"access_request.create":  "提交临时权限申请",
				"access_request.cancel":  "撤销临时权限申请",
				"access_request.approve": "批准临时权限申请",
				"access_request.reject":  "拒绝临时权限申请",
				"access_request.expire":  "临时权限申请超时关闭",
			}[code]
			entry.Target = params["target"]
			if entry.Target == "" {
				entry.Target = id
			}
			if params["requester"] != "" {
				entry.Detail = "申请人：" + params["requester"]
				if params["minutes"] != "" {
					entry.Detail += "；时长：" + params["minutes"] + " 分钟"
				}
			}
		case "review.campaign.create", "review.campaign.cancel", "review.decide", "review.overdue_revoke":
			entry.Operation = map[string]string{
				"review.campaign.create": "创建定期权限复核活动",
				"review.campaign.cancel": "取消定期权限复核活动",
				"review.decide":          "提交权限复核决策",
				"review.overdue_revoke":  "权限复核逾期自动撤权",
			}[code]
			entry.Target = params["name"]
			if entry.Target == "" {
				entry.Target = params["target"]
			}
			if entry.Target == "" {
				entry.Target = id
			}
			if params["decision"] != "" {
				entry.Detail = "决策：" + params["decision"] + "；对象：" + params["subject"]
			} else if params["count"] != "" {
				entry.Detail = "自动撤销逾期未审授权 " + params["count"] + " 条"
			} else if params["items"] != "" {
				entry.Detail = "纳入待复核授权 " + params["items"] + " 条"
			}
		case "oidc.configure":
			entry.Operation = "更新 OIDC 单点登录配置"
			entry.Target = "OIDC 登录"
		case "oidc.login":
			entry.Operation = "OIDC 单点登录"
			entry.Target = userName(event.Actor)
		case "alerts.configure":
			entry.Operation = "更新 Webhook 告警配置"
			entry.Target = "告警配置"
		case "flow_audit.configure":
			entry.Operation = "更新流量日志审计策略"
			entry.Target = "流量审计"
			if params["mode"] != "" {
				entry.Detail = "采集模式：" + params["mode"] + "；保留天数：" + params["retention"] + " 天"
			}
		case "anomaly.policy.configure":
			entry.Operation = "更新异常检测与自动隔离策略"
			entry.Target = "异常检测"
			if params["enabled"] != "" {
				entry.Detail = "启用：" + params["enabled"] + "；扫描阈值：" + params["scan"] + "；自动隔离（扫描/异地）：" + params["isolate_scan"] + "/" + params["isolate_travel"]
			}
		case "anomaly.detected":
			entry.Operation = "检测到安全异常"
			entry.Target = params["user"]
			if entry.Target == "" {
				entry.Target = id
			}
			entry.Detail = "规则：" + params["rule"] + "；自动隔离：" + params["isolated"]
		case "anomaly.resolve":
			entry.Operation = "处置安全异常"
			entry.Target = id
			entry.Detail = "状态：" + params["status"] + "；解除隔离：" + params["unisolate"]
		case "gateway_group.save", "gateway_group.delete":
			entry.Operation = map[string]string{
				"gateway_group.save":   "保存网关组",
				"gateway_group.delete": "删除网关组",
			}[code]
			entry.Target = params["name"]
			if entry.Target == "" {
				entry.Target = id
			}
		case "gateway.save", "gateway.delete", "gateway.bundle.issue", "gateway.ca.init":
			entry.Operation = map[string]string{
				"gateway.save":         "保存网关节点",
				"gateway.delete":       "删除网关节点",
				"gateway.bundle.issue": "签发远程网关 mTLS 证书包",
				"gateway.ca.init":      "初始化管理平面 mTLS CA",
			}[code]
			entry.Target = params["name"]
			if entry.Target == "" {
				entry.Target = id
			}
			if params["fingerprint"] != "" {
				entry.Detail = "证书指纹前缀：" + params["fingerprint"]
			}
		case "backup.configure", "backup.run", "backup.delete":
			entry.Operation = map[string]string{
				"backup.configure": "更新加密备份与灾备策略",
				"backup.run":       "执行加密备份",
				"backup.delete":    "删除备份记录与文件",
			}[code]
			entry.Target = "加密灾备"
			if code == "backup.delete" && id != "" {
				entry.Target = id
			} else if code == "backup.configure" && params["schedule"] != "" {
				entry.Detail = "周期：" + params["schedule"] + "；S3 归档：" + params["s3"] + "；保留：" + params["retention"] + " 份"
			} else if code == "backup.run" && params["kind"] != "" {
				entry.Detail = "类型：" + params["kind"] + "；目标数：" + params["targets"] + "；策略版本：v" + params["version"]
			}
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
					name := moduleDisplayNames[module]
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
			if code == "resource.save" && params["name"] != "" {
				resources[id] = params["name"]
			}
			entry.Operation = map[string]string{
				"resource.save":   "保存资源",
				"resource.remove": "删除资源",
			}[code]
			entry.Target = resourceName(id)
		case "fqdn.configure", "fqdn.refresh":
			entry.Operation = map[string]string{
				"fqdn.configure": "更新域名解析策略",
				"fqdn.refresh":   "手动刷新域名资源解析",
			}[code]
			entry.Target = "域名资源解析"
			if code == "fqdn.configure" && params["refresh"] != "" {
				entry.Detail = "刷新周期：" + params["refresh"] + " 秒；保留期：" + params["grace"] + " 秒；自定义 DNS：" + params["servers"] + " 个"
			} else if code == "fqdn.refresh" && params["domains"] != "" {
				entry.Detail = "检测域名 " + params["domains"] + " 个，有效解析 " + params["resolved"] + " 条，安全拦截 " + params["rejected"] + " 条"
			}
		case "resource_group.save", "resource_group.delete":
			entry.Operation = map[string]string{
				"resource_group.save":   "保存资源组",
				"resource_group.delete": "删除资源组",
			}[code]
			entry.Target = params["name"]
			if entry.Target == "" {
				entry.Target = id
			}
		case "access_template.save", "access_template.delete", "access_template.apply":
			entry.Operation = map[string]string{
				"access_template.save":   "保存访问模板",
				"access_template.delete": "删除访问模板",
				"access_template.apply":  "套用访问模板",
			}[code]
			entry.Target = params["name"]
			if entry.Target == "" {
				entry.Target = id
			}
			if code == "access_template.apply" && params["subject"] != "" {
				entry.Detail = "授权对象：" + params["kind"] + "「" + params["subject"] + "」"
			}
		case "grant.add", "grant.remove":
			entry.Operation = map[string]string{
				"grant.add":    "授予资源访问",
				"grant.remove": "撤销资源访问",
			}[code]
			targetName := resourceName(id)
			if params["target_kind"] == "group" {
				targetName = "资源组 " + id
			}
			entry.Target, entry.Detail = targetName, "原记录未保存授权对象"
			subject := params["subject"]
			if subject != "" {
				switch params["kind"] {
				case "user":
					entry.Detail = "授权对象：用户「" + userName(subject) + "」"
				case "department":
					name := catalog.DepartmentNames[subject]
					if name == "" {
						name = "名称未留存"
					}
					entry.Detail = "授权对象：部门「" + name + "」（包含子部门）"
				case "group":
					name := catalog.GroupNames[subject]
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
		case "directory.configure", "directory.sync", "directory.cloud.configure":
			entry.Operation = map[string]string{
				"directory.configure":       "更新 LDAP 设置",
				"directory.sync":            "同步目录用户",
				"directory.cloud.configure": "更新云目录同步配置",
			}[code]
			entry.Target = "身份集成"
			if code == "directory.cloud.configure" && params["count"] != "" {
				entry.Detail = "已配置云目录源 " + params["count"] + " 个"
			}
		case "scim.configure", "scim.token.rotate":
			entry.Operation = map[string]string{
				"scim.configure":    "更新 SCIM 2.0 自动供号配置",
				"scim.token.rotate": "轮换 SCIM 2.0 认证令牌",
			}[code]
			entry.Target = "SCIM 2.0"
			if code == "scim.configure" && params["enabled"] != "" {
				st := "关闭"
				if params["enabled"] == "true" {
					st = "开启"
				}
				entry.Detail = "状态：" + st
				if params["source"] != "" {
					entry.Detail += "；来源标识：" + params["source"]
				}
			}
		case "scim.user.create", "scim.user.update", "scim.user.patch", "scim.user.delete":
			entry.Operation = map[string]string{
				"scim.user.create": "SCIM 创建用户",
				"scim.user.update": "SCIM 更新用户",
				"scim.user.patch":  "SCIM 局部更新用户",
				"scim.user.delete": "SCIM 删除用户",
			}[code]
			entry.Target = userName(id)
		case "scim.group.create", "scim.group.update", "scim.group.patch", "scim.group.delete":
			entry.Operation = map[string]string{
				"scim.group.create": "SCIM 创建目录组",
				"scim.group.update": "SCIM 更新目录组",
				"scim.group.patch":  "SCIM 局部更新目录组",
				"scim.group.delete": "SCIM 删除目录组",
			}[code]
			entry.Target = catalog.GroupNames[id]
			if entry.Target == "" {
				entry.Target = id
			}
		case "wireguard.configure":
			entry.Operation, entry.Target, entry.Detail = "保存 WireGuard 配置", "WireGuard 配置", "请以网关确认的发布状态为准"
		case "wireguard.psk_rotate":
			entry.Operation, entry.Target, entry.Detail = "轮换 WireGuard 预共享密钥（PQ-PSK）", "WireGuard 配置", "已轮换设备级后量子 PSK，请以网关确认的发布状态为准"
		case "ipsec.configure":
			entry.Operation, entry.Target, entry.Detail = "保存 IPsec / IKEv2 配置", "IPsec / IKEv2 配置", "请以网关确认的发布状态为准"
		case "ztna.app.save", "ztna.app.delete":
			entry.Operation = map[string]string{
				"ztna.app.save":   "保存 ZTNA 应用",
				"ztna.app.delete": "删除 ZTNA 应用",
			}[code]
			entry.Target = params["name"]
			if entry.Target == "" {
				entry.Target = params["id"]
			}
			if entry.Target == "" {
				entry.Target = "ZTNA 应用"
			}
		case "dns_proxy.configure":
			entry.Operation = "更新私有 DNS 代理配置"
			entry.Target = "私有 DNS 代理"
			if params["enabled"] != "" {
				st := "关闭"
				if params["enabled"] == "true" {
					st = "开启"
				}
				enforce := "关闭"
				if params["enforce"] == "true" {
					enforce = "开启"
				}
				entry.Detail = "状态：" + st + "；端口：" + params["port"] + "；授权隔离：" + enforce + "；日志保留：" + params["retention"] + " 天"
			}
		case "exit_node.configure":
			entry.Operation = "更新出口节点（Exit Node）策略"
			entry.Target = "出口节点"
			if params["enabled"] != "" {
				st := "关闭"
				if params["enabled"] == "true" {
					st = "开启"
				}
				entry.Detail = "状态：" + st + "；白名单用户/部门/组：" + params["users"] + "/" + params["depts"] + "/" + params["groups"]
			}
		case "site_route.save", "site_route.delete":
			entry.Operation = map[string]string{
				"site_route.save":   "保存站点互联路由",
				"site_route.delete": "删除站点互联路由",
			}[code]
			entry.Target = params["id"]
			if entry.Target == "" {
				entry.Target = "站点互联路由"
			}
		case "syslog.configure":
			entry.Operation = "更新 Syslog SIEM 外发配置"
			entry.Target = "Syslog 外发"
			if params["enabled"] != "" {
				st := "关闭"
				if params["enabled"] == "true" {
					st = "开启"
				}
				entry.Detail = "状态：" + st + "；协议：" + params["proto"] + "；目标：" + params["host"] + "；订阅类别：" + params["categories"] + " 项"
			}
		case "api_token.create", "api_token.rotate", "api_token.revoke":
			entry.Operation = map[string]string{
				"api_token.create": "创建 API 令牌",
				"api_token.rotate": "轮换 API 令牌",
				"api_token.revoke": "吊销 API 令牌",
			}[code]
			entry.Target = params["name"]
			if entry.Target == "" {
				entry.Target = params["id"]
			}
			if entry.Target == "" {
				entry.Target = "API 令牌"
			}
			if params["kind"] == "service_account" {
				entry.Detail = "类型：服务账号令牌"
				if params["modules"] != "" {
					entry.Detail += "；授权模块数：" + params["modules"]
				}
			} else if params["kind"] == "personal_sync" {
				entry.Detail = "类型：个人 CLI 同步令牌"
			}
		case "webauthn.register", "webauthn.delete", "webauthn.login":
			entry.Operation = map[string]string{
				"webauthn.register": "注册通行密钥（Passkey）",
				"webauthn.delete":   "删除通行密钥（Passkey）",
				"webauthn.login":    "通行密钥（Passkey）登录",
			}[code]
			entry.Target = params["name"]
			if entry.Target == "" {
				entry.Target = userName(event.Actor)
			}
			if params["id"] != "" {
				entry.Detail = "凭证 ID：" + params["id"]
			}
		case "wireguard.profile.issue", "wireguard.profile.activate", "wireguard.profile.download":
			entry.Operation = map[string]string{
				"wireguard.profile.issue":    "申请 WireGuard 凭证",
				"wireguard.profile.activate": "启用 WireGuard 凭证",
				"wireguard.profile.download": "生成 WireGuard 配置",
			}[code]
			entry.Target = credentialOwner(id)
		case "openvpn.configure", "openvpn.rollback", "openvpn.reconcile":
			entry.Operation = map[string]string{
				"openvpn.configure": "保存 VPN 配置",
				"openvpn.rollback":  "回滚 VPN 配置",
				"openvpn.reconcile": "同步网关配置",
			}[code]
			entry.Target, entry.Detail = "VPN 配置", "此记录不代表网关最终生效状态，请以当前 VPN 状态为准"
		case "qos.configure":
			entry.Operation = "更新带宽限速策略（QoS）"
			entry.Target = "带宽限速"
			if params["enabled"] != "" {
				stateText := "关闭"
				if params["enabled"] == "true" {
					stateText = "开启"
				}
				entry.Detail = "状态：" + stateText + "；默认下行：" + params["default_down"] + " kbps，默认上行：" + params["default_up"] + " kbps；自定义用户：" + params["overrides"] + " 人"
			}
		case "access.migrate":
			entry.Operation, entry.Target = "升级管理员权限规则", "系统"
		case "node.migrate":
			entry.Operation, entry.Target = "升级接入节点配置", "系统"
		case "profile.issue", "profile.activate", "profile.download", "device.revoke", "device.revoked":
			entry.Operation = map[string]string{
				"profile.issue":    "申请 VPN 凭证",
				"profile.activate": "启用 VPN 凭证",
				"profile.download": "下载 VPN 配置",
				"device.revoke":    "请求吊销 VPN 凭证",
				"device.revoked":   "完成吊销 VPN 凭证",
			}[code]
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

// FilterByQuery filters formatted audit entries by a case-insensitive substring across visible and raw fields.
func (f *AuditFormatter) FilterByQuery(entries []model.FormattedAuditEvent, query string) []model.FormattedAuditEvent {
	q := strings.ToLower(strings.TrimSpace(query))
	if q == "" {
		return entries
	}
	filtered := make([]model.FormattedAuditEvent, 0, len(entries))
	for _, entry := range entries {
		if strings.Contains(strings.ToLower(entry.ActorName), q) ||
			strings.Contains(strings.ToLower(entry.Operation), q) ||
			strings.Contains(strings.ToLower(entry.Target), q) ||
			strings.Contains(strings.ToLower(entry.Detail), q) ||
			strings.Contains(strings.ToLower(entry.Actor), q) ||
			strings.Contains(strings.ToLower(entry.Action), q) {
			filtered = append(filtered, entry)
		}
	}
	return filtered
}

// SanitizeCSVCell defends spreadsheet consumers against formula injection (=, +, -, @, control prefixes).
func SanitizeCSVCell(value string) string {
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

// ExportCSV serializes formatted audit entries as UTF-8 BOM CSV with formula-injection protection.
func (f *AuditFormatter) ExportCSV(entries []model.FormattedAuditEvent) ([]byte, error) {
	var buf bytes.Buffer
	// UTF-8 BOM ensures Excel opens Chinese headers without garbled text.
	_, _ = buf.Write([]byte("\xef\xbb\xbf"))
	writer := csv.NewWriter(&buf)
	if err := writer.Write([]string{"时间(UTC)", "操作人", "操作人ID", "操作类型", "目标对象", "详情", "结果", "原始动作"}); err != nil {
		return nil, err
	}
	for _, item := range entries {
		if err := writer.Write([]string{
			SanitizeCSVCell(item.At),
			SanitizeCSVCell(item.ActorName),
			SanitizeCSVCell(item.Actor),
			SanitizeCSVCell(item.Operation),
			SanitizeCSVCell(item.Target),
			SanitizeCSVCell(item.Detail),
			SanitizeCSVCell(item.Result),
			SanitizeCSVCell(item.Action),
		}); err != nil {
			return nil, err
		}
	}
	writer.Flush()
	if err := writer.Error(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}
