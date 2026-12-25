package service

import (
	"bytes"
	"encoding/csv"
	"strings"
	"testing"

	"github.com/goairix/openvpn/internal/domain/observability/model"
)

func TestAuditFormatterAllKnownActions(t *testing.T) {
	formatter := NewAuditFormatter()
	catalog := model.AuditCatalog{
		UserNames:       map[string]string{"local:alice": "Alice（alice）"},
		ResourceNames:   map[string]string{"res-1": "核心库"},
		SiteNames:       map[string]string{"site-1": "北京机房"},
		DepartmentNames: map[string]string{"dept-1": "研发部"},
		GroupNames:      map[string]string{"grp-1": "运维组"},
		DeviceOwners:    map[string]string{"dev-1": "Alice（alice）", "dev-site": "节点：北京机房"},
	}

	events := []model.AuditEvent{
		{At: "2026-12-24T01:00:00.000000Z", Actor: "local:alice", Action: "local-user.create local:bob"},
		{At: "2026-12-24T01:01:00.000000Z", Actor: "local:alice", Action: "mfa.enable"},
		{At: "2026-12-24T01:02:00.000000Z", Actor: "local:alice", Action: "oidc.configure"},
		{At: "2026-12-24T01:03:00.000000Z", Actor: "local:alice", Action: "alerts.configure"},
		{At: "2026-12-24T01:04:00.000000Z", Actor: "local:alice", Action: `grant.add res-1 kind=department subject="dept-1" expires=2027-01-01T00:00:00Z`},
		{At: "2026-12-24T01:05:00.000000Z", Actor: "local:alice", Action: "profile.download dev-1"},
		{At: "2026-12-24T01:06:00.000000Z", Actor: "system", Action: "grant.expire count=2"},
		{At: "2026-12-24T01:07:00.000000Z", Actor: "local:alice", Action: "unknown.action foo"},
	}

	entries := formatter.Format(events, catalog)
	if len(entries) != len(events) {
		t.Fatalf("got %d entries, want %d", len(entries), len(events))
	}
	if entries[0].ActorName != "Alice（alice）" || entries[0].Operation != "创建本地账号" || entries[0].Target != "bob" {
		t.Fatalf("unexpected entry[0]: %+v", entries[0])
	}
	if entries[1].Operation != "启用两步验证（2FA）" {
		t.Fatalf("unexpected entry[1]: %+v", entries[1])
	}
	if entries[2].Operation != "更新 OIDC 单点登录配置" || entries[3].Operation != "更新 Webhook 告警配置" {
		t.Fatalf("unexpected entry[2..3]: %+v %+v", entries[2], entries[3])
	}
	if entries[4].Target != "核心库" || !strings.Contains(entries[4].Detail, "研发部") || !strings.Contains(entries[4].Detail, "2027-01-01T00:00:00Z") {
		t.Fatalf("unexpected entry[4]: %+v", entries[4])
	}
	if entries[5].Operation != "下载 VPN 配置" || entries[5].Target != "Alice（alice）" {
		t.Fatalf("unexpected entry[5]: %+v", entries[5])
	}
	if entries[6].ActorName != "系统" || !strings.Contains(entries[6].Detail, "2 条") {
		t.Fatalf("unexpected entry[6]: %+v", entries[6])
	}
	if entries[7].Result != "unknown" {
		t.Fatalf("expected unknown result for unrecognized action, got %+v", entries[7])
	}
}

func TestAuditFormatterCSVFormulaGuard(t *testing.T) {
	formatter := NewAuditFormatter()
	entries := []model.FormattedAuditEvent{
		{
			AuditEvent: model.AuditEvent{
				At:     "2026-12-24T01:00:00.000000Z",
				Actor:  "=CMD|'/C calc'!A0",
				Action: "+SUM(1,1)",
			},
			ActorName: "-evil",
			Operation: "其他操作",
			Target:    "@target",
			Detail:    "  =leadingSpace",
			Result:    "recorded",
		},
	}

	raw, err := formatter.ExportCSV(entries)
	if err != nil {
		t.Fatalf("export csv: %v", err)
	}
	if !bytes.HasPrefix(raw, []byte("\xef\xbb\xbf")) {
		t.Fatal("expected UTF-8 BOM prefix in CSV export")
	}
	rows, err := csv.NewReader(bytes.NewReader(bytes.TrimPrefix(raw, []byte("\xef\xbb\xbf")))).ReadAll()
	if err != nil {
		t.Fatalf("parse csv: %v", err)
	}
	if len(rows) != 2 {
		t.Fatalf("got %d rows, want 2", len(rows))
	}
	row := rows[1]
	checks := map[int]string{
		1: "'-evil",
		2: "'=CMD|'/C calc'!A0",
		4: "'@target",
		5: "'  =leadingSpace",
		7: "'+SUM(1,1)",
	}
	for idx, want := range checks {
		if row[idx] != want {
			t.Errorf("col %d: got %q, want %q", idx, row[idx], want)
		}
	}
}

func TestAuditFormatterExtendedM5ToM8Actions(t *testing.T) {
	formatter := NewAuditFormatter()
	catalog := model.AuditCatalog{
		UserNames:  map[string]string{"local:admin": "管理员（admin）"},
		GroupNames: map[string]string{"grp-1": "研发组"},
	}
	cases := []struct {
		actor      string
		action     string
		wantOp     string
		wantTarget string
	}{
		{"local:admin", "ztna.app.save name=pve-manager", "保存 ZTNA 应用", "pve-manager"},
		{"local:admin", "ztna.app.delete id=app-123", "删除 ZTNA 应用", "app-123"},
		{"local:admin", "ipsec.configure", "保存 IPsec / IKEv2 配置", "IPsec / IKEv2 配置"},
		{"local:admin", "wireguard.psk_rotate", "轮换 WireGuard 预共享密钥（PQ-PSK）", "WireGuard 配置"},
		{"local:admin", "dns_proxy.configure enabled=true port=5353 enforce=true retention=7", "更新私有 DNS 代理配置", "私有 DNS 代理"},
		{"local:admin", "exit_node.configure enabled=true users=2 depts=1 groups=0", "更新出口节点（Exit Node）策略", "出口节点"},
		{"local:admin", "site_route.save", "保存站点互联路由", "站点互联路由"},
		{"local:admin", "site_route.delete id=s2s-1", "删除站点互联路由", "s2s-1"},
		{"local:admin", "directory.cloud.configure count=2", "更新云目录同步配置", "身份集成"},
		{"local:admin", "scim.configure enabled=true source=okta", "更新 SCIM 2.0 自动供号配置", "SCIM 2.0"},
		{"local:admin", "scim.token.rotate", "轮换 SCIM 2.0 认证令牌", "SCIM 2.0"},
		{"scim:okta", "scim.user.create local:admin", "SCIM 创建用户", "管理员（admin）"},
		{"scim:okta", "scim.group.update grp-1", "SCIM 更新目录组", "研发组"},
		{"local:admin", "syslog.configure enabled=true proto=tls host=siem.local:6514 categories=4", "更新 Syslog SIEM 外发配置", "Syslog 外发"},
		{"local:admin", "api_token.create id=tok-1 kind=service_account name=ci-bot modules=3", "创建 API 令牌", "ci-bot"},
		{"local:admin", "webauthn.register id=cred-1 name=MacBook alg=-7", "注册通行密钥（Passkey）", "MacBook"},
		{"local:admin", "user.password.change local:admin", "修改个人密码", "管理员（admin）"},
	}

	events := make([]model.AuditEvent, len(cases))
	for i, tc := range cases {
		events[i] = model.AuditEvent{At: "2026-12-25T06:00:00.000000Z", Actor: tc.actor, Action: tc.action}
	}
	entries := formatter.Format(events, catalog)
	for i, tc := range cases {
		if entries[i].Result != "recorded" {
			t.Errorf("case %q: result = %q, want recorded", tc.action, entries[i].Result)
		}
		if entries[i].Operation != tc.wantOp {
			t.Errorf("case %q: operation = %q, want %q", tc.action, entries[i].Operation, tc.wantOp)
		}
		if entries[i].Target != tc.wantTarget {
			t.Errorf("case %q: target = %q, want %q", tc.action, entries[i].Target, tc.wantTarget)
		}
	}
}
