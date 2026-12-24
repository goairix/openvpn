package router_test

import (
	"strings"
	"testing"

	domain "github.com/goairix/openvpn/internal/infrastructure/persistence/statedoc"
)

func TestAuditEntriesDescribeOperations(t *testing.T) {
	state := domain.State{
		Users:           []domain.User{{ID: "local:admin", Username: "admin", DisplayName: "管理员"}, {ID: "local:alice", Username: "alice", DisplayName: "张三", Deleted: true}},
		ResourceNames:   map[string]string{"r1": "办公网络"},
		DepartmentNames: map[string]string{"dep1": "研发部"},
		Sites:           map[string]domain.Site{"node1": {ID: "node1", Name: "运维节点", Deleted: true}},
	}
	for _, tc := range []struct{ action, operation, target, detail, result string }{
		{"user.resources local:alice", "调整资源授权", "张三（alice）", "原记录未保存具体资源清单", "recorded"},
		{`user.resources local:alice resources=["r1"]`, "调整资源授权", "张三（alice）", "直接授权：办公网络", "recorded"},
		{`user.resources local:alice resources=[]`, "调整资源授权", "张三（alice）", "清空直接授权", "recorded"},
		{"user.update local:alice admin=true", "设为普通管理员", "张三（alice）", "", "recorded"},
		{"user.update local:alice admin=false enabled=false", "停用账号、设为普通用户", "张三（alice）", "", "recorded"},
		{"user.modules local:alice [accounts resources]", "调整管理权限", "张三（alice）", "用户管理、资源授权", "recorded"},
		{"user.modules local:alice []", "调整管理权限", "张三（alice）", "清空管理模块权限", "recorded"},
		{"local-user.password local:admin", "重置登录密码", "管理员（admin）", "", "recorded"},
		{"resource.remove deadbeef", "删除资源", "资源（名称未留存）", "", "recorded"},
		{`resource.save r1 name="新办公网络"`, "保存资源", "新办公网络", "", "recorded"},
		{"grant.add r1", "授予资源访问", "办公网络", "原记录未保存授权对象", "recorded"},
		{`grant.add r1 kind=department subject="dep1"`, "授予资源访问", "办公网络", "授权对象：部门「研发部」", "recorded"},
		{"openvpn.configure", "保存 VPN 配置", "VPN 配置", "不代表网关最终生效状态", "recorded"},
		{"openvpn.rollback", "回滚 VPN 配置", "VPN 配置", "不代表网关最终生效状态", "recorded"},
		{"access.migrate", "升级管理员权限规则", "系统", "", "recorded"},
		{"node.migrate", "升级接入节点配置", "系统", "", "recorded"},
		{"node.address.release node1", "释放节点隧道地址", "运维节点", "", "recorded"},
		{`site.save node1 name="运维节点" mapping=true mapping_port=52000 mappings="192.168.10.0/24 → 172.22.102.0/24"`, "保存节点", "运维节点", "节点 UDP 端口：52000", "recorded"},
		{`site.save node1 mapping=false`, "保存节点", "运维节点", "地址映射：关闭", "recorded"},
		{"node.address.release missing", "释放节点隧道地址", "节点（名称未留存）", "", "recorded"},
		{`session.disconnect.requested client=7 certificate="dev-test" remote="192.0.2.1:80" connected=2026-11-13T00:00:00Z`, "请求断开连接", "192.0.2.1:80", "会话 7", "requested"},
		{`session.disconnect.succeeded client=7 remote="192.0.2.1:80"`, "断开连接", "192.0.2.1:80", "", "succeeded"},
		{`session.disconnect.unconfirmed client=7 remote="192.0.2.1:80"`, "断开连接", "192.0.2.1:80", "请查看当前在线会话", "unconfirmed"},
		{"unknown.new-event opaque-value", "其他操作", "—", "查看原始记录", "unknown"},
	} {
		t.Run(tc.action, func(t *testing.T) {
			event := domain.Event{At: "2026-11-13T00:00:00Z", Actor: "local:admin", Action: tc.action}
			got := auditEntries([]domain.Event{event}, state)[0]
			if got.Operation != tc.operation || got.Target != tc.target || !strings.Contains(got.Detail, tc.detail) || got.Result != tc.result || got.ActorName != "管理员（admin）" {
				t.Fatalf("unexpected view: %+v", got)
			}
			if got.At != event.At || got.Actor != event.Actor || got.Action != event.Action {
				t.Fatal("original audit evidence was changed")
			}
		})
	}
}

func TestAuditRetainsRecordedResourceNamesAndSystemActor(t *testing.T) {
	events := []domain.Event{
		{Actor: "system", Action: `resource.save r1 name="研发 \"内网\""`},
		{Actor: "local:removed", Action: "resource.remove r1"},
	}
	got := auditEntries(events, domain.State{})
	if got[0].ActorName != "系统" || got[1].ActorName != "removed" || got[1].Target != `研发 "内网"` {
		t.Fatalf("lost recorded names: %+v", got)
	}
}
