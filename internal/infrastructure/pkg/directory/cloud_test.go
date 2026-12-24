package directory

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestFetchFeishuWeComDingTalkConnectors(t *testing.T) {
	ctx := context.Background()

	t.Run("feishu", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/open-apis/auth/v3/tenant_access_token/internal":
				_ = json.NewEncoder(w).Encode(map[string]any{"code": 0, "tenant_access_token": "t-feishu"})
			case "/open-apis/contact/v3/departments/0/children":
				_ = json.NewEncoder(w).Encode(map[string]any{
					"code": 0,
					"data": map[string]any{
						"has_more": false,
						"items": []map[string]any{
							{"open_department_id": "od-eng", "parent_department_id": "0", "name": "研发部"},
						},
					},
				})
			case "/open-apis/contact/v3/users/find_by_department":
				if r.URL.Query().Get("department_id") == "od-eng" {
					_ = json.NewEncoder(w).Encode(map[string]any{
						"code": 0,
						"data": map[string]any{
							"has_more": false,
							"items": []map[string]any{
								{"open_id": "ou-1", "name": "张三", "email": "zhangsan@corp.test", "department_ids": []string{"od-eng"}, "status": map[string]any{"is_activated": true}},
								{"open_id": "ou-2", "name": "离职员工", "email": "left@corp.test", "department_ids": []string{"od-eng"}, "status": map[string]any{"is_activated": true, "is_resigned": true}},
							},
						},
					})
					return
				}
				_ = json.NewEncoder(w).Encode(map[string]any{"code": 0, "data": map[string]any{"has_more": false, "items": []any{}}})
			default:
				w.WriteHeader(http.StatusNotFound)
			}
		}))
		defer srv.Close()

		snap, err := FetchCloud(ctx, CloudConfig{
			ID: "feishu", Provider: ProviderFeishu, AppID: "cli_1", AppSecret: "sec_1", BaseURL: srv.URL, HTTPClient: srv.Client(),
		})
		if err != nil {
			t.Fatalf("FetchCloud feishu: %v", err)
		}
		if len(snap.Users) != 2 || snap.Users[0].Disabled || !snap.Users[1].Disabled || snap.DepartmentNames["od-eng"] != "研发部" {
			t.Fatalf("unexpected feishu snapshot: %+v", snap)
		}
	})

	t.Run("wecom", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/cgi-bin/gettoken":
				_ = json.NewEncoder(w).Encode(map[string]any{"errcode": 0, "access_token": "t-wecom"})
			case "/cgi-bin/department/list":
				_ = json.NewEncoder(w).Encode(map[string]any{
					"errcode": 0,
					"department": []map[string]any{
						{"id": 1, "name": "总部", "parentid": 0},
						{"id": 2, "name": "安全部", "parentid": 1},
					},
				})
			case "/cgi-bin/user/list":
				_ = json.NewEncoder(w).Encode(map[string]any{
					"errcode": 0,
					"userlist": []map[string]any{
						{"userid": "wc-1", "name": "李四", "email": "lisi@corp.test", "department": []int{2}, "status": 1, "enable": 1},
						{"userid": "wc-2", "name": "停用", "department": []int{2}, "status": 2, "enable": 0},
					},
				})
			default:
				w.WriteHeader(http.StatusNotFound)
			}
		}))
		defer srv.Close()

		snap, err := FetchCloud(ctx, CloudConfig{
			ID: "wecom", Provider: ProviderWeCom, AppID: "ww_1", AppSecret: "sec_2", BaseURL: srv.URL, HTTPClient: srv.Client(),
		})
		if err != nil {
			t.Fatalf("FetchCloud wecom: %v", err)
		}
		if len(snap.Users) != 2 || snap.Users[0].Disabled || !snap.Users[1].Disabled || snap.Departments["2"] != "1" {
			t.Fatalf("unexpected wecom snapshot: %+v", snap)
		}
	})

	t.Run("dingtalk", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/gettoken":
				_ = json.NewEncoder(w).Encode(map[string]any{"errcode": 0, "access_token": "t-ding"})
			case "/topapi/v2/department/listsub":
				var req map[string]int64
				_ = json.NewDecoder(r.Body).Decode(&req)
				if req["dept_id"] == 1 {
					_ = json.NewEncoder(w).Encode(map[string]any{
						"errcode": 0,
						"result":  []map[string]any{{"dept_id": 10, "name": "运维部", "parent_id": 1}},
					})
					return
				}
				_ = json.NewEncoder(w).Encode(map[string]any{"errcode": 0, "result": []any{}})
			case "/topapi/v2/user/list":
				var req map[string]int64
				_ = json.NewDecoder(r.Body).Decode(&req)
				if req["dept_id"] == 10 {
					_ = json.NewEncoder(w).Encode(map[string]any{
						"errcode": 0,
						"result": map[string]any{
							"has_more": false,
							"list": []map[string]any{
								{"userid": "dt-1", "name": "王五", "email": "wangwu@corp.test", "active": true, "dept_id_list": []int64{10}},
								{"userid": "dt-2", "name": "未激活", "active": false, "dept_id_list": []int64{10}},
							},
						},
					})
					return
				}
				_ = json.NewEncoder(w).Encode(map[string]any{"errcode": 0, "result": map[string]any{"has_more": false, "list": []any{}}})
			default:
				w.WriteHeader(http.StatusNotFound)
			}
		}))
		defer srv.Close()

		snap, err := FetchCloud(ctx, CloudConfig{
			ID: "dingtalk", Provider: ProviderDingTalk, AppID: "ding_1", AppSecret: "sec_3", BaseURL: srv.URL, HTTPClient: srv.Client(),
		})
		if err != nil {
			t.Fatalf("FetchCloud dingtalk: %v", err)
		}
		if len(snap.Users) != 2 || snap.Users[0].Disabled || !snap.Users[1].Disabled || snap.DepartmentNames["10"] != "运维部" {
			t.Fatalf("unexpected dingtalk snapshot: %+v", snap)
		}
	})
}
