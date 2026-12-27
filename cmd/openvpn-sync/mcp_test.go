package main

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestMCPStdioReadOnlyAndCompositeTools(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/api/overview", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer gax_sa_testtoken" {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"Host": map[string]any{"Hostname": "vpn-gw-1"}, "Users": 12})
	})
	mux.HandleFunc("/api/diagnostics", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"OpenVPN":  map[string]any{"Configured": true, "Ready": true, "ServerCertDays": 15},
			"Firewall": map[string]any{"Version": 42, "Blocked": false, "IsolatedCount": 1},
			"Kernel":   map[string]any{"TUNDevice": true, "IPv4Forward": true},
		})
	})
	// Match real GET /api/state wire format: nested under "Data", map-based Resources,
	// and ModuleResources-only user summary omitting Enabled.
	mux.HandleFunc("/api/state", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"Data": map[string]any{
				"Users": []map[string]any{
					{"ID": "local:alice", "Username": "alice", "DisplayName": "Alice"},
				},
				"Resources": map[string][]string{
					"res-pve": {"192.168.10.3/32"},
				},
				"ResourceNames": map[string]string{
					"res-pve": "Home PVE",
				},
				"ResourceSites": map[string]string{
					"res-pve": "site-home",
				},
				"SiteNames": map[string]string{
					"site-home": "Home LXC",
				},
				"Grants": []map[string]any{
					{"Kind": "user", "SubjectID": "local:alice", "ResourceID": "res-pve"},
				},
			},
		})
	})
	mux.HandleFunc("/api/ztna/apps", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode([]map[string]any{
			{"ID": "pve", "Name": "Home PVE Web", "Upstream": "https://192.168.10.3:8006"},
		})
	})
	mux.HandleFunc("/api/policy/simulate", func(w http.ResponseWriter, r *http.Request) {
		var req map[string]any
		_ = json.NewDecoder(r.Body).Decode(&req)
		if req["UserID"] != "local:alice" || req["TargetIP"] != "192.168.10.3" {
			t.Errorf("unexpected simulate payload: %+v", req)
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"Allowed": false,
			"Reason":  "目标端口 8006 未在已授权端口列表中",
		})
	})
	// Match real GET /api/sessions OpenVPNSessionsStatus wrapper.
	mux.HandleFunc("/api/sessions", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"Available": true,
			"Sessions": []map[string]any{
				{"UserID": "local:alice", "Username": "alice", "TunnelIP": "10.8.0.10"},
			},
			"OnlineUsers": 1,
		})
	})
	// Match real GET /api/wireguard/peers WireGuardPeersStatus wrapper (uses Username/Name, no UserID).
	mux.HandleFunc("/api/wireguard/peers", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"Available": true,
			"Peers": []map[string]any{
				{"DeviceID": "dev-wg-1", "Username": "alice", "Name": "Alice", "TunnelIP": "10.9.0.10"},
			},
		})
	})
	mux.HandleFunc("/api/flow-logs", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"Total": 1,
			"Items": []map[string]any{{"Action": "drop", "DstIP": "192.168.10.3", "DstPort": 8006}},
		})
	})
	// Match real GET /api/sites SitesStatus wrapper.
	mux.HandleFunc("/api/sites", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"Available": true,
			"Sites": []map[string]any{
				{"ID": "site-home", "Name": "Home LXC", "Enabled": true, "Available": true, "Online": false},
			},
		})
	})
	mux.HandleFunc("/api/sites/ha", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"Groups": []any{}})
	})
	mux.HandleFunc("/api/anomalies", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"Total": 2,
			"Items": []map[string]any{{"ID": "anom-1", "RuleKind": "port_scan", "Status": "open"}},
		})
	})
	mux.HandleFunc("/api/access-requests", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"Total": 1, "Items": []map[string]any{{"ID": "req-1"}}})
	})
	mux.HandleFunc("/api/edge/connectors", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"Connectors": []map[string]any{{"ID": "conn-sz", "Name": "Shenzhen Edge", "Online": true, "RTTMs": 18}},
		})
	})
	mux.HandleFunc("/api/edge/tunnel-services", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"Services": []map[string]any{{"ID": "svc-grafana", "Name": "Grafana", "Protocol": "https"}},
		})
	})
	mux.HandleFunc("/api/edge/sni-mux", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"Enabled": true, "DeployMode": "unified"})
	})
	mux.HandleFunc("/api/edge/sni-routes", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"Routes": []map[string]any{{"ID": "sni-mqtt", "SNIHost": "mqtt.edge.example.com"}}})
	})
	mux.HandleFunc("/api/edge/proxy/config", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"HTTPEnabled": true, "SOCKS5Enabled": true})
	})
	mux.HandleFunc("/api/edge/access-logs", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"Logs": []map[string]any{{"Kind": "proxy_http", "Actor": "alice", "Action": "deny", "Reason": "private escape"}}})
	})
	mux.HandleFunc("/api/sdwan/topology", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"Nodes": []map[string]any{{"GatewayID": "cn-sh-gw", "MeshIP": "100.127.0.1"}},
			"Links": []map[string]any{{"ID": "sh__hk", "RTTMs": 28, "LossPct": 0}},
		})
	})
	mux.HandleFunc("/api/sdwan/sla/quality", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"Samples": []map[string]any{{"TargetID": "hk-edge-01", "RTTMs": 28}}})
	})
	mux.HandleFunc("/api/sdwan/sla/events", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"Events": []any{}})
	})
	mux.HandleFunc("/api/sdwan/pbr/simulate", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"Target": "api.openai.com", "Action": "exit_profile", "Reason": "命中新加坡出口"})
	})
	var resolvedCalled bool
	mux.HandleFunc("/api/anomalies/anom-1/resolve", func(w http.ResponseWriter, r *http.Request) {
		resolvedCalled = true
		_ = json.NewEncoder(w).Encode(map[string]any{"ID": "anom-1", "Status": "resolved"})
	})

	ts := httptest.NewServer(mux)
	defer ts.Close()

	client := newAPIClient(ts.URL, "gax_sa_testtoken", false, 5*time.Second)
	srv := newMCPServer(client, false) // Read-only mode by default.

	requests := strings.Join([]string{
		`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26"}}`,
		`{"jsonrpc":"2.0","method":"notifications/initialized"}`,
		`{"jsonrpc":"2.0","id":2,"method":"tools/list"}`,
		`{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"vpn_diagnose_access","arguments":{"user_query":"alice","target_ip":"192.168.10.3","protocol":"tcp","port":8006}}}`,
		`{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"vpn_security_posture_report","arguments":{}}}`,
		`{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"vpn_list_resources","arguments":{"query":"pve"}}}`,
		`{"jsonrpc":"2.0","id":6,"method":"tools/call","params":{"name":"vpn_resolve_anomaly","arguments":{"id":"anom-1","status":"resolved"}}}`,
		`{"jsonrpc":"2.0","id":7,"method":"ping"}`,
		`{"jsonrpc":"2.0","id":8,"method":"tools/call","params":{"name":"vpn_list_edge_connectors","arguments":{}}}`,
		`{"jsonrpc":"2.0","id":9,"method":"tools/call","params":{"name":"vpn_link_quality_report","arguments":{}}}`,
		`{"jsonrpc":"2.0","id":10,"method":"tools/call","params":{"name":"vpn_simulate_egress_route","arguments":{"target":"api.openai.com"}}}`,
		`{"jsonrpc":"2.0","id":11,"method":"tools/call","params":{"name":"vpn_query_edge_access_logs","arguments":{"action":"deny","limit":20}}}`,
	}, "\n") + "\n"

	var stdout, stderr bytes.Buffer
	if err := srv.serveStdio(context.Background(), strings.NewReader(requests), &stdout, &stderr); err != nil {
		t.Fatalf("serveStdio: %v", err)
	}

	lines := strings.Split(strings.TrimSpace(stdout.String()), "\n")
	if len(lines) != 11 {
		t.Fatalf("expected 11 JSON-RPC responses (notifications produce no reply), got %d:\n%s", len(lines), stdout.String())
	}

	extractText := func(line string) string {
		t.Helper()
		var r jsonRPCResponse
		if err := json.Unmarshal([]byte(line), &r); err != nil {
			t.Fatalf("unmarshal response: %v", err)
		}
		return r.Result.(map[string]any)["content"].([]any)[0].(map[string]any)["text"].(string)
	}

	// 1. initialize echoes protocolVersion 2025-03-26.
	var initResp jsonRPCResponse
	if err := json.Unmarshal([]byte(lines[0]), &initResp); err != nil {
		t.Fatalf("unmarshal init: %v", err)
	}
	initRes := initResp.Result.(map[string]any)
	if initRes["protocolVersion"] != "2025-03-26" {
		t.Fatalf("unexpected protocolVersion: %v", initRes["protocolVersion"])
	}

	// 2. tools/list excludes write tools when allowWrite=false.
	var listResp jsonRPCResponse
	_ = json.Unmarshal([]byte(lines[1]), &listResp)
	tools := listResp.Result.(map[string]any)["tools"].([]any)
	if len(tools) != 16 {
		t.Fatalf("expected 16 read-only tools, got %d", len(tools))
	}
	for _, rawTool := range tools {
		name := rawTool.(map[string]any)["name"].(string)
		if name == "vpn_resolve_anomaly" || name == "vpn_refresh_fqdn" || name == "vpn_decide_access_request" {
			t.Fatalf("write tool %q must not be exposed when allowWrite=false", name)
		}
	}

	// 3. vpn_diagnose_access resolves alice -> local:alice, matches BOTH OpenVPN and WireGuard sessions,
	//    and does NOT emit a false disabled-account finding when Enabled is omitted.
	diagText := extractText(lines[2])
	if !strings.Contains(diagText, "local:alice") || !strings.Contains(diagText, "8006") || !strings.Contains(diagText, "dev-wg-1") {
		t.Fatalf("vpn_diagnose_access output missing expected triage details: %s", diagText)
	}
	if strings.Contains(diagText, "停用/删除状态") {
		t.Fatalf("vpn_diagnose_access emitted false disabled finding when Enabled was omitted: %s", diagText)
	}

	// 4. vpn_security_posture_report escalates to critical and detects offline site + cert expiry + anomalies.
	postureText := extractText(lines[3])
	if !strings.Contains(postureText, `"critical"`) || !strings.Contains(postureText, "仅剩 15 天") || !strings.Contains(postureText, "Home LXC") || !strings.Contains(postureText, "离线") {
		t.Fatalf("vpn_security_posture_report missing expected alerts: %s", postureText)
	}

	// 5. vpn_list_resources assembles map-based Data.Resources + ZTNAApps properly.
	resText := extractText(lines[4])
	if !strings.Contains(resText, "Home PVE") || !strings.Contains(resText, "192.168.10.3/32") || !strings.Contains(resText, "Home PVE Web") {
		t.Fatalf("vpn_list_resources missing assembled resource or ZTNA app: %s", resText)
	}

	// 6. Calling write tool in read-only mode returns isError: true and does NOT call backend.
	if !strings.Contains(lines[5], `"isError":true`) || resolvedCalled {
		t.Fatalf("write tool should be blocked in read-only mode: resp=%s resolvedCalled=%v", lines[5], resolvedCalled)
	}

	// 7. vpn_list_edge_connectors returns connector & service status.
	edgeText := extractText(lines[7])
	if !strings.Contains(edgeText, "conn-sz") || !strings.Contains(edgeText, "svc-grafana") {
		t.Fatalf("vpn_list_edge_connectors output missing expected connector/service: %s", edgeText)
	}

	// 8. vpn_link_quality_report & vpn_simulate_egress_route return SD-WAN telemetry & simulation.
	lqText := extractText(lines[8])
	if !strings.Contains(lqText, "cn-sh-gw") || !strings.Contains(lqText, "hk-edge-01") {
		t.Fatalf("vpn_link_quality_report output missing topology/sample: %s", lqText)
	}
	pbrText := extractText(lines[9])
	if !strings.Contains(pbrText, "api.openai.com") || !strings.Contains(pbrText, "exit_profile") {
		t.Fatalf("vpn_simulate_egress_route output missing simulation result: %s", pbrText)
	}
	edgeLogText := extractText(lines[10])
	if !strings.Contains(edgeLogText, "proxy_http") || !strings.Contains(edgeLogText, "private escape") {
		t.Fatalf("vpn_query_edge_access_logs output missing expected log entry: %s", edgeLogText)
	}

	// 9. Enable allowWrite=true and verify vpn_resolve_anomaly is exposed & works.
	rwSrv := newMCPServer(client, true)
	if len(rwSrv.tools) != 19 {
		t.Fatalf("expected 19 tools when allowWrite=true, got %d", len(rwSrv.tools))
	}
	rwResp, replied := rwSrv.handleRequest(context.Background(), jsonRPCRequest{
		JSONRPC: "2.0",
		ID:      json.RawMessage("99"),
		Method:  "tools/call",
		Params:  json.RawMessage(`{"name":"vpn_resolve_anomaly","arguments":{"id":"anom-1","status":"resolved","comment":"verified"}}`),
	})
	if !replied || rwResp.Error != nil || !resolvedCalled {
		t.Fatalf("expected allowWrite call to succeed: resp=%+v resolvedCalled=%v", rwResp, resolvedCalled)
	}
}
