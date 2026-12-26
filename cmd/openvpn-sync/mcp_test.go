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
	mux.HandleFunc("/api/state", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"Users": []map[string]any{
				{"ID": "local:alice", "Username": "alice", "DisplayName": "Alice", "Enabled": true},
			},
			"Resources": []map[string]any{
				{"ID": "res-pve", "Name": "Home PVE", "SiteID": "site-home", "Addresses": []string{"192.168.10.3/32"}},
			},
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
	mux.HandleFunc("/api/sessions", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode([]map[string]any{
			{"UserID": "local:alice", "Username": "alice", "VirtualIP": "10.8.0.10"},
		})
	})
	mux.HandleFunc("/api/wireguard/peers", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode([]map[string]any{})
	})
	mux.HandleFunc("/api/flow-logs", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"Total": 1,
			"Items": []map[string]any{{"Action": "drop", "DstIP": "192.168.10.3", "DstPort": 8006}},
		})
	})
	mux.HandleFunc("/api/sites", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode([]map[string]any{{"ID": "site-home", "Name": "Home LXC"}})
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
		`{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"vpn_resolve_anomaly","arguments":{"id":"anom-1","status":"resolved"}}}`,
		`{"jsonrpc":"2.0","id":6,"method":"ping"}`,
	}, "\n") + "\n"

	var stdout, stderr bytes.Buffer
	if err := srv.serveStdio(context.Background(), strings.NewReader(requests), &stdout, &stderr); err != nil {
		t.Fatalf("serveStdio: %v", err)
	}

	lines := strings.Split(strings.TrimSpace(stdout.String()), "\n")
	if len(lines) != 6 {
		t.Fatalf("expected 6 JSON-RPC responses (notifications produce no reply), got %d:\n%s", len(lines), stdout.String())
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
	if len(tools) != 12 {
		t.Fatalf("expected 12 read-only tools, got %d", len(tools))
	}
	for _, rawTool := range tools {
		name := rawTool.(map[string]any)["name"].(string)
		if name == "vpn_resolve_anomaly" || name == "vpn_refresh_fqdn" || name == "vpn_decide_access_request" {
			t.Fatalf("write tool %q must not be exposed when allowWrite=false", name)
		}
	}

	// 3. vpn_diagnose_access resolves alice -> local:alice and includes simulation deny reason.
	if !strings.Contains(lines[2], "local:alice") || !strings.Contains(lines[2], "8006") {
		t.Fatalf("vpn_diagnose_access output missing expected triage details: %s", lines[2])
	}

	// 4. vpn_security_posture_report escalates to critical due to open anomalies + cert expiry warning.
	var postureResp jsonRPCResponse
	if err := json.Unmarshal([]byte(lines[3]), &postureResp); err != nil {
		t.Fatalf("unmarshal posture: %v", err)
	}
	postureText := postureResp.Result.(map[string]any)["content"].([]any)[0].(map[string]any)["text"].(string)
	if !strings.Contains(postureText, `"critical"`) || !strings.Contains(postureText, "仅剩 15 天") {
		t.Fatalf("vpn_security_posture_report missing expected alerts: %s", postureText)
	}

	// 5. Calling write tool in read-only mode returns isError: true and does NOT call backend.
	if !strings.Contains(lines[4], `"isError":true`) || resolvedCalled {
		t.Fatalf("write tool should be blocked in read-only mode: resp=%s resolvedCalled=%v", lines[4], resolvedCalled)
	}

	// 6. Enable allowWrite=true and verify vpn_resolve_anomaly is exposed & works.
	rwSrv := newMCPServer(client, true)
	if len(rwSrv.tools) != 15 {
		t.Fatalf("expected 15 tools when allowWrite=true, got %d", len(rwSrv.tools))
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
