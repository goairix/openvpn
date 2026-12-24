package main

import (
	"bytes"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
)

func TestProbeCmdJSONAndRanking(t *testing.T) {
	// Start one real local TCP listener representing a reachable gateway.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen tcp: %v", err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			_ = c.Close()
		}
	}()
	tcpPort := uint16(ln.Addr().(*net.TCPAddr).Port)

	// Start an unused port (listen and immediately close) for an unreachable gateway.
	deadLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen dead tcp: %v", err)
	}
	deadPort := uint16(deadLn.Addr().(*net.TCPAddr).Port)
	_ = deadLn.Close()

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/me/gateways" {
			http.NotFound(w, r)
			return
		}
		if r.Header.Get("Authorization") != "Bearer test-token" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		_ = json.NewEncoder(w).Encode(publicGatewaysResponse{
			Gateways: []publicGateway{
				{
					ID:              "gw-dead",
					Name:            "Dead GW",
					Region:          "eu-west",
					Role:            "standby",
					Status:          "offline",
					PublicHost:      "127.0.0.1",
					OpenVPNPort:     deadPort,
					OpenVPNProtocol: "tcp",
				},
				{
					ID:              "gw-live",
					Name:            "Live GW",
					Region:          "ap-east",
					Role:            "primary",
					Status:          "online",
					PublicHost:      "127.0.0.1",
					OpenVPNPort:     tcpPort,
					OpenVPNProtocol: "tcp",
					WireGuardMTU:    1420,
				},
			},
		})
	}))
	defer srv.Close()

	t.Setenv("OPENVPN_SYNC_TOKEN", "test-token")
	defer os.Unsetenv("OPENVPN_SYNC_TOKEN")

	var stdout, stderr bytes.Buffer
	code := runCLI([]string{"probe", "-server", srv.URL, "-samples", "2", "-probe-timeout", "500ms", "-json"}, &stdout, &stderr)
	if code != 0 {
		t.Fatalf("probe exited %d, stderr=%s", code, stderr.String())
	}
	var out struct {
		Gateways []gatewayProbeResult `json:"Gateways"`
	}
	if err := json.Unmarshal(stdout.Bytes(), &out); err != nil {
		t.Fatalf("unmarshal probe JSON: %v\nraw=%s", err, stdout.String())
	}
	if len(out.Gateways) != 2 {
		t.Fatalf("expected 2 gateways, got %d", len(out.Gateways))
	}
	if out.Gateways[0].ID != "gw-live" || !out.Gateways[0].Reachable || !out.Gateways[0].Recommended {
		t.Fatalf("expected gw-live ranked #1 and recommended, got %+v", out.Gateways[0])
	}
	if out.Gateways[1].ID != "gw-dead" || out.Gateways[1].Reachable || out.Gateways[1].Recommended {
		t.Fatalf("expected gw-dead ranked #2 and unreachable, got %+v", out.Gateways[1])
	}

	// Verify human table output also works.
	stdout.Reset()
	stderr.Reset()
	code = runCLI([]string{"probe", "-server", srv.URL, "-samples", "1", "-probe-timeout", "500ms"}, &stdout, &stderr)
	if code != 0 || !strings.Contains(stdout.String(), "* recommended") {
		t.Fatalf("expected human table with recommendation, code=%d out=%s err=%s", code, stdout.String(), stderr.String())
	}
}
