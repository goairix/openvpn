package main

import (
	"bytes"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
)

func TestOpenVPNSyncAndStatusAndCheck(t *testing.T) {
	const wantToken = "gax_me_0123456789abcdef0123456789abcdef0123456789abcdef"
	var wgSynced atomic.Bool
	var ovpnDownloads, wgDownloads atomic.Int32

	// Start a local TCP listener for `check` reachability probe.
	probeLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer probeLn.Close()
	go func() {
		for {
			c, err := probeLn.Accept()
			if err != nil {
				return
			}
			_ = c.Close()
		}
	}()
	_, probePortStr, _ := net.SplitHostPort(probeLn.Addr().String())
	probePort, _ := strconv.Atoi(probePortStr)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+wantToken {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/api/me":
			var resp myVPNResponse
			resp.User.ID = "u-alice"
			resp.User.Username = "alice"
			resp.VPNConfigured = true
			resp.Resources = []resourceView{
				{
					ID:        "res-1",
					Name:      "Local Probe Service",
					Addresses: []string{"127.0.0.1/32", "fd10:20::/64"},
					Ports:     []portRule{{Protocol: "tcp", From: uint16(probePort), To: uint16(probePort)}},
				},
			}
			resp.Devices = []deviceView{
				{ID: "dev-ovpn1", Name: "Laptop", Protocol: "openvpn", TunnelIP: "10.8.0.2", Status: "有效", ExpiringSoon: true},
				{ID: "dev-wg1", Name: "Laptop-WG", Protocol: "wireguard", TunnelIP: "10.9.0.2", Status: "有效", RoutesNeedUpdate: !wgSynced.Load()},
			}
			resp.WireGuard = &struct {
				Configured       bool     `json:"Configured"`
				CredentialState  string   `json:"CredentialState"`
				RoutesNeedUpdate bool     `json:"RoutesNeedUpdate"`
				CanIncludeDNS    bool     `json:"CanIncludeDNS"`
				SplitDNSDomains  []string `json:"SplitDNSDomains"`
			}{Configured: true, RoutesNeedUpdate: !wgSynced.Load()}
			_ = json.NewEncoder(w).Encode(resp)
		case r.Method == http.MethodGet && r.URL.Path == "/api/me/stepup":
			_ = json.NewEncoder(w).Encode(stepUpStatus{Required: false})
		case r.Method == http.MethodPost && r.URL.Path == "/api/me/devices":
			var req map[string]any
			_ = json.NewDecoder(r.Body).Decode(&req)
			proto, _ := req["Protocol"].(string)
			devID, _ := req["DeviceID"].(string)
			if proto == "openvpn" {
				ovpnDownloads.Add(1)
				w.Header().Set("X-Device-ID", devID)
				w.Header().Set("Content-Type", "application/x-openvpn-profile")
				_, _ = w.Write([]byte("client\n# renewed\n"))
				return
			}
			wgDownloads.Add(1)
			wgSynced.Store(true)
			w.Header().Set("X-Device-ID", devID)
			w.Header().Set("Content-Type", "text/plain; charset=utf-8")
			_, _ = w.Write([]byte("[Interface]\nAddress = 10.9.0.2/32, fd00:9::2/128\n"))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	dir := t.TempDir()
	tokFile := filepath.Join(dir, "token.txt")
	if err := os.WriteFile(tokFile, []byte(wantToken+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	outDir := filepath.Join(dir, "profiles")

	// 1. Sync downloads both OpenVPN (expiring) and WireGuard (routes drifted) with 0600 perms.
	var out, errOut bytes.Buffer
	code := runCLI([]string{"sync", "-server", srv.URL, "-token-file", tokFile, "-out-dir", outDir}, &out, &errOut)
	if code != 0 {
		t.Fatalf("sync exited %d: out=%s err=%s", code, out.String(), errOut.String())
	}
	if ovpnDownloads.Load() != 1 || wgDownloads.Load() != 1 {
		t.Fatalf("expected 1 ovpn & 1 wg download, got %d / %d", ovpnDownloads.Load(), wgDownloads.Load())
	}
	wgFile := filepath.Join(outDir, "wireguard-dev-wg1.conf")
	info, err := os.Stat(wgFile)
	if err != nil {
		t.Fatalf("missing synced WG profile: %v", err)
	}
	if info.Mode().Perm() != 0600 {
		t.Fatalf("expected 0600 mode, got %o", info.Mode().Perm())
	}

	// Second sync skips WG (now up-to-date) while checking status & check commands.
	out.Reset()
	code = runCLI([]string{"sync", "-server", srv.URL, "-token-file", tokFile, "-out-dir", outDir, "-protocol", "wireguard"}, &out, &errOut)
	if code != 0 || wgDownloads.Load() != 1 || !strings.Contains(out.String(), "[up-to-date]") {
		t.Fatalf("expected second WG sync to skip download: code=%d dl=%d out=%s", code, wgDownloads.Load(), out.String())
	}

	// 2. Status prints resources and devices.
	out.Reset()
	code = runCLI([]string{"status", "-server", srv.URL, "-token-file", tokFile}, &out, &errOut)
	if code != 0 || !strings.Contains(out.String(), "Local Probe Service") || !strings.Contains(out.String(), "fd10:20::/64") {
		t.Fatalf("unexpected status output: code=%d out=%s err=%s", code, out.String(), errOut.String())
	}

	// 3. Check succeeds on authorized IP + live TCP port and rejects unauthorized IP.
	out.Reset()
	code = runCLI([]string{"check", "-server", srv.URL, "-token-file", tokFile, "-target", "127.0.0.1", "-proto", "tcp", "-port", probePortStr}, &out, &errOut)
	if code != 0 || !strings.Contains(out.String(), "[REACHABLE]") {
		t.Fatalf("expected check reachable, got code=%d out=%s err=%s", code, out.String(), errOut.String())
	}
	out.Reset()
	code = runCLI([]string{"check", "-server", srv.URL, "-token-file", tokFile, "-target", "10.99.99.99", "-proto", "tcp", "-port", "22"}, &out, &errOut)
	if code == 0 || !strings.Contains(out.String(), "[DENY]") {
		t.Fatalf("expected check deny on unauthorized IP, got code=%d out=%s", code, out.String())
	}
}
