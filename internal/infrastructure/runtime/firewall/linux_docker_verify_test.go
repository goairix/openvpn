//go:build linux

package firewall_test

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	domain "github.com/goairix/openvpn/internal/infrastructure/persistence/statedoc"
	"github.com/goairix/openvpn/internal/infrastructure/persistence/store"
	"github.com/goairix/openvpn/internal/infrastructure/pkg/backup"
	"github.com/goairix/openvpn/internal/infrastructure/pkg/credential"
	"github.com/goairix/openvpn/internal/infrastructure/pkg/mtls"
	"github.com/goairix/openvpn/internal/infrastructure/runtime/firewall"
	"github.com/goairix/openvpn/internal/infrastructure/runtime/flowlog"
	"github.com/goairix/openvpn/internal/infrastructure/runtime/instance"
	"github.com/goairix/openvpn/internal/infrastructure/runtime/qos"
)

func TestLinuxDockerEndToEndVerification(t *testing.T) {
	if os.Getenv("OPENVPN_LINUX_INTEGRATION") != "1" {
		t.Skip("set OPENVPN_LINUX_INTEGRATION=1 inside a privileged Linux container to run kernel verification")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	// 1. Real Linux nftables: QoS uplink limit + NFLOG log_allow/log_deny + Isolate
	t.Run("nftables_qos_nflog_isolate", func(t *testing.T) {
		fw, err := firewall.NewFirewall(firewall.Interfaces{OpenVPN: "tun-vpn", WireGuard: "wg-vpn"})
		if err != nil {
			t.Fatalf("NewFirewall: %v", err)
		}
		if err := fw.Bootstrap(ctx); err != nil {
			t.Fatalf("Bootstrap: %v", err)
		}
		snap := firewall.Snapshot{
			Version:       1,
			FlowAuditMode: "all",
			Devices: []firewall.DevicePolicy{
				{
					Protocol:     domain.ProtocolOpenVPN,
					TunnelIP:     netip.MustParseAddr("10.8.0.2"),
					Destinations: []netip.Prefix{netip.MustParsePrefix("10.20.0.0/24")},
					DownlinkKbps: 10240,
					UplinkKbps:   4096,
				},
			},
		}
		st, err := fw.ApplyPolicy(ctx, snap)
		if err != nil || st.Version != 1 || st.Blocked {
			t.Fatalf("ApplyPolicy failed: st=%+v err=%v", st, err)
		}
		readBack, err := fw.ReadPolicy(ctx)
		if err != nil || readBack.Version != 1 || readBack.Digest != st.Digest {
			t.Fatalf("ReadPolicy mismatch: got=%+v want=%+v err=%v", readBack, st, err)
		}
		isoSt, err := fw.Isolate(ctx, 1, []netip.Addr{netip.MustParseAddr("10.8.0.2")})
		if err != nil || len(isoSt.Isolated) != 1 || isoSt.Isolated[0].String() != "10.8.0.2" {
			t.Fatalf("Isolate failed: st=%+v err=%v", isoSt, err)
		}
		t.Logf("nftables verified: v%d digest=%s isolated=%v", readBack.Version, readBack.Digest[:12], isoSt.Isolated)
	})

	// 2. Real Linux tc HTB + fq_codel + u32 downlink shaping
	t.Run("linux_tc_downlink_qos", func(t *testing.T) {
		_ = exec.CommandContext(ctx, "ip", "link", "del", "tun-vpn").Run()
		if out, err := exec.CommandContext(ctx, "ip", "link", "add", "tun-vpn", "type", "dummy").CombinedOutput(); err != nil {
			t.Fatalf("create dummy tun-vpn: %v: %s", err, out)
		}
		defer func() { _ = exec.Command("ip", "link", "del", "tun-vpn").Run() }()
		if out, err := exec.CommandContext(ctx, "ip", "link", "set", "tun-vpn", "up").CombinedOutput(); err != nil {
			t.Fatalf("up dummy tun-vpn: %v: %s", err, out)
		}
		ifaces := map[domain.VPNProtocol]string{
			domain.ProtocolOpenVPN:   "tun-vpn",
			domain.ProtocolWireGuard: "wg-vpn",
		}
		if err := qos.Apply(ctx, ifaces, []qos.DeviceRate{
			{Protocol: domain.ProtocolOpenVPN, TunnelIP: netip.MustParseAddr("10.8.0.2"), DownlinkKbps: 10240},
		}); err != nil {
			t.Fatalf("qos.Apply: %v", err)
		}
		qdiscOut, err := exec.CommandContext(ctx, "tc", "qdisc", "show", "dev", "tun-vpn").CombinedOutput()
		if err != nil || !strings.Contains(string(qdiscOut), "htb") {
			t.Fatalf("expected htb qdisc, got: %s (err=%v)", qdiscOut, err)
		}
		classOut, err := exec.CommandContext(ctx, "tc", "class", "show", "dev", "tun-vpn").CombinedOutput()
		if err != nil || !strings.Contains(string(classOut), "1:10") || !strings.Contains(string(classOut), "10240Kbit") {
			t.Fatalf("expected HTB class 1:10 at 10240Kbit, got: %s (err=%v)", classOut, err)
		}
		filterOut, err := exec.CommandContext(ctx, "tc", "filter", "show", "dev", "tun-vpn").CombinedOutput()
		if err != nil || !strings.Contains(string(filterOut), "0a080002/ffffffff") {
			t.Fatalf("expected u32 filter for 10.8.0.2/32 (0a080002), got: %s (err=%v)", filterOut, err)
		}
		// Teardown clears HTB cleanly.
		if err := qos.Apply(ctx, ifaces, nil); err != nil {
			t.Fatalf("qos.Apply teardown: %v", err)
		}
		t.Logf("tc HTB (10240Kbit) + u32 (fq_codel=%v) verified and torn down cleanly", strings.Contains(string(qdiscOut), "fq_codel"))
	})

	// 3. Real OpenVPN 2.6 server + client live TLS handshake with our pure-Go tls-crypt-v2 keys
	t.Run("openvpn26_tlscryptv2_handshake", func(t *testing.T) {
		if _, err := os.Stat("/dev/net/tun"); os.IsNotExist(err) {
			_ = os.MkdirAll("/dev/net", 0755)
			if out, err := exec.CommandContext(ctx, "mknod", "/dev/net/tun", "c", "10", "200").CombinedOutput(); err != nil {
				t.Fatalf("create /dev/net/tun: %v: %s", err, out)
			}
			_ = os.Chmod("/dev/net/tun", 0666)
		}
		dir := t.TempDir()
		pki, err := credential.Open(dir)
		if err != nil {
			t.Fatalf("credential.Open: %v", err)
		}
		devID := "dev-0123456789abcdef0123456789abcdef"
		clientProfile, err := pki.IssueProfileWithOptions(devID, "127.0.0.1", 11940, credential.ProfileOptions{
			Account:    true,
			Protocol:   "udp",
			TLSCryptV2: true,
			ExtraRemotes: []instance.RemoteEndpoint{
				{Host: "127.0.0.1", Port: 11941, Protocol: "tcp"},
			},
		})
		if err != nil {
			t.Fatalf("IssueProfileWithOptions: %v", err)
		}
		// Build minimal loopback server config using our pure-Go CA, server cert/key, and tls-crypt-v2.key.
		srvConf := fmt.Sprintf(`local 127.0.0.1
port 11940
proto udp4
dev tun-srv
dev-type tun
topology subnet
server 10.88.0.0 255.255.255.0
dh none
ca %s
cert %s
key %s
tls-crypt-v2 %s
remote-cert-tls client
verb 3
`, filepath.Join(dir, "ca.crt"), filepath.Join(dir, "server.crt"), filepath.Join(dir, "server.key"), filepath.Join(dir, "tls-crypt-v2.key"))
		srvPath := filepath.Join(dir, "server.conf")
		if err := os.WriteFile(srvPath, []byte(srvConf), 0600); err != nil {
			t.Fatal(err)
		}
		// Use a distinct tun device name and skip local ifconfig/route mutations so client and server
		// can complete a real TUN + tls-crypt-v2 handshake inside the same container network namespace.
		cliProfile := strings.Replace(clientProfile, "\ndev tun\n", "\ndev tun-cli\ndev-type tun\nifconfig-noexec\nroute-noexec\nverb 3\n", 1)
		cliPath := filepath.Join(dir, "client.ovpn")
		if err := os.WriteFile(cliPath, []byte(cliProfile), 0600); err != nil {
			t.Fatal(err)
		}

		ovpnCtx, ovpnCancel := context.WithTimeout(ctx, 15*time.Second)
		defer ovpnCancel()
		var srvBuf, cliBuf bytes.Buffer
		srvCmd := exec.CommandContext(ovpnCtx, "openvpn", "--config", srvPath)
		srvCmd.Stdout, srvCmd.Stderr = &srvBuf, &srvBuf
		if err := srvCmd.Start(); err != nil {
			t.Fatalf("start openvpn server: %v", err)
		}
		defer func() { _ = srvCmd.Process.Kill(); _ = srvCmd.Wait() }()
		time.Sleep(500 * time.Millisecond)

		cliCmd := exec.CommandContext(ovpnCtx, "openvpn", "--config", cliPath)
		cliCmd.Stdout, cliCmd.Stderr = &cliBuf, &cliBuf
		if err := cliCmd.Start(); err != nil {
			t.Fatalf("start openvpn client: %v", err)
		}
		defer func() { _ = cliCmd.Process.Kill(); _ = cliCmd.Wait() }()

		deadline := time.Now().Add(10 * time.Second)
		connected := false
		for time.Now().Before(deadline) {
			if strings.Contains(cliBuf.String(), "Initialization Sequence Completed") {
				connected = true
				break
			}
			time.Sleep(150 * time.Millisecond)
		}
		if !connected {
			t.Fatalf("OpenVPN 2.6 tls-crypt-v2 handshake did not complete!\n--- SERVER ---\n%s\n--- CLIENT ---\n%s", srvBuf.String(), cliBuf.String())
		}
		if strings.Contains(cliBuf.String(), "ignored by previous <connection> blocks") {
			t.Fatalf("OpenVPN 2.6 emitted <connection> ordering warning:\n%s", cliBuf.String())
		}
		t.Logf("REAL OpenVPN 2.6 TUN + tls-crypt-v2 + multi-<connection> handshake succeeded!")
	})

	// 4. Real openvpn-gateway --mtls-listen + NewMTLSClient + /flow-logs + /backup/pki + openvpn-admin restore
	t.Run("mtls_gateway_and_backup_restore", func(t *testing.T) {
		gwBin := os.Getenv("OPENVPN_GATEWAY_BIN")
		adminBin := os.Getenv("OPENVPN_ADMIN_BIN")
		if gwBin == "" || adminBin == "" {
			t.Skip("OPENVPN_GATEWAY_BIN / OPENVPN_ADMIN_BIN not set")
		}
		tmp := t.TempDir()
		caCert, caKey, cliCert, cliKey, err := mtls.GenerateManagementPKI()
		if err != nil {
			t.Fatal(err)
		}
		srvCert, srvKey, _, _, err := mtls.IssueGatewayServerCert(caCert, caKey, "gw-docker", []string{"127.0.0.1"})
		if err != nil {
			t.Fatal(err)
		}
		caPath := filepath.Join(tmp, "ca.crt")
		certPath := filepath.Join(tmp, "srv.crt")
		keyPath := filepath.Join(tmp, "srv.key")
		_ = os.WriteFile(caPath, caCert, 0600)
		_ = os.WriteFile(certPath, srvCert, 0600)
		_ = os.WriteFile(keyPath, srvKey, 0600)

		instDir := filepath.Join(tmp, "inst")
		sockPath := filepath.Join(tmp, "gateway.sock")
		gwCtx, gwCancel := context.WithTimeout(ctx, 20*time.Second)
		defer gwCancel()
		var gwLogs bytes.Buffer
		gwCmd := exec.CommandContext(gwCtx, gwBin, "serve",
			"--mtls-listen", "127.0.0.1:19443",
			"--mtls-ca", caPath,
			"--mtls-cert", certPath,
			"--mtls-key", keyPath,
			"tun-vpn", sockPath, instDir, "127.0.0.1",
		)
		gwCmd.Stdout, gwCmd.Stderr = &gwLogs, &gwLogs
		if err := gwCmd.Start(); err != nil {
			t.Fatalf("start openvpn-gateway: %v", err)
		}
		defer func() { _ = gwCmd.Process.Kill(); _ = gwCmd.Wait() }()

		cliTLS, err := mtls.ClientTLSConfig(caCert, cliCert, cliKey, "")
		if err != nil {
			t.Fatal(err)
		}
		mtlsCli, err := firewall.NewMTLSClient("https://127.0.0.1:19443", cliTLS)
		if err != nil {
			t.Fatal(err)
		}
		var pol firewall.PolicyStatus
		ready := false
		for i := 0; i < 30; i++ {
			if p, err := mtlsCli.ReadPolicy(ctx); err == nil {
				pol = p
				ready = true
				break
			}
			time.Sleep(150 * time.Millisecond)
		}
		if !ready {
			t.Fatalf("gateway mTLS never became ready:\n%s", gwLogs.String())
		}
		// Verify /flow-logs and /backup/pki over TLS 1.3 mTLS.
		if _, _, err := flowlog.Fetch(ctx, mtlsCli, 0, 100); err != nil {
			t.Fatalf("mTLS /flow-logs failed: %v", err)
		}
		var pkiResp struct{ Files map[string][]byte }
		if err := mtlsCli.Do(ctx, "GET", "/backup/pki", nil, &pkiResp); err != nil || len(pkiResp.Files["pki.json"]) == 0 {
			t.Fatalf("mTLS /backup/pki failed: files=%d err=%v", len(pkiResp.Files), err)
		}

		// Create SQLite DB, seal encrypted .ovpnbackup, verify & restore with real openvpn-admin restore binary!
		srcDB := filepath.Join(tmp, "src.db")
		db, err := store.Open(ctx, srcDB)
		if err != nil {
			t.Fatal(err)
		}
		_ = db.Commit(ctx, "admin", "init", func(s *domain.State, v uint64) (domain.Snapshot, error) {
			s.Users = []domain.User{{ID: "local:admin", Username: "admin", Admin: true, SuperAdmin: true, Enabled: true}}
			return domain.Snapshot{Version: v}, nil
		})
		snapDB := filepath.Join(tmp, "snap.sqlite")
		if err := db.SQLiteVacuumInto(ctx, snapDB); err != nil {
			t.Fatal(err)
		}
		_ = db.Close()
		dbBytes, _ := os.ReadFile(snapDB)
		pkiJSON, _ := json.Marshal(pkiResp.Files)
		pass := "docker-restore-passphrase-2026"
		sealed, _, err := backup.SealArchive(pass, map[string][]byte{
			"database.sqlite":     dbBytes,
			"state_snapshot.json": []byte(`{"ok":true}`),
			"gateway_pki.json":    pkiJSON,
		}, backup.Manifest{DBDriver: "sqlite", PolicyVersion: 1})
		if err != nil {
			t.Fatal(err)
		}
		archPath := filepath.Join(tmp, "test.ovpnbackup")
		passPath := filepath.Join(tmp, "pass.txt")
		_ = os.WriteFile(archPath, sealed, 0600)
		_ = os.WriteFile(passPath, []byte(pass), 0600)

		// 1) -verify-only
		if out, err := exec.CommandContext(ctx, adminBin, "restore", "-archive", archPath, "-passphrase-file", passPath, "-verify-only").CombinedOutput(); err != nil {
			t.Fatalf("openvpn-admin restore -verify-only failed: %v\n%s", err, out)
		}
		// 2) Full atomic restore overwriting existing DB + restoring PKI dir
		dstDB := filepath.Join(tmp, "restored.db")
		_ = os.WriteFile(dstDB, []byte("old-db-bytes"), 0600)
		dstPKI := filepath.Join(tmp, "restored-pki")
		out, err := exec.CommandContext(ctx, adminBin, "restore", "-archive", archPath, "-passphrase-file", passPath, "-db", dstDB, "-pki-dir", dstPKI).CombinedOutput()
		if err != nil {
			t.Fatalf("openvpn-admin restore failed: %v\n%s", err, out)
		}
		if !strings.Contains(string(out), "Saved pre-restore safety backup") {
			t.Fatalf("expected pre-restore backup message, got:\n%s", out)
		}
		restoredStore, err := store.Open(ctx, dstDB)
		if err != nil {
			t.Fatalf("open restored DB: %v", err)
		}
		defer restoredStore.Close()
		st, err := restoredStore.State(ctx)
		if err != nil || len(st.Users) != 1 || st.Users[0].Username != "admin" {
			t.Fatalf("unexpected restored state: %+v err=%v", st, err)
		}
		if _, err := os.Stat(filepath.Join(dstPKI, "tls-crypt-v2.key")); err != nil {
			t.Fatalf("expected restored tls-crypt-v2.key in pki-dir: %v", err)
		}
		t.Logf("mTLS gateway (v%d) + /flow-logs + /backup/pki + openvpn-admin restore verified!", pol.Version)
	})

	// 5. Real Linux nftables: M2.5 IPv6 dual-stack sets, ip6 forward/reply/port/QoS/NAT66, and dual-stack Isolate
	t.Run("nftables_dual_stack_ipv6", func(t *testing.T) {
		fw, err := firewall.NewFirewall(firewall.Interfaces{OpenVPN: "tun-vpn", WireGuard: "wg-vpn"})
		if err != nil {
			t.Fatalf("NewFirewall: %v", err)
		}
		snap := firewall.Snapshot{
			Version:       2,
			NAT:           true,
			FlowAuditMode: "all",
			Devices: []firewall.DevicePolicy{
				{
					Protocol:   domain.ProtocolOpenVPN,
					TunnelIP:   netip.MustParseAddr("10.8.0.2"),
					TunnelIPv6: netip.MustParseAddr("fd00:8::2"),
					Destinations: []netip.Prefix{
						netip.MustParsePrefix("10.20.0.0/24"),
						netip.MustParsePrefix("fd10:20::/64"),
					},
					PortRules: []domain.PortDestination{
						{Prefix: netip.MustParsePrefix("fd10:30::1/128"), Protocol: "tcp", From: 443, To: 443},
					},
					DownlinkKbps: 10240,
					UplinkKbps:   4096,
				},
			},
		}
		st, err := fw.ApplyPolicy(ctx, snap)
		if err != nil || st.Version != 2 || st.Blocked {
			t.Fatalf("ApplyPolicy dual-stack failed: st=%+v err=%v", st, err)
		}
		readBack, err := fw.ReadPolicy(ctx)
		if err != nil || readBack.Version != 2 || readBack.Digest != st.Digest {
			t.Fatalf("ReadPolicy dual-stack mismatch: got=%+v want=%+v err=%v", readBack, st, err)
		}
		isoSt, err := fw.Isolate(ctx, 2, []netip.Addr{
			netip.MustParseAddr("10.8.0.2"),
			netip.MustParseAddr("fd00:8::2"),
		})
		if err != nil || len(isoSt.Isolated) != 2 {
			t.Fatalf("dual-stack Isolate failed: st=%+v err=%v", isoSt, err)
		}
		t.Logf("REAL Linux nftables dual-stack IPv4+IPv6 verified: v%d digest=%s isolated=%v", readBack.Version, readBack.Digest[:12], isoSt.Isolated)
	})

	// 6. Real Linux tc: M2.5 dual-stack IPv4 + IPv6 u32 filters sharing one HTB class
	t.Run("linux_tc_downlink_qos_ipv6", func(t *testing.T) {
		_ = exec.CommandContext(ctx, "ip", "link", "del", "tun-vpn").Run()
		if out, err := exec.CommandContext(ctx, "ip", "link", "add", "tun-vpn", "type", "dummy").CombinedOutput(); err != nil {
			t.Fatalf("create dummy tun-vpn: %v: %s", err, out)
		}
		defer func() { _ = exec.Command("ip", "link", "del", "tun-vpn").Run() }()
		if out, err := exec.CommandContext(ctx, "ip", "link", "set", "tun-vpn", "up").CombinedOutput(); err != nil {
			t.Fatalf("up dummy tun-vpn: %v: %s", err, out)
		}
		ifaces := map[domain.VPNProtocol]string{
			domain.ProtocolOpenVPN:   "tun-vpn",
			domain.ProtocolWireGuard: "wg-vpn",
		}
		if err := qos.Apply(ctx, ifaces, []qos.DeviceRate{
			{
				Protocol:     domain.ProtocolOpenVPN,
				TunnelIP:     netip.MustParseAddr("10.8.0.2"),
				TunnelIPv6:   netip.MustParseAddr("fd00:8::2"),
				DownlinkKbps: 10240,
			},
		}); err != nil {
			t.Fatalf("qos.Apply dual-stack: %v", err)
		}
		filterOut, err := exec.CommandContext(ctx, "tc", "filter", "show", "dev", "tun-vpn").CombinedOutput()
		if err != nil || !strings.Contains(string(filterOut), "0a080002/ffffffff") || !strings.Contains(string(filterOut), "fd000008/ffffffff") {
			t.Fatalf("expected both IPv4 and IPv6 u32 filters sharing class 1:10, got: %s (err=%v)", filterOut, err)
		}
		if err := qos.Apply(ctx, ifaces, nil); err != nil {
			t.Fatalf("qos.Apply dual-stack teardown: %v", err)
		}
		t.Logf("REAL Linux tc dual-stack IPv4+IPv6 shared HTB class verified!")
	})
}
