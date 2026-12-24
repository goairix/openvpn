package instance

import (
	"context"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestConfigRollback(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "server.conf")
	if err := os.WriteFile(path, []byte("previous"), 0600); err != nil {
		t.Fatal(err)
	}
	calls := 0
	controller := Controller{Dir: dir, Restart: func(context.Context) error {
		calls++
		if calls == 1 {
			return errors.New("restart failed")
		}
		return nil
	}}
	config := Config{ListenIP: netip.MustParseAddr("0.0.0.0"), Port: 1194, TunnelNetwork: netip.MustParsePrefix("10.8.0.0/24")}
	if err := controller.PublishConfig(context.Background(), config); err == nil {
		t.Fatal("reported success")
	}
	data, err := os.ReadFile(path)
	if err != nil || string(data) != "previous" || calls != 2 {
		t.Fatalf("rollback: %q, %v, calls=%d", data, err, calls)
	}
}

func TestConfigNetworkValidation(t *testing.T) {
	config := Config{ListenIP: netip.MustParseAddr("0.0.0.0"), Port: 1194, TunnelNetwork: netip.MustParsePrefix("10.8.0.0/24"),
		Routes: []netip.Prefix{netip.MustParsePrefix("10.8.0.2/32")}}
	if _, err := Render(t.TempDir(), config); err == nil {
		t.Fatal("accepted overlapping route")
	}
	config.Routes = []netip.Prefix{netip.MustParsePrefix("10.20.0.0/24")}
	rendered, err := Render(t.TempDir(), config)
	if err != nil || !strings.Contains(rendered, "ccd-exclusive") || !strings.Contains(rendered, "crl-verify") {
		t.Fatalf("render: %v, %s", err, rendered)
	}
}

func TestConfigMetadataFollowsRollback(t *testing.T) {
	dir := t.TempDir()
	controller := Controller{Dir: dir, Restart: func(context.Context) error { return nil }}
	first := Config{ListenIP: netip.MustParseAddr("0.0.0.0"), Port: 1194, TunnelNetwork: netip.MustParsePrefix("10.8.0.0/24")}
	if err := controller.PublishConfig(context.Background(), first); err != nil {
		t.Fatal(err)
	}
	next := first
	next.Port++
	calls := 0
	controller.Restart = func(context.Context) error {
		calls++
		if calls == 1 {
			return errors.New("new configuration did not start")
		}
		return nil
	}
	if err := controller.PublishConfig(context.Background(), next); err == nil {
		t.Fatal("failed publication reported success")
	}
	active, err := ReadConfig(dir)
	if err != nil || active.Port != first.Port {
		t.Fatalf("active config: %+v, %v", active, err)
	}
}

func TestRenderExtendedSettings(t *testing.T) {
	config := Config{ListenIP: netip.IPv4Unspecified(), Port: 443, TunnelNetwork: netip.MustParsePrefix("10.8.0.0/24"),
		Protocol: "tcp", PublicHost: "vpn.example.test", Forwarding: "nat", DNS: []netip.Addr{netip.MustParseAddr("10.1.0.2")},
		DNSSearch: []string{"office.example.test"}, TLSMinimum: "1.3", DataCiphers: []string{"AES-128-GCM", "AES-256-GCM"},
		KeepaliveInterval: 20, KeepaliveTimeout: 90, SessionTimeout: 3600, MaxClients: 80, MTU: 1400}
	dir := t.TempDir()
	got, err := Render(dir, config)
	if err != nil {
		t.Fatal(err)
	}
	for line := range strings.SplitSeq(got, "\n") {
		if len(line) >= 256 {
			t.Fatalf("OpenVPN cannot read line with %d bytes", len(line))
		}
	}
	if err := WriteFile(filepath.Join(dir, "server.conf"), []byte(got), 0600); err != nil {
		t.Fatal(err)
	}
	saved, err := ReadConfig(dir)
	if err != nil || saved.MTU != config.MTU || saved.PublicHost != config.PublicHost || len(saved.DNSSearch) != 1 {
		t.Fatalf("cannot read settings across metadata chunks: %+v, %v", saved, err)
	}
	for _, want := range []string{"proto tcp4-server", "keepalive 20 90", "tls-version-min 1.3", "data-ciphers AES-128-GCM:AES-256-GCM", "tun-mtu 1400", "session-timeout 3600", "max-clients 80", "dhcp-option DOMAIN-SEARCH office.example.test"} {
		if !strings.Contains(got, want) {
			t.Errorf("missing %q", want)
		}
	}
	config.DataCiphers = []string{"BF-CBC"}
	if _, err := Render(t.TempDir(), config); err == nil {
		t.Fatal("accepted unsupported cipher")
	}
}

func TestConnectDNSCompatibility(t *testing.T) {
	config := Config{ListenIP: netip.IPv4Unspecified(), Port: 1194, TunnelNetwork: netip.MustParsePrefix("10.8.0.0/24"),
		DNS: []netip.Addr{netip.MustParseAddr("10.30.0.53")}, DNSSearch: []string{"vpn-accept.example", "second.example"}}
	body, err := Render(t.TempDir(), config)
	if err != nil {
		t.Fatal(err)
	}
	for _, suffix := range config.DNSSearch {
		if !strings.Contains(body, "push \"dhcp-option DOMAIN "+suffix+"\"\n") {
			t.Fatalf("Connect 3.4.1 needs DOMAIN for split DNS: %s", suffix)
		}
	}
	if !strings.Contains(body, "push \"dhcp-option ADAPTER_DOMAIN_SUFFIX vpn-accept.example\"\n") {
		t.Fatal("short hostnames need the primary adapter suffix")
	}
}

func TestSiteRoutesSurviveVPNConfigPublish(t *testing.T) {
	dir := t.TempDir()
	c := Controller{Dir: dir, Restart: func(context.Context) error { return nil }, SiteRoutes: func() ([]netip.Prefix, error) { return []netip.Prefix{netip.MustParsePrefix("192.168.10.0/24")}, nil }}
	cfg := Config{ListenIP: netip.MustParseAddr("0.0.0.0"), Port: 1194, TunnelNetwork: netip.MustParsePrefix("10.8.0.0/24")}
	if err := c.PublishConfig(context.Background(), cfg); err != nil {
		t.Fatal(err)
	}
	body, err := os.ReadFile(filepath.Join(dir, "server.conf"))
	if err != nil || !strings.Contains(string(body), "route 192.168.10.0 255.255.255.0") || !strings.Contains(string(body), `push "route 192.168.10.0 255.255.255.0"`) {
		t.Fatal(string(body), err)
	}
}

func TestTLSCryptV2AndExtraRemotesRender(t *testing.T) {
	dir := t.TempDir()
	cfg := Config{
		ListenIP:      netip.IPv4Unspecified(),
		Port:          1194,
		TunnelNetwork: netip.MustParsePrefix("10.8.0.0/24"),
		TLSCryptV2:    true,
		ExtraRemotes: []RemoteEndpoint{
			{Host: "backup.vpn.example", Port: 443, Protocol: "tcp"},
		},
	}
	got, err := Render(dir, cfg)
	if err != nil {
		t.Fatalf("render: %v", err)
	}
	wantDirective := `tls-crypt-v2 "` + filepath.Join(dir, "tls-crypt-v2.key") + `"`
	if !strings.Contains(got, wantDirective) {
		t.Fatalf("expected %q in rendered server.conf:\n%s", wantDirective, got)
	}
	if err := WriteFile(filepath.Join(dir, "server.conf"), []byte(got), 0600); err != nil {
		t.Fatal(err)
	}
	readBack, err := ReadConfig(dir)
	if err != nil || !readBack.TLSCryptV2 || len(readBack.ExtraRemotes) != 1 || readBack.ExtraRemotes[0].Port != 443 {
		t.Fatalf("unexpected ReadConfig roundtrip: %+v, %v", readBack, err)
	}
	cfg.ExtraRemotes = append(cfg.ExtraRemotes, RemoteEndpoint{Host: "bad host!", Port: 443, Protocol: "tcp"})
	if _, err := Normalize(cfg); err == nil {
		t.Fatalf("expected invalid extra remote host to be rejected")
	}
}
