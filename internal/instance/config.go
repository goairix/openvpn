// Package instance renders and deploys the single managed OpenVPN instance.
package instance

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

// Config holds the administrator-editable OpenVPN settings.
type Config struct {
	ListenIP      netip.Addr
	Port          uint16
	TunnelNetwork netip.Prefix
	Routes        []netip.Prefix
	DNS           []netip.Addr
}

// Controller replaces only the server configuration. Device files and CRL are independent.
type Controller struct {
	Dir     string
	Restart func(context.Context) error
	mu      sync.Mutex
}

// Render validates settings and produces a fixed set of OpenVPN directives.
func Render(dir string, config Config) (string, error) {
	tunnel := config.TunnelNetwork.Masked()
	if !config.ListenIP.Is4() || config.Port == 0 || !tunnel.Addr().Is4() || tunnel.Bits() < 8 || tunnel.Bits() > 29 {
		return "", fmt.Errorf("invalid OpenVPN IPv4 listener or tunnel subnet")
	}
	if !filepath.IsAbs(dir) || strings.ContainsAny(dir, "\"'\\\r\n\x00") {
		return "", fmt.Errorf("invalid instance directory")
	}
	var text strings.Builder
	metadata, err := json.Marshal(config)
	if err != nil {
		return "", err
	}
	fmt.Fprintf(&text, "# management-config %s\n", metadata)
	fmt.Fprintf(&text, "local %s\nport %d\nproto udp4\ndev tun-vpn\ntopology subnet\nserver %s %s nopool\n",
		config.ListenIP, config.Port, tunnel.Addr(), mask(tunnel.Bits()))
	text.WriteString("disable-dco\ndh none\nremote-cert-tls client\nkeepalive 10 60\npersist-key\npersist-tun\n")
	for _, item := range []struct{ key, file string }{
		{"ca", "ca.crt"}, {"cert", "server.crt"}, {"key", "server.key"},
		{"crl-verify", "crl.pem"}, {"client-config-dir", "ccd"},
		{"management", "management.sock"},
	} {
		fmt.Fprintf(&text, "%s \"%s\"", item.key, filepath.Join(dir, item.file))
		if item.key == "management" {
			text.WriteString(" unix")
		}
		text.WriteByte('\n')
	}
	text.WriteString("ccd-exclusive\nscript-security 2\n")
	fmt.Fprintf(&text, "learn-address \"/usr/local/bin/openvpn-gateway learn-address '%s'\"\n", filepath.Join(dir, "ccd"))
	for _, route := range config.Routes {
		route = route.Masked()
		if !route.Addr().Is4() || route.Bits() == 0 || route.Overlaps(tunnel) {
			return "", fmt.Errorf("invalid business route %s", route)
		}
		fmt.Fprintf(&text, "push \"route %s %s\"\n", route.Addr(), mask(route.Bits()))
	}
	for _, dns := range config.DNS {
		if !dns.Is4() || dns.IsUnspecified() || dns.IsMulticast() {
			return "", fmt.Errorf("invalid DNS address %s", dns)
		}
		fmt.Fprintf(&text, "push \"dhcp-option DNS %s\"\n", dns)
	}
	return text.String(), nil
}

func mask(bits int) netip.Addr {
	n := ^uint32(0) << (32 - bits)
	return netip.AddrFrom4([4]byte{byte(n >> 24), byte(n >> 16), byte(n >> 8), byte(n)})
}

// PublishConfig activates a candidate and restores the previous file if startup fails.
func (c *Controller) PublishConfig(ctx context.Context, config Config) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	body, err := Render(c.Dir, config)
	if err != nil {
		return err
	}
	path := filepath.Join(c.Dir, "server.conf")
	previous, err := os.ReadFile(path)
	hadPrevious := err == nil
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if err := WriteFile(path, []byte(body), 0600); err != nil {
		return err
	}
	if err := c.Restart(ctx); err != nil {
		if !hadPrevious {
			return errors.Join(err, os.Remove(path))
		}
		if restoreErr := WriteFile(path, previous, 0600); restoreErr != nil {
			return errors.Join(err, restoreErr)
		}
		recoveryCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
		defer cancel()
		return errors.Join(err, c.Restart(recoveryCtx))
	}
	return nil
}

// WriteFile replaces a managed file atomically in the same directory.
func WriteFile(path string, content []byte, mode os.FileMode) error {
	file, err := os.CreateTemp(filepath.Dir(path), ".openvpn-*")
	if err != nil {
		return err
	}
	defer os.Remove(file.Name())
	defer file.Close()
	if err := file.Chmod(mode); err != nil {
		return err
	}
	if _, err := file.Write(content); err != nil {
		return err
	}
	if err := file.Sync(); err != nil {
		return err
	}
	if err := file.Close(); err != nil {
		return err
	}
	return os.Rename(file.Name(), path)
}

// ReadConfig reads the structured settings committed in the managed server configuration.
func ReadConfig(dir string) (Config, error) {
	var config Config
	data, err := os.ReadFile(filepath.Join(dir, "server.conf"))
	if err != nil {
		return config, err
	}
	first, _, _ := strings.Cut(string(data), "\n")
	metadata, ok := strings.CutPrefix(first, "# management-config ")
	if !ok {
		// Read preexisting deployments created before metadata lived in server.conf.
		data, err = os.ReadFile(filepath.Join(dir, "config.json"))
		if err != nil {
			return config, err
		}
		metadata = string(data)
	}
	err = json.Unmarshal([]byte(metadata), &config)
	return config, err
}
