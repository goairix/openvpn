// Package ipsec manages the native IPsec/IKEv2 strongSwan swanctl + Linux XFRM gateway runtime.
package ipsec

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	domain "github.com/goairix/openvpn/internal/infrastructure/persistence/statedoc"
	"github.com/goairix/openvpn/internal/infrastructure/runtime/firewall"
	"github.com/goairix/openvpn/internal/infrastructure/runtime/instance"
)

const (
	interfaceName = "xfrm-vpn"
	routeProtocol = "187"
	defaultXFRMID = uint32(42)
)

// Runtime manages the gateway's local IPsec/IKEv2 CA, server/client certs, XFRM interface, and swanctl config.
type Runtime struct {
	mu  sync.Mutex
	dir string
	run func(context.Context, string, ...string) ([]byte, error)
}

// Open initializes the IPsec runtime directory under root/ipsec with 0700 permissions.
func Open(root string) (*Runtime, error) {
	dir := filepath.Join(root, "ipsec")
	if err := os.MkdirAll(dir, 0700); err != nil {
		return nil, err
	}
	if err := os.Chmod(dir, 0700); err != nil {
		return nil, err
	}
	return &Runtime{dir: dir, run: runCommand}, nil
}

func runCommand(ctx context.Context, name string, args ...string) ([]byte, error) {
	cmd := exec.CommandContext(ctx, name, args...)
	out, err := cmd.Output()
	if err != nil {
		return nil, fmt.Errorf("ipsec %s failed: %w", name, err)
	}
	return out, nil
}

// RenderSwanctlConfig produces a modern IKEv2-only strongSwan swanctl configuration bound to xfrm-vpn.
func RenderSwanctlConfig(cfg domain.IPsecConfig, certDir string) string {
	serverID := cfg.ServerID
	if serverID == "" {
		serverID = cfg.PublicHost
	}
	xfrmID := cfg.XFRMInterfaceID
	if xfrmID == 0 {
		xfrmID = defaultXFRMID
	}
	var b strings.Builder
	b.WriteString("# Managed by openvpn-gateway. Do not edit manually.\n")
	b.WriteString("connections {\n")
	b.WriteString("  openvpn-ikev2 {\n")
	b.WriteString("    version = 2\n")
	b.WriteString("    proposals = aes256gcm16-prfsha384-ecp384,aes256gcm16-prfsha256-ecp256\n")
	b.WriteString("    pools = vpn_pool\n")
	b.WriteString("    send_certreq = yes\n")
	b.WriteString("    send_cert = always\n")
	b.WriteString("    encap = yes\n")
	fmt.Fprintf(&b, "    if_id_in = %d\n", xfrmID)
	fmt.Fprintf(&b, "    if_id_out = %d\n", xfrmID)
	b.WriteString("    local {\n")
	b.WriteString("      auth = pubkey\n")
	fmt.Fprintf(&b, "      certs = %s\n", filepath.Join(certDir, "server.crt"))
	fmt.Fprintf(&b, "      id = %s\n", serverID)
	b.WriteString("    }\n")
	b.WriteString("    remote {\n")
	b.WriteString("      auth = pubkey\n")
	b.WriteString("    }\n")
	b.WriteString("    children {\n")
	b.WriteString("      vpn_child {\n")
	b.WriteString("        local_ts = 0.0.0.0/0,::/0\n")
	b.WriteString("        esp_proposals = aes256gcm16-ecp384,aes256gcm16-ecp256\n")
	b.WriteString("        dpd_action = clear\n")
	b.WriteString("        rekey_time = 1h\n")
	b.WriteString("      }\n")
	b.WriteString("    }\n")
	b.WriteString("  }\n")
	b.WriteString("}\n")
	b.WriteString("pools {\n")
	b.WriteString("  vpn_pool {\n")
	if cfg.TunnelNetwork.IsValid() {
		fmt.Fprintf(&b, "    addrs = %s\n", cfg.TunnelNetwork.Masked().String())
	}
	if len(cfg.DNS) > 0 {
		dnsStr := make([]string, len(cfg.DNS))
		for i, ip := range cfg.DNS {
			dnsStr[i] = ip.String()
		}
		fmt.Fprintf(&b, "    dns = %s\n", strings.Join(dnsStr, ", "))
	}
	b.WriteString("  }\n")
	b.WriteString("}\n")
	b.WriteString("authorities {\n")
	b.WriteString("  vpn_ca {\n")
	fmt.Fprintf(&b, "    cacert = %s\n", filepath.Join(certDir, "ca.crt"))
	b.WriteString("  }\n")
	b.WriteString("}\n")
	return b.String()
}

// ApplySnapshot reconciles the Linux XFRM interface, IKEv2 CA/server certs, and strongSwan swanctl config.
func (r *Runtime) ApplySnapshot(ctx context.Context, snap domain.Snapshot) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if snap.IPsec == nil || !snap.IPsec.Config.Enabled {
		_, _ = r.run(ctx, "ip", "link", "del", "dev", interfaceName)
		_ = os.Remove(filepath.Join(r.dir, "swanctl.conf"))
		return nil
	}
	cfg := snap.IPsec.Config
	xfrmID := cfg.XFRMInterfaceID
	if xfrmID == 0 {
		xfrmID = defaultXFRMID
	}
	mtu := cfg.MTU
	if mtu == 0 {
		mtu = 1400
	}
	if err := r.ensureCAAndServerCert(cfg.PublicHost, cfg.ServerID); err != nil {
		return err
	}
	confBody := RenderSwanctlConfig(cfg, r.dir)
	confPath := filepath.Join(r.dir, "swanctl.conf")
	if err := instance.WriteFile(confPath, []byte(confBody), 0600); err != nil {
		return err
	}
	// Create or update Linux XFRM interface xfrm-vpn (if_id = 42).
	if _, err := r.run(ctx, "ip", "link", "show", "dev", interfaceName); err != nil {
		if _, err = r.run(ctx, "ip", "link", "add", interfaceName, "type", "xfrm", "if_id", strconv.FormatUint(uint64(xfrmID), 10)); err != nil {
			return err
		}
	}
	if cfg.TunnelNetwork.IsValid() {
		_, _ = r.run(ctx, "ip", "-4", "addr", "flush", "dev", interfaceName)
		if _, err := r.run(ctx, "ip", "-4", "addr", "add", cfg.TunnelNetwork.Addr().Next().String()+"/32", "dev", interfaceName); err != nil {
			return err
		}
	}
	if _, err := r.run(ctx, "ip", "link", "set", "dev", interfaceName, "mtu", strconv.Itoa(mtu), "up"); err != nil {
		return err
	}
	if cfg.TunnelNetwork.IsValid() {
		if _, err := r.run(ctx, "ip", "-4", "route", "replace", cfg.TunnelNetwork.Masked().String(), "dev", interfaceName, "proto", routeProtocol); err != nil {
			return err
		}
	}
	// Reload strongSwan configuration if swanctl is installed on host.
	if _, err := r.run(ctx, "swanctl", "--load-all", "--file", confPath); err != nil {
		return err
	}
	return nil
}

// CACertPEM returns the IKEv2 root CA certificate PEM (generating the CA if absent).
func (r *Runtime) CACertPEM(publicHost, serverID string) (string, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if err := r.ensureCAAndServerCert(publicHost, serverID); err != nil {
		return "", err
	}
	data, err := os.ReadFile(filepath.Join(r.dir, "ca.crt"))
	if err != nil {
		return "", err
	}
	return string(data), nil
}

func (r *Runtime) ensureCAAndServerCert(publicHost, serverID string) error {
	caCertPath := filepath.Join(r.dir, "ca.crt")
	caKeyPath := filepath.Join(r.dir, "ca.key")
	srvCertPath := filepath.Join(r.dir, "server.crt")
	srvKeyPath := filepath.Join(r.dir, "server.key")

	var caCert *x509.Certificate
	var caKey *ecdsa.PrivateKey
	if certData, err := os.ReadFile(caCertPath); err == nil {
		keyData, kerr := os.ReadFile(caKeyPath)
		if kerr == nil {
			cb, _ := pem.Decode(certData)
			kb, _ := pem.Decode(keyData)
			if cb != nil && kb != nil {
				caCert, _ = x509.ParseCertificate(cb.Bytes)
				caKey, _ = x509.ParseECPrivateKey(kb.Bytes)
			}
		}
	}
	if caCert == nil || caKey == nil {
		var err error
		caKey, err = ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
		if err != nil {
			return err
		}
		serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
		if err != nil {
			return err
		}
		now := time.Now().UTC()
		tmpl := &x509.Certificate{
			SerialNumber:          serial,
			Subject:               pkix.Name{CommonName: "OpenVPN Management IKEv2 Root CA"},
			NotBefore:             now.Add(-time.Hour),
			NotAfter:              now.Add(10 * 365 * 24 * time.Hour),
			KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
			BasicConstraintsValid: true,
			IsCA:                  true,
			MaxPathLen:            0,
		}
		der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &caKey.PublicKey, caKey)
		if err != nil {
			return err
		}
		caCert, err = x509.ParseCertificate(der)
		if err != nil {
			return err
		}
		keyDER, err := x509.MarshalECPrivateKey(caKey)
		if err != nil {
			return err
		}
		if err := instance.WriteFile(caCertPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0644); err != nil {
			return err
		}
		if err := instance.WriteFile(caKeyPath, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}), 0600); err != nil {
			return err
		}
	}

	if _, err := os.Stat(srvCertPath); err == nil {
		return nil
	}
	srvKey, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		return err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return err
	}
	now := time.Now().UTC()
	cn := serverID
	if cn == "" {
		cn = publicHost
	}
	if cn == "" {
		cn = "vpn.local"
	}
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: cn},
		NotBefore:    now.Add(-time.Hour),
		NotAfter:     now.Add(5 * 365 * 24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageIPSECTunnel},
	}
	for _, h := range []string{publicHost, serverID} {
		h = strings.TrimSpace(h)
		if h == "" {
			continue
		}
		if ip := net.ParseIP(h); ip != nil {
			tmpl.IPAddresses = append(tmpl.IPAddresses, ip)
		} else {
			tmpl.DNSNames = append(tmpl.DNSNames, h)
		}
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, caCert, &srvKey.PublicKey, caKey)
	if err != nil {
		return err
	}
	keyDER, err := x509.MarshalECPrivateKey(srvKey)
	if err != nil {
		return err
	}
	if err := instance.WriteFile(srvCertPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0644); err != nil {
		return err
	}
	return instance.WriteFile(srvKeyPath, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}), 0600)
}

// ProfileSocketRequest carries public profile export metadata from control plane to gateway.
type ProfileSocketRequest struct {
	Username   string
	Format     string // "mobileconfig" or "powershell"
	PublicHost string
	ServerID   string
	Routes     []netip.Prefix
	DNS        []netip.Addr
	DNSDomains []string
}

// Register exposes POST /ipsec/profile on the privileged local gateway socket.
func (r *Runtime) Register(mux *http.ServeMux) {
	mux.HandleFunc("POST /ipsec/profile", func(w http.ResponseWriter, req *http.Request) {
		var in ProfileSocketRequest
		dec := json.NewDecoder(http.MaxBytesReader(w, req.Body, 1<<20))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&in); err != nil || dec.Decode(new(any)) != io.EOF {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusConflict)
			_ = json.NewEncoder(w).Encode(map[string]string{"Error": "invalid ipsec profile request"})
			return
		}
		caPEM, err := r.CACertPEM(in.PublicHost, in.ServerID)
		if err != nil {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusConflict)
			_ = json.NewEncoder(w).Encode(map[string]string{"Error": err.Error()})
			return
		}
		renderIn := ProfileRenderInput{
			Username:   in.Username,
			PublicHost: in.PublicHost,
			ServerID:   in.ServerID,
			CACertPEM:  caPEM,
			Routes:     in.Routes,
			DNS:        in.DNS,
			DNSDomains: in.DNSDomains,
		}
		var out string
		switch strings.ToLower(in.Format) {
		case "powershell", "ps1":
			out = RenderWindowsPowerShell(renderIn)
		default:
			out = RenderAppleMobileConfig(renderIn)
		}
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]string{"Profile": out})
	})
}

// Client invokes gateway IPsec profile export over the restricted local gateway socket.
type Client struct{ Socket *firewall.Client }

// ExportProfile asks the gateway to render an Apple .mobileconfig or Windows .ps1 profile with the live IKEv2 CA.
func (c Client) ExportProfile(ctx context.Context, req ProfileSocketRequest) (string, error) {
	if c.Socket == nil {
		return "", errors.New("gateway socket unavailable")
	}
	var out struct{ Profile string }
	if err := c.Socket.Do(ctx, http.MethodPost, "/ipsec/profile", req, &out); err != nil {
		return "", err
	}
	return out.Profile, nil
}
