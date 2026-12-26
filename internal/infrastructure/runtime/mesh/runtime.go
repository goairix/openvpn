// Package mesh manages the gateway-local WireGuard encrypted backbone interface (wg-mesh)
// with isolated X25519 keys (mode 0600) and structured cross-gateway routing.
package mesh

import (
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"

	domain "github.com/goairix/openvpn/internal/infrastructure/persistence/statedoc"
)

const InterfaceName = "wg-mesh"

type cmdRunner func(ctx context.Context, name string, args ...string) ([]byte, error)

// Runtime owns the gateway's wg-mesh keypair and reconciles wg-mesh peers and cross-gateway routes.
type Runtime struct {
	mu            sync.Mutex
	dir           string
	keyPath       string
	pubKey        string
	run           cmdRunner
	appliedRoutes map[netip.Prefix]bool
}

// Open initializes the mesh directory and ensures a persistent 0600 X25519 keypair exists locally.
func Open(instanceDir string) (*Runtime, error) {
	meshDir := filepath.Join(instanceDir, "mesh")
	if err := os.MkdirAll(meshDir, 0700); err != nil {
		return nil, fmt.Errorf("mesh mkdir: %w", err)
	}
	keyPath := filepath.Join(meshDir, "mesh.key")
	pub, err := ensureKey(keyPath)
	if err != nil {
		return nil, err
	}
	return &Runtime{
		dir:           meshDir,
		keyPath:       keyPath,
		pubKey:        pub,
		run:           defaultRun,
		appliedRoutes: make(map[netip.Prefix]bool),
	}, nil
}

func defaultRun(ctx context.Context, name string, args ...string) ([]byte, error) {
	cmd := exec.CommandContext(ctx, name, args...)
	out, err := cmd.CombinedOutput()
	if err != nil {
		return out, fmt.Errorf("%s %v: %w: %s", name, args, err, strings.TrimSpace(string(out)))
	}
	return out, nil
}

func ensureKey(path string) (string, error) {
	info, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		raw := make([]byte, 32)
		if _, err = rand.Read(raw); err != nil {
			return "", err
		}
		raw[0] &= 248
		raw[31] &= 127
		raw[31] |= 64
		f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
		if err != nil && !errors.Is(err, os.ErrExist) {
			return "", err
		}
		if err == nil {
			_, werr := f.WriteString(base64.StdEncoding.EncodeToString(raw) + "\n")
			if werr == nil {
				werr = f.Sync()
			}
			if cerr := f.Close(); werr == nil {
				werr = cerr
			}
			if werr != nil {
				return "", werr
			}
		}
		info, err = os.Lstat(path)
	}
	if err != nil {
		return "", err
	}
	if !info.Mode().IsRegular() || info.Mode().Perm() != 0600 {
		return "", fmt.Errorf("mesh private key must be a 0600 regular file")
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(data)))
	if err != nil || len(raw) != 32 {
		return "", errors.New("invalid stored mesh X25519 key")
	}
	priv, err := ecdh.X25519().NewPrivateKey(raw)
	if err != nil {
		return "", err
	}
	return base64.StdEncoding.EncodeToString(priv.PublicKey().Bytes()), nil
}

// PublicKey returns the gateway's wg-mesh X25519 public key (private key never leaves disk).
func (r *Runtime) PublicKey() string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.pubKey
}

// Register exposes GET /mesh/public-key on the gateway HTTP mux.
func (r *Runtime) Register(mux *http.ServeMux) {
	mux.HandleFunc("GET /mesh/public-key", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"Interface": InterfaceName,
			"PublicKey": r.PublicKey(),
		})
	})
}

// RenderWGConfig renders a structured wg syncconf snippet for wg-mesh (no shell or INI injection).
func RenderWGConfig(privKey string, policy domain.MeshBackbonePolicy) string {
	var b strings.Builder
	b.WriteString("[Interface]\n")
	fmt.Fprintf(&b, "PrivateKey = %s\n", sanitizeINIValue(privKey))
	port := policy.ListenPort
	if port == 0 {
		port = 51821
	}
	fmt.Fprintf(&b, "ListenPort = %d\n", port)
	for _, peer := range policy.Peers {
		pub := sanitizeINIValue(peer.PublicKey)
		if pub == "" || len(peer.AllowedIPs) == 0 {
			continue
		}
		b.WriteString("\n[Peer]\n")
		fmt.Fprintf(&b, "PublicKey = %s\n", pub)
		if ep := sanitizeINIValue(peer.Endpoint); ep != "" {
			fmt.Fprintf(&b, "Endpoint = %s\n", ep)
		}
		allowed := make([]string, 0, len(peer.AllowedIPs))
		for _, p := range peer.AllowedIPs {
			if p.IsValid() {
				allowed = append(allowed, p.Masked().String())
			}
		}
		if len(allowed) == 0 {
			continue
		}
		fmt.Fprintf(&b, "AllowedIPs = %s\n", strings.Join(allowed, ", "))
		b.WriteString("PersistentKeepalive = 25\n")
	}
	return b.String()
}

func sanitizeINIValue(raw string) string {
	raw = strings.TrimSpace(raw)
	if strings.ContainsAny(raw, "\r\n\x00") {
		return ""
	}
	return raw
}

func writeFileAtomic0600(path string, data []byte) error {
	tmp := path + ".tmp"
	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0600)
	if err != nil {
		return err
	}
	_, werr := f.Write(data)
	if werr == nil {
		werr = f.Sync()
	}
	if cerr := f.Close(); werr == nil {
		werr = cerr
	}
	if werr != nil {
		_ = os.Remove(tmp)
		return werr
	}
	return os.Rename(tmp, path)
}

// ApplySnapshot reconciles the wg-mesh interface, peers, and cross-gateway kernel routes.
func (r *Runtime) ApplySnapshot(ctx context.Context, snap domain.Snapshot) error {
	r.mu.Lock()
	defer r.mu.Unlock()

	confPath := filepath.Join(r.dir, "wg-mesh.conf")
	if snap.MeshBackbone == nil || !snap.MeshBackbone.Enabled {
		// Remove wg-mesh and rendered private config if present.
		_, _ = r.run(ctx, "ip", "link", "del", "dev", InterfaceName)
		_ = os.Remove(confPath)
		r.appliedRoutes = make(map[netip.Prefix]bool)
		return nil
	}
	pol := *snap.MeshBackbone
	if !pol.LocalIP.IsValid() {
		return nil
	}

	privBytes, err := os.ReadFile(r.keyPath)
	if err != nil {
		return fmt.Errorf("read mesh private key: %w", err)
	}
	if err := writeFileAtomic0600(confPath, []byte(RenderWGConfig(string(privBytes), pol))); err != nil {
		return fmt.Errorf("write mesh config: %w", err)
	}

	// Ensure link exists, set MTU, idempotently replace IPs, syncconf, and bring up.
	if _, err := r.run(ctx, "ip", "link", "show", "dev", InterfaceName); err != nil {
		if _, err := r.run(ctx, "ip", "link", "add", "dev", InterfaceName, "type", "wireguard"); err != nil {
			return err
		}
	}
	mtu := pol.MTU
	if mtu < 1280 {
		mtu = 1420
	}
	if _, err := r.run(ctx, "ip", "link", "set", "dev", InterfaceName, "mtu", fmt.Sprintf("%d", mtu)); err != nil {
		return err
	}
	addrPrefix := pol.LocalIP.String() + "/16"
	if pol.CIDRV4.IsValid() {
		addrPrefix = netip.PrefixFrom(pol.LocalIP, pol.CIDRV4.Bits()).String()
	}
	if _, err := r.run(ctx, "ip", "addr", "replace", addrPrefix, "dev", InterfaceName); err != nil {
		return err
	}
	if pol.LocalIPv6.IsValid() && pol.CIDRV6.IsValid() {
		addr6 := netip.PrefixFrom(pol.LocalIPv6, pol.CIDRV6.Bits()).String()
		if _, err := r.run(ctx, "ip", "-6", "addr", "replace", addr6, "dev", InterfaceName); err != nil {
			return err
		}
	}
	if _, err := r.run(ctx, "wg", "syncconf", InterfaceName, confPath); err != nil {
		return err
	}
	if _, err := r.run(ctx, "ip", "link", "set", "dev", InterfaceName, "up"); err != nil {
		return err
	}

	// Reconcile cross-gateway routes via wg-mesh peers and prune removed routes.
	if r.appliedRoutes == nil {
		r.appliedRoutes = make(map[netip.Prefix]bool)
	}
	nextRoutes := make(map[netip.Prefix]bool, len(pol.CrossGatewayRoutes))
	for _, route := range pol.CrossGatewayRoutes {
		if !route.Destination.IsValid() || !route.ViaMeshIP.IsValid() {
			continue
		}
		pfx := route.Destination.Masked()
		nextRoutes[pfx] = true
		if pfx.Addr().Is6() {
			if _, err := r.run(ctx, "ip", "-6", "route", "replace", pfx.String(), "via", route.ViaMeshIP.String(), "dev", InterfaceName); err != nil {
				return err
			}
		} else {
			if _, err := r.run(ctx, "ip", "route", "replace", pfx.String(), "via", route.ViaMeshIP.String(), "dev", InterfaceName); err != nil {
				return err
			}
		}
	}
	for old := range r.appliedRoutes {
		if !nextRoutes[old] {
			if old.Addr().Is6() {
				_, _ = r.run(ctx, "ip", "-6", "route", "del", old.String(), "dev", InterfaceName)
			} else {
				_, _ = r.run(ctx, "ip", "route", "del", old.String(), "dev", InterfaceName)
			}
		}
	}
	r.appliedRoutes = nextRoutes
	return nil
}
