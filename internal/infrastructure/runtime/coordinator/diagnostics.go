package coordinator

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	dataplane "github.com/goairix/openvpn/internal/infrastructure/runtime/firewall"
	"github.com/goairix/openvpn/internal/infrastructure/runtime/instance"
	"github.com/goairix/openvpn/internal/infrastructure/runtime/vpn"
)

// Diagnostics summarizes non-secret live gateway runtime state for operator troubleshooting.
type Diagnostics struct {
	ObservedAt time.Time     `json:"ObservedAt"`
	OpenVPN    OpenVPNDiag   `json:"OpenVPN"`
	WireGuard  WireGuardDiag `json:"WireGuard"`
	Firewall   FirewallDiag  `json:"Firewall"`
	Kernel     KernelDiag    `json:"Kernel"`
}

// OpenVPNDiag describes the managed OpenVPN instance listener and server certificate state.
type OpenVPNDiag struct {
	Configured       bool   `json:"Configured"`
	Ready            bool   `json:"Ready"`
	Protocol         string `json:"Protocol,omitempty"`
	ListenIP         string `json:"ListenIP,omitempty"`
	Port             uint16 `json:"Port,omitempty"`
	Forwarding       string `json:"Forwarding,omitempty"`
	TunnelNetwork    string `json:"TunnelNetwork,omitempty"`
	ServerCertExpiry string `json:"ServerCertExpiry,omitempty"`
	ServerCertDays   int    `json:"ServerCertDays,omitempty"`
}

// WireGuardDiag reports host WireGuard module and interface readiness.
type WireGuardDiag struct {
	InterfacePresent bool `json:"InterfacePresent"`
	ModuleLoaded     bool `json:"ModuleLoaded"`
}

// FirewallDiag summarizes active nftables policy version and rule counts.
type FirewallDiag struct {
	Version           uint64 `json:"Version"`
	Blocked           bool   `json:"Blocked"`
	ConfigPaused      bool   `json:"ConfigPaused"`
	IsolatedCount     int    `json:"IsolatedCount"`
	AuthorizedDevices int    `json:"AuthorizedDevices"`
	NAT               bool   `json:"NAT"`
}

// KernelDiag reports Linux kernel prerequisites inside the gateway network namespace.
type KernelDiag struct {
	TUNDevice   bool `json:"TUNDevice"`
	IPv4Forward bool `json:"IPv4Forward"`
}

type diagnosticsSource struct {
	dir           string
	wgInterface   string
	readPolicy    func(context.Context) (dataplane.PolicyStatus, error)
	readReady     func(context.Context) bool
	readCertAfter func() (time.Time, error)
}

func (s diagnosticsSource) collect(ctx context.Context) Diagnostics {
	now := time.Now().UTC()
	out := Diagnostics{ObservedAt: now}

	if cfg, err := instance.ReadConfig(s.dir); err == nil {
		out.OpenVPN.Configured = true
		out.OpenVPN.Protocol = cfg.Protocol
		if cfg.ListenIP.IsValid() {
			out.OpenVPN.ListenIP = cfg.ListenIP.String()
		}
		out.OpenVPN.Port = cfg.Port
		out.OpenVPN.Forwarding = cfg.Forwarding
		if cfg.TunnelNetwork.IsValid() {
			out.OpenVPN.TunnelNetwork = cfg.TunnelNetwork.String()
		}
		if s.readReady != nil {
			out.OpenVPN.Ready = s.readReady(ctx)
		}
	}
	if s.readCertAfter != nil {
		if expiry, err := s.readCertAfter(); err == nil && !expiry.IsZero() {
			out.OpenVPN.ServerCertExpiry = expiry.UTC().Format(time.RFC3339)
			out.OpenVPN.ServerCertDays = int(expiry.Sub(now).Hours() / 24)
		}
	}

	if s.readPolicy != nil {
		if status, err := s.readPolicy(ctx); err == nil {
			out.Firewall.Version = status.Version
			out.Firewall.Blocked = status.Blocked
			out.Firewall.ConfigPaused = status.ConfigPaused
			out.Firewall.IsolatedCount = len(status.Isolated)
		}
	}
	if data, err := os.ReadFile(filepath.Join(s.dir, "publication.json")); err == nil {
		var pub record
		if json.Unmarshal(data, &pub) == nil {
			out.Firewall.NAT = pub.Snapshot.NAT
			for _, d := range pub.Snapshot.Devices {
				if len(d.Destinations) > 0 || len(d.PortRules) > 0 {
					out.Firewall.AuthorizedDevices++
				}
			}
		}
	}

	if info, err := os.Stat("/dev/net/tun"); err == nil && info.Mode()&os.ModeCharDevice != 0 {
		out.Kernel.TUNDevice = true
	}
	if raw, err := os.ReadFile("/proc/sys/net/ipv4/ip_forward"); err == nil && strings.TrimSpace(string(raw)) == "1" {
		out.Kernel.IPv4Forward = true
	}
	if s.wgInterface != "" {
		if _, err := os.Stat(filepath.Join("/sys/class/net", s.wgInterface)); err == nil {
			out.WireGuard.InterfacePresent = true
		}
	}
	if _, err := os.Stat("/sys/module/wireguard"); err == nil {
		out.WireGuard.ModuleLoaded = true
	} else if out.WireGuard.InterfacePresent {
		out.WireGuard.ModuleLoaded = true
	}

	return out
}

// RegisterDiagnostics exposes the read-only /diagnostics endpoint on the gateway Unix socket.
func RegisterDiagnostics(mux *http.ServeMux, dir, wgInterface string, firewall *dataplane.Firewall, openVPN *vpn.Runtime) {
	source := diagnosticsSource{
		dir:         dir,
		wgInterface: wgInterface,
	}
	if firewall != nil {
		source.readPolicy = firewall.ReadPolicy
	}
	if openVPN != nil {
		source.readReady = openVPN.Ready
		source.readCertAfter = openVPN.ServerCertExpiry
	}
	mux.HandleFunc("GET /diagnostics", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "no-store")
		_ = json.NewEncoder(w).Encode(source.collect(r.Context()))
	})
}

// ReadDiagnostics fetches gateway diagnostics over the local Unix socket client.
func ReadDiagnostics(ctx context.Context, client *dataplane.Client) (Diagnostics, error) {
	if client == nil {
		return Diagnostics{}, errors.New("gateway client unavailable")
	}
	var out Diagnostics
	err := client.Do(ctx, http.MethodGet, "/diagnostics", nil, &out)
	return out, err
}
