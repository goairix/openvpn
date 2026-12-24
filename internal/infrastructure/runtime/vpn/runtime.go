// Package vpn exposes the instance and credential operations on the local gateway.
package vpn

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/goairix/openvpn/internal/domain/shared/valueobject"
	"github.com/goairix/openvpn/internal/infrastructure/pkg/credential"
	gateway "github.com/goairix/openvpn/internal/infrastructure/runtime/firewall"
	"github.com/goairix/openvpn/internal/infrastructure/runtime/instance"
)

var deviceID = regexp.MustCompile(`^dev-[a-f0-9]{32}$`)

// Runtime manages one OpenVPN instance and its certificate material.
type Runtime struct {
	dir                  string
	host                 string
	pki                  *credential.PKI
	instance             *instance.Controller
	mu                   sync.Mutex
	serverRestartPending bool
}

// Open prepares the managed instance directory.
func Open(dir, host string) (*Runtime, error) {
	pki, err := credential.Open(dir)
	if err != nil {
		return nil, err
	}
	r := &Runtime{dir: dir, host: host, pki: pki}
	r.instance = &instance.Controller{Dir: dir, Restart: r.restart, SiteRoutes: r.siteRoutes, RemoteSiteRoutes: r.remoteSiteRoutes}
	return r, nil
}

func (r *Runtime) restart(ctx context.Context) error {
	const unit = "openvpn-managed.service"
	// A failed candidate may consume systemd's start limit before rollback.
	if output, err := exec.CommandContext(ctx, "systemctl", "reset-failed", unit).CombinedOutput(); err != nil {
		return fmt.Errorf("reset OpenVPN start limit: %w: %s", err, output)
	}
	output, err := exec.CommandContext(ctx, "systemctl", "restart", unit).CombinedOutput()
	if err != nil {
		return fmt.Errorf("restart OpenVPN: %w: %s", err, output)
	}
	for {
		// The management socket can answer before OpenVPN has bound its UDP port.
		if state, err := r.management(ctx, "state"); err == nil && openVPNReady(state) {
			return nil
		}
		if exec.CommandContext(ctx, "systemctl", "is-failed", "--quiet", unit).Run() == nil {
			return fmt.Errorf("OpenVPN exited before initialization completed")
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(100 * time.Millisecond):
		}
	}
}

func openVPNReady(output string) bool {
	for _, line := range strings.Split(output, "\n") {
		fields := strings.Split(line, ",")
		if len(fields) >= 3 && fields[1] == "CONNECTED" && fields[2] == "SUCCESS" {
			return true
		}
	}
	return false
}

func (r *Runtime) management(ctx context.Context, command string) (string, error) {
	conn, err := r.managementConn(ctx)
	if err != nil {
		return "", err
	}
	defer conn.Close()
	return managementCommand(conn, bufio.NewScanner(conn), command)
}

func (r *Runtime) managementConn(ctx context.Context) (net.Conn, error) {
	socket := filepath.Join(r.dir, "management.sock")
	conn, err := (&net.Dialer{Timeout: time.Second}).DialContext(ctx, "unix", socket)
	if err != nil {
		return nil, err
	}
	_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
	return conn, nil
}

func managementCommand(conn net.Conn, reader *bufio.Scanner, command string) (string, error) {
	if _, err := fmt.Fprintln(conn, command); err != nil {
		return "", err
	}
	var output strings.Builder
	for reader.Scan() {
		line := reader.Text()
		if line == "END" {
			return output.String(), nil
		}
		if strings.HasPrefix(line, "SUCCESS:") {
			return line, nil
		}
		output.WriteString(line)
		output.WriteByte('\n')
		if strings.HasPrefix(line, "ERROR:") {
			return "", errors.New(line)
		}
	}
	if err := reader.Err(); err != nil {
		return "", err
	}
	return "", io.ErrUnexpectedEOF
}

// Register adds structured instance and device operations to the local gateway mux.
func (r *Runtime) Register(mux *http.ServeMux) {
	mux.HandleFunc("GET /ready", func(w http.ResponseWriter, request *http.Request) {
		status, err := r.management(request.Context(), "state")
		w.Header().Set("Content-Type", "application/json")
		if err != nil || !openVPNReady(status) {
			w.WriteHeader(http.StatusServiceUnavailable)
		}
		_ = json.NewEncoder(w).Encode(response{})
	})
	mux.HandleFunc("GET /backup/pki", func(w http.ResponseWriter, _ *http.Request) {
		r.mu.Lock()
		defer r.mu.Unlock()
		files := make(map[string][]byte)
		for _, rel := range []string{"pki.json", "tls-crypt-v2.key", "server.conf", filepath.Join("wireguard", "private.key")} {
			if data, err := os.ReadFile(filepath.Join(r.dir, rel)); err == nil {
				files[rel] = data
			}
		}
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "no-store")
		_ = json.NewEncoder(w).Encode(map[string]any{"Files": files})
	})
	mux.HandleFunc("GET /device/expiry", func(w http.ResponseWriter, request *http.Request) {
		id := request.URL.Query().Get("id")
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "no-store")
		if !deviceID.MatchString(id) {
			w.WriteHeader(http.StatusBadRequest)
			_ = json.NewEncoder(w).Encode(response{Error: "invalid device id"})
			return
		}
		expiry, ok, err := r.pki.DeviceCertExpiry(id)
		if err != nil {
			w.WriteHeader(http.StatusInternalServerError)
			_ = json.NewEncoder(w).Encode(response{Error: err.Error()})
			return
		}
		if !ok {
			_ = json.NewEncoder(w).Encode(map[string]any{})
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"ExpiresAt": expiry.UTC().Format(time.RFC3339)})
	})
	mux.HandleFunc("GET /sessions", func(w http.ResponseWriter, request *http.Request) {
		output, err := r.management(request.Context(), "status 3")
		if err != nil {
			http.Error(w, "OpenVPN status unavailable", http.StatusServiceUnavailable)
			return
		}
		sessions, err := parseSessions(output)
		if err != nil {
			http.Error(w, "OpenVPN status incomplete", http.StatusServiceUnavailable)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(response{Sessions: sessions})
	})
	mux.HandleFunc("POST /sessions/disconnect", func(w http.ResponseWriter, request *http.Request) {
		var target SessionTarget
		r.handle(w, request, &target, func(ctx context.Context) (response, error) {
			return response{}, r.disconnect(ctx, target)
		})
	})
	mux.HandleFunc("GET /config", func(w http.ResponseWriter, request *http.Request) {
		r.mu.Lock()
		defer r.mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "no-store")
		config, err := instance.ReadConfig(r.dir)
		if errors.Is(err, os.ErrNotExist) {
			_ = json.NewEncoder(w).Encode(response{})
			return
		}
		if err != nil {
			w.WriteHeader(http.StatusConflict)
			_ = json.NewEncoder(w).Encode(response{Error: err.Error()})
			return
		}
		_ = json.NewEncoder(w).Encode(response{Config: &config})
	})
	mux.HandleFunc("POST /config", func(w http.ResponseWriter, request *http.Request) {
		var config instance.Config
		r.handle(w, request, &config, func(ctx context.Context) (response, error) {
			for _, item := range config.Routes {
				if !item.IsValid() {
					return response{}, fmt.Errorf("invalid route")
				}
			}
			previous, err := instance.ReadConfig(r.dir)
			if err == nil {
				if previous.TunnelNetwork.Masked() != config.TunnelNetwork.Masked() {
					entries, err := os.ReadDir(filepath.Join(r.dir, "ccd"))
					if err != nil {
						return response{}, err
					}
					if len(entries) > 0 {
						return response{}, fmt.Errorf("tunnel network has active device bindings")
					}
				}
			} else if !errors.Is(err, os.ErrNotExist) {
				return response{}, err
			}
			return response{}, r.instance.PublishConfig(ctx, config)
		})
	})
	mux.HandleFunc("POST /device/issue", func(w http.ResponseWriter, request *http.Request) {
		var device gateway.DeviceConfig
		r.handle(w, request, &device, func(context.Context) (response, error) {
			if !deviceID.MatchString(device.ID) || device.CommonName != device.ID || !device.TunnelIP.Is4() {
				return response{}, fmt.Errorf("invalid device binding")
			}
			config, err := instance.ReadConfig(r.dir)
			if err != nil {
				return response{}, err
			}
			tunnel := config.TunnelNetwork.Masked()
			if !tunnel.Contains(device.TunnelIP) || device.TunnelIP == tunnel.Addr() || device.TunnelIP == tunnel.Addr().Next() || !tunnel.Contains(device.TunnelIP.Next()) {
				return response{}, fmt.Errorf("device address outside allocatable network")
			}
			prefix := netip.PrefixFrom(device.TunnelIP, tunnel.Bits())
			bits := prefix.Bits()
			mask := ^uint32(0) << (32 - bits)
			addressMask := netip.AddrFrom4([4]byte{byte(mask >> 24), byte(mask >> 16), byte(mask >> 8), byte(mask)})
			if len(device.SitePrefixes) > 64 {
				return response{}, fmt.Errorf("too many site prefixes")
			}
			for i, p := range device.SitePrefixes {
				for j, q := range device.SitePrefixes {
					if i != j && p.Overlaps(q) {
						return response{}, fmt.Errorf("overlapping site prefixes")
					}
				}
				if !p.IsValid() || !p.Addr().Is4() || p.Bits() == 0 || p != p.Masked() || p.Overlaps(tunnel) {
					return response{}, fmt.Errorf("invalid site prefix")
				}
			}
			if err := validateBinding(filepath.Join(r.dir, "ccd"), device); err != nil {
				return response{}, err
			}
			host := config.PublicHost
			if host == "" {
				host = r.host
			}
			profile, err := r.pki.IssueProfileWithOptions(device.ID, host, config.Port, credential.ProfileOptions{
				Account:      device.AccountProfile || len(device.SitePrefixes) > 0,
				Protocol:     config.Protocol,
				MTU:          config.MTU,
				TLSCryptV2:   config.TLSCryptV2,
				ExtraRemotes: config.ExtraRemotes,
			})
			if err != nil {
				return response{}, err
			}
			if len(device.SitePrefixes) > 0 {
				profile = "route-nopull\n" + profile
			}
			if config.TunnelNetworkV6.IsValid() {
				if !device.TunnelIPv6.IsValid() {
					if ip6, ok := valueobject.DeriveTunnelIPv6(config.TunnelNetworkV6, tunnel, device.TunnelIP); ok {
						device.TunnelIPv6 = ip6
					}
				}
				if gw6, ok := valueobject.TunnelGatewayIPv6(config.TunnelNetworkV6); ok {
					device.TunnelV6Gateway = gw6
					device.TunnelV6Bits = config.TunnelNetworkV6.Bits()
				}
			}
			path := filepath.Join(r.dir, "ccd", device.ID)
			line := device.Binding(addressMask.String())
			return response{Profile: profile}, instance.WriteFile(path, []byte(line), 0600)
		})
	})
	mux.HandleFunc("POST /device/revoke", func(w http.ResponseWriter, request *http.Request) {
		var device gateway.DeviceConfig
		r.handle(w, request, &device, func(ctx context.Context) (response, error) {
			if !deviceID.MatchString(device.ID) {
				return response{}, fmt.Errorf("invalid device ID")
			}
			if err := r.pki.Revoke(device.ID); err != nil {
				return response{}, err
			}
			if err := os.Remove(filepath.Join(r.dir, "ccd", device.ID)); err != nil && !errors.Is(err, os.ErrNotExist) {
				return response{}, err
			}
			_, err := r.management(ctx, "kill "+device.ID)
			if err != nil && (!strings.HasPrefix(err.Error(), "ERROR: common name ") || !strings.HasSuffix(err.Error(), "not found")) {
				return response{}, err
			}
			return response{}, nil
		})
	})
}

type response struct {
	Sessions []Session `json:",omitempty"`
	Config   *instance.Config
	Profile  string
	Error    string
}

func (r *Runtime) handle(w http.ResponseWriter, request *http.Request, input any, work func(context.Context) (response, error)) {
	decoder := json.NewDecoder(http.MaxBytesReader(w, request.Body, 1<<20))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(input); err != nil || decoder.Decode(new(any)) != io.EOF {
		http.Error(w, "invalid request", 400)
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	ctx, cancel := context.WithTimeout(request.Context(), 7*time.Second)
	defer cancel()
	result, err := work(ctx)
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	if err != nil {
		result = response{Error: err.Error()}
		w.WriteHeader(http.StatusConflict)
	}
	_ = json.NewEncoder(w).Encode(result)
}

// Client connects management services to the local instance.
type Client struct{ Gateway *gateway.Client }

// PublishConfig activates validated OpenVPN configuration.
func (c Client) PublishConfig(ctx context.Context, config instance.Config) error {
	_, err := c.call(ctx, "/config", config)
	return err
}

// IssueDevice installs a CCD binding and issues a device profile.
func (c Client) IssueDevice(ctx context.Context, device gateway.DeviceConfig) (string, error) {
	return c.call(ctx, "/device/issue", device)
}

// RevokeDevice updates the CRL and ends the existing session.
func (c Client) RevokeDevice(ctx context.Context, id string) error {
	_, err := c.call(ctx, "/device/revoke", gateway.DeviceConfig{ID: id})
	return err
}

func (c Client) call(ctx context.Context, path string, value any) (string, error) {
	var result response
	err := c.Gateway.Do(ctx, http.MethodPost, path, value, &result)
	if err != nil && result.Error != "" {
		return "", fmt.Errorf("%w: %s", err, result.Error)
	}
	return result.Profile, err
}

// ServerCertExpiry returns the expiration timestamp of the managed OpenVPN server certificate.
func (r *Runtime) ServerCertExpiry() (time.Time, error) {
	return r.pki.ServerCertExpiry()
}

// Ready reports whether the managed OpenVPN process has completed initialization.
func (r *Runtime) Ready(ctx context.Context) bool {
	status, err := r.management(ctx, "state")
	return err == nil && openVPNReady(status)
}

// DeviceCertExpiry queries the expiration timestamp of an issued OpenVPN client certificate.
func (c Client) DeviceCertExpiry(ctx context.Context, id string) (time.Time, error) {
	var result struct {
		ExpiresAt string
		Error     string
	}
	err := c.Gateway.Do(ctx, http.MethodGet, "/device/expiry?id="+id, nil, &result)
	if err != nil {
		return time.Time{}, err
	}
	if result.ExpiresAt == "" {
		return time.Time{}, nil
	}
	return time.Parse(time.RFC3339, result.ExpiresAt)
}

func (r *Runtime) renewServerCert(ctx context.Context) {
	r.mu.Lock()
	defer r.mu.Unlock()
	renewed, err := r.pki.RenewServerCertIfNeeded(credential.ServerCertRenewalWindow)
	if err != nil {
		log.Printf("renew OpenVPN server certificate: %v", err)
		return
	}
	if renewed {
		r.serverRestartPending = true
	}
	if !r.serverRestartPending {
		return
	}
	if _, cfgErr := instance.ReadConfig(r.dir); cfgErr != nil {
		if errors.Is(cfgErr, os.ErrNotExist) {
			r.serverRestartPending = false
			log.Printf("renewed OpenVPN server certificate (instance not configured yet)")
			return
		}
		log.Printf("renew OpenVPN server certificate: read config: %v", cfgErr)
		return
	}
	restartCtx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	if err := r.restart(restartCtx); err != nil {
		log.Printf("renewed OpenVPN server certificate but failed to restart OpenVPN (will retry): %v", err)
		return
	}
	r.serverRestartPending = false
	log.Printf("renewed OpenVPN server certificate and reloaded OpenVPN")
}

// RefreshCRL keeps the revocation list and server certificate current during uninterrupted operation.
func (r *Runtime) RefreshCRL(ctx context.Context) {
	r.renewServerCert(ctx)
	ticker := time.NewTicker(24 * time.Hour)
	defer ticker.Stop()
	delivery := time.NewTicker(time.Minute)
	defer delivery.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-delivery.C:
			if err := r.pki.PurgeExpiredDelivery(); err != nil {
				log.Printf("purge expired VPN delivery: %v", err)
			}
		case <-ticker.C:
			if err := r.pki.RefreshCRL(); err != nil {
				log.Printf("refresh OpenVPN CRL: %v", err)
			}
			r.renewServerCert(ctx)
		}
	}
}

// ReadConfig returns the settings currently stored with the managed instance.
func (c Client) ReadConfig(ctx context.Context) (*instance.Config, error) {
	var result response
	err := c.Gateway.Do(ctx, http.MethodGet, "/config", nil, &result)
	if err != nil && result.Error != "" {
		err = fmt.Errorf("%w: %s", err, result.Error)
	}
	return result.Config, err
}

func validateBinding(dir string, device gateway.DeviceConfig) error {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return err
	}
	for _, entry := range entries {
		body, err := os.ReadFile(filepath.Join(dir, entry.Name()))
		if err != nil {
			return err
		}
		assigned, prefixes, parseErr := gateway.ParseBinding(string(body))
		if parseErr != nil {
			return fmt.Errorf("invalid existing device binding %q", entry.Name())
		}
		sameDevice, sameAddress := entry.Name() == device.ID, assigned == device.TunnelIP
		if !sameDevice {
			for _, p := range prefixes {
				if slices.ContainsFunc(device.SitePrefixes, p.Overlaps) {
					return fmt.Errorf("site prefix conflicts with %q", entry.Name())
				}
			}
		}
		if sameDevice != sameAddress {
			return fmt.Errorf("device binding conflicts with %q", entry.Name())
		}
	}
	return nil
}

// Ready checks that the active OpenVPN listener completed initialization.
func (c Client) Ready(ctx context.Context) error {
	var data response
	return c.Gateway.Do(ctx, http.MethodGet, "/ready", nil, &data)
}
