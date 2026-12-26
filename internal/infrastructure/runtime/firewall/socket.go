package firewall

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"syscall"
	"time"

	netmodel "github.com/goairix/openvpn/internal/domain/network/model"
)

// maxRequestBytes limits memory used by the local policy API.
const maxRequestBytes = 4 << 20

type isolationRequest struct {
	Version uint64
	IPs     []netip.Addr
}

// Handler exposes only the fixed policy operations on the local socket.
func (f *Firewall) Handler() http.Handler {
	mux := http.NewServeMux()
	f.Register(mux)
	return mux
}

// Register installs the policy routes on a privileged local API mux.
func (f *Firewall) Register(mux *http.ServeMux) {
	mux.HandleFunc("GET /policy", func(w http.ResponseWriter, r *http.Request) {
		status, err := f.ReadPolicy(r.Context())
		writeStatus(w, status, err)
	})
	mux.HandleFunc("POST /policy", func(w http.ResponseWriter, r *http.Request) {
		var snapshot Snapshot
		if !decodeRequest(w, r, &snapshot) {
			return
		}
		status, err := f.ApplyPolicy(r.Context(), snapshot)
		writeStatus(w, status, err)
	})
	mux.HandleFunc("POST /config-barrier", func(w http.ResponseWriter, r *http.Request) {
		var input struct{ Enabled *bool }
		if !decodeRequest(w, r, &input) {
			return
		}
		if input.Enabled == nil {
			http.Error(w, "enabled is required", http.StatusBadRequest)
			return
		}
		writeStatus(w, PolicyStatus{}, f.setConfigBarrier(r.Context(), *input.Enabled))
	})
	mux.HandleFunc("POST /isolate", func(w http.ResponseWriter, r *http.Request) {
		var request isolationRequest
		if !decodeRequest(w, r, &request) {
			return
		}
		status, err := f.Isolate(r.Context(), request.Version, request.IPs)
		writeStatus(w, status, err)
	})
}

func decodeRequest(w http.ResponseWriter, r *http.Request, value any) bool {
	decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxRequestBytes))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(value); err != nil || decoder.Decode(new(any)) != io.EOF {
		http.Error(w, "invalid request", http.StatusBadRequest)
		return false
	}
	return true
}

type socketResponse struct {
	Status PolicyStatus
	Error  string
}

func writeStatus(w http.ResponseWriter, status PolicyStatus, err error) {
	response := socketResponse{Status: status}
	w.Header().Set("Content-Type", "application/json")
	if err != nil {
		response.Error = err.Error()
		w.WriteHeader(http.StatusConflict)
	}
	_ = json.NewEncoder(w).Encode(response)
}

// Serve listens on a socket in a private directory. Its group controls API access.
func Serve(ctx context.Context, socket string, handler http.Handler) error {
	// Keep this lock file: unlinking it would let concurrent starters lock different inodes.
	lock, err := os.OpenFile(socket+".lock", os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		return err
	}
	defer lock.Close()
	if err := syscall.Flock(int(lock.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		return fmt.Errorf("gateway socket already owned: %w", err)
	}
	defer syscall.Flock(int(lock.Fd()), syscall.LOCK_UN)
	if err := clearStaleSocket(socket); err != nil {
		return err
	}
	listener, err := net.Listen("unix", socket)
	if err != nil {
		return err
	}
	defer listener.Close()
	if err := os.Chmod(socket, 0660); err != nil {
		return err
	}
	server := &http.Server{
		Handler: handler, ReadHeaderTimeout: 2 * time.Second,
		ReadTimeout: 5 * time.Second, WriteTimeout: 10 * time.Second,
	}
	stop := context.AfterFunc(ctx, func() { _ = server.Close() })
	defer stop()
	if err := server.Serve(listener); !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}

func clearStaleSocket(socket string) error {
	info, err := os.Lstat(socket)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if info.Mode()&os.ModeSocket == 0 {
		return fmt.Errorf("refusing to replace non-socket path %q", socket)
	}
	conn, err := net.DialTimeout("unix", socket, time.Second)
	if err == nil {
		conn.Close()
		return fmt.Errorf("gateway socket %q is still active", socket)
	}
	// Only a refused connection proves the old listener is gone; timeout/permission errors do not.
	if !errors.Is(err, syscall.ECONNREFUSED) && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("check existing gateway socket: %w", err)
	}
	if err := os.Remove(socket); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return nil
}

// Client calls the local gateway over its Unix socket.
type Client struct {
	http    *http.Client
	baseURL string
}

// NewClient connects only to the specified local socket.
func NewClient(socket string) *Client {
	dialer := &net.Dialer{Timeout: 2 * time.Second}
	return &Client{baseURL: "http://gateway", http: &http.Client{
		Timeout: 8 * time.Second,
		Transport: &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return dialer.DialContext(ctx, "unix", socket)
		}},
	}}
}

// ApplyPolicy publishes the complete desired snapshot.
func (c *Client) ApplyPolicy(ctx context.Context, snapshot Snapshot) (PolicyStatus, error) {
	return c.call(ctx, "POST", "/policy", snapshot)
}

// ReadPolicy returns the observed policy version and isolation.
func (c *Client) ReadPolicy(ctx context.Context) (PolicyStatus, error) {
	return c.call(ctx, "GET", "/policy", nil)
}

// Isolate blocks the specified devices on the expected active version.
func (c *Client) Isolate(ctx context.Context, version uint64, ips []netip.Addr) (PolicyStatus, error) {
	return c.call(ctx, "POST", "/isolate", isolationRequest{Version: version, IPs: ips})
}

func (c *Client) call(ctx context.Context, method, path string, value any) (PolicyStatus, error) {
	var data socketResponse
	err := c.Do(ctx, method, path, value, &data)
	if err != nil && data.Error != "" {
		return data.Status, fmt.Errorf("%w: %s", err, data.Error)
	}
	return data.Status, err
}

// Do calls a fixed local management route and decodes its response.
func (c *Client) Do(ctx context.Context, method, path string, value, target any) error {
	var body io.Reader
	if value != nil {
		data, err := json.Marshal(value)
		if err != nil {
			return err
		}
		body = bytes.NewReader(data)
	}
	request, err := http.NewRequestWithContext(ctx, method, c.baseURL+path, body)
	if err != nil {
		return err
	}
	request.Header.Set("Content-Type", "application/json")
	response, err := c.http.Do(request)
	if err != nil {
		return err
	}
	defer response.Body.Close()
	if err := json.NewDecoder(io.LimitReader(response.Body, maxRequestBytes)).Decode(target); err != nil {
		return fmt.Errorf("decode gateway response (HTTP %d): %w", response.StatusCode, err)
	}
	if response.StatusCode != http.StatusOK {
		return fmt.Errorf("gateway returned HTTP %d", response.StatusCode)
	}
	return nil
}

// ConfigBarrier pauses or resumes VPN forwarding during a configuration change.
func (c *Client) ConfigBarrier(ctx context.Context, enabled bool) error {
	_, err := c.call(ctx, http.MethodPost, "/config-barrier", struct{ Enabled bool }{enabled})
	return err
}

// LinkQuality fetches the latest SLA probe samples reported by the gateway prober.
func (c *Client) LinkQuality(ctx context.Context) ([]netmodel.LinkQualitySample, error) {
	var resp struct {
		Samples []netmodel.LinkQualitySample `json:"Samples"`
	}
	if err := c.Do(ctx, http.MethodGet, "/link-quality", nil, &resp); err != nil {
		return nil, err
	}
	return resp.Samples, nil
}

// MeshPublicKey fetches the gateway's local wg-mesh X25519 public key.
func (c *Client) MeshPublicKey(ctx context.Context) (string, error) {
	var resp struct {
		PublicKey string `json:"PublicKey"`
	}
	if err := c.Do(ctx, http.MethodGet, "/mesh/public-key", nil, &resp); err != nil {
		return "", err
	}
	return resp.PublicKey, nil
}
