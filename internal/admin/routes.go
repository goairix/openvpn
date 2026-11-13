// Package admin serves the authenticated administration API and React assets.
package admin

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"sync"
	"time"

	"openvpn-management/internal/credential"
	"openvpn-management/internal/directory"
	"openvpn-management/internal/domain"
	"openvpn-management/internal/gateway"
	"openvpn-management/internal/instance"
	"openvpn-management/internal/policy"
	"openvpn-management/internal/publish"
)

// ManagementStore is the application contract used by the administrator API.
type ManagementStore interface {
	State(context.Context) (domain.State, error)
	Latest(context.Context) (gateway.Snapshot, error)
	Audit(context.Context) ([]domain.Event, error)
	Record(context.Context, string, string) error
	Update(context.Context, string, string, func(*domain.State) error) error
	CreateLocalUser(context.Context, string, string) (domain.User, error)
}

// Options provides administration dependencies and deployment settings.
type Options struct {
	DB            ManagementStore
	Publisher     *publish.Publisher
	Devices       *credential.Service
	Directory     directory.Source
	PublishConfig func(context.Context, instance.Config) error
	ReadConfig    func(context.Context) (*instance.Config, error)
	Password      string
	StaticDir     string
	SecureCookie  bool
}

type session struct {
	csrf    string
	expires time.Time
}

type app struct {
	options   Options
	mux       *http.ServeMux
	mu        sync.Mutex
	mutation  sync.Mutex
	sessions  map[string]session
	last      publish.Result
	nextLogin time.Time
}

// New constructs the protected API and static asset handler.
func New(options Options) *app {
	a := &app{options: options, mux: http.NewServeMux(), sessions: make(map[string]session)}
	a.mux.HandleFunc("POST /api/session", a.login)
	a.route("GET /api/session", func(w http.ResponseWriter, r *http.Request) {
		_, value := a.session(r)
		write(w, 200, map[string]string{"CSRF": value.csrf})
	})
	a.route("DELETE /api/session", func(w http.ResponseWriter, r *http.Request) {
		token, _ := a.session(r)
		a.mu.Lock()
		delete(a.sessions, token)
		a.mu.Unlock()
		http.SetCookie(w, &http.Cookie{Name: "openvpn_admin", Value: "", Path: "/", MaxAge: -1, HttpOnly: true, Secure: options.SecureCookie, SameSite: http.SameSiteStrictMode})
		write(w, 200, struct{}{})
	})
	a.route("GET /api/state", a.state)
	a.route("POST /api/users", a.createUser)
	a.route("PATCH /api/users/{id}", a.updateUser)
	a.route("POST /api/resources", a.createResource)
	a.route("DELETE /api/resources/{id}", a.removeResource)
	a.route("POST /api/grants", a.grant)
	a.route("DELETE /api/grants", a.revokeGrant)
	a.route("POST /api/devices", a.issue)
	a.route("POST /api/devices/{id}/download", a.download)
	a.route("DELETE /api/devices/{id}", a.revokeDevice)
	a.route("POST /api/directory/sync", a.sync)
	a.route("PUT /api/config", a.config)
	a.route("POST /api/publish", func(w http.ResponseWriter, r *http.Request) { a.publish(w, r) })
	a.mux.HandleFunc("GET /", a.assets)
	return a
}

func (a *app) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	a.mux.ServeHTTP(w, r)
}

func (a *app) route(pattern string, handler http.HandlerFunc) {
	a.mux.HandleFunc(pattern, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		_, value := a.session(r)
		if value.csrf == "" {
			fail(w, 401, errors.New("需要登录"))
			return
		}
		if r.Method != http.MethodGet && subtle.ConstantTimeCompare([]byte(value.csrf), []byte(r.Header.Get("X-CSRF-Token"))) != 1 {
			fail(w, 403, errors.New("请求校验失败"))
			return
		}
		if r.Method != http.MethodGet && r.URL.Path != "/api/session" {
			a.mutation.Lock()
			defer a.mutation.Unlock()
		}
		handler(w, r)
	})
}

func (a *app) session(r *http.Request) (string, session) {
	cookie, err := r.Cookie("openvpn_admin")
	if err != nil {
		return "", session{}
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	value := a.sessions[cookie.Value]
	if time.Now().After(value.expires) {
		delete(a.sessions, cookie.Value)
		return "", session{}
	}
	return cookie.Value, value
}

func (a *app) login(w http.ResponseWriter, r *http.Request) {
	if origin := r.Header.Get("Origin"); origin != "" && origin != "https://"+r.Host && origin != "http://"+r.Host {
		fail(w, 403, errors.New("请求来源不匹配"))
		return
	}
	var input struct{ Password string }
	if !decode(w, r, &input) {
		return
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	now := time.Now()
	if now.Before(a.nextLogin) {
		fail(w, 429, errors.New("请稍后重试"))
		return
	}
	expected, actual := sha256.Sum256([]byte(a.options.Password)), sha256.Sum256([]byte(input.Password))
	if a.options.Password == "" || subtle.ConstantTimeCompare(expected[:], actual[:]) != 1 {
		a.nextLogin = now.Add(time.Second)
		fail(w, 401, errors.New("管理员口令错误"))
		return
	}
	for key, value := range a.sessions {
		if now.After(value.expires) {
			delete(a.sessions, key)
		}
	}
	if len(a.sessions) >= 128 {
		fail(w, 503, errors.New("会话数达到上限"))
		return
	}
	token, err := identifier()
	if err != nil {
		fail(w, 500, err)
		return
	}
	csrf, err := identifier()
	if err != nil {
		fail(w, 500, err)
		return
	}
	a.sessions[token] = session{csrf: csrf, expires: now.Add(8 * time.Hour)}
	http.SetCookie(w, &http.Cookie{Name: "openvpn_admin", Value: token, Path: "/", MaxAge: 28800, HttpOnly: true, Secure: a.options.SecureCookie, SameSite: http.SameSiteStrictMode})
	w.Header().Set("Cache-Control", "no-store")
	write(w, 200, map[string]string{"CSRF": csrf})
}

func (a *app) assets(w http.ResponseWriter, r *http.Request) {
	if strings.HasPrefix(r.URL.Path, "/api/") || a.options.StaticDir == "" {
		http.NotFound(w, r)
		return
	}
	if r.URL.Path == "/" || !strings.Contains(filepath.Base(r.URL.Path), ".") {
		http.ServeFile(w, r, filepath.Join(a.options.StaticDir, "index.html"))
		return
	}
	http.FileServer(http.Dir(a.options.StaticDir)).ServeHTTP(w, r)
}

func (a *app) state(w http.ResponseWriter, r *http.Request) {
	state, err := a.options.DB.State(r.Context())
	if err != nil {
		fail(w, 500, err)
		return
	}
	events, err := a.options.DB.Audit(r.Context())
	if err != nil {
		fail(w, 500, err)
		return
	}
	desired, err := a.options.DB.Latest(r.Context())
	if err != nil {
		fail(w, 500, err)
		return
	}
	a.mu.Lock()
	last := a.last
	a.mu.Unlock()
	active, activeErr := a.options.Publisher.Status(r.Context())
	if activeErr == nil {
		last.Active = active
		digest, _ := gateway.SnapshotDigest(desired)
		if desired.Version == active.Version && digest == active.Digest && !active.Blocked && len(active.Isolated) == 0 {
			last.State = "applied"
			last.Err = nil
		} else if last.State == "" || last.DesiredVersion != desired.Version || last.State == "applied" {
			last.State = "pending"
			last.Err = nil
		}
	} else {
		last.Active = publish.Result{}.Active
		last.State = "unavailable"
		last.Err = activeErr
	}
	last.DesiredVersion = desired.Version
	message := ""
	if last.Err != nil {
		message = last.Err.Error()
	}
	write(w, 200, map[string]any{"Data": state, "Audit": events, "Policy": map[string]any{
		"State": last.State, "Active": last.Active, "DesiredVersion": last.DesiredVersion, "Error": message,
	}, "DirectoryConfigured": a.options.Directory != nil})
}

func (a *app) createUser(w http.ResponseWriter, r *http.Request) {
	var input struct{ Username, DisplayName string }
	if !decode(w, r, &input) {
		return
	}
	user, err := a.options.DB.CreateLocalUser(r.Context(), input.Username, input.DisplayName)
	if err != nil {
		fail(w, 400, err)
		return
	}
	write(w, 201, user)
}

func (a *app) updateUser(w http.ResponseWriter, r *http.Request) {
	var input struct{ Enabled, Eligible bool }
	if !decode(w, r, &input) {
		return
	}
	id := r.PathValue("id")
	var disabled []string
	if err := a.options.DB.Update(r.Context(), "admin", "user.update "+id, func(state *domain.State) error {
		for i := range state.Users {
			user := &state.Users[i]
			if user.ID != id {
				continue
			}
			if input.Enabled && user.SourceDisabled {
				return errors.New("目录账号已停用")
			}
			user.Enabled, user.Eligible = input.Enabled, input.Enabled && input.Eligible
			if !user.Enabled {
				for j := range state.Devices {
					device := &state.Devices[j]
					if device.UserID == id && !device.Revoked {
						device.Enabled, device.Pending = false, false
						disabled = append(disabled, device.ID)
					}
				}
			}
			return nil
		}
		return errors.New("账号不存在")
	}); err != nil {
		fail(w, 400, err)
		return
	}
	if !a.apply(w, r) {
		return
	}
	for _, device := range disabled {
		if err := a.options.Devices.Revoke(r.Context(), device, "admin"); err != nil {
			fail(w, 502, err)
			return
		}
	}
	write(w, 200, struct{}{})
}

func (a *app) createResource(w http.ResponseWriter, r *http.Request) {
	var input struct{ Name, Address string }
	if !decode(w, r, &input) {
		return
	}
	input.Name = strings.TrimSpace(input.Name)
	prefix, err := policy.NormalizeResource(input.Address)
	if err != nil || input.Name == "" || len(input.Name) > 120 {
		fail(w, 400, errors.New("请输入资源名称和有效 IPv4 地址或网段"))
		return
	}
	id, err := identifier()
	if err != nil {
		fail(w, 500, err)
		return
	}
	a.change(w, r, "resource.create "+id, func(state *domain.State) error {
		if state.Resources == nil {
			state.Resources = make(map[string]netip.Prefix)
			state.ResourceNames = make(map[string]string)
		}
		if state.ResourceNames == nil {
			state.ResourceNames = make(map[string]string)
		}
		state.Resources[id], state.ResourceNames[id] = prefix, input.Name
		return nil
	})
}

func (a *app) removeResource(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	a.change(w, r, "resource.remove "+id, func(state *domain.State) error {
		delete(state.Resources, id)
		delete(state.ResourceNames, id)
		state.Grants = slices.DeleteFunc(state.Grants, func(grant policy.Grant) bool { return grant.ResourceID == id })
		return nil
	})
}

func (a *app) grant(w http.ResponseWriter, r *http.Request) {
	var input policy.Grant
	if !decode(w, r, &input) {
		return
	}
	a.change(w, r, "grant.add "+input.ResourceID, func(state *domain.State) error {
		if _, ok := state.Resources[input.ResourceID]; !ok {
			return errors.New("资源不存在")
		}
		known := false
		switch input.Kind {
		case policy.UserSubject:
			known = slices.ContainsFunc(state.Users, func(user domain.User) bool { return user.ID == input.SubjectID })
		case policy.DepartmentSubject:
			_, known = state.DepartmentParents[input.SubjectID]
		case policy.GroupSubject:
			_, known = state.Groups[input.SubjectID]
		}
		if !known {
			return errors.New("授权对象不存在")
		}
		if !slices.Contains(state.Grants, input) {
			state.Grants = append(state.Grants, input)
		}
		return nil
	})
}

func (a *app) revokeGrant(w http.ResponseWriter, r *http.Request) {
	var input policy.Grant
	if !decode(w, r, &input) {
		return
	}
	a.change(w, r, "grant.remove "+input.ResourceID, func(state *domain.State) error {
		state.Grants = slices.DeleteFunc(state.Grants, func(grant policy.Grant) bool { return grant == input })
		return nil
	})
}

func (a *app) issue(w http.ResponseWriter, r *http.Request) {
	var input struct{ UserID, Name string }
	if !decode(w, r, &input) {
		return
	}
	state, err := a.options.DB.State(r.Context())
	if err != nil {
		fail(w, 500, err)
		return
	}
	if state.Instance == nil {
		fail(w, 409, errors.New("请先发布 OpenVPN 配置"))
		return
	}
	a.options.Devices.Network = state.Instance.TunnelNetwork
	delivery, err := a.options.Devices.Issue(r.Context(), input.UserID, input.Name, "admin")
	if err != nil {
		fail(w, 409, err)
		return
	}
	a.sendProfile(w, r, delivery)
}

func (a *app) sendProfile(w http.ResponseWriter, r *http.Request, delivery credential.Delivery) {
	if err := a.options.DB.Record(r.Context(), "admin", "device.download "+delivery.DeviceID); err != nil {
		fail(w, 500, err)
		return
	}
	w.Header().Set("Content-Type", "application/x-openvpn-profile")
	w.Header().Set("Content-Disposition", fmt.Sprintf("attachment; filename=%q", delivery.DeviceID+".ovpn"))
	_, _ = io.WriteString(w, delivery.Profile)
}

func (a *app) revokeDevice(w http.ResponseWriter, r *http.Request) {
	if err := a.options.Devices.Revoke(r.Context(), r.PathValue("id"), "admin"); err != nil {
		fail(w, 502, err)
		return
	}
	write(w, 200, struct{}{})
}

func (a *app) sync(w http.ResponseWriter, r *http.Request) {
	if a.options.Directory == nil {
		fail(w, 409, errors.New("未配置企业目录"))
		return
	}
	if err := directory.Sync(r.Context(), a.options.DB, a.options.Directory, "admin"); err != nil {
		fail(w, 502, err)
		return
	}
	if !a.apply(w, r) {
		return
	}
	state, err := a.options.DB.State(r.Context())
	if err != nil {
		fail(w, 500, err)
		return
	}
	for _, device := range state.Devices {
		if !device.Enabled && !device.Revoked && !device.Pending {
			if err := a.options.Devices.Revoke(r.Context(), device.ID, "admin"); err != nil {
				fail(w, 502, err)
				return
			}
		}
	}
	write(w, 200, struct{}{})
}

func (a *app) config(w http.ResponseWriter, r *http.Request) {
	var config instance.Config
	if !decode(w, r, &config) {
		return
	}
	if err := a.options.PublishConfig(r.Context(), config); err != nil {
		fail(w, 409, err)
		return
	}
	a.change(w, r, "openvpn.configure", func(state *domain.State) error { state.Instance = &config; return nil })
}

func (a *app) change(w http.ResponseWriter, r *http.Request, action string, change func(*domain.State) error) {
	if err := a.options.DB.Update(r.Context(), "admin", action, change); err != nil {
		fail(w, 400, err)
		return
	}
	a.publish(w, r)
}

func (a *app) publish(w http.ResponseWriter, r *http.Request) {
	if a.apply(w, r) {
		write(w, 200, struct{}{})
	}
}

func (a *app) apply(w http.ResponseWriter, r *http.Request) bool {
	result := a.options.Publisher.PublishLatest(r.Context())
	a.mu.Lock()
	a.last = result
	a.mu.Unlock()
	if result.State != "applied" {
		fail(w, 502, fmt.Errorf("策略版本 %d %s: %v", result.DesiredVersion, result.State, result.Err))
		return false
	}
	return true
}

func decode(w http.ResponseWriter, r *http.Request, input any) bool {
	decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(input); err != nil || decoder.Decode(new(any)) != io.EOF {
		fail(w, 400, errors.New("无效的请求数据"))
		return false
	}
	return true
}

func identifier() (string, error) {
	var value [32]byte
	if _, err := rand.Read(value[:]); err != nil {
		return "", err
	}
	return hex.EncodeToString(value[:]), nil
}

func write(w http.ResponseWriter, status int, value any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(value)
}

func fail(w http.ResponseWriter, status int, err error) {
	write(w, status, map[string]string{"Error": err.Error()})
}

// ValidateListener requires TLS for network-facing deployments.
func ValidateListener(address, cert, key string) error {
	if cert != "" && key != "" {
		return nil
	}
	if cert != "" || key != "" {
		return fmt.Errorf("both TLS certificate and key are required")
	}
	host, _, err := net.SplitHostPort(address)
	if err != nil {
		return err
	}
	if ip := net.ParseIP(host); ip == nil || !ip.IsLoopback() {
		return fmt.Errorf("TLS is required on a non-loopback listener")
	}
	return nil
}

// LoadPassword reads the initial administrator secret from the supplied file.
func LoadPassword(path string) (string, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	password := strings.TrimSpace(string(data))
	if len(password) < 12 {
		return "", fmt.Errorf("administrator password must contain at least 12 characters")
	}
	return password, nil
}

// Reconcile restores pending policy and completes interrupted certificate revocations.
func (a *app) Reconcile(ctx context.Context) error {
	a.mutation.Lock()
	defer a.mutation.Unlock()
	result := a.options.Publisher.PublishLatest(ctx)
	a.mu.Lock()
	a.last = result
	a.mu.Unlock()
	if result.State != "applied" {
		return result.Err
	}
	state, err := a.options.DB.State(ctx)
	if err != nil {
		return err
	}
	var failures []error
	if a.options.ReadConfig != nil {
		actual, err := a.options.ReadConfig(ctx)
		if err != nil {
			failures = append(failures, fmt.Errorf("read applied OpenVPN config: %w", err))
		} else if !reflect.DeepEqual(state.Instance, actual) {
			err := a.options.DB.Update(ctx, "system", "openvpn.reconcile", func(state *domain.State) error {
				state.Instance = actual
				return nil
			})
			if err != nil {
				failures = append(failures, err)
			}
		}
	}
	for _, device := range state.Devices {
		if !device.Enabled && !device.Revoked && (!device.Pending || !time.Now().Before(device.DeliveryUntil)) {
			if err := a.options.Devices.Revoke(ctx, device.ID, "system"); err != nil {
				failures = append(failures, fmt.Errorf("revoke %s: %w", device.ID, err))
			}
		}
	}
	return errors.Join(failures...)
}

func (a *app) download(w http.ResponseWriter, r *http.Request) {
	delivery, err := a.options.Devices.Download(r.Context(), r.PathValue("id"))
	if err != nil {
		fail(w, http.StatusConflict, err)
		return
	}
	a.sendProfile(w, r, delivery)
}
