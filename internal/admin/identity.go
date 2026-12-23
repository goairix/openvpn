package admin

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"time"

	"github.com/goairix/openvpn/internal/credential"
	"github.com/goairix/openvpn/internal/directory"
	"github.com/goairix/openvpn/internal/domain"
	"github.com/goairix/openvpn/internal/notify"
	"github.com/goairix/openvpn/internal/policy"
	"github.com/goairix/openvpn/internal/secretbox"
)

// DirectorySyncStatus reports the latest manual or scheduled LDAP sync execution.
type DirectorySyncStatus struct {
	Running        bool   `json:"Running"`
	Trigger        string `json:"Trigger,omitempty"`
	LastRunAt      string `json:"LastRunAt,omitempty"`
	LastSuccessAt  string `json:"LastSuccessAt,omitempty"`
	LastError      string `json:"LastError,omitempty"`
	UsersCount     int    `json:"UsersCount"`
	DisabledCount  int    `json:"DisabledCount"`
	RevokedDevices int    `json:"RevokedDevices"`
}

var (
	errSyncInProgress   = errors.New("目录同步正在进行中，请稍候")
	errLDAPUnconfigured = errors.New("未配置企业目录")
)

type principalKey struct{}

func principal(r *http.Request) domain.User {
	user, _ := r.Context().Value(principalKey{}).(domain.User)
	return user
}

func (a *app) myVPN(w http.ResponseWriter, r *http.Request) {
	state, err := a.options.DB.State(r.Context())
	if err != nil {
		fail(w, 500, err)
		return
	}
	user := principal(r)
	destinations, err := policy.UserDestinations(state, user)
	if err != nil {
		fail(w, 500, err)
		return
	}
	resources, err := policy.UserResources(state, user)
	if err != nil {
		fail(w, 500, err)
		return
	}
	devices := a.listUserDeviceViews(r.Context(), state, user.ID, true)
	openVPN := map[string]any{}
	for _, d := range devices {
		if d.Protocol == domain.ProtocolOpenVPN && d.CertExpiresAt != "" {
			openVPN["CertExpiresAt"] = d.CertExpiresAt
			openVPN["ExpiringSoon"] = d.ExpiringSoon
			break
		}
	}
	splitDNSConfigured := state.WireGuard != nil && len(state.WireGuard.SplitDNS) > 0 && len(state.WireGuard.SplitDNSDomains) > 0
	canIncludeDNS := false
	var splitDNSDomains []string
	if splitDNSConfigured {
		canIncludeDNS = policy.UserCanAccessDNS(state, user, state.WireGuard.SplitDNS, time.Now().UTC())
		splitDNSDomains = state.WireGuard.SplitDNSDomains
	}
	write(w, 200, map[string]any{
		"User":                  user,
		"Destinations":          destinations,
		"Resources":             resources,
		"VPNConfigured":         state.Instance != nil,
		"MaxDevicesPerProtocol": state.EffectiveMaxDevicesPerProtocol(),
		"Devices":               devices,
		"OpenVPN":               openVPN,
		"WireGuard": map[string]any{
			"Configured":         state.WireGuard != nil && state.WireGuard.Enabled,
			"CredentialState":    wireGuardCredentialState(state, user.ID),
			"RoutesNeedUpdate":   credential.WireGuardRoutesNeedUpdate(state, user.ID),
			"SplitDNSConfigured": splitDNSConfigured,
			"SplitDNSDomains":    splitDNSDomains,
			"CanIncludeDNS":      canIncludeDNS,
		},
	})
}

func (a *app) ldapSettingsRaw(ctx context.Context) (directory.LDAP, error) {
	state, err := a.options.DB.State(ctx)
	if err != nil {
		return directory.LDAP{}, err
	}
	config := a.options.Directory
	if len(state.LDAPConfiguration) > 0 {
		config = directory.LDAP{}
		err = json.Unmarshal(state.LDAPConfiguration, &config)
	}
	return config, err
}

func (a *app) ldapSettings(ctx context.Context) (directory.LDAP, error) {
	config, err := a.ldapSettingsRaw(ctx)
	if err != nil {
		return directory.LDAP{}, err
	}
	if secretbox.IsEncrypted(config.Password) {
		if a.options.SecretBox == nil {
			return directory.LDAP{}, errors.New("缺少主密钥文件（-encryption-key-file），无法解密已加密的 LDAP 绑定密码")
		}
		plain, decErr := a.options.SecretBox.Decrypt(config.Password)
		if decErr != nil {
			return directory.LDAP{}, fmt.Errorf("解密 LDAP 绑定密码失败: %w", decErr)
		}
		config.Password = plain
	}
	return config, nil
}

func (a *app) readLDAP(w http.ResponseWriter, r *http.Request) {
	rawConfig, err := a.ldapSettingsRaw(r.Context())
	if err != nil {
		fail(w, 500, err)
		return
	}
	encrypted := secretbox.IsEncrypted(rawConfig.Password)
	var decryptError string
	config, decErr := a.ldapSettings(r.Context())
	if decErr != nil {
		// Allow operators to inspect non-secret fields and overwrite the password to recover from key loss.
		config = rawConfig
		decryptError = decErr.Error()
	}
	hasPassword := rawConfig.Password != "" || rawConfig.PasswordFile != ""
	config.Password, config.PasswordFile = "", ""
	payload := map[string]any{
		"Config":               config,
		"HasPassword":          hasPassword,
		"EncryptionConfigured": a.options.SecretBox != nil,
		"PasswordEncrypted":    encrypted,
		"SyncStatus":           a.currentDirectorySyncStatus(),
	}
	if decryptError != "" {
		payload["DecryptError"] = decryptError
	}
	write(w, 200, payload)
}

func (a *app) currentDirectorySyncStatus() DirectorySyncStatus {
	a.syncMu.Lock()
	defer a.syncMu.Unlock()
	return a.syncStatus
}

// runDirectorySync fetches LDAP data outside app.mutation.Lock(), then commits the snapshot,
// invalidates disabled users' web sessions, publishes policy, and revokes disabled credentials.
func (a *app) runDirectorySync(ctx context.Context, actor, trigger string) error {
	a.syncMu.Lock()
	if a.syncStatus.Running {
		a.syncMu.Unlock()
		return errSyncInProgress
	}
	a.syncStatus.Running = true
	a.syncStatus.Trigger = trigger
	a.syncStatus.LastRunAt = time.Now().UTC().Format(time.RFC3339)
	a.syncMu.Unlock()

	var (
		usersCount     int
		disabledCount  int
		revokedDevices int
		syncErr        error
	)
	defer func() {
		a.syncMu.Lock()
		a.syncStatus.Running = false
		a.syncStatus.UsersCount = usersCount
		a.syncStatus.DisabledCount = disabledCount
		a.syncStatus.RevokedDevices = revokedDevices
		if syncErr != nil {
			a.syncStatus.LastError = syncErr.Error()
		} else {
			a.syncStatus.LastError = ""
			a.syncStatus.LastSuccessAt = time.Now().UTC().Format(time.RFC3339)
		}
		a.syncMu.Unlock()
		if syncErr != nil && !errors.Is(syncErr, errLDAPUnconfigured) {
			alertCtx, alertCancel := context.WithTimeout(context.WithoutCancel(ctx), 3*time.Second)
			a.emitAlert(alertCtx, notify.Message{
				Event:       domain.AlertLDAPSyncFailed,
				Title:       "LDAP 目录同步失败",
				Body:        fmt.Sprintf("触发方式：%s；错误：%v", trigger, syncErr),
				Fingerprint: "ldap-sync",
			})
			alertCancel()
		}
	}()

	config, err := a.ldapSettings(ctx)
	if err != nil {
		syncErr = err
		return err
	}
	if config.URL == "" {
		syncErr = errLDAPUnconfigured
		return syncErr
	}

	// Perform network LDAP fetch outside app.mutation.Lock() so write APIs & Reconcile never freeze.
	fetchCtx, cancel := context.WithTimeout(ctx, 20*time.Second)
	snapshot, err := config.Fetch(fetchCtx)
	cancel()
	if err != nil {
		syncErr = err
		return err
	}
	usersCount = len(snapshot.Users)

	a.mutation.Lock()
	defer a.mutation.Unlock()

	if err := directory.ApplySnapshot(ctx, a.options.DB, snapshot, actor); err != nil {
		syncErr = err
		return err
	}
	state, err := a.options.DB.State(ctx)
	if err != nil {
		syncErr = err
		return err
	}
	sourceUsers := make(map[string]bool)
	for _, u := range state.Users {
		if u.Source == snapshot.Source {
			sourceUsers[u.ID] = true
			if !u.Deleted && (!u.Enabled || u.SourceDisabled) {
				disabledCount++
				a.deleteUserSessions(ctx, u.ID)
				a.deleteUserMFAChallenges(ctx, u.ID)
			}
		}
	}
	if a.options.Publisher != nil {
		result := a.PublishGateway(ctx)
		if result.State != "applied" {
			syncErr = fmt.Errorf("策略版本 %d %s: %v", result.DesiredVersion, result.State, result.Err)
			return syncErr
		}
	}
	if a.options.Devices != nil {
		var revokeErrs []error
		for _, device := range state.Devices {
			if device.SiteID != "" || !sourceUsers[device.UserID] {
				continue
			}
			if !device.Enabled && !device.Revoked && !device.Pending {
				if err := a.options.Devices.Revoke(ctx, device.ID, actor); err != nil {
					revokeErrs = append(revokeErrs, err)
					continue
				}
				revokedDevices++
			}
		}
		if err := errors.Join(revokeErrs...); err != nil {
			syncErr = err
			return err
		}
	}
	return nil
}

// RunScheduledDirectorySync periodically executes LDAP sync whenever SyncIntervalMinutes > 0.
// Changes to the configured interval take effect dynamically without restarting openvpn-admin.
func (a *app) RunScheduledDirectorySync(ctx context.Context) {
	ticker := time.NewTicker(30 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			cfg, err := a.ldapSettingsRaw(ctx)
			if err != nil || cfg.URL == "" || cfg.SyncIntervalMinutes < 5 {
				continue
			}
			status := a.currentDirectorySyncStatus()
			if status.Running {
				continue
			}
			if status.LastRunAt != "" {
				if lastRun, parseErr := time.Parse(time.RFC3339, status.LastRunAt); parseErr == nil {
					if time.Since(lastRun) < time.Duration(cfg.SyncIntervalMinutes)*time.Minute {
						continue
					}
				}
			}
			syncCtx, cancel := context.WithTimeout(ctx, 45*time.Second)
			_ = a.runDirectorySync(syncCtx, "system", "scheduled")
			cancel()
		}
	}
}

func (a *app) ldapInput(w http.ResponseWriter, r *http.Request) (directory.LDAP, bool) {
	var candidate directory.LDAP
	if !decode(w, r, &candidate) {
		return candidate, false
	}
	previousRaw, err := a.ldapSettingsRaw(r.Context())
	if err != nil {
		fail(w, 500, err)
		return candidate, false
	}
	if candidate.ID == "" {
		candidate.ID = previousRaw.ID
	}
	if candidate.ID == "" {
		candidate.ID = "ldap"
	}
	if previousRaw.URL != "" && candidate.ID != previousRaw.ID {
		fail(w, 400, errors.New("已配置的身份源 ID 不能直接修改"))
		return candidate, false
	}
	// Only deployment configuration may specify a local secret file.
	if candidate.PasswordFile != "" {
		fail(w, 400, errors.New("请填写 LDAP 绑定密码"))
		return candidate, false
	}
	if a.options.SecretBox == nil && secretbox.IsEncrypted(candidate.Password) {
		fail(w, 400, errors.New("未配置静态加密主密钥时，绑定密码不能以保留前缀 enc:v1: 开头"))
		return candidate, false
	}
	if candidate.Password == "" {
		if previousRaw.URL != "" && (candidate.URL != previousRaw.URL || candidate.StartTLS != previousRaw.StartTLS || candidate.BindDN != previousRaw.BindDN) {
			fail(w, 400, errors.New("修改连接方式、服务器或绑定账号时请重新填写绑定密码"))
			return candidate, false
		}
		previous, decErr := a.ldapSettings(r.Context())
		if decErr != nil {
			fail(w, 400, errors.New("无法解密已有 LDAP 绑定密码，请重新填写绑定密码或恢复主密钥文件"))
			return candidate, false
		}
		candidate.Password, candidate.PasswordFile = previous.Password, previous.PasswordFile
	}
	if err := candidate.Validate(); err != nil {
		fail(w, 400, err)
		return candidate, false
	}
	if candidate.Password == "" && candidate.PasswordFile == "" {
		fail(w, 400, errors.New("请输入 LDAP 绑定密码"))
		return candidate, false
	}
	return candidate, true
}

func (a *app) testLDAP(w http.ResponseWriter, r *http.Request) {
	config, ok := a.ldapInput(w, r)
	if !ok {
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 20*time.Second)
	defer cancel()
	snapshot, err := config.Fetch(ctx)
	if err != nil {
		fail(w, 502, err)
		return
	}
	write(w, 200, map[string]int{"Users": len(snapshot.Users), "Departments": len(snapshot.Departments), "Groups": len(snapshot.Groups)})
}

func (a *app) saveLDAP(w http.ResponseWriter, r *http.Request) {
	config, ok := a.ldapInput(w, r)
	if !ok {
		return
	}
	stored := config
	if a.options.SecretBox != nil && stored.Password != "" {
		encrypted, err := a.options.SecretBox.Encrypt(stored.Password)
		if err != nil {
			fail(w, 500, err)
			return
		}
		stored.Password = encrypted
	}
	body, err := json.Marshal(stored)
	if err != nil {
		fail(w, 500, err)
		return
	}
	err = a.options.DB.Update(r.Context(), principal(r).ID, "directory.configure", func(s *domain.State) error {
		// Changing the login authority could let a delegated operator impersonate LDAP administrators.
		if !s.User(principal(r).ID).IsSuperAdmin() {
			for _, user := range s.Users {
				if user.Source == config.ID && user.Admin && !user.Deleted {
					return fmt.Errorf("%w：身份源包含管理员账号，请由超级管理员修改配置", domain.ErrForbidden)
				}
			}
		}
		s.LDAPConfiguration = body
		return nil
	})
	if err != nil {
		fail(w, 500, err)
		return
	}
	a.readLDAP(w, r)
}
