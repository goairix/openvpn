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
	"github.com/goairix/openvpn/internal/policy"
	"github.com/goairix/openvpn/internal/secretbox"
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
	openVPN := map[string]any{}
	if a.options.DeviceCertExpiry != nil {
		for _, d := range state.Devices {
			if d.UserID == user.ID && d.SiteID == "" && d.Protocol.Effective() == domain.ProtocolOpenVPN && d.AccountProfile && d.Enabled && !d.Revoked && !d.Pending {
				if expiry, err := a.options.DeviceCertExpiry(r.Context(), d.ID); err == nil && !expiry.IsZero() {
					openVPN["CertExpiresAt"] = expiry.UTC().Format(time.RFC3339)
					openVPN["ExpiringSoon"] = time.Until(expiry) < credential.ClientCertRenewalWindow
				}
				break
			}
		}
	}
	write(w, 200, map[string]any{"User": user, "Destinations": destinations, "Resources": resources, "VPNConfigured": state.Instance != nil, "OpenVPN": openVPN, "WireGuard": map[string]any{"Configured": state.WireGuard != nil && state.WireGuard.Enabled, "CredentialState": wireGuardCredentialState(state, user.ID), "RoutesNeedUpdate": credential.WireGuardRoutesNeedUpdate(state, user.ID)}})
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
	}
	if decryptError != "" {
		payload["DecryptError"] = decryptError
	}
	write(w, 200, payload)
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
