package admin

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"slices"
	"strings"
	"time"

	"openvpn-management/internal/directory"
	"openvpn-management/internal/domain"
	"openvpn-management/internal/policy"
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
	devices := make([]domain.Device, 0)
	for _, device := range state.Devices {
		if device.UserID == user.ID {
			devices = append(devices, device)
		}
	}
	membership := state.Memberships[user.ID]
	snapshot, err := policy.BuildSnapshot(1, policy.State{
		Users:             []policy.User{{ID: user.ID, Enabled: true, Departments: membership.Departments, Groups: membership.Groups}},
		Devices:           []domain.Device{{UserID: user.ID, Enabled: true}},
		DepartmentParents: state.DepartmentParents, Resources: state.Resources, Grants: state.Grants,
	})
	if err != nil {
		fail(w, 500, err)
		return
	}
	write(w, 200, map[string]any{"User": user, "Devices": devices, "Destinations": snapshot.Devices[0].Destinations, "VPNConfigured": state.Instance != nil})
}

func (a *app) ownsDevice(w http.ResponseWriter, r *http.Request) bool {
	user := principal(r)
	if user.Admin && !strings.HasPrefix(r.URL.Path, "/api/me/") {
		return true
	}
	state, err := a.options.DB.State(r.Context())
	if err != nil {
		fail(w, 500, err)
		return false
	}
	id := r.PathValue("id")
	if !slices.ContainsFunc(state.Devices, func(device domain.Device) bool { return device.ID == id && device.UserID == user.ID }) {
		fail(w, 404, errors.New("设备不存在"))
		return false
	}
	return true
}

func (a *app) ldapSettings(ctx context.Context) (directory.LDAP, error) {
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

func (a *app) readLDAP(w http.ResponseWriter, r *http.Request) {
	config, err := a.ldapSettings(r.Context())
	if err != nil {
		fail(w, 500, err)
		return
	}
	hasPassword := config.Password != "" || config.PasswordFile != ""
	config.Password, config.PasswordFile = "", ""
	write(w, 200, map[string]any{"Config": config, "HasPassword": hasPassword})
}

func (a *app) ldapInput(w http.ResponseWriter, r *http.Request) (directory.LDAP, bool) {
	var candidate directory.LDAP
	if !decode(w, r, &candidate) {
		return candidate, false
	}
	previous, err := a.ldapSettings(r.Context())
	if err != nil {
		fail(w, 500, err)
		return candidate, false
	}
	if candidate.ID == "" {
		candidate.ID = previous.ID
	}
	if candidate.ID == "" {
		candidate.ID = "ldap"
	}
	if previous.URL != "" && candidate.ID != previous.ID {
		fail(w, 400, errors.New("已配置的身份源 ID 不能直接修改"))
		return candidate, false
	}
	// Only deployment configuration may specify a local secret file.
	if candidate.PasswordFile != "" {
		fail(w, 400, errors.New("请填写 LDAP 绑定密码"))
		return candidate, false
	}
	if candidate.Password == "" {
		if previous.URL != "" && (candidate.URL != previous.URL || candidate.BindDN != previous.BindDN) {
			fail(w, 400, errors.New("修改服务器或绑定账号时请重新填写绑定密码"))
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
	body, err := json.Marshal(config)
	if err != nil {
		fail(w, 500, err)
		return
	}
	err = a.options.DB.Update(r.Context(), principal(r).ID, "directory.configure", func(s *domain.State) error {
		s.LDAPConfiguration = body
		return nil
	})
	if err != nil {
		fail(w, 500, err)
		return
	}
	a.readLDAP(w, r)
}
