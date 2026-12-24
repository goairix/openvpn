package admin

import (
	"errors"
	"net/http"
	"slices"
	"time"

	"github.com/goairix/openvpn/internal/domain"
	"github.com/goairix/openvpn/internal/policy"
)

func (a *app) userDetail(w http.ResponseWriter, r *http.Request) {
	state, err := a.options.DB.State(r.Context())
	if err != nil {
		fail(w, 500, err)
		return
	}
	id := r.PathValue("id")
	index := slices.IndexFunc(state.Users, func(u domain.User) bool { return u.ID == id && !u.Deleted })
	if index < 0 {
		fail(w, 404, errors.New("账号不存在"))
		return
	}
	user := state.Users[index]
	devices := a.listUserDeviceViews(r.Context(), state, id, false)
	if !principal(r).Can(domain.ModuleResources) {
		write(w, 200, map[string]any{"User": user, "Membership": state.Memberships[id], "Devices": devices})
		return
	}
	now := time.Now().UTC()
	resources, err := policy.UserResourcesAt(state, user, now)
	if err != nil {
		fail(w, 500, err)
		return
	}
	direct := make([]string, 0)
	for _, grant := range state.Grants {
		if grant.Kind == domain.UserSubject && grant.SubjectID == id && !grant.IsExpired(now) {
			direct = append(direct, grant.ResourceID)
		}
	}
	// Evaluate inheritance with direct grants removed, using the same policy calculation.
	state.Grants = slices.DeleteFunc(state.Grants, func(g domain.Grant) bool { return g.Kind == domain.UserSubject && g.SubjectID == id })
	inherited, err := policy.UserResourcesAt(state, user, now)
	if err != nil {
		fail(w, 500, err)
		return
	}
	write(w, 200, map[string]any{"User": user, "Membership": state.Memberships[id], "Devices": devices, "Resources": resources, "DirectResourceIDs": direct, "InheritedResources": inherited})
}

func (a *app) userResources(w http.ResponseWriter, r *http.Request) {
	var input struct{ ResourceIDs []string }
	if !decode(w, r, &input) {
		return
	}
	if err := a.grantService.SetUserResources(r.Context(), principal(r).ID, r.PathValue("id"), input.ResourceIDs); err != nil {
		fail(w, 400, err)
		return
	}
	if a.apply(w, r) {
		write(w, 200, struct{}{})
	}
}

func (a *app) deleteUser(w http.ResponseWriter, r *http.Request) {
	a.accountHandler.Delete(w, r, principal(r).ID, r.PathValue("id"))
}
