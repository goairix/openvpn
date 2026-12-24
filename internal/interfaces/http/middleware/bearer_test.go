package middleware_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	authapp "github.com/goairix/openvpn/internal/application/auth/service"
	authmodel "github.com/goairix/openvpn/internal/domain/auth/model"
	idmodel "github.com/goairix/openvpn/internal/domain/identity/model"
	"github.com/goairix/openvpn/internal/interfaces/http/middleware"
)

type stubBearerAuth struct {
	tokens map[string]struct {
		sess authapp.AuthenticatedSession
		kind authmodel.APITokenKind
	}
}

func (s stubBearerAuth) AuthenticateBearer(_ context.Context, rawToken, _ string) (authapp.AuthenticatedSession, authmodel.APITokenKind, bool, error) {
	entry, ok := s.tokens[rawToken]
	if !ok {
		return authapp.AuthenticatedSession{}, "", false, nil
	}
	return entry.sess, entry.kind, true, nil
}

func TestGuardWithBearerScopingAndNoCSRF(t *testing.T) {
	auth := stubBearerAuth{
		tokens: map[string]struct {
			sess authapp.AuthenticatedSession
			kind authmodel.APITokenKind
		}{
			"gax_sa_resources": {
				sess: authapp.AuthenticatedSession{
					User:  idmodel.User{ID: "sa:tok-1", Username: "sa:ci", Admin: true, SuperAdmin: false, Modules: []idmodel.Module{idmodel.ModuleResources}, Enabled: true},
					Realm: authmodel.RealmAdmin,
				},
				kind: authmodel.TokenKindServiceAccount,
			},
			"gax_me_alice": {
				sess: authapp.AuthenticatedSession{
					User:  idmodel.User{ID: "u-alice", Username: "alice", Enabled: true},
					Realm: authmodel.RealmPersonal,
				},
				kind: authmodel.TokenKindPersonalSync,
			},
		},
	}
	okHandler := func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) }

	cases := []struct {
		name    string
		pattern string
		method  string
		token   string
		want    int
	}{
		{"sa allowed resources POST without CSRF", "POST /api/policy/simulate", "POST", "gax_sa_resources", http.StatusOK},
		{"sa allowed openapi", "GET /api/openapi.json", "GET", "gax_sa_resources", http.StatusOK},
		{"sa denied SuperAdmin tokens", "GET /api/tokens", "GET", "gax_sa_resources", http.StatusForbidden},
		{"sa denied ungranted module", "GET /api/audit", "GET", "gax_sa_resources", http.StatusForbidden},
		{"personal sync allowed me", "GET /api/me", "GET", "gax_me_alice", http.StatusOK},
		{"personal sync allowed wg profile", "POST /api/me/wireguard/profile", "POST", "gax_me_alice", http.StatusOK},
		{"personal sync denied password change", "PUT /api/me/password", "PUT", "gax_me_alice", http.StatusForbidden},
		{"personal sync denied manage tokens", "POST /api/me/tokens", "POST", "gax_me_alice", http.StatusForbidden},
		{"personal sync denied admin state", "GET /api/state", "GET", "gax_me_alice", http.StatusForbidden},
		{"invalid bearer rejected", "GET /api/me", "GET", "gax_sa_bogus", http.StatusUnauthorized},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			h := middleware.GuardWithBearer(nil, auth, nil, nil, tc.pattern, okHandler)
			req := httptest.NewRequest(tc.method, "/api/test", nil)
			req.Header.Set("Authorization", "Bearer "+tc.token)
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, req)
			if rec.Code != tc.want {
				t.Fatalf("got HTTP %d, want %d: %s", rec.Code, tc.want, rec.Body.String())
			}
		})
	}
}
