package router

import (
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	authmodel "github.com/goairix/openvpn/internal/domain/auth/model"
	"github.com/goairix/openvpn/internal/interfaces/http/dto/response/api"
)

var allowedClientReleaseFile = regexp.MustCompile(`^(SHA256SUMS\.txt|openvpn-sync-v[0-9A-Za-z._-]+\.(tar\.gz|zip))$`)

// versionHeaderMiddleware advertises the running control-plane version on every /api/ response
// so CLI, connector, MCP, and Web clients can detect version drift without an extra round-trip.
func versionHeaderMiddleware(version string, next http.Handler) http.Handler {
	version = strings.TrimSpace(version)
	if version == "" {
		return next
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/api/") {
			w.Header().Set("X-GoAirix-Version", version)
		}
		next.ServeHTTP(w, r)
	})
}

func registerClientReleasesRoutes(mux *http.ServeMux, d Deps, clientIP func(*http.Request) string) {
	authenticate := func(r *http.Request) bool {
		ip := clientIP(r)
		if d.EdgeTunnelHandler != nil && d.EdgeTunnelHandler.AuthenticateConnectorBearer(r, ip) {
			return true
		}
		authz := strings.TrimSpace(r.Header.Get("Authorization"))
		if strings.HasPrefix(strings.ToLower(authz), "bearer ") && d.BearerAuthenticator != nil {
			raw := strings.TrimSpace(authz[len("bearer "):])
			_, _, ok, err := d.BearerAuthenticator.AuthenticateBearer(r.Context(), raw, ip)
			return err == nil && ok
		}
		if d.Authenticator != nil {
			for _, realm := range []authmodel.SessionRealm{authmodel.RealmAdmin, authmodel.RealmPersonal} {
				if c, err := r.Cookie(realm.CookieName()); err == nil && strings.TrimSpace(c.Value) != "" {
					if rec, found := d.Authenticator.LookupSession(r.Context(), realm, c.Value); found {
						if _, ok, resolveErr := d.Authenticator.ResolvePrincipal(r.Context(), rec, c.Value); resolveErr == nil && ok {
							return true
						}
					}
				}
			}
		}
		return false
	}

	mux.HandleFunc("GET /api/client-releases", func(w http.ResponseWriter, r *http.Request) {
		if !authenticate(r) {
			api.WriteJSON(w, http.StatusUnauthorized, map[string]string{"Error": "需要登录或有效的客户端令牌"})
			return
		}
		dir := strings.TrimSpace(d.ClientReleasesDir)
		resp := struct {
			ServerVersion    string   `json:"ServerVersion"`
			MirrorConfigured bool     `json:"MirrorConfigured"`
			Files            []string `json:"Files"`
		}{
			ServerVersion: d.ServerVersion,
			Files:         []string{},
		}
		if dir != "" {
			if entries, err := os.ReadDir(dir); err == nil {
				resp.MirrorConfigured = true
				for _, entry := range entries {
					if entry.IsDir() || entry.Type()&os.ModeSymlink != 0 {
						continue
					}
					name := entry.Name()
					if allowedClientReleaseFile.MatchString(name) {
						resp.Files = append(resp.Files, name)
					}
				}
				sort.Strings(resp.Files)
			}
		}
		w.Header().Set("Cache-Control", "no-store")
		api.WriteJSON(w, http.StatusOK, resp)
	})

	mux.HandleFunc("GET /api/client-releases/{file}", func(w http.ResponseWriter, r *http.Request) {
		if !authenticate(r) {
			api.WriteJSON(w, http.StatusUnauthorized, map[string]string{"Error": "需要登录或有效的客户端令牌"})
			return
		}
		dir := strings.TrimSpace(d.ClientReleasesDir)
		if dir == "" {
			api.WriteJSON(w, http.StatusNotFound, map[string]string{"Error": "控制面未启用本地客户端发布镜像目录（-client-releases-dir）"})
			return
		}
		name := r.PathValue("file")
		if !allowedClientReleaseFile.MatchString(name) || strings.ContainsAny(name, `/\`) {
			api.WriteJSON(w, http.StatusBadRequest, map[string]string{"Error": "不允许访问该发布文件名"})
			return
		}
		fullPath := filepath.Join(dir, name)
		info, err := os.Lstat(fullPath)
		if err != nil || !info.Mode().IsRegular() {
			api.WriteJSON(w, http.StatusNotFound, map[string]string{"Error": "未找到指定的客户端发布文件"})
			return
		}
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Content-Disposition", `attachment; filename="`+name+`"`)
		http.ServeFile(w, r, fullPath)
	})
}
