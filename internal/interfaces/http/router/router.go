// Package router registers all HTTP API routes, security middleware, and SPA static assets.
package router

import (
	"context"
	"net/http"
	"net/netip"
	"strings"
	"sync"

	idmodel "github.com/goairix/openvpn/internal/domain/identity/model"
	sharederr "github.com/goairix/openvpn/internal/domain/shared/errors"
	"github.com/goairix/openvpn/internal/domain/shared/valueobject"
	"github.com/goairix/openvpn/internal/interfaces/http/dto/response/api"
	accesshandler "github.com/goairix/openvpn/internal/interfaces/http/handler/access"
	authhandler "github.com/goairix/openvpn/internal/interfaces/http/handler/auth"
	credhandler "github.com/goairix/openvpn/internal/interfaces/http/handler/credential"
	gwhandler "github.com/goairix/openvpn/internal/interfaces/http/handler/gateway"
	idhandler "github.com/goairix/openvpn/internal/interfaces/http/handler/identity"
	nethandler "github.com/goairix/openvpn/internal/interfaces/http/handler/network"
	obshandler "github.com/goairix/openvpn/internal/interfaces/http/handler/observability"
	statehandler "github.com/goairix/openvpn/internal/interfaces/http/handler/state"
	"github.com/goairix/openvpn/internal/interfaces/http/middleware"
)

// Deps bundles every module handler and middleware dependency required to build the HTTP router.
type Deps struct {
	Authenticator         middleware.SessionAuthenticator
	BearerAuthenticator   middleware.BearerAuthenticator
	MutationMu            *sync.Mutex
	TrustedProxies        []netip.Prefix
	StaticDir             string
	ServerVersion         string
	ClientReleasesDir     string
	SessionHandler        *authhandler.SessionHandler
	APITokenHandler       *authhandler.APITokenHandler
	WebAuthnHandler       *authhandler.WebAuthnHandler
	MFAHandler            *authhandler.MFAHandler
	StepUpHandler         *authhandler.StepUpHandler
	OIDCHandler           *authhandler.OIDCHandler
	AccountHandler        *idhandler.AccountHandler
	DirectoryHandler      *idhandler.DirectoryHandler
	CloudDirectoryHandler *idhandler.CloudDirectoryHandler
	SCIMHandler           *idhandler.SCIMHandler
	ResourceHandler       *accesshandler.ResourceHandler
	FQDNHandler           *accesshandler.FQDNHandler
	GovernanceHandler     *accesshandler.GovernanceHandler
	GeoIPHandler          *accesshandler.GeoIPHandler
	AccessRequestHandler  *accesshandler.AccessRequestHandler
	ReviewHandler         *accesshandler.ReviewHandler
	GrantHandler          *accesshandler.GrantHandler
	SimulateHandler       *accesshandler.SimulateHandler
	ZTNAHandler           *accesshandler.ZTNAHandler
	OpenVPNHandler        *nethandler.OpenVPNHandler
	QoSHandler            *nethandler.QoSHandler
	WireGuardHandler      *nethandler.WireGuardHandler
	SiteHandler           *nethandler.SiteHandler
	SiteHAHandler         *nethandler.SiteHAHandler
	RoutingHandler        *nethandler.RoutingHandler
	IPsecHandler          *nethandler.IPsecHandler
	EdgeMuxHandler        *nethandler.EdgeMuxHandler
	EdgeTunnelHandler     *nethandler.EdgeTunnelHandler
	ManagedProxyHandler   *nethandler.ManagedProxyHandler
	SDWANHandler          *nethandler.SDWANHandler
	DeviceHandler         *credhandler.DeviceHandler
	SiteCredentialHandler *credhandler.SiteCredentialHandler
	PublishHandler        *gwhandler.PublishHandler
	RuntimeHandler        *gwhandler.RuntimeHandler
	ClusterHandler        *gwhandler.ClusterHandler
	AuditHandler          *obshandler.AuditHandler
	AlertHandler          *obshandler.AlertHandler
	SyslogHandler         *obshandler.SyslogHandler
	HistoryMetricsHandler *obshandler.HistoryMetricsHandler
	FlowHandler           *obshandler.FlowHandler
	DNSProxyHandler       *obshandler.DNSProxyHandler
	AnomalyHandler        *obshandler.AnomalyHandler
	BackupHandler         *obshandler.BackupHandler
	OverviewHandler       *obshandler.OverviewHandler
	ServiceLogHandler     *obshandler.ServiceLogHandler
	StateHandler          *statehandler.Handler
}

// New constructs the complete authenticated management/personal HTTP API and static asset handler.
func New(d Deps) http.Handler {
	mux := http.NewServeMux()
	route := func(pattern string, h http.HandlerFunc) {
		mux.HandleFunc(pattern, middleware.GuardWithBearer(d.Authenticator, d.BearerAuthenticator, d.TrustedProxies, d.MutationMu, pattern, h))
	}
	clientIP := func(r *http.Request) string {
		return middleware.ClientIP(r, d.TrustedProxies)
	}
	publishAfter := func(w http.ResponseWriter, r *http.Request) {
		if d.PublishHandler != nil {
			d.PublishHandler.Publish(w, r)
			return
		}
		api.WriteJSON(w, http.StatusOK, struct{}{})
	}

	// Unauthenticated / pre-session endpoints.
	mux.HandleFunc("GET /api/auth/providers", d.OIDCHandler.AuthProviders)
	mux.HandleFunc("GET /api/auth/oidc/start", d.OIDCHandler.Start)
	mux.HandleFunc("GET /api/auth/oidc/callback", func(w http.ResponseWriter, r *http.Request) {
		d.OIDCHandler.Callback(w, r, clientIP(r))
	})
	mux.HandleFunc("POST /api/session", d.SessionHandler.Login)
	mux.HandleFunc("POST /api/session/totp", d.SessionHandler.VerifyTOTP)
	if d.WebAuthnHandler != nil {
		mux.HandleFunc("POST /api/auth/webauthn/login/begin", d.WebAuthnHandler.BeginLogin)
		mux.HandleFunc("POST /api/auth/webauthn/login/finish", d.WebAuthnHandler.FinishLogin)
	}

	// Session & self-service account/VPN routes.
	route("GET /api/openapi.json", statehandler.OpenAPISpec)
	route("GET /api/session", d.SessionHandler.GetSession)
	route("DELETE /api/session", d.SessionHandler.Logout)
	route("PUT /api/me/password", d.SessionHandler.ChangeOwnPassword)
	route("GET /api/me", d.StateHandler.MyVPN)
	route("GET /api/me/devices", func(w http.ResponseWriter, r *http.Request) {
		d.DeviceHandler.ListMyDevices(w, r, middleware.Principal(r).ID)
	})
	route("POST /api/me/devices", func(w http.ResponseWriter, r *http.Request) {
		d.DeviceHandler.CreateOrDownloadMyDevice(w, r, middleware.Principal(r).ID)
	})
	route("DELETE /api/me/devices/{id}", func(w http.ResponseWriter, r *http.Request) {
		d.DeviceHandler.RevokeMyDevice(w, r, middleware.Principal(r).ID, r.PathValue("id"))
	})
	route("POST /api/me/profile", func(w http.ResponseWriter, r *http.Request) {
		d.DeviceHandler.DownloadOpenVPNProfile(w, r, middleware.Principal(r).ID)
	})
	route("POST /api/me/wireguard/profile", func(w http.ResponseWriter, r *http.Request) {
		d.DeviceHandler.DownloadWireGuardProfile(w, r, middleware.Principal(r).ID)
	})
	route("DELETE /api/me/wireguard/profile", func(w http.ResponseWriter, r *http.Request) {
		d.DeviceHandler.RevokeMyWireGuard(w, r, middleware.Principal(r).ID)
	})
	if d.IPsecHandler != nil {
		route("GET /api/ipsec", d.IPsecHandler.Read)
		route("PUT /api/ipsec", func(w http.ResponseWriter, r *http.Request) {
			if d.IPsecHandler.Save(w, r, middleware.Principal(r).ID) {
				publishAfter(w, r)
			}
		})
		route("POST /api/me/ipsec/profile", func(w http.ResponseWriter, r *http.Request) {
			u := middleware.Principal(r)
			d.IPsecHandler.ExportProfile(w, r, u.ID, u.Username)
		})
	}
	if d.AccessRequestHandler != nil {
		route("GET /api/me/requestable", func(w http.ResponseWriter, r *http.Request) {
			d.AccessRequestHandler.ListRequestable(w, r, middleware.Principal(r).ID)
		})
		route("GET /api/me/access-requests", func(w http.ResponseWriter, r *http.Request) {
			d.AccessRequestHandler.ListMine(w, r, middleware.Principal(r).ID)
		})
		route("POST /api/me/access-requests", func(w http.ResponseWriter, r *http.Request) {
			u := middleware.Principal(r)
			d.AccessRequestHandler.Submit(w, r, valueobject.Actor{ID: u.ID, Username: u.Username})
		})
		route("POST /api/me/access-requests/{id}/cancel", func(w http.ResponseWriter, r *http.Request) {
			d.AccessRequestHandler.Cancel(w, r, middleware.Principal(r).ID, r.PathValue("id"))
		})
		route("GET /api/me/approvals", func(w http.ResponseWriter, r *http.Request) {
			d.AccessRequestHandler.ListForOwner(w, r, middleware.Principal(r).ID)
		})
		route("POST /api/me/approvals/{id}/decide", func(w http.ResponseWriter, r *http.Request) {
			u := middleware.Principal(r)
			if d.AccessRequestHandler.Decide(w, r, valueobject.Actor{ID: u.ID, Username: u.Username}, false, r.PathValue("id")) {
				publishAfter(w, r)
			}
		})
	}
	if d.ReviewHandler != nil {
		route("GET /api/me/reviews", func(w http.ResponseWriter, r *http.Request) {
			d.ReviewHandler.ListMyPending(w, r, middleware.Principal(r).ID)
		})
		route("POST /api/me/reviews/{itemId}/decide", func(w http.ResponseWriter, r *http.Request) {
			u := middleware.Principal(r)
			if d.ReviewHandler.DecideItem(w, r, valueobject.Actor{ID: u.ID, Username: u.Username}, false, r.PathValue("itemId")) {
				publishAfter(w, r)
			}
		})
	}

	// Self-service MFA routes.
	route("GET /api/me/mfa", func(w http.ResponseWriter, r *http.Request) {
		u := middleware.Principal(r)
		d.MFAHandler.ReadMyMFA(w, r, u.ID, u.Admin)
	})
	route("POST /api/me/mfa/setup", func(w http.ResponseWriter, r *http.Request) {
		u := middleware.Principal(r)
		d.MFAHandler.SetupMyMFA(w, r, u.ID, u.Username)
	})
	route("POST /api/me/mfa/confirm", func(w http.ResponseWriter, r *http.Request) {
		d.MFAHandler.ConfirmMyMFA(w, r, middleware.Principal(r).ID)
	})
	route("POST /api/me/mfa/disable", func(w http.ResponseWriter, r *http.Request) {
		u := middleware.Principal(r)
		d.MFAHandler.DisableMyMFA(w, r, u.ID, u.Admin, clientIP(r))
	})
	route("POST /api/me/mfa/recovery-codes", func(w http.ResponseWriter, r *http.Request) {
		d.MFAHandler.RotateMyRecoveryCodes(w, r, middleware.Principal(r).ID, clientIP(r))
	})
	if d.StepUpHandler != nil {
		route("GET /api/me/stepup", func(w http.ResponseWriter, r *http.Request) {
			d.StepUpHandler.ReadMyStepUp(w, r, middleware.Principal(r).ID)
		})
		route("POST /api/me/stepup/verify", func(w http.ResponseWriter, r *http.Request) {
			u := middleware.Principal(r)
			if d.StepUpHandler.VerifyMyStepUp(w, r, u, clientIP(r)) && d.PublishHandler != nil {
				// Best-effort immediate push to gateway after writing JSON response.
				d.PublishHandler.PublishSilent(r.Context())
			}
		})
		route("DELETE /api/me/stepup", func(w http.ResponseWriter, r *http.Request) {
			if d.StepUpHandler.RevokeMyStepUp(w, r, middleware.Principal(r).ID) {
				publishAfter(w, r)
			}
		})
		route("DELETE /api/users/{id}/stepup", func(w http.ResponseWriter, r *http.Request) {
			if d.StepUpHandler.ForceRevokeUser(w, r, middleware.Principal(r), r.PathValue("id")) {
				publishAfter(w, r)
			}
		})
	}
	if d.APITokenHandler != nil {
		route("GET /api/me/tokens", func(w http.ResponseWriter, r *http.Request) {
			d.APITokenHandler.ListPersonal(w, r, middleware.Principal(r).ID)
		})
		route("POST /api/me/tokens", func(w http.ResponseWriter, r *http.Request) {
			d.APITokenHandler.CreatePersonal(w, r, middleware.Principal(r).ID)
		})
		route("DELETE /api/me/tokens/{id}", func(w http.ResponseWriter, r *http.Request) {
			d.APITokenHandler.RevokePersonal(w, r, middleware.Principal(r).ID, r.PathValue("id"))
		})
		route("GET /api/tokens", d.APITokenHandler.ListServiceAccounts)
		route("POST /api/tokens", func(w http.ResponseWriter, r *http.Request) {
			d.APITokenHandler.CreateServiceAccount(w, r, middleware.Principal(r).ID)
		})
		route("POST /api/tokens/{id}/rotate", func(w http.ResponseWriter, r *http.Request) {
			d.APITokenHandler.RotateServiceAccount(w, r, middleware.Principal(r).ID, r.PathValue("id"))
		})
		route("DELETE /api/tokens/{id}", func(w http.ResponseWriter, r *http.Request) {
			d.APITokenHandler.RevokeServiceAccount(w, r, middleware.Principal(r).ID, r.PathValue("id"))
		})
	}
	if d.WebAuthnHandler != nil {
		route("GET /api/me/webauthn/credentials", d.WebAuthnHandler.ListMyCredentials)
		route("POST /api/me/webauthn/register/begin", d.WebAuthnHandler.BeginRegister)
		route("POST /api/me/webauthn/register/finish", d.WebAuthnHandler.FinishRegister)
		route("DELETE /api/me/webauthn/credentials/{id}", func(w http.ResponseWriter, r *http.Request) {
			d.WebAuthnHandler.DeleteMyCredential(w, r, r.PathValue("id"))
		})
	}

	// Super-admin authentication, security policy & alert routes.
	route("GET /api/auth/oidc", d.OIDCHandler.ReadConfig)
	route("PUT /api/auth/oidc", func(w http.ResponseWriter, r *http.Request) {
		d.OIDCHandler.SaveConfig(w, r, middleware.Principal(r).ID)
	})
	route("POST /api/auth/oidc/test", d.OIDCHandler.TestConfig)
	route("GET /api/security/policy", func(w http.ResponseWriter, r *http.Request) {
		d.MFAHandler.ReadSecurityPolicy(w, r, middleware.Principal(r).ID)
	})
	route("PUT /api/security/policy", func(w http.ResponseWriter, r *http.Request) {
		d.MFAHandler.SaveSecurityPolicy(w, r, middleware.Principal(r).ID)
		if d.PublishHandler != nil {
			d.PublishHandler.PublishSilent(r.Context())
		}
	})
	if d.GeoIPHandler != nil {
		route("GET /api/security/geoip/status", d.GeoIPHandler.Status)
		route("PUT /api/security/geoip", func(w http.ResponseWriter, r *http.Request) {
			d.GeoIPHandler.Import(w, r, middleware.Principal(r).ID)
		})
		route("POST /api/security/geoip/lookup", d.GeoIPHandler.Lookup)
	}
	route("GET /api/alerts", d.AlertHandler.Read)
	route("PUT /api/alerts", func(w http.ResponseWriter, r *http.Request) {
		d.AlertHandler.Save(w, r, middleware.Principal(r).ID)
	})
	route("POST /api/alerts/test", d.AlertHandler.Test)
	if d.FlowHandler != nil {
		route("GET /api/flow-audit/config", d.FlowHandler.ReadConfig)
		route("PUT /api/flow-audit/config", func(w http.ResponseWriter, r *http.Request) {
			if d.FlowHandler.SaveConfig(w, r, middleware.Principal(r).ID) {
				publishAfter(w, r)
			}
		})
		route("GET /api/flow-logs", d.FlowHandler.Query)
		route("GET /api/flow-logs/export", d.FlowHandler.Export)
	}
	if d.DNSProxyHandler != nil {
		route("GET /api/dns-proxy/config", d.DNSProxyHandler.ReadConfig)
		route("PUT /api/dns-proxy/config", func(w http.ResponseWriter, r *http.Request) {
			if d.DNSProxyHandler.SaveConfig(w, r, middleware.Principal(r).ID) {
				publishAfter(w, r)
			}
		})
		route("GET /api/dns-logs", d.DNSProxyHandler.Query)
	}
	if d.AnomalyHandler != nil {
		route("GET /api/anomalies", d.AnomalyHandler.List)
		route("POST /api/anomalies/{id}/resolve", func(w http.ResponseWriter, r *http.Request) {
			d.AnomalyHandler.Resolve(w, r, middleware.Principal(r).ID, r.PathValue("id"))
		})
		route("GET /api/anomalies/policy", d.AnomalyHandler.ReadPolicy)
		route("PUT /api/anomalies/policy", func(w http.ResponseWriter, r *http.Request) {
			d.AnomalyHandler.SavePolicy(w, r, middleware.Principal(r).ID)
		})
	}
	route("DELETE /api/users/{id}/mfa", func(w http.ResponseWriter, r *http.Request) {
		actorID := middleware.Principal(r).ID
		targetID := r.PathValue("id")
		d.MFAHandler.ResetUserMFA(w, r, actorID, targetID)
		if d.StepUpHandler != nil {
			d.StepUpHandler.RevokeUserSilent(r.Context(), targetID, actorID)
			if d.PublishHandler != nil {
				d.PublishHandler.PublishSilent(r.Context())
			}
		}
	})

	// Management overview & audit routes.
	route("GET /api/state", d.StateHandler.ManagementState)
	if d.OverviewHandler != nil {
		route("GET /api/overview", d.OverviewHandler.Read)
	}
	if d.ServiceLogHandler != nil {
		route("GET /api/service-logs", d.ServiceLogHandler.Read)
		route("GET /api/service-logs/download", d.ServiceLogHandler.Download)
	}
	route("GET /api/audit", d.AuditHandler.Read)
	route("GET /api/audit/export", d.AuditHandler.Export)

	// WireGuard & OpenVPN config routes.
	route("GET /api/wireguard", d.WireGuardHandler.Read)
	route("PUT /api/wireguard", func(w http.ResponseWriter, r *http.Request) {
		if d.WireGuardHandler.Save(w, r, middleware.Principal(r).ID) {
			publishAfter(w, r)
		}
	})
	route("POST /api/wireguard/psk/rotate", func(w http.ResponseWriter, r *http.Request) {
		if d.WireGuardHandler.RotatePSK(w, r, middleware.Principal(r).ID) {
			publishAfter(w, r)
		}
	})
	route("POST /api/config/preview", d.OpenVPNHandler.Preview)
	route("PUT /api/config", func(w http.ResponseWriter, r *http.Request) {
		d.OpenVPNHandler.Save(w, r, middleware.Principal(r).ID)
	})
	if d.QoSHandler != nil {
		route("GET /api/qos", d.QoSHandler.Read)
		route("PUT /api/qos", func(w http.ResponseWriter, r *http.Request) {
			if d.QoSHandler.Save(w, r, middleware.Principal(r).ID) {
				publishAfter(w, r)
			}
		})
	}

	// Dedicated site routes.
	route("GET /api/sites", d.RuntimeHandler.SitesStatus)
	route("POST /api/sites", func(w http.ResponseWriter, r *http.Request) {
		if d.SiteHandler.Save(w, r, middleware.Principal(r).ID) {
			publishAfter(w, r)
		}
	})
	route("PUT /api/sites/{id}", func(w http.ResponseWriter, r *http.Request) {
		if d.SiteHandler.Save(w, r, middleware.Principal(r).ID) {
			publishAfter(w, r)
		}
	})
	route("DELETE /api/sites/{id}", func(w http.ResponseWriter, r *http.Request) {
		actorID := middleware.Principal(r).ID
		siteID := r.PathValue("id")
		if !d.SiteHandler.Delete(w, r, actorID) {
			return
		}
		if !d.SiteCredentialHandler.CleanupDeletedSite(w, r, actorID, siteID) {
			return
		}
		publishAfter(w, r)
	})
	route("POST /api/sites/{id}/profile", func(w http.ResponseWriter, r *http.Request) {
		d.SiteCredentialHandler.DownloadProfile(w, r, middleware.Principal(r).ID, r.PathValue("id"))
	})
	route("DELETE /api/sites/{id}/profile", func(w http.ResponseWriter, r *http.Request) {
		if d.SiteCredentialHandler.RevokeProfile(w, r, middleware.Principal(r).ID, r.PathValue("id")) {
			publishAfter(w, r)
		}
	})
	if d.SiteHAHandler != nil {
		route("GET /api/sites/ha", d.SiteHAHandler.Overview)
		route("PUT /api/sites/ha/config", func(w http.ResponseWriter, r *http.Request) {
			d.SiteHAHandler.SaveConfig(w, r, middleware.Principal(r).ID)
		})
		route("POST /api/sites/ha/{groupId}/switch", func(w http.ResponseWriter, r *http.Request) {
			if d.SiteHAHandler.Switch(w, r, middleware.Principal(r).ID) {
				publishAfter(w, r)
			}
		})
	}
	if d.RoutingHandler != nil {
		route("GET /api/exit-node/config", d.RoutingHandler.ReadExitNode)
		route("PUT /api/exit-node/config", func(w http.ResponseWriter, r *http.Request) {
			if d.RoutingHandler.SaveExitNode(w, r, middleware.Principal(r).ID) {
				publishAfter(w, r)
			}
		})
		route("GET /api/site-routes", d.RoutingHandler.ListSiteRoutes)
		route("POST /api/site-routes", func(w http.ResponseWriter, r *http.Request) {
			if d.RoutingHandler.SaveSiteRoute(w, r, middleware.Principal(r).ID) {
				publishAfter(w, r)
			}
		})
		route("PUT /api/site-routes/{id}", func(w http.ResponseWriter, r *http.Request) {
			if d.RoutingHandler.SaveSiteRoute(w, r, middleware.Principal(r).ID) {
				publishAfter(w, r)
			}
		})
		route("DELETE /api/site-routes/{id}", func(w http.ResponseWriter, r *http.Request) {
			if d.RoutingHandler.DeleteSiteRoute(w, r, middleware.Principal(r).ID) {
				publishAfter(w, r)
			}
		})
	}
	if d.EdgeMuxHandler != nil {
		route("GET /api/edge/sni-mux", d.EdgeMuxHandler.ReadConfig)
		route("PUT /api/edge/sni-mux", func(w http.ResponseWriter, r *http.Request) {
			if d.EdgeMuxHandler.SaveConfig(w, r, middleware.Principal(r).ID) {
				publishAfter(w, r)
			}
		})
		route("POST /api/edge/sni-mux/test", d.EdgeMuxHandler.TestSNI)
		route("GET /api/edge/sni-routes", d.EdgeMuxHandler.ListRoutes)
		route("POST /api/edge/sni-routes", func(w http.ResponseWriter, r *http.Request) {
			if d.EdgeMuxHandler.SaveRoute(w, r, middleware.Principal(r).ID) {
				publishAfter(w, r)
			}
		})
		route("PUT /api/edge/sni-routes/{id}", func(w http.ResponseWriter, r *http.Request) {
			if d.EdgeMuxHandler.SaveRoute(w, r, middleware.Principal(r).ID) {
				publishAfter(w, r)
			}
		})
		route("DELETE /api/edge/sni-routes/{id}", func(w http.ResponseWriter, r *http.Request) {
			if d.EdgeMuxHandler.DeleteRoute(w, r, middleware.Principal(r).ID) {
				publishAfter(w, r)
			}
		})
	}
	if d.EdgeTunnelHandler != nil {
		route("GET /api/edge/tunnels/policy", d.EdgeTunnelHandler.ReadPolicy)
		route("PUT /api/edge/tunnels/policy", func(w http.ResponseWriter, r *http.Request) {
			d.EdgeTunnelHandler.SavePolicy(w, r, middleware.Principal(r).ID)
		})
		route("GET /api/edge/connectors", d.EdgeTunnelHandler.ListConnectors)
		route("POST /api/edge/connectors", func(w http.ResponseWriter, r *http.Request) {
			d.EdgeTunnelHandler.CreateConnector(w, r, middleware.Principal(r).ID)
		})
		route("POST /api/edge/connectors/{id}/rotate", func(w http.ResponseWriter, r *http.Request) {
			d.EdgeTunnelHandler.RotateConnector(w, r, middleware.Principal(r).ID)
		})
		route("DELETE /api/edge/connectors/{id}", func(w http.ResponseWriter, r *http.Request) {
			d.EdgeTunnelHandler.DeleteConnector(w, r, middleware.Principal(r).ID)
		})
		route("GET /api/edge/tunnel-services", d.EdgeTunnelHandler.ListServices)
		route("POST /api/edge/tunnel-services", func(w http.ResponseWriter, r *http.Request) {
			d.EdgeTunnelHandler.SaveService(w, r, middleware.Principal(r).ID)
		})
		route("PUT /api/edge/tunnel-services/{id}", func(w http.ResponseWriter, r *http.Request) {
			d.EdgeTunnelHandler.SaveService(w, r, middleware.Principal(r).ID)
		})
		route("DELETE /api/edge/tunnel-services/{id}", func(w http.ResponseWriter, r *http.Request) {
			d.EdgeTunnelHandler.DeleteService(w, r, middleware.Principal(r).ID)
		})
		route("GET /api/edge/access-logs", d.EdgeTunnelHandler.ListAccessLogs)
		route("GET /api/me/tunnels", func(w http.ResponseWriter, r *http.Request) {
			d.EdgeTunnelHandler.ListMyTunnels(w, r, middleware.Principal(r).ID, clientIP(r))
		})
		route("GET /api/me/tunnels/{id}/forward", func(w http.ResponseWriter, r *http.Request) {
			u := middleware.Principal(r)
			d.EdgeTunnelHandler.HandlePersonalForward(w, r, u.ID, u.Username, clientIP(r))
		})
		// Outbound edge connector WebSocket registration (authenticated by Bearer gax_cn_* token).
		mux.HandleFunc("GET /api/edge/connector/connect", func(w http.ResponseWriter, r *http.Request) {
			d.EdgeTunnelHandler.HandleConnectorWS(w, r, clientIP(r))
		})
	}
	if d.ManagedProxyHandler != nil {
		route("GET /api/edge/proxy/config", d.ManagedProxyHandler.ReadConfig)
		route("PUT /api/edge/proxy/config", func(w http.ResponseWriter, r *http.Request) {
			d.ManagedProxyHandler.SaveConfig(w, r, middleware.Principal(r).ID)
		})
		route("GET /api/me/proxy", func(w http.ResponseWriter, r *http.Request) {
			d.ManagedProxyHandler.PersonalInfo(w, r, middleware.Principal(r).ID)
		})
	}
	if d.SDWANHandler != nil {
		route("GET /api/sdwan/mesh", d.SDWANHandler.ReadMesh)
		route("PUT /api/sdwan/mesh", func(w http.ResponseWriter, r *http.Request) {
			if d.SDWANHandler.SaveMesh(w, r, middleware.Principal(r).ID) {
				publishAfter(w, r)
			}
		})
		route("GET /api/sdwan/topology", d.SDWANHandler.Topology)
		route("GET /api/sdwan/exits", d.SDWANHandler.ListExits)
		route("POST /api/sdwan/exits", func(w http.ResponseWriter, r *http.Request) {
			if d.SDWANHandler.SaveExit(w, r, middleware.Principal(r).ID) {
				publishAfter(w, r)
			}
		})
		route("PUT /api/sdwan/exits/{id}", func(w http.ResponseWriter, r *http.Request) {
			if d.SDWANHandler.SaveExit(w, r, middleware.Principal(r).ID) {
				publishAfter(w, r)
			}
		})
		route("DELETE /api/sdwan/exits/{id}", func(w http.ResponseWriter, r *http.Request) {
			if d.SDWANHandler.DeleteExit(w, r, middleware.Principal(r).ID) {
				publishAfter(w, r)
			}
		})
		route("GET /api/sdwan/pbr-rules", d.SDWANHandler.ListPBRRules)
		route("POST /api/sdwan/pbr-rules", func(w http.ResponseWriter, r *http.Request) {
			if d.SDWANHandler.SavePBRRule(w, r, middleware.Principal(r).ID) {
				publishAfter(w, r)
			}
		})
		route("PUT /api/sdwan/pbr-rules/{id}", func(w http.ResponseWriter, r *http.Request) {
			if d.SDWANHandler.SavePBRRule(w, r, middleware.Principal(r).ID) {
				publishAfter(w, r)
			}
		})
		route("DELETE /api/sdwan/pbr-rules/{id}", func(w http.ResponseWriter, r *http.Request) {
			if d.SDWANHandler.DeletePBRRule(w, r, middleware.Principal(r).ID) {
				publishAfter(w, r)
			}
		})
		route("POST /api/sdwan/pbr/simulate", d.SDWANHandler.SimulatePBR)
		route("GET /api/sdwan/sla/policy", d.SDWANHandler.ReadSLAPolicy)
		route("PUT /api/sdwan/sla/policy", func(w http.ResponseWriter, r *http.Request) {
			d.SDWANHandler.SaveSLAPolicy(w, r, middleware.Principal(r).ID)
		})
		route("GET /api/sdwan/sla/quality", d.SDWANHandler.ListLinkQuality)
		route("GET /api/sdwan/sla/events", d.SDWANHandler.ListFailoverEvents)
		route("POST /api/sdwan/sla/failover", func(w http.ResponseWriter, r *http.Request) {
			if d.SDWANHandler.TriggerFailover(w, r, middleware.Principal(r).ID) && d.PublishHandler != nil {
				d.PublishHandler.PublishSilent(r.Context())
			}
		})
	}

	// Live sessions, peers, history & diagnostics routes.
	route("GET /api/wireguard/peers", d.RuntimeHandler.WireGuardPeers)
	route("GET /api/sessions", d.RuntimeHandler.LiveSessions)
	route("GET /api/sessions/history", d.HistoryMetricsHandler.SessionHistory)
	route("POST /api/sessions/disconnect", func(w http.ResponseWriter, r *http.Request) {
		d.RuntimeHandler.DisconnectSession(w, r, middleware.Principal(r).ID)
	})
	route("GET /api/diagnostics", d.RuntimeHandler.Diagnostics)

	// Account & RBAC routes.
	route("POST /api/users", func(w http.ResponseWriter, r *http.Request) {
		d.AccountHandler.Create(w, r, middleware.Principal(r).ID)
	})
	route("PATCH /api/users/{id}", func(w http.ResponseWriter, r *http.Request) {
		actor := middleware.Principal(r)
		d.AccountHandler.Update(w, r, valueobject.Actor{ID: actor.ID, Username: actor.Username}, r.PathValue("id"))
	})
	route("GET /api/users/{id}", d.StateHandler.UserDetail)
	route("PUT /api/users/{id}/modules", func(w http.ResponseWriter, r *http.Request) {
		actor := middleware.Principal(r)
		d.AccountHandler.SetAdminModules(w, r, valueobject.Actor{ID: actor.ID, Username: actor.Username}, r.PathValue("id"))
	})
	route("PUT /api/users/{id}/resources", func(w http.ResponseWriter, r *http.Request) {
		if d.GrantHandler.SetUserResources(w, r, middleware.Principal(r).ID, r.PathValue("id")) {
			publishAfter(w, r)
		}
	})
	route("PUT /api/users/{id}/password", func(w http.ResponseWriter, r *http.Request) {
		actorID := middleware.Principal(r).ID
		targetID := r.PathValue("id")
		d.AccountHandler.ResetPassword(w, r, actorID, targetID)
		if d.StepUpHandler != nil {
			d.StepUpHandler.RevokeUserSilent(r.Context(), targetID, actorID)
		}
	})
	route("DELETE /api/users/{id}", func(w http.ResponseWriter, r *http.Request) {
		actorID := middleware.Principal(r).ID
		targetID := r.PathValue("id")
		d.AccountHandler.Delete(w, r, actorID, targetID)
		if d.StepUpHandler != nil {
			d.StepUpHandler.RevokeUserSilent(r.Context(), targetID, actorID)
		}
	})
	route("DELETE /api/users/{id}/devices/{deviceId}", func(w http.ResponseWriter, r *http.Request) {
		d.DeviceHandler.RevokeUserDevice(w, r, middleware.Principal(r).ID, r.PathValue("id"), r.PathValue("deviceId"))
	})

	// Resource, group, template, grant & simulation routes.
	route("POST /api/resources", func(w http.ResponseWriter, r *http.Request) {
		if d.ResourceHandler.Save(w, r, middleware.Principal(r).ID) {
			publishAfter(w, r)
		}
	})
	route("PUT /api/resources/{id}", func(w http.ResponseWriter, r *http.Request) {
		if d.ResourceHandler.Save(w, r, middleware.Principal(r).ID) {
			publishAfter(w, r)
		}
	})
	route("DELETE /api/resources/{id}", func(w http.ResponseWriter, r *http.Request) {
		if d.ResourceHandler.Remove(w, r, middleware.Principal(r).ID) {
			publishAfter(w, r)
		}
	})
	if d.FQDNHandler != nil {
		route("GET /api/fqdn/config", d.FQDNHandler.ReadConfig)
		route("PUT /api/fqdn/config", func(w http.ResponseWriter, r *http.Request) {
			d.FQDNHandler.SaveConfig(w, r, middleware.Principal(r).ID)
		})
		route("GET /api/fqdn/resolutions", d.FQDNHandler.ListResolutions)
		route("POST /api/fqdn/refresh", func(w http.ResponseWriter, r *http.Request) {
			d.FQDNHandler.Refresh(w, r, middleware.Principal(r).ID)
		})
	}
	if d.GovernanceHandler != nil {
		route("GET /api/resource-groups", d.GovernanceHandler.ListGroups)
		route("POST /api/resource-groups", func(w http.ResponseWriter, r *http.Request) {
			if d.GovernanceHandler.SaveGroup(w, r, middleware.Principal(r).ID) {
				publishAfter(w, r)
			}
		})
		route("PUT /api/resource-groups/{id}", func(w http.ResponseWriter, r *http.Request) {
			if d.GovernanceHandler.SaveGroup(w, r, middleware.Principal(r).ID) {
				publishAfter(w, r)
			}
		})
		route("DELETE /api/resource-groups/{id}", func(w http.ResponseWriter, r *http.Request) {
			if d.GovernanceHandler.DeleteGroup(w, r, middleware.Principal(r).ID) {
				publishAfter(w, r)
			}
		})
		route("GET /api/access-templates", d.GovernanceHandler.ListTemplates)
		route("POST /api/access-templates", func(w http.ResponseWriter, r *http.Request) {
			d.GovernanceHandler.SaveTemplate(w, r, middleware.Principal(r).ID)
		})
		route("PUT /api/access-templates/{id}", func(w http.ResponseWriter, r *http.Request) {
			d.GovernanceHandler.SaveTemplate(w, r, middleware.Principal(r).ID)
		})
		route("DELETE /api/access-templates/{id}", func(w http.ResponseWriter, r *http.Request) {
			d.GovernanceHandler.DeleteTemplate(w, r, middleware.Principal(r).ID)
		})
		route("POST /api/access-templates/{id}/apply", func(w http.ResponseWriter, r *http.Request) {
			if d.GovernanceHandler.ApplyTemplate(w, r, middleware.Principal(r).ID) {
				publishAfter(w, r)
			}
		})
	}
	if d.AccessRequestHandler != nil {
		route("GET /api/access-requests", d.AccessRequestHandler.ListAllForAdmin)
		route("POST /api/access-requests/{id}/decide", func(w http.ResponseWriter, r *http.Request) {
			u := middleware.Principal(r)
			if d.AccessRequestHandler.Decide(w, r, valueobject.Actor{ID: u.ID, Username: u.Username}, true, r.PathValue("id")) {
				publishAfter(w, r)
			}
		})
	}
	if d.ReviewHandler != nil {
		route("GET /api/reviews/campaigns", d.ReviewHandler.ListCampaigns)
		route("POST /api/reviews/campaigns", func(w http.ResponseWriter, r *http.Request) {
			d.ReviewHandler.CreateCampaign(w, r, middleware.Principal(r).ID)
		})
		route("GET /api/reviews/campaigns/{id}", func(w http.ResponseWriter, r *http.Request) {
			d.ReviewHandler.CampaignDetail(w, r, r.PathValue("id"))
		})
		route("POST /api/reviews/campaigns/{id}/cancel", func(w http.ResponseWriter, r *http.Request) {
			d.ReviewHandler.CancelCampaign(w, r, middleware.Principal(r).ID, r.PathValue("id"))
		})
		route("POST /api/reviews/items/{itemId}/decide", func(w http.ResponseWriter, r *http.Request) {
			u := middleware.Principal(r)
			if d.ReviewHandler.DecideItem(w, r, valueobject.Actor{ID: u.ID, Username: u.Username}, true, r.PathValue("itemId")) {
				publishAfter(w, r)
			}
		})
		route("GET /api/reviews/campaigns/{id}/export", func(w http.ResponseWriter, r *http.Request) {
			d.ReviewHandler.ExportCampaign(w, r, r.PathValue("id"))
		})
	}
	route("POST /api/grants", func(w http.ResponseWriter, r *http.Request) {
		if d.GrantHandler.Add(w, r, middleware.Principal(r).ID) {
			publishAfter(w, r)
		}
	})
	route("DELETE /api/grants", func(w http.ResponseWriter, r *http.Request) {
		if d.GrantHandler.Revoke(w, r, middleware.Principal(r).ID) {
			publishAfter(w, r)
		}
	})
	route("POST /api/policy/simulate", func(w http.ResponseWriter, r *http.Request) {
		caller := middleware.Principal(r)
		d.SimulateHandler.Simulate(w, r, caller.IsSuperAdmin(), caller.Can(idmodel.ModuleAccounts))
	})
	if d.ZTNAHandler != nil {
		publishSilent := func(ctx context.Context) {
			if d.PublishHandler != nil {
				d.PublishHandler.PublishSilent(ctx)
			}
		}
		route("GET /api/me/ztna/apps", func(w http.ResponseWriter, r *http.Request) {
			d.ZTNAHandler.ListMyApps(w, r, middleware.Principal(r).ID, clientIP(r))
		})
		route("GET /api/ztna/apps", d.ZTNAHandler.ListApps)
		route("POST /api/ztna/apps", func(w http.ResponseWriter, r *http.Request) {
			d.ZTNAHandler.SaveApp(w, r, middleware.Principal(r).ID, publishSilent)
		})
		route("PUT /api/ztna/apps/{id}", func(w http.ResponseWriter, r *http.Request) {
			d.ZTNAHandler.SaveApp(w, r, middleware.Principal(r).ID, publishSilent)
		})
		route("DELETE /api/ztna/apps/{id}", func(w http.ResponseWriter, r *http.Request) {
			d.ZTNAHandler.DeleteApp(w, r, middleware.Principal(r).ID, publishSilent)
		})
	}

	// Directory routes.
	route("GET /api/directory", d.DirectoryHandler.Read)
	route("PUT /api/directory", func(w http.ResponseWriter, r *http.Request) {
		d.DirectoryHandler.Save(w, r, middleware.Principal(r).ID)
	})
	route("POST /api/directory/test", d.DirectoryHandler.Test)
	route("POST /api/directory/sync", func(w http.ResponseWriter, r *http.Request) {
		d.DirectoryHandler.Sync(w, r, middleware.Principal(r).ID)
	})
	if d.CloudDirectoryHandler != nil {
		route("GET /api/directory/cloud", d.CloudDirectoryHandler.List)
		route("PUT /api/directory/cloud", func(w http.ResponseWriter, r *http.Request) {
			d.CloudDirectoryHandler.Save(w, r, middleware.Principal(r).ID)
		})
		route("POST /api/directory/cloud/test", d.CloudDirectoryHandler.Test)
		route("POST /api/directory/cloud/{id}/sync", func(w http.ResponseWriter, r *http.Request) {
			d.CloudDirectoryHandler.Sync(w, r, middleware.Principal(r).ID, r.PathValue("id"))
		})
	}
	if d.SCIMHandler != nil {
		route("GET /api/scim/config", d.SCIMHandler.ReadConfig)
		route("PUT /api/scim/config", func(w http.ResponseWriter, r *http.Request) {
			d.SCIMHandler.SaveConfig(w, r, middleware.Principal(r).ID)
		})
		route("POST /api/scim/token/rotate", func(w http.ResponseWriter, r *http.Request) {
			d.SCIMHandler.RotateToken(w, r, middleware.Principal(r).ID)
		})
		// Standard RFC 7643/7644 SCIM 2.0 endpoints (authenticated by SCIM Bearer token).
		mux.HandleFunc("GET /scim/v2/ServiceProviderConfig", d.SCIMHandler.ServiceProviderConfig)
		mux.HandleFunc("GET /scim/v2/Users", d.SCIMHandler.ListUsers)
		mux.HandleFunc("POST /scim/v2/Users", d.SCIMHandler.CreateUser)
		mux.HandleFunc("GET /scim/v2/Users/{id}", d.SCIMHandler.GetUser)
		mux.HandleFunc("PUT /scim/v2/Users/{id}", d.SCIMHandler.ReplaceUser)
		mux.HandleFunc("PATCH /scim/v2/Users/{id}", d.SCIMHandler.PatchUser)
		mux.HandleFunc("DELETE /scim/v2/Users/{id}", d.SCIMHandler.DeleteUser)
		mux.HandleFunc("GET /scim/v2/Groups", d.SCIMHandler.ListGroups)
		mux.HandleFunc("POST /scim/v2/Groups", d.SCIMHandler.CreateGroup)
		mux.HandleFunc("GET /scim/v2/Groups/{id}", d.SCIMHandler.GetGroup)
		mux.HandleFunc("PUT /scim/v2/Groups/{id}", d.SCIMHandler.ReplaceGroup)
		mux.HandleFunc("PATCH /scim/v2/Groups/{id}", d.SCIMHandler.PatchGroup)
		mux.HandleFunc("DELETE /scim/v2/Groups/{id}", d.SCIMHandler.DeleteGroup)
	}

	// Policy publish route.
	route("POST /api/publish", func(w http.ResponseWriter, r *http.Request) {
		if d.PublishHandler == nil {
			api.WriteError(w, sharederr.ErrUnavailable.WithMessage("网关策略发布服务未配置"))
			return
		}
		d.PublishHandler.Publish(w, r)
	})
	if d.ClusterHandler != nil {
		route("GET /api/me/gateways", d.ClusterHandler.PublicGateways)
		route("GET /api/gateways", d.ClusterHandler.Overview)
		route("POST /api/gateway-groups", func(w http.ResponseWriter, r *http.Request) {
			d.ClusterHandler.SaveGroup(w, r, middleware.Principal(r).ID)
		})
		route("PUT /api/gateway-groups/{id}", func(w http.ResponseWriter, r *http.Request) {
			d.ClusterHandler.SaveGroup(w, r, middleware.Principal(r).ID)
		})
		route("DELETE /api/gateway-groups/{id}", func(w http.ResponseWriter, r *http.Request) {
			d.ClusterHandler.DeleteGroup(w, r, middleware.Principal(r).ID)
		})
		route("POST /api/gateways", func(w http.ResponseWriter, r *http.Request) {
			d.ClusterHandler.SaveGateway(w, r, middleware.Principal(r).ID)
		})
		route("PUT /api/gateways/{id}", func(w http.ResponseWriter, r *http.Request) {
			d.ClusterHandler.SaveGateway(w, r, middleware.Principal(r).ID)
		})
		route("DELETE /api/gateways/{id}", func(w http.ResponseWriter, r *http.Request) {
			d.ClusterHandler.DeleteGateway(w, r, middleware.Principal(r).ID)
		})
		route("POST /api/gateways/{id}/bundle", func(w http.ResponseWriter, r *http.Request) {
			d.ClusterHandler.IssueBundle(w, r, middleware.Principal(r).ID)
		})
		route("POST /api/gateways/{id}/test", d.ClusterHandler.TestGateway)
		route("POST /api/gateways/{id}/publish", d.ClusterHandler.PublishGateway)
	}
	if d.BackupHandler != nil {
		route("GET /api/backups/config", d.BackupHandler.ReadConfig)
		route("PUT /api/backups/config", func(w http.ResponseWriter, r *http.Request) {
			d.BackupHandler.SaveConfig(w, r, middleware.Principal(r).ID)
		})
		route("GET /api/backups", d.BackupHandler.List)
		route("POST /api/backups", func(w http.ResponseWriter, r *http.Request) {
			d.BackupHandler.RunNow(w, r, middleware.Principal(r).ID)
		})
		route("GET /api/backups/{id}/download", d.BackupHandler.Download)
		route("DELETE /api/backups/{id}", func(w http.ResponseWriter, r *http.Request) {
			d.BackupHandler.Delete(w, r, middleware.Principal(r).ID)
		})
	}
	if d.SyslogHandler != nil {
		route("GET /api/syslog", d.SyslogHandler.Read)
		route("PUT /api/syslog", func(w http.ResponseWriter, r *http.Request) {
			d.SyslogHandler.Save(w, r, middleware.Principal(r).ID)
		})
		route("POST /api/syslog/test", d.SyslogHandler.Test)
	}

	// Authenticated client CLI / skill release mirror endpoints (session, gax_me_*, gax_sa_*, or gax_cn_*).
	registerClientReleasesRoutes(mux, d, clientIP)

	// Static SPA fallback.
	mux.HandleFunc("GET /", serveAssets(d.StaticDir))

	var root http.Handler = versionHeaderMiddleware(d.ServerVersion, middleware.SecurityHeaders(middleware.RealmGuard(mux)))

	// Edge tunnel L7 PublicHost routing runs inside ZTNA so ZTNA apps ALWAYS take precedence.
	if d.EdgeTunnelHandler != nil {
		base := root
		root = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if d.EdgeTunnelHandler.TryServePublicHost(w, r, d.Authenticator, d.BearerAuthenticator, clientIP(r)) {
				return
			}
			base.ServeHTTP(w, r)
		})
	}

	if d.ZTNAHandler != nil {
		ztnaMux := http.NewServeMux()
		ztnaMux.HandleFunc("/ztna/{id}", func(w http.ResponseWriter, r *http.Request) {
			d.ZTNAHandler.Proxy(w, r, d.Authenticator, d.TrustedProxies)
		})
		ztnaMux.HandleFunc("/ztna/{id}/{rest...}", func(w http.ResponseWriter, r *http.Request) {
			d.ZTNAHandler.Proxy(w, r, d.Authenticator, d.TrustedProxies)
		})
		base := root
		root = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if d.ZTNAHandler.TryServePublicHost(w, r, d.Authenticator, d.TrustedProxies) {
				return
			}
			if strings.HasPrefix(r.URL.Path, "/ztna/") {
				ztnaMux.ServeHTTP(w, r)
				return
			}
			base.ServeHTTP(w, r)
		})
	}

	return root
}
