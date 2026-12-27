package state

import (
	"encoding/json"
	"net/http"
)

// OpenAPISpec serves the machine-readable OpenAPI 3.1.0 specification for automation integrations.
// Mounted behind admin/service-account authentication so API topology is never leaked anonymously.
func OpenAPISpec(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	_ = json.NewEncoder(w).Encode(BuildOpenAPIDocument())
}

// BuildOpenAPIDocument constructs the OpenAPI 3.1.0 document covering core automation and CLI sync APIs.
func BuildOpenAPIDocument() map[string]any {
	op := func(tag, summary, module string, reqBody map[string]any, respDesc string) map[string]any {
		m := map[string]any{
			"tags":        []string{tag},
			"summary":     summary,
			"description": "Required permission: " + module,
			"responses": map[string]any{
				"200": map[string]any{"description": respDesc},
				"401": map[string]any{"description": "Unauthorized"},
				"403": map[string]any{"description": "Forbidden"},
			},
		}
		if reqBody != nil {
			m["requestBody"] = map[string]any{
				"required": true,
				"content": map[string]any{
					"application/json": map[string]any{"schema": reqBody},
				},
			}
		}
		return m
	}

	return map[string]any{
		"openapi": "3.1.0",
		"info": map[string]any{
			"title":       "GoAirix OpenVPN / WireGuard Enterprise ZTNA API",
			"version":     "1.3.0",
			"description": "Authenticated automation API supporting module-scoped Service Account Bearer tokens (gax_sa_*, with optional ReadOnly enforcement for AI/MCP/monitoring) and Personal CLI Sync tokens (gax_me_*). Service Account tokens never hold SuperAdmin privilege.",
		},
		"servers": []map[string]any{
			{"url": "/", "description": "Current Management Server"},
		},
		"security": []map[string]any{
			{"bearerAuth": []string{}},
		},
		"components": map[string]any{
			"securitySchemes": map[string]any{
				"bearerAuth": map[string]any{
					"type":         "http",
					"scheme":       "bearer",
					"bearerFormat": "gax_sa_* / gax_me_*",
					"description":  "Service Account token (gax_sa_*) for automation or Personal Sync token (gax_me_*) for /api/me/* CLI sync.",
				},
			},
			"schemas": map[string]any{
				"ResourceRequest": map[string]any{
					"type": "object",
					"properties": map[string]any{
						"Name":             map[string]any{"type": "string"},
						"SiteID":           map[string]any{"type": "string"},
						"Addresses":        map[string]any{"type": "array", "items": map[string]any{"type": "string", "description": "IPv4/IPv6 address or CIDR"}},
						"Domains":          map[string]any{"type": "array", "items": map[string]any{"type": "string"}},
						"Ports":            map[string]any{"type": "array", "items": map[string]any{"type": "string", "example": "tcp:5432"}},
						"Description":      map[string]any{"type": "string"},
						"Tags":             map[string]any{"type": "array", "items": map[string]any{"type": "string"}},
						"Requestable":      map[string]any{"type": "boolean"},
						"RequireStepUp":    map[string]any{"type": "boolean"},
						"GatewayGroupID":   map[string]any{"type": "string"},
						"MaxGrantTTLHours": map[string]any{"type": "integer"},
					},
					"required": []string{"Name"},
				},
				"GrantRequest": map[string]any{
					"type": "object",
					"properties": map[string]any{
						"Kind":       map[string]any{"type": "string", "enum": []string{"user", "department", "group"}},
						"SubjectID":  map[string]any{"type": "string"},
						"TargetKind": map[string]any{"type": "string", "enum": []string{"resource", "group"}},
						"ResourceID": map[string]any{"type": "string"},
						"ExpiresAt":  map[string]any{"type": "string", "format": "date-time"},
					},
					"required": []string{"Kind", "SubjectID", "ResourceID"},
				},
				"SimulateRequest": map[string]any{
					"type": "object",
					"properties": map[string]any{
						"UserID":   map[string]any{"type": "string"},
						"TargetIP": map[string]any{"type": "string", "description": "IPv4 or IPv6 address"},
						"Protocol": map[string]any{"type": "string", "enum": []string{"", "tcp", "udp", "icmp"}},
						"Port":     map[string]any{"type": "integer"},
						"SourceIP": map[string]any{"type": "string"},
					},
					"required": []string{"UserID", "TargetIP"},
				},
			},
		},
		"paths": map[string]any{
			"/api/state": map[string]any{
				"get": op("Platform", "Read module-clipped management state", "any admin module", nil, "Current clipped state"),
			},
			"/api/overview": map[string]any{
				"get": op("Platform", "Read host telemetry and RBAC-clipped service overview", "any admin module", nil, "System overview snapshot"),
			},
			"/api/openapi.json": map[string]any{
				"get": op("Platform", "Read OpenAPI 3.1 specification", "any admin module", nil, "OpenAPI 3.1 JSON"),
			},
			"/api/resources": map[string]any{
				"post": op("Access", "Create IPv4/IPv6/FQDN network resource", "resources", map[string]any{"$ref": "#/components/schemas/ResourceRequest"}, "Created & published"),
			},
			"/api/resources/{id}": map[string]any{
				"put":    op("Access", "Update network resource", "resources", map[string]any{"$ref": "#/components/schemas/ResourceRequest"}, "Updated & published"),
				"delete": op("Access", "Delete network resource", "resources", nil, "Deleted & published"),
			},
			"/api/grants": map[string]any{
				"post":   op("Access", "Grant resource or group access", "resources", map[string]any{"$ref": "#/components/schemas/GrantRequest"}, "Granted & published"),
				"delete": op("Access", "Revoke resource or group access", "resources", map[string]any{"$ref": "#/components/schemas/GrantRequest"}, "Revoked & published"),
			},
			"/api/policy/simulate": map[string]any{
				"post": op("Access", "Simulate firewall access decision for user and IPv4/IPv6 target", "resources", map[string]any{"$ref": "#/components/schemas/SimulateRequest"}, "Simulation result"),
			},
			"/api/fqdn/refresh": map[string]any{
				"post": op("Access", "Trigger immediate FQDN DNS refresh", "resources", nil, "FQDN refresh summary"),
			},
			"/api/users": map[string]any{
				"post": op("Identity", "Create local user account", "accounts", map[string]any{"type": "object"}, "User created"),
			},
			"/api/users/{id}": map[string]any{
				"get":    op("Identity", "Read user detail & grants", "accounts", nil, "User details"),
				"patch":  op("Identity", "Enable/disable or update user", "accounts", map[string]any{"type": "object"}, "User updated"),
				"delete": op("Identity", "Delete user and revoke VPN credentials", "accounts", nil, "User deleted"),
			},
			"/api/sessions": map[string]any{
				"get": op("Observability", "List live OpenVPN sessions", "sessions", nil, "Live sessions"),
			},
			"/api/flow-logs": map[string]any{
				"get": op("Observability", "Query aggregated NFLOG L3/L4 flow logs", "sessions or audit", nil, "Paged flow logs"),
			},
			"/api/anomalies": map[string]any{
				"get": op("Observability", "List behavioral security anomalies", "sessions or audit", nil, "Anomaly list"),
			},
			"/api/audit": map[string]any{
				"get": op("Observability", "Query administrative audit log", "audit", nil, "Paged audit events"),
			},
			"/api/publish": map[string]any{
				"post": op("Gateway", "Force publish latest desired policy snapshot", "any management module", nil, "Publish status"),
			},
			"/api/me": map[string]any{
				"get": op("Personal Sync", "Read current user authorized resources and VPN readiness", "personal_sync or session", nil, "MyVPN snapshot"),
			},
			"/api/me/devices": map[string]any{
				"get":  op("Personal Sync", "List current user devices and cert/route status", "personal_sync or session", nil, "Device list"),
				"post": op("Personal Sync", "Issue or re-download named OpenVPN/WireGuard device profile", "personal_sync or session", map[string]any{"type": "object"}, "Profile delivery"),
			},
			"/api/me/profile": map[string]any{
				"post": op("Personal Sync", "Download/renew default OpenVPN profile", "personal_sync or session", nil, "OpenVPN .ovpn profile"),
			},
			"/api/me/wireguard/profile": map[string]any{
				"post": op("Personal Sync", "Download/refresh WireGuard profile with latest AllowedIPs", "personal_sync or session", nil, "WireGuard .conf profile"),
			},
			"/api/edge/sni-mux": map[string]any{
				"get": op("Edge", "Read port-443 TLS SNI multiplexer configuration", "vpn", nil, "SNI mux configuration"),
				"put": op("Edge", "Update port-443 TLS SNI multiplexer configuration", "vpn", map[string]any{"type": "object"}, "Updated & published"),
			},
			"/api/edge/sni-mux/test": map[string]any{
				"post": op("Edge", "Simulate SNI hostname routing on port 443", "vpn", map[string]any{"type": "object"}, "SNI match decision"),
			},
			"/api/edge/sni-routes": map[string]any{
				"get":  op("Edge", "List L4 TLS SNI passthrough routes", "vpn", nil, "SNI route list"),
				"post": op("Edge", "Create L4 TLS SNI passthrough route", "vpn", map[string]any{"type": "object"}, "Created & published"),
			},
			"/api/edge/sni-routes/{id}": map[string]any{
				"put":    op("Edge", "Update L4 TLS SNI passthrough route", "vpn", map[string]any{"type": "object"}, "Updated & published"),
				"delete": op("Edge", "Delete L4 TLS SNI passthrough route", "vpn", nil, "Deleted & published"),
			},
			"/api/edge/tunnels/policy": map[string]any{
				"get": op("Edge", "Read global outbound reverse tunnel safety policy", "superadmin", nil, "Edge tunnel policy"),
				"put": op("Edge", "Update global AllowPublicTunnels kill-switch and port range", "superadmin", map[string]any{"type": "object"}, "Policy updated"),
			},
			"/api/edge/connectors": map[string]any{
				"get":  op("Edge", "List outbound reverse tunnel connectors with live hub status", "sites", nil, "Connector list"),
				"post": op("Edge", "Register new outbound connector and issue one-time gax_cn_* token", "sites", map[string]any{"type": "object"}, "Issued connector"),
			},
			"/api/edge/connectors/{id}": map[string]any{
				"delete": op("Edge", "Delete outbound connector and disconnect live session", "sites", nil, "Deleted"),
			},
			"/api/edge/connectors/{id}/rotate": map[string]any{
				"post": op("Edge", "Rotate connector token and disconnect stale session", "sites", nil, "Rotated connector token"),
			},
			"/api/edge/tunnel-services": map[string]any{
				"get":  op("Edge", "List published L7/L4 reverse tunnel services", "sites", nil, "Tunnel service list"),
				"post": op("Edge", "Publish L7/L4 reverse tunnel service and sync connector allowlist", "sites", map[string]any{"type": "object"}, "Published service"),
			},
			"/api/edge/tunnel-services/{id}": map[string]any{
				"put":    op("Edge", "Update reverse tunnel service and sync connector allowlist", "sites", map[string]any{"type": "object"}, "Updated service"),
				"delete": op("Edge", "Delete reverse tunnel service and revoke connector allowlist target", "sites", nil, "Deleted"),
			},
			"/api/edge/proxy/config": map[string]any{
				"get": op("Edge", "Read zero-trust managed HTTP CONNECT / SOCKS5 proxy configuration", "vpn", nil, "Managed proxy config"),
				"put": op("Edge", "Update and hot-reload managed HTTP CONNECT / SOCKS5 proxy", "vpn", map[string]any{"type": "object"}, "Updated proxy config"),
			},
			"/api/edge/access-logs": map[string]any{
				"get": op("Edge", "Query edge reverse tunnel and managed proxy access audit logs", "vpn or sessions or audit", nil, "Edge access logs"),
			},
			"/api/me/tunnels": map[string]any{
				"get": op("Personal Sync", "List current user authorized L4/L7 reverse tunnel services", "personal_sync or session", nil, "Authorized tunnel list"),
			},
			"/api/me/tunnels/{id}/forward": map[string]any{
				"get": op("Personal Sync", "Open zero-trust L4 reverse tunnel WebSocket stream for a personal CLI forward", "personal_sync or session", nil, "WebSocket 101 binary stream"),
			},
			"/api/me/proxy": map[string]any{
				"get": op("Personal Sync", "Read managed HTTP/SOCKS5 proxy endpoints for personal CLI usage", "personal_sync or session", nil, "Personal proxy info"),
			},
			"/api/sdwan/mesh": map[string]any{
				"get": op("SD-WAN", "Read Gateway-to-Gateway wg-mesh backbone configuration", "vpn", nil, "Mesh backbone config"),
				"put": op("SD-WAN", "Update and publish wg-mesh backbone configuration", "vpn", map[string]any{"type": "object"}, "Updated & published"),
			},
			"/api/sdwan/topology": map[string]any{
				"get": op("SD-WAN", "Read live multi-gateway mesh node and link quality topology", "vpn or sessions", nil, "Mesh topology view"),
			},
			"/api/sdwan/exits": map[string]any{
				"get":  op("SD-WAN", "List named public-egress Exit Profiles", "vpn", nil, "Exit profile list"),
				"post": op("SD-WAN", "Create named Exit Profile with unique fwmark and Linux routing table", "vpn", map[string]any{"type": "object"}, "Created & published"),
			},
			"/api/sdwan/exits/{id}": map[string]any{
				"put":    op("SD-WAN", "Update named Exit Profile", "vpn", map[string]any{"type": "object"}, "Updated & published"),
				"delete": op("SD-WAN", "Delete unused named Exit Profile", "vpn", nil, "Deleted & published"),
			},
			"/api/sdwan/pbr-rules": map[string]any{
				"get":  op("SD-WAN", "List priority-ordered egress Policy-Based Routing rules", "vpn", nil, "PBR rule list"),
				"post": op("SD-WAN", "Create egress Policy-Based Routing rule", "vpn", map[string]any{"type": "object"}, "Created & published"),
			},
			"/api/sdwan/pbr-rules/{id}": map[string]any{
				"put":    op("SD-WAN", "Update egress Policy-Based Routing rule", "vpn", map[string]any{"type": "object"}, "Updated & published"),
				"delete": op("SD-WAN", "Delete egress Policy-Based Routing rule", "vpn", nil, "Deleted & published"),
			},
			"/api/sdwan/pbr/simulate": map[string]any{
				"post": op("SD-WAN", "Simulate egress PBR routing and private-prefix bypass for a domain or IP", "vpn", map[string]any{"type": "object"}, "Egress routing simulation"),
			},
			"/api/sdwan/sla/policy": map[string]any{
				"get": op("SD-WAN", "Read active link quality SLA thresholds and hysteresis cooldown policy", "vpn", nil, "SLA policy"),
				"put": op("SD-WAN", "Update SLA probing thresholds and hysteresis cooldown policy", "vpn", map[string]any{"type": "object"}, "Updated SLA policy"),
			},
			"/api/sdwan/sla/quality": map[string]any{
				"get": op("SD-WAN", "Query recent gateway link quality RTT/jitter/loss samples", "vpn or sessions or audit", nil, "Link quality samples"),
			},
			"/api/sdwan/sla/events": map[string]any{
				"get": op("SD-WAN", "Query recent SD-WAN automatic and manual failover audit events", "vpn or sessions or audit", nil, "Failover event list"),
			},
			"/api/sdwan/sla/failover": map[string]any{
				"post": op("SD-WAN", "Record or trigger a controlled SD-WAN route failover event", "vpn", map[string]any{"type": "object"}, "Failover recorded"),
			},
		},
	}
}
