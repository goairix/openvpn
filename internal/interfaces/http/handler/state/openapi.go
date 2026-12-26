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
			"version":     "1.2.0",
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
		},
	}
}
