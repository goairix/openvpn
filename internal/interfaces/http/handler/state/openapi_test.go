package state_test

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	statehandler "github.com/goairix/openvpn/internal/interfaces/http/handler/state"
)

func TestOpenAPISpecValidJSONAndRequiredPaths(t *testing.T) {
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/api/openapi.json", nil)
	statehandler.OpenAPISpec(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", rec.Code)
	}
	var doc map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &doc); err != nil {
		t.Fatalf("invalid OpenAPI JSON: %v", err)
	}
	if doc["openapi"] != "3.1.0" {
		t.Fatalf("unexpected openapi version: %v", doc["openapi"])
	}
	paths, ok := doc["paths"].(map[string]any)
	if !ok {
		t.Fatalf("missing paths object")
	}
	for _, want := range []string{
		"/api/resources", "/api/grants", "/api/policy/simulate", "/api/me", "/api/me/devices",
		"/api/edge/sni-mux", "/api/edge/sni-routes", "/api/edge/connectors",
		"/api/edge/tunnel-services", "/api/edge/proxy/config", "/api/edge/access-logs",
		"/api/me/tunnels", "/api/me/proxy",
		"/api/sdwan/mesh", "/api/sdwan/topology", "/api/sdwan/exits",
		"/api/sdwan/pbr-rules", "/api/sdwan/pbr/simulate",
		"/api/sdwan/sla/policy", "/api/sdwan/sla/quality", "/api/sdwan/sla/events",
	} {
		if _, exists := paths[want]; !exists {
			t.Fatalf("OpenAPI spec missing path %s", want)
		}
	}
}
