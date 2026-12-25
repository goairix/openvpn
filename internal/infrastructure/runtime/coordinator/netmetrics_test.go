package coordinator

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	obsmodel "github.com/goairix/openvpn/internal/domain/observability/model"
	"github.com/goairix/openvpn/internal/infrastructure/pkg/sysmetrics"
)

func TestRegisterNetMetricsEndpoint(t *testing.T) {
	mux := http.NewServeMux()
	collector := sysmetrics.NewCollector(t.TempDir())
	RegisterNetMetrics(mux, collector)

	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/net-metrics", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", rec.Code)
	}
	var payload obsmodel.GatewayNetworkOverlay
	if err := json.Unmarshal(rec.Body.Bytes(), &payload); err != nil {
		t.Fatalf("decode net-metrics: %v", err)
	}
	if payload.Interfaces == nil {
		t.Error("expected non-nil Interfaces slice")
	}
}
