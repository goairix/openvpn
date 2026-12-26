package linkprobe

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	netmodel "github.com/goairix/openvpn/internal/domain/network/model"
)

func TestProberRollingLossAndEndpoint(t *testing.T) {
	p := NewProber("cn-sh-gw")
	p.SetTargets([]Target{
		{Kind: netmodel.LinkKindMesh, ID: "hk-edge-01", Addr: "43.132.45.18:51821"},
	})

	call := 0
	p.probeFn = func(_ context.Context, _ string) (time.Duration, error) {
		call++
		if call == 2 {
			return 0, errors.New("timeout")
		}
		return 30 * time.Millisecond, nil
	}

	p.ProbeOnce(context.Background())
	p.ProbeOnce(context.Background())
	samples := p.ProbeOnce(context.Background())
	if len(samples) != 1 {
		t.Fatalf("expected 1 sample, got %d", len(samples))
	}
	sm := samples[0]
	if !sm.Reachable || sm.RTTMs != 30.0 || sm.LossPct < 33.0 || sm.LossPct > 34.0 || sm.Status != "degraded" {
		t.Fatalf("unexpected rolling summary: %+v", sm)
	}

	mux := http.NewServeMux()
	p.Register(mux)
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/link-quality", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /link-quality = %d", rec.Code)
	}
	var body struct {
		Samples []netmodel.LinkQualitySample
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil || len(body.Samples) != 1 {
		t.Fatalf("unexpected /link-quality body: %s err=%v", rec.Body.String(), err)
	}
}
