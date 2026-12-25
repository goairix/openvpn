package coordinator

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"

	obsmodel "github.com/goairix/openvpn/internal/domain/observability/model"
	"github.com/goairix/openvpn/internal/infrastructure/pkg/sysmetrics"
	dataplane "github.com/goairix/openvpn/internal/infrastructure/runtime/firewall"
)

// RegisterNetMetrics exposes the read-only /net-metrics endpoint on the gateway Unix socket
// so split-container admin instances can display real VPN gateway interfaces and throughput.
func RegisterNetMetrics(mux *http.ServeMux, collector *sysmetrics.Collector) {
	mux.HandleFunc("GET /net-metrics", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "no-store")
		if collector == nil {
			_ = json.NewEncoder(w).Encode(obsmodel.GatewayNetworkOverlay{
				Interfaces: []obsmodel.NetworkInterfaceItem{},
			})
			return
		}
		netOv, items := collector.ReadNetwork(r.Context())
		if items == nil {
			items = []obsmodel.NetworkInterfaceItem{}
		}
		_ = json.NewEncoder(w).Encode(obsmodel.GatewayNetworkOverlay{
			Network:    netOv,
			Interfaces: items,
		})
	})
}

// ReadNetMetrics fetches gateway-namespace network metrics over the local Unix socket client.
func ReadNetMetrics(ctx context.Context, client *dataplane.Client) (obsmodel.GatewayNetworkOverlay, error) {
	if client == nil {
		return obsmodel.GatewayNetworkOverlay{}, errors.New("gateway client unavailable")
	}
	var out obsmodel.GatewayNetworkOverlay
	err := client.Do(ctx, http.MethodGet, "/net-metrics", nil, &out)
	return out, err
}
