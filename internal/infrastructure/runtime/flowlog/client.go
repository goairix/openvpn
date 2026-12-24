package flowlog

import (
	"context"
	"fmt"

	"github.com/goairix/openvpn/internal/infrastructure/runtime/firewall"
)

// Fetch pulls incremental aggregated flow buckets from the local gateway Unix socket.
func Fetch(ctx context.Context, gw *firewall.Client, afterSeq uint64, limit int) ([]Event, uint64, error) {
	if gw == nil {
		return nil, afterSeq, nil
	}
	if limit <= 0 {
		limit = 500
	}
	var resp BatchResponse
	path := fmt.Sprintf("/flow-logs?after=%d&limit=%d", afterSeq, limit)
	if err := gw.Do(ctx, "GET", path, nil, &resp); err != nil {
		return nil, afterSeq, err
	}
	return resp.Events, resp.LastSeq, nil
}
