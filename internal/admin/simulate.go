package admin

import (
	"context"
	"net/http"
	"net/netip"

	"github.com/goairix/openvpn/internal/domain"
	"github.com/goairix/openvpn/internal/publish"
)

type publisherIsolationReader struct {
	publisher *publish.Publisher
}

func (p publisherIsolationReader) ReadIsolated(ctx context.Context) ([]netip.Addr, error) {
	status, err := p.publisher.Status(ctx)
	if err != nil {
		return nil, err
	}
	return status.Isolated, nil
}

func (a *app) simulatePolicy(w http.ResponseWriter, r *http.Request) {
	caller := principal(r)
	a.simulateHandler.Simulate(w, r, caller.IsSuperAdmin(), caller.Can(domain.ModuleAccounts))
}
