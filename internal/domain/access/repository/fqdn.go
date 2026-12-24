package repository

import (
	"context"
	"net/netip"
	"time"

	"github.com/goairix/openvpn/internal/domain/access/model"
)

// FQDNRepository persists resolved domain IPs and reads/updates FQDN configuration.
type FQDNRepository interface {
	LoadActiveResolutions(ctx context.Context, now time.Time) ([]model.FQDNResolution, error)
	UpsertResolutions(ctx context.Context, domain string, ips []netip.Addr, resolvedAt, graceUntil time.Time) error
	PruneExpiredResolutions(ctx context.Context, now time.Time) error

	ReadFQDNConfig(ctx context.Context) (model.FQDNConfig, []string, []netip.Prefix, error)
	SaveFQDNConfig(ctx context.Context, cfg model.FQDNConfig) error
}
