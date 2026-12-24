package repository

import (
	"context"
	"time"

	"github.com/goairix/openvpn/internal/domain/access/model"
)

// GeoIPRepository persists offline CIDR-to-country mappings for conditional access.
type GeoIPRepository interface {
	LoadAll(ctx context.Context) ([]model.GeoIPRange, model.GeoIPStatus, error)
	ReplaceAll(ctx context.Context, ranges []model.GeoIPRange, updatedAt time.Time) (model.GeoIPStatus, error)
}
