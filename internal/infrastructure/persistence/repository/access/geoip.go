package access

import (
	"context"
	"time"

	accessmodel "github.com/goairix/openvpn/internal/domain/access/model"
	accessrepo "github.com/goairix/openvpn/internal/domain/access/repository"
	"github.com/goairix/openvpn/internal/infrastructure/persistence/store"
)

// GeoIPRepository adapts Store's geo_ip_ranges persistence to domain/access/repository.GeoIPRepository.
type GeoIPRepository struct {
	db *store.Store
}

var _ accessrepo.GeoIPRepository = (*GeoIPRepository)(nil)

// NewGeoIPRepository constructs a GeoIPRepository.
func NewGeoIPRepository(db *store.Store) *GeoIPRepository {
	return &GeoIPRepository{db: db}
}

func (r *GeoIPRepository) LoadAll(ctx context.Context) ([]accessmodel.GeoIPRange, accessmodel.GeoIPStatus, error) {
	return r.db.LoadGeoIPRanges(ctx)
}

func (r *GeoIPRepository) ReplaceAll(ctx context.Context, ranges []accessmodel.GeoIPRange, updatedAt time.Time) (accessmodel.GeoIPStatus, error) {
	return r.db.ReplaceGeoIPRanges(ctx, ranges, updatedAt)
}
