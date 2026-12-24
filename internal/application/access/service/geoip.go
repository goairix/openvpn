package service

import (
	"context"
	"fmt"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"

	accesserr "github.com/goairix/openvpn/internal/domain/access/errors"
	accessmodel "github.com/goairix/openvpn/internal/domain/access/model"
	accessrepo "github.com/goairix/openvpn/internal/domain/access/repository"
	accesssvc "github.com/goairix/openvpn/internal/domain/access/service"
	sharedport "github.com/goairix/openvpn/internal/domain/shared/port"
)

// MaxGeoIPImportBytes bounds the uploaded offline GeoIP CSV/TSV payload (8 MiB).
const MaxGeoIPImportBytes = 8 << 20

// AuditRecorder appends lightweight audit rows without mutating policy state.
type AuditRecorder interface {
	RecordAudit(ctx context.Context, actor, action string) error
}

// GeoIPService manages offline CIDR-to-country mappings and lock-free in-memory lookups.
type GeoIPService struct {
	repo   accessrepo.GeoIPRepository
	audit  AuditRecorder
	clock  sharedport.Clock
	loadMu sync.Mutex
	loaded atomic.Bool

	matcher atomic.Pointer[accesssvc.GeoIPMatcher]
	status  atomic.Pointer[accessmodel.GeoIPStatus]
}

// NewGeoIPService constructs a GeoIPService.
func NewGeoIPService(
	repo accessrepo.GeoIPRepository,
	audit AuditRecorder,
	clock sharedport.Clock,
) *GeoIPService {
	s := &GeoIPService{
		repo:  repo,
		audit: audit,
		clock: clock,
	}
	s.matcher.Store(accesssvc.NewGeoIPMatcher(nil))
	empty := accessmodel.GeoIPStatus{}
	s.status.Store(&empty)
	return s
}

func (s *GeoIPService) ensureLoaded(ctx context.Context) error {
	if s.loaded.Load() || s.repo == nil {
		return nil
	}
	s.loadMu.Lock()
	defer s.loadMu.Unlock()
	if s.loaded.Load() {
		return nil
	}
	ranges, st, err := s.repo.LoadAll(ctx)
	if err != nil {
		return err
	}
	s.matcher.Store(accesssvc.NewGeoIPMatcher(ranges))
	s.status.Store(&st)
	s.loaded.Store(true)
	return nil
}

// Lookup returns the ISO 3166-1 alpha-2 country code for ip using the lock-free in-memory matcher.
func (s *GeoIPService) Lookup(ip netip.Addr) string {
	if s == nil {
		return ""
	}
	if !s.loaded.Load() && s.repo != nil {
		_ = s.ensureLoaded(context.Background())
	}
	m := s.matcher.Load()
	if m == nil {
		return ""
	}
	return m.Lookup(ip)
}

// Status returns metadata about the currently loaded offline GeoIP database.
func (s *GeoIPService) Status(ctx context.Context) (accessmodel.GeoIPStatus, error) {
	if err := s.ensureLoaded(ctx); err != nil {
		return accessmodel.GeoIPStatus{}, err
	}
	if st := s.status.Load(); st != nil {
		return *st, nil
	}
	return accessmodel.GeoIPStatus{}, nil
}

// ImportCSV validates, persists, and hot-reloads an offline CIDR,COUNTRY_CODE table.
func (s *GeoIPService) ImportCSV(ctx context.Context, actorID, rawCSV string) (accessmodel.GeoIPStatus, error) {
	if len(rawCSV) > MaxGeoIPImportBytes {
		return accessmodel.GeoIPStatus{}, accesserr.ErrInvalidGeoIP.WithMessage("离线地域 IP 文件大小不能超过 8 MiB")
	}
	ranges, err := accesssvc.ParseGeoIPCSV(rawCSV)
	if err != nil {
		return accessmodel.GeoIPStatus{}, err
	}
	st, err := s.repo.ReplaceAll(ctx, ranges, s.clock.Now().UTC())
	if err != nil {
		return accessmodel.GeoIPStatus{}, err
	}
	s.matcher.Store(accesssvc.NewGeoIPMatcher(ranges))
	s.status.Store(&st)
	s.loaded.Store(true)
	if s.audit != nil {
		_ = s.audit.RecordAudit(ctx, actorID, fmt.Sprintf("geoip.import count=%d countries=%d", st.TotalRanges, st.Countries))
	}
	return st, nil
}

// LookupIP parses a textual IP address and resolves its country code from the offline database.
func (s *GeoIPService) LookupIP(ctx context.Context, rawIP string) (string, error) {
	addr, err := netip.ParseAddr(strings.TrimSpace(rawIP))
	if err != nil {
		return "", accesserr.ErrInvalidTargetIP.WithMessage("请输入有效的 IP 地址")
	}
	if err := s.ensureLoaded(ctx); err != nil {
		return "", err
	}
	return s.Lookup(addr), nil
}
