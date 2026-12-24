package store

import (
	"context"
	"net/netip"
	"time"

	accessmodel "github.com/goairix/openvpn/internal/domain/access/model"
)

// LoadGeoIPRanges reads all stored offline CIDR-to-country mappings and summary status.
func (s *Store) LoadGeoIPRanges(ctx context.Context) ([]accessmodel.GeoIPRange, accessmodel.GeoIPStatus, error) {
	rows, err := s.db.QueryContext(ctx, "SELECT cidr, country_code, updated_at FROM geo_ip_ranges")
	if err != nil {
		return nil, accessmodel.GeoIPStatus{}, err
	}
	defer rows.Close()

	var (
		out       []accessmodel.GeoIPRange
		countries = make(map[string]struct{})
		latestAt  string
	)
	for rows.Next() {
		var cidrStr, cc, updatedAt string
		if err := rows.Scan(&cidrStr, &cc, &updatedAt); err != nil {
			return nil, accessmodel.GeoIPStatus{}, err
		}
		prefix, err := netip.ParsePrefix(cidrStr)
		if err != nil {
			continue
		}
		out = append(out, accessmodel.GeoIPRange{Prefix: prefix.Masked(), Country: cc})
		countries[cc] = struct{}{}
		if updatedAt > latestAt {
			latestAt = updatedAt
		}
	}
	if err := rows.Err(); err != nil {
		return nil, accessmodel.GeoIPStatus{}, err
	}
	return out, accessmodel.GeoIPStatus{
		TotalRanges: len(out),
		Countries:   len(countries),
		UpdatedAt:   latestAt,
	}, nil
}

// ReplaceGeoIPRanges atomically replaces all offline GeoIP ranges in one transaction.
func (s *Store) ReplaceGeoIPRanges(ctx context.Context, ranges []accessmodel.GeoIPRange, updatedAt time.Time) (accessmodel.GeoIPStatus, error) {
	if updatedAt.IsZero() {
		updatedAt = time.Now().UTC()
	}
	ts := formatSessionTime(updatedAt.UTC())
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return accessmodel.GeoIPStatus{}, err
	}
	defer tx.Rollback()

	if _, err := tx.ExecContext(ctx, "DELETE FROM geo_ip_ranges"); err != nil {
		return accessmodel.GeoIPStatus{}, err
	}
	stmt, err := tx.PrepareContext(ctx, s.bind("INSERT INTO geo_ip_ranges (cidr, country_code, updated_at) VALUES (?, ?, ?)"))
	if err != nil {
		return accessmodel.GeoIPStatus{}, err
	}
	defer stmt.Close()

	countries := make(map[string]struct{})
	for _, r := range ranges {
		if _, err := stmt.ExecContext(ctx, r.Prefix.Masked().String(), r.Country, ts); err != nil {
			return accessmodel.GeoIPStatus{}, err
		}
		countries[r.Country] = struct{}{}
	}
	if err := tx.Commit(); err != nil {
		return accessmodel.GeoIPStatus{}, err
	}
	return accessmodel.GeoIPStatus{
		TotalRanges: len(ranges),
		Countries:   len(countries),
		UpdatedAt:   ts,
	}, nil
}
