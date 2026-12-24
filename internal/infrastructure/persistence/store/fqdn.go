package store

import (
	"context"
	"net/netip"
	"time"

	accessmodel "github.com/goairix/openvpn/internal/domain/access/model"
)

// LoadActiveFQDNResolutions returns all FQDN resolutions whose grace_until > now.
func (s *Store) LoadActiveFQDNResolutions(ctx context.Context, now time.Time) ([]accessmodel.FQDNResolution, error) {
	nowStr := formatSessionTime(now.UTC())
	rows, err := s.db.QueryContext(ctx, s.bind(`
		SELECT gateway_id, domain, ip, resolved_at, grace_until
		FROM fqdn_resolutions
		WHERE grace_until > ?
		ORDER BY domain, ip
	`), nowStr)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]accessmodel.FQDNResolution, 0)
	for rows.Next() {
		var gw, dom, ipStr, resStr, graceStr string
		if err := rows.Scan(&gw, &dom, &ipStr, &resStr, &graceStr); err != nil {
			return nil, err
		}
		ip, err := netip.ParseAddr(ipStr)
		if err != nil {
			continue
		}
		resAt, _ := time.Parse(time.RFC3339Nano, resStr)
		graceAt, _ := time.Parse(time.RFC3339Nano, graceStr)
		out = append(out, accessmodel.FQDNResolution{
			GatewayID:  gw,
			Domain:     dom,
			IP:         ip.Unmap(),
			ResolvedAt: resAt.UTC(),
			GraceUntil: graceAt.UTC(),
		})
	}
	return out, rows.Err()
}

// UpsertFQDNResolutions records freshly resolved IPv4 addresses for domain, extending their grace window.
func (s *Store) UpsertFQDNResolutions(ctx context.Context, dom string, ips []netip.Addr, resolvedAt, graceUntil time.Time) error {
	if len(ips) == 0 {
		return nil
	}
	resStr := formatSessionTime(resolvedAt.UTC())
	graceStr := formatSessionTime(graceUntil.UTC())
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	stmt, err := tx.PrepareContext(ctx, s.bind(`
		INSERT INTO fqdn_resolutions (gateway_id, domain, ip, resolved_at, grace_until)
		VALUES ('default', ?, ?, ?, ?)
		ON CONFLICT(gateway_id, domain, ip) DO UPDATE SET
			resolved_at = excluded.resolved_at,
			grace_until = excluded.grace_until
	`))
	if err != nil {
		return err
	}
	defer stmt.Close()
	for _, ip := range ips {
		if _, err := stmt.ExecContext(ctx, dom, ip.Unmap().String(), resStr, graceStr); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// PruneExpiredFQDNResolutions removes stale resolutions whose grace_until <= now.
func (s *Store) PruneExpiredFQDNResolutions(ctx context.Context, now time.Time) error {
	_, err := s.db.ExecContext(ctx, s.bind("DELETE FROM fqdn_resolutions WHERE grace_until <= ?"), formatSessionTime(now.UTC()))
	return err
}
