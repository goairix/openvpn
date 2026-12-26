package snimux

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"time"

	netmodel "github.com/goairix/openvpn/internal/domain/network/model"
)

// ConnectorDialer dials an internal target behind an outbound EdgeConnector.
type ConnectorDialer func(ctx context.Context, connectorID, routeID, targetAddr string) (net.Conn, error)

// NewSafeDialer returns a DialerFunc that blocks SSRF and DNS rebinding to cloud metadata,
// link-local, unspecified, multicast, and (for direct targets) loopback addresses.
func NewSafeDialer(timeout time.Duration, connectorDialer ConnectorDialer) DialerFunc {
	if timeout <= 0 {
		timeout = DefaultDialTimeout
	}
	baseDialer := &net.Dialer{Timeout: timeout}
	return func(ctx context.Context, target RouteTarget) (net.Conn, error) {
		switch target.TargetKind {
		case netmodel.SNITargetConnector:
			if connectorDialer == nil {
				return nil, fmt.Errorf("snimux: connector dialer unavailable for %s", target.ConnectorID)
			}
			return connectorDialer(ctx, target.ConnectorID, target.ID, target.TargetAddr)
		case netmodel.SNITargetLocalWSTunnel, netmodel.SNITargetLocalOpenVPN:
			return dialChecked(ctx, baseDialer, target.TargetAddr, true)
		default:
			return dialChecked(ctx, baseDialer, target.TargetAddr, false)
		}
	}
}

func dialChecked(ctx context.Context, d *net.Dialer, targetAddr string, requireLoopback bool) (net.Conn, error) {
	host, portStr, err := net.SplitHostPort(strings.TrimSpace(targetAddr))
	if err != nil {
		return nil, fmt.Errorf("snimux: invalid target address %q: %w", targetAddr, err)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 1 || port > 65535 {
		return nil, fmt.Errorf("snimux: invalid target port %q", portStr)
	}
	if ip, err := netip.ParseAddr(host); err == nil {
		ip = ip.Unmap()
		if requireLoopback {
			if !ip.IsLoopback() {
				return nil, fmt.Errorf("snimux: local tunnel target must be loopback, got %s", ip)
			}
		} else if !netmodel.IsSafeEdgeTargetIP(ip, false) {
			return nil, fmt.Errorf("snimux: blocked unsafe target IP %s", ip)
		}
		return d.DialContext(ctx, "tcp", net.JoinHostPort(ip.String(), portStr))
	}

	ips, err := net.DefaultResolver.LookupNetIP(ctx, "ip", host)
	if err != nil || len(ips) == 0 {
		return nil, fmt.Errorf("snimux: resolve %q: %w", host, err)
	}
	var lastErr error
	for _, raw := range ips {
		ip := raw.Unmap()
		if requireLoopback {
			if !ip.IsLoopback() {
				continue
			}
		} else if !netmodel.IsSafeEdgeTargetIP(ip, false) {
			return nil, fmt.Errorf("snimux: blocked unsafe resolved IP %s for %s", ip, host)
		}
		conn, dialErr := d.DialContext(ctx, "tcp", net.JoinHostPort(ip.String(), portStr))
		if dialErr == nil {
			return conn, nil
		}
		lastErr = dialErr
	}
	if lastErr != nil {
		return nil, lastErr
	}
	return nil, fmt.Errorf("snimux: no permitted IP address for %q", host)
}

// CompileTargets converts domain SNI mux config and routes into runtime RouteTargets.
func CompileTargets(cfg netmodel.SNIMuxConfig, routes []netmodel.TLSPassthroughRoute) []RouteTarget {
	out := make([]RouteTarget, 0, len(routes))
	for _, r := range routes {
		if !r.Enabled {
			continue
		}
		targetAddr := strings.TrimSpace(r.TargetAddr)
		if targetAddr == "" {
			switch r.TargetKind {
			case netmodel.SNITargetLocalWSTunnel:
				targetAddr = cfg.LocalWSTunnelAddr
			case netmodel.SNITargetLocalOpenVPN:
				targetAddr = cfg.LocalOpenVPNAddr
			}
		}
		if targetAddr == "" {
			continue
		}
		cidrs := make([]netip.Prefix, 0, len(r.AllowedCIDRs))
		denyAll := false
		for _, raw := range r.AllowedCIDRs {
			if p, err := netip.ParsePrefix(strings.TrimSpace(raw)); err == nil {
				cidrs = append(cidrs, p)
			}
		}
		if len(r.AllowedCIDRs) > 0 && len(cidrs) == 0 {
			denyAll = true
		}
		out = append(out, RouteTarget{
			ID:             r.ID,
			Name:           r.Name,
			SNIHost:        r.SNIHost,
			TargetKind:     r.TargetKind,
			TargetAddr:     targetAddr,
			ConnectorID:    r.ConnectorID,
			AllowedCIDRs:   cidrs,
			DenyAll:        denyAll,
			MaxConnections: r.MaxConnections,
			Enabled:        true,
		})
	}
	return out
}
