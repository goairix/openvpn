package runtimevpn

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"openvpn-management/internal/domain"
	"openvpn-management/internal/gateway"
	"openvpn-management/internal/instance"
	"os"
	"path/filepath"
	"reflect"
)

func (r *Runtime) readSites() ([]domain.SitePolicy, error) {
	var sites []domain.SitePolicy
	data, err := os.ReadFile(filepath.Join(r.dir, "sites.json"))
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	err = json.Unmarshal(data, &sites)
	return sites, err
}
func (r *Runtime) siteRoutes() ([]netip.Prefix, error) {
	sites, err := r.readSites()
	var routes []netip.Prefix
	for _, s := range sites {
		routes = append(routes, s.Prefixes...)
	}
	return routes, err
}

// PrepareSites runs inside policy publication; a durable marker keeps failures paused across retries.
func (r *Runtime) PrepareSites(ctx context.Context, snapshot domain.Snapshot, barrier func(context.Context, bool) error) (bool, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	old, err := r.readSites()
	if err != nil {
		return false, err
	}
	marker := filepath.Join(r.dir, "sites.pending")
	_, pending := os.Stat(marker)
	if reflect.DeepEqual(old, snapshot.Sites) && errors.Is(pending, os.ErrNotExist) {
		return false, nil
	}
	if len(old) == 0 && len(snapshot.Sites) == 0 && errors.Is(pending, os.ErrNotExist) {
		return false, nil
	}
	if err = barrier(ctx, true); err != nil {
		return false, err
	}
	if err = instance.WriteFile(marker, []byte("pending\n"), 0600); err != nil {
		return true, err
	}
	config, err := instance.ReadConfig(r.dir)
	if err != nil {
		return true, err
	}
	m := net.CIDRMask(config.TunnelNetwork.Bits(), 32)
	mask := fmt.Sprintf("%d.%d.%d.%d", m[0], m[1], m[2], m[3])
	wanted := make(map[string]bool)
	for _, s := range snapshot.Sites {
		wanted[s.DeviceID] = true
		if !deviceID.MatchString(s.DeviceID) || !config.TunnelNetwork.Contains(s.TunnelIP) {
			return true, fmt.Errorf("invalid site credential")
		}
		d := gateway.DeviceConfig{ID: s.DeviceID, CommonName: s.DeviceID, TunnelIP: s.TunnelIP, SitePrefixes: s.Prefixes}
		// Issuance creates the binding first; publication cannot manufacture a certificate identity.
		if _, err = os.Stat(filepath.Join(r.dir, "ccd", s.DeviceID)); err != nil {
			return true, err
		}
		if err = validateBinding(filepath.Join(r.dir, "ccd"), d); err != nil {
			return true, err
		}
		if err = instance.WriteFile(filepath.Join(r.dir, "ccd", s.DeviceID), []byte(d.Binding(mask)), 0600); err != nil {
			return true, err
		}
	}
	for _, s := range old {
		if !wanted[s.DeviceID] {
			if err = os.Remove(filepath.Join(r.dir, "ccd", s.DeviceID)); err != nil && !errors.Is(err, os.ErrNotExist) {
				return true, err
			}
		}
	}
	body, err := json.Marshal(snapshot.Sites)
	if err != nil {
		return true, err
	}
	if err = instance.WriteFile(filepath.Join(r.dir, "sites.json"), body, 0600); err != nil {
		return true, err
	}
	// A failed restart can roll server.conf back; retain the marker and barrier for reconciliation.
	return true, r.instance.PublishConfig(ctx, config)
}

// CompleteSites only releases the routing barrier after the policy was confirmed in the kernel.
func (r *Runtime) CompleteSites(ctx context.Context, barrier func(context.Context, bool) error) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if err := barrier(ctx, false); err != nil {
		return err
	}
	err := os.Remove(filepath.Join(r.dir, "sites.pending"))
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	return err
}
