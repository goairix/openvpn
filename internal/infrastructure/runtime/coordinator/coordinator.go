// Package gateway coordinates both protocol adapters under the firewall publication lock.
package coordinator

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"

	domain "github.com/goairix/openvpn/internal/infrastructure/persistence/statedoc"
	dataplane "github.com/goairix/openvpn/internal/infrastructure/runtime/firewall"
	"github.com/goairix/openvpn/internal/infrastructure/runtime/instance"
	"github.com/goairix/openvpn/internal/infrastructure/runtime/vpn"
	"github.com/goairix/openvpn/internal/infrastructure/runtime/wireguard"
)

// Coordinator callbacks execute only behind Firewall's lock; they must not reacquire it.
type Coordinator struct {
	mu                sync.Mutex
	dir               string
	barrier           func(context.Context, bool) error
	prepareVPN        func(context.Context, domain.Snapshot) (bool, error)
	completeVPN       func(context.Context) error
	verifyVPN         func(context.Context, domain.Snapshot) error
	applyWG, verifyWG func(context.Context, *domain.WireGuardPolicy) error
}
type record struct {
	Snapshot domain.Snapshot
	Phase    string
} // Phase is prepared/verified/complete; anything else remains blocked.
func Open(root string, openVPN *vpn.Runtime, wg *wireguard.Runtime, barrier func(context.Context, bool) error) (*Coordinator, error) {
	if err := os.MkdirAll(root, 0700); err != nil {
		return nil, err
	}
	// Site callbacks can request a barrier, but only the coordinator may release it.
	keepBarrier := func(ctx context.Context, on bool) error {
		if on {
			return barrier(ctx, true)
		}
		return nil
	}
	return &Coordinator{dir: root, barrier: barrier, prepareVPN: func(ctx context.Context, s domain.Snapshot) (bool, error) {
		changed, err := openVPN.PrepareSites(ctx, s, keepBarrier)
		if err != nil || changed {
			return changed, err
		}
		if err = openVPN.VerifySites(ctx, s); err != nil {
			return openVPN.RecoverSites(ctx, s, keepBarrier)
		}
		return false, nil
	}, completeVPN: func(ctx context.Context) error { return openVPN.CompleteSites(ctx, keepBarrier) }, verifyVPN: openVPN.VerifySites, applyWG: wg.Apply, verifyWG: wg.Verify}, nil
}
func (c *Coordinator) load() (record, error) {
	var r record
	data, err := os.ReadFile(filepath.Join(c.dir, "publication.json"))
	if err != nil {
		return r, err
	}
	err = json.Unmarshal(data, &r)
	return r, err
}
func (c *Coordinator) save(r record) error {
	data, err := json.Marshal(r)
	if err != nil {
		return err
	}
	return instance.WriteFile(filepath.Join(c.dir, "publication.json"), data, 0600)
}
func (c *Coordinator) verify(ctx context.Context, s domain.Snapshot) error {
	if err := c.verifyWG(ctx, s.WireGuard); err != nil {
		return err
	}
	return c.verifyVPN(ctx, s)
}
func (c *Coordinator) Prepare(ctx context.Context, s domain.Snapshot) (bool, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	digest, err := dataplane.SnapshotDigest(s)
	if err != nil {
		return false, err
	}
	old, err := c.load()
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return false, err
	}
	if err == nil {
		oldDigest, e := dataplane.SnapshotDigest(old.Snapshot)
		if e != nil {
			return false, e
		}
		if old.Snapshot.Version > s.Version || old.Snapshot.Version == s.Version && oldDigest != digest {
			return false, fmt.Errorf("stale or conflicting runtime publication")
		}
		if old.Phase == "complete" && oldDigest == digest && c.verify(ctx, s) == nil {
			return false, nil
		}
	}
	if err = c.barrier(ctx, true); err != nil {
		return true, err
	}
	next := record{Snapshot: s, Phase: "pending"}
	if err = c.save(next); err != nil {
		return true, err
	}
	if _, err = c.prepareVPN(ctx, s); err != nil {
		return true, err
	}
	if err = c.verifyWG(ctx, s.WireGuard); err != nil {
		if err = c.applyWG(ctx, s.WireGuard); err != nil {
			return true, err
		}
	}
	next.Phase = "prepared"
	return true, c.save(next)
}

// Complete is called only after nftables confirms the same snapshot version and digest.
func (c *Coordinator) Complete(ctx context.Context) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	r, err := c.load()
	if err != nil {
		return err
	}
	if err = c.verify(ctx, r.Snapshot); err != nil {
		return err
	}
	if err = c.completeVPN(ctx); err != nil {
		return err
	}
	r.Phase = "verified"
	if err = c.save(r); err != nil {
		return err
	}
	if err = c.barrier(ctx, false); err != nil {
		return err
	}
	r.Phase = "complete"
	if err = c.save(r); err != nil {
		return errors.Join(err, c.barrier(context.WithoutCancel(ctx), true))
	}
	return nil
}

// Status rechecks live public state; a durable success receipt alone is not proof of enforcement.
func (c *Coordinator) Status(ctx context.Context) (dataplane.RuntimeStatus, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	r, err := c.load()
	if errors.Is(err, os.ErrNotExist) {
		return dataplane.RuntimeStatus{Pending: true}, nil
	}
	if err != nil {
		return dataplane.RuntimeStatus{Pending: true}, err
	}
	digest, err := dataplane.SnapshotDigest(r.Snapshot)
	if err != nil {
		return dataplane.RuntimeStatus{Pending: true}, err
	}
	return dataplane.RuntimeStatus{Version: r.Snapshot.Version, Digest: digest, Pending: r.Phase != "complete" || c.verify(ctx, r.Snapshot) != nil}, nil
}
