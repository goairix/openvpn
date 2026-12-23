// Package publish reconciles desired authorization with the policy active on the gateway.
package publish

import (
	"context"
	"fmt"
	"net/netip"
	"slices"
	"sync"
	"time"

	"github.com/goairix/openvpn/internal/domain"
	"github.com/goairix/openvpn/internal/gateway"
)

// Gateway applies snapshots and reports kernel state.
type Gateway interface {
	ApplyPolicy(context.Context, gateway.Snapshot) (gateway.PolicyStatus, error)
	ReadPolicy(context.Context) (gateway.PolicyStatus, error)
	Isolate(context.Context, uint64, []netip.Addr) (gateway.PolicyStatus, error)
}

// Store supplies the desired and historical policy snapshots.
type Store interface {
	Latest(context.Context) (gateway.Snapshot, error)
	Policy(context.Context, uint64) (gateway.Snapshot, error)
}

// Result describes the observed outcome of a publish attempt.
type Result struct {
	State          string
	DesiredVersion uint64
	Active         gateway.PolicyStatus
	Err            error
}

// Publisher serializes application and recovery against a single gateway.
type Publisher struct {
	mu      sync.Mutex
	store   Store
	gateway Gateway
}

// New creates a publisher using the database and local gateway.
func New(store Store, peer Gateway) *Publisher {
	return &Publisher{store: store, gateway: peer}
}

// PublishLatest applies the latest desired policy or isolates devices losing access on failure.
func (p *Publisher) PublishLatest(ctx context.Context) Result {
	p.mu.Lock()
	defer p.mu.Unlock()
	desired, err := p.store.Latest(ctx)
	if err != nil {
		return Result{State: "failed", Err: err}
	}
	result := Result{State: "failed", DesiredVersion: desired.Version}
	digest, err := gateway.SnapshotDigest(desired)
	if err != nil {
		result.Err = err
		return result
	}
	active, applyErr := p.gateway.ApplyPolicy(ctx, desired)
	if applyErr != nil {
		// Reconcile kernel state even if the caller timed out after sending the request.
		recovery, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
		defer cancel()
		ctx = recovery
		active, err = p.gateway.ReadPolicy(ctx)
		if err != nil {
			result.State, result.Err = "revocation-failed", fmt.Errorf("apply policy: %v; read gateway: %w", applyErr, err)
			return result
		}
	}
	result.Active = active
	if active.Version == desired.Version && active.Digest == digest && !active.Blocked && !active.ConfigPaused && len(active.Isolated) == 0 && RuntimeConfirmed(desired, active) {
		if pruner, ok := p.store.(interface {
			PrunePolicies(context.Context, int, uint64) (int64, error)
		}); ok {
			_, _ = pruner.PrunePolicies(ctx, 100, active.Version)
		}
		result.State = "applied"
		return result
	}
	result.Err = fmt.Errorf("policy %d not confirmed: %v", desired.Version, applyErr)
	previous, err := p.store.Policy(ctx, active.Version)
	if err != nil {
		result.State, result.Err = "revocation-failed", fmt.Errorf("read active policy: %w", err)
		return result
	}
	previousDigest, err := gateway.SnapshotDigest(previous)
	if err != nil || previousDigest != active.Digest {
		result.State = "revocation-failed"
		return result
	}
	ips := devicesLosingAccess(previous, desired)
	if len(ips) == 0 {
		return result
	}
	result.Active, err = p.gateway.Isolate(ctx, active.Version, ips)
	if err != nil {
		result.State, result.Err = "revocation-failed", fmt.Errorf("isolate affected devices: %w", err)
		return result
	}
	result.State = "isolated"
	return result
}

func devicesLosingAccess(previous, desired gateway.Snapshot) []netip.Addr {
	currentL3 := make(map[netip.Addr][]netip.Prefix)
	currentL4 := make(map[netip.Addr][]domain.PortDestination)
	for _, device := range desired.Devices {
		currentL3[device.TunnelIP] = device.Destinations
		currentL4[device.TunnelIP] = device.PortRules
	}
	var ips []netip.Addr
	for _, device := range previous.Devices {
		lost := false
		for _, prefix := range device.Destinations {
			if !covered(prefix, currentL3[device.TunnelIP]) {
				lost = true
				break
			}
		}
		if !lost {
			for _, rule := range device.PortRules {
				if !portRuleCovered(rule, currentL3[device.TunnelIP], currentL4[device.TunnelIP]) {
					lost = true
					break
				}
			}
		}
		if lost {
			ips = append(ips, device.TunnelIP)
		}
	}
	return ips
}

func portRuleCovered(rule domain.PortDestination, allowedL3 []netip.Prefix, allowedL4 []domain.PortDestination) bool {
	if covered(rule.Prefix, allowedL3) {
		return true
	}
	// First check whether covering L4 prefixes (>= as broad as rule.Prefix) cover [rule.From, rule.To].
	type span struct{ from, to uint16 }
	var spans []span
	hasNarrower := false
	for _, candidate := range allowedL3 {
		if candidate.Bits() > rule.Prefix.Bits() && rule.Prefix.Contains(candidate.Addr()) {
			hasNarrower = true
			break
		}
	}
	for _, candidate := range allowedL4 {
		if candidate.Protocol != rule.Protocol {
			continue
		}
		if candidate.Prefix.Bits() <= rule.Prefix.Bits() && candidate.Prefix.Contains(rule.Prefix.Addr()) {
			spans = append(spans, span{candidate.From, candidate.To})
		} else if candidate.Prefix.Bits() > rule.Prefix.Bits() && rule.Prefix.Contains(candidate.Prefix.Addr()) {
			hasNarrower = true
		}
	}
	if len(spans) > 0 {
		slices.SortFunc(spans, func(a, b span) int {
			if a.from != b.from {
				return int(a.from) - int(b.from)
			}
			return int(a.to) - int(b.to)
		})
		cursor := int(rule.From)
		for _, s := range spans {
			if int(s.to) < cursor {
				continue
			}
			if int(s.from) > cursor {
				break
			}
			cursor = int(s.to) + 1
			if cursor > int(rule.To) {
				return true
			}
		}
	}
	// Mirror covered(): if narrower L3 or matching-protocol L4 prefixes overlap rule.Prefix,
	// recursively split into /bits+1 halves to avoid false-positive isolation on subnet splits.
	if !hasNarrower || rule.Prefix.Bits() >= 32 {
		return false
	}
	high := rule.Prefix.Addr().As4()
	high[rule.Prefix.Bits()/8] |= 0x80 >> (rule.Prefix.Bits() % 8)
	left := rule
	left.Prefix = netip.PrefixFrom(rule.Prefix.Addr(), rule.Prefix.Bits()+1)
	right := rule
	right.Prefix = netip.PrefixFrom(netip.AddrFrom4(high), rule.Prefix.Bits()+1)
	return portRuleCovered(left, allowedL3, allowedL4) && portRuleCovered(right, allowedL3, allowedL4)
}

// A previous range can still be covered by multiple smaller authorized ranges.
func covered(prefix netip.Prefix, allowed []netip.Prefix) bool {
	var narrower []netip.Prefix
	for _, candidate := range allowed {
		if candidate.Bits() <= prefix.Bits() && candidate.Contains(prefix.Addr()) {
			return true
		}
		if candidate.Bits() > prefix.Bits() && prefix.Contains(candidate.Addr()) {
			narrower = append(narrower, candidate)
		}
	}
	if len(narrower) < 2 || prefix.Bits() >= 32 {
		return false
	}
	high := prefix.Addr().As4()
	high[prefix.Bits()/8] |= 0x80 >> (prefix.Bits() % 8)
	return covered(netip.PrefixFrom(prefix.Addr(), prefix.Bits()+1), narrower) &&
		covered(netip.PrefixFrom(netip.AddrFrom4(high), prefix.Bits()+1), narrower)
}

// Status returns the state reported by the actual gateway.
func (p *Publisher) Status(ctx context.Context) (gateway.PolicyStatus, error) {
	return p.gateway.ReadPolicy(ctx)
}

// RuntimeConfirmed checks the protocol readback in addition to the firewall receipt.
func RuntimeConfirmed(desired gateway.Snapshot, active gateway.PolicyStatus) bool {
	if active.Runtime == nil {
		return desired.WireGuard == nil
	}
	return !active.Runtime.Pending && active.Runtime.Version == desired.Version && active.Runtime.Digest == active.Digest
}
