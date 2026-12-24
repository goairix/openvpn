// Package service implements pure domain services for revocation diffing and runtime confirmation.
package service

import (
	"net/netip"
	"slices"

	accessmodel "github.com/goairix/openvpn/internal/domain/access/model"
	gwmodel "github.com/goairix/openvpn/internal/domain/gateway/model"
	"github.com/goairix/openvpn/internal/domain/shared/valueobject"
)

// RevocationPlanner computes which devices lost L3/L4 access between snapshots and verifies runtime confirmation.
type RevocationPlanner struct{}

// NewRevocationPlanner constructs a stateless RevocationPlanner.
func NewRevocationPlanner() *RevocationPlanner {
	return &RevocationPlanner{}
}

// RuntimeConfirmed verifies protocol runtime readback in addition to the firewall receipt.
func (p *RevocationPlanner) RuntimeConfirmed(desired accessmodel.PolicySnapshot, active gwmodel.PolicyStatus) bool {
	if active.Runtime == nil {
		return desired.WireGuard == nil
	}
	return !active.Runtime.Pending && active.Runtime.Version == desired.Version && active.Runtime.Digest == active.Digest
}

// DevicesLosingAccess compares previous and desired snapshots and returns tunnel IPs that lost any L3 or L4 permission.
func (p *RevocationPlanner) DevicesLosingAccess(previous, desired accessmodel.PolicySnapshot) []netip.Addr {
	currentL3 := make(map[netip.Addr][]netip.Prefix)
	currentL4 := make(map[netip.Addr][]valueobject.PortDestination)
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

func portRuleCovered(
	rule valueobject.PortDestination,
	allowedL3 []netip.Prefix,
	allowedL4 []valueobject.PortDestination,
) bool {
	if covered(rule.Prefix, allowedL3) {
		return true
	}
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
