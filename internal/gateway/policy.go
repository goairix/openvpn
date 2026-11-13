// Package gateway applies and verifies IPv4 access policies on the VPN host.
package gateway

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"sync"
)

// DevicePolicy grants a device's assigned IPv4 access to the listed destinations.
type DevicePolicy struct {
	TunnelIP     netip.Addr
	Destinations []netip.Prefix
}

// Snapshot describes the complete desired policy. Version zero is reserved for bootstrap.
type Snapshot struct {
	Version uint64
	Devices []DevicePolicy
}

// PolicyStatus identifies the rules active in the kernel.
type PolicyStatus struct {
	Version  uint64
	Digest   string
	Isolated []netip.Addr
	// Blocked marks startup rules that retain a version without allowing VPN traffic.
	Blocked bool
}

// Firewall serializes changes to the managed nftables table on one gateway.
type Firewall struct {
	mu    sync.Mutex
	iface string
}

// NewFirewall binds a policy executor to the OpenVPN TUN interface.
func NewFirewall(iface string) (*Firewall, error) {
	if !interfaceName.MatchString(iface) {
		return nil, fmt.Errorf("invalid tunnel interface %q", iface)
	}
	return &Firewall{iface: iface}, nil
}

// Bootstrap installs the default-deny table before OpenVPN can forward traffic.
func (f *Firewall) Bootstrap(ctx context.Context) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	_, exists, err := readPolicy(ctx)
	if err != nil || exists {
		return err
	}
	batch, _, err := PolicyBatch(f.iface, Snapshot{}, false)
	if err != nil {
		return err
	}
	_, err = runNFT(ctx, batch, "-f", "-")
	return err
}

// BlockOnStart restores default deny while preserving the last accepted version.
func (f *Firewall) BlockOnStart(ctx context.Context) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	status, exists, err := readPolicy(ctx)
	if err != nil {
		return err
	}
	if !exists {
		batch, _, err := PolicyBatch(f.iface, Snapshot{}, false)
		if err != nil {
			return err
		}
		_, err = runNFT(ctx, batch, "-f", "-")
		return err
	}
	if status.Blocked {
		return nil
	}
	batch := fmt.Sprintf("add chain inet %s startup_block { type filter hook forward priority -20; policy accept; iifname %q drop; oifname %q drop; }\n", managedTable, f.iface, f.iface)
	_, err = runNFT(ctx, batch, "-f", "-")
	return err
}

// ReadPolicy returns the version and digest from the active rules.
func (f *Firewall) ReadPolicy(ctx context.Context) (PolicyStatus, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	status, exists, err := readPolicy(ctx)
	if err == nil && !exists {
		return status, fmt.Errorf("managed firewall table missing")
	}
	return status, err
}

// ApplyPolicy atomically replaces the managed table and verifies the applied version.
func (f *Firewall) ApplyPolicy(ctx context.Context, snapshot Snapshot) (PolicyStatus, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	current, exists, err := readPolicy(ctx)
	if err != nil {
		return PolicyStatus{}, err
	}
	batch, desired, err := PolicyBatch(f.iface, snapshot, exists)
	if err != nil {
		return current, err
	}
	if exists && (current.Version > desired.Version ||
		(current.Version == desired.Version && current.Digest != desired.Digest)) {
		return current, fmt.Errorf("policy version %d conflicts with active version %d", desired.Version, current.Version)
	}
	if exists && current.Version == desired.Version && !current.Blocked {
		return current, nil
	}
	if _, err := runNFT(ctx, batch, "-f", "-"); err != nil {
		return current, err
	}
	actual, exists, err := readPolicy(ctx)
	if err == nil && (!exists || actual.Version != desired.Version || actual.Digest != desired.Digest || actual.Blocked) {
		err = fmt.Errorf("unable to confirm policy version %d", desired.Version)
	}
	return actual, err
}

func canonicalSnapshot(snapshot Snapshot) (Snapshot, string, error) {
	devices := make([]DevicePolicy, len(snapshot.Devices))
	seen := make(map[netip.Addr]bool, len(devices))
	if snapshot.Version == 0 && len(devices) > 0 {
		return Snapshot{}, "", fmt.Errorf("bootstrap policy must be empty")
	}
	for index, device := range snapshot.Devices {
		if !device.TunnelIP.Is4() || device.TunnelIP.IsUnspecified() || device.TunnelIP.IsMulticast() || seen[device.TunnelIP] {
			return Snapshot{}, "", fmt.Errorf("invalid or duplicate tunnel address %s", device.TunnelIP)
		}
		seen[device.TunnelIP] = true
		prefixes := make([]netip.Prefix, len(device.Destinations))
		for i, prefix := range device.Destinations {
			if !prefix.IsValid() || !prefix.Addr().Is4() {
				return Snapshot{}, "", fmt.Errorf("invalid destination %s", prefix)
			}
			prefixes[i] = prefix.Masked()
		}
		slices.SortFunc(prefixes, func(a, b netip.Prefix) int {
			if comparison := a.Addr().Compare(b.Addr()); comparison != 0 {
				return comparison
			}
			return a.Bits() - b.Bits()
		})
		device.Destinations = prefixes[:0]
		for _, prefix := range prefixes {
			if len(device.Destinations) == 0 || !device.Destinations[len(device.Destinations)-1].Contains(prefix.Addr()) {
				device.Destinations = append(device.Destinations, prefix)
			}
		}
		devices[index] = device
	}
	slices.SortFunc(devices, func(a, b DevicePolicy) int { return a.TunnelIP.Compare(b.TunnelIP) })
	snapshot.Devices = devices
	data, err := json.Marshal(snapshot)
	if err != nil {
		return Snapshot{}, "", fmt.Errorf("encode policy: %w", err)
	}
	digest := sha256.Sum256(data)
	return snapshot, hex.EncodeToString(digest[:]), nil
}

// Isolate temporarily denies both directions for affected devices on the observed version.
func (f *Firewall) Isolate(ctx context.Context, version uint64, ips []netip.Addr) (PolicyStatus, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	current, exists, err := readPolicy(ctx)
	if err != nil {
		return current, err
	}
	if !exists || current.Version != version {
		return current, fmt.Errorf("cannot isolate against inactive policy version %d", version)
	}
	addresses := make(map[netip.Addr]bool)
	for _, ip := range append(slices.Clone(current.Isolated), ips...) {
		if !ip.Is4() {
			return current, fmt.Errorf("invalid isolation address %s", ip)
		}
		addresses[ip] = true
	}
	var elements []string
	for ip := range addresses {
		elements = append(elements, ip.String())
	}
	slices.Sort(elements)
	if len(elements) > 0 {
		batch := fmt.Sprintf("flush set inet %s isolated\nadd element inet %s isolated { %s }\n",
			managedTable, managedTable, strings.Join(elements, ", "))
		if _, err := runNFT(ctx, batch, "-f", "-"); err != nil {
			return current, err
		}
	}
	actual, exists, err := readPolicy(ctx)
	if err == nil && (!exists || actual.Version != version || len(actual.Isolated) != len(addresses)) {
		err = fmt.Errorf("cannot confirm device isolation")
	}
	for _, ip := range actual.Isolated {
		if !addresses[ip] {
			err = fmt.Errorf("unexpected isolation address %s", ip)
		}
	}
	return actual, err
}

// SnapshotDigest identifies the normalized contents of a desired policy.
func SnapshotDigest(snapshot Snapshot) (string, error) {
	_, digest, err := canonicalSnapshot(snapshot)
	return digest, err
}
