// Package gateway applies and verifies IPv4 access policies on the VPN host.
package firewall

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

	domain "github.com/goairix/openvpn/internal/infrastructure/persistence/statedoc"
)

type DevicePolicy = domain.DevicePolicy
type Snapshot = domain.Snapshot

// RuntimeStatus confirms the protocol adapters at the same policy generation.
type RuntimeStatus struct {
	Version uint64
	Digest  string
	Pending bool
}

// PolicyStatus identifies the rules active in the kernel.
type PolicyStatus struct {
	Runtime  *RuntimeStatus `json:",omitempty"`
	Version  uint64
	Digest   string
	Isolated []netip.Addr
	// Blocked marks startup rules that retain a version without allowing VPN traffic.
	Blocked bool
	// ConfigPaused reports the independent forwarding barrier used during configuration changes.
	ConfigPaused bool
	// EdgeMuxListenAddr reports the gateway's active --edge-listen address when started as an edge 443 mux node.
	EdgeMuxListenAddr string `json:",omitempty"`
}

// Firewall serializes changes to the managed nftables table on one gateway.
type Firewall struct {
	// PrepareRuntime/CompleteRuntime coordinate route files while the versioned policy lock is held.
	PrepareRuntime  func(context.Context, Snapshot) (bool, error)
	CompleteRuntime func(context.Context) error
	ReadRuntime     func(context.Context) (RuntimeStatus, error)
	// ApplyQoS enforces per-device downlink tc shaping after nftables rules are confirmed.
	ApplyQoS func(context.Context, Snapshot) error
	// ApplyDNSProxy updates the gateway-embedded DNS proxy policy and listeners after nftables rules are confirmed.
	ApplyDNSProxy func(context.Context, Snapshot) error
	// ApplyWSTunnel reconciles the gateway WireGuard-over-TLS WebSocket listener after nftables rules are confirmed.
	ApplyWSTunnel func(context.Context, Snapshot) error
	// ApplyIPsec reconciles the gateway native IPsec/IKEv2 XFRM interface and swanctl configuration.
	ApplyIPsec func(context.Context, Snapshot) error
	// ApplyEdgeMux reconciles the gateway optional port-443 TLS SNI multiplexer routes.
	ApplyEdgeMux func(context.Context, Snapshot) error
	// ApplyMesh reconciles the gateway wg-mesh encrypted backbone interface and cross-gateway routes.
	ApplyMesh func(context.Context, Snapshot) error
	// ApplyPBR reconciles Linux policy routing rules/tables and DNS-to-nftables dynamic set injection.
	ApplyPBR func(context.Context, Snapshot) error
	// EdgeMuxListenAddr records the configured --edge-listen address when the gateway hosts edge 443 SNI muxing.
	EdgeMuxListenAddr   string
	mu                  sync.Mutex
	interfaces          Interfaces
	appliedHooksVersion uint64
	appliedHooksDigest  string
}

// NewFirewall binds one policy executor to both managed protocol interfaces.
func NewFirewall(interfaces Interfaces) (*Firewall, error) {
	if err := interfaces.Validate(); err != nil {
		return nil, err
	}
	return &Firewall{interfaces: interfaces}, nil
}

// Bootstrap installs the default-deny table before OpenVPN can forward traffic.
func (f *Firewall) Bootstrap(ctx context.Context) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	_, exists, err := readPolicy(ctx)
	if err != nil || exists {
		return err
	}
	batch, _, err := PolicyBatch(f.interfaces, Snapshot{}, false)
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
		batch, _, err := PolicyBatch(f.interfaces, Snapshot{}, false)
		if err != nil {
			return err
		}
		_, err = runNFT(ctx, batch, "-f", "-")
		return err
	}

	batch := fmt.Sprintf("add chain inet %s startup_block { type filter hook forward priority -20; policy accept; %s }\n", managedTable, f.interfaces.drops())
	if status.Blocked {
		batch = "delete chain inet " + managedTable + " startup_block\n" + batch
	}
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
	if err == nil {
		status = f.withRuntime(ctx, status)
	}
	return status, err
}

func (f *Firewall) withRuntime(ctx context.Context, status PolicyStatus) PolicyStatus {
	if f.ReadRuntime != nil {
		runtime, err := f.ReadRuntime(ctx)
		if err != nil {
			runtime.Pending = true
		}
		status.Runtime = &runtime
	}
	status.EdgeMuxListenAddr = strings.TrimSpace(f.EdgeMuxListenAddr)
	return status
}

// ApplyPolicy atomically replaces the managed table and verifies the applied version.
func (f *Firewall) ApplyPolicy(ctx context.Context, snapshot Snapshot) (PolicyStatus, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	snapshot, _, err := canonicalSnapshot(snapshot)
	if err != nil {
		return PolicyStatus{}, err
	}
	current, exists, err := readPolicy(ctx)
	if err != nil {
		return PolicyStatus{}, err
	}
	batch, desired, err := PolicyBatch(f.interfaces, snapshot, exists)
	if err != nil {
		return current, err
	}
	if exists && (current.Version > desired.Version ||
		(current.Version == desired.Version && current.Digest != desired.Digest)) {
		return current, fmt.Errorf("policy version %d conflicts with active version %d", desired.Version, current.Version)
	}
	prepared := false
	if f.PrepareRuntime != nil {
		prepared, err = f.PrepareRuntime(ctx, snapshot)
		if err != nil {
			return current, err
		}
	}
	if exists && current.Version == desired.Version && !current.Blocked && !current.ConfigPaused && !prepared &&
		f.appliedHooksVersion == desired.Version && f.appliedHooksDigest == desired.Digest {
		return f.withRuntime(ctx, current), nil
	}
	if _, err := runNFT(ctx, batch, "-f", "-"); err != nil {
		return current, err
	}
	actual, exists, err := readPolicy(ctx)
	if err == nil && (!exists || actual.Version != desired.Version || actual.Digest != desired.Digest || actual.Blocked) {
		err = fmt.Errorf("unable to confirm policy version %d", desired.Version)
	}
	if err == nil && (prepared || current.ConfigPaused || current.Blocked) && f.CompleteRuntime != nil {
		err = f.CompleteRuntime(ctx)
		if err == nil {
			actual, _, err = readPolicy(ctx)
		}
	}
	if err == nil && f.ApplyQoS != nil {
		err = f.ApplyQoS(ctx, snapshot)
	}
	if err == nil && f.ApplyDNSProxy != nil {
		err = f.ApplyDNSProxy(ctx, snapshot)
	}
	if err == nil && f.ApplyWSTunnel != nil {
		err = f.ApplyWSTunnel(ctx, snapshot)
	}
	if err == nil && f.ApplyIPsec != nil {
		err = f.ApplyIPsec(ctx, snapshot)
	}
	if err == nil && f.ApplyEdgeMux != nil {
		err = f.ApplyEdgeMux(ctx, snapshot)
	}
	if err == nil && f.ApplyMesh != nil {
		err = f.ApplyMesh(ctx, snapshot)
	}
	if err == nil && f.ApplyPBR != nil {
		err = f.ApplyPBR(ctx, snapshot)
	}
	if err == nil {
		f.appliedHooksVersion = desired.Version
		f.appliedHooksDigest = desired.Digest
	}
	return f.withRuntime(ctx, actual), err
}

func canonicalSnapshot(snapshot Snapshot) (Snapshot, string, error) {
	devices := make([]DevicePolicy, len(snapshot.Devices))
	seen := make(map[netip.Addr]bool, len(devices))
	if snapshot.Version == 0 && (len(devices) > 0 || len(snapshot.Sites) > 0 || len(snapshot.ZTNATargets) > 0) {
		return Snapshot{}, "", fmt.Errorf("bootstrap policy must be empty")
	}
	for index, device := range snapshot.Devices {
		if !device.Protocol.Valid() {
			return Snapshot{}, "", fmt.Errorf("unknown VPN protocol")
		}
		if device.Protocol.Effective() == domain.ProtocolOpenVPN {
			device.Protocol = ""
		}
		if !device.TunnelIP.Is4() || device.TunnelIP.IsUnspecified() || device.TunnelIP.IsMulticast() || seen[device.TunnelIP] {
			return Snapshot{}, "", fmt.Errorf("invalid or duplicate tunnel address %s", device.TunnelIP)
		}
		seen[device.TunnelIP] = true
		if device.TunnelIPv6.IsValid() {
			if !device.TunnelIPv6.Is6() || device.TunnelIPv6.IsUnspecified() || device.TunnelIPv6.IsMulticast() || device.TunnelIPv6.IsLoopback() || device.TunnelIPv6.IsLinkLocalUnicast() || seen[device.TunnelIPv6] {
				return Snapshot{}, "", fmt.Errorf("invalid or duplicate IPv6 tunnel address %s", device.TunnelIPv6)
			}
			seen[device.TunnelIPv6] = true
		}
		prefixes := make([]netip.Prefix, len(device.Destinations))
		for i, prefix := range device.Destinations {
			if !prefix.IsValid() || (!prefix.Addr().Is4() && !prefix.Addr().Is6()) {
				return Snapshot{}, "", fmt.Errorf("invalid destination %s", prefix)
			}
			if prefix.Addr().Is6() && !device.TunnelIPv6.IsValid() {
				return Snapshot{}, "", fmt.Errorf("IPv6 destination %s requires device TunnelIPv6", prefix)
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
		if len(device.PortRules) > 0 {
			rules := make([]domain.PortDestination, len(device.PortRules))
			for i, rule := range device.PortRules {
				if !rule.Prefix.IsValid() || (!rule.Prefix.Addr().Is4() && !rule.Prefix.Addr().Is6()) {
					return Snapshot{}, "", fmt.Errorf("invalid port rule destination %s", rule.Prefix)
				}
				if rule.Prefix.Addr().Is6() && !device.TunnelIPv6.IsValid() {
					return Snapshot{}, "", fmt.Errorf("IPv6 port rule destination %s requires device TunnelIPv6", rule.Prefix)
				}
				if err := (domain.PortRule{Protocol: rule.Protocol, From: rule.From, To: rule.To}).Validate(); err != nil {
					return Snapshot{}, "", err
				}
				rule.Prefix = rule.Prefix.Masked()
				rules[i] = rule
			}
			slices.SortFunc(rules, func(a, b domain.PortDestination) int {
				if c := a.Prefix.Addr().Compare(b.Prefix.Addr()); c != 0 {
					return c
				}
				if a.Prefix.Bits() != b.Prefix.Bits() {
					return a.Prefix.Bits() - b.Prefix.Bits()
				}
				if c := strings.Compare(a.Protocol, b.Protocol); c != 0 {
					return c
				}
				if a.From != b.From {
					return int(a.From) - int(b.From)
				}
				return int(a.To) - int(b.To)
			})
			dedup := rules[:0]
			for _, rule := range rules {
				if len(dedup) > 0 {
					last := &dedup[len(dedup)-1]
					if last.Prefix == rule.Prefix && last.Protocol == rule.Protocol && int(rule.From) <= int(last.To)+1 {
						if rule.To > last.To {
							last.To = rule.To
						}
						continue
					}
				}
				dedup = append(dedup, rule)
			}
			device.PortRules = dedup
		} else {
			device.PortRules = nil
		}
		if len(device.ICMPDestinations) > 0 {
			icmpPrefixes := make([]netip.Prefix, len(device.ICMPDestinations))
			for i, prefix := range device.ICMPDestinations {
				if !prefix.IsValid() || (!prefix.Addr().Is4() && !prefix.Addr().Is6()) {
					return Snapshot{}, "", fmt.Errorf("invalid ICMP destination %s", prefix)
				}
				if prefix.Addr().Is6() && !device.TunnelIPv6.IsValid() {
					return Snapshot{}, "", fmt.Errorf("IPv6 ICMP destination %s requires device TunnelIPv6", prefix)
				}
				icmpPrefixes[i] = prefix.Masked()
			}
			slices.SortFunc(icmpPrefixes, func(a, b netip.Prefix) int {
				if c := a.Addr().Compare(b.Addr()); c != 0 {
					return c
				}
				return a.Bits() - b.Bits()
			})
			dedupICMP := icmpPrefixes[:0]
			for _, prefix := range icmpPrefixes {
				if len(dedupICMP) == 0 || !dedupICMP[len(dedupICMP)-1].Contains(prefix.Addr()) {
					dedupICMP = append(dedupICMP, prefix)
				}
			}
			device.ICMPDestinations = dedupICMP
		} else {
			device.ICMPDestinations = nil
		}
		if len(device.AllowedDomains) > 0 {
			domains := make([]string, 0, len(device.AllowedDomains))
			for _, raw := range device.AllowedDomains {
				d := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(raw), "."))
				if d != "" {
					domains = append(domains, d)
				}
			}
			slices.Sort(domains)
			domains = slices.Compact(domains)
			device.AllowedDomains = domains
		} else {
			device.AllowedDomains = nil
		}
		if device.AllowExitNodeV6 && !device.TunnelIPv6.IsValid() {
			return Snapshot{}, "", fmt.Errorf("IPv6 Exit Node requires device TunnelIPv6")
		}
		devices[index] = device
	}
	slices.SortFunc(devices, func(a, b DevicePolicy) int { return a.TunnelIP.Compare(b.TunnelIP) })
	snapshot.Sites = slices.Clone(snapshot.Sites)
	siteIDs := make(map[string]bool)
	credentialIDs := make(map[string]bool)
	var owned []netip.Prefix
	for i, site := range snapshot.Sites {
		if !site.Protocol.Valid() {
			return Snapshot{}, "", fmt.Errorf("unknown site protocol")
		}
		if site.Protocol.Effective() == domain.ProtocolOpenVPN {
			site.Protocol = ""
		}
		if !certificateName.MatchString(site.ID) || !certificateName.MatchString(site.DeviceID) || siteIDs[site.ID] || credentialIDs[site.DeviceID] || seen[site.TunnelIP] || !site.TunnelIP.Is4() || site.TunnelIP.IsUnspecified() || site.TunnelIP.IsMulticast() || !site.AccessMode.Valid() || (site.AccessMode.Effective() == domain.SiteAccessLAN && len(site.Prefixes) == 0) || (site.AccessMode == domain.SiteAccessTunnel && (site.Protocol != domain.ProtocolWireGuard || len(site.Prefixes) != 0)) {
			return Snapshot{}, "", fmt.Errorf("invalid site binding")
		}
		siteIDs[site.ID] = true
		credentialIDs[site.DeviceID] = true
		seen[site.TunnelIP] = true
		site.Prefixes = slices.Clone(site.Prefixes)
		node := domain.Site{Protocol: site.Protocol, AccessMode: site.AccessMode, Prefixes: site.Prefixes, Mappings: site.Mappings, MappingPort: site.MappingPort}
		if err := node.ValidateMappings(); err != nil {
			return Snapshot{}, "", err
		}
		for _, p := range node.AccessPrefixes() {
			if !p.IsValid() || !p.Addr().Is4() || p.Bits() == 0 || p != p.Masked() {
				return Snapshot{}, "", fmt.Errorf("invalid site prefix")
			}
			for _, q := range owned {
				if p.Overlaps(q) {
					return Snapshot{}, "", fmt.Errorf("overlapping site routes")
				}
			}
			owned = append(owned, p)
		}
		slices.SortFunc(site.Prefixes, func(a, b netip.Prefix) int { return a.Addr().Compare(b.Addr()) })
		snapshot.Sites[i] = site
	}
	for ip := range seen {
		for _, p := range owned {
			if p.Contains(ip) {
				return Snapshot{}, "", fmt.Errorf("site prefix overlaps credential address")
			}
		}
	}
	slices.SortFunc(snapshot.Sites, func(a, b domain.SitePolicy) int { return strings.Compare(a.ID, b.ID) })
	if len(snapshot.SiteRoutes) > 0 {
		routes := make([]domain.SiteRoutePolicy, 0, len(snapshot.SiteRoutes))
		for _, sr := range snapshot.SiteRoutes {
			if sr.SourceSiteID == "" || sr.DestSiteID == "" || sr.SourceSiteID == sr.DestSiteID || !siteIDs[sr.SourceSiteID] || !siteIDs[sr.DestSiteID] {
				return Snapshot{}, "", fmt.Errorf("invalid site-to-site route %q", sr.ID)
			}
			ports := slices.Clone(sr.Ports)
			for i := range ports {
				ports[i].Protocol = strings.ToLower(strings.TrimSpace(ports[i].Protocol))
				if err := ports[i].Validate(); err != nil {
					return Snapshot{}, "", err
				}
			}
			slices.SortFunc(ports, func(a, b domain.PortRule) int {
				if c := strings.Compare(a.Protocol, b.Protocol); c != 0 {
					return c
				}
				if a.From != b.From {
					return int(a.From) - int(b.From)
				}
				return int(a.To) - int(b.To)
			})
			sr.Ports = ports
			routes = append(routes, sr)
		}
		slices.SortFunc(routes, func(a, b domain.SiteRoutePolicy) int {
			if c := strings.Compare(a.ID, b.ID); c != 0 {
				return c
			}
			if c := strings.Compare(a.SourceSiteID, b.SourceSiteID); c != 0 {
				return c
			}
			return strings.Compare(a.DestSiteID, b.DestSiteID)
		})
		snapshot.SiteRoutes = routes
	} else {
		snapshot.SiteRoutes = nil
	}
	snapshot.Devices = devices
	if err := normalizeWireGuard(&snapshot); err != nil {
		return Snapshot{}, "", err
	}
	if snapshot.DNSProxy != nil {
		if !snapshot.DNSProxy.Enabled {
			snapshot.DNSProxy = nil
		} else {
			dp := *snapshot.DNSProxy
			if dp.ListenPort == 0 {
				dp.ListenPort = 53
			}
			dp.Upstreams = slices.Clone(dp.Upstreams)
			dp.PrivateDomains = slices.Clone(dp.PrivateDomains)
			for i, d := range dp.PrivateDomains {
				dp.PrivateDomains[i] = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(d), "."))
			}
			slices.Sort(dp.PrivateDomains)
			dp.PrivateDomains = slices.Compact(dp.PrivateDomains)
			dp.TunnelGateways = slices.Clone(dp.TunnelGateways)
			for _, gw := range dp.TunnelGateways {
				if !gw.IsValid() || gw.IsUnspecified() || gw.IsMulticast() {
					return Snapshot{}, "", fmt.Errorf("invalid DNS proxy tunnel gateway %s", gw)
				}
			}
			slices.SortFunc(dp.TunnelGateways, func(a, b netip.Addr) int { return a.Compare(b) })
			dp.TunnelGateways = slices.Compact(dp.TunnelGateways)
			snapshot.DNSProxy = &dp
		}
	}
	if len(snapshot.ZTNATargets) > 0 {
		targets := make([]domain.ZTNATargetPolicy, 0, len(snapshot.ZTNATargets))
		for _, t := range snapshot.ZTNATargets {
			if !t.Prefix.IsValid() || t.Prefix.Bits() == 0 || (!t.Prefix.Addr().Is4() && !t.Prefix.Addr().Is6()) || t.Port == 0 {
				return Snapshot{}, "", fmt.Errorf("invalid ZTNA upstream target %s:%d", t.Prefix, t.Port)
			}
			targets = append(targets, domain.ZTNATargetPolicy{Prefix: t.Prefix.Masked(), Port: t.Port})
		}
		slices.SortFunc(targets, func(a, b domain.ZTNATargetPolicy) int {
			if c := a.Prefix.Addr().Compare(b.Prefix.Addr()); c != 0 {
				return c
			}
			if a.Prefix.Bits() != b.Prefix.Bits() {
				return a.Prefix.Bits() - b.Prefix.Bits()
			}
			return int(a.Port) - int(b.Port)
		})
		snapshot.ZTNATargets = slices.Compact(targets)
	} else {
		snapshot.ZTNATargets = nil
	}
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
	var v4Elements, v6Elements []string
	for _, ip := range append(slices.Clone(current.Isolated), ips...) {
		ip = ip.Unmap()
		if !ip.IsValid() || (!ip.Is4() && !ip.Is6()) {
			return current, fmt.Errorf("invalid isolation address %s", ip)
		}
		if addresses[ip] {
			continue
		}
		addresses[ip] = true
		if ip.Is4() {
			v4Elements = append(v4Elements, ip.String())
		} else {
			v6Elements = append(v6Elements, ip.String())
		}
	}
	slices.Sort(v4Elements)
	slices.Sort(v6Elements)
	var batch strings.Builder
	if len(v4Elements) > 0 {
		fmt.Fprintf(&batch, "flush set inet %s isolated\nadd element inet %s isolated { %s }\n",
			managedTable, managedTable, strings.Join(v4Elements, ", "))
	}
	if len(v6Elements) > 0 {
		fmt.Fprintf(&batch, "flush set inet %s isolated_v6\nadd element inet %s isolated_v6 { %s }\n",
			managedTable, managedTable, strings.Join(v6Elements, ", "))
	}
	if batch.Len() > 0 {
		if _, err := runNFT(ctx, batch.String(), "-f", "-"); err != nil {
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

// ConfigBarrier is for publication callbacks only; ApplyPolicy already holds the firewall lock.
func (f *Firewall) ConfigBarrier(ctx context.Context, enabled bool) error {
	return f.configBarrierLocked(ctx, enabled)
}
