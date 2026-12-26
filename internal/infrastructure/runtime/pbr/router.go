// Package pbr manages gateway-side Linux policy routing (ip rule / ip route tables)
// and dynamic DNS-to-nftables timeout set injection for domain-based multi-exit routing.
package pbr

import (
	"context"
	"fmt"
	"net/netip"
	"os/exec"
	"strings"
	"sync"
	"time"

	netmodel "github.com/goairix/openvpn/internal/domain/network/model"
	domain "github.com/goairix/openvpn/internal/infrastructure/persistence/statedoc"
	"github.com/goairix/openvpn/internal/infrastructure/runtime/mesh"
)

const (
	MinDynamicTTLSec    = 60
	MaxDynamicTTLSec    = 3600
	DefaultMaxElements  = 16384
	nftManagedTableName = "openvpn_management"
)

type cmdRunner func(ctx context.Context, name string, args ...string) ([]byte, error)

type compiledExit struct {
	id        string
	setKey    string
	fwmark    uint32
	tableID   int
	viaMeshIP netip.Addr
	suffixes  []string
	direct    bool
	block     bool
	injected  map[netip.Addr]time.Time
}

type dnsInjectJob struct {
	qname string
	ips   []netip.Addr
	ttl   time.Duration
}

// Manager reconciles Linux fwmark policy routing tables and handles live DNS answers
// to dynamically populate nftables timeout sets for domain-based egress routing.
type Manager struct {
	mu          sync.Mutex
	enabled     bool
	exits       []*compiledExit
	maxElements int
	run         cmdRunner
	nowFn       func() time.Time
	queue       chan dnsInjectJob
}

// NewManager constructs a PBR Manager.
func NewManager() *Manager {
	return &Manager{
		maxElements: DefaultMaxElements,
		run:         defaultRun,
		nowFn:       time.Now,
		queue:       make(chan dnsInjectJob, 256),
	}
}

// RunWorker processes asynchronous DNS-to-PBR nftables injections off the DNS hot path until ctx cancels.
func (m *Manager) RunWorker(ctx context.Context) {
	for {
		select {
		case <-ctx.Done():
			return
		case job := <-m.queue:
			m.HandleDNSAnswer(ctx, job.qname, job.ips, job.ttl)
		}
	}
}

// EnqueueDNSAnswer non-blockingly queues a DNS answer for asynchronous nftables PBR injection.
func (m *Manager) EnqueueDNSAnswer(qname string, ips []netip.Addr, ttl time.Duration) {
	if len(ips) == 0 {
		return
	}
	cp := make([]netip.Addr, len(ips))
	copy(cp, ips)
	select {
	case m.queue <- dnsInjectJob{qname: qname, ips: cp, ttl: ttl}:
	default:
		// Drop under extreme saturation rather than stalling DNS responses.
	}
}

func exitSetKey(raw domain.PBRExitTarget) string {
	if strings.TrimSpace(raw.SetKey) != "" {
		return strings.TrimSpace(raw.SetKey)
	}
	return fmt.Sprintf("%x", raw.FWMark)
}

func defaultRun(ctx context.Context, name string, args ...string) ([]byte, error) {
	cmd := exec.CommandContext(ctx, name, args...)
	out, err := cmd.CombinedOutput()
	if err != nil {
		return out, fmt.Errorf("%s %v: %w: %s", name, args, err, strings.TrimSpace(string(out)))
	}
	return out, nil
}

// ApplySnapshot updates domain-suffix PBR matching rules and reconciles Linux ip rule / routing tables.
func (m *Manager) ApplySnapshot(ctx context.Context, snap domain.Snapshot) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	prevByKey := make(map[string]*compiledExit, len(m.exits))
	for _, ex := range m.exits {
		prevByKey[ex.setKey] = ex
	}

	if snap.PBR == nil || !snap.PBR.Enabled || len(snap.PBR.Exits) == 0 {
		for _, old := range m.exits {
			if !old.block && !old.direct && old.tableID > 0 {
				m.removePolicyRuleLocked(ctx, old.fwmark, old.tableID)
			}
		}
		m.enabled = false
		m.exits = nil
		return nil
	}

	now := m.nowFn()
	nextExits := make([]*compiledExit, 0, len(snap.PBR.Exits))
	activeMarks := make(map[uint32]bool, len(snap.PBR.Exits))
	configuredTables := make(map[int]bool, len(snap.PBR.Exits))

	for _, raw := range snap.PBR.Exits {
		if !raw.Direct && raw.FWMark == 0 {
			continue
		}
		key := exitSetKey(raw)
		if !raw.Direct {
			activeMarks[raw.FWMark] = true
		}
		ex := &compiledExit{
			id:        raw.ID,
			setKey:    key,
			fwmark:    raw.FWMark,
			tableID:   raw.RouteTableID,
			viaMeshIP: raw.ViaMeshIP,
			suffixes:  append([]string(nil), raw.DomainSuffix...),
			direct:    raw.Direct,
			block:     raw.Block,
			injected:  make(map[netip.Addr]time.Time),
		}
		if prev, ok := prevByKey[key]; ok {
			for ip, exp := range prev.injected {
				if now.Before(exp) {
					ex.injected[ip] = exp
				}
			}
		}
		nextExits = append(nextExits, ex)

		if !ex.block && !ex.direct && ex.tableID > 0 && !configuredTables[ex.tableID] {
			configuredTables[ex.tableID] = true
			pref := fmt.Sprintf("%d", 1000+ex.tableID)
			markArg := fmt.Sprintf("0x%x", ex.fwmark)
			tableArg := fmt.Sprintf("%d", ex.tableID)
			_, _ = m.run(ctx, "ip", "rule", "del", "fwmark", markArg, "table", tableArg)
			if _, err := m.run(ctx, "ip", "rule", "add", "fwmark", markArg, "table", tableArg, "pref", pref); err != nil {
				return err
			}
			// Mirror policy rule for IPv6 traffic (ignore if kernel has IPv6 disabled).
			_, _ = m.run(ctx, "ip", "-6", "rule", "del", "fwmark", markArg, "table", tableArg)
			_, _ = m.run(ctx, "ip", "-6", "rule", "add", "fwmark", markArg, "table", tableArg, "pref", pref)

			if ex.viaMeshIP.IsValid() {
				if ex.viaMeshIP.Is6() {
					_, _ = m.run(ctx, "ip", "-6", "route", "replace", "default", "via", ex.viaMeshIP.String(), "dev", mesh.InterfaceName, "table", tableArg)
				} else {
					_, _ = m.run(ctx, "ip", "route", "replace", "default", "via", ex.viaMeshIP.String(), "dev", mesh.InterfaceName, "table", tableArg)
				}
			} else {
				// Local gateway NAT exit: mirror main table default route so routing table is never empty.
				m.mirrorMainDefaultRouteLocked(ctx, tableArg)
			}
		}

		// Re-inject surviving dynamic DNS entries because nftables policy replace recreated the table.
		for ip, exp := range ex.injected {
			rem := ClampTTL(time.Until(exp))
			m.upsertNFTElementLocked(ctx, ex.setKey, ip, rem)
		}
	}

	// Clean up stale ip rules for removed exit profiles.
	for _, old := range m.exits {
		if !activeMarks[old.fwmark] && !old.block && !old.direct && old.tableID > 0 {
			m.removePolicyRuleLocked(ctx, old.fwmark, old.tableID)
		}
	}
	m.enabled = true
	m.exits = nextExits
	return nil
}

func (m *Manager) mirrorMainDefaultRouteLocked(ctx context.Context, tableArg string) {
	out, err := m.run(ctx, "ip", "route", "show", "default")
	if err != nil {
		return
	}
	line := strings.TrimSpace(strings.Split(string(out), "\n")[0])
	fields := strings.Fields(line)
	if len(fields) < 3 || fields[0] != "default" {
		return
	}
	args := []string{"route", "replace", "default"}
	for i := 1; i+1 < len(fields); i++ {
		if fields[i] == "via" || fields[i] == "dev" {
			args = append(args, fields[i], fields[i+1])
			i++
		}
	}
	if len(args) > 3 {
		args = append(args, "table", tableArg)
		_, _ = m.run(ctx, "ip", args...)
	}
}

func (m *Manager) removePolicyRuleLocked(ctx context.Context, fwmark uint32, tableID int) {
	markArg := fmt.Sprintf("0x%x", fwmark)
	tableArg := fmt.Sprintf("%d", tableID)
	_, _ = m.run(ctx, "ip", "rule", "del", "fwmark", markArg, "table", tableArg)
	_, _ = m.run(ctx, "ip", "route", "flush", "table", tableArg)
	_, _ = m.run(ctx, "ip", "-6", "rule", "del", "fwmark", markArg, "table", tableArg)
	_, _ = m.run(ctx, "ip", "-6", "route", "flush", "table", tableArg)
}

func (m *Manager) upsertNFTElementLocked(ctx context.Context, setKey string, ip netip.Addr, ttlSec int) error {
	setName := "pbr_v4_" + setKey
	if ip.Is6() {
		setName = "pbr_v6_" + setKey
	}
	// Delete any prior element first so interval-set TTL refresh never fails with EEXIST.
	_, _ = m.run(ctx, "nft", "delete", "element", "inet", nftManagedTableName, setName, fmt.Sprintf("{ %s }", ip.String()))
	elem := fmt.Sprintf("{ %s timeout %ds }", ip.String(), ttlSec)
	_, err := m.run(ctx, "nft", "add", "element", "inet", nftManagedTableName, setName, elem)
	return err
}

// ClampTTL bounds dynamic nftables element timeouts to [MinDynamicTTLSec, MaxDynamicTTLSec].
func ClampTTL(ttl time.Duration) int {
	sec := int(ttl / time.Second)
	if sec < MinDynamicTTLSec {
		return MinDynamicTTLSec
	}
	if sec > MaxDynamicTTLSec {
		return MaxDynamicTTLSec
	}
	return sec
}

// HandleDNSAnswer matches qname against compiled domain-suffix PBR rules and injects
// non-private resolved IPs into the corresponding nftables timeout sets with clamped TTL.
func (m *Manager) HandleDNSAnswer(ctx context.Context, qname string, ips []netip.Addr, ttl time.Duration) int {
	if len(ips) == 0 {
		return 0
	}
	q := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(qname)), ".")
	if q == "" {
		return 0
	}
	ttlSec := ClampTTL(ttl)

	m.mu.Lock()
	defer m.mu.Unlock()
	if !m.enabled || len(m.exits) == 0 {
		return 0
	}
	now := m.nowFn()
	injectedCount := 0
	for _, ex := range m.exits {
		if !matchesAnySuffix(q, ex.suffixes) {
			continue
		}
		// Evict expired entries from local accounting map before checking cap.
		for addr, exp := range ex.injected {
			if now.After(exp) {
				delete(ex.injected, addr)
			}
		}
		for _, raw := range ips {
			ip := raw.Unmap()
			if !ip.IsValid() {
				continue
			}
			// Critical security invariant: NEVER inject private/reserved IPs into exit PBR sets.
			pfx := netip.PrefixFrom(ip, ip.BitLen())
			if netmodel.IsPrivateOrReservedPrefix(pfx) {
				continue
			}
			if _, exists := ex.injected[ip]; !exists && len(ex.injected) >= m.maxElements {
				continue
			}
			if err := m.upsertNFTElementLocked(ctx, ex.setKey, ip, ttlSec); err == nil {
				ex.injected[ip] = now.Add(time.Duration(ttlSec) * time.Second)
				injectedCount++
			}
		}
		break // First matching priority exit wins.
	}
	return injectedCount
}

func matchesAnySuffix(qname string, suffixes []string) bool {
	for _, sf := range suffixes {
		sf = strings.TrimPrefix(strings.TrimSuffix(strings.ToLower(strings.TrimSpace(sf)), "."), ".")
		if sf == "" {
			continue
		}
		if qname == sf || strings.HasSuffix(qname, "."+sf) {
			return true
		}
	}
	return false
}
