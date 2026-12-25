// Package sysmetrics samples host CPU, memory, disk, network interface, and process metrics
// using OS-native APIs and standard library facilities with zero external dependencies.
package sysmetrics

import (
	"context"
	"fmt"
	"math"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"sync"
	"time"

	obsmodel "github.com/goairix/openvpn/internal/domain/observability/model"
	"github.com/goairix/openvpn/internal/infrastructure/pkg/buildinfo"
)

type cpuTicks struct {
	total uint64
	idle  uint64
	ok    bool
}

type netCounters struct {
	rxBytes uint64
	txBytes uint64
}

// Collector tracks host and process metrics with rolling peak/average statistics.
type Collector struct {
	dataPath string

	mu               sync.Mutex
	initialized      bool
	lastSampleAt     time.Time
	lastCPUTicks     cpuTicks
	lastProcCPU      time.Duration
	lastProcSampleAt time.Time
	lastNet          map[string]netCounters
	lastNetAt        time.Time

	cpuSamples int
	cpuSum     float64
	cpuPeak    float64
	lastCPU    float64
	hasCPU     bool

	memSamples int
	memSum     float64
	memPeak    float64

	peakRxRate   float64
	peakTxRate   float64
	lastRxRate   float64
	lastTxRate   float64
	lastIfaceRx  map[string]float64
	lastIfaceTx  map[string]float64
	lastProcRate float64
}

// NewCollector creates a host metrics collector anchored to dataPath for disk partition stats.
func NewCollector(dataPath string) *Collector {
	resolved := resolveDiskPath(dataPath)
	c := &Collector{
		dataPath:    resolved,
		lastIfaceRx: make(map[string]float64),
		lastIfaceTx: make(map[string]float64),
	}
	c.seedBaseline()
	return c
}

func resolveDiskPath(path string) string {
	trimmed := strings.TrimSpace(path)
	if trimmed == "" || trimmed == ":memory:" {
		if wd, err := os.Getwd(); err == nil && wd != "" {
			return wd
		}
		return "/"
	}
	abs, err := filepath.Abs(trimmed)
	if err != nil {
		abs = trimmed
	}
	info, err := os.Stat(abs)
	if err == nil {
		if info.IsDir() {
			return abs
		}
		return filepath.Dir(abs)
	}
	dir := filepath.Dir(abs)
	if _, dErr := os.Stat(dir); dErr == nil {
		return dir
	}
	if wd, wdErr := os.Getwd(); wdErr == nil && wd != "" {
		return wd
	}
	return "/"
}

func (c *Collector) seedBaseline() {
	now := time.Now()
	c.mu.Lock()
	defer c.mu.Unlock()
	c.lastCPUTicks = readHostCPUTicks()
	if cpuDur, ok := readProcessCPUTime(); ok {
		c.lastProcCPU = cpuDur
		c.lastProcSampleAt = now
	}
	if counters, ok := readNetDevCounters(); ok {
		c.lastNet = counters
		c.lastNetAt = now
	}
	c.initialized = true
}

// RunLoop periodically samples host metrics so rolling peak/average and throughput rates stay warm.
func (c *Collector) RunLoop(ctx context.Context) {
	if c == nil {
		return
	}
	ticker := time.NewTicker(5 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			_, _ = c.Read(ctx)
		}
	}
}

// RunNetworkLoop periodically samples only network interface counters so gateway rates and peaks stay warm
// without incurring full host/runtime memory sampling overhead.
func (c *Collector) RunNetworkLoop(ctx context.Context) {
	if c == nil {
		return
	}
	ticker := time.NewTicker(5 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			_, _ = c.ReadNetwork(ctx)
		}
	}
}

// ReadNetwork captures only network throughput and active interfaces in the current network namespace.
func (c *Collector) ReadNetwork(_ context.Context) (obsmodel.NetworkOverview, []obsmodel.NetworkInterfaceItem) {
	now := time.Now()
	c.mu.Lock()
	defer c.mu.Unlock()

	if !c.initialized {
		if counters, ok := readNetDevCounters(); ok {
			c.lastNet = counters
			c.lastNetAt = now
		}
		c.initialized = true
	}

	shouldUpdateDeltas := c.lastNetAt.IsZero() || now.Sub(c.lastNetAt) >= 800*time.Millisecond
	counters, hasCounters := readNetDevCounters()
	return c.buildNetworkSnapshot(now, counters, hasCounters, shouldUpdateDeltas)
}

// Read captures a consistent HostSnapshot and updates rolling rate/peak/average metrics.
func (c *Collector) Read(_ context.Context) (obsmodel.HostSnapshot, error) {
	now := time.Now()
	c.mu.Lock()
	defer c.mu.Unlock()

	if !c.initialized {
		c.lastCPUTicks = readHostCPUTicks()
		if cpuDur, ok := readProcessCPUTime(); ok {
			c.lastProcCPU = cpuDur
			c.lastProcSampleAt = now
		}
		if counters, ok := readNetDevCounters(); ok {
			c.lastNet = counters
			c.lastNetAt = now
		}
		c.initialized = true
	}

	shouldUpdateDeltas := c.lastSampleAt.IsZero() || now.Sub(c.lastSampleAt) >= 800*time.Millisecond

	// 1. Host info
	hostname, _ := os.Hostname()
	if strings.TrimSpace(hostname) == "" {
		hostname = "openvpn-host"
	}
	osName, kernelName, bootUptime := readOSMeta()
	deployMode, deployLabel := detectDeployMode()
	host := obsmodel.HostOverview{
		Hostname:      hostname,
		OS:            osName,
		Kernel:        kernelName,
		Arch:          runtime.GOARCH,
		UptimeSeconds: bootUptime,
		Timezone:      formatTimezone(now),
		DeployMode:    deployMode,
		DeployLabel:   deployLabel,
	}

	// 2. Process info
	bi := buildinfo.Snapshot()
	var ms runtime.MemStats
	runtime.ReadMemStats(&ms)

	if shouldUpdateDeltas {
		if procCPU, ok := readProcessCPUTime(); ok {
			if !c.lastProcSampleAt.IsZero() {
				elapsed := now.Sub(c.lastProcSampleAt).Seconds()
				if elapsed > 0.05 {
					delta := (procCPU - c.lastProcCPU).Seconds()
					if delta < 0 {
						delta = 0
					}
					cores := float64(max(runtime.NumCPU(), 1))
					pct := (delta / (elapsed * cores)) * 100
					c.lastProcRate = clampPercent(pct)
				}
			}
			c.lastProcCPU = procCPU
			c.lastProcSampleAt = now
		}
	}
	rssBytes := readProcessRSSBytes()
	if rssBytes == 0 {
		rssBytes = ms.Sys
	}
	procUptime := int64(now.UTC().Sub(bi.StartedAt).Seconds())
	if procUptime < 0 {
		procUptime = 0
	}
	proc := obsmodel.ProcessOverview{
		Version:        bi.Version,
		Commit:         bi.Commit,
		BuildTime:      bi.BuildTime,
		StartedAt:      bi.StartedAt,
		UptimeSeconds:  procUptime,
		PID:            os.Getpid(),
		GoVersion:      runtime.Version(),
		Platform:       runtime.GOOS + "/" + runtime.GOARCH,
		CPUPercent:     round1(c.lastProcRate),
		RSSBytes:       rssBytes,
		HeapAllocBytes: ms.HeapAlloc,
		HeapSysBytes:   ms.HeapSys,
		Goroutines:     runtime.NumGoroutine(),
	}

	// 3. CPU
	cpuOv := obsmodel.CPUOverview{
		Cores: runtime.NumCPU(),
	}
	if l1, l5, l15, ok := readLoadAvg(); ok {
		cpuOv.Load1 = &l1
		cpuOv.Load5 = &l5
		cpuOv.Load15 = &l15
	}
	if shouldUpdateDeltas {
		curTicks := readHostCPUTicks()
		if curTicks.ok && c.lastCPUTicks.ok && curTicks.total > c.lastCPUTicks.total {
			deltaTotal := curTicks.total - c.lastCPUTicks.total
			deltaIdle := uint64(0)
			if curTicks.idle >= c.lastCPUTicks.idle {
				deltaIdle = curTicks.idle - c.lastCPUTicks.idle
			}
			usage := 0.0
			if deltaTotal > 0 {
				usage = clampPercent(float64(deltaTotal-deltaIdle) / float64(deltaTotal) * 100)
			}
			c.lastCPU = usage
			c.hasCPU = true
			c.cpuSamples++
			c.cpuSum += usage
			if usage > c.cpuPeak {
				c.cpuPeak = usage
			}
			c.lastCPUTicks = curTicks
		} else if !curTicks.ok && cpuOv.Load1 != nil {
			// On non-Linux hosts without /proc/stat ticks, approximate utilization from 1m load / cores.
			est := clampPercent((*cpuOv.Load1 / float64(max(cpuOv.Cores, 1))) * 100)
			c.lastCPU = est
			c.hasCPU = true
			c.cpuSamples++
			c.cpuSum += est
			if est > c.cpuPeak {
				c.cpuPeak = est
			}
		} else if curTicks.ok {
			c.lastCPUTicks = curTicks
		}
	}
	if c.hasCPU {
		cpuOv.Available = true
		cpuOv.UsagePercent = round1(c.lastCPU)
		cpuOv.PeakPercent = round1(c.cpuPeak)
		if c.cpuSamples > 0 {
			cpuOv.AvgPercent = round1(c.cpuSum / float64(c.cpuSamples))
		}
	}

	// 4. Memory
	memOv := readMemoryOverview()
	if memOv.Available {
		if shouldUpdateDeltas || c.memSamples == 0 {
			c.memSamples++
			c.memSum += memOv.UsagePercent
			if memOv.UsagePercent > c.memPeak {
				c.memPeak = memOv.UsagePercent
			}
		}
		memOv.UsagePercent = round1(memOv.UsagePercent)
		memOv.PeakPercent = round1(c.memPeak)
		if c.memSamples > 0 {
			memOv.AvgPercent = round1(c.memSum / float64(c.memSamples))
		}
	}

	// 5. Disk
	diskOv := readDiskOverview(c.dataPath)
	if diskOv.Available {
		diskOv.UsagePercent = round1(diskOv.UsagePercent)
	}

	// 6. Network interfaces & counters
	counters, hasCounters := readNetDevCounters()
	netOv, ifaceItems := c.buildNetworkSnapshot(now, counters, hasCounters, shouldUpdateDeltas)

	if shouldUpdateDeltas {
		c.lastSampleAt = now
	}

	return obsmodel.HostSnapshot{
		Host:    host,
		Process: proc,
		Resources: obsmodel.HostResourcesOverview{
			CPU:     cpuOv,
			Memory:  memOv,
			Disk:    diskOv,
			Network: netOv,
		},
		Interfaces: obsmodel.NetworkInterfacesOverview{
			Items: ifaceItems,
		},
	}, nil
}

func (c *Collector) buildNetworkSnapshot(
	now time.Time,
	counters map[string]netCounters,
	hasCounters bool,
	updateDeltas bool,
) (obsmodel.NetworkOverview, []obsmodel.NetworkInterfaceItem) {
	ifaces, _ := net.Interfaces()
	items := make([]obsmodel.NetworkInterfaceItem, 0, len(ifaces))

	var totalRx, totalTx uint64
	var primaryNames []string
	var fallbackNames []string

	for _, nif := range ifaces {
		if nif.Flags&net.FlagLoopback != 0 {
			continue
		}
		kind := classifyInterface(nif.Name)
		ipv4s, ipv6s := extractInterfaceAddrs(nif)
		isUp := nif.Flags&net.FlagUp != 0

		// Filter out uninteresting down/unaddressed virtual interfaces while always keeping VPN interfaces.
		isVPN := kind == "openvpn" || kind == "wireguard" || kind == "ipsec"
		if !isVPN && !isUp && len(ipv4s) == 0 && len(ipv6s) == 0 {
			continue
		}
		if kind == "virtual" && len(ipv4s) == 0 {
			continue
		}

		item := obsmodel.NetworkInterfaceItem{
			Name: nif.Name,
			Kind: kind,
			MAC:  nif.HardwareAddr.String(),
			Up:   isUp,
			MTU:  nif.MTU,
			IPv4: ipv4s,
			IPv6: ipv6s,
		}
		if hasCounters {
			if cnt, ok := counters[nif.Name]; ok {
				item.HasCounters = true
				item.RxBytes = cnt.rxBytes
				item.TxBytes = cnt.txBytes
			}
		}
		items = append(items, item)

		if kind == "physical" {
			primaryNames = append(primaryNames, nif.Name)
		} else {
			fallbackNames = append(fallbackNames, nif.Name)
		}
	}

	// Sort interfaces: physical first, then openvpn/wireguard/ipsec, then others, alphabetically within each group.
	sort.Slice(items, func(i, j int) bool {
		ri, rj := interfaceOrder(items[i].Kind), interfaceOrder(items[j].Kind)
		if ri != rj {
			return ri < rj
		}
		return items[i].Name < items[j].Name
	})

	netOv := obsmodel.NetworkOverview{
		Available: hasCounters,
	}
	if !hasCounters {
		return netOv, items
	}

	aggNames := primaryNames
	if len(aggNames) == 0 {
		aggNames = fallbackNames
	}
	aggSet := make(map[string]bool, len(aggNames))
	for _, n := range aggNames {
		aggSet[n] = true
		if cnt, ok := counters[n]; ok {
			totalRx += cnt.rxBytes
			totalTx += cnt.txBytes
		}
	}
	netOv.RxTotalBytes = totalRx
	netOv.TxTotalBytes = totalTx

	if updateDeltas {
		elapsed := 0.0
		if !c.lastNetAt.IsZero() {
			elapsed = now.Sub(c.lastNetAt).Seconds()
		}
		var aggRxRate, aggTxRate float64
		if elapsed > 0.05 && len(c.lastNet) > 0 {
			for name, cur := range counters {
				prev, ok := c.lastNet[name]
				if !ok {
					continue
				}
				var dRx, dTx uint64
				if cur.rxBytes >= prev.rxBytes {
					dRx = cur.rxBytes - prev.rxBytes
				}
				if cur.txBytes >= prev.txBytes {
					dTx = cur.txBytes - prev.txBytes
				}
				rxRate := float64(dRx) / elapsed
				txRate := float64(dTx) / elapsed
				c.lastIfaceRx[name] = rxRate
				c.lastIfaceTx[name] = txRate
				if aggSet[name] {
					aggRxRate += rxRate
					aggTxRate += txRate
				}
			}
			c.lastRxRate = aggRxRate
			c.lastTxRate = aggTxRate
			if aggRxRate > c.peakRxRate {
				c.peakRxRate = aggRxRate
			}
			if aggTxRate > c.peakTxRate {
				c.peakTxRate = aggTxRate
			}
		}
		c.lastNet = counters
		c.lastNetAt = now
	}

	for i := range items {
		items[i].RxBytesPerSec = round1(c.lastIfaceRx[items[i].Name])
		items[i].TxBytesPerSec = round1(c.lastIfaceTx[items[i].Name])
	}
	netOv.RxBytesPerSec = round1(c.lastRxRate)
	netOv.TxBytesPerSec = round1(c.lastTxRate)
	netOv.PeakRxBytesRate = round1(c.peakRxRate)
	netOv.PeakTxBytesRate = round1(c.peakTxRate)
	return netOv, items
}

func classifyInterface(name string) string {
	lower := strings.ToLower(name)
	switch {
	case strings.HasPrefix(lower, "tun"), strings.HasPrefix(lower, "tap"):
		return "openvpn"
	case strings.HasPrefix(lower, "wg"):
		return "wireguard"
	case strings.HasPrefix(lower, "xfrm"), strings.HasPrefix(lower, "ipsec"):
		return "ipsec"
	case strings.HasPrefix(lower, "docker"), strings.HasPrefix(lower, "br-"),
		strings.HasPrefix(lower, "veth"), strings.HasPrefix(lower, "virbr"),
		strings.HasPrefix(lower, "utun"), strings.HasPrefix(lower, "awdl"),
		strings.HasPrefix(lower, "llw"), strings.HasPrefix(lower, "bridge"),
		strings.HasPrefix(lower, "anpi"), strings.HasPrefix(lower, "ap"):
		return "virtual"
	default:
		return "physical"
	}
}

func interfaceOrder(kind string) int {
	switch kind {
	case "physical":
		return 0
	case "openvpn":
		return 1
	case "wireguard":
		return 2
	case "ipsec":
		return 3
	default:
		return 4
	}
}

func extractInterfaceAddrs(nif net.Interface) (ipv4, ipv6 []string) {
	addrs, err := nif.Addrs()
	if err != nil {
		return nil, nil
	}
	for _, a := range addrs {
		ipNet, ok := a.(*net.IPNet)
		if !ok || ipNet.IP == nil {
			continue
		}
		if ipNet.IP.IsLoopback() {
			continue
		}
		if v4 := ipNet.IP.To4(); v4 != nil {
			ones, _ := ipNet.Mask.Size()
			ipv4 = append(ipv4, fmt.Sprintf("%s/%d", v4.String(), ones))
		} else {
			if ipNet.IP.IsLinkLocalUnicast() {
				continue
			}
			ones, _ := ipNet.Mask.Size()
			ipv6 = append(ipv6, fmt.Sprintf("%s/%d", ipNet.IP.String(), ones))
		}
	}
	return ipv4, ipv6
}

func formatTimezone(t time.Time) string {
	name, offset := t.Zone()
	sign := "+"
	if offset < 0 {
		sign = "-"
		offset = -offset
	}
	h := offset / 3600
	m := (offset % 3600) / 60
	if name == "" {
		return fmt.Sprintf("UTC%s%02d:%02d", sign, h, m)
	}
	return fmt.Sprintf("%s UTC%s%02d:%02d", name, sign, h, m)
}

func clampPercent(v float64) float64 {
	if math.IsNaN(v) || math.IsInf(v, 0) || v < 0 {
		return 0
	}
	if v > 100 {
		return 100
	}
	return v
}

func round1(v float64) float64 {
	if math.IsNaN(v) || math.IsInf(v, 0) {
		return 0
	}
	return math.Round(v*10) / 10
}
