// Package linkprobe runs lightweight periodic RTT/jitter/loss probes on the gateway
// for wg-mesh peers, active access node tunnels, and named exit targets.
package linkprobe

import (
	"context"
	"encoding/json"
	"math"
	"net"
	"net/http"
	"sync"
	"time"

	netmodel "github.com/goairix/openvpn/internal/domain/network/model"
	domain "github.com/goairix/openvpn/internal/infrastructure/persistence/statedoc"
)

const (
	defaultProbeInterval = 10 * time.Second
	defaultProbeTimeout  = 2 * time.Second
	rollingWindowSize    = 10
)

// Target defines one probeable mesh peer, site tunnel, or exit endpoint.
type Target struct {
	Kind string // "mesh", "site", "exit"
	ID   string
	Addr string // host:port for TCP dial probe
}

type probeHistory struct {
	results []probePoint
}

type probePoint struct {
	ok    bool
	rttMs float64
}

type dialProbeFunc func(ctx context.Context, addr string) (time.Duration, error)

// Prober periodically measures RTT, jitter, and rolling packet loss across configured targets.
type Prober struct {
	gatewayID string
	interval  time.Duration
	timeout   time.Duration
	probeFn   dialProbeFunc

	mu      sync.RWMutex
	targets []Target
	history map[string]*probeHistory
	latest  map[string]netmodel.LinkQualitySample
}

// NewProber constructs a gateway link quality prober.
func NewProber(gatewayID string) *Prober {
	if gatewayID == "" {
		gatewayID = "default"
	}
	return &Prober{
		gatewayID: gatewayID,
		interval:  defaultProbeInterval,
		timeout:   defaultProbeTimeout,
		probeFn:   defaultTCPProbe,
		history:   make(map[string]*probeHistory),
		latest:    make(map[string]netmodel.LinkQualitySample),
	}
}

func defaultTCPProbe(ctx context.Context, addr string) (time.Duration, error) {
	start := time.Now()
	d := &net.Dialer{Timeout: defaultProbeTimeout}
	conn, err := d.DialContext(ctx, "tcp", addr)
	if err != nil {
		return 0, err
	}
	_ = conn.Close()
	return time.Since(start), nil
}

// SetTargets replaces the active probe target list atomically and prunes stale history/latest entries.
func (p *Prober) SetTargets(targets []Target) {
	p.mu.Lock()
	p.targets = append([]Target(nil), targets...)
	keep := make(map[string]bool, len(targets))
	for _, t := range targets {
		keep[t.Kind+":"+t.ID] = true
	}
	for k := range p.history {
		if !keep[k] {
			delete(p.history, k)
		}
	}
	for k := range p.latest {
		if !keep[k] {
			delete(p.latest, k)
		}
	}
	p.mu.Unlock()
}

// UpdateFromSnapshot extracts TCP-probeable mesh peers (ProbeAddr, never UDP wg-mesh port) and PBR exit targets.
func (p *Prober) UpdateFromSnapshot(snap domain.Snapshot) {
	var targets []Target
	if snap.MeshBackbone != nil && snap.MeshBackbone.Enabled {
		for _, peer := range snap.MeshBackbone.Peers {
			addr := peer.ProbeAddr
			if addr == "" && peer.Endpoint != "" {
				// Fallback to TCP/443 on the peer's host rather than dialing the UDP WireGuard port.
				if host, _, err := net.SplitHostPort(peer.Endpoint); err == nil && host != "" {
					addr = net.JoinHostPort(host, "443")
				}
			}
			if addr != "" {
				targets = append(targets, Target{
					Kind: netmodel.LinkKindMesh,
					ID:   peer.GatewayID,
					Addr: addr,
				})
			}
		}
	}
	if snap.PBR != nil && snap.PBR.Enabled {
		seen := make(map[string]bool)
		for _, ex := range snap.PBR.Exits {
			if ex.ID != "" && ex.ProbeTarget != "" && !seen[ex.ID] {
				seen[ex.ID] = true
				targets = append(targets, Target{
					Kind: netmodel.LinkKindExit,
					ID:   ex.ID,
					Addr: ex.ProbeTarget,
				})
			}
		}
	}
	p.SetTargets(targets)
}

// ProbeOnce runs one synchronous probe round across all targets and updates rolling SLA metrics.
func (p *Prober) ProbeOnce(ctx context.Context) []netmodel.LinkQualitySample {
	p.mu.RLock()
	targets := append([]Target(nil), p.targets...)
	p.mu.RUnlock()

	if len(targets) == 0 {
		return nil
	}

	now := time.Now().UTC()
	out := make([]netmodel.LinkQualitySample, len(targets))
	var wg sync.WaitGroup
	for i, tgt := range targets {
		wg.Add(1)
		go func(idx int, t Target) {
			defer wg.Done()
			pctx, cancel := context.WithTimeout(ctx, p.timeout)
			dur, err := p.probeFn(pctx, t.Addr)
			cancel()

			key := t.Kind + ":" + t.ID
			p.mu.Lock()
			hist := p.history[key]
			if hist == nil {
				hist = &probeHistory{}
				p.history[key] = hist
			}
			pt := probePoint{ok: err == nil, rttMs: float64(dur.Microseconds()) / 1000.0}
			hist.results = append(hist.results, pt)
			if len(hist.results) > rollingWindowSize {
				hist.results = hist.results[len(hist.results)-rollingWindowSize:]
			}
			sample := summarizeHistory(p.gatewayID, t, hist.results, now)
			p.latest[key] = sample
			p.mu.Unlock()
			out[idx] = sample
		}(i, tgt)
	}
	wg.Wait()
	return out
}

func summarizeHistory(gwID string, t Target, pts []probePoint, now time.Time) netmodel.LinkQualitySample {
	var okCount int
	var sumRTT float64
	var rtts []float64
	for _, pt := range pts {
		if pt.ok {
			okCount++
			sumRTT += pt.rttMs
			rtts = append(rtts, pt.rttMs)
		}
	}
	lossPct := 100.0
	if len(pts) > 0 {
		lossPct = float64(len(pts)-okCount) * 100.0 / float64(len(pts))
	}
	meanRTT := 0.0
	if okCount > 0 {
		meanRTT = sumRTT / float64(okCount)
	}
	jitter := 0.0
	if len(rtts) > 1 {
		var diffSum float64
		for i := 1; i < len(rtts); i++ {
			diffSum += math.Abs(rtts[i] - rtts[i-1])
		}
		jitter = diffSum / float64(len(rtts)-1)
	}
	lastOK := len(pts) > 0 && pts[len(pts)-1].ok
	status := "healthy"
	if !lastOK || lossPct >= 100 {
		status = "down"
	} else if lossPct >= 5.0 || meanRTT > 300 {
		status = "degraded"
	}
	return netmodel.LinkQualitySample{
		GatewayID:  gwID,
		TargetKind: t.Kind,
		TargetID:   t.ID,
		TargetAddr: t.Addr,
		SampledAt:  now,
		RTTMs:      math.Round(meanRTT*10) / 10,
		JitterMs:   math.Round(jitter*10) / 10,
		LossPct:    math.Round(lossPct*10) / 10,
		Reachable:  lastOK,
		Status:     status,
	}
}

// Snapshot returns the most recent sample for every probed target.
func (p *Prober) Snapshot() []netmodel.LinkQualitySample {
	p.mu.RLock()
	defer p.mu.RUnlock()
	out := make([]netmodel.LinkQualitySample, 0, len(p.latest))
	for _, sm := range p.latest {
		out = append(out, sm)
	}
	return out
}

// Run executes ProbeOnce periodically until ctx is cancelled.
func (p *Prober) Run(ctx context.Context) {
	ticker := time.NewTicker(p.interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			p.ProbeOnce(ctx)
		}
	}
}

// Register mounts GET /link-quality on the gateway HTTP mux.
func (p *Prober) Register(mux *http.ServeMux) {
	mux.HandleFunc("GET /link-quality", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"Samples": p.Snapshot(),
		})
	})
}
