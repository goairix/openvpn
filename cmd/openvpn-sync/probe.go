package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"math"
	"net"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

type publicGateway struct {
	ID               string `json:"ID"`
	Name             string `json:"Name"`
	Region           string `json:"Region,omitempty"`
	Role             string `json:"Role"`
	Status           string `json:"Status"`
	PublicHost       string `json:"PublicHost"`
	OpenVPNPort      uint16 `json:"OpenVPNPort,omitempty"`
	OpenVPNProtocol  string `json:"OpenVPNProtocol,omitempty"`
	WireGuardEnabled bool   `json:"WireGuardEnabled"`
	WireGuardPort    uint16 `json:"WireGuardPort,omitempty"`
	WireGuardMTU     int    `json:"WireGuardMTU,omitempty"`
}

type publicGatewaysResponse struct {
	Gateways []publicGateway `json:"Gateways"`
}

type gatewayProbeResult struct {
	ID             string  `json:"ID"`
	Name           string  `json:"Name"`
	Region         string  `json:"Region,omitempty"`
	Role           string  `json:"Role"`
	Status         string  `json:"Status"`
	PublicHost     string  `json:"PublicHost"`
	ProbeTarget    string  `json:"ProbeTarget"`
	ProbeMethod    string  `json:"ProbeMethod"`
	Reachable      bool    `json:"Reachable"`
	Samples        int     `json:"Samples"`
	MinRTTMs       float64 `json:"MinRTTMs"`
	AvgRTTMs       float64 `json:"AvgRTTMs"`
	MaxRTTMs       float64 `json:"MaxRTTMs"`
	RecommendedMTU int     `json:"RecommendedMTU"`
	Recommended    bool    `json:"Recommended"`
	Error          string  `json:"Error,omitempty"`
}

func runProbeCmd(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("probe", flag.ContinueOnError)
	fs.SetOutput(stderr)
	common := bindCommonFlags(fs)
	samples := fs.Int("samples", 3, "Number of latency probe samples per gateway (1-10)")
	probeTimeout := fs.Duration("probe-timeout", 2*time.Second, "Timeout per probe attempt")
	asJSON := fs.Bool("json", false, "Output structured JSON")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *samples < 1 {
		*samples = 1
	}
	if *samples > 10 {
		*samples = 10
	}
	client, err := common.loadClient()
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 2
	}
	var resp publicGatewaysResponse
	if err := client.doJSON(ctx, "GET", "/api/me/gateways", nil, &resp); err != nil {
		fmt.Fprintf(stderr, "error fetching gateways: %v\n", err)
		return 1
	}

	results := probeGateways(ctx, resp.Gateways, *samples, *probeTimeout)
	if *asJSON {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(map[string]any{"Gateways": results})
		return 0
	}
	if len(results) == 0 {
		fmt.Fprintln(stdout, "No enabled gateways with public endpoints found.")
		return 0
	}
	fmt.Fprintf(stdout, "%-16s %-12s %-26s %-10s %-10s %-8s %s\n",
		"GATEWAY", "REGION", "TARGET", "REACHABLE", "AVG RTT", "MTU", "NOTE")
	for _, r := range results {
		region := r.Region
		if region == "" {
			region = "-"
		}
		rtt := "-"
		if r.Reachable {
			rtt = fmt.Sprintf("%.1fms", r.AvgRTTMs)
		}
		note := r.Error
		if r.Recommended {
			note = "* recommended"
		}
		fmt.Fprintf(stdout, "%-16s %-12s %-26s %-10t %-10s %-8d %s\n",
			r.Name, region, r.ProbeTarget, r.Reachable, rtt, r.RecommendedMTU, note)
	}
	return 0
}

func probeGateways(ctx context.Context, gateways []publicGateway, samples int, timeout time.Duration) []gatewayProbeResult {
	results := make([]gatewayProbeResult, len(gateways))
	var wg sync.WaitGroup
	sem := make(chan struct{}, 8)
	for i, gw := range gateways {
		wg.Add(1)
		go func(idx int, node publicGateway) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			results[idx] = probeOneGateway(ctx, node, samples, timeout)
		}(i, gw)
	}
	wg.Wait()

	slices.SortFunc(results, func(a, b gatewayProbeResult) int {
		if a.Reachable != b.Reachable {
			if a.Reachable {
				return -1
			}
			return 1
		}
		if a.Reachable && a.AvgRTTMs != b.AvgRTTMs {
			if a.AvgRTTMs < b.AvgRTTMs {
				return -1
			}
			return 1
		}
		return strings.Compare(a.ID, b.ID)
	})
	for i := range results {
		if results[i].Reachable {
			results[i].Recommended = true
			break
		}
	}
	return results
}

func probeOneGateway(ctx context.Context, gw publicGateway, samples int, timeout time.Duration) gatewayProbeResult {
	res := gatewayProbeResult{
		ID:             gw.ID,
		Name:           gw.Name,
		Region:         gw.Region,
		Role:           gw.Role,
		Status:         gw.Status,
		PublicHost:     gw.PublicHost,
		RecommendedMTU: recommendMTU(gw.WireGuardMTU, 0, false),
	}

	proto := "tcp"
	var port uint16
	switch {
	case gw.OpenVPNPort != 0 && strings.EqualFold(gw.OpenVPNProtocol, "tcp"):
		proto = "tcp"
		port = gw.OpenVPNPort
	case gw.OpenVPNPort != 0:
		proto = "udp"
		port = gw.OpenVPNPort
	case gw.WireGuardEnabled && gw.WireGuardPort != 0:
		proto = "udp"
		port = gw.WireGuardPort
	default:
		proto = "tcp"
		port = 443
	}
	target := net.JoinHostPort(gw.PublicHost, strconv.Itoa(int(port)))
	res.ProbeTarget = target
	res.ProbeMethod = proto

	dialer := &net.Dialer{Timeout: timeout}
	var rtts []float64
	var lastErr error
	isV6 := false
	for i := 0; i < samples; i++ {
		if ctx.Err() != nil {
			lastErr = ctx.Err()
			break
		}
		start := time.Now()
		if proto == "tcp" {
			conn, err := dialer.DialContext(ctx, "tcp", target)
			if err != nil {
				lastErr = err
				continue
			}
			if ra, ok := conn.RemoteAddr().(*net.TCPAddr); ok && ra.IP.To4() == nil {
				isV6 = true
			}
			_ = conn.Close()
			rtts = append(rtts, float64(time.Since(start).Microseconds())/1000.0)
		} else {
			// For UDP endpoints, measure DNS resolution + socket dial round-trip and check reachability.
			ips, err := net.DefaultResolver.LookupIPAddr(ctx, gw.PublicHost)
			if err != nil || len(ips) == 0 {
				if err != nil {
					lastErr = err
				} else {
					lastErr = fmt.Errorf("no IP addresses resolved")
				}
				continue
			}
			if ips[0].IP.To4() == nil {
				isV6 = true
			}
			udpTarget := net.JoinHostPort(ips[0].IP.String(), strconv.Itoa(int(port)))
			conn, err := dialer.DialContext(ctx, "udp", udpTarget)
			if err != nil {
				lastErr = err
				continue
			}
			_ = conn.Close()
			rtts = append(rtts, float64(time.Since(start).Microseconds())/1000.0)
		}
	}

	res.Samples = len(rtts)
	if len(rtts) == 0 {
		if lastErr != nil {
			res.Error = lastErr.Error()
		} else {
			res.Error = "probe failed"
		}
		return res
	}
	res.Reachable = true
	minV, maxV, sum := rtts[0], rtts[0], 0.0
	for _, v := range rtts {
		if v < minV {
			minV = v
		}
		if v > maxV {
			maxV = v
		}
		sum += v
	}
	res.MinRTTMs = math.Round(minV*100) / 100
	res.MaxRTTMs = math.Round(maxV*100) / 100
	res.AvgRTTMs = math.Round((sum/float64(len(rtts)))*100) / 100
	res.RecommendedMTU = recommendMTU(gw.WireGuardMTU, res.AvgRTTMs, isV6)
	return res
}

func recommendMTU(baseMTU int, avgRTTMs float64, isV6 bool) int {
	mtu := baseMTU
	if mtu <= 0 {
		mtu = 1420
	}
	if isV6 && mtu > 1280 {
		mtu = 1280
	} else if avgRTTMs >= 120 && mtu > 1360 {
		// High-latency WAN / cellular paths benefit from slightly smaller MTU to avoid fragmentation.
		mtu = 1360
	}
	return mtu
}
