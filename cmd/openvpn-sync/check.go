package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"time"
)

func runStatusCmd(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("status", flag.ContinueOnError)
	fs.SetOutput(stderr)
	common := bindCommonFlags(fs)
	if err := fs.Parse(args); err != nil {
		return 2
	}
	client, err := common.loadClient()
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 2
	}
	var me myVPNResponse
	if err := client.doJSON(ctx, "GET", "/api/me", nil, &me); err != nil {
		fmt.Fprintf(stderr, "status failed: %v\n", err)
		return 1
	}
	fmt.Fprintf(stdout, "Account: %s (%s)\n", me.User.Username, me.User.ID)
	fmt.Fprintf(stdout, "Authorized Resources (%d):\n", len(me.Resources))
	for _, r := range me.Resources {
		ports := "all"
		if len(r.Ports) > 0 {
			parts := make([]string, len(r.Ports))
			for i, p := range r.Ports {
				if p.From == p.To {
					parts[i] = fmt.Sprintf("%s:%d", p.Protocol, p.From)
				} else {
					parts[i] = fmt.Sprintf("%s:%d-%d", p.Protocol, p.From, p.To)
				}
			}
			ports = strings.Join(parts, ",")
		}
		fmt.Fprintf(stdout, "  - %s: %s (ports: %s)\n", r.Name, strings.Join(r.Addresses, ", "), ports)
	}
	fmt.Fprintf(stdout, "Devices (%d):\n", len(me.Devices))
	for _, d := range me.Devices {
		flags := []string{d.Status}
		if d.ExpiringSoon {
			flags = append(flags, "cert-expiring-soon")
		}
		if d.RoutesNeedUpdate {
			flags = append(flags, "routes-need-sync")
		}
		fmt.Fprintf(stdout, "  - [%s] %s (%s) ip=%s [%s]\n", d.Protocol, d.Name, d.ID, d.TunnelIP, strings.Join(flags, ", "))
	}
	var su stepUpStatus
	if err := client.doJSON(ctx, "GET", "/api/me/stepup", nil, &su); err == nil && su.Required {
		if su.Active {
			fmt.Fprintf(stdout, "Step-Up Re-Auth: ACTIVE (until %s)\n", su.Expires)
		} else {
			fmt.Fprintln(stdout, "Step-Up Re-Auth: REQUIRED (complete verification in web portal)")
		}
	}
	return 0
}

func runCheckCmd(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("check", flag.ContinueOnError)
	fs.SetOutput(stderr)
	common := bindCommonFlags(fs)
	target := fs.String("target", "", "Target IPv4 or IPv6 address to check")
	proto := fs.String("proto", "tcp", "Probe protocol: tcp or udp")
	port := fs.Int("port", 0, "Optional target L4 port (1..65535) for authorization and reachability probe")
	probeTimeout := fs.Duration("probe-timeout", 3*time.Second, "Network probe timeout")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	ip, err := netip.ParseAddr(strings.TrimSpace(*target))
	if err != nil {
		fmt.Fprintf(stderr, "invalid -target IP %q: %v\n", *target, err)
		return 2
	}
	p := strings.ToLower(strings.TrimSpace(*proto))
	if p != "tcp" && p != "udp" {
		fmt.Fprintf(stderr, "invalid -proto %q (expected tcp or udp)\n", *proto)
		return 2
	}
	if *port < 0 || *port > 65535 {
		fmt.Fprintf(stderr, "invalid -port %d\n", *port)
		return 2
	}

	client, err := common.loadClient()
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 2
	}
	var me myVPNResponse
	if err := client.doJSON(ctx, "GET", "/api/me", nil, &me); err != nil {
		fmt.Fprintf(stderr, "fetch account resources failed: %v\n", err)
		return 1
	}

	authorized, matchedRes := matchAuthorizedResource(me.Resources, ip, p, uint16(*port))
	if !authorized {
		fmt.Fprintf(stdout, "[DENY] %s (proto=%s port=%d) is NOT covered by your current authorized resources.\n", ip, p, *port)
		return 1
	}
	fmt.Fprintf(stdout, "[ALLOW] Policy authorizes %s via resource %q.\n", ip, matchedRes)

	if me.WireGuard != nil && me.WireGuard.RoutesNeedUpdate {
		fmt.Fprintln(stdout, "[WARN] WireGuard AllowedIPs are outdated; run `openvpn-sync sync -protocol wireguard` first.")
	}
	var su stepUpStatus
	if err := client.doJSON(ctx, "GET", "/api/me/stepup", nil, &su); err == nil && su.Required && !su.Active {
		fmt.Fprintln(stdout, "[WARN] Step-Up re-authentication is required before data-plane traffic is permitted.")
	}

	if *port == 0 {
		return 0
	}
	addr := net.JoinHostPort(ip.String(), strconv.Itoa(*port))
	start := time.Now()
	dialer := &net.Dialer{Timeout: *probeTimeout}
	conn, dialErr := dialer.DialContext(ctx, p, addr)
	if dialErr != nil {
		fmt.Fprintf(stdout, "[UNREACHABLE] %s://%s dial failed (%v)\n", p, addr, dialErr)
		return 1
	}
	_ = conn.Close()
	fmt.Fprintf(stdout, "[REACHABLE] %s://%s connected in %dms\n", p, addr, time.Since(start).Milliseconds())
	return 0
}

func matchAuthorizedResource(resources []resourceView, target netip.Addr, proto string, port uint16) (bool, string) {
	for _, r := range resources {
		addrMatch := false
		for _, raw := range r.Addresses {
			if pfx, err := netip.ParsePrefix(raw); err == nil && pfx.Contains(target) {
				addrMatch = true
				break
			}
			if a, err := netip.ParseAddr(raw); err == nil && a == target {
				addrMatch = true
				break
			}
		}
		if !addrMatch {
			continue
		}
		if len(r.Ports) == 0 || port == 0 {
			return true, r.Name
		}
		for _, rule := range r.Ports {
			if strings.EqualFold(rule.Protocol, proto) && port >= rule.From && port <= rule.To {
				return true, r.Name
			}
		}
	}
	return false, ""
}
