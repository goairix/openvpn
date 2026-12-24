// Package qos builds and applies controlled Linux tc HTB + fq_codel downlink rate limits for VPN interfaces.
package qos

import (
	"fmt"
	"net/netip"
	"slices"

	domain "github.com/goairix/openvpn/internal/infrastructure/persistence/statedoc"
)

// MaxTCClasses bounds how many per-device HTB leaf classes are installed per interface (minor 10..9989).
const MaxTCClasses = 9980

// DeviceRate identifies one user tunnel IP (and optional IPv6 tunnel IP) and its shared downlink rate cap in kbps.
type DeviceRate struct {
	Protocol     domain.VPNProtocol
	TunnelIP     netip.Addr
	TunnelIPv6   netip.Addr `json:",omitempty"`
	DownlinkKbps uint32
}

// Command represents one argument-slice invocation of the Linux `tc` utility (never shell-interpolated).
type Command struct {
	Args        []string
	IgnoreError bool
}

// BuildTCCommands constructs the deterministic sequence of `tc` commands to enforce downlink limits
// per managed VPN interface while leaving unlimited traffic and access nodes on class 1:9999.
func BuildTCCommands(ifaces map[domain.VPNProtocol]string, devices []DeviceRate) []Command {
	byProto := make(map[domain.VPNProtocol][]DeviceRate)
	for _, d := range devices {
		if d.DownlinkKbps == 0 || !d.TunnelIP.Is4() {
			continue
		}
		proto := d.Protocol.Effective()
		byProto[proto] = append(byProto[proto], d)
	}

	protos := make([]domain.VPNProtocol, 0, len(ifaces))
	for proto, name := range ifaces {
		if name != "" {
			protos = append(protos, proto)
		}
	}
	slices.Sort(protos)

	var cmds []Command
	for _, proto := range protos {
		iface := ifaces[proto]
		// Always clear prior root qdisc so disabling QoS or removing limits restores unthrottled forwarding.
		cmds = append(cmds, Command{
			Args:        []string{"qdisc", "del", "dev", iface, "root"},
			IgnoreError: true,
		})
		list := byProto[proto]
		if len(list) == 0 {
			continue
		}
		slices.SortFunc(list, func(a, b DeviceRate) int {
			return a.TunnelIP.Compare(b.TunnelIP)
		})
		if len(list) > MaxTCClasses {
			list = list[:MaxTCClasses]
		}

		// Root HTB with high-ceiling default class 1:9999 so unlimited users and access nodes stay unaffected.
		cmds = append(cmds,
			Command{Args: []string{"qdisc", "add", "dev", iface, "root", "handle", "1:", "htb", "default", "9999"}},
			Command{Args: []string{"class", "add", "dev", iface, "parent", "1:", "classid", "1:9999", "htb", "rate", "10000mbit", "ceil", "10000mbit"}},
		)
		for i, d := range list {
			minor := 10 + i
			classID := fmt.Sprintf("1:%d", minor)
			handle := fmt.Sprintf("%d:", minor)
			rate := fmt.Sprintf("%dkbit", d.DownlinkKbps)
			cmds = append(cmds,
				Command{Args: []string{"class", "add", "dev", iface, "parent", "1:", "classid", classID, "htb", "rate", rate, "ceil", rate}},
				// fq_codel is a best-effort bufferbloat AQM leaf; minimal/container kernels without sch_fq_codel
				// fall back cleanly to HTB's default leaf while preserving exact rate/ceil shaping.
				Command{Args: []string{"qdisc", "add", "dev", iface, "parent", classID, "handle", handle, "fq_codel"}, IgnoreError: true},
				Command{Args: []string{"filter", "add", "dev", iface, "protocol", "ip", "parent", "1:", "prio", "1", "u32", "match", "ip", "dst", d.TunnelIP.String() + "/32", "flowid", classID}},
			)
			if d.TunnelIPv6.IsValid() && d.TunnelIPv6.Is6() {
				cmds = append(cmds,
					Command{Args: []string{"filter", "add", "dev", iface, "protocol", "ipv6", "parent", "1:", "prio", "2", "u32", "match", "ip6", "dst", d.TunnelIPv6.String() + "/128", "flowid", classID}},
				)
			}
		}
	}
	return cmds
}

// DeviceRatesFromSnapshot extracts user device downlink caps from a policy snapshot.
// Dedicated access nodes live in snapshot.Sites and are intentionally exempt.
func DeviceRatesFromSnapshot(snapshot domain.Snapshot) []DeviceRate {
	out := make([]DeviceRate, 0, len(snapshot.Devices))
	for _, d := range snapshot.Devices {
		if d.DownlinkKbps > 0 {
			out = append(out, DeviceRate{
				Protocol:     d.Protocol.Effective(),
				TunnelIP:     d.TunnelIP,
				TunnelIPv6:   d.TunnelIPv6,
				DownlinkKbps: d.DownlinkKbps,
			})
		}
	}
	return out
}
