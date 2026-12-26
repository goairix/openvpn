package firewall

import (
	"context"
	"encoding/json"
	"fmt"
	"net/netip"
	"os/exec"
	"regexp"
	"slices"
	"strconv"
	"strings"

	domain "github.com/goairix/openvpn/internal/infrastructure/persistence/statedoc"
)

const (
	managedTable       = "openvpn_management"
	configBarrierTable = "openvpn_config_barrier"
)

var (
	interfaceName = regexp.MustCompile(`^[a-zA-Z0-9_.-]{1,15}$`)
	versionMarker = regexp.MustCompile(`^version_([0-9]+)_([a-f0-9]{64})$`)
)

// PolicyBatch renders a single transaction that replaces only the managed table.
func PolicyBatch(interfaces Interfaces, snapshot Snapshot, replace bool) (string, PolicyStatus, error) {
	if err := interfaces.Validate(); err != nil {
		return "", PolicyStatus{}, err
	}
	if snapshot.IPsec == nil || !snapshot.IPsec.Config.Enabled {
		interfaces.IPsec = ""
	}
	snapshot, digest, err := canonicalSnapshot(snapshot)
	if err != nil {
		return "", PolicyStatus{}, err
	}
	for _, d := range snapshot.Devices {
		if interfaces.name(d.Protocol) == "" {
			return "", PolicyStatus{}, fmt.Errorf("missing source interface")
		}
	}
	for _, s := range snapshot.Sites {
		if interfaces.name(s.Protocol) == "" {
			return "", PolicyStatus{}, fmt.Errorf("missing site interface")
		}
	}
	managedNames := interfaces.names()
	for _, site := range snapshot.Sites {
		if len(site.Mappings) > 0 {
			managedNames = append(managedNames, domain.MappingInterface(site.MappingPort))
		}
	}
	var rules strings.Builder
	if replace {
		fmt.Fprintf(&rules, "delete table inet %s\n", managedTable)
	}
	fmt.Fprintf(&rules, "table inet %s {\n chain version_%d_%s {}\n set isolated { type ipv4_addr; }\n set isolated_v6 { type ipv6_addr; }\n", managedTable, snapshot.Version, digest)
	logDeny := snapshot.FlowAuditMode == "deny" || snapshot.FlowAuditMode == "all"
	logAllow := snapshot.FlowAuditMode == "all"
	if logAllow {
		rules.WriteString(" chain log_allow {\n ct state new limit rate 200/second log prefix \"vpn-allow \" group 10 snaplen 64\n accept\n }\n")
	}
	if logDeny {
		rules.WriteString(" chain log_deny {\n ct state new limit rate 50/second log prefix \"vpn-deny \" group 10 snaplen 64\n drop\n }\n")
	}
	allowVerdict := "accept"
	if logAllow {
		allowVerdict = "jump log_allow"
	}
	denyVerdict := "drop"
	if logDeny {
		denyVerdict = "jump log_deny"
	}
	anyExitV4 := false
	anyExitV6 := false
	for _, d := range snapshot.Devices {
		if d.AllowExitNode {
			anyExitV4 = true
		}
		if d.AllowExitNodeV6 && d.TunnelIPv6.IsValid() {
			anyExitV6 = true
		}
	}
	pbrActive := snapshot.PBR != nil && snapshot.PBR.Enabled && len(snapshot.PBR.Exits) > 0
	meshActive := snapshot.MeshBackbone != nil && snapshot.MeshBackbone.Enabled
	if anyExitV4 || pbrActive || meshActive {
		rules.WriteString(" set exit_private_v4 { type ipv4_addr; flags interval; auto-merge; elements = { 0.0.0.0/8, 10.0.0.0/8, 100.64.0.0/10, 127.0.0.0/8, 169.254.0.0/16, 172.16.0.0/12, 192.168.0.0/16, 224.0.0.0/4, 240.0.0.0/4 }; }\n")
	}
	if anyExitV6 || pbrActive || meshActive {
		rules.WriteString(" set exit_private_v6 { type ipv6_addr; flags interval; auto-merge; elements = { ::/128, ::1/128, 64:ff9b::/96, fc00::/7, fe80::/10, ff00::/8 }; }\n")
	}
	if pbrActive {
		seenSets := make(map[string]bool, len(snapshot.PBR.Exits))
		for _, ex := range snapshot.PBR.Exits {
			if !ex.Direct && ex.FWMark == 0 {
				continue
			}
			key := pbrSetKey(ex)
			if seenSets[key] {
				continue
			}
			seenSets[key] = true
			writeTimeoutPrefixSet(&rules, "pbr_v4_"+key, "ipv4_addr", dedupePrefixes(ex.StaticCIDRsV4))
			writeTimeoutPrefixSet(&rules, "pbr_v6_"+key, "ipv6_addr", dedupePrefixes(ex.StaticCIDRsV6))
			if len(ex.SrcV4) > 0 {
				writeAddrSet(&rules, "pbr_src_v4_"+key, "ipv4_addr", ex.SrcV4)
			}
			if len(ex.SrcV6) > 0 {
				writeAddrSet(&rules, "pbr_src_v6_"+key, "ipv6_addr", ex.SrcV6)
			}
		}
	}
	for n, d := range snapshot.Devices {
		v4Dests, v6Dests := splitPrefixesByFamily(d.Destinations)
		if len(v4Dests) > 0 {
			writePrefixSet(&rules, fmt.Sprintf("device_%d", n), "ipv4_addr", v4Dests)
		}
		if len(v6Dests) > 0 {
			writePrefixSet(&rules, fmt.Sprintf("device_%d_v6", n), "ipv6_addr", v6Dests)
		}
		v4ICMP, v6ICMP := splitPrefixesByFamily(d.ICMPDestinations)
		if len(v4ICMP) > 0 {
			writePrefixSet(&rules, fmt.Sprintf("device_%d_icmp", n), "ipv4_addr", v4ICMP)
		}
		if len(v6ICMP) > 0 {
			writePrefixSet(&rules, fmt.Sprintf("device_%d_icmp_v6", n), "ipv6_addr", v6ICMP)
		}
	}
	for _, hook := range []string{"input", "output"} {
		fmt.Fprintf(&rules, " chain vpn_%s { type filter hook %s priority -5; policy accept;\n", hook, hook)
		if snapshot.DNSProxy != nil && snapshot.DNSProxy.Enabled && len(snapshot.DNSProxy.TunnelGateways) > 0 {
			dnsPort := snapshot.DNSProxy.ListenPort
			if dnsPort == 0 {
				dnsPort = 53
			}
			for _, iface := range interfaces.names() {
				for _, gw := range snapshot.DNSProxy.TunnelGateways {
					if hook == "input" {
						if gw.Is4() {
							fmt.Fprintf(&rules, " iifname %q ip daddr %s udp dport %d accept\n", iface, gw, dnsPort)
							fmt.Fprintf(&rules, " iifname %q ip daddr %s tcp dport %d accept\n", iface, gw, dnsPort)
						} else if gw.Is6() {
							fmt.Fprintf(&rules, " iifname %q ip6 daddr %s udp dport %d accept\n", iface, gw, dnsPort)
							fmt.Fprintf(&rules, " iifname %q ip6 daddr %s tcp dport %d accept\n", iface, gw, dnsPort)
						}
					} else {
						if gw.Is4() {
							fmt.Fprintf(&rules, " oifname %q ct state established,related ip saddr %s udp sport %d accept\n", iface, gw, dnsPort)
							fmt.Fprintf(&rules, " oifname %q ct state established,related ip saddr %s tcp sport %d accept\n", iface, gw, dnsPort)
						} else if gw.Is6() {
							fmt.Fprintf(&rules, " oifname %q ct state established,related ip6 saddr %s udp sport %d accept\n", iface, gw, dnsPort)
							fmt.Fprintf(&rules, " oifname %q ct state established,related ip6 saddr %s tcp sport %d accept\n", iface, gw, dnsPort)
						}
					}
				}
			}
		}
		if len(snapshot.ZTNATargets) > 0 {
			for _, iface := range managedNames {
				for _, target := range snapshot.ZTNATargets {
					if hook == "output" {
						if target.Prefix.Addr().Is4() {
							fmt.Fprintf(&rules, " oifname %q ip daddr %s tcp dport %d accept\n", iface, target.Prefix, target.Port)
						} else if target.Prefix.Addr().Is6() {
							fmt.Fprintf(&rules, " oifname %q ip6 daddr %s tcp dport %d accept\n", iface, target.Prefix, target.Port)
						}
					} else {
						if target.Prefix.Addr().Is4() {
							fmt.Fprintf(&rules, " iifname %q ct direction reply ct state established ip saddr %s tcp sport %d accept\n", iface, target.Prefix, target.Port)
						} else if target.Prefix.Addr().Is6() {
							fmt.Fprintf(&rules, " iifname %q ct direction reply ct state established ip6 saddr %s tcp sport %d accept\n", iface, target.Prefix, target.Port)
						}
					}
				}
			}
		}
		for _, iface := range managedNames {
			direction := "iifname"
			if hook == "output" {
				direction = "oifname"
			}
			fmt.Fprintf(&rules, " %s %q drop\n", direction, iface)
		}
		fmt.Fprintf(&rules, " %s %q drop\n", map[string]string{"input": "iifname", "output": "oifname"}[hook], "wgm-*")
		rules.WriteString(" }\n")
	}
	if len(snapshot.Sites) > 0 {
		var all []netip.Prefix
		for n, site := range snapshot.Sites {
			all = append(all, site.Destinations()...)
			writePrefixSet(&rules, fmt.Sprintf("site_%d", n), "ipv4_addr", site.Destinations())
		}
		writePrefixSet(&rules, "site_networks", "ipv4_addr", all)
		rules.WriteString(" chain site_forward {\n ip saddr @isolated drop\n ip daddr @isolated drop\n ip6 saddr @isolated_v6 drop\n ip6 daddr @isolated_v6 drop\n")
		for _, d := range snapshot.Devices {
			if (len(d.Destinations) == 0 && len(d.PortRules) == 0) || d.UplinkKbps == 0 {
				continue
			}
			kbytes, burst := uplinkRateParams(d.UplinkKbps)
			fmt.Fprintf(&rules, " iifname %q ip saddr %s limit rate over %d kbytes/second burst %d kbytes drop\n", interfaces.name(d.Protocol), d.TunnelIP, kbytes, burst)
			if d.TunnelIPv6.IsValid() {
				fmt.Fprintf(&rules, " iifname %q ip6 saddr %s limit rate over %d kbytes/second burst %d kbytes drop\n", interfaces.name(d.Protocol), d.TunnelIPv6, kbytes, burst)
			}
		}
		for n, d := range snapshot.Devices {
			v4Dests, _ := splitPrefixesByFamily(d.Destinations)
			v4Ports, _ := splitPortRulesByFamily(d.PortRules)
			v4ICMP, _ := splitPrefixesByFamily(d.ICMPDestinations)
			if len(v4Dests) == 0 && len(v4Ports) == 0 && len(v4ICMP) == 0 {
				continue
			}
			for j, site := range snapshot.Sites {
				source, target := interfaces.name(d.Protocol), interfaces.name(site.Protocol)
				if len(site.Mappings) > 0 {
					target = domain.MappingInterface(site.MappingPort)
				}
				if len(v4Dests) > 0 {
					fmt.Fprintf(&rules, " iifname %q oifname %q ct direction original ip saddr %s ip daddr @site_%d ip daddr @device_%d %s\n", source, target, d.TunnelIP, j, n, allowVerdict)
					fmt.Fprintf(&rules, " iifname %q oifname %q ct direction reply ct state established ip daddr %s ip saddr @site_%d ip saddr @device_%d accept\n", target, source, d.TunnelIP, j, n)
				}
				if len(v4ICMP) > 0 {
					fmt.Fprintf(&rules, " iifname %q oifname %q ct direction original ip saddr %s ip daddr @site_%d ip daddr @device_%d_icmp ip protocol icmp icmp type echo-request %s\n", source, target, d.TunnelIP, j, n, allowVerdict)
					fmt.Fprintf(&rules, " iifname %q oifname %q ct direction reply ct state established ip daddr %s ip saddr @site_%d ip saddr @device_%d_icmp ip protocol icmp icmp type echo-reply accept\n", target, source, d.TunnelIP, j, n)
				}
				for _, pr := range v4Ports {
					ports := formatNFTPort(pr.From, pr.To)
					fmt.Fprintf(&rules, " iifname %q oifname %q ct direction original ip saddr %s ip daddr @site_%d ip daddr %s %s dport %s %s\n", source, target, d.TunnelIP, j, pr.Prefix, pr.Protocol, ports, allowVerdict)
					fmt.Fprintf(&rules, " iifname %q oifname %q ct direction reply ct state established ip daddr %s ip saddr @site_%d ip saddr %s %s sport %s accept\n", target, source, d.TunnelIP, j, pr.Prefix, pr.Protocol, ports)
				}
			}
		}
		if len(snapshot.SiteRoutes) > 0 {
			siteIdx := make(map[string]int, len(snapshot.Sites))
			siteIface := make(map[string]string, len(snapshot.Sites))
			for j, site := range snapshot.Sites {
				siteIdx[site.ID] = j
				ifaceName := interfaces.name(site.Protocol)
				if len(site.Mappings) > 0 {
					ifaceName = domain.MappingInterface(site.MappingPort)
				}
				siteIface[site.ID] = ifaceName
			}
			emitS2S := func(srcIdx, dstIdx int, srcIf, dstIf string, ports []domain.PortRule) {
				if len(ports) == 0 {
					fmt.Fprintf(&rules, " iifname %q oifname %q ct direction original ip saddr @site_%d ip daddr @site_%d %s\n", srcIf, dstIf, srcIdx, dstIdx, allowVerdict)
					fmt.Fprintf(&rules, " iifname %q oifname %q ct direction reply ct state established ip saddr @site_%d ip daddr @site_%d accept\n", dstIf, srcIf, dstIdx, srcIdx)
					return
				}
				for _, pr := range ports {
					ps := formatNFTPort(pr.From, pr.To)
					fmt.Fprintf(&rules, " iifname %q oifname %q ct direction original ip saddr @site_%d ip daddr @site_%d %s dport %s %s\n", srcIf, dstIf, srcIdx, dstIdx, pr.Protocol, ps, allowVerdict)
					fmt.Fprintf(&rules, " iifname %q oifname %q ct direction reply ct state established ip saddr @site_%d ip daddr @site_%d %s sport %s accept\n", dstIf, srcIf, dstIdx, srcIdx, pr.Protocol, ps)
				}
			}
			for _, sr := range snapshot.SiteRoutes {
				si, ok1 := siteIdx[sr.SourceSiteID]
				di, ok2 := siteIdx[sr.DestSiteID]
				if !ok1 || !ok2 {
					continue
				}
				emitS2S(si, di, siteIface[sr.SourceSiteID], siteIface[sr.DestSiteID], sr.Ports)
				if sr.Bidirectional {
					emitS2S(di, si, siteIface[sr.DestSiteID], siteIface[sr.SourceSiteID], sr.Ports)
				}
			}
		}
		fmt.Fprintf(&rules, " %s\n }\n", denyVerdict)
	}
	rules.WriteString(" chain vpn_forward { type filter hook forward priority -5; policy accept;\n")
	for _, from := range managedNames {
		for _, to := range managedNames {
			action := "drop"
			if len(snapshot.Sites) > 0 {
				action = "jump site_forward"
			}
			fmt.Fprintf(&rules, " iifname %q oifname %q %s\n", from, to, action)
		}
	}
	for _, iface := range managedNames {
		if len(snapshot.Sites) > 0 {
			fmt.Fprintf(&rules, " iifname %q ip daddr @site_networks drop\n oifname %q ip saddr @site_networks drop\n", iface, iface)
		}
		fmt.Fprintf(&rules, " iifname %q ip saddr @isolated drop\n oifname %q ip daddr @isolated drop\n", iface, iface)
		fmt.Fprintf(&rules, " iifname %q ip6 saddr @isolated_v6 drop\n oifname %q ip6 daddr @isolated_v6 drop\n", iface, iface)
	}
	rules.WriteString(" iifname \"wgm-*\" drop\n oifname \"wgm-*\" drop\n")
	for n, d := range snapshot.Devices {
		if len(d.Destinations) == 0 && len(d.PortRules) == 0 && len(d.ICMPDestinations) == 0 && !d.AllowExitNode {
			continue
		}
		v4Dests, v6Dests := splitPrefixesByFamily(d.Destinations)
		v4Ports, v6Ports := splitPortRulesByFamily(d.PortRules)
		v4ICMP, v6ICMP := splitPrefixesByFamily(d.ICMPDestinations)
		iface := interfaces.name(d.Protocol)
		if d.UplinkKbps > 0 {
			kbytes, burst := uplinkRateParams(d.UplinkKbps)
			fmt.Fprintf(&rules, " iifname %q ip saddr %s limit rate over %d kbytes/second burst %d kbytes drop\n", iface, d.TunnelIP, kbytes, burst)
			if d.TunnelIPv6.IsValid() {
				fmt.Fprintf(&rules, " iifname %q ip6 saddr %s limit rate over %d kbytes/second burst %d kbytes drop\n", iface, d.TunnelIPv6, kbytes, burst)
			}
		}
		if len(v4Dests) > 0 {
			fmt.Fprintf(&rules, " iifname %q ip saddr %s ip daddr @device_%d %s\n", iface, d.TunnelIP, n, allowVerdict)
			fmt.Fprintf(&rules, " oifname %q ct direction reply ct state established ip daddr %s ip saddr @device_%d accept\n", iface, d.TunnelIP, n)
		}
		if len(v4ICMP) > 0 {
			fmt.Fprintf(&rules, " iifname %q ip saddr %s ip daddr @device_%d_icmp ip protocol icmp icmp type echo-request %s\n", iface, d.TunnelIP, n, allowVerdict)
			fmt.Fprintf(&rules, " oifname %q ct direction reply ct state established ip daddr %s ip saddr @device_%d_icmp ip protocol icmp icmp type echo-reply accept\n", iface, d.TunnelIP, n)
		}
		for _, pr := range v4Ports {
			ports := formatNFTPort(pr.From, pr.To)
			fmt.Fprintf(&rules, " iifname %q ip saddr %s ip daddr %s %s dport %s %s\n", iface, d.TunnelIP, pr.Prefix, pr.Protocol, ports, allowVerdict)
			fmt.Fprintf(&rules, " oifname %q ct direction reply ct state established ip daddr %s ip saddr %s %s sport %s accept\n", iface, d.TunnelIP, pr.Prefix, pr.Protocol, ports)
		}
		if d.TunnelIPv6.IsValid() {
			if len(v6Dests) > 0 {
				fmt.Fprintf(&rules, " iifname %q ip6 saddr %s ip6 daddr @device_%d_v6 %s\n", iface, d.TunnelIPv6, n, allowVerdict)
				fmt.Fprintf(&rules, " oifname %q ct direction reply ct state established ip6 daddr %s ip6 saddr @device_%d_v6 accept\n", iface, d.TunnelIPv6, n)
			}
			if len(v6ICMP) > 0 {
				fmt.Fprintf(&rules, " iifname %q ip6 saddr %s ip6 daddr @device_%d_icmp_v6 ip6 nexthdr icmpv6 icmpv6 type echo-request %s\n", iface, d.TunnelIPv6, n, allowVerdict)
				fmt.Fprintf(&rules, " oifname %q ct direction reply ct state established ip6 daddr %s ip6 saddr @device_%d_icmp_v6 ip6 nexthdr icmpv6 icmpv6 type echo-reply accept\n", iface, d.TunnelIPv6, n)
			}
			for _, pr := range v6Ports {
				ports := formatNFTPort(pr.From, pr.To)
				fmt.Fprintf(&rules, " iifname %q ip6 saddr %s ip6 daddr %s %s dport %s %s\n", iface, d.TunnelIPv6, pr.Prefix, pr.Protocol, ports, allowVerdict)
				fmt.Fprintf(&rules, " oifname %q ct direction reply ct state established ip6 daddr %s ip6 saddr %s %s sport %s accept\n", iface, d.TunnelIPv6, pr.Prefix, pr.Protocol, ports)
			}
		}
		if d.AllowExitNode {
			fmt.Fprintf(&rules, " iifname %q ip saddr %s ip daddr != @exit_private_v4 %s\n", iface, d.TunnelIP, allowVerdict)
			fmt.Fprintf(&rules, " oifname %q ct direction reply ct state established ip daddr %s ip saddr != @exit_private_v4 accept\n", iface, d.TunnelIP)
			if d.AllowExitNodeV6 && d.TunnelIPv6.IsValid() {
				fmt.Fprintf(&rules, " iifname %q ip6 saddr %s ip6 daddr != @exit_private_v6 %s\n", iface, d.TunnelIPv6, allowVerdict)
				fmt.Fprintf(&rules, " oifname %q ct direction reply ct state established ip6 daddr %s ip6 saddr != @exit_private_v6 accept\n", iface, d.TunnelIPv6)
			}
		}
	}
	for _, iface := range managedNames {
		fmt.Fprintf(&rules, " iifname %q %s\n oifname %q drop\n", iface, denyVerdict, iface)
	}
	if meshActive {
		// Default-deny wg-mesh: permit only explicitly routed cross-gateway prefixes or public egress transit;
		// never rely on blanket ct state established,related accept.
		for _, xr := range snapshot.MeshBackbone.CrossGatewayRoutes {
			if !xr.Destination.IsValid() {
				continue
			}
			pfx := xr.Destination.Masked()
			if pfx.Addr().Is6() {
				fmt.Fprintf(&rules, " iifname \"wg-mesh\" ip6 daddr %s accept\n", pfx.String())
				fmt.Fprintf(&rules, " oifname \"wg-mesh\" ip6 daddr %s accept\n", pfx.String())
				fmt.Fprintf(&rules, " iifname \"wg-mesh\" ct direction reply ct state established ip6 saddr %s accept\n", pfx.String())
				fmt.Fprintf(&rules, " oifname \"wg-mesh\" ct direction reply ct state established ip6 saddr %s accept\n", pfx.String())
			} else {
				fmt.Fprintf(&rules, " iifname \"wg-mesh\" ip daddr %s accept\n", pfx.String())
				fmt.Fprintf(&rules, " oifname \"wg-mesh\" ip daddr %s accept\n", pfx.String())
				fmt.Fprintf(&rules, " iifname \"wg-mesh\" ct direction reply ct state established ip saddr %s accept\n", pfx.String())
				fmt.Fprintf(&rules, " oifname \"wg-mesh\" ct direction reply ct state established ip saddr %s accept\n", pfx.String())
			}
		}
		rules.WriteString(" iifname \"wg-mesh\" ip daddr != @exit_private_v4 accept\n")
		rules.WriteString(" oifname \"wg-mesh\" ct direction reply ct state established ip saddr != @exit_private_v4 accept\n")
		rules.WriteString(" iifname \"wg-mesh\" ip6 daddr != @exit_private_v6 accept\n")
		rules.WriteString(" oifname \"wg-mesh\" ct direction reply ct state established ip6 saddr != @exit_private_v6 accept\n")
		rules.WriteString(" iifname \"wg-mesh\" drop\n")
		rules.WriteString(" oifname \"wg-mesh\" drop\n")
	}
	rules.WriteString(" }\n")
	if pbrActive {
		rules.WriteString(" chain vpn_pbr_prerouting { type filter hook prerouting priority mangle; policy accept;\n")
		// Mandatory private-network escape guard: RFC 1918 / CGNAT / Loopback / Link-Local / ULA NEVER enter exit PBR.
		rules.WriteString(" ip daddr @exit_private_v4 return\n")
		rules.WriteString(" ip6 daddr @exit_private_v6 return\n")
		for _, iface := range managedNames {
			for _, ex := range snapshot.PBR.Exits {
				if !ex.Direct && ex.FWMark == 0 {
					continue
				}
				key := pbrSetKey(ex)
				srcV4Clause := ""
				srcV6Clause := ""
				if len(ex.SrcV4) > 0 {
					srcV4Clause = " ip saddr @pbr_src_v4_" + key
				}
				if len(ex.SrcV6) > 0 {
					srcV6Clause = " ip6 saddr @pbr_src_v6_" + key
				}
				switch {
				case ex.Direct:
					if len(ex.SrcV6) == 0 || len(ex.SrcV4) > 0 {
						fmt.Fprintf(&rules, " iifname %q%s ip daddr @pbr_v4_%s return\n", iface, srcV4Clause, key)
					}
					if len(ex.SrcV4) == 0 || len(ex.SrcV6) > 0 {
						fmt.Fprintf(&rules, " iifname %q%s ip6 daddr @pbr_v6_%s return\n", iface, srcV6Clause, key)
					}
				case ex.Block:
					if len(ex.SrcV6) == 0 || len(ex.SrcV4) > 0 {
						fmt.Fprintf(&rules, " iifname %q%s ip daddr @pbr_v4_%s drop\n", iface, srcV4Clause, key)
					}
					if len(ex.SrcV4) == 0 || len(ex.SrcV6) > 0 {
						fmt.Fprintf(&rules, " iifname %q%s ip6 daddr @pbr_v6_%s drop\n", iface, srcV6Clause, key)
					}
				default:
					if len(ex.SrcV6) == 0 || len(ex.SrcV4) > 0 {
						fmt.Fprintf(&rules, " iifname %q%s ip daddr @pbr_v4_%s meta mark set 0x%x return\n", iface, srcV4Clause, key, ex.FWMark)
					}
					if len(ex.SrcV4) == 0 || len(ex.SrcV6) > 0 {
						fmt.Fprintf(&rules, " iifname %q%s ip6 daddr @pbr_v6_%s meta mark set 0x%x return\n", iface, srcV6Clause, key, ex.FWMark)
					}
				}
			}
		}
		rules.WriteString(" }\n")
	}
	if snapshot.NAT || anyExitV4 || anyExitV6 || meshActive {
		rules.WriteString(" chain vpn_nat { type nat hook postrouting priority srcnat; policy accept;\n")
		if meshActive {
			rules.WriteString(" iifname \"wg-mesh\" oifname != \"wg-mesh\" ip daddr != @exit_private_v4 masquerade\n")
			rules.WriteString(" iifname \"wg-mesh\" oifname != \"wg-mesh\" ip6 daddr != @exit_private_v6 masquerade\n")
		}
		for n, d := range snapshot.Devices {
			if d.AllowExitNode {
				iface := interfaces.name(d.Protocol)
				fmt.Fprintf(&rules, " iifname %q", iface)
				for _, m := range managedNames {
					fmt.Fprintf(&rules, " oifname != %q", m)
				}
				fmt.Fprintf(&rules, " oifname != \"wgm-*\" ip saddr %s ip daddr != @exit_private_v4 masquerade\n", d.TunnelIP)
				if d.AllowExitNodeV6 && d.TunnelIPv6.IsValid() {
					fmt.Fprintf(&rules, " iifname %q", iface)
					for _, m := range managedNames {
						fmt.Fprintf(&rules, " oifname != %q", m)
					}
					fmt.Fprintf(&rules, " oifname != \"wgm-*\" ip6 saddr %s ip6 daddr != @exit_private_v6 masquerade\n", d.TunnelIPv6)
				}
			}
			if !snapshot.NAT || (len(d.Destinations) == 0 && len(d.PortRules) == 0 && len(d.ICMPDestinations) == 0) || d.Protocol == domain.ProtocolWireGuard {
				continue
			}
			v4Dests, v6Dests := splitPrefixesByFamily(d.Destinations)
			v4Ports, v6Ports := splitPortRulesByFamily(d.PortRules)
			v4ICMP, v6ICMP := splitPrefixesByFamily(d.ICMPDestinations)
			if len(v4Dests) > 0 {
				fmt.Fprintf(&rules, " iifname %q", interfaces.OpenVPN)
				for _, iface := range managedNames {
					fmt.Fprintf(&rules, " oifname != %q", iface)
				}
				fmt.Fprintf(&rules, " oifname != \"wgm-*\" ip saddr %s ip daddr @device_%d masquerade\n", d.TunnelIP, n)
			}
			if len(v4ICMP) > 0 {
				fmt.Fprintf(&rules, " iifname %q", interfaces.OpenVPN)
				for _, iface := range managedNames {
					fmt.Fprintf(&rules, " oifname != %q", iface)
				}
				fmt.Fprintf(&rules, " oifname != \"wgm-*\" ip saddr %s ip daddr @device_%d_icmp ip protocol icmp masquerade\n", d.TunnelIP, n)
			}
			for _, pr := range v4Ports {
				fmt.Fprintf(&rules, " iifname %q", interfaces.OpenVPN)
				for _, iface := range managedNames {
					fmt.Fprintf(&rules, " oifname != %q", iface)
				}
				fmt.Fprintf(&rules, " oifname != \"wgm-*\" ip saddr %s ip daddr %s %s dport %s masquerade\n", d.TunnelIP, pr.Prefix, pr.Protocol, formatNFTPort(pr.From, pr.To))
			}
			if d.TunnelIPv6.IsValid() {
				if len(v6Dests) > 0 {
					fmt.Fprintf(&rules, " iifname %q", interfaces.OpenVPN)
					for _, iface := range managedNames {
						fmt.Fprintf(&rules, " oifname != %q", iface)
					}
					fmt.Fprintf(&rules, " oifname != \"wgm-*\" ip6 saddr %s ip6 daddr @device_%d_v6 masquerade\n", d.TunnelIPv6, n)
				}
				if len(v6ICMP) > 0 {
					fmt.Fprintf(&rules, " iifname %q", interfaces.OpenVPN)
					for _, iface := range managedNames {
						fmt.Fprintf(&rules, " oifname != %q", iface)
					}
					fmt.Fprintf(&rules, " oifname != \"wgm-*\" ip6 saddr %s ip6 daddr @device_%d_icmp_v6 ip6 nexthdr icmpv6 masquerade\n", d.TunnelIPv6, n)
				}
				for _, pr := range v6Ports {
					fmt.Fprintf(&rules, " iifname %q", interfaces.OpenVPN)
					for _, iface := range managedNames {
						fmt.Fprintf(&rules, " oifname != %q", iface)
					}
					fmt.Fprintf(&rules, " oifname != \"wgm-*\" ip6 saddr %s ip6 daddr %s %s dport %s masquerade\n", d.TunnelIPv6, pr.Prefix, pr.Protocol, formatNFTPort(pr.From, pr.To))
				}
			}
		}
		rules.WriteString(" }\n")
	}
	rules.WriteString("}\n")
	return rules.String(), PolicyStatus{Version: snapshot.Version, Digest: digest}, nil
}

func uplinkRateParams(kbps uint32) (kbytesPerSec, burstKBytes uint32) {
	kbytesPerSec = (kbps + 7) / 8
	if kbytesPerSec == 0 {
		kbytesPerSec = 1
	}
	burstKBytes = kbytesPerSec / 2
	if burstKBytes < 64 {
		burstKBytes = 64
	}
	return kbytesPerSec, burstKBytes
}

func formatNFTPort(from, to uint16) string {
	if from == to {
		return strconv.FormatUint(uint64(from), 10)
	}
	return fmt.Sprintf("%d-%d", from, to)
}

func splitPrefixesByFamily(prefixes []netip.Prefix) (v4, v6 []netip.Prefix) {
	for _, p := range prefixes {
		if p.Addr().Is4() {
			v4 = append(v4, p)
		} else if p.Addr().Is6() {
			v6 = append(v6, p)
		}
	}
	return v4, v6
}

func splitPortRulesByFamily(rules []domain.PortDestination) (v4, v6 []domain.PortDestination) {
	for _, r := range rules {
		if r.Prefix.Addr().Is4() {
			v4 = append(v4, r)
		} else if r.Prefix.Addr().Is6() {
			v6 = append(v6, r)
		}
	}
	return v4, v6
}

func writePrefixSet(b *strings.Builder, name, addrType string, prefixes []netip.Prefix) {
	fmt.Fprintf(b, " set %s { type %s; flags interval; auto-merge; elements = { ", name, addrType)
	for n, p := range prefixes {
		if n > 0 {
			b.WriteString(", ")
		}
		b.WriteString(p.String())
	}
	b.WriteString(" }; }\n")
}

func writeTimeoutPrefixSet(b *strings.Builder, name, addrType string, prefixes []netip.Prefix) {
	fmt.Fprintf(b, " set %s { type %s; flags interval, timeout; auto-merge;", name, addrType)
	if len(prefixes) > 0 {
		b.WriteString(" elements = { ")
		for n, p := range prefixes {
			if n > 0 {
				b.WriteString(", ")
			}
			b.WriteString(p.String())
		}
		b.WriteString(" };")
	}
	b.WriteString(" }\n")
}

func pbrSetKey(ex domain.PBRExitTarget) string {
	if strings.TrimSpace(ex.SetKey) != "" {
		return strings.TrimSpace(ex.SetKey)
	}
	return fmt.Sprintf("%x", ex.FWMark)
}

func dedupePrefixes(in []netip.Prefix) []netip.Prefix {
	if len(in) == 0 {
		return nil
	}
	seen := make(map[netip.Prefix]bool, len(in))
	out := make([]netip.Prefix, 0, len(in))
	for _, p := range in {
		if !p.IsValid() {
			continue
		}
		m := p.Masked()
		if !seen[m] {
			seen[m] = true
			out = append(out, m)
		}
	}
	return out
}

func writeAddrSet(b *strings.Builder, name, addrType string, addrs []netip.Addr) {
	fmt.Fprintf(b, " set %s { type %s;", name, addrType)
	if len(addrs) > 0 {
		b.WriteString(" elements = { ")
		seen := make(map[netip.Addr]bool, len(addrs))
		n := 0
		for _, a := range addrs {
			if !a.IsValid() || seen[a] {
				continue
			}
			seen[a] = true
			if n > 0 {
				b.WriteString(", ")
			}
			b.WriteString(a.String())
			n++
		}
		b.WriteString(" };")
	}
	b.WriteString(" }\n")
}

func runNFT(ctx context.Context, input string, args ...string) ([]byte, error) {
	cmd := exec.CommandContext(ctx, "nft", args...)
	cmd.Stdin = strings.NewReader(input)
	output, err := cmd.CombinedOutput()
	if err != nil {
		return nil, fmt.Errorf("nft %v: %w: %s", args, err, strings.TrimSpace(string(output)))
	}
	return output, nil
}

func readPolicy(ctx context.Context) (PolicyStatus, bool, error) {
	var listing struct {
		Objects []struct {
			Table struct{ Family, Name string }
			Chain struct{ Family, Table, Name string }
			Set   struct {
				Name string
				Elem json.RawMessage
			}
		} `json:"nftables"`
	}
	data, err := runNFT(ctx, "", "-j", "list", "tables")
	if err != nil {
		return PolicyStatus{}, false, err
	}
	if err := json.Unmarshal(data, &listing); err != nil {
		return PolicyStatus{}, false, fmt.Errorf("decode nftables table listing: %w", err)
	}
	exists := false
	var status PolicyStatus
	for _, object := range listing.Objects {
		if object.Table.Family == "inet" {
			switch object.Table.Name {
			case managedTable:
				exists = true
			case configBarrierTable:
				status.ConfigPaused = true
			}
		}
	}
	if !exists {
		return PolicyStatus{}, false, nil
	}
	data, err = runNFT(ctx, "", "-j", "list", "table", "inet", managedTable)
	if err != nil {
		return PolicyStatus{}, true, err
	}
	listing.Objects = nil
	if err := json.Unmarshal(data, &listing); err != nil {
		return PolicyStatus{}, true, fmt.Errorf("decode managed nftables table: %w", err)
	}
	for _, object := range listing.Objects {
		if object.Set.Name == "isolated" || object.Set.Name == "isolated_v6" {
			if len(object.Set.Elem) > 0 {
				var addrs []netip.Addr
				if err := json.Unmarshal(object.Set.Elem, &addrs); err != nil {
					return status, true, fmt.Errorf("decode isolation addresses: %w", err)
				}
				status.Isolated = append(status.Isolated, addrs...)
			}
		}
		if object.Chain.Name == "startup_block" {
			status.Blocked = true
		}
		match := versionMarker.FindStringSubmatch(object.Chain.Name)
		if match != nil && object.Chain.Family == "inet" && object.Chain.Table == managedTable {
			version, err := strconv.ParseUint(match[1], 10, 64)
			if err != nil {
				return PolicyStatus{}, true, err
			}
			status.Version, status.Digest = version, match[2]
		}
	}
	if status.Digest == "" {
		return PolicyStatus{}, true, fmt.Errorf("managed firewall table has no version marker")
	}
	return status, true, nil
}

// setConfigBarrier controls a separate table so policy replacement cannot remove the barrier.
func (f *Firewall) setConfigBarrier(ctx context.Context, enabled bool) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.configBarrierLocked(ctx, enabled)
}

func (f *Firewall) configBarrierLocked(ctx context.Context, enabled bool) error {
	const table = configBarrierTable
	output, err := runNFT(ctx, "", "list", "tables")
	if err != nil {
		return err
	}
	exists := slices.Contains(strings.Split(string(output), "\n"), "table inet "+table)
	if !enabled && !exists {
		return nil
	}
	batch := "delete table inet " + table + "\n"
	if enabled {
		batch = fmt.Sprintf("table inet %s {\n chain forward { type filter hook forward priority -30; policy accept; %s }\n}\n", table, f.interfaces.drops())
		if exists {
			batch = "delete table inet " + table + "\n" + batch
		}
	}
	_, err = runNFT(ctx, batch, "-f", "-")
	return err
}
