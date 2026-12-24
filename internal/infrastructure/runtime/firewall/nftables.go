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
	fmt.Fprintf(&rules, "table inet %s {\n chain version_%d_%s {}\n set isolated { type ipv4_addr; }\n", managedTable, snapshot.Version, digest)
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
	for n, d := range snapshot.Devices {
		if len(d.Destinations) > 0 {
			writePrefixSet(&rules, fmt.Sprintf("device_%d", n), d.Destinations)
		}
	}
	for _, hook := range []string{"input", "output"} {
		fmt.Fprintf(&rules, " chain vpn_%s { type filter hook %s priority -5; policy accept;\n", hook, hook)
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
			writePrefixSet(&rules, fmt.Sprintf("site_%d", n), site.Destinations())
		}
		writePrefixSet(&rules, "site_networks", all)
		rules.WriteString(" chain site_forward {\n ip saddr @isolated drop\n ip daddr @isolated drop\n")
		for _, d := range snapshot.Devices {
			if (len(d.Destinations) == 0 && len(d.PortRules) == 0) || d.UplinkKbps == 0 {
				continue
			}
			kbytes, burst := uplinkRateParams(d.UplinkKbps)
			fmt.Fprintf(&rules, " iifname %q ip saddr %s limit rate over %d kbytes/second burst %d kbytes drop\n", interfaces.name(d.Protocol), d.TunnelIP, kbytes, burst)
		}
		for n, d := range snapshot.Devices {
			if len(d.Destinations) == 0 && len(d.PortRules) == 0 {
				continue
			}
			for j, site := range snapshot.Sites {
				source, target := interfaces.name(d.Protocol), interfaces.name(site.Protocol)
				if len(site.Mappings) > 0 {
					target = domain.MappingInterface(site.MappingPort)
				}
				if len(d.Destinations) > 0 {
					fmt.Fprintf(&rules, " iifname %q oifname %q ct direction original ip saddr %s ip daddr @site_%d ip daddr @device_%d %s\n", source, target, d.TunnelIP, j, n, allowVerdict)
					fmt.Fprintf(&rules, " iifname %q oifname %q ct direction reply ct state established ip daddr %s ip saddr @site_%d ip saddr @device_%d accept\n", target, source, d.TunnelIP, j, n)
				}
				for _, pr := range d.PortRules {
					ports := formatNFTPort(pr.From, pr.To)
					fmt.Fprintf(&rules, " iifname %q oifname %q ct direction original ip saddr %s ip daddr @site_%d ip daddr %s %s dport %s %s\n", source, target, d.TunnelIP, j, pr.Prefix, pr.Protocol, ports, allowVerdict)
					fmt.Fprintf(&rules, " iifname %q oifname %q ct direction reply ct state established ip daddr %s ip saddr @site_%d ip saddr %s %s sport %s accept\n", target, source, d.TunnelIP, j, pr.Prefix, pr.Protocol, ports)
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
	}
	rules.WriteString(" iifname \"wgm-*\" drop\n oifname \"wgm-*\" drop\n")
	for n, d := range snapshot.Devices {
		if len(d.Destinations) == 0 && len(d.PortRules) == 0 {
			continue
		}
		iface := interfaces.name(d.Protocol)
		if d.UplinkKbps > 0 {
			kbytes, burst := uplinkRateParams(d.UplinkKbps)
			fmt.Fprintf(&rules, " iifname %q ip saddr %s limit rate over %d kbytes/second burst %d kbytes drop\n", iface, d.TunnelIP, kbytes, burst)
		}
		if len(d.Destinations) > 0 {
			fmt.Fprintf(&rules, " iifname %q ip saddr %s ip daddr @device_%d %s\n", iface, d.TunnelIP, n, allowVerdict)
			fmt.Fprintf(&rules, " oifname %q ct direction reply ct state established ip daddr %s ip saddr @device_%d accept\n", iface, d.TunnelIP, n)
		}
		for _, pr := range d.PortRules {
			ports := formatNFTPort(pr.From, pr.To)
			fmt.Fprintf(&rules, " iifname %q ip saddr %s ip daddr %s %s dport %s %s\n", iface, d.TunnelIP, pr.Prefix, pr.Protocol, ports, allowVerdict)
			fmt.Fprintf(&rules, " oifname %q ct direction reply ct state established ip daddr %s ip saddr %s %s sport %s accept\n", iface, d.TunnelIP, pr.Prefix, pr.Protocol, ports)
		}
	}
	for _, iface := range managedNames {
		fmt.Fprintf(&rules, " iifname %q %s\n oifname %q drop\n", iface, denyVerdict, iface)
	}
	rules.WriteString(" }\n")
	if snapshot.NAT {
		rules.WriteString(" chain vpn_nat { type nat hook postrouting priority srcnat; policy accept;\n")
		for n, d := range snapshot.Devices {
			if (len(d.Destinations) == 0 && len(d.PortRules) == 0) || d.Protocol == domain.ProtocolWireGuard {
				continue
			}
			if len(d.Destinations) > 0 {
				fmt.Fprintf(&rules, " iifname %q", interfaces.OpenVPN)
				for _, iface := range managedNames {
					fmt.Fprintf(&rules, " oifname != %q", iface)
				}
				fmt.Fprintf(&rules, " oifname != \"wgm-*\" ip saddr %s ip daddr @device_%d masquerade\n", d.TunnelIP, n)
			}
			for _, pr := range d.PortRules {
				fmt.Fprintf(&rules, " iifname %q", interfaces.OpenVPN)
				for _, iface := range managedNames {
					fmt.Fprintf(&rules, " oifname != %q", iface)
				}
				fmt.Fprintf(&rules, " oifname != \"wgm-*\" ip saddr %s ip daddr %s %s dport %s masquerade\n", d.TunnelIP, pr.Prefix, pr.Protocol, formatNFTPort(pr.From, pr.To))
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

func writePrefixSet(b *strings.Builder, name string, prefixes []netip.Prefix) {
	fmt.Fprintf(b, " set %s { type ipv4_addr; flags interval; auto-merge; elements = { ", name)
	for n, p := range prefixes {
		if n > 0 {
			b.WriteString(", ")
		}
		b.WriteString(p.String())
	}
	b.WriteString(" }; }\n")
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
		if object.Set.Name == "isolated" {
			if len(object.Set.Elem) > 0 {
				if err := json.Unmarshal(object.Set.Elem, &status.Isolated); err != nil {
					return status, true, fmt.Errorf("decode isolation addresses: %w", err)
				}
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
