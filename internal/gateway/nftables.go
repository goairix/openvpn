package gateway

import (
	"context"
	"encoding/json"
	"fmt"
	"os/exec"
	"regexp"
	"slices"
	"strconv"
	"strings"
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
func PolicyBatch(iface string, snapshot Snapshot, replace bool) (string, PolicyStatus, error) {
	if !interfaceName.MatchString(iface) {
		return "", PolicyStatus{}, fmt.Errorf("invalid tunnel interface %q", iface)
	}
	snapshot, digest, err := canonicalSnapshot(snapshot)
	if err != nil {
		return "", PolicyStatus{}, err
	}
	var rules strings.Builder
	if replace {
		fmt.Fprintf(&rules, "delete table inet %s\n", managedTable)
	}
	fmt.Fprintf(&rules, "table inet %s {\n chain version_%d_%s {}\n", managedTable, snapshot.Version, digest)
	rules.WriteString(" set isolated { type ipv4_addr; }\n")
	for i, device := range snapshot.Devices {
		if len(device.Destinations) == 0 {
			continue
		}
		fmt.Fprintf(&rules, " set device_%d { type ipv4_addr; flags interval; auto-merge; elements = { ", i)
		for j, destination := range device.Destinations {
			if j > 0 {
				rules.WriteString(", ")
			}
			rules.WriteString(destination.String())
		}
		rules.WriteString(" }; }\n")
	}
	fmt.Fprintf(&rules, " chain vpn_input { type filter hook input priority -5; policy accept; iifname %q drop; }\n", iface)
	fmt.Fprintf(&rules, " chain vpn_output { type filter hook output priority -5; policy accept; oifname %q drop; }\n", iface)
	if len(snapshot.Sites) > 0 {
		rules.WriteString(" set site_networks { type ipv4_addr; flags interval; auto-merge; elements = { ")
		for i, site := range snapshot.Sites {
			for j, p := range site.Prefixes {
				if i > 0 || j > 0 {
					rules.WriteString(", ")
				}
				rules.WriteString(p.String())
			}
		}
		rules.WriteString(" }; }\n chain site_forward {\n")
		fmt.Fprintf(&rules, " ip saddr @isolated drop\n ip daddr @isolated drop\n")
		for i, d := range snapshot.Devices {
			if len(d.Destinations) == 0 {
				continue
			}
			fmt.Fprintf(&rules, " ct direction original ip saddr %s ip daddr @site_networks ip daddr @device_%d accept\n", d.TunnelIP, i)
			fmt.Fprintf(&rules, " ct direction reply ct state established ip daddr %s ip saddr @site_networks ip saddr @device_%d accept\n", d.TunnelIP, i)
		}
		rules.WriteString(" drop\n }\n")
	}
	rules.WriteString(" chain vpn_forward { type filter hook forward priority -5; policy accept;\n")
	if len(snapshot.Sites) > 0 {
		fmt.Fprintf(&rules, "  iifname %q oifname %q jump site_forward\n", iface, iface)
		// Site traffic must never escape via a default route when its tunnel disappears.
		fmt.Fprintf(&rules, "  iifname %q ip daddr @site_networks drop\n  oifname %q ip saddr @site_networks drop\n", iface, iface)
	}
	fmt.Fprintf(&rules, "  iifname %q oifname %q drop\n", iface, iface)
	fmt.Fprintf(&rules, "  iifname %q ip saddr @isolated drop\n  oifname %q ip daddr @isolated drop\n", iface, iface)
	for i, device := range snapshot.Devices {
		if len(device.Destinations) == 0 {
			continue
		}
		fmt.Fprintf(&rules, "  iifname %q ip saddr %s ip daddr @device_%d accept\n", iface, device.TunnelIP, i)
		fmt.Fprintf(&rules, "  oifname %q ct state established ip daddr %s ip saddr @device_%d accept\n", iface, device.TunnelIP, i)
	}
	fmt.Fprintf(&rules, "  iifname %q drop\n  oifname %q drop\n }\n", iface, iface)
	if snapshot.NAT {
		rules.WriteString(" chain vpn_nat { type nat hook postrouting priority srcnat; policy accept;\n")
		for i, device := range snapshot.Devices {
			if len(device.Destinations) > 0 {
				fmt.Fprintf(&rules, "  iifname %q oifname != %q ip saddr %s ip daddr @device_%d masquerade\n", iface, iface, device.TunnelIP, i)
			}
		}
		rules.WriteString(" }\n")
	}
	rules.WriteString("}\n")
	return rules.String(), PolicyStatus{Version: snapshot.Version, Digest: digest}, nil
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
	if enabled == exists {
		return nil
	}
	batch := "delete table inet " + table + "\n"
	if enabled {
		batch = fmt.Sprintf("table inet %s {\n chain forward { type filter hook forward priority -30; policy accept; iifname %q drop; oifname %q drop; }\n}\n", table, f.iface, f.iface)
	}
	_, err = runNFT(ctx, batch, "-f", "-")
	return err
}
