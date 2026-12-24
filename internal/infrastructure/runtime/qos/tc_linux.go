//go:build linux

package qos

import (
	"context"
	"fmt"
	"os/exec"
	"strings"

	domain "github.com/goairix/openvpn/internal/infrastructure/persistence/statedoc"
)

// Apply enforces downlink bandwidth limits on Linux VPN interfaces via `tc` HTB + fq_codel + u32.
func Apply(ctx context.Context, ifaces map[domain.VPNProtocol]string, devices []DeviceRate) error {
	hasLimits := false
	for _, d := range devices {
		if d.DownlinkKbps > 0 {
			hasLimits = true
			break
		}
	}
	tcPath, err := exec.LookPath("tc")
	if err != nil {
		if !hasLimits {
			return nil
		}
		return fmt.Errorf("tc binary not found for QoS downlink enforcement: %w", err)
	}
	cmds := BuildTCCommands(ifaces, devices)
	for _, c := range cmds {
		out, err := exec.CommandContext(ctx, tcPath, c.Args...).CombinedOutput()
		if err != nil {
			if c.IgnoreError {
				continue
			}
			msg := strings.TrimSpace(string(out))
			// Skip absent optional interfaces (e.g. wg0 when WireGuard is disabled).
			if strings.Contains(msg, "Cannot find device") {
				continue
			}
			return fmt.Errorf("tc %v: %w: %s", c.Args, err, msg)
		}
	}
	return nil
}
