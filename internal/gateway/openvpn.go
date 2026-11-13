package gateway

import (
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

var certificateName = regexp.MustCompile(`^[a-zA-Z0-9_-]{1,64}$`)

// LearnAddress validates OpenVPN's learned source against the certificate's CCD file.
func LearnAddress(ccdDir, operation, address, commonName string) error {
	if operation == "delete" {
		return nil
	}
	if (operation != "add" && operation != "update") || !certificateName.MatchString(commonName) || commonName == "DEFAULT" {
		return fmt.Errorf("invalid learn-address request")
	}
	source, err := netip.ParseAddr(address)
	if err != nil || !source.Is4() {
		return fmt.Errorf("invalid learned IPv4 address %q", address)
	}
	data, err := os.ReadFile(filepath.Join(ccdDir, commonName))
	if err != nil {
		return fmt.Errorf("read device configuration: %w", err)
	}
	// Use the last configured address, matching the effective CCD directive.
	var assigned netip.Addr
	for _, line := range strings.Split(string(data), "\n") {
		fields := strings.Fields(line)
		if len(fields) == 3 && fields[0] == "ifconfig-push" {
			assigned, err = netip.ParseAddr(fields[1])
			if err != nil {
				return fmt.Errorf("invalid configured tunnel address: %w", err)
			}
		}
	}
	device := DeviceConfig{CommonName: commonName, TunnelIP: assigned}
	if !device.AllowsSource(commonName, source) {
		return fmt.Errorf("address %s is not assigned to %q", source, commonName)
	}
	return nil
}
