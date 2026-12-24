package firewall

import (
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"slices"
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
	source, addressErr := netip.ParseAddr(address)
	network, networkErr := netip.ParsePrefix(address)
	if addressErr != nil && networkErr != nil {
		return fmt.Errorf("invalid learned address")
	}
	data, err := os.ReadFile(filepath.Join(ccdDir, commonName))
	if err != nil {
		return fmt.Errorf("read device configuration: %w", err)
	}
	assigned, prefixes, err := ParseBinding(string(data))
	if err != nil {
		return err
	}
	device := DeviceConfig{CommonName: commonName, TunnelIP: assigned, SitePrefixes: prefixes}
	if addressErr == nil && device.AllowsSource(commonName, source) {
		return nil
	}
	// OpenVPN also reports an iroute network; never accept a broader prefix or an arbitrary subprefix.
	if networkErr == nil && network == network.Masked() && slices.Contains(prefixes, network) {
		return nil
	}
	return fmt.Errorf("address %s is not assigned to %q", address, commonName)
}
