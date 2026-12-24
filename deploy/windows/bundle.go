// Package windows embeds the Windows site deployment assets in the administration binary.
package windows

import (
	"archive/zip"
	"bytes"
	"embed"
	"encoding/json"
	"fmt"
	"net/netip"

	"github.com/goairix/openvpn/internal/domain/shared/valueobject"
)

//go:embed install.ps1 forwarding.ps1 README.txt
var assets embed.FS

// Config is public installation metadata, passed as JSON rather than executable script text.
type Config struct {
	DeploymentID  string // Stable node-specific filename and service identity.
	AccessMode    string // lan configures forwarding; tunnel manages only the official tunnel service.
	SiteID        string
	LanAddress    string
	TunnelAddress string
	PublicKey     string // Pins installation and repair to this site credential.
}

// Bundle returns a private archive for immediate authenticated download; callers must prohibit caching.
func Bundle(profile string, config Config) ([]byte, error) {
	if !valueobject.ValidDeploymentID(config.DeploymentID) || (config.AccessMode != "lan" && config.AccessMode != "tunnel") || !valueobject.ValidWireGuardKey(config.PublicKey) {
		return nil, fmt.Errorf("invalid node metadata")
	}
	ip, err := netip.ParseAddr(config.TunnelAddress)
	if err != nil || !ip.Is4() {
		return nil, fmt.Errorf("invalid tunnel address")
	}
	if config.AccessMode == "lan" {
		lan, e := netip.ParseAddr(config.LanAddress)
		if e != nil || !lan.Is4() || lan == ip {
			return nil, fmt.Errorf("invalid LAN address")
		}
	} else if config.LanAddress != "" {
		return nil, fmt.Errorf("tunnel mode does not accept a LAN address")
	}
	profileName := config.DeploymentID + ".conf"
	metadata, err := json.MarshalIndent(config, "", "  ")
	if err != nil {
		return nil, err
	}
	files := map[string][]byte{profileName: []byte(profile), "node.json": metadata}
	for _, name := range []string{"install.ps1", "forwarding.ps1", "README.txt"} {
		files[name], err = assets.ReadFile(name)
		if err != nil {
			return nil, err
		}
	}
	var buf bytes.Buffer
	z := zip.NewWriter(&buf)
	for _, name := range []string{profileName, "node.json", "install.ps1", "forwarding.ps1", "README.txt"} {
		header := &zip.FileHeader{Name: name, Method: zip.Deflate}
		header.SetMode(0600)
		w, err := z.CreateHeader(header)
		if err != nil {
			return nil, err
		}
		if _, err = w.Write(files[name]); err != nil {
			return nil, err
		}
	}
	if err = z.Close(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}
