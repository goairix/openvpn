// Package windows embeds the Windows site deployment assets in the administration binary.
package windows

import (
	"archive/zip"
	"bytes"
	"embed"
	"encoding/json"
)

//go:embed site.ps1 wireguard-site-forwarding.ps1 README.txt
var assets embed.FS

// Config is public installation metadata, passed as JSON rather than executable script text.
type Config struct {
	SiteID         string
	LanAddress     string
	TunnelAddress  string
	PublicKey      string   // Pins installation and repair to this site credential.
	RemotePrefixes []string // User tunnel pools for the scoped local RDP rule; not a replacement for gateway authorization.
}

// Bundle returns a private archive for immediate authenticated download; callers must prohibit caching.
func Bundle(profile string, config Config) ([]byte, error) {
	metadata, err := json.MarshalIndent(config, "", "  ")
	if err != nil {
		return nil, err
	}
	files := map[string][]byte{"home-site.conf": []byte(profile), "site.json": metadata}
	for _, name := range []string{"site.ps1", "wireguard-site-forwarding.ps1", "README.txt"} {
		files[name], err = assets.ReadFile(name)
		if err != nil {
			return nil, err
		}
	}
	var buf bytes.Buffer
	z := zip.NewWriter(&buf)
	for _, name := range []string{"home-site.conf", "site.json", "site.ps1", "wireguard-site-forwarding.ps1", "README.txt"} {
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
