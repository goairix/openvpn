package windows

import (
	"archive/zip"
	"bytes"
	"testing"
)

func TestWindowsBundle(t *testing.T) {
	for _, id := range []string{"wg-012345abcdef", "wg-abcdef012345"} {
		for _, mode := range []string{"lan", "tunnel"} {
			cfg := Config{SiteID: "site-abc", AccessMode: mode, DeploymentID: id, TunnelAddress: "10.68.0.2", PublicKey: "MTIzNDU2Nzg5MDEyMzQ1Njc4OTAxMjM0NTY3ODkwMTI="}
			if mode == "lan" {
				cfg.LanAddress = "192.0.2.24"
			}
			b, err := Bundle("test-private", cfg)
			if err != nil {
				t.Fatal(err)
			}
			z, err := zip.NewReader(bytes.NewReader(b), int64(len(b)))
			if err != nil {
				t.Fatal(err)
			}
			found := map[string]bool{}
			for _, f := range z.File {
				found[f.Name] = true
				if f.Mode().Perm() != 0600 {
					t.Fatal("unsafe mode")
				}
			}
			if !found[id+".conf"] || !found["node.json"] || !found["install.ps1"] {
				t.Fatal(found)
			}
			cfg.DeploymentID = "../outside"
			if _, err = Bundle("private", cfg); err == nil {
				t.Fatal("unsafe identifier")
			}
		}
	}
}
