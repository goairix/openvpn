package router_test

import (
	"archive/zip"
	"bytes"
	"encoding/json"
	"io"
	"testing"
)

func assertWindowsBundle(t *testing.T, data []byte) {
	t.Helper()
	z, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil {
		t.Fatal(err)
	}
	files := map[string][]byte{}
	for _, f := range z.File {
		r, err := f.Open()
		if err != nil {
			t.Fatal(err)
		}
		b, err := io.ReadAll(r)
		r.Close()
		if err != nil {
			t.Fatal(err)
		}
		files[f.Name] = b
		if f.Mode().Perm() != 0600 {
			t.Fatalf("unsafe mode: %s", f.Name)
		}
	}
	var metadata struct{ DeploymentID string }
	if err = json.Unmarshal(files["node.json"], &metadata); err != nil {
		t.Fatal(err)
	}
	profileName := metadata.DeploymentID + ".conf"
	for _, name := range []string{profileName, "node.json", "install.ps1", "forwarding.ps1", "README.txt"} {
		if len(files[name]) == 0 {
			t.Fatalf("missing %s", name)
		}
	}
	if !bytes.Contains(files[profileName], []byte("test-secret")) {
		t.Fatal("wrong profile")
	}
	for name, b := range files {
		if name != profileName && bytes.Contains(b, []byte("test-secret")) {
			t.Fatalf("secret leaked to %s", name)
		}
	}
}
