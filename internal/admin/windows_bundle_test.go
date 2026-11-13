package admin

import (
	"archive/zip"
	"bytes"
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
	for _, name := range []string{"home-site.conf", "site.json", "site.ps1", "wireguard-site-forwarding.ps1", "README.txt"} {
		if len(files[name]) == 0 {
			t.Fatalf("missing %s", name)
		}
	}
	if !bytes.Contains(files["home-site.conf"], []byte("test-secret")) {
		t.Fatal("wrong profile")
	}
	for name, b := range files {
		if name != "home-site.conf" && bytes.Contains(b, []byte("test-secret")) {
			t.Fatalf("secret leaked to %s", name)
		}
	}
}
