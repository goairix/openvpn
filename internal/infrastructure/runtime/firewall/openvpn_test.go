package firewall

import (
	"os"
	"path/filepath"
	"testing"
)

func TestLearnAddress(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "device-a"), []byte("ifconfig-push 10.8.0.2 255.255.255.0\n"), 0600); err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		operation, address, name string
		want                     bool
	}{
		{"add", "10.8.0.2", "device-a", true},
		{"update", "10.8.0.3", "device-a", false},
		{"add", "10.8.0.2", "device-b", false},
		{"add", "10.8.0.2", "../device-a", false},
		{"delete", "10.8.0.2", "", true},
	} {
		t.Run(test.operation+"/"+test.address+"/"+test.name, func(t *testing.T) {
			err := LearnAddress(dir, test.operation, test.address, test.name)
			if (err == nil) != test.want {
				t.Fatalf("unexpected error: %v", err)
			}
		})
	}
}

func TestSiteLearnAddress(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "site-a"), []byte("ifconfig-push 10.8.0.3 255.255.255.0\niroute 192.168.10.0 255.255.255.0\n"), 0600); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		address string
		allowed bool
	}{{"10.8.0.3", true}, {"192.168.10.20", true}, {"192.168.10.0/24", true}, {"192.168.0.0/16", false}, {"192.168.11.1", false}, {"10.8.0.2", false}} {
		if err := LearnAddress(dir, "add", tc.address, "site-a"); (err == nil) != tc.allowed {
			t.Errorf("%s: %v", tc.address, err)
		}
	}
}

func TestBindingRejectsForeignDirectives(t *testing.T) {
	for _, body := range []string{"ifconfig-push 10.8.0.2 255.255.255.0\npush foo\n", "ifconfig-push 10.8.0.2 255.255.255.0\niroute 0.0.0.0 0.0.0.0\n", "ifconfig-push 10.8.0.2 255.255.255.0\niroute 192.168.10.1 255.255.255.0\n"} {
		if _, _, err := ParseBinding(body); err == nil {
			t.Fatal("accepted", body)
		}
	}
}
