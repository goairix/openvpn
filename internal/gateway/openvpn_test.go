package gateway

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
