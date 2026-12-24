package wireguard

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	domain "github.com/goairix/openvpn/internal/infrastructure/persistence/statedoc"
)

func TestWireGuardKeyLifecycle(t *testing.T) {
	root := t.TempDir()
	ctx := context.Background()
	r, err := Open(root)
	if err != nil {
		t.Fatal(err)
	}
	key, err := r.EnsureKey(ctx, "dev-test")
	if err != nil || !domain.ValidWireGuardKey(key) {
		t.Fatal("key generation", err)
	}
	reopened, err := Open(root)
	if err != nil {
		t.Fatal(err)
	}
	again, err := reopened.EnsureKey(ctx, "dev-test")
	if err != nil || again != key {
		t.Fatal("key changed", err)
	}
	info, err := os.Stat(filepath.Join(root, "wireguard", "dev-test.key"))
	if err != nil || info.Mode().Perm() != 0600 {
		t.Fatal("key permissions", err)
	}
	for _, id := range []string{"../other", "a/b", "server", "bad\nkey"} {
		if _, err = r.EnsureKey(ctx, id); err == nil {
			t.Fatalf("accepted id %q", id)
		}
	}
	if err = os.WriteFile(filepath.Join(root, "wireguard", "dev-broken.key"), []byte("partial"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err = r.EnsureKey(ctx, "dev-broken"); err == nil {
		t.Fatal("corrupt key silently replaced")
	}
	if err = os.Symlink(filepath.Join(root, "wireguard", "dev-test.key"), filepath.Join(root, "wireguard", "dev-link.key")); err != nil {
		t.Fatal(err)
	}
	if _, err = r.EnsureKey(ctx, "dev-link"); err == nil {
		t.Fatal("symlink accepted")
	}
}
