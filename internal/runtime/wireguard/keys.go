package wireguard

import (
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

var identityName = regexp.MustCompile(`^dev-[a-zA-Z0-9_-]{1,64}$`)

func (r *Runtime) EnsureKey(ctx context.Context, id string) (string, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if !identityName.MatchString(id) {
		return "", fmt.Errorf("invalid WireGuard identity")
	}
	_, public, err := r.key(id, true)
	return public, err
}

// key never replaces corrupt or partially written key files: retries must not create a new identity.
func (r *Runtime) key(id string, create bool) (string, string, error) {
	path := filepath.Join(r.dir, id+".key")
	info, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) && create {
		raw := make([]byte, 32)
		if _, err = rand.Read(raw); err != nil {
			return "", "", err
		}
		raw[0] &= 248
		raw[31] &= 127
		raw[31] |= 64 // WireGuard's canonical X25519 private-key encoding.
		f, e := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
		if e != nil && !errors.Is(e, os.ErrExist) {
			return "", "", e
		}
		if e == nil {
			_, e = f.WriteString(base64.StdEncoding.EncodeToString(raw) + "\n")
			if e == nil {
				e = f.Sync()
			}
			closeErr := f.Close()
			if e == nil {
				e = closeErr
			}
			if e != nil {
				return "", "", e
			}
			dir, e := os.Open(r.dir)
			if e != nil {
				return "", "", e
			}
			e = dir.Sync()
			dir.Close()
			if e != nil {
				return "", "", e
			}
		}
		info, err = os.Lstat(path)
	}
	if err != nil {
		return "", "", err
	}
	if !info.Mode().IsRegular() || info.Mode().Perm() != 0600 {
		return "", "", fmt.Errorf("WireGuard key must be a private regular file")
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return "", "", err
	}
	encoded := strings.TrimSpace(string(data))
	raw, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil || len(raw) != 32 {
		return "", "", fmt.Errorf("invalid stored WireGuard key")
	}
	key, err := ecdh.X25519().NewPrivateKey(raw)
	if err != nil {
		return "", "", fmt.Errorf("invalid stored WireGuard key")
	}
	return encoded, base64.StdEncoding.EncodeToString(key.PublicKey().Bytes()), nil
}
func (r *Runtime) RemoveKey(ctx context.Context, id string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if !identityName.MatchString(id) {
		return fmt.Errorf("invalid WireGuard identity")
	}
	_, public, err := r.key(id, false)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	link, err := r.link(ctx)
	if err != nil {
		return err
	}
	if link != nil {
		peers, err := r.run(ctx, "wg", "show", interfaceName, "peers")
		if err != nil {
			return err
		}
		for _, key := range strings.Fields(string(peers)) {
			if key == public {
				return fmt.Errorf("WireGuard peer still installed; revoke authorization first")
			}
		}
	}
	rows, e := r.mappedInventory()
	if e != nil {
		return e
	}
	for _, row := range rows {
		if row.Peer.PublicKey == public {
			return fmt.Errorf("mapped WireGuard peer cleanup not confirmed")
		}
	}
	return os.Remove(filepath.Join(r.dir, id+".key"))
}
