package firewall

import (
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestSocketRejectsInvalidPolicy(t *testing.T) {
	firewall, err := NewFirewall(Interfaces{OpenVPN: "tun-test"})
	if err != nil {
		t.Fatal(err)
	}
	server := httptest.NewServer(firewall.Handler())
	defer server.Close()
	for _, body := range []string{`{"Version":1,"Command":"invalid"}`, `{"Version":1}{"Version":2}`} {
		response, err := server.Client().Post(server.URL+"/policy", "application/json", strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		_ = response.Body.Close()
		if response.StatusCode != http.StatusBadRequest {
			t.Fatalf("invalid payload was accepted: %d", response.StatusCode)
		}
	}
	if _, err := (&Client{http: server.Client(), baseURL: server.URL}).call(context.Background(), "GET", "/unknown", nil); err == nil {
		t.Fatal("unknown operation was accepted")
	}
}

func TestServeRecoversStaleSocket(t *testing.T) {
	path := socketTestPath(t)
	stale, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	stale.SetUnlinkOnClose(false)
	stale.Close() // Simulate a listener killed without cleanup.
	stop, done := startSocketTestServer(t, path)
	defer func() { stop(); <-done }()
	waitSocketTestServer(t, path, done)
	info, err := os.Stat(path)
	if err != nil || info.Mode().Perm() != 0660 {
		t.Fatalf("socket permissions: %v %v", info, err)
	}
}

func TestServePreservesOccupiedPaths(t *testing.T) {
	for _, kind := range []string{"live socket", "regular file", "symlink"} {
		t.Run(kind, func(t *testing.T) {
			path := socketTestPath(t)
			switch kind {
			case "live socket":
				listener, err := net.Listen("unix", path)
				if err != nil {
					t.Fatal(err)
				}
				defer listener.Close()
			case "regular file":
				if err := os.WriteFile(path, []byte("preserve"), 0600); err != nil {
					t.Fatal(err)
				}
			case "symlink":
				if err := os.Symlink("missing-target", path); err != nil {
					t.Fatal(err)
				}
			}
			before, _ := os.Lstat(path)
			ctx, cancel := context.WithTimeout(context.Background(), time.Second)
			defer cancel()
			if err := Serve(ctx, path, http.NotFoundHandler()); err == nil {
				t.Fatal("replaced occupied path")
			}
			after, err := os.Lstat(path)
			if err != nil || !os.SameFile(before, after) {
				t.Fatalf("occupied path changed: %v", err)
			}
		})
	}
}

func TestServeRejectsConcurrentOwner(t *testing.T) {
	path := socketTestPath(t)
	stop, done := startSocketTestServer(t, path)
	defer func() { stop(); <-done }()
	waitSocketTestServer(t, path, done)
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	if err := Serve(ctx, path, http.NotFoundHandler()); err == nil {
		t.Fatal("second gateway acquired active socket")
	}
	waitSocketTestServer(t, path, done)
}

func socketTestPath(t *testing.T) string {
	t.Helper()
	dir, err := os.MkdirTemp("/tmp", "vpn-socket-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	return filepath.Join(dir, "gateway.sock")
}
func startSocketTestServer(t *testing.T, path string) (context.CancelFunc, chan error) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		done <- Serve(ctx, path, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Write([]byte("ready")) }))
	}()
	return cancel, done
}
func waitSocketTestServer(t *testing.T, path string, done chan error) {
	t.Helper()
	client := NewClient(path)
	for i := 0; i < 100; i++ {
		select {
		case err := <-done:
			done <- err
			t.Fatalf("gateway exited: %v", err)
		default:
		}
		resp, err := client.http.Get("http://gateway/")
		if err == nil {
			b, _ := io.ReadAll(resp.Body)
			resp.Body.Close()
			if resp.StatusCode == 200 && string(b) == "ready" {
				return
			}
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("gateway did not become ready")
}
