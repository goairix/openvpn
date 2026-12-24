package wireguard

import (
	"bytes"
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	gateway "github.com/goairix/openvpn/internal/infrastructure/runtime/firewall"
)

func TestWireGuardSocket(t *testing.T) {
	r, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	r.Register(mux)
	response := httptest.NewRecorder()
	mux.ServeHTTP(response, httptest.NewRequest("POST", "/wireguard/keys/dev-test", nil))
	if response.Code != 200 || !strings.Contains(response.Body.String(), "PublicKey") || strings.Contains(response.Body.String(), "PrivateKey") {
		t.Fatal("public issuance response", response.Code)
	}
	response = httptest.NewRecorder()
	mux.ServeHTTP(response, httptest.NewRequest("POST", "/wireguard/profile", bytes.NewBufferString(`{"DeviceID":"dev-test","PostUp":"evil"}`)))
	if response.Code < 400 {
		t.Fatal("unknown field accepted")
	}
}

func TestWireGuardClientRemoveMissingKey(t *testing.T) {
	r, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	r.Register(mux)
	socketDir, err := os.MkdirTemp("/tmp", "wg-sock-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(socketDir)
	socket := filepath.Join(socketDir, "gateway.sock")
	listener, err := net.Listen("unix", socket)
	if err != nil {
		t.Fatal(err)
	}
	server := &http.Server{Handler: mux}
	defer server.Close()
	go server.Serve(listener)
	client := Client{Socket: gateway.NewClient(socket)}
	if err = client.RemoveKey(context.Background(), "dev-missing"); err != nil {
		t.Fatal(err)
	}
}
