package gateway

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestSocketRejectsInvalidPolicy(t *testing.T) {
	firewall, err := NewFirewall("tun-test")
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
