package firewall

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/goairix/openvpn/internal/infrastructure/pkg/mtls"
)

func TestNewMTLSClientRoundtrip(t *testing.T) {
	caCert, caKey, clientCert, clientKey, err := mtls.GenerateManagementPKI()
	if err != nil {
		t.Fatal(err)
	}
	srvCert, srvKey, _, _, err := mtls.IssueGatewayServerCert(caCert, caKey, "gw-1", []string{"127.0.0.1"})
	if err != nil {
		t.Fatal(err)
	}
	srvTLS, err := mtls.ServerTLSConfig(caCert, srvCert, srvKey, mtls.DefaultAdminClientCN)
	if err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /policy", func(w http.ResponseWriter, _ *http.Request) {
		writeStatus(w, PolicyStatus{Version: 42, Digest: "abc"}, nil)
	})
	ts := httptest.NewUnstartedServer(mux)
	ts.TLS = srvTLS
	ts.StartTLS()
	defer ts.Close()

	cliTLS, err := mtls.ClientTLSConfig(caCert, clientCert, clientKey, "")
	if err != nil {
		t.Fatal(err)
	}
	cli, err := NewMTLSClient(ts.URL, cliTLS)
	if err != nil {
		t.Fatalf("NewMTLSClient: %v", err)
	}
	st, err := cli.ReadPolicy(context.Background())
	if err != nil || st.Version != 42 || st.Digest != "abc" {
		t.Fatalf("unexpected mTLS ReadPolicy result: %+v err=%v", st, err)
	}

	if _, err := NewMTLSClient("http://127.0.0.1:9443", cliTLS); err == nil {
		t.Fatalf("expected non-https endpoint to be rejected")
	}
}
