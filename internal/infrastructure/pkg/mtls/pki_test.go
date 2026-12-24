package mtls

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestManagementMTLSHandshakeAndAuthorization(t *testing.T) {
	caCert, caKey, clientCert, clientKey, err := GenerateManagementPKI()
	if err != nil {
		t.Fatalf("generate management PKI: %v", err)
	}
	srvCert, srvKey, fp, exp, err := IssueGatewayServerCert(caCert, caKey, "gw-east", []string{"127.0.0.1", "localhost"})
	if err != nil {
		t.Fatalf("issue gateway cert: %v", err)
	}
	if len(fp) != 64 || time.Until(exp) < 365*24*time.Hour {
		t.Fatalf("unexpected fingerprint=%q expiry=%v", fp, exp)
	}

	srvTLS, err := ServerTLSConfig(caCert, srvCert, srvKey, DefaultAdminClientCN)
	if err != nil {
		t.Fatalf("server TLS config: %v", err)
	}
	ts := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
	}))
	ts.TLS = srvTLS
	ts.StartTLS()
	defer ts.Close()

	// 1. Authorized control-plane client succeeds.
	cliTLS, err := ClientTLSConfig(caCert, clientCert, clientKey, "")
	if err != nil {
		t.Fatalf("client TLS config: %v", err)
	}
	client := &http.Client{Transport: &http.Transport{TLSClientConfig: cliTLS}}
	resp, err := client.Get(ts.URL)
	if err != nil {
		t.Fatalf("authorized mTLS request failed: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200, got %d", resp.StatusCode)
	}

	// 2. Client signed by an unrelated CA (e.g. OpenVPN client CA) must be rejected.
	otherCA, _, otherCliCert, otherCliKey, err := GenerateManagementPKI()
	if err != nil {
		t.Fatalf("generate other CA: %v", err)
	}
	_ = otherCA
	badCATLS, err := ClientTLSConfig(caCert, otherCliCert, otherCliKey, "")
	if err != nil {
		t.Fatalf("bad CA client TLS config: %v", err)
	}
	badCAClient := &http.Client{Transport: &http.Transport{TLSClientConfig: badCATLS}}
	if _, err := badCAClient.Get(ts.URL); err == nil {
		t.Fatalf("expected client signed by wrong CA to be rejected")
	}

	// 3. Client signed by management CA but with wrong CN must be rejected.
	parsedCA, parsedCAKey, err := parseCAPair(caCert, caKey)
	if err != nil {
		t.Fatal(err)
	}
	wrongKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	ser, _ := newSerial()
	wrongTmpl := &x509.Certificate{
		SerialNumber: ser,
		Subject:      pkix.Name{CommonName: "regular-vpn-user"},
		NotBefore:    time.Now().Add(-time.Minute),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}
	wrongDER, err := x509.CreateCertificate(rand.Reader, wrongTmpl, parsedCA, &wrongKey.PublicKey, parsedCAKey)
	if err != nil {
		t.Fatal(err)
	}
	wrongKeyDER, _ := x509.MarshalECPrivateKey(wrongKey)
	wrongTLS, err := ClientTLSConfig(
		caCert,
		pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: wrongDER}),
		pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: wrongKeyDER}),
		"",
	)
	if err != nil {
		t.Fatal(err)
	}
	wrongClient := &http.Client{Transport: &http.Transport{TLSClientConfig: wrongTLS}}
	if _, err := wrongClient.Get(ts.URL); err == nil {
		t.Fatalf("expected client with unauthorized CN to be rejected")
	}
}
