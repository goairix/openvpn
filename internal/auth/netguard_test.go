package auth

import (
	"net/http"
	"net/http/httptest"
	"net/netip"
	"testing"
)

func TestNetGuardBlocksSSRFAndRedirects(t *testing.T) {
	for _, blocked := range []string{
		"127.0.0.1",
		"::1",
		"::ffff:127.0.0.1",
		"169.254.169.254",
		"::ffff:169.254.169.254",
		"100.100.100.200",
		"fd00:ec2::254",
		"fd00:ec2::254%eth0",
		"64:ff9b::169.254.169.254",
		"64:ff9b:1::10.0.0.1",
		"fe80::1",
		"0.0.0.0",
		"224.0.0.1",
		"255.255.255.255",
	} {
		ip := netip.MustParseAddr(blocked)
		if !IsBlockedIP(ip, true, false) {
			t.Fatalf("expected %s to be blocked", blocked)
		}
	}
	if IsBlockedIP(netip.MustParseAddr("10.0.0.13"), true, false) {
		t.Fatal("expected private IP allowed when allowPrivate=true")
	}
	if !IsBlockedIP(netip.MustParseAddr("10.0.0.13"), false, false) {
		t.Fatal("expected private IP blocked when allowPrivate=false")
	}

	if _, err := ValidateOutboundURL("http://example.com/hook", false); err == nil {
		t.Fatal("accepted plain HTTP when allowHTTP=false")
	}
	if _, err := ValidateOutboundURL("https://169.254.169.254/latest/meta-data", false); err == nil {
		t.Fatal("accepted cloud metadata URL")
	}

	// Verify SafeHTTPClient does not follow 302 redirects.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "/secret", http.StatusFound)
	}))
	defer srv.Close()

	client := SafeHTTPClient(NetGuardOptions{AllowHTTP: true, AllowPrivate: true, AllowLoopback: true})
	resp, err := client.Get(srv.URL)
	if err != nil {
		t.Fatalf("GET redirect: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusFound {
		t.Fatalf("expected raw 302 without following redirect, got %d", resp.StatusCode)
	}
}
