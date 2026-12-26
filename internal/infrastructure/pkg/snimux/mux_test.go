package snimux

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/netip"
	"sync"
	"testing"
	"time"
)

func generateTestCert(t *testing.T, dnsName string) tls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: dnsName},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     []string{dnsName},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("create cert: %v", err)
	}
	return tls.Certificate{
		Certificate: [][]byte{der},
		PrivateKey:  key,
	}
}

type chunkedReader struct {
	data  []byte
	chunk int
	pos   int
}

func (c *chunkedReader) Read(p []byte) (int, error) {
	if c.pos >= len(c.data) {
		return 0, io.EOF
	}
	end := c.pos + c.chunk
	if end > len(c.data) {
		end = len(c.data)
	}
	n := copy(p, c.data[c.pos:end])
	c.pos += n
	return n, nil
}

func captureClientHello(t *testing.T, serverName string, nextProtos []string) []byte {
	t.Helper()
	clientConn, serverConn := net.Pipe()
	defer clientConn.Close()
	defer serverConn.Close()

	var captured bytes.Buffer
	done := make(chan struct{})
	go func() {
		defer close(done)
		buf := make([]byte, 4096)
		_ = serverConn.SetReadDeadline(time.Now().Add(time.Second))
		n, _ := serverConn.Read(buf)
		if n > 0 {
			captured.Write(buf[:n])
		}
		_ = serverConn.Close()
	}()

	tc := tls.Client(clientConn, &tls.Config{
		ServerName:         serverName,
		NextProtos:         nextProtos,
		InsecureSkipVerify: true,
	})
	_ = tc.Handshake()
	<-done
	if captured.Len() == 0 {
		t.Fatal("failed to capture ClientHello bytes")
	}
	return captured.Bytes()
}

func TestParseClientHelloFragmented(t *testing.T) {
	helloBytes := captureClientHello(t, "mqtt.iot.example.com", []string{"h2", "http/1.1"})
	// Split into small 17-byte reads to exercise multi-segment reassembly.
	cr := &chunkedReader{data: helloBytes, chunk: 17}
	info, raw, err := ParseClientHello(cr, DefaultMaxHelloBytes)
	if err != nil {
		t.Fatalf("ParseClientHello failed: %v", err)
	}
	if !info.IsTLS {
		t.Fatalf("expected IsTLS=true")
	}
	if info.ServerName != "mqtt.iot.example.com" {
		t.Fatalf("ServerName = %q, want %q", info.ServerName, "mqtt.iot.example.com")
	}
	if len(info.ALPN) != 2 || info.ALPN[0] != "h2" || info.ALPN[1] != "http/1.1" {
		t.Fatalf("ALPN = %v, want [h2 http/1.1]", info.ALPN)
	}
	if !bytes.Equal(raw, helloBytes) {
		t.Fatalf("raw bytes len=%d mismatch original len=%d", len(raw), len(helloBytes))
	}
}

func TestMuxRoutesPassthroughAndFallback(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	// 1. Start a self-signed TLS backend for L4 SNI passthrough.
	backendCert := generateTestCert(t, "mqtt.iot.example.com")
	backendLn, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{backendCert}})
	if err != nil {
		t.Fatalf("listen backend: %v", err)
	}
	defer backendLn.Close()

	holdCh := make(chan struct{})
	var backendWG sync.WaitGroup
	backendWG.Add(1)
	go func() {
		defer backendWG.Done()
		for {
			conn, err := backendLn.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				buf := make([]byte, 32)
				n, err := c.Read(buf)
				if err != nil {
					return
				}
				if string(buf[:n]) == "HOLD" {
					_, _ = c.Write([]byte("HELD"))
					<-holdCh
					return
				}
				_, _ = c.Write([]byte("BACKEND:" + string(buf[:n])))
			}(conn)
		}
	}()

	// 2. Start SNI Mux with a fallback HTTPS server.
	muxLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen mux: %v", err)
	}
	defer muxLn.Close()

	fallbackCert := generateTestCert(t, "vpn.example.com")
	m := New(Config{
		HandshakeTimeout: 2 * time.Second,
		MaxHelloBytes:    DefaultMaxHelloBytes,
	}, nil)

	m.UpdateRoutes([]RouteTarget{
		{
			ID:             "route-mqtt",
			SNIHost:        "mqtt.iot.example.com",
			TargetKind:     "direct",
			TargetAddr:     backendLn.Addr().String(),
			AllowedCIDRs:   []netip.Prefix{netip.MustParsePrefix("127.0.0.0/8")},
			MaxConnections: 1,
			Enabled:        true,
		},
		{
			ID:             "route-blocked-cidr",
			SNIHost:        "restricted.iot.example.com",
			TargetKind:     "direct",
			TargetAddr:     backendLn.Addr().String(),
			AllowedCIDRs:   []netip.Prefix{netip.MustParsePrefix("203.0.113.0/24")},
			MaxConnections: 4,
			Enabled:        true,
		},
	})

	httpsSrv := &http.Server{
		TLSConfig: &tls.Config{Certificates: []tls.Certificate{fallbackCert}},
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, _ = w.Write([]byte("FALLBACK_OK:" + r.Host))
		}),
	}
	defer httpsSrv.Close()

	go func() {
		_ = httpsSrv.ServeTLS(m.FallbackListener(), "", "")
	}()
	go func() {
		_ = m.Serve(ctx, muxLn)
	}()

	// 3a. Matched SNI passthrough works end-to-end without decrypting TLS.
	c1, err := tls.Dial("tcp", muxLn.Addr().String(), &tls.Config{
		ServerName:         "mqtt.iot.example.com",
		InsecureSkipVerify: true,
	})
	if err != nil {
		t.Fatalf("passthrough dial failed: %v", err)
	}
	if _, err := c1.Write([]byte("PING")); err != nil {
		t.Fatalf("write passthrough: %v", err)
	}
	reply := make([]byte, 32)
	n, err := c1.Read(reply)
	if err != nil {
		t.Fatalf("read passthrough: %v", err)
	}
	if got := string(reply[:n]); got != "BACKEND:PING" {
		t.Fatalf("passthrough reply = %q, want BACKEND:PING", got)
	}
	_ = c1.Close()

	// 3b. Unmatched SNI transparently falls back to local HTTPS server.
	httpClient := &http.Client{
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{
				ServerName:         "vpn.example.com",
				InsecureSkipVerify: true,
			},
			DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
				return (&net.Dialer{}).DialContext(ctx, network, muxLn.Addr().String())
			},
		},
		Timeout: 3 * time.Second,
	}
	resp, err := httpClient.Get("https://vpn.example.com/health")
	if err != nil {
		t.Fatalf("fallback HTTPS GET failed: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if string(body) != "FALLBACK_OK:vpn.example.com" {
		t.Fatalf("fallback body = %q, want FALLBACK_OK:vpn.example.com", string(body))
	}

	// 3c. Disallowed source CIDR is rejected cleanly.
	_, err = tls.DialWithDialer(&net.Dialer{Timeout: time.Second}, "tcp", muxLn.Addr().String(), &tls.Config{
		ServerName:         "restricted.iot.example.com",
		InsecureSkipVerify: true,
	})
	if err == nil {
		t.Fatal("expected CIDR-restricted route to reject 127.0.0.1")
	}

	// 3d. MaxConnections=1 rejects second concurrent connection while first stays active.
	holdConn, err := tls.Dial("tcp", muxLn.Addr().String(), &tls.Config{
		ServerName:         "mqtt.iot.example.com",
		InsecureSkipVerify: true,
	})
	if err != nil {
		t.Fatalf("hold dial failed: %v", err)
	}
	_, _ = holdConn.Write([]byte("HOLD"))
	hBuf := make([]byte, 8)
	if _, err := io.ReadFull(holdConn, hBuf[:4]); err != nil {
		t.Fatalf("read HELD: %v", err)
	}
	_, err = tls.DialWithDialer(&net.Dialer{Timeout: time.Second}, "tcp", muxLn.Addr().String(), &tls.Config{
		ServerName:         "mqtt.iot.example.com",
		InsecureSkipVerify: true,
	})
	if err == nil {
		t.Fatal("expected second concurrent connection to be rejected by MaxConnections=1")
	}
	close(holdCh)
	_ = holdConn.Close()

	cancel()
	_ = backendLn.Close()
	backendWG.Wait()
}

func TestMuxSlowlorisAndNonTLS(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	muxLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen mux: %v", err)
	}
	defer muxLn.Close()

	m := New(Config{
		HandshakeTimeout: 100 * time.Millisecond,
		MaxHelloBytes:    128,
	}, nil)
	m.UpdateRoutes([]RouteTarget{
		{
			ID:         "dummy",
			SNIHost:    "other.example.com",
			TargetKind: "direct",
			TargetAddr: "127.0.0.1:9",
			Enabled:    true,
		},
	})

	// Drain fallback listener and reply to non-TLS plaintext to verify fallback receives exact bytes.
	go func() {
		fln := m.FallbackListener()
		for {
			c, err := fln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				wantLen := len("GET / HTTP/1.1\r\n")
				buf := make([]byte, wantLen)
				_ = conn.SetReadDeadline(time.Now().Add(time.Second))
				n, err := io.ReadFull(conn, buf)
				if err == nil && n > 0 {
					_, _ = conn.Write([]byte("PLAIN:" + string(buf[:n])))
				}
			}(c)
		}
	}()
	go func() {
		_ = m.Serve(ctx, muxLn)
	}()

	// 1. Slowloris: connect and stall -> server closes connection promptly after 100ms timeout.
	slow, err := net.Dial("tcp", muxLn.Addr().String())
	if err != nil {
		t.Fatalf("dial slow: %v", err)
	}
	defer slow.Close()
	start := time.Now()
	_ = slow.SetReadDeadline(time.Now().Add(2 * time.Second))
	buf := make([]byte, 1)
	_, err = slow.Read(buf)
	if err == nil || !errors.Is(err, io.EOF) && !errors.Is(err, net.ErrClosed) {
		// On some OSes connection reset also indicates server closed.
		var ne net.Error
		if errors.As(err, &ne) && ne.Timeout() {
			t.Fatalf("slowloris connection was not closed by HandshakeTimeout")
		}
	}
	if elapsed := time.Since(start); elapsed > time.Second {
		t.Fatalf("slowloris took too long to close: %v", elapsed)
	}

	// 2. Non-TLS plaintext traffic falls back safely without losing initial bytes.
	plain, err := net.Dial("tcp", muxLn.Addr().String())
	if err != nil {
		t.Fatalf("dial plain: %v", err)
	}
	defer plain.Close()
	_, _ = plain.Write([]byte("GET / HTTP/1.1\r\n"))
	_ = plain.SetReadDeadline(time.Now().Add(time.Second))
	resp := make([]byte, 64)
	n, err := plain.Read(resp)
	if err != nil {
		t.Fatalf("read plain fallback: %v", err)
	}
	if got := string(resp[:n]); got != "PLAIN:GET / HTTP/1.1\r\n" {
		t.Fatalf("plain fallback = %q, want PLAIN:GET / HTTP/1.1\\r\\n", got)
	}

	// 3. Oversized ClientHello (> MaxHelloBytes=128) is cleanly closed without stalling.
	oversizedHello := captureClientHello(t, "oversized.example.com", nil)
	if len(oversizedHello) <= 128 {
		t.Fatalf("expected captured ClientHello > 128 bytes, got %d", len(oversizedHello))
	}
	overConn, err := net.Dial("tcp", muxLn.Addr().String())
	if err != nil {
		t.Fatalf("dial oversized: %v", err)
	}
	defer overConn.Close()
	_, _ = overConn.Write(oversizedHello)
	_ = overConn.SetReadDeadline(time.Now().Add(time.Second))
	if _, err := overConn.Read(make([]byte, 1)); err == nil {
		t.Fatal("expected oversized ClientHello connection to be closed")
	}
}

func TestMuxGracefulShutdownWithActivePassthrough(t *testing.T) {
	// Backend that holds connection open indefinitely.
	backendLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen backend: %v", err)
	}
	defer backendLn.Close()
	go func() {
		for {
			c, err := backendLn.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_, _ = io.Copy(io.Discard, conn)
			}(c)
		}
	}()

	muxLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen mux: %v", err)
	}
	defer muxLn.Close()

	m := New(Config{HandshakeTimeout: time.Second, MaxHelloBytes: DefaultMaxHelloBytes}, nil)
	m.UpdateRoutes([]RouteTarget{{
		ID:         "hold",
		SNIHost:    "hold.example.com",
		TargetAddr: backendLn.Addr().String(),
		Enabled:    true,
	}})

	ctx, cancel := context.WithCancel(context.Background())
	serveDone := make(chan error, 1)
	go func() { serveDone <- m.Serve(ctx, muxLn) }()

	clientConn, err := net.Dial("tcp", muxLn.Addr().String())
	if err != nil {
		t.Fatalf("dial mux: %v", err)
	}
	defer clientConn.Close()
	hello := captureClientHello(t, "hold.example.com", nil)
	if _, err := clientConn.Write(hello); err != nil {
		t.Fatalf("write hello: %v", err)
	}
	time.Sleep(50 * time.Millisecond)

	cancel()
	select {
	case err := <-serveDone:
		if err != nil {
			t.Fatalf("Serve returned error on cancel: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Mux.Serve deadlocked on shutdown with active passthrough connection")
	}
}
