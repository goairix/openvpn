package egressproxy

import (
	"bufio"
	"context"
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	netmodel "github.com/goairix/openvpn/internal/domain/network/model"
)

type stubAuth struct {
	fn func(cred Credential, host string, port uint16, ips []netip.Addr) Decision
}

func (a stubAuth) Authorize(_ context.Context, cred Credential, host string, port uint16, ips []netip.Addr, _ string) (Decision, error) {
	return a.fn(cred, host, port, ips), nil
}

func TestManagedProxyBlocksPrivateEscapeAndSSRF(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	var auditMu sync.Mutex
	var logs []netmodel.EdgeAccessLog

	// User has public ExitNode permission (AllowPrivate=false), NO private resource grant.
	srv := NewServer(stubAuth{fn: func(cred Credential, _ string, _ uint16, _ []netip.Addr) Decision {
		if cred.Secret != "valid-token" {
			return Decision{Authenticated: false, Reason: "bad token"}
		}
		return Decision{
			Authenticated: true,
			Allowed:       true,
			Actor:         cred.Username,
			AllowPrivate:  false,
			Reason:        "public exit node",
		}
	}}, nil, func(rec netmodel.EdgeAccessLog) {
		auditMu.Lock()
		logs = append(logs, rec)
		auditMu.Unlock()
	})
	defer srv.Close()

	if err := srv.ApplyConfig(ctx, netmodel.ManagedProxyConfig{
		HTTPEnabled:        true,
		HTTPListenAddr:     "127.0.0.1:0",
		SOCKS5Enabled:      true,
		SOCKS5ListenAddr:   "127.0.0.1:0",
		AllowPersonalToken: true,
		MaxConnsPerUser:    16,
		IdleTimeoutSec:     60,
	}); err != nil {
		t.Fatalf("ApplyConfig: %v", err)
	}

	blockedTargets := []string{
		"10.99.0.1:6379",
		"192.168.1.1:80",
		"100.64.0.1:443",
		"169.254.169.254:80",
		"127.0.0.1:22",
		"[fd00::1]:80",
	}

	// 1. Verify HTTP CONNECT blocks every single private/metadata target with 403.
	authHdr := base64.StdEncoding.EncodeToString([]byte("alice:valid-token"))
	for _, target := range blockedTargets {
		c, err := net.DialTimeout("tcp", srv.HTTPAddr(), time.Second)
		if err != nil {
			t.Fatalf("dial http proxy: %v", err)
		}
		_, _ = fmt.Fprintf(c, "CONNECT %s HTTP/1.1\r\nHost: %s\r\nProxy-Authorization: Basic %s\r\n\r\n", target, target, authHdr)
		resp, err := http.ReadResponse(bufio.NewReader(c), &http.Request{Method: http.MethodConnect})
		_ = c.Close()
		if err != nil {
			t.Fatalf("read response for %s: %v", target, err)
		}
		if resp.StatusCode != http.StatusForbidden {
			t.Fatalf("HTTP CONNECT %s status = %d, want 403 Forbidden", target, resp.StatusCode)
		}
	}

	// 2. Verify missing auth returns 407 Proxy Authentication Required.
	cUnauth, err := net.DialTimeout("tcp", srv.HTTPAddr(), time.Second)
	if err != nil {
		t.Fatalf("dial unauth: %v", err)
	}
	_, _ = io.WriteString(cUnauth, "CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n")
	resp407, err := http.ReadResponse(bufio.NewReader(cUnauth), &http.Request{Method: http.MethodConnect})
	_ = cUnauth.Close()
	if err != nil || resp407.StatusCode != http.StatusProxyAuthRequired {
		t.Fatalf("unauth HTTP CONNECT status = %v err = %v, want 407", resp407, err)
	}

	// 3. Verify SOCKS5 blocks RFC 1918 & cloud metadata with reply 0x02 (not allowed by ruleset).
	for _, ipStr := range []string{"10.99.0.1", "169.254.169.254"} {
		rep := socks5ConnectIPv4(t, srv.SOCKS5Addr(), "alice", "valid-token", net.ParseIP(ipStr).To4(), 80)
		if rep != socks5RepNotAllowed {
			t.Fatalf("SOCKS5 %s reply = 0x%02x, want 0x%02x", ipStr, rep, socks5RepNotAllowed)
		}
	}

	// Verify deny audit records were emitted.
	time.Sleep(30 * time.Millisecond)
	auditMu.Lock()
	defer auditMu.Unlock()
	if len(logs) < len(blockedTargets)+2 {
		t.Fatalf("expected deny audit logs >= %d, got %d", len(blockedTargets)+2, len(logs))
	}
	for _, l := range logs {
		if l.Action != "deny" {
			t.Fatalf("expected deny action, got %+v", l)
		}
	}
}

func TestManagedProxyConnectorDialAndConcurrencyLimit(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	// Simulated connector upstream that holds connection until released.
	holdCh := make(chan struct{})
	connectorDialer := func(_ context.Context, connectorID, serviceID, _ string) (net.Conn, error) {
		c1, c2 := net.Pipe()
		go func() {
			defer c2.Close()
			buf := make([]byte, 32)
			n, err := c2.Read(buf)
			if err != nil {
				return
			}
			_, _ = c2.Write([]byte("VIA:" + connectorID + "/" + serviceID + ":" + string(buf[:n])))
			<-holdCh
		}()
		return c1, nil
	}

	srv := NewServer(stubAuth{fn: func(cred Credential, host string, port uint16, _ []netip.Addr) Decision {
		if cred.Secret != "tok" {
			return Decision{Authenticated: false}
		}
		return Decision{
			Authenticated:  true,
			Allowed:        true,
			Actor:          "alice",
			AllowPrivate:   true,
			ViaConnectorID: "conn-sz",
			ViaServiceID:   "svc-db",
			Reason:         "connector resource grant",
		}
	}}, connectorDialer, nil)
	defer srv.Close()

	if err := srv.ApplyConfig(ctx, netmodel.ManagedProxyConfig{
		HTTPEnabled:        true,
		HTTPListenAddr:     "127.0.0.1:0",
		SOCKS5Enabled:      true,
		SOCKS5ListenAddr:   "127.0.0.1:0",
		AllowPersonalToken: true,
		MaxConnsPerUser:    1,
		IdleTimeoutSec:     60,
	}); err != nil {
		t.Fatalf("ApplyConfig: %v", err)
	}

	// First connection over HTTP CONNECT succeeds and routes through connectorDialer.
	authHdr := base64.StdEncoding.EncodeToString([]byte("alice:tok"))
	c1, err := net.DialTimeout("tcp", srv.HTTPAddr(), time.Second)
	if err != nil {
		t.Fatalf("dial c1: %v", err)
	}
	defer c1.Close()
	_, _ = fmt.Fprintf(c1, "CONNECT 10.60.1.20:5432 HTTP/1.1\r\nHost: 10.60.1.20:5432\r\nProxy-Authorization: Basic %s\r\n\r\n", authHdr)
	br1 := bufio.NewReader(c1)
	resp1, err := http.ReadResponse(br1, &http.Request{Method: http.MethodConnect})
	if err != nil || resp1.StatusCode != http.StatusOK {
		t.Fatalf("c1 CONNECT failed: resp=%v err=%v", resp1, err)
	}
	_, _ = c1.Write([]byte("HELLO"))
	reply := make([]byte, 64)
	_ = c1.SetReadDeadline(time.Now().Add(time.Second))
	n, err := br1.Read(reply)
	if err != nil || !strings.Contains(string(reply[:n]), "VIA:conn-sz/svc-db:HELLO") {
		t.Fatalf("unexpected connector reply: %q err=%v", string(reply[:n]), err)
	}

	// Second concurrent connection from same user hits MaxConnsPerUser=1 -> 429.
	c2, err := net.DialTimeout("tcp", srv.HTTPAddr(), time.Second)
	if err != nil {
		t.Fatalf("dial c2: %v", err)
	}
	_, _ = fmt.Fprintf(c2, "CONNECT 10.60.1.20:5432 HTTP/1.1\r\nHost: 10.60.1.20:5432\r\nProxy-Authorization: Basic %s\r\n\r\n", authHdr)
	resp2, err := http.ReadResponse(bufio.NewReader(c2), &http.Request{Method: http.MethodConnect})
	_ = c2.Close()
	if err != nil || resp2.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("expected 429 on concurrent cap, got resp=%v err=%v", resp2, err)
	}

	// Release first connection, then verify SOCKS5 works cleanly too.
	close(holdCh)
	_ = c1.Close()
	time.Sleep(40 * time.Millisecond)

	rep := socks5ConnectIPv4(t, srv.SOCKS5Addr(), "alice", "tok", net.IPv4(10, 60, 1, 20).To4(), 5432)
	if rep != socks5RepSucceeded {
		t.Fatalf("SOCKS5 connector reply = 0x%02x, want 0x00", rep)
	}
}

func socks5ConnectIPv4(t *testing.T, addr, user, pass string, ip4 net.IP, port uint16) byte {
	t.Helper()
	c, err := net.DialTimeout("tcp", addr, time.Second)
	if err != nil {
		t.Fatalf("dial socks5: %v", err)
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(2 * time.Second))

	// Greeting
	_, _ = c.Write([]byte{socks5Version, 1, socks5AuthUserPass})
	var sel [2]byte
	if _, err := io.ReadFull(c, sel[:]); err != nil || sel[1] != socks5AuthUserPass {
		t.Fatalf("socks5 method select failed: %v %v", sel, err)
	}
	// RFC 1929 auth
	authMsg := []byte{socks5UserPassVer, byte(len(user))}
	authMsg = append(authMsg, []byte(user)...)
	authMsg = append(authMsg, byte(len(pass)))
	authMsg = append(authMsg, []byte(pass)...)
	_, _ = c.Write(authMsg)
	var authRep [2]byte
	if _, err := io.ReadFull(c, authRep[:]); err != nil || authRep[1] != 0 {
		t.Fatalf("socks5 auth failed: %v %v", authRep, err)
	}
	// CONNECT IPv4
	req := []byte{socks5Version, socks5CmdConnect, 0x00, socks5AtypIPv4}
	req = append(req, ip4...)
	var p [2]byte
	binary.BigEndian.PutUint16(p[:], port)
	req = append(req, p[:]...)
	_, _ = c.Write(req)

	var rep [10]byte
	if _, err := io.ReadFull(c, rep[:]); err != nil {
		t.Fatalf("socks5 read reply: %v", err)
	}
	return rep[1]
}

func TestManagedProxyAuthBeforeDNSAndNoKeepAliveTokenLeak(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	// Local test HTTP server to verify plain HTTP proxy strips Proxy-Authorization and closes conn.
	var receivedAuth string
	upstreamLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen upstream: %v", err)
	}
	defer upstreamLn.Close()
	go func() {
		for {
			c, err := upstreamLn.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				req, err := http.ReadRequest(bufio.NewReader(conn))
				if err != nil {
					return
				}
				receivedAuth = req.Header.Get("Proxy-Authorization")
				_, _ = io.WriteString(conn, "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
			}(c)
		}
	}()

	srv := NewServer(stubAuth{fn: func(cred Credential, host string, port uint16, _ []netip.Addr) Decision {
		if cred.Secret != "valid-tok" {
			return Decision{Authenticated: false, Reason: "bad token"}
		}
		if host == "connector-local.internal" {
			return Decision{
				Authenticated:  true,
				Allowed:        true,
				Actor:          "alice",
				AllowPrivate:   true,
				ViaConnectorID: "conn-1",
				ViaServiceID:   "svc-http",
			}
		}
		return Decision{Authenticated: true, Allowed: true, Actor: "alice", AllowPrivate: false}
	}}, func(ctx context.Context, _, _, _ string) (net.Conn, error) {
		return net.Dial("tcp", upstreamLn.Addr().String())
	}, nil)
	defer srv.Close()

	if err := srv.ApplyConfig(ctx, netmodel.ManagedProxyConfig{
		HTTPEnabled:        true,
		HTTPListenAddr:     "127.0.0.1:0",
		AllowPersonalToken: true,
	}); err != nil {
		t.Fatalf("ApplyConfig: %v", err)
	}

	// 1. Bad token targeting metadata IP MUST return 407 (NOT 403 with leaked IP).
	badAuth := base64.StdEncoding.EncodeToString([]byte("eve:wrong-tok"))
	for _, tgt := range []string{"169.254.169.254:80", "does-not-exist.invalid:80"} {
		c, err := net.DialTimeout("tcp", srv.HTTPAddr(), time.Second)
		if err != nil {
			t.Fatalf("dial: %v", err)
		}
		_, _ = fmt.Fprintf(c, "CONNECT %s HTTP/1.1\r\nHost: %s\r\nProxy-Authorization: Basic %s\r\n\r\n", tgt, tgt, badAuth)
		resp, err := http.ReadResponse(bufio.NewReader(c), &http.Request{Method: http.MethodConnect})
		_ = c.Close()
		if err != nil {
			t.Fatalf("read resp for %s: %v", tgt, err)
		}
		if resp.StatusCode != http.StatusProxyAuthRequired {
			t.Fatalf("unauthenticated %s returned %d, want 407 (must auth before DNS/SSRF)", tgt, resp.StatusCode)
		}
	}

	// 2. Valid token to connector-private hostname succeeds even though admin cannot DNS-resolve it,
	//    strips Proxy-Authorization, and enforces Connection: close.
	goodAuth := base64.StdEncoding.EncodeToString([]byte("alice:valid-tok"))
	c, err := net.DialTimeout("tcp", srv.HTTPAddr(), time.Second)
	if err != nil {
		t.Fatalf("dial http: %v", err)
	}
	defer c.Close()
	_, _ = fmt.Fprintf(c, "GET http://connector-local.internal:80/test HTTP/1.1\r\nHost: connector-local.internal:80\r\nConnection: keep-alive\r\nProxy-Authorization: Basic %s\r\n\r\n", goodAuth)
	br := bufio.NewReader(c)
	resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodGet})
	if err != nil {
		t.Fatalf("read plain HTTP resp: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK || string(body) != "ok" {
		t.Fatalf("unexpected plain HTTP resp: code=%d body=%q", resp.StatusCode, string(body))
	}
	if receivedAuth != "" {
		t.Fatalf("Proxy-Authorization leaked to upstream: %q", receivedAuth)
	}
	if !resp.Close && !strings.EqualFold(resp.Header.Get("Connection"), "close") {
		t.Fatalf("expected Connection: close on plain HTTP proxy response, got headers=%v", resp.Header)
	}
}
