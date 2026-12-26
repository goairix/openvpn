package egressproxy

import (
	"bufio"
	"context"
	"encoding/base64"
	"fmt"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"

	netmodel "github.com/goairix/openvpn/internal/domain/network/model"
)

func (s *Server) serveHTTPProxy(ctx context.Context, ln net.Listener) {
	for {
		conn, err := ln.Accept()
		if err != nil {
			logAcceptErr("http", ctx, err)
			return
		}
		go s.handleHTTPConn(ctx, conn)
	}
}

func (s *Server) handleHTTPConn(ctx context.Context, conn net.Conn) {
	s.trackConn(conn)
	defer func() {
		s.untrackConn(conn)
		_ = conn.Close()
	}()
	srcIP := remoteIPString(conn.RemoteAddr())

	_ = conn.SetReadDeadline(time.Now().Add(15 * time.Second))
	br := bufio.NewReaderSize(conn, 16*1024)
	req, err := http.ReadRequest(br)
	if err != nil {
		return
	}
	_ = conn.SetReadDeadline(time.Time{})

	cred, ok := parseProxyBasicAuth(req.Header.Get("Proxy-Authorization"))
	if !ok {
		writeHTTPProxyErr(conn, http.StatusProxyAuthRequired, "Proxy Authentication Required", true)
		s.recordAudit(netmodel.EdgeLogKindProxyHTTP, "", srcIP, "HTTP "+req.Method, req.Host, "deny", "missing Proxy-Authorization", 0, 0)
		return
	}

	targetHost, targetPort, err := extractHTTPTarget(req)
	if err != nil {
		writeHTTPProxyErr(conn, http.StatusBadRequest, "Invalid Proxy Target", false)
		return
	}
	targetLabel := net.JoinHostPort(targetHost, strconv.Itoa(int(targetPort)))

	dec, resolved, err := s.resolveAndAuthorize(ctx, cred, targetHost, targetPort, srcIP)
	if err != nil {
		writeHTTPProxyErr(conn, http.StatusInternalServerError, "Proxy Authorization Error", false)
		return
	}
	if !dec.Authenticated {
		writeHTTPProxyErr(conn, http.StatusProxyAuthRequired, "Invalid Proxy Credentials", true)
		s.recordAudit(netmodel.EdgeLogKindProxyHTTP, cred.Username, srcIP, "HTTP "+req.Method, targetLabel, "deny", dec.Reason, 0, 0)
		return
	}
	if !dec.Allowed {
		writeHTTPProxyErr(conn, http.StatusForbidden, dec.Reason, false)
		s.recordAudit(netmodel.EdgeLogKindProxyHTTP, dec.Actor, srcIP, "HTTP "+req.Method, targetLabel, "deny", dec.Reason, 0, 0)
		return
	}

	if !s.acquireUserSlot(dec.Actor) {
		writeHTTPProxyErr(conn, http.StatusTooManyRequests, "Too Many Concurrent Proxy Connections", false)
		s.recordAudit(netmodel.EdgeLogKindProxyHTTP, dec.Actor, srcIP, "HTTP "+req.Method, targetLabel, "deny", "max concurrent connections exceeded", 0, 0)
		return
	}
	defer s.releaseUserSlot(dec.Actor)

	upstream, err := s.dialTarget(ctx, dec, resolved, targetPort)
	if err != nil {
		writeHTTPProxyErr(conn, http.StatusBadGateway, "Upstream Dial Failed", false)
		s.recordAudit(netmodel.EdgeLogKindProxyHTTP, dec.Actor, srcIP, "HTTP "+req.Method, targetLabel, "deny", "dial failed: "+err.Error(), 0, 0)
		return
	}
	s.trackConn(upstream)
	defer func() {
		s.untrackConn(upstream)
		_ = upstream.Close()
	}()

	_, idleTimeout := s.currentLimits()
	if req.Method == http.MethodConnect {
		if _, err := io.WriteString(conn, "HTTP/1.1 200 Connection Established\r\n\r\n"); err != nil {
			return
		}
		// Wrap conn with br so any pipelined bytes buffered in bufio.Reader are preserved.
		clientConn := &bufferedConn{Conn: conn, br: br}
		inB, outB := bridgeCounting(clientConn, upstream, idleTimeout)
		s.recordAudit(netmodel.EdgeLogKindProxyHTTP, dec.Actor, srcIP, "HTTP CONNECT", targetLabel, "allow", dec.Reason, inB, outB)
		return
	}

	// Plain HTTP forward proxy: enforce single-request Connection: close so keep-alive connections
	// can NEVER leak Proxy-Authorization headers or bypass target validation on subsequent requests.
	req.Header.Del("Proxy-Authorization")
	req.Header.Del("Proxy-Connection")
	req.Header.Set("Connection", "close")
	req.Close = true
	req.RequestURI = ""
	if idleTimeout > 0 {
		_ = upstream.SetDeadline(time.Now().Add(idleTimeout))
		_ = conn.SetDeadline(time.Now().Add(idleTimeout))
	}
	reqCounter := &countingWriter{w: upstream}
	if err := req.Write(reqCounter); err != nil {
		return
	}
	resp, err := http.ReadResponse(bufio.NewReaderSize(upstream, 16*1024), req)
	if err != nil {
		return
	}
	defer resp.Body.Close()
	resp.Close = true
	resp.Header.Set("Connection", "close")
	respCounter := &countingWriter{w: conn}
	_ = resp.Write(respCounter)
	s.recordAudit(netmodel.EdgeLogKindProxyHTTP, dec.Actor, srcIP, "HTTP "+req.Method, targetLabel, "allow", dec.Reason, reqCounter.n, respCounter.n)
}

type bufferedConn struct {
	net.Conn
	br *bufio.Reader
}

func (c *bufferedConn) Read(p []byte) (int, error) {
	if c.br != nil && c.br.Buffered() > 0 {
		return c.br.Read(p)
	}
	return c.Conn.Read(p)
}

type countingWriter struct {
	w io.Writer
	n int64
}

func (c *countingWriter) Write(p []byte) (int, error) {
	n, err := c.w.Write(p)
	c.n += int64(n)
	return n, err
}

func parseProxyBasicAuth(header string) (Credential, bool) {
	header = strings.TrimSpace(header)
	if !strings.HasPrefix(strings.ToLower(header), "basic ") {
		return Credential{}, false
	}
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(header[len("basic "):]))
	if err != nil {
		return Credential{}, false
	}
	user, pass, ok := strings.Cut(string(raw), ":")
	if !ok || strings.TrimSpace(pass) == "" {
		return Credential{}, false
	}
	return Credential{Username: strings.TrimSpace(user), Secret: strings.TrimSpace(pass)}, true
}

func extractHTTPTarget(req *http.Request) (string, uint16, error) {
	rawHost := strings.TrimSpace(req.Host)
	if rawHost == "" && req.URL != nil {
		rawHost = strings.TrimSpace(req.URL.Host)
	}
	if rawHost == "" {
		return "", 0, fmt.Errorf("missing host")
	}
	host, portStr, err := net.SplitHostPort(rawHost)
	if err != nil {
		host = strings.Trim(rawHost, "[]")
		if req.Method == http.MethodConnect {
			portStr = "443"
		} else if req.URL != nil && strings.EqualFold(req.URL.Scheme, "https") {
			portStr = "443"
		} else {
			portStr = "80"
		}
	}
	p, err := strconv.Atoi(portStr)
	if err != nil || p < 1 || p > 65535 {
		return "", 0, fmt.Errorf("invalid port %q", portStr)
	}
	return host, uint16(p), nil
}

func writeHTTPProxyErr(conn net.Conn, code int, msg string, challenge bool) {
	var b strings.Builder
	fmt.Fprintf(&b, "HTTP/1.1 %d %s\r\n", code, http.StatusText(code))
	if challenge {
		b.WriteString("Proxy-Authenticate: Basic realm=\"GoAirix Proxy\"\r\n")
	}
	b.WriteString("Content-Type: text/plain; charset=utf-8\r\n")
	fmt.Fprintf(&b, "Content-Length: %d\r\n", len(msg))
	b.WriteString("Connection: close\r\n\r\n")
	b.WriteString(msg)
	_, _ = io.WriteString(conn, b.String())
}
