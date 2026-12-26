package revtunnel

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

func startTestWSServer(t *testing.T, hub *Hub, connectorID string, targets []TargetSpec) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer test-token" {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		conn, br, err := UpgradeServer(w, r)
		if err != nil {
			return
		}
		sess, err := hub.RegisterConn(connectorID, conn, br, ConnectorMeta{
			RemoteIP: "198.51.100.10",
			Version:  "test-1.0",
		}, targets)
		if err != nil {
			_ = conn.Close()
			return
		}
		<-sess.Done()
	}))
}

func waitConnectorOnline(t *testing.T, hub *Hub, connectorID string) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if st, ok := hub.Status(connectorID); ok && st.Online {
			return
		}
		time.Sleep(15 * time.Millisecond)
	}
	t.Fatalf("connector %s did not come online within timeout", connectorID)
}

func TestRevTunnelTCPMultiplexing(t *testing.T) {
	// Echo TCP server inside the "edge" network.
	echoLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen echo: %v", err)
	}
	defer echoLn.Close()
	go func() {
		for {
			c, err := echoLn.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_, _ = io.Copy(conn, conn)
			}(c)
		}
	}()

	hub := NewHub()
	targets := []TargetSpec{{ServiceID: "svc-echo", Protocol: "tcp", TargetAddr: echoLn.Addr().String()}}
	srv := startTestWSServer(t, hub, "conn-1", targets)
	defer srv.Close()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	agent := NewAgent(AgentConfig{
		WSURL:   "ws" + strings.TrimPrefix(srv.URL, "http"),
		Token:   "test-token",
		Version: "test-1.0",
	})
	agentDone := make(chan error, 1)
	go func() {
		agentDone <- agent.Run(ctx)
	}()

	waitConnectorOnline(t, hub, "conn-1")
	// Give ConfigSync a brief moment to settle.
	time.Sleep(30 * time.Millisecond)

	// Open 16 concurrent multiplexed TCP streams over the single WebSocket connection.
	const streamCount = 16
	var wg sync.WaitGroup
	errCh := make(chan error, streamCount)
	for i := 0; i < streamCount; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			payload := bytes.Repeat([]byte(fmt.Sprintf("stream-%02d-", idx)), 200)
			conn, err := hub.Dial(ctx, "conn-1", "svc-echo", "tcp")
			if err != nil {
				errCh <- fmt.Errorf("stream %d dial: %w", idx, err)
				return
			}
			defer conn.Close()

			writeErr := make(chan error, 1)
			go func() {
				_, werr := conn.Write(payload)
				if cw, ok := conn.(interface{ CloseWrite() error }); ok {
					_ = cw.CloseWrite()
				}
				writeErr <- werr
			}()

			got, rerr := io.ReadAll(conn)
			if rerr != nil {
				errCh <- fmt.Errorf("stream %d read: %w", idx, rerr)
				return
			}
			if werr := <-writeErr; werr != nil {
				errCh <- fmt.Errorf("stream %d write: %w", idx, werr)
				return
			}
			if !bytes.Equal(got, payload) {
				errCh <- fmt.Errorf("stream %d mismatch: got %d bytes, want %d", idx, len(got), len(payload))
			}
		}(i)
	}
	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Error(err)
	}

	cancel()
	<-agentDone
}

func TestRevTunnelUDPRelay(t *testing.T) {
	udpLn, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen udp: %v", err)
	}
	defer udpLn.Close()
	go func() {
		buf := make([]byte, 4096)
		for {
			n, addr, err := udpLn.ReadFrom(buf)
			if err != nil {
				return
			}
			_, _ = udpLn.WriteTo(append([]byte("UDP:"), buf[:n]...), addr)
		}
	}()

	hub := NewHub()
	targets := []TargetSpec{{ServiceID: "svc-udp", Protocol: "udp", TargetAddr: udpLn.LocalAddr().String()}}
	srv := startTestWSServer(t, hub, "conn-udp", targets)
	defer srv.Close()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	agent := NewAgent(AgentConfig{
		WSURL: "ws" + strings.TrimPrefix(srv.URL, "http"),
		Token: "test-token",
	})
	go func() { _ = agent.Run(ctx) }()

	waitConnectorOnline(t, hub, "conn-udp")
	time.Sleep(30 * time.Millisecond)

	conn, err := hub.Dial(ctx, "conn-udp", "svc-udp", "udp")
	if err != nil {
		t.Fatalf("udp dial: %v", err)
	}
	defer conn.Close()

	if _, err := conn.Write([]byte("hello-datagram")); err != nil {
		t.Fatalf("udp write: %v", err)
	}
	_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	buf := make([]byte, 128)
	n, err := conn.Read(buf)
	if err != nil {
		t.Fatalf("udp read: %v", err)
	}
	if got := string(buf[:n]); got != "UDP:hello-datagram" {
		t.Fatalf("udp reply = %q, want UDP:hello-datagram", got)
	}
	cancel()
}

func TestAgentLocalAllowlistBlocksUnlistedTarget(t *testing.T) {
	// Even if a service is listening locally, the agent MUST refuse any unlisted service_id
	// or cloud metadata target synced erroneously.
	secretLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen secret: %v", err)
	}
	defer secretLn.Close()

	hub := NewHub()
	targets := []TargetSpec{
		{ServiceID: "svc-meta", Protocol: "tcp", TargetAddr: "169.254.169.254:80"},
	}
	srv := startTestWSServer(t, hub, "conn-sec", targets)
	defer srv.Close()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	agent := NewAgent(AgentConfig{
		WSURL: "ws" + strings.TrimPrefix(srv.URL, "http"),
		Token: "test-token",
	})
	go func() { _ = agent.Run(ctx) }()

	waitConnectorOnline(t, hub, "conn-sec")
	time.Sleep(30 * time.Millisecond)

	if _, err := hub.Dial(ctx, "conn-sec", "svc-unlisted", "tcp"); err == nil {
		t.Fatal("expected unlisted service_id to be rejected by agent local allowlist")
	}
	if _, err := hub.Dial(ctx, "conn-sec", "svc-meta", "tcp"); err == nil {
		t.Fatal("expected cloud metadata target 169.254.169.254:80 to be rejected by agent")
	}
	cancel()
}

func TestRevTunnelHeartbeatAndReconnect(t *testing.T) {
	echoLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen echo: %v", err)
	}
	defer echoLn.Close()
	go func() {
		for {
			c, err := echoLn.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_, _ = io.Copy(conn, conn)
			}(c)
		}
	}()

	hub := NewHub()
	targets := []TargetSpec{{ServiceID: "svc-echo", Protocol: "tcp", TargetAddr: echoLn.Addr().String()}}
	srv := startTestWSServer(t, hub, "conn-rc", targets)
	defer srv.Close()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	agent := NewAgent(AgentConfig{
		WSURL:            "ws" + strings.TrimPrefix(srv.URL, "http"),
		Token:            "test-token",
		InitialBackoff:   50 * time.Millisecond,
		MaxBackoff:       200 * time.Millisecond,
		HeartbeatTimeout: 2 * time.Second,
	})
	go func() { _ = agent.Run(ctx) }()

	waitConnectorOnline(t, hub, "conn-rc")
	// Force disconnect from hub side and verify agent reconnects automatically.
	hub.Disconnect("conn-rc")
	time.Sleep(150 * time.Millisecond)
	waitConnectorOnline(t, hub, "conn-rc")
	time.Sleep(30 * time.Millisecond)

	conn, err := hub.Dial(ctx, "conn-rc", "svc-echo", "tcp")
	if err != nil {
		t.Fatalf("dial after reconnect failed: %v", err)
	}
	_, _ = conn.Write([]byte("after-reconnect"))
	if cw, ok := conn.(interface{ CloseWrite() error }); ok {
		_ = cw.CloseWrite()
	}
	got, err := io.ReadAll(conn)
	if err != nil || string(got) != "after-reconnect" {
		t.Fatalf("read after reconnect: got=%q err=%v", string(got), err)
	}
	_ = conn.Close()
	cancel()
}

func TestRevTunnelNoPanicAfterEOFAndCRLFRejected(t *testing.T) {
	// 1. CRLF header injection must be rejected before writing request.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer ln.Close()
	go func() {
		if c, err := ln.Accept(); err == nil {
			_ = c.Close()
		}
	}()
	h := http.Header{}
	h.Set("Authorization", "Bearer tok\r\nX-Injected: evil")
	if _, _, err := DialWebSocket(context.Background(), "ws://"+ln.Addr().String()+"/ws", h, nil); err == nil {
		t.Fatal("expected CRLF header injection to be rejected")
	}

	// 2. Pushing data after remote EOF or concurrent forceClose must never panic.
	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()
	sess := NewMuxSession(c1, nil, MuxOptions{IsClient: false})
	defer sess.Close()
	st := newStream(sess, 42)
	st.markRemoteEOF()
	if !st.pushData([]byte("late-data-after-eof")) {
		t.Fatal("pushData after EOF should be silently ignored, not fail")
	}
	st.forceClose()
	if !st.pushData([]byte("late-data-after-close")) {
		t.Fatal("pushData after close should be silently ignored")
	}
}
