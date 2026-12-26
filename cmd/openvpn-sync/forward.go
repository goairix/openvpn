package main

import (
	"context"
	"crypto/tls"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"

	"github.com/goairix/openvpn/internal/infrastructure/runtime/revtunnel"
	"github.com/goairix/openvpn/internal/infrastructure/runtime/wstunnel"
)

func runForwardCmd(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("forward", flag.ContinueOnError)
	fs.SetOutput(stderr)
	common := bindCommonFlags(fs)
	listenAddr := fs.String("listen", "127.0.0.1:18080", "Local TCP listen address (loopback recommended)")
	serviceID := fs.String("service", "", "Tunnel service ID (or pass as positional argument)")

	// Support both `forward -server ... -listen ... <service-id>` and `forward <service-id> -listen ... -server ...`.
	var leadingID string
	parseArgs := args
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		leadingID = strings.TrimSpace(args[0])
		parseArgs = args[1:]
	}
	if err := fs.Parse(parseArgs); err != nil {
		return 2
	}
	id := strings.TrimSpace(*serviceID)
	if id == "" {
		id = leadingID
	}
	if id == "" && fs.NArg() > 0 {
		id = strings.TrimSpace(fs.Arg(0))
	}
	if id == "" {
		fmt.Fprintln(stderr, "forward error: tunnel service ID is required (usage: openvpn-sync forward -server https://... -listen 127.0.0.1:15432 <service-id>)")
		return 2
	}
	base := strings.TrimRight(strings.TrimSpace(common.server), "/")
	if base == "" {
		fmt.Fprintln(stderr, "forward error: -server (or OPENVPN_SYNC_SERVER) is required")
		return 2
	}
	token := strings.TrimSpace(os.Getenv("OPENVPN_SYNC_TOKEN"))
	if common.tokenFile != "" {
		raw, err := os.ReadFile(common.tokenFile)
		if err != nil {
			fmt.Fprintf(stderr, "forward error: read -token-file: %v\n", err)
			return 1
		}
		token = strings.TrimSpace(string(raw))
	}
	if token == "" {
		fmt.Fprintln(stderr, "forward error: personal sync token required via -token-file or OPENVPN_SYNC_TOKEN")
		return 2
	}

	wsURL := httpToWSURL(base) + "/api/me/tunnels/" + url.PathEscape(id) + "/forward"
	ln, err := net.Listen("tcp", strings.TrimSpace(*listenAddr))
	if err != nil {
		fmt.Fprintf(stderr, "forward error: listen %s: %v\n", *listenAddr, err)
		return 1
	}
	defer ln.Close()
	go func() {
		<-ctx.Done()
		_ = ln.Close()
	}()

	fmt.Fprintf(stdout, "forwarding %s -> %s (zero-trust HTTPS 443 tunnel)\n", ln.Addr().String(), id)
	var wg sync.WaitGroup
	for {
		localConn, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil {
				break
			}
			fmt.Fprintf(stderr, "forward accept error: %v\n", err)
			break
		}
		wg.Add(1)
		go func(c net.Conn) {
			defer wg.Done()
			defer c.Close()
			if err := forwardOneConn(ctx, c, wsURL, token, common.insecure); err != nil && ctx.Err() == nil {
				fmt.Fprintf(stderr, "forward stream error: %v\n", err)
			}
		}(localConn)
	}
	wg.Wait()
	return 0
}

func forwardOneConn(ctx context.Context, localConn net.Conn, wsURL, token string, insecure bool) error {
	headers := http.Header{}
	headers.Set("Authorization", "Bearer "+token)
	var tlsCfg *tls.Config
	if insecure {
		tlsCfg = &tls.Config{MinVersion: tls.VersionTLS12, InsecureSkipVerify: true}
	}
	wsConn, br, err := revtunnel.DialWebSocket(ctx, wsURL, headers, tlsCfg)
	if err != nil {
		return err
	}
	defer wsConn.Close()

	stop := context.AfterFunc(ctx, func() {
		_ = localConn.Close()
		_ = wsConn.Close()
	})
	defer stop()

	var writeMu sync.Mutex
	var wg sync.WaitGroup
	wg.Add(2)

	// Local TCP -> WebSocket binary frames (masked client->server).
	go func() {
		defer wg.Done()
		buf := make([]byte, revtunnel.MaxChunkBytes)
		for {
			n, rerr := localConn.Read(buf)
			if n > 0 {
				writeMu.Lock()
				werr := wstunnel.WriteFrame(wsConn, 0x2, buf[:n], true)
				writeMu.Unlock()
				if werr != nil {
					_ = wsConn.Close()
					_ = localConn.Close()
					return
				}
			}
			if rerr != nil {
				writeMu.Lock()
				_ = wstunnel.WriteFrame(wsConn, 0x8, nil, true)
				writeMu.Unlock()
				return
			}
		}
	}()

	// WebSocket binary frames (unmasked server->client) -> Local TCP.
	go func() {
		defer wg.Done()
		for {
			op, payload, rerr := wstunnel.ReadFrame(br, false)
			if rerr != nil {
				_ = localConn.Close()
				_ = wsConn.Close()
				return
			}
			switch op {
			case 0x8:
				if cw, ok := localConn.(interface{ CloseWrite() error }); ok {
					_ = cw.CloseWrite()
				} else {
					_ = localConn.Close()
				}
				return
			case 0x9:
				writeMu.Lock()
				_ = wstunnel.WriteFrame(wsConn, 0xA, payload, true)
				writeMu.Unlock()
			case 0x2:
				if len(payload) > 0 {
					if _, werr := localConn.Write(payload); werr != nil {
						_ = localConn.Close()
						_ = wsConn.Close()
						return
					}
				}
			}
		}
	}()

	wg.Wait()
	return nil
}
