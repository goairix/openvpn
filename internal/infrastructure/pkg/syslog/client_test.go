package syslog_test

import (
	"bufio"
	"context"
	"crypto/tls"
	"io"
	"net"
	"strconv"
	"strings"
	"testing"
	"time"

	obsmodel "github.com/goairix/openvpn/internal/domain/observability/model"
	"github.com/goairix/openvpn/internal/infrastructure/pkg/mtls"
	"github.com/goairix/openvpn/internal/infrastructure/pkg/syslog"
)

func TestFormatRFC5424EscapesInjection(t *testing.T) {
	cfg := obsmodel.SyslogConfig{Facility: 16, AppName: "openvpn-admin"}
	line := syslog.FormatRFC5424(cfg, "gw-01", "1234", obsmodel.SyslogEvent{
		Category: obsmodel.SyslogCategoryAudit,
		Severity: obsmodel.SyslogSeverityNotice,
		MsgID:    "audit",
		Message:  "grant created\n<13>1 forged",
		Fields: map[string]string{
			"actor": `alice"admin]evil\path`,
		},
		At: time.Date(2026, 12, 25, 10, 0, 0, 0, time.UTC),
	})
	if !strings.HasPrefix(line, "<133>1 2026-12-25T10:00:00Z gw-01 openvpn-admin 1234 audit ") {
		t.Fatalf("unexpected RFC 5424 header: %s", line)
	}
	if strings.ContainsAny(line, "\r\n") {
		t.Fatalf("CRLF injection leaked into syslog line: %q", line)
	}
	if !strings.Contains(line, `[goairix@59876 actor="alice\"admin\]evil\\path"]`) {
		t.Fatalf("SD-VALUE escaping failed: %s", line)
	}
}

func TestDispatcherOverTLSAndTCPAndUDP(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	// 1. Real TLS 1.2+ RFC 5425 octet-counting delivery with custom CA.
	caCert, caKey, _, _, err := mtls.GenerateManagementPKI()
	if err != nil {
		t.Fatal(err)
	}
	srvCertPEM, srvKeyPEM, _, _, err := mtls.IssueGatewayServerCert(caCert, caKey, "syslog.local", []string{"127.0.0.1"})
	if err != nil {
		t.Fatal(err)
	}
	srvCert, err := tls.X509KeyPair(srvCertPEM, srvKeyPEM)
	if err != nil {
		t.Fatal(err)
	}
	tlsLn, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
		Certificates: []tls.Certificate{srvCert},
		MinVersion:   tls.VersionTLS12,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer tlsLn.Close()

	received := make(chan string, 4)
	go func() {
		conn, err := tlsLn.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		r := bufio.NewReader(conn)
		lenStr, err := r.ReadString(' ')
		if err != nil {
			return
		}
		n, err := strconv.Atoi(strings.TrimSpace(lenStr))
		if err != nil {
			return
		}
		buf := make([]byte, n)
		if _, err := io.ReadFull(r, buf); err != nil {
			return
		}
		received <- string(buf)
	}()

	host, portStr, _ := net.SplitHostPort(tlsLn.Addr().String())
	port, _ := strconv.Atoi(portStr)
	cfg := obsmodel.SyslogConfig{
		Enabled:    true,
		Protocol:   "tls",
		Host:       host,
		Port:       uint16(port),
		Facility:   16,
		AppName:    "openvpn-admin",
		CACertPEM:  string(caCert),
		Categories: []string{obsmodel.SyslogCategoryAudit},
	}
	d := syslog.NewDispatcher()
	if _, err := d.SendSync(ctx, cfg, obsmodel.SyslogEvent{
		Category: obsmodel.SyslogCategoryAudit,
		Severity: obsmodel.SyslogSeverityInfo,
		MsgID:    "test",
		Message:  "hello-siem-tls",
		Fields:   map[string]string{"cat": "audit"},
	}); err != nil {
		t.Fatalf("SendSync TLS failed: %v", err)
	}
	select {
	case msg := <-received:
		if !strings.Contains(msg, "hello-siem-tls") || !strings.Contains(msg, "[goairix@59876 cat=\"audit\"]") {
			t.Fatalf("unexpected TLS syslog payload: %s", msg)
		}
	case <-ctx.Done():
		t.Fatalf("timed out waiting for TLS syslog message")
	}

	// 2. Async TCP queue delivery.
	tcpLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer tcpLn.Close()
	tcpGot := make(chan string, 1)
	go func() {
		c, err := tcpLn.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		line, _ := bufio.NewReader(c).ReadString('\n')
		tcpGot <- line
	}()
	tcpHost, tcpPortStr, _ := net.SplitHostPort(tcpLn.Addr().String())
	tcpPort, _ := strconv.Atoi(tcpPortStr)
	d.Configure(obsmodel.SyslogConfig{
		Enabled:    true,
		Protocol:   "tcp",
		Host:       tcpHost,
		Port:       uint16(tcpPort),
		Facility:   16,
		AppName:    "openvpn-admin",
		Categories: []string{obsmodel.SyslogCategoryAnomaly},
	})
	loopCtx, loopCancel := context.WithCancel(ctx)
	d.Start(loopCtx)
	d.Enqueue(obsmodel.SyslogEvent{
		Category: obsmodel.SyslogCategoryAnomaly,
		Severity: obsmodel.SyslogSeverityWarning,
		MsgID:    "anomaly",
		Message:  "port scan detected",
	})
	select {
	case line := <-tcpGot:
		if !strings.Contains(line, "port scan detected") {
			t.Fatalf("unexpected TCP syslog line: %s", line)
		}
	case <-ctx.Done():
		t.Fatalf("timed out waiting for async TCP syslog message")
	}
	loopCancel()
	d.Wait()
	if st := d.Stats(); st.Sent != 1 || st.Errors != 0 {
		t.Fatalf("unexpected stats: %+v", st)
	}
}
