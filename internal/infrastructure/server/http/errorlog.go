package http

import (
	"io"
	"log"
	"strings"
)

// benignTLSProbeSubstrings match expected internet scanner / port-probe TLS handshake rejections
// emitted by net/http.Server that do not indicate server-side faults.
var benignTLSProbeSubstrings = []string{
	"unsupported versions",
	"unsupported application protocols",
	"no cipher suite supported",
	"first record does not look like a tls handshake",
	"client sent an http request to an https server",
	"connection reset by peer",
	"broken pipe",
	": eof",
	"i/o timeout",
	"oversized record received",
	"unknown certificate",
	"bad certificate",
	"certificate unknown",
}

type filteredHTTPErrorWriter struct {
	dst io.Writer
}

func (w filteredHTTPErrorWriter) Write(p []byte) (int, error) {
	if isBenignTLSProbeLog(string(p)) {
		return len(p), nil
	}
	return w.dst.Write(p)
}

func isBenignTLSProbeLog(line string) bool {
	lower := strings.ToLower(line)
	if !strings.Contains(lower, "http: tls handshake error from ") {
		return false
	}
	for _, sub := range benignTLSProbeSubstrings {
		if strings.Contains(lower, sub) {
			return true
		}
	}
	return false
}

func newFilteredHTTPErrorLog(dst io.Writer) *log.Logger {
	if dst == nil {
		dst = io.Discard
	}
	return log.New(filteredHTTPErrorWriter{dst: dst}, "", log.LstdFlags)
}
