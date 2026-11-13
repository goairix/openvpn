package runtimevpn

import (
	"testing"
	"time"
)

func TestParseSessions(t *testing.T) {
	header := "HEADER\tCLIENT_LIST\tCommon Name\tReal Address\tVirtual Address\tConnected Since (time_t)\tBytes Received\tBytes Sent\tExtra\n"
	out, err := parseSessions(header + "CLIENT_LIST\tdev-a\t192.0.2.3:1194\t10.8.0.2\t1700000000\t10\t20\tvalue\n")
	if err != nil || len(out) != 1 || out[0].CommonName != "dev-a" || out[0].BytesSent != 20 || !out[0].ConnectedAt.Equal(time.Unix(1700000000, 0)) {
		t.Fatalf("%+v %v", out, err)
	}
	if out, err := parseSessions(header); err != nil || len(out) != 0 {
		t.Fatalf("empty session list: %v %v", out, err)
	}
	for _, bad := range []string{"", header + "CLIENT_LIST\tdev-a\n"} {
		if _, err := parseSessions(bad); err == nil {
			t.Fatalf("accepted malformed status %q", bad)
		}
	}
}
