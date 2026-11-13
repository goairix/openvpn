package runtimevpn

import (
	"context"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"
)

// Session describes a live OpenVPN connection. Traffic counters are in bytes.
type Session struct {
	CommonName    string
	RemoteAddress string
	TunnelIP      string
	ConnectedAt   time.Time
	BytesReceived uint64
	BytesSent     uint64
}

func parseSessions(output string) ([]Session, error) {
	result := make([]Session, 0)
	var columns map[string]int
	for line := range strings.SplitSeq(output, "\n") {
		fields := strings.Split(strings.TrimSuffix(line, "\r"), "\t")
		switch {
		case len(fields) > 2 && fields[0] == "HEADER" && fields[1] == "CLIENT_LIST":
			columns = make(map[string]int)
			for i, name := range fields[2:] {
				columns[name] = i + 1
			}
			for _, name := range []string{"Common Name", "Real Address", "Virtual Address", "Connected Since (time_t)", "Bytes Received", "Bytes Sent"} {
				if columns[name] == 0 {
					return nil, fmt.Errorf("OpenVPN status missing column %q", name)
				}
			}
		case fields[0] == "CLIENT_LIST":
			if columns == nil {
				return nil, fmt.Errorf("OpenVPN status missing client header")
			}
			value := func(name string) string {
				i := columns[name]
				if i >= len(fields) {
					return ""
				}
				return fields[i]
			}
			name := value("Common Name")
			start, err := strconv.ParseInt(value("Connected Since (time_t)"), 10, 64)
			received, recvErr := strconv.ParseUint(value("Bytes Received"), 10, 64)
			sent, sendErr := strconv.ParseUint(value("Bytes Sent"), 10, 64)
			if name == "" || err != nil || recvErr != nil || sendErr != nil {
				return nil, fmt.Errorf("incomplete OpenVPN client status row")
			}
			result = append(result, Session{CommonName: name, RemoteAddress: value("Real Address"), TunnelIP: value("Virtual Address"), ConnectedAt: time.Unix(start, 0).UTC(), BytesReceived: received, BytesSent: sent})
		}
	}
	if columns == nil {
		return nil, fmt.Errorf("OpenVPN status did not include a client list")
	}
	return result, nil
}

// Sessions returns a live snapshot from the local gateway.
func (c Client) Sessions(ctx context.Context) ([]Session, error) {
	var data response
	err := c.Gateway.Do(ctx, http.MethodGet, "/sessions", nil, &data)
	return data.Sessions, err
}
