package runtimevpn

import (
	"bufio"
	"context"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"
)

// Session describes a live OpenVPN connection. Traffic counters are in bytes.
type Session struct {
	ClientID      string // OpenVPN client-instance ID, unique within one daemon lifetime; empty if unsupported.
	CommonName    string
	RemoteAddress string
	TunnelIP      string
	ConnectedAt   time.Time
	BytesReceived uint64
	BytesSent     uint64
}

// SessionTarget guards a disconnect against a stale row or a reused client ID after restart.
type SessionTarget struct {
	ClientID      string
	CommonName    string
	RemoteAddress string
	ConnectedAt   time.Time
}

func (s SessionTarget) Validate() error {
	id, err := strconv.ParseUint(s.ClientID, 10, 64)
	if err != nil || strconv.FormatUint(id, 10) != s.ClientID || s.CommonName == "" || len(s.CommonName) > 256 || s.RemoteAddress == "" || len(s.RemoteAddress) > 256 || s.ConnectedAt.IsZero() {
		return fmt.Errorf("invalid session identity")
	}
	return nil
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
				if i == 0 || i >= len(fields) {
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
			result = append(result, Session{ClientID: value("Client ID"), CommonName: name, RemoteAddress: value("Real Address"), TunnelIP: value("Virtual Address"), ConnectedAt: time.Unix(start, 0).UTC(), BytesReceived: received, BytesSent: sent})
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

// Disconnect ends only the selected connection; its certificate and grants remain valid.
func (c Client) Disconnect(ctx context.Context, target SessionTarget) error {
	_, err := c.call(ctx, "/sessions/disconnect", target)
	return err
}

func (r *Runtime) disconnect(ctx context.Context, target SessionTarget) error {
	if err := target.Validate(); err != nil {
		return err
	}
	conn, err := r.managementConn(ctx)
	if err != nil {
		return err
	}
	defer conn.Close()
	// Use one connection for lookup and kill: a daemon restart must not redirect the kill to a new process.
	reader := bufio.NewScanner(conn)
	output, err := managementCommand(conn, reader, "status 3")
	if err != nil {
		return err
	}
	live, err := parseSessions(output)
	if err != nil {
		return err
	}
	for _, session := range live {
		if session.ClientID == target.ClientID && session.CommonName == target.CommonName && session.RemoteAddress == target.RemoteAddress && session.ConnectedAt.Equal(target.ConnectedAt) {
			_, err := managementCommand(conn, reader, "client-kill "+target.ClientID)
			return err
		}
	}
	return fmt.Errorf("会话已结束或已变化，请刷新列表")
}
