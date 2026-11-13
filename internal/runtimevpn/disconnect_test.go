package runtimevpn

import (
	"bufio"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestDisconnectOnlySelectedLiveSession(t *testing.T) {
	const target = `{"ClientID":"4","CommonName":"dev-a","RemoteAddress":"192.0.2.3:1194","ConnectedAt":"2023-11-14T22:13:20Z"}`
	for _, tc := range []struct {
		name, body, reply string
		want              int
		kill              bool
	}{
		{"selected", target, "SUCCESS: client-kill command succeeded", 200, true},
		{"already gone", strings.Replace(target, `"4"`, `"3"`, 1), "", 409, false},
		{"reconnected", strings.Replace(target, "22:13:20", "22:13:21", 1), "", 409, false},
		{"other peer", strings.Replace(target, "192.0.2.3", "192.0.2.4", 1), "", 409, false},
		{"other certificate", strings.Replace(target, "dev-a", "dev-b", 1), "", 409, false},
		{"injection", strings.Replace(target, `"4"`, `"4\nkill dev-a"`, 1), "", 409, false},
		{"no identity", `{}`, "", 409, false},
		{"daemon rejection", target, "ERROR: client not found", 409, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			// A short path also fits macOS's Unix socket path limit.
			dir, err := os.MkdirTemp("", "vpn-mgmt-")
			if err != nil {
				t.Fatal(err)
			}
			defer os.RemoveAll(dir)
			listener, err := net.Listen("unix", filepath.Join(dir, "management.sock"))
			if err != nil {
				t.Fatal(err)
			}
			defer listener.Close()
			commands := make(chan string, 8)
			done := make(chan struct{})
			go func() {
				defer close(done)
				conn, err := listener.Accept()
				if err != nil {
					return
				}
				defer conn.Close()
				conn.SetDeadline(time.Now().Add(3 * time.Second))
				reader := bufio.NewScanner(conn)
				for reader.Scan() {
					command := reader.Text()
					commands <- command
					if command == "status 3" {
						fmt.Fprint(conn, "HEADER\tCLIENT_LIST\tCommon Name\tReal Address\tVirtual Address\tConnected Since (time_t)\tBytes Received\tBytes Sent\tClient ID\nCLIENT_LIST\tdev-a\t192.0.2.3:1194\t10.8.0.2\t1700000000\t10\t20\t4\nCLIENT_LIST\tdev-a\t192.0.2.5:1194\t10.8.0.3\t1700000000\t30\t40\t5\nEND\n")
					} else {
						fmt.Fprintln(conn, tc.reply)
					}
				}
			}()
			runtime := &Runtime{dir: dir}
			mux := http.NewServeMux()
			runtime.Register(mux)
			w := httptest.NewRecorder()
			mux.ServeHTTP(w, httptest.NewRequest("POST", "/sessions/disconnect", strings.NewReader(tc.body)))
			listener.Close()
			<-done
			close(commands)
			killed := false
			for command := range commands {
				if command == "client-kill 4" {
					killed = true
				} else if command != "status 3" {
					t.Errorf("unsafe or unrelated command %q", command)
				}
			}
			if w.Code != tc.want || killed != tc.kill {
				t.Fatalf("status %d (want %d), kill=%t: %s", w.Code, tc.want, killed, w.Body)
			}
		})
	}
}
