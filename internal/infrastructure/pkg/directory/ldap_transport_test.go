package directory

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	ber "github.com/go-asn1-ber/asn1-ber"
)

func TestLDAPTransportValidation(t *testing.T) {
	for _, tc := range []struct {
		url             string
		startTLS, valid bool
	}{
		{"ldap://localhost", false, true}, {"ldap://localhost:389", true, true}, {"ldaps://localhost", false, true},
		{"ldaps://localhost", true, false}, {"http://localhost", false, false}, {"ldap://user:pass@localhost", false, false}, {"ldap://localhost/path", false, false},
	} {
		source := LDAP{ID: "test", URL: tc.url, StartTLS: tc.startTLS, BindDN: "cn=reader,dc=test", BaseDN: "dc=test"}
		if err := source.Validate(); (err == nil) != tc.valid {
			t.Errorf("%s StartTLS=%v: %v", tc.url, tc.startTLS, err)
		}
	}
	source := LDAP{ID: "test", URL: "ldap://localhost", BindDN: "cn=reader,dc=test", BaseDN: "Members,dc=test"}
	if source.Validate() == nil {
		t.Fatal("accepted malformed DN")
	}
}

// A protocol peer records the first operation: StartTLS must precede any credentials.
func TestLDAPBindAndStartTLSFailure(t *testing.T) {
	for _, upgrade := range []bool{false, true} {
		t.Run(map[bool]string{false: "plain bind", true: "failed upgrade never binds"}[upgrade], func(t *testing.T) {
			listener, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer listener.Close()
			result := make(chan error, 1)
			operations := make(chan ber.Tag, 1)
			go func() {
				conn, err := listener.Accept()
				if err != nil {
					result <- err
					return
				}
				defer conn.Close()
				conn.SetDeadline(time.Now().Add(3 * time.Second))
				request, err := ber.ReadPacket(conn)
				if err != nil {
					result <- err
					return
				}
				operations <- request.Children[1].Tag
				response := ber.Encode(ber.ClassUniversal, ber.TypeConstructed, ber.TagSequence, nil, "")
				response.AppendChild(ber.NewInteger(ber.ClassUniversal, ber.TypePrimitive, ber.TagInteger, request.Children[0].Value, ""))
				tag, code := ber.Tag(1), int64(0)
				if upgrade {
					tag, code = 24, 52
				}
				body := ber.Encode(ber.ClassApplication, ber.TypeConstructed, tag, nil, "")
				body.AppendChild(ber.NewInteger(ber.ClassUniversal, ber.TypePrimitive, ber.TagEnumerated, code, ""))
				body.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, "", ""))
				body.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, "", ""))
				response.AppendChild(body)
				_, err = conn.Write(response.Bytes())
				if err != nil {
					result <- err
					return
				}
				if upgrade {
					_, err = ber.ReadPacket(conn)
					if err == nil {
						result <- &net.AddrError{Err: "unexpected operation after failed upgrade", Addr: ""}
						return
					}
				}
				result <- nil
			}()
			source := LDAP{ID: "test", URL: "ldap://" + listener.Addr().String(), StartTLS: upgrade, BindDN: "cn=reader,dc=test", BaseDN: "dc=test", Password: "test-only-password"}
			conn, closeConn, err := source.connect(context.Background())
			if upgrade {
				if err == nil {
					closeConn()
					t.Fatal("upgrade unexpectedly succeeded")
				}
			} else {
				if err != nil {
					t.Fatal(err)
				}
				if conn == nil {
					t.Fatal("nil connection")
				}
				closeConn()
			}
			if err := <-result; err != nil {
				t.Fatal(err)
			}
			want := ber.Tag(0)
			if upgrade {
				want = 23
			}
			if got := <-operations; got != want {
				t.Fatalf("operation %d, want %d", got, want)
			}
		})
	}
}

func TestLDAPSStillRejectsUntrustedCertificate(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { t.Error("TLS verification bypassed") }))
	defer server.Close()
	source := LDAP{ID: "test", URL: strings.Replace(server.URL, "https://", "ldaps://", 1), BindDN: "cn=reader,dc=test", BaseDN: "dc=test", Password: "test-only-password"}
	_, closeConn, err := source.connect(context.Background())
	if err == nil {
		closeConn()
		t.Fatal("untrusted certificate accepted")
	}
	if !strings.Contains(err.Error(), "certificate") {
		t.Fatal(err)
	}
}
