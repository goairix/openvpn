package directory

import (
	"context"
	"os"
	"testing"
	"time"
)

func TestLDAPLive(t *testing.T) {
	endpoint := os.Getenv("OPENVPN_TEST_LDAP_URL")
	if endpoint == "" {
		t.Skip("requires an isolated LDAP test directory")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	source := LDAP{
		ID: "test", URL: endpoint, BindDN: "cn=admin,dc=example,dc=test",
		Password: os.Getenv("OPENVPN_TEST_LDAP_PASSWORD"), BaseDN: "dc=example,dc=test",
	}
	snapshot, err := source.Fetch(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(snapshot.Users) != 1 || snapshot.Users[0].Username != "alice" || len(snapshot.Users[0].Departments) != 1 || len(snapshot.Users[0].Groups) != 1 {
		t.Fatalf("unexpected LDAP snapshot: %+v", snapshot)
	}
	child := snapshot.Users[0].Departments[0]
	if snapshot.DepartmentNames[child] != "Platform" || snapshot.DepartmentNames[snapshot.Departments[child]] != "Research" {
		t.Fatalf("unexpected department hierarchy: %+v", snapshot)
	}
	if id := os.Getenv("OPENVPN_TEST_LDAP_CUSTOM_USER_ID"); id != "" {
		source.Fields.UserID = "employeeNumber"
		source.Fields.UserName = "displayName"
		custom, err := source.Fetch(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if len(custom.Users) != 1 || custom.Users[0].ID != id || custom.Users[0].DisplayName != "Alice Custom" {
			t.Fatalf("unexpected custom LDAP snapshot: %+v", custom)
		}
	}
	if password := os.Getenv("OPENVPN_TEST_LDAP_USER_PASSWORD"); password != "" {
		id := snapshot.Users[0].ID
		if customID := os.Getenv("OPENVPN_TEST_LDAP_CUSTOM_USER_ID"); customID != "" {
			id = customID
		}
		if err := source.Authenticate(ctx, "alice", id, password); err != nil {
			t.Fatal(err)
		}
		if err := source.Authenticate(ctx, "alice", "wrong-id", password); err == nil {
			t.Fatal("LDAP login accepted a different stable identity")
		}
		if err := source.Authenticate(ctx, "alice", id, ""); err == nil {
			t.Fatal("LDAP login accepted an empty password")
		}
	}
}
