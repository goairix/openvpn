package directory

import (
	"testing"

	"github.com/go-ldap/ldap/v3"
)

func TestLDAPCustomMapping(t *testing.T) {
	m, err := (LDAPFields{
		UserID: "employeeNumber", Username: "mail", UserName: "displayName",
		UserDepartment: "departmentNumber", DepartmentID: "ou", DepartmentName: "description",
		DepartmentParent: "businessCategory", GroupID: "cn", GroupName: "description",
		GroupMember: "memberUid", GroupMemberBy: "username", Disabled: "employeeType", DisabledValue: "inactive",
	}).withDefaults()
	if err != nil {
		t.Fatal(err)
	}
	entry := func(dn string, attrs map[string][]string) *ldap.Entry { return ldap.NewEntry(dn, attrs) }
	snapshot, err := m.assemble("custom",
		[]*ldap.Entry{
			entry("ou=ops,dc=test", map[string][]string{"ou": {"ops"}, "description": {"Operations"}}),
			entry("ou=team,dc=test", map[string][]string{"ou": {"team"}, "businessCategory": {"ops"}}),
		},
		[]*ldap.Entry{entry("cn=vpn,dc=test", map[string][]string{"cn": {"vpn"}, "memberUid": {"alice@example.test"}})},
		[]*ldap.Entry{entry("cn=alice,dc=test", map[string][]string{"employeeNumber": {"42"}, "mail": {"alice@example.test"}, "displayName": {"Alice"}, "departmentNumber": {"team"}, "employeeType": {"inactive"}})},
	)
	if err != nil {
		t.Fatal(err)
	}
	user := snapshot.Users[0]
	if user.ID != "42" || user.DisplayName != "Alice" || !user.Disabled || len(user.Departments) != 1 || user.Departments[0] != "team" ||
		len(user.Groups) != 1 || user.Groups[0] != "vpn" || snapshot.Departments["team"] != "ops" || snapshot.DepartmentNames["ops"] != "Operations" {
		t.Fatalf("unexpected snapshot: %+v", snapshot)
	}
}

func TestLDAPMappingRejectsInvalidSettings(t *testing.T) {
	for _, fields := range []LDAPFields{{UserID: "*"}, {Disabled: "employeeType"}, {GroupMemberBy: "unknown"}, {GroupMember: "memberUid", GroupMemberBy: "username", DisabledValue: "inactive"}} {
		if _, err := fields.withDefaults(); err == nil {
			t.Fatalf("accepted %+v", fields)
		}
	}
}
