package policy

import (
	"net/netip"
	"reflect"
	"testing"
	"time"

	domain "github.com/goairix/openvpn/internal/infrastructure/persistence/statedoc"
)

func TestNormalizeResource(t *testing.T) {
	for _, tc := range []struct{ value, want string }{
		{"10.30.0.5", "10.30.0.5/32"},
		{"10.30.0.5/24", "10.30.0.0/24"},
		{"2001:db8::1", "2001:db8::1/128"},
		{"2001:db8::5/64", "2001:db8::/64"},
		{"::/0", ""},
		{"::1", ""},
		{"10.30.0.5/33", ""},
		{"example.org", ""},
	} {
		t.Run(tc.value, func(t *testing.T) {
			prefix, err := NormalizeResource(tc.value)
			if tc.want == "" {
				if err == nil {
					t.Fatalf("accepted %q", tc.value)
				}
			} else if err != nil || prefix.String() != tc.want {
				t.Fatalf("got %s, %v, want %s", prefix, err, tc.want)
			}
		})
	}
}

func TestInheritedGrants(t *testing.T) {
	state := State{
		Users:             []User{{ID: "user", Enabled: true, Departments: []string{"ldap:child", "ldap:other"}, Groups: []string{"ldap:group"}}},
		Devices:           []Device{{UserID: "user", TunnelIP: netip.MustParseAddr("10.8.0.2"), Enabled: true}},
		DepartmentParents: map[string]string{"ldap:child": "ldap:middle", "ldap:middle": "ldap:parent", "ldap:parent": "", "ldap:other": "", "other:parent": ""},
		Resources: map[string]domain.ResourceAddresses{
			"network": {netip.MustParsePrefix("10.30.0.0/24")},
			"host":    {netip.MustParsePrefix("10.30.0.5/32")},
			"group":   {netip.MustParsePrefix("10.40.0.0/24")},
			"foreign": {netip.MustParsePrefix("10.50.0.0/24")},
		},
		Grants: []Grant{
			{Kind: DepartmentSubject, SubjectID: "ldap:parent", ResourceID: "network"},
			{Kind: UserSubject, SubjectID: "user", ResourceID: "host"},
			{Kind: GroupSubject, SubjectID: "ldap:group", ResourceID: "group"},
			{Kind: DepartmentSubject, SubjectID: "other:parent", ResourceID: "foreign"},
		},
	}
	for _, want := range [][]string{{"10.30.0.0/24", "10.40.0.0/24"}, {"10.30.0.5/32", "10.40.0.0/24"}, {}} {
		snapshot, err := BuildSnapshot(1, state)
		if err != nil {
			t.Fatal(err)
		}
		got := []string{}
		for _, device := range snapshot.Devices {
			for _, prefix := range device.Destinations {
				got = append(got, prefix.String())
			}
		}
		if !reflect.DeepEqual(got, want) {
			t.Fatalf("got %v, want %v", got, want)
		}
		if len(state.Users[0].Departments) > 1 {
			state.Users[0].Departments = []string{"ldap:other"}
		} else {
			state.Users[0].Enabled = false
		}
	}
}

func TestInvalidDepartmentTree(t *testing.T) {
	for _, parents := range []map[string]string{{"a": "b", "b": "a"}, {"a": "b"}} {
		if _, err := BuildSnapshot(1, State{DepartmentParents: parents}); err == nil {
			t.Fatalf("accepted invalid department hierarchy: %v", parents)
		}
	}
}

func TestUserResourcesKeepIdentity(t *testing.T) {
	state := domain.State{
		Resources:         map[string]domain.ResourceAddresses{"range": {netip.MustParsePrefix("10.0.0.0/24")}, "host": {netip.MustParsePrefix("10.0.0.1/32")}},
		ResourceNames:     map[string]string{"range": "Office", "host": "Office"},
		DepartmentParents: map[string]string{"parent": "", "child": "parent"},
		Memberships:       map[string]domain.Membership{"u": {Departments: []string{"child"}}},
		Grants: []domain.Grant{
			{Kind: domain.UserSubject, SubjectID: "u", ResourceID: "host"},
			{Kind: domain.DepartmentSubject, SubjectID: "parent", ResourceID: "host"},
			{Kind: domain.DepartmentSubject, SubjectID: "parent", ResourceID: "range"},
		},
	}
	resources, err := UserResources(state, domain.User{ID: "u", Enabled: true})
	if err != nil || len(resources) != 2 || resources[0].ID != "host" || resources[1].ID != "range" || resources[0].Name != "Office" {
		t.Fatalf("%+v %v", resources, err)
	}
	state.Grants = state.Grants[:1]
	resources, err = UserResources(state, domain.User{ID: "u", Enabled: true})
	if err != nil || len(resources) != 1 || resources[0].ID != "host" {
		t.Fatalf("revocation lost direct access or retained inherited access: %+v %v", resources, err)
	}
}

func TestMultiAddressResource(t *testing.T) {
	addresses, err := NormalizeResources([]string{"10.1.0.8/24", "10.2.0.1", "10.2.0.1/32"})
	if err != nil || len(addresses) != 2 {
		t.Fatalf("%v %v", addresses, err)
	}
	state := domain.State{Users: []domain.User{{ID: "u", Enabled: true}}, Resources: map[string]domain.ResourceAddresses{"r": addresses},
		Grants: []Grant{{Kind: UserSubject, SubjectID: "u", ResourceID: "r"}}}
	destinations, err := UserDestinations(state, state.Users[0])
	if err != nil || len(destinations) != 2 {
		t.Fatalf("%v %v", destinations, err)
	}
	snapshot, err := BuildSnapshot(1, State{Users: []User{{ID: "u", Enabled: true}}, Resources: state.Resources, Grants: state.Grants,
		Devices: []Device{{UserID: "u", Enabled: true, TunnelIP: netip.MustParseAddr("10.8.0.2")}}})
	if err != nil || len(snapshot.Devices) != 1 || len(snapshot.Devices[0].Destinations) != 2 {
		t.Fatalf("%+v %v", snapshot, err)
	}
	for _, invalid := range [][]string{nil, {"10.1.0.1", "bad"}, {"::1"}} {
		if _, err := NormalizeResources(invalid); err == nil {
			t.Fatalf("accepted %v", invalid)
		}
	}
}

func TestBuildSnapshotIgnoresExpiredGrants(t *testing.T) {
	now := time.Date(2026, 12, 23, 12, 0, 0, 0, time.UTC)
	activeAt := now.Add(time.Hour)
	expiredAt := now.Add(-time.Second)
	exactNow := now

	state := State{
		Now:     now,
		Users:   []User{{ID: "u", Enabled: true}},
		Devices: []Device{{UserID: "u", Enabled: true, TunnelIP: netip.MustParseAddr("10.8.0.2")}},
		Resources: map[string]domain.ResourceAddresses{
			"perm":    {netip.MustParsePrefix("10.10.0.1/32")},
			"active":  {netip.MustParsePrefix("10.10.0.2/32")},
			"expired": {netip.MustParsePrefix("10.10.0.3/32")},
			"exact":   {netip.MustParsePrefix("10.10.0.4/32")},
		},
		Grants: []Grant{
			{Kind: UserSubject, SubjectID: "u", ResourceID: "perm"},
			{Kind: UserSubject, SubjectID: "u", ResourceID: "active", ExpiresAt: &activeAt},
			{Kind: UserSubject, SubjectID: "u", ResourceID: "expired", ExpiresAt: &expiredAt},
			{Kind: UserSubject, SubjectID: "u", ResourceID: "exact", ExpiresAt: &exactNow},
		},
	}
	snapshot, err := BuildSnapshot(1, state)
	if err != nil {
		t.Fatal(err)
	}
	if len(snapshot.Devices) != 1 {
		t.Fatalf("unexpected devices: %+v", snapshot.Devices)
	}
	got := make([]string, 0, len(snapshot.Devices[0].Destinations))
	for _, p := range snapshot.Devices[0].Destinations {
		got = append(got, p.String())
	}
	want := []string{"10.10.0.1/32", "10.10.0.2/32"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("snapshot destinations got %v, want %v", got, want)
	}

	dState := domain.State{
		Users:     []domain.User{{ID: "u", Enabled: true}},
		Resources: state.Resources,
		Grants:    state.Grants,
	}
	res, err := UserResourcesAt(dState, dState.Users[0], now)
	if err != nil {
		t.Fatal(err)
	}
	if len(res) != 2 || res[0].ID != "active" || res[1].ID != "perm" {
		t.Fatalf("UserResourcesAt got %+v", res)
	}
}
