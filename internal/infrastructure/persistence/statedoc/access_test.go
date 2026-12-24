package statedoc

import "testing"

func TestModulePermissionRequiresActiveAdministrator(t *testing.T) {
	for _, test := range []struct {
		user    User
		allowed bool
	}{
		{User{Enabled: true, Modules: []Module{ModuleAccounts}}, false},
		{User{Admin: true, Enabled: true}, false},
		{User{Admin: true, Enabled: true, Modules: []Module{ModuleAccounts}}, true},
		{User{Admin: true, SuperAdmin: true, Enabled: true}, true},
		{User{Admin: true, SuperAdmin: true}, false},
		{User{Admin: true, SuperAdmin: true, Enabled: true, Deleted: true}, false},
		{User{Admin: true, SuperAdmin: true, Enabled: true, SourceDisabled: true}, false},
	} {
		if got := test.user.Can(ModuleAccounts); got != test.allowed {
			t.Fatalf("%+v: %t", test.user, got)
		}
	}
	if (User{Admin: true, SuperAdmin: true, Enabled: true}).Can(Module("unknown")) {
		t.Fatal("unknown module permitted")
	}
}
