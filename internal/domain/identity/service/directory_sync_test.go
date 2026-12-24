package service

import (
	"testing"

	"github.com/goairix/openvpn/internal/domain/identity/model"
)

func TestDirectorySyncPlannerProtectsLocalAndDeletedUsers(t *testing.T) {
	planner := NewDirectorySyncPlanner()

	existing := model.DirectoryState{
		Users: []model.User{
			{ID: "local:admin", Username: "admin", DisplayName: "Admin", Admin: true, SuperAdmin: true, Enabled: true},
			{ID: "directory:ldap:ZGVs", Username: "deleted-u", Source: "ldap", ExternalID: "del", Deleted: true, Enabled: false},
			{ID: "directory:ldap:bWlzc2luZw", Username: "gone", Source: "ldap", ExternalID: "missing", Enabled: true},
		},
		DepartmentParents: map[string]string{},
		DepartmentNames:   map[string]string{},
		Groups:            map[string]string{},
		Memberships:       map[string]model.Membership{},
	}

	snap := model.DirectorySnapshot{
		Source:          "ldap",
		Departments:     map[string]string{"eng": ""},
		DepartmentNames: map[string]string{"eng": "Engineering"},
		Groups:          map[string]string{"ops": "Ops"},
		Users: []model.DirectoryUser{
			{ID: "del", Username: "deleted-u", DisplayName: "Deleted", Disabled: false, Departments: []string{"eng"}},
			{ID: "u1", Username: "alice", DisplayName: "Alice", Disabled: false, Departments: []string{"eng"}, Groups: []string{"ops"}},
			{ID: "u2", Username: "bob", DisplayName: "Bob", Disabled: true, Departments: []string{"eng"}},
		},
	}

	plan, err := planner.PlanSync(existing, snap)
	if err != nil {
		t.Fatalf("plan sync: %v", err)
	}

	// Local admin preserved untouched.
	var foundAdmin, foundDeleted, foundGone, foundAlice, foundBob bool
	for _, u := range plan.Users {
		switch u.ID {
		case "local:admin":
			foundAdmin = u.SuperAdmin && u.Enabled && u.Source == ""
		case "directory:ldap:ZGVs":
			foundDeleted = u.Deleted && !u.Enabled
		case "directory:ldap:bWlzc2luZw":
			foundGone = u.NeedsReview
		default:
			if u.ExternalID == "u1" {
				foundAlice = u.Username == "alice" && u.Enabled && !u.NeedsReview
			}
			if u.ExternalID == "u2" {
				foundBob = u.Username == "bob" && !u.Enabled && u.SourceDisabled
			}
		}
	}
	if !foundAdmin || !foundDeleted || !foundGone || !foundAlice || !foundBob {
		t.Fatalf("unexpected planned users: %+v", plan.Users)
	}
	if len(plan.DisabledUserIDs) != 1 {
		t.Fatalf("expected 1 disabled user id (bob), got %v", plan.DisabledUserIDs)
	}
}
