// Package directory synchronizes external identity sources into the VPN account store.
package directory

import (
	"context"
	"encoding/base64"
	"fmt"
	"regexp"
	"strings"

	domain "github.com/goairix/openvpn/internal/infrastructure/persistence/statedoc"
)

var sourceName = regexp.MustCompile(`^[a-zA-Z0-9_-]{1,48}$`)

// ManagementStore commits a directory snapshot through the application.
type ManagementStore interface {
	Update(context.Context, string, string, func(*domain.State) error) error
}

// Source returns a complete, validated directory snapshot or an error.
type Source interface {
	Fetch(context.Context) (Snapshot, error)
}

// User is a directory record identified by its stable external ID.
type User struct {
	ID          string
	Username    string
	DisplayName string
	Disabled    bool
	Departments []string
	Groups      []string
}

// Snapshot represents one successful directory read.
type Snapshot struct {
	Source          string
	Users           []User
	Departments     map[string]string
	DepartmentNames map[string]string
	Groups          map[string]string
}

// Sync fetches and applies one directory snapshot, preserving local users.
func Sync(ctx context.Context, db ManagementStore, source Source, actor string) error {
	snapshot, err := source.Fetch(ctx)
	if err != nil {
		return err
	}
	return ApplySnapshot(ctx, db, snapshot, actor)
}

// ApplySnapshot replaces the visible memberships of one source from an already-fetched snapshot,
// allowing callers to perform network Fetch outside database/application mutation locks.
func ApplySnapshot(ctx context.Context, db ManagementStore, snapshot Snapshot, actor string) error {
	if !sourceName.MatchString(snapshot.Source) {
		return fmt.Errorf("invalid directory source")
	}
	key := func(id string) string {
		return "directory:" + snapshot.Source + ":" + base64.RawURLEncoding.EncodeToString([]byte(id))
	}
	return db.Update(ctx, actor, "directory.sync "+snapshot.Source, func(state *domain.State) error {
		if state.DepartmentParents == nil {
			state.DepartmentParents = make(map[string]string)
		}
		if state.DepartmentNames == nil {
			state.DepartmentNames = make(map[string]string)
		}
		if state.Groups == nil {
			state.Groups = make(map[string]string)
		}
		if state.Memberships == nil {
			state.Memberships = make(map[string]domain.Membership)
		}
		// A missing previously known organization can indicate a narrowed read scope.
		// Preserve the last complete snapshot until that condition can be resolved.
		prefix := "directory:" + snapshot.Source + ":"
		visible := func(internalID string) (string, bool) {
			value, belongs := strings.CutPrefix(internalID, prefix)
			if !belongs {
				return "", false
			}
			external, err := base64.RawURLEncoding.DecodeString(value)
			return string(external), err == nil
		}
		for id := range state.DepartmentParents {
			if external, belongs := visible(id); belongs && !hasDepartment(snapshot, external) {
				return fmt.Errorf("directory department %q is missing; verify the source visibility", id)
			}
		}
		for id := range state.Groups {
			if external, belongs := visible(id); belongs {
				if _, ok := snapshot.Groups[external]; !ok {
					return fmt.Errorf("directory group %q is missing; verify the source visibility", id)
				}
			}
		}
		for department, parent := range snapshot.Departments {
			if department == "" || (parent != "" && !hasDepartment(snapshot, parent)) {
				return fmt.Errorf("incomplete department hierarchy")
			}
			parentID := ""
			if parent != "" {
				parentID = key(parent)
			}
			state.DepartmentParents[key(department)] = parentID
			state.DepartmentNames[key(department)] = snapshot.DepartmentNames[department]
		}
		for id, name := range snapshot.Groups {
			if id == "" {
				return fmt.Errorf("empty directory group ID")
			}
			state.Groups[key(id)] = name
		}
		existing := make(map[string]int)
		for i := range state.Users {
			user := &state.Users[i]
			if user.Source == snapshot.Source {
				user.NeedsReview = true
				existing[user.ID] = i
			}
		}
		seen := make(map[string]bool)
		for _, entry := range snapshot.Users {
			if strings.TrimSpace(entry.ID) == "" || strings.TrimSpace(entry.Username) == "" || seen[entry.ID] {
				return fmt.Errorf("incomplete or duplicate directory user")
			}
			seen[entry.ID] = true
			id := key(entry.ID)
			user := domain.User{ID: id, Source: snapshot.Source, ExternalID: entry.ID, Enabled: !entry.Disabled}
			if index, ok := existing[id]; ok {
				if state.Users[index].Deleted {
					continue
				}
				user = state.Users[index]
			}
			user.Username, user.DisplayName, user.NeedsReview = entry.Username, entry.DisplayName, false
			user.SourceDisabled = entry.Disabled
			if entry.Disabled {
				user.Enabled = false
				for i := range state.Devices {
					if state.Devices[i].UserID == id {
						state.Devices[i].Enabled, state.Devices[i].Pending = false, false
					}
				}
			}
			if index, ok := existing[id]; ok {
				state.Users[index] = user
			} else {
				state.Users = append(state.Users, user)
			}
			membership := domain.Membership{}
			for _, department := range entry.Departments {
				if !hasDepartment(snapshot, department) {
					return fmt.Errorf("directory user references an unknown department")
				}
				membership.Departments = append(membership.Departments, key(department))
			}
			for _, group := range entry.Groups {
				if _, ok := snapshot.Groups[group]; !ok {
					return fmt.Errorf("directory user references an unknown group")
				}
				membership.Groups = append(membership.Groups, key(group))
			}
			state.Memberships[id] = membership
		}
		return nil
	})
}

func hasDepartment(snapshot Snapshot, id string) bool {
	_, ok := snapshot.Departments[id]
	return ok
}
