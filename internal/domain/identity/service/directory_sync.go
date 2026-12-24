package service

import (
	"encoding/base64"
	"fmt"
	"maps"
	"regexp"
	"slices"
	"strings"

	iderr "github.com/goairix/openvpn/internal/domain/identity/errors"
	"github.com/goairix/openvpn/internal/domain/identity/model"
)

var directorySourcePattern = regexp.MustCompile(`^[a-zA-Z0-9_-]{1,48}$`)

// DirectorySyncPlanner reconciles an upstream DirectorySnapshot against existing identity state
// while protecting local accounts, deleted tombstones, and organization visibility invariants.
type DirectorySyncPlanner struct{}

// NewDirectorySyncPlanner constructs a DirectorySyncPlanner.
func NewDirectorySyncPlanner() *DirectorySyncPlanner {
	return &DirectorySyncPlanner{}
}

// PlanSync produces the next reconciled directory state without mutating existing slices/maps in place.
func (p *DirectorySyncPlanner) PlanSync(existing model.DirectoryState, snapshot model.DirectorySnapshot) (model.SyncPlan, error) {
	if !directorySourcePattern.MatchString(snapshot.Source) {
		return model.SyncPlan{}, iderr.ErrInvalidLDAPConfig.WithMessage("invalid directory source")
	}
	key := func(id string) string {
		return "directory:" + snapshot.Source + ":" + base64.RawURLEncoding.EncodeToString([]byte(id))
	}

	deptParents := make(map[string]string, len(existing.DepartmentParents)+len(snapshot.Departments))
	maps.Copy(deptParents, existing.DepartmentParents)
	deptNames := make(map[string]string, len(existing.DepartmentNames)+len(snapshot.DepartmentNames))
	maps.Copy(deptNames, existing.DepartmentNames)
	groups := make(map[string]string, len(existing.Groups)+len(snapshot.Groups))
	maps.Copy(groups, existing.Groups)
	memberships := make(map[string]model.Membership, len(existing.Memberships)+len(snapshot.Users))
	maps.Copy(memberships, existing.Memberships)
	users := slices.Clone(existing.Users)

	prefix := "directory:" + snapshot.Source + ":"
	visible := func(internalID string) (string, bool) {
		value, belongs := strings.CutPrefix(internalID, prefix)
		if !belongs {
			return "", false
		}
		external, err := base64.RawURLEncoding.DecodeString(value)
		return string(external), err == nil
	}

	for id := range deptParents {
		if external, belongs := visible(id); belongs {
			if _, ok := snapshot.Departments[external]; !ok {
				return model.SyncPlan{}, iderr.ErrDirectoryVisibility.WithMessage(
					fmt.Sprintf("directory department %q is missing; verify the source visibility", id),
				)
			}
		}
	}
	for id := range groups {
		if external, belongs := visible(id); belongs {
			if _, ok := snapshot.Groups[external]; !ok {
				return model.SyncPlan{}, iderr.ErrDirectoryVisibility.WithMessage(
					fmt.Sprintf("directory group %q is missing; verify the source visibility", id),
				)
			}
		}
	}

	for department, parent := range snapshot.Departments {
		if department == "" {
			return model.SyncPlan{}, iderr.ErrDirectoryVisibility.WithMessage("incomplete department hierarchy")
		}
		if parent != "" {
			if _, ok := snapshot.Departments[parent]; !ok {
				return model.SyncPlan{}, iderr.ErrDirectoryVisibility.WithMessage("incomplete department hierarchy")
			}
		}
		parentID := ""
		if parent != "" {
			parentID = key(parent)
		}
		deptParents[key(department)] = parentID
		deptNames[key(department)] = snapshot.DepartmentNames[department]
	}
	for id, name := range snapshot.Groups {
		if id == "" {
			return model.SyncPlan{}, iderr.ErrDirectoryVisibility.WithMessage("empty directory group ID")
		}
		groups[key(id)] = name
	}

	existingIndex := make(map[string]int)
	for i := range users {
		if users[i].Source == snapshot.Source {
			users[i].NeedsReview = true
			existingIndex[users[i].ID] = i
		}
	}

	seen := make(map[string]bool)
	var disabledIDs []string
	for _, entry := range snapshot.Users {
		if strings.TrimSpace(entry.ID) == "" || strings.TrimSpace(entry.Username) == "" || seen[entry.ID] {
			return model.SyncPlan{}, iderr.ErrDirectoryVisibility.WithMessage("incomplete or duplicate directory user")
		}
		seen[entry.ID] = true
		id := key(entry.ID)
		user := model.User{
			ID:         id,
			Source:     snapshot.Source,
			ExternalID: entry.ID,
			Enabled:    !entry.Disabled,
		}
		if idx, ok := existingIndex[id]; ok {
			if users[idx].Deleted {
				continue
			}
			user = users[idx]
		}
		user.Username = entry.Username
		user.DisplayName = entry.DisplayName
		user.NeedsReview = false
		user.SourceDisabled = entry.Disabled
		if entry.Disabled {
			user.Enabled = false
			disabledIDs = append(disabledIDs, id)
		}
		if idx, ok := existingIndex[id]; ok {
			users[idx] = user
		} else {
			users = append(users, user)
		}

		membership := model.Membership{}
		for _, department := range entry.Departments {
			if _, ok := snapshot.Departments[department]; !ok {
				return model.SyncPlan{}, iderr.ErrDirectoryVisibility.WithMessage("directory user references an unknown department")
			}
			membership.Departments = append(membership.Departments, key(department))
		}
		for _, group := range entry.Groups {
			if _, ok := snapshot.Groups[group]; !ok {
				return model.SyncPlan{}, iderr.ErrDirectoryVisibility.WithMessage("directory user references an unknown group")
			}
			membership.Groups = append(membership.Groups, key(group))
		}
		memberships[id] = membership
	}

	return model.SyncPlan{
		Source:            snapshot.Source,
		Users:             users,
		DepartmentParents: deptParents,
		DepartmentNames:   deptNames,
		Groups:            groups,
		Memberships:       memberships,
		DisabledUserIDs:   disabledIDs,
	}, nil
}
