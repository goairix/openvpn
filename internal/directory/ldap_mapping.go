package directory

import (
	"fmt"
	"regexp"
	"slices"
	"strings"

	"github.com/go-ldap/ldap/v3"
)

// LDAPFields maps directory attributes into the internal identity and organization model.
type LDAPFields struct {
	UserID   string
	Username string
	UserName string
	// UserDepartment holds department IDs. The default derives membership from the entry DN.
	UserDepartment string
	DepartmentID   string
	DepartmentName string
	// DepartmentParent holds the parent department ID. The default derives it from the entry DN.
	DepartmentParent string
	GroupID          string
	GroupName        string
	GroupMember      string
	// GroupMemberBy selects how group member values identify users: dn, id or username.
	GroupMemberBy string
	Disabled      string
	// DisabledValue is the exact explicit disable marker. Timed lockouts do not match the default.
	DisabledValue string
}

var ldapAttribute = regexp.MustCompile(`^(?:[a-zA-Z][a-zA-Z0-9-]*|[0-9]+(?:\.[0-9]+)+)(?:;[a-zA-Z0-9-]+)*$`)

func (m LDAPFields) withDefaults() (LDAPFields, error) {
	if m.Disabled == "" && m.DisabledValue == "" {
		m.Disabled, m.DisabledValue = "pwdAccountLockedTime", "000001010000Z"
	}
	if m.Disabled == "" || m.DisabledValue == "" {
		return m, fmt.Errorf("LDAP disabled attribute and value must be set together")
	}
	for _, item := range []struct {
		value    *string
		fallback string
	}{
		{&m.UserID, "entryUUID"}, {&m.Username, "uid"}, {&m.UserName, "cn"},
		{&m.DepartmentID, "entryUUID"}, {&m.DepartmentName, "ou"},
		{&m.GroupID, "entryUUID"}, {&m.GroupName, "cn"}, {&m.GroupMember, "member"},
		{&m.UserDepartment, ""}, {&m.DepartmentParent, ""}, {&m.Disabled, ""},
	} {
		if *item.value == "" {
			*item.value = item.fallback
		}
		if *item.value != "" && !ldapAttribute.MatchString(*item.value) {
			return m, fmt.Errorf("invalid LDAP attribute %q", *item.value)
		}
	}
	if m.GroupMemberBy == "" {
		m.GroupMemberBy = "dn"
	}
	switch m.GroupMemberBy {
	case "dn", "id", "username":
		return m, nil
	default:
		return m, fmt.Errorf("invalid LDAP group member reference type %q", m.GroupMemberBy)
	}
}

func attributes(values ...string) []string {
	return slices.DeleteFunc(values, func(value string) bool { return value == "" })
}

func ldapDN(value string, parent bool) (string, error) {
	dn, err := ldap.ParseDN(value)
	if err != nil || len(dn.RDNs) == 0 {
		return "", fmt.Errorf("invalid LDAP DN %q", value)
	}
	if parent {
		dn.RDNs = dn.RDNs[1:]
	}
	return strings.ToLower(dn.String()), nil
}

func (m LDAPFields) assemble(source string, departments, groups, users []*ldap.Entry) (Snapshot, error) {
	snapshot := Snapshot{Source: source, Departments: make(map[string]string), DepartmentNames: make(map[string]string), Groups: make(map[string]string)}
	deptByDN := make(map[string]string)
	for _, entry := range departments {
		dn, err := ldapDN(entry.DN, false)
		if err != nil {
			return Snapshot{}, err
		}
		id := entry.GetEqualFoldAttributeValue(m.DepartmentID)
		if _, exists := snapshot.Departments[id]; id == "" || exists {
			return Snapshot{}, fmt.Errorf("missing or duplicate LDAP department ID (%s)", m.DepartmentID)
		}
		deptByDN[dn] = id
		snapshot.DepartmentNames[id] = entry.GetEqualFoldAttributeValue(m.DepartmentName)
		snapshot.Departments[id] = entry.GetEqualFoldAttributeValue(m.DepartmentParent)
	}
	if m.DepartmentParent == "" {
		for dn, id := range deptByDN {
			parent, err := ldapDN(dn, true)
			if err != nil {
				return Snapshot{}, err
			}
			snapshot.Departments[id] = deptByDN[parent]
		}
	}
	for _, parent := range snapshot.Departments {
		if _, exists := snapshot.Departments[parent]; parent != "" && !exists {
			return Snapshot{}, fmt.Errorf("unknown LDAP parent department %q", parent)
		}
	}
	groupsByMember := make(map[string][]string)
	for _, entry := range groups {
		id := entry.GetEqualFoldAttributeValue(m.GroupID)
		if _, exists := snapshot.Groups[id]; id == "" || exists {
			return Snapshot{}, fmt.Errorf("missing or duplicate LDAP group ID (%s)", m.GroupID)
		}
		snapshot.Groups[id] = entry.GetEqualFoldAttributeValue(m.GroupName)
		for _, member := range entry.GetEqualFoldAttributeValues(m.GroupMember) {
			if m.GroupMemberBy == "dn" {
				var err error
				member, err = ldapDN(member, false)
				if err != nil {
					return Snapshot{}, err
				}
			}
			groupsByMember[member] = append(groupsByMember[member], id)
		}
	}
	userIDs := make(map[string]bool)
	memberRefs := make(map[string]bool)
	for _, entry := range users {
		user := User{ID: entry.GetEqualFoldAttributeValue(m.UserID), Username: entry.GetEqualFoldAttributeValue(m.Username),
			DisplayName: entry.GetEqualFoldAttributeValue(m.UserName),
			Disabled:    slices.Contains(entry.GetEqualFoldAttributeValues(m.Disabled), m.DisabledValue)}
		if user.ID == "" || user.Username == "" || userIDs[user.ID] {
			return Snapshot{}, fmt.Errorf("missing or duplicate LDAP user identity (%s, %s)", m.UserID, m.Username)
		}
		userIDs[user.ID] = true
		member := user.ID
		switch m.GroupMemberBy {
		case "dn":
			var err error
			member, err = ldapDN(entry.DN, false)
			if err != nil {
				return Snapshot{}, err
			}
		case "username":
			member = user.Username
		}
		if memberRefs[member] {
			return Snapshot{}, fmt.Errorf("ambiguous LDAP group member reference %q", member)
		}
		memberRefs[member] = true
		user.Groups = groupsByMember[member]
		if m.UserDepartment != "" {
			user.Departments = entry.GetEqualFoldAttributeValues(m.UserDepartment)
			for _, id := range user.Departments {
				if _, exists := snapshot.Departments[id]; !exists {
					return Snapshot{}, fmt.Errorf("unknown LDAP user department %q", id)
				}
			}
		} else {
			parent, err := ldapDN(entry.DN, true)
			if err != nil {
				return Snapshot{}, err
			}
			if id := deptByDN[parent]; id != "" {
				user.Departments = []string{id}
			}
		}
		snapshot.Users = append(snapshot.Users, user)
	}
	return snapshot, nil
}
