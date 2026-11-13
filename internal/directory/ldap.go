package directory

import (
	"context"
	"crypto/tls"
	"fmt"
	"net"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/go-ldap/ldap/v3"
)

// LDAP configures a read-only, TLS-verified directory source.
type LDAP struct {
	ID               string
	URL              string
	BindDN           string
	Password         string
	PasswordFile     string
	BaseDN           string
	UserFilter       string
	GroupFilter      string
	DepartmentFilter string
}

// Fetch retrieves the configured users, organizational units and groups.
func (s LDAP) Fetch(ctx context.Context) (Snapshot, error) {
	if s.PasswordFile != "" {
		data, err := os.ReadFile(s.PasswordFile)
		if err != nil {
			return Snapshot{}, fmt.Errorf("read LDAP password: %w", err)
		}
		s.Password = strings.TrimRight(string(data), "\r\n")
	}
	endpoint, err := url.Parse(s.URL)
	if err != nil || endpoint.Scheme != "ldaps" || endpoint.Hostname() == "" || endpoint.User != nil || s.BaseDN == "" || s.BindDN == "" || s.Password == "" {
		return Snapshot{}, fmt.Errorf("LDAP requires ldaps URL, search base and read-only bind credentials")
	}
	userFilter := s.UserFilter
	if userFilter == "" {
		userFilter = "(objectClass=inetOrgPerson)"
	}
	departmentFilter := s.DepartmentFilter
	if departmentFilter == "" {
		departmentFilter = "(objectClass=organizationalUnit)"
	}
	groupFilter := s.GroupFilter
	if groupFilter == "" {
		groupFilter = "(objectClass=groupOfNames)"
	}
	port := endpoint.Port()
	if port == "" {
		port = "636"
	}
	dialer := tls.Dialer{NetDialer: &net.Dialer{Timeout: 5 * time.Second}, Config: &tls.Config{
		ServerName: endpoint.Hostname(), MinVersion: tls.VersionTLS12,
	}}
	raw, err := dialer.DialContext(ctx, "tcp", net.JoinHostPort(endpoint.Hostname(), port))
	if err != nil {
		return Snapshot{}, err
	}
	conn := ldap.NewConn(raw, true)
	conn.Start()
	defer conn.Close()
	stop := context.AfterFunc(ctx, func() { _ = raw.Close() })
	defer stop()
	conn.SetTimeout(5 * time.Second)
	if err := conn.Bind(s.BindDN, s.Password); err != nil {
		return Snapshot{}, fmt.Errorf("LDAP bind: %w", err)
	}
	search := func(filter string, attrs ...string) ([]*ldap.Entry, error) {
		request := ldap.NewSearchRequest(s.BaseDN, ldap.ScopeWholeSubtree, ldap.NeverDerefAliases, 0, 5, false, filter, attrs, nil)
		result, err := conn.SearchWithPaging(request, 250)
		if err != nil {
			return nil, fmt.Errorf("LDAP search: %w", err)
		}
		if len(result.Referrals) != 0 {
			return nil, fmt.Errorf("LDAP search returned unresolved referrals")
		}
		return result.Entries, nil
	}
	departments, err := search(departmentFilter, "entryUUID", "ou")
	if err != nil {
		return Snapshot{}, err
	}
	groups, err := search(groupFilter, "entryUUID", "cn", "member")
	if err != nil {
		return Snapshot{}, err
	}
	users, err := search(userFilter, "entryUUID", "uid", "cn", "pwdAccountLockedTime")
	if err != nil {
		return Snapshot{}, err
	}
	return assembleLDAP(s.ID, departments, groups, users)
}

func assembleLDAP(source string, departments, groups, users []*ldap.Entry) (Snapshot, error) {
	snapshot := Snapshot{Source: source, Departments: make(map[string]string), DepartmentNames: make(map[string]string), Groups: make(map[string]string)}
	deptByDN := make(map[string]string)
	normalized := func(value string) (string, error) {
		dn, err := ldap.ParseDN(value)
		if err != nil {
			return "", err
		}
		return strings.ToLower(dn.String()), nil
	}
	parent := func(value string) (string, error) {
		dn, err := ldap.ParseDN(value)
		if err != nil || len(dn.RDNs) == 0 {
			return "", fmt.Errorf("invalid LDAP DN")
		}
		return strings.ToLower((&ldap.DN{RDNs: dn.RDNs[1:]}).String()), nil
	}
	for _, entry := range departments {
		dn, err := normalized(entry.DN)
		if err != nil {
			return Snapshot{}, err
		}
		id := entry.GetEqualFoldAttributeValue("entryUUID")
		if id == "" {
			return Snapshot{}, fmt.Errorf("department missing entryUUID")
		}
		deptByDN[dn] = id
		snapshot.DepartmentNames[id] = entry.GetEqualFoldAttributeValue("ou")
	}
	for dn, id := range deptByDN {
		parentDN, err := parent(dn)
		if err != nil {
			return Snapshot{}, err
		}
		snapshot.Departments[id] = deptByDN[parentDN]
	}
	groupsByMember := make(map[string][]string)
	for _, entry := range groups {
		id := entry.GetEqualFoldAttributeValue("entryUUID")
		if id == "" {
			return Snapshot{}, fmt.Errorf("group missing entryUUID")
		}
		snapshot.Groups[id] = entry.GetEqualFoldAttributeValue("cn")
		for _, member := range entry.GetEqualFoldAttributeValues("member") {
			dn, err := normalized(member)
			if err != nil {
				return Snapshot{}, err
			}
			groupsByMember[dn] = append(groupsByMember[dn], id)
		}
	}
	for _, entry := range users {
		dn, err := normalized(entry.DN)
		if err != nil {
			return Snapshot{}, err
		}
		parentDN, err := parent(dn)
		if err != nil {
			return Snapshot{}, err
		}
		// OpenLDAP uses this sentinel for administrative locks. Timed lockouts do not revoke certificates.
		user := User{
			ID: entry.GetEqualFoldAttributeValue("entryUUID"), Username: entry.GetEqualFoldAttributeValue("uid"),
			DisplayName: entry.GetEqualFoldAttributeValue("cn"),
			Disabled:    entry.GetEqualFoldAttributeValue("pwdAccountLockedTime") == "000001010000Z", Groups: groupsByMember[dn],
		}
		if department := deptByDN[parentDN]; department != "" {
			user.Departments = []string{department}
		}
		snapshot.Users = append(snapshot.Users, user)
	}
	return snapshot, nil
}
