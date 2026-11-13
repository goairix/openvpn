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
	Fields           LDAPFields
}

// Fetch retrieves the configured users, organizational units and groups.
func (s LDAP) Fetch(ctx context.Context) (Snapshot, error) {
	conn, closeConn, err := s.connect(ctx)
	if err != nil {
		return Snapshot{}, err
	}
	defer closeConn()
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
	fields, err := s.Fields.withDefaults()
	if err != nil {
		return Snapshot{}, err
	}
	departments, err := search(departmentFilter, attributes(fields.DepartmentID, fields.DepartmentName, fields.DepartmentParent)...)
	if err != nil {
		return Snapshot{}, err
	}
	groups, err := search(groupFilter, attributes(fields.GroupID, fields.GroupName, fields.GroupMember)...)
	if err != nil {
		return Snapshot{}, err
	}
	users, err := search(userFilter, attributes(fields.UserID, fields.Username, fields.UserName, fields.Disabled, fields.UserDepartment)...)
	if err != nil {
		return Snapshot{}, err
	}
	return fields.assemble(s.ID, departments, groups, users)
}

func (s LDAP) connect(ctx context.Context) (*ldap.Conn, func(), error) {
	if s.PasswordFile != "" {
		data, err := os.ReadFile(s.PasswordFile)
		if err != nil {
			return nil, nil, fmt.Errorf("read LDAP password: %w", err)
		}
		s.Password = strings.TrimRight(string(data), "\r\n")
	}
	endpoint, err := url.Parse(s.URL)
	if err != nil || endpoint.Scheme != "ldaps" || endpoint.Hostname() == "" || endpoint.User != nil || s.BaseDN == "" || s.BindDN == "" || s.Password == "" {
		return nil, nil, fmt.Errorf("LDAP requires ldaps URL, search base and read-only bind credentials")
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
		return nil, nil, err
	}
	conn := ldap.NewConn(raw, true)
	conn.Start()
	stop := context.AfterFunc(ctx, func() { _ = raw.Close() })
	conn.SetTimeout(5 * time.Second)
	if err := conn.Bind(s.BindDN, s.Password); err != nil {
		stop()
		conn.Close()
		return nil, nil, fmt.Errorf("LDAP bind: %w", err)
	}
	return conn, func() { stop(); conn.Close() }, nil
}

// Authenticate locates the synced stable ID and verifies the password with an LDAP bind.
func (s LDAP) Authenticate(ctx context.Context, username, externalID, password string) error {
	if username == "" || externalID == "" || password == "" {
		return fmt.Errorf("invalid LDAP credentials")
	}
	fields, err := s.Fields.withDefaults()
	if err != nil {
		return err
	}
	conn, closeConn, err := s.connect(ctx)
	if err != nil {
		return err
	}
	defer closeConn()
	filter := s.UserFilter
	if filter == "" {
		filter = "(objectClass=inetOrgPerson)"
	}
	filter = "(&" + filter + "(" + fields.Username + "=" + ldap.EscapeFilter(username) + "))"
	result, err := conn.Search(ldap.NewSearchRequest(s.BaseDN, ldap.ScopeWholeSubtree, ldap.NeverDerefAliases, 2, 5, false, filter, []string{fields.UserID}, nil))
	if err != nil || len(result.Referrals) != 0 || len(result.Entries) != 1 || result.Entries[0].GetEqualFoldAttributeValue(fields.UserID) != externalID {
		return fmt.Errorf("LDAP account verification failed")
	}
	return conn.Bind(result.Entries[0].DN, password)
}

// Validate checks the configurable LDAP endpoint and mappings.
func (s LDAP) Validate() error {
	u, err := url.Parse(s.URL)
	if err != nil || u.Scheme != "ldaps" || u.Hostname() == "" || u.User != nil || u.Path != "" || u.RawQuery != "" || u.Fragment != "" || s.BindDN == "" || s.BaseDN == "" {
		return fmt.Errorf("请输入有效的 LDAPS 地址、绑定 DN 和 Base DN")
	}
	if !sourceName.MatchString(s.ID) {
		return fmt.Errorf("无效的身份源 ID")
	}
	_, err = s.Fields.withDefaults()
	return err
}
