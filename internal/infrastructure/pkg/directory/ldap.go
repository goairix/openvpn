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

// LDAP configures a read-only directory source; TLS modes always verify the server certificate.
type LDAP struct {
	ID  string
	URL string
	// StartTLS upgrades ldap:// before binding; it is invalid with ldaps://.
	StartTLS            bool
	BindDN              string
	Password            string
	PasswordFile        string
	BaseDN              string
	UserFilter          string
	GroupFilter         string
	DepartmentFilter    string
	Fields              LDAPFields
	SyncIntervalMinutes int `json:",omitempty"`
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
	if err := s.Validate(); err != nil {
		return nil, nil, err
	}
	if s.Password == "" {
		return nil, nil, fmt.Errorf("请输入 LDAP 绑定密码")
	}
	endpoint, _ := url.Parse(s.URL)
	port := endpoint.Port()
	if port == "" {
		port = "389"
		if endpoint.Scheme == "ldaps" {
			port = "636"
		}
	}
	tlsConfig := &tls.Config{ServerName: endpoint.Hostname(), MinVersion: tls.VersionTLS12}
	dialer := &net.Dialer{Timeout: 5 * time.Second}
	address := net.JoinHostPort(endpoint.Hostname(), port)
	var raw net.Conn
	var err error
	if endpoint.Scheme == "ldaps" {
		raw, err = (&tls.Dialer{NetDialer: dialer, Config: tlsConfig}).DialContext(ctx, "tcp", address)
	} else {
		raw, err = dialer.DialContext(ctx, "tcp", address)
	}
	if err != nil {
		return nil, nil, err
	}
	conn := ldap.NewConn(raw, endpoint.Scheme == "ldaps")
	conn.Start()
	stop := context.AfterFunc(ctx, func() { _ = raw.Close() })
	conn.SetTimeout(5 * time.Second)
	if s.StartTLS {
		// Bound the TLS handshake too, and never send a bind after an upgrade failure.
		_ = raw.SetDeadline(time.Now().Add(5 * time.Second))
		err = conn.StartTLS(tlsConfig)
		if err != nil {
			stop()
			conn.Close()
			return nil, nil, fmt.Errorf("LDAP StartTLS: %w", err)
		}
		_ = raw.SetDeadline(time.Time{})
	}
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
	if err != nil || (u.Scheme != "ldaps" && u.Scheme != "ldap") || u.Hostname() == "" || u.User != nil || u.Path != "" || u.RawQuery != "" || u.Fragment != "" || s.BindDN == "" || s.BaseDN == "" {
		return fmt.Errorf("请输入有效的 LDAP/LDAPS 地址、绑定 DN 和 Base DN")
	}
	if s.StartTLS && u.Scheme != "ldap" {
		return fmt.Errorf("StartTLS 仅适用于 ldap:// 地址")
	}
	for _, dn := range []string{s.BindDN, s.BaseDN} {
		if _, err := ldap.ParseDN(dn); err != nil {
			return fmt.Errorf("绑定 DN 或 Base DN 格式无效：每段需包含属性名，例如 cn=Members,ou=Users,dc=example,dc=com")
		}
	}
	if !sourceName.MatchString(s.ID) {
		return fmt.Errorf("无效的身份源 ID")
	}
	if s.SyncIntervalMinutes != 0 && (s.SyncIntervalMinutes < 5 || s.SyncIntervalMinutes > 1440) {
		return fmt.Errorf("自动同步周期须为 0（关闭）或 5–1440 分钟")
	}
	_, err = s.Fields.withDefaults()
	return err
}
