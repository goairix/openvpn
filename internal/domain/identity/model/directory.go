package model

// LDAPFields maps external directory attributes into the internal identity and organization model.
type LDAPFields struct {
	UserID           string
	Username         string
	UserName         string
	UserDepartment   string
	DepartmentID     string
	DepartmentName   string
	DepartmentParent string
	GroupID          string
	GroupName        string
	GroupMember      string
	GroupMemberBy    string
	Disabled         string
	DisabledValue    string
}

// LDAPConfig configures a read-only enterprise LDAP directory source.
type LDAPConfig struct {
	ID                  string
	URL                 string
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

// DirectoryUser is one external directory account identified by its stable external ID.
type DirectoryUser struct {
	ID          string
	Username    string
	DisplayName string
	Disabled    bool
	Departments []string
	Groups      []string
}

// DirectorySnapshot is one complete upstream directory fetch result.
type DirectorySnapshot struct {
	Source          string
	Users           []DirectoryUser
	Departments     map[string]string
	DepartmentNames map[string]string
	Groups          map[string]string
}

// DirectoryState captures the existing users and organization mappings read before planning a sync.
type DirectoryState struct {
	Users             []User
	DepartmentParents map[string]string
	DepartmentNames   map[string]string
	Groups            map[string]string
	Memberships       map[string]Membership
}

// SyncPlan contains the reconciled users, org structures, and newly disabled user IDs for one directory sync.
type SyncPlan struct {
	Source            string
	Users             []User
	DepartmentParents map[string]string
	DepartmentNames   map[string]string
	Groups            map[string]string
	Memberships       map[string]Membership
	DisabledUserIDs   []string
}

// DirectorySyncStatus reports the latest manual or scheduled LDAP sync execution status.
type DirectorySyncStatus struct {
	Running        bool   `json:"Running"`
	Trigger        string `json:"Trigger,omitempty"`
	LastRunAt      string `json:"LastRunAt,omitempty"`
	LastSuccessAt  string `json:"LastSuccessAt,omitempty"`
	LastError      string `json:"LastError,omitempty"`
	UsersCount     int    `json:"UsersCount"`
	DisabledCount  int    `json:"DisabledCount"`
	RevokedDevices int    `json:"RevokedDevices"`
}
