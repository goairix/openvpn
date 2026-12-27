package main

import (
	"flag"
	"fmt"
	"os"
	"strconv"

	idmodel "github.com/goairix/openvpn/internal/domain/identity/model"
)

type config struct {
	listen               string
	database             string
	driver               string
	dsnFile              string
	socket               string
	static               string
	passwordFile         string
	cert                 string
	key                  string
	trustedProxies       string
	encryptionKeyFile    string
	metricsAddr          string
	metricsTokenFile     string
	historyRetentionDays int
	enableSNIMux         bool
	clientReleasesDir    string
	printDesiredVersion  bool
}

func parseFlags() config {
	var cfg config
	flag.StringVar(&cfg.listen, "listen", "127.0.0.1:8080", "management HTTP address")
	flag.StringVar(&cfg.database, "db", "openvpn.db", "SQLite database path")
	flag.StringVar(&cfg.driver, "db-driver", "sqlite", "repository backend: sqlite or postgres")
	flag.StringVar(&cfg.dsnFile, "db-dsn-file", "", "PostgreSQL connection string file")
	flag.StringVar(&cfg.socket, "gateway", "/run/openvpn-management/gateway.sock", "gateway Unix socket")
	flag.StringVar(&cfg.static, "web", "web/dist", "React build directory")
	flag.StringVar(&cfg.passwordFile, "password-file", "", "administrator password file")
	flag.StringVar(&cfg.cert, "tls-cert", "", "HTTPS certificate file")
	flag.StringVar(&cfg.key, "tls-key", "", "HTTPS private key file")
	flag.StringVar(&cfg.trustedProxies, "trusted-proxies", "", "comma-separated trusted reverse proxy IPs or CIDRs for X-Forwarded-For")
	flag.StringVar(&cfg.encryptionKeyFile, "encryption-key-file", "", "optional master key file for encrypting stored credentials at rest")
	flag.StringVar(&cfg.metricsAddr, "metrics-addr", "", "optional Prometheus /metrics HTTP listen address (e.g. 127.0.0.1:9090); disabled when empty")
	flag.StringVar(&cfg.metricsTokenFile, "metrics-token-file", "", "optional Bearer token file (>=16 bytes) protecting /metrics")
	flag.IntVar(&cfg.historyRetentionDays, "history-retention-days", 90, "days to retain VPN session history records")
	flag.BoolVar(&cfg.enableSNIMux, "enable-sni-mux", false, "enable port-443 TLS SNI transparent multiplexing in front of the HTTPS listener")
	flag.StringVar(&cfg.clientReleasesDir, "client-releases-dir", "", "optional directory containing verified openvpn-sync release archives and SHA256SUMS.txt for offline/intranet self-upgrades")
	flag.BoolVar(&cfg.printDesiredVersion, "print-desired-version", false, "print the latest desired policy version from the configured database and exit")
	flag.Parse()
	return cfg
}

func loadLDAP() (idmodel.LDAPConfig, error) {
	endpoint := os.Getenv("OPENVPN_LDAP_URL")
	if endpoint == "" {
		return idmodel.LDAPConfig{}, nil
	}
	id := os.Getenv("OPENVPN_LDAP_SOURCE_ID")
	if id == "" {
		id = "ldap"
	}
	var startTLS bool
	if value := os.Getenv("OPENVPN_LDAP_START_TLS"); value != "" {
		var err error
		startTLS, err = strconv.ParseBool(value)
		if err != nil {
			return idmodel.LDAPConfig{}, fmt.Errorf("OPENVPN_LDAP_START_TLS must be a boolean")
		}
	}
	return idmodel.LDAPConfig{
		StartTLS:         startTLS,
		ID:               id,
		URL:              endpoint,
		BindDN:           os.Getenv("OPENVPN_LDAP_BIND_DN"),
		PasswordFile:     os.Getenv("OPENVPN_LDAP_PASSWORD_FILE"),
		BaseDN:           os.Getenv("OPENVPN_LDAP_BASE_DN"),
		UserFilter:       os.Getenv("OPENVPN_LDAP_USER_FILTER"),
		GroupFilter:      os.Getenv("OPENVPN_LDAP_GROUP_FILTER"),
		DepartmentFilter: os.Getenv("OPENVPN_LDAP_DEPARTMENT_FILTER"),
		Fields: idmodel.LDAPFields{
			UserID:           os.Getenv("OPENVPN_LDAP_FIELD_USER_ID"),
			Username:         os.Getenv("OPENVPN_LDAP_FIELD_USERNAME"),
			UserName:         os.Getenv("OPENVPN_LDAP_FIELD_USER_NAME"),
			UserDepartment:   os.Getenv("OPENVPN_LDAP_FIELD_USER_DEPARTMENT"),
			DepartmentID:     os.Getenv("OPENVPN_LDAP_FIELD_DEPARTMENT_ID"),
			DepartmentName:   os.Getenv("OPENVPN_LDAP_FIELD_DEPARTMENT_NAME"),
			DepartmentParent: os.Getenv("OPENVPN_LDAP_FIELD_DEPARTMENT_PARENT"),
			GroupID:          os.Getenv("OPENVPN_LDAP_FIELD_GROUP_ID"),
			GroupName:        os.Getenv("OPENVPN_LDAP_FIELD_GROUP_NAME"),
			GroupMember:      os.Getenv("OPENVPN_LDAP_FIELD_GROUP_MEMBER"),
			GroupMemberBy:    os.Getenv("OPENVPN_LDAP_FIELD_GROUP_MEMBER_BY"),
			Disabled:         os.Getenv("OPENVPN_LDAP_FIELD_DISABLED"),
			DisabledValue:    os.Getenv("OPENVPN_LDAP_FIELD_DISABLED_VALUE"),
		},
	}, nil
}
