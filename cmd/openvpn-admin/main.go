package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log"
	"net/http"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/goairix/openvpn/internal/admin"
	"github.com/goairix/openvpn/internal/application"
	"github.com/goairix/openvpn/internal/credential"
	"github.com/goairix/openvpn/internal/directory"
	"github.com/goairix/openvpn/internal/gateway"
	"github.com/goairix/openvpn/internal/publish"
	"github.com/goairix/openvpn/internal/runtime/vpn"
	"github.com/goairix/openvpn/internal/runtime/wireguard"
	"github.com/goairix/openvpn/internal/store"
)

func main() {
	if err := run(); err != nil {
		log.Fatal(err)
	}
}

func run() error {
	listen := flag.String("listen", "127.0.0.1:8080", "management HTTP address")
	database := flag.String("db", "openvpn.db", "SQLite database path")
	driver := flag.String("db-driver", "sqlite", "repository backend: sqlite or postgres")
	dsnFile := flag.String("db-dsn-file", "", "PostgreSQL connection string file")
	socket := flag.String("gateway", "/run/openvpn-management/gateway.sock", "gateway Unix socket")
	static := flag.String("web", "web/dist", "React build directory")
	passwordFile := flag.String("password-file", "", "administrator password file")
	cert := flag.String("tls-cert", "", "HTTPS certificate file")
	key := flag.String("tls-key", "", "HTTPS private key file")
	flag.Parse()
	if err := admin.ValidateListener(*listen, *cert, *key); err != nil {
		return err
	}
	password, err := admin.LoadPassword(*passwordFile)
	if err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	var db *store.Store
	switch *driver {
	case "sqlite":
		db, err = store.Open(ctx, *database)
	case "postgres":
		dsn, readErr := os.ReadFile(*dsnFile)
		if readErr != nil {
			return fmt.Errorf("read PostgreSQL DSN file: %w", readErr)
		}
		db, err = store.OpenPostgres(ctx, strings.TrimSpace(string(dsn)))
	default:
		return fmt.Errorf("unsupported repository backend %q", *driver)
	}
	if err != nil {
		return err
	}
	defer db.Close()
	management := application.New(db)
	if err := management.MigrateSites(ctx); err != nil {
		return err
	}
	if err := management.BootstrapAdmin(ctx, "admin", password); err != nil {
		return err
	}
	gw := gateway.NewClient(*socket)
	publisher := publish.New(management, gw)
	vpnClient := vpn.Client{Gateway: gw}
	devices := &credential.Service{DB: management, VPN: vpnClient, WireGuard: wireguard.Client{Socket: gw}, Publish: func(ctx context.Context) error {
		result := publisher.PublishLatest(ctx)
		if result.State != "applied" {
			return fmt.Errorf("gateway state %s: %v", result.State, result.Err)
		}
		return nil
	}}
	var source directory.LDAP
	if endpoint := os.Getenv("OPENVPN_LDAP_URL"); endpoint != "" {
		id := os.Getenv("OPENVPN_LDAP_SOURCE_ID")
		if id == "" {
			id = "ldap"
		}
		var startTLS bool
		if value := os.Getenv("OPENVPN_LDAP_START_TLS"); value != "" {
			var err error
			startTLS, err = strconv.ParseBool(value)
			if err != nil {
				return fmt.Errorf("OPENVPN_LDAP_START_TLS must be a boolean")
			}
		}
		source = directory.LDAP{
			StartTLS: startTLS,
			ID:       id, URL: endpoint, BindDN: os.Getenv("OPENVPN_LDAP_BIND_DN"),
			PasswordFile: os.Getenv("OPENVPN_LDAP_PASSWORD_FILE"), BaseDN: os.Getenv("OPENVPN_LDAP_BASE_DN"),
			UserFilter:       os.Getenv("OPENVPN_LDAP_USER_FILTER"),
			GroupFilter:      os.Getenv("OPENVPN_LDAP_GROUP_FILTER"),
			DepartmentFilter: os.Getenv("OPENVPN_LDAP_DEPARTMENT_FILTER"),
			Fields: directory.LDAPFields{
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
		}
	}
	handler := admin.New(admin.Options{
		DB: management, Publisher: publisher, Devices: devices, Directory: source, PublishConfig: vpnClient.PublishConfig, ReadConfig: vpnClient.ReadConfig, Sessions: vpnClient.Sessions, WireGuardPeers: (wireguard.Client{Socket: gw}).Peers, Disconnect: vpnClient.Disconnect, ConfigBarrier: gw.ConfigBarrier, ConfigReady: vpnClient.Ready,
		StaticDir: *static, SecureCookie: *cert != "",
	})
	reconcileDone := make(chan struct{})
	go func() {
		defer close(reconcileDone)
		ticker := time.NewTicker(5 * time.Second)
		defer ticker.Stop()
		for {
			request, cancel := context.WithTimeout(ctx, 15*time.Second)
			if err := handler.Reconcile(request); err != nil && ctx.Err() == nil {
				log.Printf("reconcile gateway: %v", err)
			}
			cancel()
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
			}
		}
	}()
	defer func() { stop(); <-reconcileDone }()
	server := &http.Server{Addr: *listen, ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 15 * time.Second,
		WriteTimeout: 60 * time.Second, IdleTimeout: time.Minute, Handler: handler,
	}
	go func() {
		<-ctx.Done()
		shutdown, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = server.Shutdown(shutdown)
	}()
	if *cert != "" {
		err = server.ListenAndServeTLS(*cert, *key)
	} else {
		err = server.ListenAndServe()
	}
	if errors.Is(err, http.ErrServerClosed) {
		return nil
	}
	return err
}
