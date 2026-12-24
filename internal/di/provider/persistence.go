package provider

import (
	"context"
	"fmt"

	sharedport "github.com/goairix/openvpn/internal/domain/shared/port"
	legacyapp "github.com/goairix/openvpn/internal/infrastructure/persistence/facade"
	"github.com/goairix/openvpn/internal/infrastructure/persistence/store"
	"github.com/goairix/openvpn/internal/infrastructure/persistence/uow"
	"github.com/goairix/openvpn/internal/infrastructure/pkg/secretbox"
)

// ProvideStore opens the configured SQLite or PostgreSQL database and binds its Close to owner.
// Requiring validated startup config and the optional metrics listener guarantees fail-fast
// validation before creating or mutating any database state.
func ProvideStore(
	ctx context.Context,
	cfg AdminConfig,
	owner *Lifetime,
	_ SecureCookieFlag,
	_ TrustedProxies,
	_ InitialAdminPassword,
	_ *secretbox.Box,
	_ MetricsListener,
) (*store.Store, error) {
	var (
		db  *store.Store
		err error
	)
	switch cfg.Driver {
	case "", "sqlite":
		db, err = store.Open(ContextOrBackground(ctx), cfg.DatabasePath)
	case "postgres":
		dsn, dsnErr := ReadPostgresDSN(cfg.DSNFile)
		if dsnErr != nil {
			return nil, dsnErr
		}
		db, err = store.OpenPostgres(ContextOrBackground(ctx), dsn)
	default:
		return nil, fmt.Errorf("unsupported repository backend %q", cfg.Driver)
	}
	if err != nil {
		return nil, err
	}
	owner.Own(db.Close)
	return db, nil
}

// ProvideManagementService opens the transactional store facade and performs site migration and admin bootstrap.
func ProvideManagementService(
	ctx context.Context,
	db *store.Store,
	password InitialAdminPassword,
) (*legacyapp.Service, error) {
	mgmt := legacyapp.New(db)
	if err := mgmt.MigrateSites(ContextOrBackground(ctx)); err != nil {
		return nil, err
	}
	if err := mgmt.BootstrapAdmin(ContextOrBackground(ctx), "admin", string(password)); err != nil {
		return nil, err
	}
	return mgmt, nil
}

// ProvidePolicyCommitter builds the PolicyCommitter implementing shared/port.PolicyUnitOfWork.
func ProvidePolicyCommitter(mgmt *legacyapp.Service) *uow.PolicyCommitter {
	return uow.NewStateUpdaterCommitter(mgmt)
}

// ProvidePolicyUnitOfWork binds PolicyCommitter to the shared domain PolicyUnitOfWork port.
func ProvidePolicyUnitOfWork(committer *uow.PolicyCommitter) sharedport.PolicyUnitOfWork {
	return committer
}
