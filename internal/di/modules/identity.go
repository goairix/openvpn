package modules

import (
	"sync"

	"github.com/google/wire"

	authapp "github.com/goairix/openvpn/internal/application/auth/service"
	gwapp "github.com/goairix/openvpn/internal/application/gateway/service"
	idapp "github.com/goairix/openvpn/internal/application/identity/service"
	obsapp "github.com/goairix/openvpn/internal/application/observability/service"
	"github.com/goairix/openvpn/internal/di/provider"
	idport "github.com/goairix/openvpn/internal/domain/identity/port"
	idrepoContract "github.com/goairix/openvpn/internal/domain/identity/repository"
	idsvc "github.com/goairix/openvpn/internal/domain/identity/service"
	sharedport "github.com/goairix/openvpn/internal/domain/shared/port"
	idadapter "github.com/goairix/openvpn/internal/infrastructure/adapter/identity"
	idrepo "github.com/goairix/openvpn/internal/infrastructure/persistence/repository/identity"
	"github.com/goairix/openvpn/internal/infrastructure/persistence/uow"
	"github.com/goairix/openvpn/internal/infrastructure/pkg/credential"
	idhandler "github.com/goairix/openvpn/internal/interfaces/http/handler/identity"
)

// ProvideUserRepository constructs the identity UserRepository over PolicyCommitter.
func ProvideUserRepository(committer *uow.PolicyCommitter) idrepoContract.UserRepository {
	return idrepo.NewUserRepository(committer)
}

// ProvideDirectoryRepository constructs the identity DirectoryRepository over PolicyCommitter.
func ProvideDirectoryRepository(
	committer *uow.PolicyCommitter,
	defaultLDAP provider.DefaultLDAPConfig,
) idrepoContract.DirectoryRepository {
	return idrepo.NewDirectoryRepository(committer, defaultLDAP.Config)
}

// ProvideAccessControlService constructs the pure RBAC access control domain service.
func ProvideAccessControlService() *idsvc.AccessControlService {
	return idsvc.NewAccessControlService()
}

// ProvideDirectorySyncPlanner constructs the pure LDAP directory sync planner domain service.
func ProvideDirectorySyncPlanner() *idsvc.DirectorySyncPlanner {
	return idsvc.NewDirectorySyncPlanner()
}

// ProvideLDAPSource constructs the LDAP infrastructure adapter.
func ProvideLDAPSource() idport.LDAPSource {
	return idadapter.NewLDAPAdapter()
}

// ProvideCloudDirectoryRepository constructs the Feishu/WeCom/DingTalk directory config repository.
func ProvideCloudDirectoryRepository(committer *uow.PolicyCommitter) idrepoContract.CloudDirectoryRepository {
	return idrepo.NewCloudDirectoryRepository(committer)
}

// ProvideCloudDirectorySource constructs the SSRF-guarded Feishu/WeCom/DingTalk connector adapter.
func ProvideCloudDirectorySource() idport.CloudDirectorySource {
	return idadapter.NewCloudDirectoryAdapter()
}

// ProvideSCIMRepository constructs the SCIM 2.0 configuration & directory mutation repository.
func ProvideSCIMRepository(committer *uow.PolicyCommitter) idrepoContract.SCIMRepository {
	return idrepo.NewSCIMRepository(committer)
}

// ProvideSCIMService wires the SCIM 2.0 provisioning application service.
func ProvideSCIMService(
	repo idrepoContract.SCIMRepository,
	uow sharedport.PolicyUnitOfWork,
	ids sharedport.IDGenerator,
	sessions *authapp.SessionService,
	mfa *authapp.MFAService,
	publisher *gwapp.PublishCoordinator,
	devices *credential.Service,
) *idapp.SCIMService {
	return idapp.NewSCIMService(repo, uow, ids, sessions, mfa, publisher, devices)
}

// ProvideCloudDirectoryService wires the cloud enterprise directory sync service.
func ProvideCloudDirectoryService(
	cloudRepo idrepoContract.CloudDirectoryRepository,
	dirRepo idrepoContract.DirectoryRepository,
	uow sharedport.PolicyUnitOfWork,
	planner *idsvc.DirectorySyncPlanner,
	source idport.CloudDirectorySource,
	cipher sharedport.SecretCipher,
	clock sharedport.Clock,
	sessions *authapp.SessionService,
	mfa *authapp.MFAService,
	publisher *gwapp.PublishCoordinator,
	devices *credential.Service,
	alerts *obsapp.AlertService,
	mutationMu *sync.Mutex,
) *idapp.CloudDirectoryService {
	return idapp.NewCloudDirectoryService(cloudRepo, dirRepo, uow, planner, source, cipher, clock, sessions, mfa, publisher, devices, alerts, mutationMu)
}

// ProvideAccountService wires the account lifecycle & RBAC application service.
func ProvideAccountService(
	users idrepoContract.UserRepository,
	uow sharedport.PolicyUnitOfWork,
	rbac *idsvc.AccessControlService,
	pwPolicy *idsvc.PasswordPolicyService,
	hasher idport.PasswordHasher,
	sessions *authapp.SessionService,
	mfa *authapp.MFAService,
	publisher *gwapp.PublishCoordinator,
	devices *credential.Service,
	alerts *obsapp.AlertService,
) *idapp.AccountService {
	return idapp.NewAccountService(users, uow, rbac, pwPolicy, hasher, sessions, mfa, publisher, devices, alerts)
}

// ProvideDirectoryService wires the LDAP configuration and scheduled/manual sync service.
func ProvideDirectoryService(
	dirRepo idrepoContract.DirectoryRepository,
	users idrepoContract.UserRepository,
	uow sharedport.PolicyUnitOfWork,
	planner *idsvc.DirectorySyncPlanner,
	source idport.LDAPSource,
	cipher sharedport.SecretCipher,
	clock sharedport.Clock,
	sessions *authapp.SessionService,
	mfa *authapp.MFAService,
	publisher *gwapp.PublishCoordinator,
	devices *credential.Service,
	alerts *obsapp.AlertService,
	mutationMu *sync.Mutex,
) *idapp.DirectoryService {
	return idapp.NewDirectoryService(dirRepo, users, uow, planner, source, cipher, clock, sessions, mfa, publisher, devices, alerts, mutationMu)
}

// IdentityModuleSet wires user accounts, RBAC, LDAP, and cloud directory sync services and HTTP handlers.
var IdentityModuleSet = wire.NewSet(
	ProvideUserRepository,
	ProvideDirectoryRepository,
	ProvideCloudDirectoryRepository,
	ProvideAccessControlService,
	ProvideDirectorySyncPlanner,
	ProvideLDAPSource,
	ProvideCloudDirectorySource,
	ProvideAccountService,
	idhandler.NewAccountHandler,
	ProvideDirectoryService,
	idhandler.NewDirectoryHandler,
	ProvideCloudDirectoryService,
	idhandler.NewCloudDirectoryHandler,
	ProvideSCIMRepository,
	ProvideSCIMService,
	idhandler.NewSCIMHandler,
)
