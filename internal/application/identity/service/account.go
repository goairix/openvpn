// Package service orchestrates account lifecycle, RBAC, password, and directory sync use cases.
package service

import (
	"context"
	stderrors "errors"
	"fmt"
	"slices"
	"strings"

	"github.com/goairix/openvpn/internal/application/identity/dto/command"
	iderr "github.com/goairix/openvpn/internal/domain/identity/errors"
	idmodel "github.com/goairix/openvpn/internal/domain/identity/model"
	idport "github.com/goairix/openvpn/internal/domain/identity/port"
	idrepo "github.com/goairix/openvpn/internal/domain/identity/repository"
	idsvc "github.com/goairix/openvpn/internal/domain/identity/service"
	sharederr "github.com/goairix/openvpn/internal/domain/shared/errors"
	sharedport "github.com/goairix/openvpn/internal/domain/shared/port"
	"github.com/goairix/openvpn/internal/domain/shared/valueobject"
)

// SessionCleaner revokes web sessions when an account is disabled, deleted, or password-reset.
type SessionCleaner interface {
	DeleteUserSessions(ctx context.Context, userID string) error
}

// MFACleaner removes MFA state or pending login challenges on account lifecycle transitions.
type MFACleaner interface {
	DeleteUserMFA(ctx context.Context, userID string) error
	DeleteUserChallenges(ctx context.Context, userID string)
}

// DeviceRevoker revokes one gateway device credential.
type DeviceRevoker interface {
	Revoke(ctx context.Context, deviceID, actorID string) error
}

// PolicyPublisher publishes the latest desired policy snapshot to the gateway.
type PolicyPublisher interface {
	Publish(ctx context.Context) error
}

// RoleChangeNotifier emits an alert when an administrator's role or module grants change.
type RoleChangeNotifier interface {
	NotifyAdminRoleChanged(ctx context.Context, title, body, fingerprint, actorUsername string)
}

// AccountService coordinates local/directory account lifecycle, RBAC, and password management.
type AccountService struct {
	users      idrepo.UserRepository
	uow        sharedport.PolicyUnitOfWork
	ac         *idsvc.AccessControlService
	passwords  *idsvc.PasswordPolicyService
	hasher     idport.PasswordHasher
	sessions   SessionCleaner
	mfa        MFACleaner
	publisher  PolicyPublisher
	revoker    DeviceRevoker
	roleAlerts RoleChangeNotifier
}

// NewAccountService constructs an AccountService. Side-effect ports (sessions/mfa/publisher/revoker/roleAlerts)
// may be nil in standalone unit tests.
func NewAccountService(
	users idrepo.UserRepository,
	uow sharedport.PolicyUnitOfWork,
	ac *idsvc.AccessControlService,
	passwords *idsvc.PasswordPolicyService,
	hasher idport.PasswordHasher,
	sessions SessionCleaner,
	mfa MFACleaner,
	publisher PolicyPublisher,
	revoker DeviceRevoker,
	roleAlerts RoleChangeNotifier,
) *AccountService {
	return &AccountService{
		users:      users,
		uow:        uow,
		ac:         ac,
		passwords:  passwords,
		hasher:     hasher,
		sessions:   sessions,
		mfa:        mfa,
		publisher:  publisher,
		revoker:    revoker,
		roleAlerts: roleAlerts,
	}
}

// BootstrapAdmin creates the initial local super administrator or migrates legacy admin privileges.
func (s *AccountService) BootstrapAdmin(ctx context.Context, username, password string) error {
	accessVersion, err := s.users.AccessVersion(ctx)
	if err != nil {
		return err
	}
	if accessVersion >= 1 {
		return nil
	}
	existingUsers, err := s.users.ListUsers(ctx)
	if err != nil {
		return err
	}
	if len(existingUsers) > 0 && slices.ContainsFunc(existingUsers, func(u idmodel.User) bool { return u.Admin }) {
		return s.uow.WithinPolicyTx(ctx, "system", "access.migrate", func(txCtx context.Context) error {
			ver, err := s.users.AccessVersion(txCtx)
			if err != nil || ver >= 1 {
				return err
			}
			users, err := s.users.ListUsers(txCtx)
			if err != nil {
				return err
			}
			hashes, err := s.users.PasswordHashes(txCtx)
			if err != nil {
				return err
			}
			id := "local:" + strings.ToLower(username)
			idx := slices.IndexFunc(users, func(u idmodel.User) bool {
				return u.ID == id && u.Admin && u.Enabled && !u.Deleted && u.Source == "" && hashes[id] != ""
			})
			if idx < 0 {
				return iderr.ErrInvalidRoleChange.WithMessage("权限升级需要有效的本地 admin 管理员，请先恢复该账号")
			}
			for i := range users {
				users[i].SuperAdmin = false
				users[i].Modules = nil
			}
			users[idx].SuperAdmin = true
			if err := s.users.SaveUsers(txCtx, users); err != nil {
				return err
			}
			return s.users.SetAccessVersion(txCtx, 1)
		})
	}

	user, err := s.passwords.BuildLocalAccount(username, "管理员")
	if err != nil {
		return err
	}
	if err := s.passwords.ValidateLocalPassword(password); err != nil {
		return err
	}
	hash, err := s.hasher.Hash(password)
	if err != nil {
		return err
	}
	user.Admin, user.SuperAdmin = true, true
	return s.uow.WithinPolicyTx(ctx, "system", "local-user.bootstrap "+user.ID, func(txCtx context.Context) error {
		ver, err := s.users.AccessVersion(txCtx)
		if err != nil || ver >= 1 {
			return err
		}
		existing, found, err := s.users.FindByID(txCtx, user.ID)
		if err != nil {
			return err
		}
		if found {
			existingHash, err := s.users.PasswordHash(txCtx, user.ID)
			if err != nil {
				return err
			}
			if existingHash != "" {
				return iderr.ErrAccountExists.WithMessage("初始化管理员账号名与已有账号冲突")
			}
			existing.Admin = true
			existing.SuperAdmin = true
			existing.Enabled = true
			if err := s.users.SaveUser(txCtx, existing); err != nil {
				return err
			}
		} else if err := s.users.SaveUser(txCtx, user); err != nil {
			return err
		}
		if err := s.users.SetPasswordHash(txCtx, user.ID, hash); err != nil {
			return err
		}
		return s.users.SetAccessVersion(txCtx, 1)
	})
}

// CreateAccount creates a local VPN account and its bcrypt credential atomically, clearing stale MFA if recreated.
func (s *AccountService) CreateAccount(ctx context.Context, actorID string, cmd command.CreateAccountCommand) (idmodel.User, error) {
	user, err := s.passwords.BuildLocalAccount(cmd.Username, cmd.DisplayName)
	if err != nil {
		return idmodel.User{}, err
	}
	user.MustChangePassword = cmd.MustChangePassword
	if err := s.passwords.ValidateLocalPassword(cmd.Password); err != nil {
		return idmodel.User{}, err
	}
	hash, err := s.hasher.Hash(cmd.Password)
	if err != nil {
		return idmodel.User{}, err
	}
	err = s.uow.WithinPolicyTx(ctx, actorID, "local-user.create "+user.ID, func(txCtx context.Context) error {
		if existing, found, err := s.users.FindByID(txCtx, user.ID); err != nil {
			return err
		} else if found && !existing.Deleted {
			return iderr.ErrAccountExists
		}
		hasDevices, err := s.users.HasUnrevokedDevices(txCtx, user.ID)
		if err != nil {
			return err
		}
		if hasDevices {
			return iderr.ErrDeviceRevoking
		}
		if err := s.users.RemoveDeletedLocalUser(txCtx, user.ID); err != nil {
			return err
		}
		if err := s.users.SaveUser(txCtx, user); err != nil {
			return err
		}
		return s.users.SetPasswordHash(txCtx, user.ID, hash)
	})
	if err != nil {
		return idmodel.User{}, wrapIdentityTxError(err)
	}
	if s.mfa != nil {
		_ = s.mfa.DeleteUserMFA(ctx, user.ID)
	}
	return user, nil
}

// AuthenticateLocal verifies username/password using constant-cost bcrypt comparison.
func (s *AccountService) AuthenticateLocal(ctx context.Context, username, password string) (idmodel.User, error) {
	id := "local:" + strings.ToLower(strings.TrimSpace(username))
	hash, err := s.users.PasswordHash(ctx, id)
	if err != nil {
		return idmodel.User{}, err
	}
	if hash == "" {
		s.hasher.VerifyDummy(password)
		return idmodel.User{}, iderr.ErrInvalidCredentials
	}
	if !s.hasher.Verify(hash, password) {
		return idmodel.User{}, iderr.ErrInvalidCredentials
	}
	user, found, err := s.users.FindByID(ctx, id)
	if err != nil {
		return idmodel.User{}, err
	}
	if !found || user.Source != "" || !user.Enabled || user.Deleted {
		return idmodel.User{}, iderr.ErrInvalidCredentials
	}
	return user, nil
}

// SetAdminModules replaces an ordinary administrator's explicit module grants (super-admin only).
func (s *AccountService) SetAdminModules(
	ctx context.Context,
	actor valueobject.Actor,
	targetID string,
	modules []idmodel.Module,
) error {
	err := s.uow.WithinPolicyTx(ctx, actor.ID, fmt.Sprintf("user.modules %s %v", targetID, modules), func(txCtx context.Context) error {
		actorUser, _, err := s.users.FindByID(txCtx, actor.ID)
		if err != nil {
			return err
		}
		target, found, err := s.users.FindByID(txCtx, targetID)
		if err != nil {
			return err
		}
		if !found || target.Deleted {
			return iderr.ErrAccountNotFound
		}
		validated, err := s.ac.ValidateModuleGrant(actorUser, target, modules)
		if err != nil {
			return err
		}
		target.Modules = validated
		return s.users.SaveUser(txCtx, target)
	})
	if err != nil {
		return wrapIdentityTxError(err)
	}
	if s.roleAlerts != nil {
		s.roleAlerts.NotifyAdminRoleChanged(
			ctx,
			"管理员模块权限变更",
			"操作人："+actor.Username+"；目标账号："+targetID,
			"modules-"+targetID,
			actor.Username,
		)
	}
	return nil
}

// UpdateAccount updates account enabled state and/or ordinary admin role, then cascades session cleanup,
// role alerts, gateway publication, and device revocation.
func (s *AccountService) UpdateAccount(
	ctx context.Context,
	actor valueobject.Actor,
	targetID string,
	cmd command.UpdateAccountCommand,
) error {
	action := "user.update " + targetID
	if cmd.Enabled != nil {
		action += fmt.Sprintf(" enabled=%t", *cmd.Enabled)
	}
	if cmd.Admin != nil {
		action += fmt.Sprintf(" admin=%t", *cmd.Admin)
	}
	err := s.uow.WithinPolicyTx(ctx, actor.ID, action, func(txCtx context.Context) error {
		actorUser, _, err := s.users.FindByID(txCtx, actor.ID)
		if err != nil {
			return err
		}
		target, found, err := s.users.FindByID(txCtx, targetID)
		if err != nil {
			return err
		}
		if !found || target.Deleted {
			return iderr.ErrAccountNotFound
		}
		if err := s.ac.CanManageAccount(actorUser, target); err != nil {
			return err
		}
		if cmd.Admin != nil {
			if !actorUser.IsSuperAdmin() {
				return iderr.ErrForbidden
			}
			if target.SuperAdmin {
				return iderr.ErrInvalidRoleChange.WithMessage("不能通过普通管理员升降级修改超级管理员")
			}
		}
		if cmd.Enabled != nil && *cmd.Enabled && target.SourceDisabled {
			return iderr.ErrSourceDisabled
		}
		if cmd.Enabled != nil && !*cmd.Enabled {
			allUsers, err := s.users.ListUsers(txCtx)
			if err != nil {
				return err
			}
			hashes, err := s.users.PasswordHashes(txCtx)
			if err != nil {
				return err
			}
			if err := s.ac.PreserveSuperAdmin(target, allUsers, hashes); err != nil {
				return err
			}
		}
		if cmd.Admin != nil {
			if target.Admin != *cmd.Admin {
				target.Modules = nil
			}
			target.Admin = *cmd.Admin
		}
		if cmd.Enabled != nil {
			target.Enabled = *cmd.Enabled
		}
		if err := s.users.SaveUser(txCtx, target); err != nil {
			return err
		}
		if !target.Enabled {
			return s.users.DisableUserDevices(txCtx, targetID)
		}
		return nil
	})
	if err != nil {
		return wrapIdentityTxError(err)
	}

	if cmd.Enabled != nil && !*cmd.Enabled {
		if s.sessions != nil {
			_ = s.sessions.DeleteUserSessions(ctx, targetID)
		}
		if s.mfa != nil {
			s.mfa.DeleteUserChallenges(ctx, targetID)
		}
	}
	if cmd.Admin != nil && s.roleAlerts != nil {
		roleLabel := "取消管理员角色"
		if *cmd.Admin {
			roleLabel = "设为普通管理员"
		}
		s.roleAlerts.NotifyAdminRoleChanged(
			ctx,
			"管理员角色发生变更",
			fmt.Sprintf("操作人：%s；目标账号：%s；变更：%s", actor.Username, targetID, roleLabel),
			"role-"+targetID,
			actor.Username,
		)
	}
	if s.publisher != nil {
		if err := s.publisher.Publish(ctx); err != nil {
			return sharederr.ErrUpstream.WithMessageWrap(err.Error(), err)
		}
	}
	if s.revoker != nil {
		deviceIDs, err := s.users.ListPendingRevocationDeviceIDs(ctx, targetID)
		if err != nil {
			return err
		}
		var revokeErrs []error
		for _, devID := range deviceIDs {
			if err := s.revoker.Revoke(ctx, devID, actor.ID); err != nil {
				revokeErrs = append(revokeErrs, err)
			}
		}
		if err := stderrors.Join(revokeErrs...); err != nil {
			return sharederr.ErrUpstream.WithMessageWrap(err.Error(), err)
		}
	}
	return nil
}

// DeleteUser tombstones an account, revokes sessions/MFA, publishes policy, and revokes remaining credentials.
func (s *AccountService) DeleteUser(ctx context.Context, actorID, targetID string) error {
	err := s.uow.WithinPolicyTx(ctx, actorID, "user.delete "+targetID, func(txCtx context.Context) error {
		actorUser, _, err := s.users.FindByID(txCtx, actorID)
		if err != nil {
			return err
		}
		target, found, err := s.users.FindByID(txCtx, targetID)
		if err != nil {
			return err
		}
		if !found {
			return iderr.ErrAccountNotFound
		}
		if err := s.ac.CanManageAccount(actorUser, target); err != nil {
			return err
		}
		allUsers, err := s.users.ListUsers(txCtx)
		if err != nil {
			return err
		}
		hashes, err := s.users.PasswordHashes(txCtx)
		if err != nil {
			return err
		}
		if err := s.ac.PreserveSuperAdmin(target, allUsers, hashes); err != nil {
			return err
		}
		target.Deleted = true
		target.Enabled = false
		target.Admin = false
		target.SuperAdmin = false
		target.Modules = nil
		if err := s.users.SaveUser(txCtx, target); err != nil {
			return err
		}
		return s.users.DeleteUserArtifacts(txCtx, targetID)
	})
	if err != nil {
		return wrapIdentityTxError(err)
	}

	if s.sessions != nil {
		_ = s.sessions.DeleteUserSessions(ctx, targetID)
	}
	if s.mfa != nil {
		if err := s.mfa.DeleteUserMFA(ctx, targetID); err != nil {
			return err
		}
	}
	if s.publisher != nil {
		if err := s.publisher.Publish(ctx); err != nil {
			return sharederr.ErrUpstream.WithMessageWrap(err.Error(), err)
		}
	}
	if s.revoker != nil {
		deviceIDs, err := s.users.ListUnrevokedDeviceIDs(ctx, targetID)
		if err != nil {
			return err
		}
		var revokeErrs []error
		for _, devID := range deviceIDs {
			if err := s.revoker.Revoke(ctx, devID, actorID); err != nil {
				revokeErrs = append(revokeErrs, err)
			}
		}
		if err := stderrors.Join(revokeErrs...); err != nil {
			return sharederr.ErrUpstream.WithMessageWrap(err.Error(), err)
		}
	}
	return nil
}

// ResetPassword replaces a local user's password and clears all existing sessions and MFA challenges.
func (s *AccountService) ResetPassword(ctx context.Context, actorID, targetID, password string, mustChange bool) error {
	if err := s.passwords.ValidateLocalPassword(password); err != nil {
		return err
	}
	hash, err := s.hasher.Hash(password)
	if err != nil {
		return err
	}
	err = s.uow.WithinPolicyTx(ctx, actorID, "local-user.password "+targetID, func(txCtx context.Context) error {
		actorUser, _, err := s.users.FindByID(txCtx, actorID)
		if err != nil {
			return err
		}
		target, found, err := s.users.FindByID(txCtx, targetID)
		if err != nil {
			return err
		}
		if err := s.ac.CanManageAccount(actorUser, target); err != nil {
			return err
		}
		if !found || target.Source != "" || target.Deleted {
			return iderr.ErrAccountNotFound.WithMessage("本地账号不存在")
		}
		target.MustChangePassword = mustChange
		if err := s.users.SaveUser(txCtx, target); err != nil {
			return err
		}
		return s.users.SetPasswordHash(txCtx, targetID, hash)
	})
	if err != nil {
		return wrapIdentityTxError(err)
	}
	if s.sessions != nil {
		_ = s.sessions.DeleteUserSessions(ctx, targetID)
	}
	if s.mfa != nil {
		s.mfa.DeleteUserChallenges(ctx, targetID)
	}
	return nil
}

// ChangeOwnPassword verifies currentPassword, updates a local account's password, clears MustChangePassword,
// and returns the new password hash for atomic session rotation.
func (s *AccountService) ChangeOwnPassword(ctx context.Context, userID, currentPassword, newPassword string) (string, error) {
	if newPassword == currentPassword {
		return "", iderr.ErrInvalidPassword.WithMessage("新密码不能与当前密码相同")
	}
	if err := s.passwords.ValidateLocalPassword(newPassword); err != nil {
		return "", err
	}
	newHash, err := s.hasher.Hash(newPassword)
	if err != nil {
		return "", err
	}
	err = s.uow.WithinPolicyTx(ctx, userID, "account.password.change", func(txCtx context.Context) error {
		user, found, err := s.users.FindByID(txCtx, userID)
		if err != nil {
			return err
		}
		if !found || user.Deleted {
			return iderr.ErrAccountNotFound
		}
		currentHash, err := s.users.PasswordHash(txCtx, userID)
		if err != nil {
			return err
		}
		if user.Source != "" || currentHash == "" {
			return iderr.ErrInvalidAccount.WithMessage("仅本地账号支持在平台内修改密码")
		}
		if !user.Enabled || user.SourceDisabled {
			return iderr.ErrInvalidAccount.WithMessage("账号已被停用")
		}
		if !s.hasher.Verify(currentHash, currentPassword) {
			return iderr.ErrCurrentPasswordWrong
		}
		user.MustChangePassword = false
		if err := s.users.SaveUser(txCtx, user); err != nil {
			return err
		}
		return s.users.SetPasswordHash(txCtx, userID, newHash)
	})
	if err != nil {
		return "", wrapIdentityTxError(err)
	}
	return newHash, nil
}

func wrapIdentityTxError(err error) error {
	if err == nil {
		return nil
	}
	var de *sharederr.DomainError
	if stderrors.As(err, &de) {
		return err
	}
	return sharederr.ErrValidation.WithMessageWrap(err.Error(), err)
}
