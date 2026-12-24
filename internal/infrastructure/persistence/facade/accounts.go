package facade

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"unicode/utf8"

	"golang.org/x/crypto/bcrypt"

	domain "github.com/goairix/openvpn/internal/infrastructure/persistence/statedoc"
)

// ErrLogin is shared by unknown, disabled and incorrectly authenticated accounts.
var ErrLogin = errors.New("账号或密码错误")

// dummyHash keeps an unknown username on the same bcrypt comparison path.
const dummyHash = "$2a$10$C6UzMDM.H6dfI/f/IKcEe.5UjXN3tiKqLuFt7Xa3F5SjDLqLMnRSe"

func localAccount(username, displayName string) (domain.User, error) {
	username, displayName = strings.TrimSpace(username), strings.TrimSpace(displayName)
	if !usernamePattern.MatchString(username) || displayName == "" || len(displayName) > 256 {
		return domain.User{}, fmt.Errorf("账号名或显示名称无效")
	}
	return domain.User{ID: "local:" + strings.ToLower(username), Username: username, DisplayName: displayName, Enabled: true}, nil
}

// ValidateLocalPassword applies the same policy to setup, account creation and password resets.
func ValidateLocalPassword(password string) error {
	if utf8.RuneCountInString(password) < 8 {
		return errors.New("本地密码至少需要 8 个字符")
	}
	// bcrypt accepts at most 72 bytes, including multi-byte characters.
	if len(password) > 72 {
		return errors.New("本地密码最多支持 72 字节")
	}
	return nil
}

func passwordHash(password string) (string, error) {
	if err := ValidateLocalPassword(password); err != nil {
		return "", err
	}
	hash, err := bcrypt.GenerateFromPassword([]byte(password), bcrypt.DefaultCost)
	return string(hash), err
}

// BootstrapAdmin creates the first local administrator, or initializes a legacy local account.
func (s *Service) BootstrapAdmin(ctx context.Context, username, password string) error {
	state, err := s.State(ctx)
	if err != nil {
		return err
	}
	if state.AccessVersion >= 1 {
		return nil
	}
	if len(state.Users) > 0 && slices.ContainsFunc(state.Users, func(u domain.User) bool { return u.Admin }) {
		return s.Update(ctx, "system", "access.migrate", func(state *domain.State) error {
			if state.AccessVersion >= 1 {
				return nil
			}
			id := "local:" + strings.ToLower(username)
			index := slices.IndexFunc(state.Users, func(u domain.User) bool {
				return u.ID == id && u.Admin && u.Enabled && !u.Deleted && u.Source == "" && state.PasswordHashes[id] != ""
			})
			if index < 0 {
				return errors.New("权限升级需要有效的本地 admin 管理员，请先恢复该账号")
			}
			for i := range state.Users {
				state.Users[i].SuperAdmin = false
				state.Users[i].Modules = nil
			}
			state.Users[index].SuperAdmin = true
			state.AccessVersion = 1
			return nil
		})
	}

	user, err := localAccount(username, "管理员")
	if err != nil {
		return err
	}
	hash, err := passwordHash(password)
	if err != nil {
		return err
	}
	user.Admin, user.SuperAdmin = true, true
	return s.Update(ctx, "system", "local-user.bootstrap "+user.ID, func(state *domain.State) error {
		if state.AccessVersion >= 1 {
			return nil
		}
		index := slices.IndexFunc(state.Users, func(u domain.User) bool { return u.ID == user.ID })
		if index >= 0 {
			if state.PasswordHashes[user.ID] != "" {
				return fmt.Errorf("初始化管理员账号名与已有账号冲突")
			}
			state.Users[index].Admin = true
			state.Users[index].SuperAdmin = true
			state.Users[index].Enabled = true
		} else {
			state.Users = append(state.Users, user)
		}
		setHash(state, user.ID, hash)
		state.AccessVersion = 1
		return nil
	})
}

// CreateAccount creates a local VPN account and its login credentials in one transaction.
func (s *Service) CreateAccount(ctx context.Context, actor, username, displayName, password string) (domain.User, error) {
	return s.CreateAccountWithOptions(ctx, actor, username, displayName, password, false)
}

// CreateAccountWithOptions creates a local VPN account with an optional forced initial password change.
func (s *Service) CreateAccountWithOptions(ctx context.Context, actor, username, displayName, password string, mustChange bool) (domain.User, error) {
	user, err := localAccount(username, displayName)
	if err != nil {
		return domain.User{}, err
	}
	user.MustChangePassword = mustChange
	hash, err := passwordHash(password)
	if err != nil {
		return domain.User{}, err
	}
	err = s.Update(ctx, actor, "local-user.create "+user.ID, func(state *domain.State) error {
		if slices.ContainsFunc(state.Users, func(u domain.User) bool { return u.ID == user.ID && !u.Deleted }) {
			return fmt.Errorf("本地账号已存在")
		}
		if slices.ContainsFunc(state.Devices, func(d domain.Device) bool { return d.UserID == user.ID && !d.Revoked }) {
			return fmt.Errorf("旧凭证正在吊销，请稍后重试")
		}
		state.Users = slices.DeleteFunc(state.Users, func(u domain.User) bool { return u.ID == user.ID && u.Deleted })
		state.Users = append(state.Users, user)
		setHash(state, user.ID, hash)
		return nil
	})
	return user, err
}

// AuthenticateLocal verifies a local account password and checks its current status.
func (s *Service) AuthenticateLocal(ctx context.Context, username, password string) (domain.User, error) {
	state, err := s.State(ctx)
	if err != nil {
		return domain.User{}, err
	}
	id := "local:" + strings.ToLower(strings.TrimSpace(username))
	hash := state.PasswordHashes[id]
	if hash == "" {
		hash = dummyHash
	}
	if err := bcrypt.CompareHashAndPassword([]byte(hash), []byte(password)); err != nil {
		return domain.User{}, ErrLogin
	}
	for _, user := range state.Users {
		if user.ID == id && user.Source == "" && user.Enabled && state.PasswordHashes[id] != "" {
			return user, nil
		}
	}
	return domain.User{}, ErrLogin
}

// ResetPassword replaces a local password and invalidates sessions holding the previous hash.
func (s *Service) ResetPassword(ctx context.Context, actor, id, password string) error {
	return s.ResetPasswordWithOptions(ctx, actor, id, password, false)
}

// ResetPasswordWithOptions replaces a local password and optionally forces a password change on next login.
func (s *Service) ResetPasswordWithOptions(ctx context.Context, actor, id, password string, mustChange bool) error {
	hash, err := passwordHash(password)
	if err != nil {
		return err
	}
	return s.Update(ctx, actor, "local-user.password "+id, func(state *domain.State) error {
		if err := state.CanManageAccount(actor, state.User(id)); err != nil {
			return err
		}
		index := slices.IndexFunc(state.Users, func(u domain.User) bool { return u.ID == id && u.Source == "" && !u.Deleted })
		if index < 0 {
			return fmt.Errorf("本地账号不存在")
		}
		state.Users[index].MustChangePassword = mustChange
		setHash(state, id, hash)
		return nil
	})
}

// ErrCurrentPassword indicates that a self-service password change supplied an incorrect current password.
var ErrCurrentPassword = errors.New("当前密码错误")

// ChangeOwnPassword updates a local account's password after verifying currentPassword, clears MustChangePassword,
// and returns the new password hash for atomic session rotation.
func (s *Service) ChangeOwnPassword(ctx context.Context, userID, currentPassword, newPassword string) (string, error) {
	if newPassword == currentPassword {
		return "", errors.New("新密码不能与当前密码相同")
	}
	newHash, err := passwordHash(newPassword)
	if err != nil {
		return "", err
	}
	err = s.Update(ctx, userID, "account.password.change", func(state *domain.State) error {
		index := slices.IndexFunc(state.Users, func(u domain.User) bool { return u.ID == userID && !u.Deleted })
		if index < 0 {
			return errors.New("账号不存在")
		}
		user := &state.Users[index]
		if user.Source != "" || state.PasswordHashes[userID] == "" {
			return errors.New("仅本地账号支持在平台内修改密码")
		}
		if !user.Enabled || user.SourceDisabled {
			return errors.New("账号已被停用")
		}
		if err := bcrypt.CompareHashAndPassword([]byte(state.PasswordHashes[userID]), []byte(currentPassword)); err != nil {
			return ErrCurrentPassword
		}
		setHash(state, userID, newHash)
		user.MustChangePassword = false
		return nil
	})
	if err != nil {
		return "", err
	}
	return newHash, nil
}

func setHash(state *domain.State, id, hash string) {
	if state.PasswordHashes == nil {
		state.PasswordHashes = make(map[string]string)
	}
	state.PasswordHashes[id] = hash
}
