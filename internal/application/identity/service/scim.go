package service

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"regexp"
	"slices"
	"strings"

	idmodel "github.com/goairix/openvpn/internal/domain/identity/model"
	idrepo "github.com/goairix/openvpn/internal/domain/identity/repository"
	sharederr "github.com/goairix/openvpn/internal/domain/shared/errors"
	sharedport "github.com/goairix/openvpn/internal/domain/shared/port"
)

const (
	scimSchemaUser         = "urn:ietf:params:scim:schemas:core:2.0:User"
	scimSchemaGroup        = "urn:ietf:params:scim:schemas:core:2.0:Group"
	scimSchemaListResponse = "urn:ietf:params:scim:api:messages:2.0:ListResponse"
)

var (
	scimSourcePattern = regexp.MustCompile(`^[a-zA-Z0-9_-]{2,48}$`)
	scimFilterEq      = regexp.MustCompile(`(?i)^\s*(userName|externalId|displayName)\s+eq\s+"([^"]*)"\s*$`)
)

// SCIMService implements SCIM 2.0 (RFC 7643/7644) inbound user and group provisioning with strict source isolation.
type SCIMService struct {
	repo      idrepo.SCIMRepository
	uow       sharedport.PolicyUnitOfWork
	ids       sharedport.IDGenerator
	sessions  SessionCleaner
	mfa       MFACleaner
	publisher PolicyPublisher
	revoker   DeviceRevoker
}

// NewSCIMService constructs a SCIMService.
func NewSCIMService(
	repo idrepo.SCIMRepository,
	uow sharedport.PolicyUnitOfWork,
	ids sharedport.IDGenerator,
	sessions SessionCleaner,
	mfa MFACleaner,
	publisher PolicyPublisher,
	revoker DeviceRevoker,
) *SCIMService {
	return &SCIMService{
		repo:      repo,
		uow:       uow,
		ids:       ids,
		sessions:  sessions,
		mfa:       mfa,
		publisher: publisher,
		revoker:   revoker,
	}
}

func hashSCIMToken(raw string) string {
	sum := sha256.Sum256([]byte(raw))
	return hex.EncodeToString(sum[:])
}

func toSCIMConfigView(cfg idmodel.SCIMConfig) idmodel.SCIMConfigView {
	return idmodel.SCIMConfigView{
		Enabled:     cfg.Enabled,
		SourceID:    cfg.EffectiveSourceID(),
		HasToken:    cfg.TokenHash != "",
		TokenPrefix: cfg.TokenPrefix,
		Endpoint:    "/scim/v2",
	}
}

// ReadConfig returns sanitized SCIM 2.0 settings for the admin UI.
func (s *SCIMService) ReadConfig(ctx context.Context) (idmodel.SCIMConfigView, error) {
	cfg, err := s.repo.ReadSCIMConfig(ctx)
	if err != nil {
		return idmodel.SCIMConfigView{}, err
	}
	return toSCIMConfigView(cfg), nil
}

// SaveConfig updates SCIM enabled state and source ID without exposing or altering existing token hash.
func (s *SCIMService) SaveConfig(ctx context.Context, actorID string, enabled bool, sourceID string) (idmodel.SCIMConfigView, error) {
	cur, err := s.repo.ReadSCIMConfig(ctx)
	if err != nil {
		return idmodel.SCIMConfigView{}, err
	}
	src := strings.TrimSpace(sourceID)
	if src == "" {
		src = cur.EffectiveSourceID()
	}
	if !scimSourcePattern.MatchString(src) || src == "local" || src == "ldap" {
		return idmodel.SCIMConfigView{}, sharederr.ErrValidation.WithMessage("SCIM 来源标识无效或与保留名称冲突")
	}
	if enabled && cur.TokenHash == "" {
		return idmodel.SCIMConfigView{}, sharederr.ErrValidation.WithMessage("启用 SCIM 2.0 前请先生成 Bearer 认证令牌")
	}
	cur.Enabled = enabled
	cur.SourceID = src
	if err := s.uow.WithinPolicyTx(ctx, actorID, fmt.Sprintf("scim.configure enabled=%v source=%s", enabled, src), func(txCtx context.Context) error {
		return s.repo.SaveSCIMConfig(txCtx, cur)
	}); err != nil {
		return idmodel.SCIMConfigView{}, err
	}
	return toSCIMConfigView(cur), nil
}

// RotateToken generates a new SCIM 2.0 Bearer token, saves its SHA-256 hash, and returns plaintext once.
func (s *SCIMService) RotateToken(ctx context.Context, actorID string) (idmodel.SCIMTokenIssued, error) {
	cur, err := s.repo.ReadSCIMConfig(ctx)
	if err != nil {
		return idmodel.SCIMTokenIssued{}, err
	}
	secretHex, err := s.ids.NewHex(24)
	if err != nil {
		return idmodel.SCIMTokenIssued{}, err
	}
	raw := idmodel.SCIMTokenPrefix + secretHex
	cur.SourceID = cur.EffectiveSourceID()
	cur.TokenPrefix = raw[:min(16, len(raw))]
	cur.TokenHash = hashSCIMToken(raw)
	if err := s.uow.WithinPolicyTx(ctx, actorID, "scim.token.rotate", func(txCtx context.Context) error {
		return s.repo.SaveSCIMConfig(txCtx, cur)
	}); err != nil {
		return idmodel.SCIMTokenIssued{}, err
	}
	return idmodel.SCIMTokenIssued{
		Token:  raw,
		Config: toSCIMConfigView(cur),
	}, nil
}

// Authenticate verifies an inbound SCIM 2.0 Bearer token in constant time.
func (s *SCIMService) Authenticate(ctx context.Context, rawToken string) (string, bool, error) {
	cfg, err := s.repo.ReadSCIMConfig(ctx)
	if err != nil {
		return "", false, err
	}
	if !cfg.Enabled || cfg.TokenHash == "" {
		return "", false, nil
	}
	digest := hashSCIMToken(strings.TrimSpace(rawToken))
	if subtle.ConstantTimeCompare([]byte(cfg.TokenHash), []byte(digest)) != 1 {
		return "", false, nil
	}
	return cfg.EffectiveSourceID(), true, nil
}

func scimKey(source, extID string) string {
	return "directory:" + source + ":" + base64.RawURLEncoding.EncodeToString([]byte(extID))
}

func toSCIMUser(u idmodel.User) idmodel.SCIMUser {
	active := u.Enabled && !u.SourceDisabled && !u.Deleted
	return idmodel.SCIMUser{
		Schemas:     []string{scimSchemaUser},
		ID:          u.ID,
		ExternalID:  u.ExternalID,
		UserName:    u.Username,
		DisplayName: u.DisplayName,
		Name:        &idmodel.SCIMName{Formatted: u.DisplayName},
		Active:      &active,
		Meta:        &idmodel.SCIMMeta{ResourceType: "User", Location: "/scim/v2/Users/" + u.ID},
	}
}

func resolveSCIMDisplayName(req idmodel.SCIMUser) string {
	if s := strings.TrimSpace(req.DisplayName); s != "" {
		return s
	}
	if req.Name != nil {
		if s := strings.TrimSpace(req.Name.Formatted); s != "" {
			return s
		}
		joined := strings.TrimSpace(strings.TrimSpace(req.Name.GivenName) + " " + strings.TrimSpace(req.Name.FamilyName))
		if joined != "" {
			return joined
		}
	}
	return strings.TrimSpace(req.UserName)
}

// ListUsers implements GET /scim/v2/Users.
func (s *SCIMService) ListUsers(ctx context.Context, source, filter string, startIndex, count int) (idmodel.SCIMListResponse, error) {
	st, err := s.repo.ReadDirectoryState(ctx)
	if err != nil {
		return idmodel.SCIMListResponse{}, err
	}
	var field, want string
	if m := scimFilterEq.FindStringSubmatch(filter); len(m) == 3 {
		field = strings.ToLower(m[1])
		want = m[2]
	}
	matched := make([]idmodel.SCIMUser, 0)
	for _, u := range st.Users {
		if u.Source != source || u.Deleted {
			continue
		}
		if field != "" {
			switch field {
			case "username":
				if !strings.EqualFold(u.Username, want) {
					continue
				}
			case "externalid":
				if u.ExternalID != want {
					continue
				}
			case "displayname":
				if !strings.EqualFold(u.DisplayName, want) {
					continue
				}
			}
		}
		matched = append(matched, toSCIMUser(u))
	}
	return paginateSCIM(matched, startIndex, count), nil
}

// GetUser implements GET /scim/v2/Users/{id}.
func (s *SCIMService) GetUser(ctx context.Context, source, id string) (idmodel.SCIMUser, error) {
	st, err := s.repo.ReadDirectoryState(ctx)
	if err != nil {
		return idmodel.SCIMUser{}, err
	}
	for _, u := range st.Users {
		if u.ID == id && u.Source == source && !u.Deleted {
			return toSCIMUser(u), nil
		}
	}
	return idmodel.SCIMUser{}, sharederr.ErrNotFound.WithMessage("SCIM user not found")
}

// CreateUser implements POST /scim/v2/Users (strictly non-admin, never overwrites local accounts).
func (s *SCIMService) CreateUser(ctx context.Context, source string, req idmodel.SCIMUser) (idmodel.SCIMUser, error) {
	username := strings.TrimSpace(req.UserName)
	if username == "" {
		return idmodel.SCIMUser{}, sharederr.ErrValidation.WithMessage("userName is required")
	}
	extID := strings.TrimSpace(req.ExternalID)
	if extID == "" {
		idHex, err := s.ids.NewHex(8)
		if err != nil {
			return idmodel.SCIMUser{}, err
		}
		extID = "scim-" + idHex
	}
	active := true
	if req.Active != nil {
		active = *req.Active
	}
	internalID := scimKey(source, extID)
	var created idmodel.User
	err := s.uow.WithinPolicyTx(ctx, "scim:"+source, "scim.user.create "+internalID, func(txCtx context.Context) error {
		st, err := s.repo.ReadDirectoryState(txCtx)
		if err != nil {
			return err
		}
		for _, u := range st.Users {
			if u.ID == internalID {
				return sharederr.ErrConflict.WithMessage("SCIM user already exists")
			}
			if u.Source == source && !u.Deleted && strings.EqualFold(u.Username, username) {
				return sharederr.ErrConflict.WithMessage("duplicate SCIM userName")
			}
		}
		created = idmodel.User{
			ID:             internalID,
			Username:       username,
			DisplayName:    resolveSCIMDisplayName(req),
			Admin:          false, // SCIM NEVER grants admin privileges.
			SuperAdmin:     false,
			Source:         source,
			ExternalID:     extID,
			Enabled:        active,
			SourceDisabled: !active,
		}
		st.Users = append(st.Users, created)
		return s.repo.ApplySCIMState(txCtx, st, nil)
	})
	if err != nil {
		return idmodel.SCIMUser{}, err
	}
	if s.publisher != nil {
		_ = s.publisher.Publish(ctx)
	}
	return toSCIMUser(created), nil
}

// ReplaceUser implements PUT /scim/v2/Users/{id}.
func (s *SCIMService) ReplaceUser(ctx context.Context, source, id string, req idmodel.SCIMUser) (idmodel.SCIMUser, error) {
	username := strings.TrimSpace(req.UserName)
	if username == "" {
		return idmodel.SCIMUser{}, sharederr.ErrValidation.WithMessage("userName is required")
	}
	active := true
	if req.Active != nil {
		active = *req.Active
	}
	return s.mutateUser(ctx, source, id, "scim.user.update "+id, func(u *idmodel.User) bool {
		wasActive := u.Enabled && !u.SourceDisabled
		u.Username = username
		u.DisplayName = resolveSCIMDisplayName(req)
		if ext := strings.TrimSpace(req.ExternalID); ext != "" {
			u.ExternalID = ext
		}
		u.Enabled = active
		u.SourceDisabled = !active
		return wasActive && !active
	})
}

// PatchUser implements RFC 7644 PATCH /scim/v2/Users/{id}.
func (s *SCIMService) PatchUser(ctx context.Context, source, id string, patch idmodel.SCIMPatchRequest) (idmodel.SCIMUser, error) {
	return s.mutateUser(ctx, source, id, "scim.user.patch "+id, func(u *idmodel.User) bool {
		wasActive := u.Enabled && !u.SourceDisabled
		for _, op := range patch.Operations {
			verb := strings.ToLower(strings.TrimSpace(op.Op))
			if verb != "replace" && verb != "add" {
				continue
			}
			path := strings.ToLower(strings.TrimSpace(op.Path))
			applyField := func(k string, v any) {
				switch strings.ToLower(k) {
				case "active":
					if b, ok := v.(bool); ok {
						u.Enabled = b
						u.SourceDisabled = !b
					}
				case "username":
					if str, ok := v.(string); ok && strings.TrimSpace(str) != "" {
						u.Username = strings.TrimSpace(str)
					}
				case "displayname":
					if str, ok := v.(string); ok && strings.TrimSpace(str) != "" {
						u.DisplayName = strings.TrimSpace(str)
					}
				case "externalid":
					if str, ok := v.(string); ok && strings.TrimSpace(str) != "" {
						u.ExternalID = strings.TrimSpace(str)
					}
				}
			}
			if path != "" {
				applyField(path, op.Value)
			} else if obj, ok := op.Value.(map[string]any); ok {
				for k, v := range obj {
					applyField(k, v)
				}
			}
		}
		return wasActive && (!u.Enabled || u.SourceDisabled)
	})
}

func (s *SCIMService) mutateUser(ctx context.Context, source, id, action string, fn func(*idmodel.User) (becameDisabled bool)) (idmodel.SCIMUser, error) {
	var (
		updated        idmodel.User
		becameDisabled bool
	)
	err := s.uow.WithinPolicyTx(ctx, "scim:"+source, action, func(txCtx context.Context) error {
		st, err := s.repo.ReadDirectoryState(txCtx)
		if err != nil {
			return err
		}
		idx := -1
		for i := range st.Users {
			if st.Users[i].ID == id && st.Users[i].Source == source && !st.Users[i].Deleted {
				idx = i
				break
			}
		}
		if idx < 0 {
			return sharederr.ErrNotFound.WithMessage("SCIM user not found")
		}
		if st.Users[idx].Admin {
			return sharederr.ErrForbidden.WithMessage("SCIM cannot modify administrator accounts")
		}
		becameDisabled = fn(&st.Users[idx])
		updated = st.Users[idx]
		var disabled []string
		if becameDisabled {
			disabled = []string{id}
		}
		return s.repo.ApplySCIMState(txCtx, st, disabled)
	})
	if err != nil {
		return idmodel.SCIMUser{}, err
	}
	if becameDisabled {
		s.cleanupDisabledUsers(ctx, []string{id}, "scim:"+source)
	} else if s.publisher != nil {
		_ = s.publisher.Publish(ctx)
	}
	return toSCIMUser(updated), nil
}

// DeleteUser implements DELETE /scim/v2/Users/{id}, marking Deleted and immediately revoking access/devices.
func (s *SCIMService) DeleteUser(ctx context.Context, source, id string) error {
	err := s.uow.WithinPolicyTx(ctx, "scim:"+source, "scim.user.delete "+id, func(txCtx context.Context) error {
		st, err := s.repo.ReadDirectoryState(txCtx)
		if err != nil {
			return err
		}
		idx := -1
		for i := range st.Users {
			if st.Users[i].ID == id && st.Users[i].Source == source && !st.Users[i].Deleted {
				idx = i
				break
			}
		}
		if idx < 0 {
			return sharederr.ErrNotFound.WithMessage("SCIM user not found")
		}
		if st.Users[idx].Admin {
			return sharederr.ErrForbidden.WithMessage("SCIM cannot delete administrator accounts")
		}
		st.Users[idx].Deleted = true
		st.Users[idx].Enabled = false
		st.Users[idx].SourceDisabled = true
		delete(st.Memberships, id)
		return s.repo.ApplySCIMState(txCtx, st, []string{id})
	})
	if err != nil {
		return err
	}
	s.cleanupDisabledUsers(ctx, []string{id}, "scim:"+source)
	return nil
}

func (s *SCIMService) cleanupDisabledUsers(ctx context.Context, userIDs []string, actor string) {
	for _, uid := range userIDs {
		if s.sessions != nil {
			_ = s.sessions.DeleteUserSessions(ctx, uid)
		}
		if s.mfa != nil {
			s.mfa.DeleteUserChallenges(ctx, uid)
		}
	}
	if s.publisher != nil {
		_ = s.publisher.Publish(ctx)
	}
	if s.revoker != nil {
		if devs, err := s.repo.ListActiveDeviceIDsForUsers(ctx, userIDs); err == nil {
			for _, devID := range devs {
				_ = s.revoker.Revoke(ctx, devID, actor)
			}
		}
	}
}

// --- SCIM 2.0 Groups ---

func toSCIMGroup(gid, name string, st idmodel.DirectoryState) idmodel.SCIMGroup {
	members := make([]idmodel.SCIMGroupMember, 0)
	for _, u := range st.Users {
		if u.Deleted {
			continue
		}
		if slices.Contains(st.Memberships[u.ID].Groups, gid) {
			members = append(members, idmodel.SCIMGroupMember{Value: u.ID, Display: u.DisplayName})
		}
	}
	return idmodel.SCIMGroup{
		Schemas:     []string{scimSchemaGroup},
		ID:          gid,
		DisplayName: name,
		Members:     members,
		Meta:        &idmodel.SCIMMeta{ResourceType: "Group", Location: "/scim/v2/Groups/" + gid},
	}
}

// ListGroups implements GET /scim/v2/Groups.
func (s *SCIMService) ListGroups(ctx context.Context, source, filter string, startIndex, count int) (idmodel.SCIMListResponse, error) {
	st, err := s.repo.ReadDirectoryState(ctx)
	if err != nil {
		return idmodel.SCIMListResponse{}, err
	}
	prefix := "directory:" + source + ":"
	var field, want string
	if m := scimFilterEq.FindStringSubmatch(filter); len(m) == 3 {
		field = strings.ToLower(m[1])
		want = m[2]
	}
	gids := make([]string, 0)
	for gid := range st.Groups {
		if strings.HasPrefix(gid, prefix) {
			gids = append(gids, gid)
		}
	}
	slices.Sort(gids)
	matched := make([]idmodel.SCIMGroup, 0, len(gids))
	for _, gid := range gids {
		name := st.Groups[gid]
		if field == "displayname" && !strings.EqualFold(name, want) {
			continue
		}
		matched = append(matched, toSCIMGroup(gid, name, st))
	}
	return paginateSCIM(matched, startIndex, count), nil
}

// GetGroup implements GET /scim/v2/Groups/{id}.
func (s *SCIMService) GetGroup(ctx context.Context, source, gid string) (idmodel.SCIMGroup, error) {
	st, err := s.repo.ReadDirectoryState(ctx)
	if err != nil {
		return idmodel.SCIMGroup{}, err
	}
	if !strings.HasPrefix(gid, "directory:"+source+":") {
		return idmodel.SCIMGroup{}, sharederr.ErrNotFound.WithMessage("SCIM group not found")
	}
	name, ok := st.Groups[gid]
	if !ok {
		return idmodel.SCIMGroup{}, sharederr.ErrNotFound.WithMessage("SCIM group not found")
	}
	return toSCIMGroup(gid, name, st), nil
}

// CreateGroup implements POST /scim/v2/Groups.
func (s *SCIMService) CreateGroup(ctx context.Context, source string, req idmodel.SCIMGroup) (idmodel.SCIMGroup, error) {
	name := strings.TrimSpace(req.DisplayName)
	if name == "" {
		return idmodel.SCIMGroup{}, sharederr.ErrValidation.WithMessage("displayName is required")
	}
	extID := strings.TrimSpace(req.ExternalID)
	if extID == "" {
		idHex, err := s.ids.NewHex(8)
		if err != nil {
			return idmodel.SCIMGroup{}, err
		}
		extID = "grp-" + idHex
	}
	gid := scimKey(source, extID)
	var out idmodel.SCIMGroup
	err := s.uow.WithinPolicyTx(ctx, "scim:"+source, "scim.group.create "+gid, func(txCtx context.Context) error {
		st, err := s.repo.ReadDirectoryState(txCtx)
		if err != nil {
			return err
		}
		if _, exists := st.Groups[gid]; exists {
			return sharederr.ErrConflict.WithMessage("SCIM group already exists")
		}
		st.Groups[gid] = name
		setSCIMGroupMembers(&st, source, gid, req.Members)
		out = toSCIMGroup(gid, name, st)
		return s.repo.ApplySCIMState(txCtx, st, nil)
	})
	if err != nil {
		return idmodel.SCIMGroup{}, err
	}
	if s.publisher != nil {
		_ = s.publisher.Publish(ctx)
	}
	return out, nil
}

// ReplaceGroup implements PUT /scim/v2/Groups/{id}.
func (s *SCIMService) ReplaceGroup(ctx context.Context, source, gid string, req idmodel.SCIMGroup) (idmodel.SCIMGroup, error) {
	name := strings.TrimSpace(req.DisplayName)
	if name == "" {
		return idmodel.SCIMGroup{}, sharederr.ErrValidation.WithMessage("displayName is required")
	}
	if !strings.HasPrefix(gid, "directory:"+source+":") {
		return idmodel.SCIMGroup{}, sharederr.ErrNotFound.WithMessage("SCIM group not found")
	}
	var out idmodel.SCIMGroup
	err := s.uow.WithinPolicyTx(ctx, "scim:"+source, "scim.group.update "+gid, func(txCtx context.Context) error {
		st, err := s.repo.ReadDirectoryState(txCtx)
		if err != nil {
			return err
		}
		if _, ok := st.Groups[gid]; !ok {
			return sharederr.ErrNotFound.WithMessage("SCIM group not found")
		}
		st.Groups[gid] = name
		setSCIMGroupMembers(&st, source, gid, req.Members)
		out = toSCIMGroup(gid, name, st)
		return s.repo.ApplySCIMState(txCtx, st, nil)
	})
	if err != nil {
		return idmodel.SCIMGroup{}, err
	}
	if s.publisher != nil {
		_ = s.publisher.Publish(ctx)
	}
	return out, nil
}

// PatchGroup implements PATCH /scim/v2/Groups/{id}.
func (s *SCIMService) PatchGroup(ctx context.Context, source, gid string, patch idmodel.SCIMPatchRequest) (idmodel.SCIMGroup, error) {
	if !strings.HasPrefix(gid, "directory:"+source+":") {
		return idmodel.SCIMGroup{}, sharederr.ErrNotFound.WithMessage("SCIM group not found")
	}
	var out idmodel.SCIMGroup
	err := s.uow.WithinPolicyTx(ctx, "scim:"+source, "scim.group.patch "+gid, func(txCtx context.Context) error {
		st, err := s.repo.ReadDirectoryState(txCtx)
		if err != nil {
			return err
		}
		if _, ok := st.Groups[gid]; !ok {
			return sharederr.ErrNotFound.WithMessage("SCIM group not found")
		}
		for _, op := range patch.Operations {
			verb := strings.ToLower(strings.TrimSpace(op.Op))
			path := strings.ToLower(strings.TrimSpace(op.Path))
			if path == "displayname" && (verb == "replace" || verb == "add") {
				if str, ok := op.Value.(string); ok && strings.TrimSpace(str) != "" {
					st.Groups[gid] = strings.TrimSpace(str)
				}
				continue
			}
			if strings.HasPrefix(path, "members") {
				switch verb {
				case "replace":
					setSCIMGroupMembers(&st, source, gid, extractMemberValues(op.Value))
				case "add":
					for _, m := range extractMemberValues(op.Value) {
						addSCIMGroupMember(&st, source, gid, m.Value)
					}
				case "remove":
					if target := extractPathFilterValue(op.Path); target != "" {
						removeSCIMGroupMember(&st, gid, target)
					} else {
						for _, m := range extractMemberValues(op.Value) {
							removeSCIMGroupMember(&st, gid, m.Value)
						}
					}
				}
			}
		}
		out = toSCIMGroup(gid, st.Groups[gid], st)
		return s.repo.ApplySCIMState(txCtx, st, nil)
	})
	if err != nil {
		return idmodel.SCIMGroup{}, err
	}
	if s.publisher != nil {
		_ = s.publisher.Publish(ctx)
	}
	return out, nil
}

// DeleteGroup implements DELETE /scim/v2/Groups/{id}.
func (s *SCIMService) DeleteGroup(ctx context.Context, source, gid string) error {
	if !strings.HasPrefix(gid, "directory:"+source+":") {
		return sharederr.ErrNotFound.WithMessage("SCIM group not found")
	}
	err := s.uow.WithinPolicyTx(ctx, "scim:"+source, "scim.group.delete "+gid, func(txCtx context.Context) error {
		st, err := s.repo.ReadDirectoryState(txCtx)
		if err != nil {
			return err
		}
		if _, ok := st.Groups[gid]; !ok {
			return sharederr.ErrNotFound.WithMessage("SCIM group not found")
		}
		delete(st.Groups, gid)
		for uid, m := range st.Memberships {
			if idx := slices.Index(m.Groups, gid); idx >= 0 {
				m.Groups = slices.Delete(m.Groups, idx, idx+1)
				st.Memberships[uid] = m
			}
		}
		return s.repo.ApplySCIMState(txCtx, st, nil)
	})
	if err != nil {
		return err
	}
	if s.publisher != nil {
		_ = s.publisher.Publish(ctx)
	}
	return nil
}

func setSCIMGroupMembers(st *idmodel.DirectoryState, source, gid string, members []idmodel.SCIMGroupMember) {
	// Remove gid from all existing memberships first.
	for uid, m := range st.Memberships {
		if idx := slices.Index(m.Groups, gid); idx >= 0 {
			m.Groups = slices.Delete(m.Groups, idx, idx+1)
			st.Memberships[uid] = m
		}
	}
	for _, m := range members {
		addSCIMGroupMember(st, source, gid, m.Value)
	}
}

func addSCIMGroupMember(st *idmodel.DirectoryState, source, gid, uid string) {
	for _, u := range st.Users {
		if u.ID == uid && u.Source == source && !u.Deleted {
			mem := st.Memberships[uid]
			if !slices.Contains(mem.Groups, gid) {
				mem.Groups = append(mem.Groups, gid)
				st.Memberships[uid] = mem
			}
			return
		}
	}
}

func removeSCIMGroupMember(st *idmodel.DirectoryState, gid, uid string) {
	mem, ok := st.Memberships[uid]
	if !ok {
		return
	}
	if idx := slices.Index(mem.Groups, gid); idx >= 0 {
		mem.Groups = slices.Delete(mem.Groups, idx, idx+1)
		st.Memberships[uid] = mem
	}
}

func extractMemberValues(val any) []idmodel.SCIMGroupMember {
	arr, ok := val.([]any)
	if !ok {
		if m, okObj := val.(map[string]any); okObj {
			if v, okStr := m["value"].(string); okStr && strings.TrimSpace(v) != "" {
				return []idmodel.SCIMGroupMember{{Value: strings.TrimSpace(v)}}
			}
		}
		return nil
	}
	out := make([]idmodel.SCIMGroupMember, 0, len(arr))
	for _, item := range arr {
		if m, ok := item.(map[string]any); ok {
			if v, okStr := m["value"].(string); okStr && strings.TrimSpace(v) != "" {
				out = append(out, idmodel.SCIMGroupMember{Value: strings.TrimSpace(v)})
			}
		}
	}
	return out
}

var pathFilterVal = regexp.MustCompile(`value\s+eq\s+"([^"]+)"`)

func extractPathFilterValue(path string) string {
	if m := pathFilterVal.FindStringSubmatch(path); len(m) == 2 {
		return m[1]
	}
	return ""
}

func paginateSCIM[T any](items []T, startIndex, count int) idmodel.SCIMListResponse {
	total := len(items)
	if startIndex < 1 {
		startIndex = 1
	}
	if count <= 0 || count > 200 {
		count = 100
	}
	start := startIndex - 1
	if start >= total {
		return idmodel.SCIMListResponse{
			Schemas:      []string{scimSchemaListResponse},
			TotalResults: total,
			StartIndex:   startIndex,
			ItemsPerPage: 0,
			Resources:    []T{},
		}
	}
	end := min(start+count, total)
	slice := items[start:end]
	return idmodel.SCIMListResponse{
		Schemas:      []string{scimSchemaListResponse},
		TotalResults: total,
		StartIndex:   startIndex,
		ItemsPerPage: len(slice),
		Resources:    slice,
	}
}
