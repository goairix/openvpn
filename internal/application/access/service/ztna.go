package service

import (
	"context"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/goairix/openvpn/internal/domain/access/model"
	accessrepo "github.com/goairix/openvpn/internal/domain/access/repository"
	accesssvc "github.com/goairix/openvpn/internal/domain/access/service"
	sharederr "github.com/goairix/openvpn/internal/domain/shared/errors"
	sharedport "github.com/goairix/openvpn/internal/domain/shared/port"
)

// ZTNAAccessDecision reports the live zero-trust evaluation result for one browser ZTNA request.
type ZTNAAccessDecision struct {
	App            model.ZTNAApp
	Allowed        bool
	StepUpRequired bool
	Reason         string
}

// ZTNAService manages Clientless ZTNA apps and evaluates live per-request zero-trust authorization.
type ZTNAService struct {
	repo   accessrepo.ZTNARepository
	grants accessrepo.GrantRepository
	uow    sharedport.PolicyUnitOfWork
	ids    sharedport.IDGenerator
	clock  sharedport.Clock
	geoip  *GeoIPService
	stepup StepUpActiveReader
}

// NewZTNAService constructs a ZTNAService.
func NewZTNAService(
	repo accessrepo.ZTNARepository,
	grants accessrepo.GrantRepository,
	uow sharedport.PolicyUnitOfWork,
	ids sharedport.IDGenerator,
	clock sharedport.Clock,
	geoip *GeoIPService,
	stepup StepUpActiveReader,
) *ZTNAService {
	return &ZTNAService{
		repo:   repo,
		grants: grants,
		uow:    uow,
		ids:    ids,
		clock:  clock,
		geoip:  geoip,
		stepup: stepup,
	}
}

// ListApps returns all registered ZTNA applications for administrators.
func (s *ZTNAService) ListApps(ctx context.Context) ([]model.ZTNAApp, error) {
	return s.repo.ListApps(ctx)
}

// SaveApp validates and persists a ZTNA application binding inside a policy transaction.
func (s *ZTNAService) SaveApp(ctx context.Context, actorID string, app model.ZTNAApp) (model.ZTNAApp, error) {
	if err := app.NormalizeAndValidate(); err != nil {
		return model.ZTNAApp{}, err
	}
	var saved model.ZTNAApp
	err := s.uow.WithinPolicyTx(ctx, actorID, "ztna.app.save name="+app.Name, func(txCtx context.Context) error {
		allowed, err := s.repo.CanManageModule(txCtx, actorID, "resources")
		if err != nil {
			return err
		}
		if !allowed {
			return sharederr.ErrForbidden
		}
		exists, err := s.repo.ResourceExists(txCtx, app.ResourceID)
		if err != nil {
			return err
		}
		if !exists {
			return sharederr.ErrNotFound.WithMessage("绑定的受管资源不存在")
		}
		if app.ID == "" {
			hexID, err := s.ids.NewHex(6)
			if err != nil {
				return err
			}
			app.ID = "app-" + hexID
		}
		if app.PublicHost != "" {
			existing, err := s.repo.ListApps(txCtx)
			if err != nil {
				return err
			}
			for _, other := range existing {
				if other.ID != app.ID && model.NormalizeZTNAPublicHost(other.PublicHost) == app.PublicHost {
					return sharederr.ErrConflict.WithMessage("该独立子域名已被其他 ZTNA 应用占用")
				}
			}
		}
		saved = app
		return s.repo.SaveApp(txCtx, app)
	})
	if err != nil {
		return model.ZTNAApp{}, wrapPolicyTxError(err)
	}
	return saved, nil
}

// DeleteApp removes a ZTNA application inside a policy transaction.
func (s *ZTNAService) DeleteApp(ctx context.Context, actorID, id string) error {
	id = strings.TrimSpace(id)
	if id == "" {
		return sharederr.ErrValidation.WithMessage("缺少应用 ID")
	}
	err := s.uow.WithinPolicyTx(ctx, actorID, "ztna.app.delete id="+id, func(txCtx context.Context) error {
		allowed, err := s.repo.CanManageModule(txCtx, actorID, "resources")
		if err != nil {
			return err
		}
		if !allowed {
			return sharederr.ErrForbidden
		}
		return s.repo.DeleteApp(txCtx, id)
	})
	return wrapPolicyTxError(err)
}

// FindAppByPublicHost resolves an enabled ZTNA application matching the given request hostname.
func (s *ZTNAService) FindAppByPublicHost(ctx context.Context, host string) (model.ZTNAApp, bool, error) {
	norm := model.NormalizeZTNAPublicHost(host)
	if norm == "" {
		return model.ZTNAApp{}, false, nil
	}
	apps, err := s.repo.ListApps(ctx)
	if err != nil {
		return model.ZTNAApp{}, false, err
	}
	for _, app := range apps {
		if app.Enabled && model.NormalizeZTNAPublicHost(app.PublicHost) == norm {
			return app, true, nil
		}
	}
	return model.ZTNAApp{}, false, nil
}

// ListMyApps returns enabled ZTNA applications that userID is granted access to (without exposing UpstreamURL).
func (s *ZTNAService) ListMyApps(ctx context.Context, userID string, sourceIP netip.Addr) ([]model.PersonalZTNAApp, error) {
	apps, err := s.repo.ListApps(ctx)
	if err != nil {
		return nil, err
	}
	if len(apps) == 0 {
		return []model.PersonalZTNAApp{}, nil
	}
	simCtx, now, err := s.loadContext(ctx)
	if err != nil {
		return nil, err
	}
	user, ok := findSimUser(simCtx.Users, userID)
	if !ok || !user.Enabled || user.SourceDisabled || user.Deleted {
		return []model.PersonalZTNAApp{}, nil
	}
	stepUpActive := simCtx.ActiveStepUp[user.ID].After(now)
	out := make([]model.PersonalZTNAApp, 0, len(apps))
	for _, app := range apps {
		if !app.Enabled {
			continue
		}
		granted, reqStepUp, _ := evaluateResourceAccess(simCtx, user, app.ResourceID, now, sourceIP)
		if !granted {
			continue
		}
		out = append(out, model.PersonalZTNAApp{
			ID:             app.ID,
			Name:           app.Name,
			ResourceID:     app.ResourceID,
			ResourceName:   simCtx.ResourceNames[app.ResourceID],
			LaunchPath:     "/ztna/" + app.ID + "/",
			PublicHost:     app.PublicHost,
			AllowWebSocket: app.AllowWebSocket,
			StepUpRequired: reqStepUp,
			StepUpActive:   !reqStepUp || stepUpActive,
			Description:    app.Description,
		})
	}
	return out, nil
}

// AuthorizeRequest evaluates live authorization (grant, expiry, conditions, and Step-Up) for a proxy request.
func (s *ZTNAService) AuthorizeRequest(ctx context.Context, appID, userID string, sourceIP netip.Addr) (ZTNAAccessDecision, error) {
	app, found, err := s.repo.FindApp(ctx, appID)
	if err != nil {
		return ZTNAAccessDecision{}, err
	}
	if !found || !app.Enabled {
		return ZTNAAccessDecision{Allowed: false, Reason: "应用不存在或已停用"}, nil
	}
	simCtx, now, err := s.loadContext(ctx)
	if err != nil {
		return ZTNAAccessDecision{}, err
	}
	user, ok := findSimUser(simCtx.Users, userID)
	if !ok || !user.Enabled || user.SourceDisabled || user.Deleted {
		return ZTNAAccessDecision{App: app, Allowed: false, Reason: "账号已停用或无权访问"}, nil
	}
	granted, reqStepUp, condReason := evaluateResourceAccess(simCtx, user, app.ResourceID, now, sourceIP)
	if !granted {
		reason := "您没有访问此应用的有效资源授权"
		if condReason != "" {
			reason = "访问条件未满足：" + condReason
		}
		return ZTNAAccessDecision{App: app, Allowed: false, Reason: reason}, nil
	}
	if reqStepUp && !simCtx.ActiveStepUp[user.ID].After(now) {
		return ZTNAAccessDecision{
			App:            app,
			Allowed:        false,
			StepUpRequired: true,
			Reason:         "此应用需要数据面重认证（Step-Up），请先在个人门户完成二次验证",
		}, nil
	}
	return ZTNAAccessDecision{App: app, Allowed: true}, nil
}

// ResourceCheckResult reports live zero-trust authorization for one resource ID.
type ResourceCheckResult struct {
	Allowed        bool
	Reason         string
	ResourceName   string
	StepUpRequired bool
	StepUpActive   bool
}

// CheckResourceAccess evaluates grants, conditions, and Step-Up for a user accessing resourceID.
func (s *ZTNAService) CheckResourceAccess(ctx context.Context, userID, resourceID string, sourceIP netip.Addr) (ResourceCheckResult, error) {
	simCtx, now, err := s.loadContext(ctx)
	if err != nil {
		return ResourceCheckResult{}, err
	}
	resName := simCtx.ResourceNames[resourceID]
	user, ok := findSimUser(simCtx.Users, userID)
	if !ok || !user.Enabled || user.SourceDisabled || user.Deleted {
		return ResourceCheckResult{Allowed: false, ResourceName: resName, Reason: "账号已停用或无权访问"}, nil
	}
	granted, reqStepUp, condReason := evaluateResourceAccess(simCtx, user, resourceID, now, sourceIP)
	if !granted {
		reason := "您没有访问此资源的有效授权"
		if condReason != "" {
			reason = "访问条件未满足：" + condReason
		}
		return ResourceCheckResult{Allowed: false, ResourceName: resName, Reason: reason}, nil
	}
	stepUpActive := !reqStepUp || simCtx.ActiveStepUp[user.ID].After(now)
	if !stepUpActive {
		return ResourceCheckResult{
			Allowed:        false,
			ResourceName:   resName,
			StepUpRequired: true,
			StepUpActive:   false,
			Reason:         "此服务需要数据面重认证（Step-Up），请先在个人门户完成二次验证",
		}, nil
	}
	return ResourceCheckResult{
		Allowed:        true,
		ResourceName:   resName,
		StepUpRequired: reqStepUp,
		StepUpActive:   true,
	}, nil
}

func (s *ZTNAService) loadContext(ctx context.Context) (model.SimulationContext, time.Time, error) {
	simCtx, err := s.grants.LoadSimulationContext(ctx)
	if err != nil {
		return model.SimulationContext{}, time.Time{}, err
	}
	now := s.clock.Now().UTC()
	if s.geoip != nil {
		simCtx.CountryLookup = s.geoip.Lookup
	}
	if s.stepup != nil {
		if active, err := s.stepup.ActiveMap(ctx); err == nil {
			simCtx.ActiveStepUp = active
		}
	}
	return simCtx, now, nil
}

func findSimUser(users []model.SimulationUser, id string) (model.SimulationUser, bool) {
	for _, u := range users {
		if u.ID == id {
			return u, true
		}
	}
	return model.SimulationUser{}, false
}

// evaluateResourceAccess checks whether user holds at least one non-expired, condition-passing grant for resourceID.
func evaluateResourceAccess(
	simCtx model.SimulationContext,
	user model.SimulationUser,
	resourceID string,
	now time.Time,
	sourceIP netip.Addr,
) (allowed bool, stepUpRequired bool, lastCondReason string) {
	// Expand user's department chain (including ancestors).
	userDepts := map[string]bool{}
	for _, dept := range user.Departments {
		cur := dept
		seen := map[string]bool{}
		for cur != "" && !seen[cur] {
			seen[cur] = true
			userDepts[cur] = true
			cur = simCtx.DepartmentParents[cur]
		}
	}
	userGroups := map[string]bool{}
	for _, g := range user.Groups {
		userGroups[g] = true
	}

	resMeta := simCtx.ResourceMetadata[resourceID]
	for _, g := range simCtx.Grants {
		if g.IsExpired(now) {
			continue
		}
		subjectMatch := false
		switch g.Kind {
		case model.UserSubject:
			subjectMatch = g.SubjectID == user.ID
		case model.DepartmentSubject:
			subjectMatch = userDepts[g.SubjectID]
		case model.GroupSubject:
			subjectMatch = userGroups[g.SubjectID]
		}
		if !subjectMatch {
			continue
		}
		targetMatch := false
		groupStepUp := false
		switch g.TargetKind.Effective() {
		case model.TargetResource:
			targetMatch = g.ResourceID == resourceID
		case model.TargetGroup:
			if grp, ok := simCtx.ResourceGroups[g.ResourceID]; ok && slices.Contains(grp.ResourceIDs, resourceID) {
				targetMatch = true
				groupStepUp = grp.RequireStepUp
			}
		}
		if !targetMatch {
			continue
		}
		ok, reason := accesssvc.EvaluateCondition(g.Condition, now, sourceIP, simCtx.CountryLookup)
		if !ok {
			lastCondReason = reason
			continue
		}
		allowed = true
		if simCtx.GlobalRequireStepUp || resMeta.RequireStepUp || groupStepUp {
			stepUpRequired = true
		}
	}
	return allowed, stepUpRequired, lastCondReason
}
