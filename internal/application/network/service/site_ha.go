package service

import (
	"context"
	"fmt"
	"maps"
	"slices"
	"strings"
	"sync"

	neterr "github.com/goairix/openvpn/internal/domain/network/errors"
	netmodel "github.com/goairix/openvpn/internal/domain/network/model"
	netrepo "github.com/goairix/openvpn/internal/domain/network/repository"
	netsvc "github.com/goairix/openvpn/internal/domain/network/service"
	sharederr "github.com/goairix/openvpn/internal/domain/shared/errors"
	sharedport "github.com/goairix/openvpn/internal/domain/shared/port"
)

// SiteHAAlertEmitter notifies webhooks when an access node HA group performs a failover.
type SiteHAAlertEmitter interface {
	NotifySiteHAFailover(ctx context.Context, groupID, fromSite, toSite, reason string)
}

// SiteHASyncFunc triggers digest-gated dynamic policy compilation when active HA members change.
type SiteHASyncFunc func(ctx context.Context, actor, reason string) (bool, uint64, error)

// SiteHAOverview bundles HA configuration and live election state per HA group.
type SiteHAOverview struct {
	Config netmodel.SiteHAConfig
	Groups []netmodel.SiteHAGroupStatus
}

// SiteHAService coordinates dedicated access node HA election, failover hysteresis, and manual switching.
type SiteHAService struct {
	sites       netrepo.SiteRepository
	configs     netrepo.NetworkConfigRepository
	uow         sharedport.PolicyUnitOfWork
	alerts      SiteHAAlertEmitter
	syncDynamic SiteHASyncFunc
	clock       sharedport.Clock

	mu         sync.Mutex
	elector    *netsvc.SiteHAElector
	active     map[string]string
	lastHealth map[string]bool
}

// NewSiteHAService constructs a SiteHAService.
func NewSiteHAService(
	sites netrepo.SiteRepository,
	configs netrepo.NetworkConfigRepository,
	uow sharedport.PolicyUnitOfWork,
	alerts SiteHAAlertEmitter,
	syncDynamic SiteHASyncFunc,
	clock sharedport.Clock,
) *SiteHAService {
	return &SiteHAService{
		sites:       sites,
		configs:     configs,
		uow:         uow,
		alerts:      alerts,
		syncDynamic: syncDynamic,
		clock:       clock,
		elector:     netsvc.NewSiteHAElector(),
		active:      make(map[string]string),
		lastHealth:  make(map[string]bool),
	}
}

// ActiveMap returns a copy of the currently elected haGroupID -> activeSiteID map for policy compilation.
func (s *SiteHAService) ActiveMap() map[string]string {
	if s == nil {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.active) == 0 {
		return nil
	}
	out := make(map[string]string, len(s.active))
	maps.Copy(out, s.active)
	return out
}

// Overview returns the current HA config and all HA groups with their member health and active selection.
func (s *SiteHAService) Overview(ctx context.Context) (SiteHAOverview, error) {
	cfg, err := s.configs.ReadSiteHAConfig(ctx)
	if err != nil {
		return SiteHAOverview{}, err
	}
	allSites, err := s.sites.ListSites(ctx)
	if err != nil {
		return SiteHAOverview{}, err
	}
	byGroup := make(map[string][]netmodel.Site)
	for _, st := range allSites {
		if st.Deleted || st.HAGroupID == "" {
			continue
		}
		byGroup[st.HAGroupID] = append(byGroup[st.HAGroupID], st)
	}

	s.mu.Lock()
	activeSnap := make(map[string]string, len(s.active))
	maps.Copy(activeSnap, s.active)
	healthSnap := make(map[string]bool, len(s.lastHealth))
	maps.Copy(healthSnap, s.lastHealth)
	s.mu.Unlock()

	groupIDs := make([]string, 0, len(byGroup))
	for gid := range byGroup {
		groupIDs = append(groupIDs, gid)
	}
	slices.Sort(groupIDs)

	groups := make([]netmodel.SiteHAGroupStatus, 0, len(groupIDs))
	for _, gid := range groupIDs {
		members := byGroup[gid]
		slices.SortFunc(members, func(a, b netmodel.Site) int {
			if pa, pb := a.EffectiveHAPriority(), b.EffectiveHAPriority(); pa != pb {
				return pa - pb
			}
			return strings.Compare(a.ID, b.ID)
		})
		activeID := activeSnap[gid]
		if activeID == "" {
			for _, m := range members {
				if m.Enabled {
					activeID = m.ID
					break
				}
			}
		}
		activeName := ""
		memberViews := make([]netmodel.SiteHAMemberStatus, 0, len(members))
		for _, m := range members {
			isAct := m.ID == activeID
			if isAct {
				activeName = m.Name
			}
			memberViews = append(memberViews, netmodel.SiteHAMemberStatus{
				SiteID:   m.ID,
				Name:     m.Name,
				Priority: m.EffectiveHAPriority(),
				Enabled:  m.Enabled,
				Healthy:  healthSnap[m.ID],
				Active:   isAct,
			})
		}
		groups = append(groups, netmodel.SiteHAGroupStatus{
			GroupID:      gid,
			ActiveSiteID: activeID,
			ActiveName:   activeName,
			Protocol:     members[0].Protocol,
			Prefixes:     members[0].Prefixes,
			Members:      memberViews,
		})
	}
	return SiteHAOverview{Config: cfg, Groups: groups}, nil
}

// SaveConfig validates and persists global access node HA timing parameters.
func (s *SiteHAService) SaveConfig(ctx context.Context, actorID string, cfg netmodel.SiteHAConfig) (netmodel.SiteHAConfig, error) {
	if err := cfg.NormalizeAndValidate(); err != nil {
		return netmodel.SiteHAConfig{}, err
	}
	action := fmt.Sprintf("site.ha.configure failover=%d autofailback=%t cooldown=%d",
		cfg.FailoverSeconds, cfg.AutoFailback, cfg.FailbackCooldownSeconds)
	if err := s.uow.WithinPolicyTx(ctx, actorID, action, func(txCtx context.Context) error {
		return s.configs.SaveSiteHAConfig(txCtx, cfg)
	}); err != nil {
		return netmodel.SiteHAConfig{}, err
	}
	return cfg, nil
}

// ManualSwitch switches groupID to targetSiteID, records audit, and triggers dynamic policy sync.
func (s *SiteHAService) ManualSwitch(ctx context.Context, actorID, groupID, targetSiteID string) error {
	groupID = strings.ToLower(strings.TrimSpace(groupID))
	targetSiteID = strings.TrimSpace(targetSiteID)
	allSites, err := s.sites.ListSites(ctx)
	if err != nil {
		return err
	}
	target, ok := allSites[targetSiteID]
	if !ok || target.Deleted || target.HAGroupID != groupID {
		return sharederr.ErrNotFound.WithMessage("目标节点不属于该 HA 组")
	}
	if !target.Enabled {
		return neterr.ErrInvalidSite.WithMessage("不能切换至已停用的接入节点")
	}

	s.mu.Lock()
	prev := s.active[groupID]
	s.elector.ManualSwitch(groupID, targetSiteID)
	s.active[groupID] = targetSiteID
	s.mu.Unlock()

	_ = s.configs.RecordAudit(ctx, actorID, fmt.Sprintf("site.ha.switch %s from=%s to=%s", groupID, prev, targetSiteID))
	if s.syncDynamic != nil {
		_, _, err = s.syncDynamic(ctx, actorID, "site_ha_switch")
		return err
	}
	return nil
}

// ReconcileHealth evaluates all HA groups against observed site health and triggers dynamic sync on failover.
func (s *SiteHAService) ReconcileHealth(ctx context.Context, healthy map[string]bool) (bool, error) {
	if s == nil {
		return false, nil
	}
	cfg, err := s.configs.ReadSiteHAConfig(ctx)
	if err != nil {
		return false, err
	}
	allSites, err := s.sites.ListSites(ctx)
	if err != nil {
		return false, err
	}
	now := s.clock.Now().UTC()

	s.mu.Lock()
	nextActive, events := s.elector.Evaluate(cfg, allSites, healthy, now)
	s.active = nextActive
	s.lastHealth = make(map[string]bool, len(healthy))
	maps.Copy(s.lastHealth, healthy)
	s.mu.Unlock()

	if len(events) == 0 {
		return false, nil
	}
	for _, ev := range events {
		_ = s.configs.RecordAudit(ctx, "system", fmt.Sprintf("site.ha.failover %s from=%s to=%s", ev.GroupID, ev.FromSiteID, ev.ToSiteID))
		if s.alerts != nil {
			s.alerts.NotifySiteHAFailover(ctx, ev.GroupID, ev.FromSiteID, ev.ToSiteID, ev.Reason)
		}
	}
	if s.syncDynamic != nil {
		changed, _, syncErr := s.syncDynamic(ctx, "system", "site_ha_failover")
		return changed, syncErr
	}
	return true, nil
}
