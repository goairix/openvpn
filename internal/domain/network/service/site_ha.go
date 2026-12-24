package service

import (
	"slices"
	"strings"
	"time"

	"github.com/goairix/openvpn/internal/domain/network/model"
)

// SiteHAEvent describes an automatic active-member switch produced by SiteHAElector.
type SiteHAEvent struct {
	GroupID    string
	FromSiteID string
	ToSiteID   string
	Reason     string
}

type haGroupTrack struct {
	activeSiteID       string
	unhealthySince     time.Time
	failbackCandidate  string
	failbackHealthyAt  time.Time
	manualPinnedSiteID string
}

// SiteHAElector is a pure, deterministic state machine that elects exactly one Active access node
// per HA group with failover hysteresis and sticky (or cooldown-gated) failback to prevent route flapping.
type SiteHAElector struct {
	groups map[string]*haGroupTrack
}

// NewSiteHAElector creates a fresh SiteHAElector.
func NewSiteHAElector() *SiteHAElector {
	return &SiteHAElector{groups: make(map[string]*haGroupTrack)}
}

// ManualSwitch pins groupID to targetSiteID immediately (subject to target existing and being enabled).
func (e *SiteHAElector) ManualSwitch(groupID, targetSiteID string) {
	t := e.track(groupID)
	t.activeSiteID = targetSiteID
	t.manualPinnedSiteID = targetSiteID
	t.unhealthySince = time.Time{}
	t.failbackCandidate = ""
	t.failbackHealthyAt = time.Time{}
}

// Evaluate computes the active site ID per HA group at `now` and returns any newly triggered failover events.
func (e *SiteHAElector) Evaluate(
	cfg model.SiteHAConfig,
	sites map[string]model.Site,
	healthy map[string]bool,
	now time.Time,
) (activeByGroup map[string]string, events []SiteHAEvent) {
	_ = cfg.NormalizeAndValidate()
	failoverDur := time.Duration(cfg.FailoverSeconds) * time.Second
	failbackDur := time.Duration(cfg.FailbackCooldownSeconds) * time.Second

	byGroup := make(map[string][]model.Site)
	for _, s := range sites {
		if s.Deleted || !s.Enabled || s.HAGroupID == "" {
			continue
		}
		byGroup[s.HAGroupID] = append(byGroup[s.HAGroupID], s)
	}

	activeByGroup = make(map[string]string, len(byGroup))
	for gid, members := range byGroup {
		slices.SortFunc(members, func(a, b model.Site) int {
			if pa, pb := a.EffectiveHAPriority(), b.EffectiveHAPriority(); pa != pb {
				return pa - pb
			}
			return strings.Compare(a.ID, b.ID)
		})
		byID := make(map[string]model.Site, len(members))
		for _, m := range members {
			byID[m.ID] = m
		}

		t := e.track(gid)
		// Initial election or previously active member was disabled/deleted.
		if _, ok := byID[t.activeSiteID]; !ok {
			prev := t.activeSiteID
			chosen := pickBestHealthyOrFirst(members, healthy)
			t.activeSiteID = chosen
			t.unhealthySince = time.Time{}
			t.failbackCandidate = ""
			t.failbackHealthyAt = time.Time{}
			if prev != "" && prev != chosen {
				events = append(events, SiteHAEvent{GroupID: gid, FromSiteID: prev, ToSiteID: chosen, Reason: "原活跃节点已停用或移除"})
			}
			activeByGroup[gid] = chosen
			continue
		}

		curHealthy := healthy[t.activeSiteID]
		if !curHealthy {
			t.failbackCandidate = ""
			t.failbackHealthyAt = time.Time{}
			if t.unhealthySince.IsZero() {
				t.unhealthySince = now
			}
			if now.Sub(t.unhealthySince) >= failoverDur {
				bestHealthy := pickBestHealthy(members, healthy, t.activeSiteID)
				if bestHealthy != "" && bestHealthy != t.activeSiteID {
					prev := t.activeSiteID
					t.activeSiteID = bestHealthy
					t.manualPinnedSiteID = ""
					t.unhealthySince = time.Time{}
					events = append(events, SiteHAEvent{GroupID: gid, FromSiteID: prev, ToSiteID: bestHealthy, Reason: "原活跃节点失联超时，自动切换至健康备节点"})
				}
			}
		} else {
			t.unhealthySince = time.Time{}
			// Optional auto-failback when a strictly higher-priority member has been continuously healthy.
			if cfg.AutoFailback && t.manualPinnedSiteID != t.activeSiteID {
				curPri := byID[t.activeSiteID].EffectiveHAPriority()
				bestHigher := ""
				for _, m := range members {
					if m.EffectiveHAPriority() < curPri && healthy[m.ID] {
						bestHigher = m.ID
						break
					}
				}
				if bestHigher != "" {
					if t.failbackCandidate != bestHigher {
						t.failbackCandidate = bestHigher
						t.failbackHealthyAt = now
					} else if now.Sub(t.failbackHealthyAt) >= failbackDur {
						prev := t.activeSiteID
						t.activeSiteID = bestHigher
						t.failbackCandidate = ""
						t.failbackHealthyAt = time.Time{}
						events = append(events, SiteHAEvent{GroupID: gid, FromSiteID: prev, ToSiteID: bestHigher, Reason: "高优先级主节点持续健康恢复，自动回切"})
					}
				} else {
					t.failbackCandidate = ""
					t.failbackHealthyAt = time.Time{}
				}
			}
		}
		activeByGroup[gid] = t.activeSiteID
	}

	// Prune stale tracks for removed groups.
	for gid := range e.groups {
		if _, exists := byGroup[gid]; !exists {
			delete(e.groups, gid)
		}
	}
	return activeByGroup, events
}

func (e *SiteHAElector) track(groupID string) *haGroupTrack {
	t := e.groups[groupID]
	if t == nil {
		t = &haGroupTrack{}
		e.groups[groupID] = t
	}
	return t
}

func pickBestHealthy(members []model.Site, healthy map[string]bool, exclude string) string {
	for _, m := range members {
		if m.ID != exclude && healthy[m.ID] {
			return m.ID
		}
	}
	return ""
}

func pickBestHealthyOrFirst(members []model.Site, healthy map[string]bool) string {
	for _, m := range members {
		if healthy[m.ID] {
			return m.ID
		}
	}
	if len(members) > 0 {
		return members[0].ID
	}
	return ""
}
