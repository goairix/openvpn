package service

import (
	"fmt"
	"time"

	netmodel "github.com/goairix/openvpn/internal/domain/network/model"
)

// LinkMetric summarizes the latest probe sample for one candidate link.
type LinkMetric struct {
	ID        string
	Reachable bool
	RTTMs     float64
	LossPct   float64
}

// FailoverState tracks consecutive breach/recovery counters and cooldown across evaluation ticks.
type FailoverState struct {
	ActiveID            string
	ConsecutiveFailures int
	ConsecutiveHealthy  int
	LastSwitchAt        time.Time
}

// FailoverDecision reports whether a smart route switch or failback should occur.
type FailoverDecision struct {
	Switch bool
	Kind   string // "failover" or "failback"
	FromID string
	ToID   string
	Reason string
}

// SLAFailoverEvaluator implements hysteresis + cooldown failover to prevent route flapping.
type SLAFailoverEvaluator struct{}

// NewSLAFailoverEvaluator constructs an SLAFailoverEvaluator.
func NewSLAFailoverEvaluator() *SLAFailoverEvaluator {
	return &SLAFailoverEvaluator{}
}

// IsDegraded reports whether m violates policy SLA thresholds.
func IsDegraded(m LinkMetric, policy netmodel.SLAPolicy) bool {
	if !m.Reachable {
		return true
	}
	if policy.RTTThresholdMs > 0 && m.RTTMs > float64(policy.RTTThresholdMs) {
		return true
	}
	if policy.LossThresholdPct > 0 && m.LossPct >= policy.LossThresholdPct {
		return true
	}
	return false
}

// Evaluate checks whether active routing should switch from primary to standby (or fail back to primary).
func (e *SLAFailoverEvaluator) Evaluate(
	st FailoverState,
	primary LinkMetric,
	standby LinkMetric,
	policy netmodel.SLAPolicy,
	now time.Time,
) (FailoverDecision, FailoverState) {
	if st.ActiveID == "" {
		st.ActiveID = primary.ID
	}
	if !policy.Enabled || primary.ID == "" || standby.ID == "" || primary.ID == standby.ID {
		return FailoverDecision{}, st
	}

	inCooldown := !st.LastSwitchAt.IsZero() && now.Sub(st.LastSwitchAt) < time.Duration(policy.CooldownSec)*time.Second
	primaryBad := IsDegraded(primary, policy)
	standbyBad := IsDegraded(standby, policy)

	// Case 1: Currently on primary -> consider failover to standby.
	if st.ActiveID == primary.ID {
		if primaryBad {
			st.ConsecutiveFailures++
			st.ConsecutiveHealthy = 0
		} else {
			st.ConsecutiveFailures = 0
		}
		if st.ConsecutiveFailures >= policy.ConsecutiveFailures && !standbyBad && !inCooldown {
			st.ActiveID = standby.ID
			st.ConsecutiveFailures = 0
			st.ConsecutiveHealthy = 0
			st.LastSwitchAt = now
			return FailoverDecision{
				Switch: true,
				Kind:   "failover",
				FromID: primary.ID,
				ToID:   standby.ID,
				Reason: fmt.Sprintf("主链路连续 %d 次超 SLA 阈值（RTT %.0fms / 丢包 %.1f%%），已切至健康备链路（RTT %.0fms / 丢包 %.1f%%）",
					policy.ConsecutiveFailures, primary.RTTMs, primary.LossPct, standby.RTTMs, standby.LossPct),
			}, st
		}
		return FailoverDecision{}, st
	}

	// Case 2: Currently on standby -> fail back if standby degrades OR primary recovers sustainably after cooldown.
	if standbyBad && !primaryBad {
		st.ConsecutiveFailures++
		if st.ConsecutiveFailures >= policy.ConsecutiveFailures {
			st.ActiveID = primary.ID
			st.ConsecutiveFailures = 0
			st.ConsecutiveHealthy = 0
			st.LastSwitchAt = now
			return FailoverDecision{
				Switch: true,
				Kind:   "failback",
				FromID: standby.ID,
				ToID:   primary.ID,
				Reason: fmt.Sprintf("备链路劣化（RTT %.0fms / 丢包 %.1f%%）且主链路已恢复，切回主链路", standby.RTTMs, standby.LossPct),
			}, st
		}
		return FailoverDecision{}, st
	}
	st.ConsecutiveFailures = 0

	if !policy.AutoFailback || primaryBad {
		st.ConsecutiveHealthy = 0
		return FailoverDecision{}, st
	}

	// Primary is healthy: require cooldown expiry + consecutive healthy samples + optional RTT margin.
	if inCooldown {
		st.ConsecutiveHealthy = 0
		return FailoverDecision{}, st
	}
	marginOK := true
	if policy.FailbackMarginPct > 0 && standby.RTTMs > 0 {
		maxPrimaryRTT := standby.RTTMs * (1.0 - float64(policy.FailbackMarginPct)/100.0)
		marginOK = primary.RTTMs <= maxPrimaryRTT
	}
	if !marginOK {
		st.ConsecutiveHealthy = 0
		return FailoverDecision{}, st
	}

	st.ConsecutiveHealthy++
	if st.ConsecutiveHealthy >= policy.ConsecutiveHealthy {
		st.ActiveID = primary.ID
		st.ConsecutiveHealthy = 0
		st.LastSwitchAt = now
		return FailoverDecision{
			Switch: true,
			Kind:   "failback",
			FromID: standby.ID,
			ToID:   primary.ID,
			Reason: fmt.Sprintf("冷却期满且主链路连续 %d 次健康（RTT %.0fms / 丢包 %.1f%%），平滑回切主链路",
				policy.ConsecutiveHealthy, primary.RTTMs, primary.LossPct),
		}, st
	}
	return FailoverDecision{}, st
}
