package service

import (
	"testing"
	"time"

	netmodel "github.com/goairix/openvpn/internal/domain/network/model"
)

func TestSLAFailoverHysteresisAndCooldown(t *testing.T) {
	eval := NewSLAFailoverEvaluator()
	policy := netmodel.SLAPolicy{
		Enabled:             true,
		RTTThresholdMs:      300,
		LossThresholdPct:    5.0,
		ConsecutiveFailures: 3,
		ConsecutiveHealthy:  2,
		CooldownSec:         120,
		AutoFailback:        true,
		FailbackMarginPct:   20,
	}
	t0 := time.Date(2026, 12, 27, 0, 0, 0, 0, time.UTC)
	st := FailoverState{ActiveID: "hk"}

	degradedHK := LinkMetric{ID: "hk", Reachable: true, RTTMs: 380, LossPct: 12}
	healthySG := LinkMetric{ID: "sg", Reachable: true, RTTMs: 65, LossPct: 0.1}
	healthyHK := LinkMetric{ID: "hk", Reachable: true, RTTMs: 28, LossPct: 0.0}

	// 1. Two consecutive degraded samples do NOT trigger failover yet (K=3).
	var dec FailoverDecision
	dec, st = eval.Evaluate(st, degradedHK, healthySG, policy, t0)
	if dec.Switch {
		t.Fatal("sample 1 must not trigger failover")
	}
	dec, st = eval.Evaluate(st, degradedHK, healthySG, policy, t0.Add(10*time.Second))
	if dec.Switch {
		t.Fatal("sample 2 must not trigger failover")
	}
	// 2. Single healthy sample resets counter (no flapping on transient spike).
	dec, st = eval.Evaluate(st, healthyHK, healthySG, policy, t0.Add(20*time.Second))
	if dec.Switch || st.ConsecutiveFailures != 0 {
		t.Fatalf("expected counter reset, got dec=%+v st=%+v", dec, st)
	}

	// 3. Three consecutive failures trigger failover hk -> sg.
	for i := 0; i < 3; i++ {
		dec, st = eval.Evaluate(st, degradedHK, healthySG, policy, t0.Add(time.Duration(30+i*10)*time.Second))
	}
	if !dec.Switch || dec.Kind != "failover" || dec.FromID != "hk" || dec.ToID != "sg" || st.ActiveID != "sg" {
		t.Fatalf("expected failover hk->sg on 3rd breach, got dec=%+v st=%+v", dec, st)
	}

	// 4. Primary recovers immediately, but inside 120s cooldown -> MUST NOT fail back.
	dec, st = eval.Evaluate(st, healthyHK, healthySG, policy, t0.Add(90*time.Second))
	if dec.Switch || st.ActiveID != "sg" {
		t.Fatalf("must not fail back during cooldown: dec=%+v st=%+v", dec, st)
	}

	// 5. After cooldown expires (t0+50s+120s = t0+170s), require ConsecutiveHealthy=2 samples -> fails back!
	dec, st = eval.Evaluate(st, healthyHK, healthySG, policy, t0.Add(180*time.Second))
	if dec.Switch {
		t.Fatal("1st healthy sample after cooldown should wait for ConsecutiveHealthy=2")
	}
	dec, st = eval.Evaluate(st, healthyHK, healthySG, policy, t0.Add(190*time.Second))
	if !dec.Switch || dec.Kind != "failback" || dec.ToID != "hk" || st.ActiveID != "hk" {
		t.Fatalf("expected failback sg->hk after cooldown & 2 healthy ticks, got dec=%+v st=%+v", dec, st)
	}
}
