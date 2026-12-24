package service

import (
	"fmt"
	"net/netip"
	"slices"
	"time"

	"github.com/goairix/openvpn/internal/domain/observability/model"
)

// DetectInternalScan flags user devices generating denied connections to >= ScanDenyThreshold
// distinct (dst_ip, dst_port) targets within ScanWindowMinutes. Access nodes are always skipped.
func DetectInternalScan(
	policy model.AnomalyPolicy,
	deniedFlows []model.FlowLogRecord,
	siteDeviceIDs map[string]bool,
	now time.Time,
) []model.AnomalyCandidate {
	if !policy.Enabled || policy.ScanDenyThreshold <= 0 {
		return nil
	}
	cutoff := now.UTC().Add(-time.Duration(policy.ScanWindowMinutes) * time.Minute)
	type devKey struct {
		userID   string
		deviceID string
		tunnelIP string
	}
	type devAcc struct {
		username   string
		deviceName string
		targets    map[string]struct{}
		totalHits  uint32
	}
	byDev := make(map[devKey]*devAcc)
	for _, f := range deniedFlows {
		if f.Action != "deny" || f.LastSeen.Before(cutoff) {
			continue
		}
		if f.UserID == "" || siteDeviceIDs[f.DeviceID] {
			continue
		}
		k := devKey{userID: f.UserID, deviceID: f.DeviceID, tunnelIP: f.SrcTunnelIP}
		acc := byDev[k]
		if acc == nil {
			acc = &devAcc{
				username:   f.Username,
				deviceName: f.DeviceName,
				targets:    make(map[string]struct{}),
			}
			byDev[k] = acc
		}
		acc.targets[fmt.Sprintf("%s:%d/%s", f.DstIP, f.DstPort, f.Protocol)] = struct{}{}
		acc.totalHits += f.Hits
	}

	var out []model.AnomalyCandidate
	for k, acc := range byDev {
		if len(acc.targets) < policy.ScanDenyThreshold {
			continue
		}
		samples := make([]string, 0, min(10, len(acc.targets)))
		for t := range acc.targets {
			samples = append(samples, t)
		}
		slices.Sort(samples)
		if len(samples) > 10 {
			samples = samples[:10]
		}
		out = append(out, model.AnomalyCandidate{
			RuleKind:   model.AnomalyRuleInternalScan,
			Severity:   model.AnomalySeverityHigh,
			UserID:     k.userID,
			Username:   acc.username,
			DeviceID:   k.deviceID,
			DeviceName: acc.deviceName,
			TunnelIP:   k.tunnelIP,
			Summary: fmt.Sprintf("设备在 %d 分钟内探测 %d 个未授权内网目标（累计拒绝 %d 次）",
				policy.ScanWindowMinutes, len(acc.targets), acc.totalHits),
			Detail: map[string]any{
				"distinct_targets": len(acc.targets),
				"total_deny_hits":  acc.totalHits,
				"window_minutes":   policy.ScanWindowMinutes,
				"sample_targets":   samples,
			},
			ShouldAutoIsolate: policy.AutoIsolateOnScan,
		})
	}
	return out
}

// DetectImpossibleTravel flags a user connecting from >= 2 distinct GeoIP countries within TravelWindowMinutes.
func DetectImpossibleTravel(
	policy model.AnomalyPolicy,
	sessions []model.SessionObservation,
	countryLookup func(netip.Addr) string,
	now time.Time,
) []model.AnomalyCandidate {
	if !policy.Enabled || countryLookup == nil || policy.TravelWindowMinutes <= 0 {
		return nil
	}
	cutoff := now.UTC().Add(-time.Duration(policy.TravelWindowMinutes) * time.Minute)
	type userAcc struct {
		username   string
		latestDev  model.SessionObservation
		countries  map[string]string // country -> sample IP
		latestTime time.Time
	}
	byUser := make(map[string]*userAcc)
	for _, s := range sessions {
		if s.IsSite || s.UserID == "" || !s.RemoteIP.IsValid() || s.ObservedAt.Before(cutoff) {
			continue
		}
		cc := countryLookup(s.RemoteIP.Unmap())
		if cc == "" {
			continue
		}
		acc := byUser[s.UserID]
		if acc == nil {
			acc = &userAcc{
				username:  s.Username,
				countries: make(map[string]string),
			}
			byUser[s.UserID] = acc
		}
		acc.countries[cc] = s.RemoteIP.Unmap().String()
		if !s.ObservedAt.Before(acc.latestTime) {
			acc.latestTime = s.ObservedAt
			acc.latestDev = s
		}
	}

	var out []model.AnomalyCandidate
	for uid, acc := range byUser {
		if len(acc.countries) < 2 {
			continue
		}
		codes := make([]string, 0, len(acc.countries))
		for cc := range acc.countries {
			codes = append(codes, cc)
		}
		slices.Sort(codes)
		out = append(out, model.AnomalyCandidate{
			RuleKind:   model.AnomalyRuleImpossibleTravel,
			Severity:   model.AnomalySeverityCritical,
			UserID:     uid,
			Username:   acc.username,
			DeviceID:   acc.latestDev.DeviceID,
			DeviceName: acc.latestDev.DeviceName,
			TunnelIP:   acc.latestDev.TunnelIP,
			Summary: fmt.Sprintf("同一账号在 %d 分钟内从 %d 个不同国家/地区接入（%v）",
				policy.TravelWindowMinutes, len(codes), codes),
			Detail: map[string]any{
				"countries":      codes,
				"country_ips":    acc.countries,
				"window_minutes": policy.TravelWindowMinutes,
			},
			ShouldAutoIsolate: policy.AutoIsolateOnTravel,
		})
	}
	return out
}

// DetectOffHoursExfil flags live user sessions exceeding OffHoursMBThreshold outside configured business hours.
func DetectOffHoursExfil(
	policy model.AnomalyPolicy,
	sessions []model.SessionObservation,
	now time.Time,
) []model.AnomalyCandidate {
	if !policy.Enabled || !policy.OffHoursEnabled || policy.OffHoursMBThreshold <= 0 {
		return nil
	}
	loc, err := time.LoadLocation(policy.OffHoursTimezone)
	if err != nil {
		loc = time.UTC
	}
	localNow := now.In(loc)
	hour := localNow.Hour()
	inWorkHours := false
	if policy.WorkStartHour < policy.WorkEndHour {
		inWorkHours = hour >= policy.WorkStartHour && hour < policy.WorkEndHour
	} else {
		// Overnight work schedule support.
		inWorkHours = hour >= policy.WorkStartHour || hour < policy.WorkEndHour
	}
	if inWorkHours {
		return nil
	}
	thresholdBytes := uint64(policy.OffHoursMBThreshold) * 1024 * 1024
	var out []model.AnomalyCandidate
	for _, s := range sessions {
		if s.IsSite || s.UserID == "" || s.BytesTotal < thresholdBytes {
			continue
		}
		mb := s.BytesTotal / (1024 * 1024)
		out = append(out, model.AnomalyCandidate{
			RuleKind:   model.AnomalyRuleOffHoursExfil,
			Severity:   model.AnomalySeverityMedium,
			UserID:     s.UserID,
			Username:   s.Username,
			DeviceID:   s.DeviceID,
			DeviceName: s.DeviceName,
			TunnelIP:   s.TunnelIP,
			Summary: fmt.Sprintf("非工作时段（%s %02d:%02d）单会话流量达 %d MB（阈值 %d MB）",
				policy.OffHoursTimezone, localNow.Hour(), localNow.Minute(), mb, policy.OffHoursMBThreshold),
			Detail: map[string]any{
				"bytes_total":  s.BytesTotal,
				"mb_total":     mb,
				"threshold_mb": policy.OffHoursMBThreshold,
				"local_hour":   hour,
				"timezone":     policy.OffHoursTimezone,
			},
			ShouldAutoIsolate: false,
		})
	}
	return out
}
