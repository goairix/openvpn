package model

import (
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"time"

	accesserr "github.com/goairix/openvpn/internal/domain/access/errors"
)

const (
	// MaxConditionWindows caps time windows per AccessCondition.
	MaxConditionWindows = 14
	// MaxConditionCIDRs caps source CIDR entries per list in an AccessCondition.
	MaxConditionCIDRs = 64
	// MaxConditionCountries caps country codes per list in an AccessCondition.
	MaxConditionCountries = 64
)

// TimeWindow restricts when an authorization is active in a named IANA timezone.
// When StartMinute > EndMinute, the window wraps across midnight into the next calendar day.
type TimeWindow struct {
	Timezone    string `json:",omitempty"`
	Weekdays    []int  `json:",omitempty"` // 0=Sunday..6=Saturday; empty means every day
	StartMinute int    `json:"StartMinute"`
	EndMinute   int    `json:"EndMinute"`
}

// NormalizeAndValidate canonicalizes timezone and weekdays and rejects invalid ranges.
func (w *TimeWindow) NormalizeAndValidate() error {
	w.Timezone = strings.TrimSpace(w.Timezone)
	if w.Timezone == "" {
		w.Timezone = "UTC"
	}
	if _, err := time.LoadLocation(w.Timezone); err != nil {
		return accesserr.ErrInvalidCondition.WithMessage(fmt.Sprintf("无效的时区 %q", w.Timezone))
	}
	if w.StartMinute < 0 || w.StartMinute > 1439 {
		return accesserr.ErrInvalidCondition.WithMessage("时间窗开始分钟必须在 0–1439 之间")
	}
	if w.EndMinute < 1 || w.EndMinute > 1440 {
		return accesserr.ErrInvalidCondition.WithMessage("时间窗结束分钟必须在 1–1440 之间")
	}
	if w.StartMinute == w.EndMinute {
		return accesserr.ErrInvalidCondition.WithMessage("时间窗开始与结束时间不能相同")
	}
	if len(w.Weekdays) > 0 {
		days := make([]int, 0, len(w.Weekdays))
		for _, d := range w.Weekdays {
			if d < 0 || d > 6 {
				return accesserr.ErrInvalidCondition.WithMessage("星期取值必须在 0（周日）–6（周六）之间")
			}
			if !slices.Contains(days, d) {
				days = append(days, d)
			}
		}
		slices.Sort(days)
		w.Weekdays = days
	} else {
		w.Weekdays = nil
	}
	return nil
}

// AccessCondition attaches dynamic time-window and source network/geography restrictions to a grant.
type AccessCondition struct {
	TimeWindows        []TimeWindow   `json:",omitempty"`
	AllowedSourceCIDRs []netip.Prefix `json:",omitempty"`
	DeniedSourceCIDRs  []netip.Prefix `json:",omitempty"`
	AllowedCountries   []string       `json:",omitempty"`
	DeniedCountries    []string       `json:",omitempty"`
}

// IsEmpty reports whether no conditional restriction is configured.
func (c *AccessCondition) IsEmpty() bool {
	if c == nil {
		return true
	}
	return len(c.TimeWindows) == 0 &&
		len(c.AllowedSourceCIDRs) == 0 &&
		len(c.DeniedSourceCIDRs) == 0 &&
		len(c.AllowedCountries) == 0 &&
		len(c.DeniedCountries) == 0
}

// RequiresSourceIP reports whether evaluating c depends on the client device's public remote IP.
func (c *AccessCondition) RequiresSourceIP() bool {
	if c == nil {
		return false
	}
	return len(c.AllowedSourceCIDRs) > 0 ||
		len(c.DeniedSourceCIDRs) > 0 ||
		len(c.AllowedCountries) > 0 ||
		len(c.DeniedCountries) > 0
}

// NormalizeAndValidate canonicalizes and validates all condition clauses.
func (c *AccessCondition) NormalizeAndValidate() error {
	if c == nil {
		return nil
	}
	if len(c.TimeWindows) > MaxConditionWindows {
		return accesserr.ErrInvalidCondition.WithMessage(fmt.Sprintf("时间窗数量不能超过 %d 条", MaxConditionWindows))
	}
	for i := range c.TimeWindows {
		if err := c.TimeWindows[i].NormalizeAndValidate(); err != nil {
			return err
		}
	}
	var err error
	if c.AllowedSourceCIDRs, err = normalizeConditionPrefixes(c.AllowedSourceCIDRs, "允许来源网段"); err != nil {
		return err
	}
	if c.DeniedSourceCIDRs, err = normalizeConditionPrefixes(c.DeniedSourceCIDRs, "拒绝来源网段"); err != nil {
		return err
	}
	if c.AllowedCountries, err = normalizeCountries(c.AllowedCountries, "允许国家/地区"); err != nil {
		return err
	}
	if c.DeniedCountries, err = normalizeCountries(c.DeniedCountries, "拒绝国家/地区"); err != nil {
		return err
	}
	return nil
}

// Clone returns a deep copy of c (or nil when c is nil or empty).
func (c *AccessCondition) Clone() *AccessCondition {
	if c == nil || c.IsEmpty() {
		return nil
	}
	out := &AccessCondition{
		AllowedSourceCIDRs: slices.Clone(c.AllowedSourceCIDRs),
		DeniedSourceCIDRs:  slices.Clone(c.DeniedSourceCIDRs),
		AllowedCountries:   slices.Clone(c.AllowedCountries),
		DeniedCountries:    slices.Clone(c.DeniedCountries),
	}
	if len(c.TimeWindows) > 0 {
		out.TimeWindows = make([]TimeWindow, len(c.TimeWindows))
		for i, w := range c.TimeWindows {
			w.Weekdays = slices.Clone(w.Weekdays)
			out.TimeWindows[i] = w
		}
	}
	return out
}

func normalizeConditionPrefixes(raw []netip.Prefix, label string) ([]netip.Prefix, error) {
	if len(raw) == 0 {
		return nil, nil
	}
	if len(raw) > MaxConditionCIDRs {
		return nil, accesserr.ErrInvalidCondition.WithMessage(fmt.Sprintf("%s不能超过 %d 条", label, MaxConditionCIDRs))
	}
	out := make([]netip.Prefix, 0, len(raw))
	for _, p := range raw {
		if !p.IsValid() {
			return nil, accesserr.ErrInvalidCondition.WithMessage(fmt.Sprintf("%s包含无效 CIDR", label))
		}
		p = p.Masked()
		if !slices.Contains(out, p) {
			out = append(out, p)
		}
	}
	slices.SortFunc(out, func(a, b netip.Prefix) int {
		if cmp := a.Addr().Compare(b.Addr()); cmp != 0 {
			return cmp
		}
		return a.Bits() - b.Bits()
	})
	return out, nil
}

func normalizeCountries(raw []string, label string) ([]string, error) {
	if len(raw) == 0 {
		return nil, nil
	}
	if len(raw) > MaxConditionCountries {
		return nil, accesserr.ErrInvalidCondition.WithMessage(fmt.Sprintf("%s不能超过 %d 项", label, MaxConditionCountries))
	}
	out := make([]string, 0, len(raw))
	for _, item := range raw {
		code := strings.ToUpper(strings.TrimSpace(item))
		if code == "" {
			continue
		}
		if !IsValidCountryCode(code) {
			return nil, accesserr.ErrInvalidCondition.WithMessage(fmt.Sprintf("%s包含无效国家码 %q（需 2 位 ISO 字母，如 CN、US）", label, item))
		}
		if !slices.Contains(out, code) {
			out = append(out, code)
		}
	}
	if len(out) == 0 {
		return nil, nil
	}
	slices.Sort(out)
	return out, nil
}

// IsValidCountryCode checks for an uppercase 2-letter ASCII ISO 3166-1 alpha-2 code.
func IsValidCountryCode(code string) bool {
	if len(code) != 2 {
		return false
	}
	return code[0] >= 'A' && code[0] <= 'Z' && code[1] >= 'A' && code[1] <= 'Z'
}

// GeoIPRange binds one CIDR block to a 2-letter uppercase ISO country code.
type GeoIPRange struct {
	Prefix  netip.Prefix
	Country string
}

// GeoIPStatus summarizes the loaded offline GeoIP database.
type GeoIPStatus struct {
	TotalRanges int
	Countries   int
	UpdatedAt   string
}
