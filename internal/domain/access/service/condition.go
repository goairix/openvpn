package service

import (
	"bufio"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"time"

	accesserr "github.com/goairix/openvpn/internal/domain/access/errors"
	"github.com/goairix/openvpn/internal/domain/access/model"
)

const MaxGeoIPImportRows = 200000

// EvaluateCondition evaluates time windows and source IP/country restrictions against now and sourceIP.
// When any clause fails, it returns allowed=false with a Chinese explanation.
func EvaluateCondition(
	cond *model.AccessCondition,
	now time.Time,
	sourceIP netip.Addr,
	lookupCountry func(netip.Addr) string,
) (bool, string) {
	if cond == nil || cond.IsEmpty() {
		return true, ""
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}

	if len(cond.TimeWindows) > 0 {
		matchedWindow := false
		for _, win := range cond.TimeWindows {
			if inTimeWindow(win, now) {
				matchedWindow = true
				break
			}
		}
		if !matchedWindow {
			return false, "当前时间不在允许的访问时间窗内"
		}
	}

	if !cond.RequiresSourceIP() {
		return true, ""
	}
	if !sourceIP.IsValid() {
		return false, "未观测到设备公网接入地址，条件访问按默认拒绝处理"
	}
	sourceIP = sourceIP.Unmap()

	for _, denied := range cond.DeniedSourceCIDRs {
		if denied.Contains(sourceIP) {
			return false, fmt.Sprintf("来源地址 %s 命中拒绝网段 %s", sourceIP, denied)
		}
	}
	if len(cond.AllowedSourceCIDRs) > 0 {
		allowed := false
		for _, p := range cond.AllowedSourceCIDRs {
			if p.Contains(sourceIP) {
				allowed = true
				break
			}
		}
		if !allowed {
			return false, fmt.Sprintf("来源地址 %s 不在允许的来源网段内", sourceIP)
		}
	}

	if len(cond.DeniedCountries) > 0 || len(cond.AllowedCountries) > 0 {
		country := ""
		if lookupCountry != nil {
			country = strings.ToUpper(strings.TrimSpace(lookupCountry(sourceIP)))
		}
		if country == "" {
			return false, fmt.Sprintf("来源地址 %s 无法匹配离线地域库，按默认拒绝处理", sourceIP)
		}
		if slices.Contains(cond.DeniedCountries, country) {
			return false, fmt.Sprintf("来源地域 %s（%s）被条件访问拒绝", country, sourceIP)
		}
		if len(cond.AllowedCountries) > 0 && !slices.Contains(cond.AllowedCountries, country) {
			return false, fmt.Sprintf("来源地域 %s（%s）不在允许地域列表内", country, sourceIP)
		}
	}

	return true, ""
}

func inTimeWindow(win model.TimeWindow, now time.Time) bool {
	tz := strings.TrimSpace(win.Timezone)
	if tz == "" {
		tz = "UTC"
	}
	loc, err := time.LoadLocation(tz)
	if err != nil {
		return false
	}
	local := now.In(loc)
	minute := local.Hour()*60 + local.Minute()
	today := int(local.Weekday())

	if win.StartMinute < win.EndMinute {
		if minute < win.StartMinute || minute >= win.EndMinute {
			return false
		}
		return len(win.Weekdays) == 0 || slices.Contains(win.Weekdays, today)
	}

	// Overnight window: StartMinute..1440 on today, or 0..EndMinute belonging to yesterday.
	if minute >= win.StartMinute {
		return len(win.Weekdays) == 0 || slices.Contains(win.Weekdays, today)
	}
	if minute < win.EndMinute {
		yesterday := (today + 6) % 7
		return len(win.Weekdays) == 0 || slices.Contains(win.Weekdays, yesterday)
	}
	return false
}

type geoIPBucket struct {
	bits    int
	entries []model.GeoIPRange
}

// GeoIPMatcher performs lock-free longest-prefix-match country lookups over an immutable CIDR snapshot.
type GeoIPMatcher struct {
	v4 []geoIPBucket
	v6 []geoIPBucket
}

// NewGeoIPMatcher compiles ranges into mask-length buckets sorted for O(bits * log N) longest-prefix lookup.
func NewGeoIPMatcher(ranges []model.GeoIPRange) *GeoIPMatcher {
	byBitsV4 := make(map[int][]model.GeoIPRange)
	byBitsV6 := make(map[int][]model.GeoIPRange)
	for _, r := range ranges {
		if !r.Prefix.IsValid() || !model.IsValidCountryCode(r.Country) {
			continue
		}
		entry := model.GeoIPRange{Prefix: r.Prefix.Masked(), Country: r.Country}
		if entry.Prefix.Addr().Is4() {
			byBitsV4[entry.Prefix.Bits()] = append(byBitsV4[entry.Prefix.Bits()], entry)
		} else {
			byBitsV6[entry.Prefix.Bits()] = append(byBitsV6[entry.Prefix.Bits()], entry)
		}
	}
	return &GeoIPMatcher{
		v4: buildGeoBuckets(byBitsV4),
		v6: buildGeoBuckets(byBitsV6),
	}
}

func buildGeoBuckets(byBits map[int][]model.GeoIPRange) []geoIPBucket {
	buckets := make([]geoIPBucket, 0, len(byBits))
	for bits, entries := range byBits {
		slices.SortFunc(entries, func(a, b model.GeoIPRange) int {
			return a.Prefix.Addr().Compare(b.Prefix.Addr())
		})
		deduped := entries[:0]
		for _, e := range entries {
			if len(deduped) > 0 && deduped[len(deduped)-1].Prefix == e.Prefix {
				deduped[len(deduped)-1] = e
				continue
			}
			deduped = append(deduped, e)
		}
		buckets = append(buckets, geoIPBucket{bits: bits, entries: deduped})
	}
	// Check most-specific prefix length first for longest-prefix match.
	slices.SortFunc(buckets, func(a, b geoIPBucket) int { return b.bits - a.bits })
	return buckets
}

// Lookup returns the ISO 3166-1 alpha-2 country code for ip, or "" when not found.
func (m *GeoIPMatcher) Lookup(ip netip.Addr) string {
	if m == nil || !ip.IsValid() {
		return ""
	}
	ip = ip.Unmap()
	buckets := m.v6
	if ip.Is4() {
		buckets = m.v4
	}
	for _, b := range buckets {
		masked := netip.PrefixFrom(ip, b.bits).Masked().Addr()
		idx, found := slices.BinarySearchFunc(b.entries, masked, func(e model.GeoIPRange, target netip.Addr) int {
			return e.Prefix.Addr().Compare(target)
		})
		if found {
			return b.entries[idx].Country
		}
	}
	return ""
}

// ParseGeoIPCSV parses CSV/TSV lines of "CIDR,COUNTRY_CODE" (ignoring blanks and '#' comments).
func ParseGeoIPCSV(raw string) ([]model.GeoIPRange, error) {
	scanner := bufio.NewScanner(strings.NewReader(raw))
	scanner.Buffer(make([]byte, 0, 64*1024), 1024*1024)
	seen := make(map[netip.Prefix]string)
	lineNo := 0
	for scanner.Scan() {
		lineNo++
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		var parts []string
		if strings.Contains(line, "\t") {
			parts = strings.Split(line, "\t")
		} else {
			parts = strings.Split(line, ",")
		}
		if len(parts) < 2 {
			return nil, accesserr.ErrInvalidGeoIP.WithMessage(fmt.Sprintf("第 %d 行格式无效，需为 CIDR,COUNTRY_CODE", lineNo))
		}
		cidrRaw := strings.TrimSpace(parts[0])
		cc := strings.ToUpper(strings.TrimSpace(parts[1]))
		// Allow optional CSV header line such as "cidr,country_code" before the first data row.
		if len(seen) == 0 && strings.EqualFold(cidrRaw, "cidr") {
			continue
		}
		prefix, err := netip.ParsePrefix(cidrRaw)
		if err != nil {
			if addr, addrErr := netip.ParseAddr(cidrRaw); addrErr == nil {
				prefix = netip.PrefixFrom(addr.Unmap(), addr.Unmap().BitLen())
			} else {
				return nil, accesserr.ErrInvalidGeoIP.WithMessage(fmt.Sprintf("第 %d 行 CIDR 无效：%q", lineNo, cidrRaw))
			}
		}
		if !model.IsValidCountryCode(cc) {
			return nil, accesserr.ErrInvalidGeoIP.WithMessage(fmt.Sprintf("第 %d 行国家码无效：%q", lineNo, cc))
		}
		seen[prefix.Masked()] = cc
		if len(seen) > MaxGeoIPImportRows {
			return nil, accesserr.ErrInvalidGeoIP.WithMessage(fmt.Sprintf("离线地域 IP 条目数不能超过 %d 条", MaxGeoIPImportRows))
		}
	}
	if err := scanner.Err(); err != nil {
		return nil, accesserr.ErrInvalidGeoIP.WithMessage("读取离线地域 IP 数据失败")
	}
	out := make([]model.GeoIPRange, 0, len(seen))
	for prefix, cc := range seen {
		out = append(out, model.GeoIPRange{Prefix: prefix, Country: cc})
	}
	return out, nil
}
