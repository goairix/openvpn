//go:build darwin

package sysmetrics

import (
	"encoding/binary"
	"math"
	"syscall"
	"time"

	"golang.org/x/sys/unix"

	obsmodel "github.com/goairix/openvpn/internal/domain/observability/model"
)

func readOSMeta() (osName, kernel string, uptimeSec int64) {
	osName = "macOS"
	if prod, err := unix.Sysctl("kern.osproductversion"); err == nil && prod != "" {
		osName = "macOS " + prod
	}
	var u unix.Utsname
	if err := unix.Uname(&u); err == nil {
		sys := unix.ByteSliceToString(u.Sysname[:])
		rel := unix.ByteSliceToString(u.Release[:])
		if sys != "" && rel != "" {
			kernel = sys + " " + rel
		} else {
			kernel = rel
		}
	}
	if tv, err := unix.SysctlTimeval("kern.boottime"); err == nil && tv.Sec > 0 {
		sec := time.Now().Unix() - tv.Sec
		if sec > 0 {
			uptimeSec = sec
		}
	}
	return osName, kernel, uptimeSec
}

func readHostCPUTicks() cpuTicks {
	return cpuTicks{}
}

func readLoadAvg() (l1, l5, l15 float64, ok bool) {
	raw, err := unix.SysctlRaw("vm.loadavg")
	if err != nil || len(raw) < 20 {
		return 0, 0, 0, false
	}
	// struct loadavg on 64-bit darwin: 3x uint32 ldavg + padding + int64 fscale (offset 16 or 12).
	scale := uint32(binary.LittleEndian.Uint32(raw[16:20]))
	if scale == 0 {
		scale = uint32(binary.LittleEndian.Uint32(raw[12:16]))
	}
	if scale == 0 {
		scale = 2048
	}
	v1 := float64(binary.LittleEndian.Uint32(raw[0:4])) / float64(scale)
	v5 := float64(binary.LittleEndian.Uint32(raw[4:8])) / float64(scale)
	v15 := float64(binary.LittleEndian.Uint32(raw[8:12])) / float64(scale)
	if math.IsNaN(v1) || math.IsInf(v1, 0) {
		return 0, 0, 0, false
	}
	return math.Round(v1*100) / 100, math.Round(v5*100) / 100, math.Round(v15*100) / 100, true
}

func readMemoryOverview() obsmodel.MemoryOverview {
	total, err := unix.SysctlUint64("hw.memsize")
	if err != nil || total == 0 {
		return obsmodel.MemoryOverview{}
	}
	var swapEnabled bool
	var swapUsed, swapTotal uint64
	if raw, sErr := unix.SysctlRaw("vm.swapusage"); sErr == nil && len(raw) >= 24 {
		swapTotal = binary.LittleEndian.Uint64(raw[0:8])
		// raw[8:16] is xsu_avail, raw[16:24] is xsu_used on darwin xsw_usage.
		swapUsed = binary.LittleEndian.Uint64(raw[16:24])
		swapEnabled = swapTotal > 0
	}
	// Best-effort free memory via vm.page_free_count if exposed, otherwise report total with process RSS baseline.
	pageSize, _ := unix.SysctlUint32("hw.pagesize")
	if pageSize == 0 {
		pageSize = 4096
	}
	freePages, freeErr := unix.SysctlUint32("vm.page_free_count")
	specPages, _ := unix.SysctlUint32("vm.page_speculative_count")
	avail := uint64(0)
	if freeErr == nil && freePages > 0 {
		avail = uint64(freePages+specPages) * uint64(pageSize)
	}
	if avail == 0 || avail > total {
		// Fallback when vm.page_free_count is unavailable on macOS: expose total without misleading 100%.
		return obsmodel.MemoryOverview{
			Available:      false,
			TotalBytes:     total,
			SwapEnabled:    swapEnabled,
			SwapUsedBytes:  swapUsed,
			SwapTotalBytes: swapTotal,
		}
	}
	used := total - avail
	return obsmodel.MemoryOverview{
		Available:      true,
		UsedBytes:      used,
		TotalBytes:     total,
		AvailableBytes: avail,
		UsagePercent:   clampPercent(float64(used) / float64(total) * 100),
		SwapEnabled:    swapEnabled,
		SwapUsedBytes:  swapUsed,
		SwapTotalBytes: swapTotal,
	}
}

func readDiskOverview(path string) obsmodel.DiskOverview {
	var st syscall.Statfs_t
	if err := syscall.Statfs(path, &st); err != nil || st.Blocks == 0 || st.Bsize <= 0 {
		return obsmodel.DiskOverview{Path: path}
	}
	bsize := uint64(st.Bsize)
	total := st.Blocks * bsize
	free := st.Bavail * bsize
	used := uint64(0)
	if total > st.Bfree*bsize {
		used = total - st.Bfree*bsize
	}
	pct := 0.0
	if total > 0 {
		pct = clampPercent(float64(used) / float64(total) * 100)
	}
	return obsmodel.DiskOverview{
		Available:    true,
		Path:         path,
		UsedBytes:    used,
		TotalBytes:   total,
		FreeBytes:    free,
		UsagePercent: pct,
	}
}

func readProcessCPUTime() (time.Duration, bool) {
	var ru syscall.Rusage
	if err := syscall.Getrusage(syscall.RUSAGE_SELF, &ru); err != nil {
		return 0, false
	}
	user := time.Duration(ru.Utime.Sec)*time.Second + time.Duration(ru.Utime.Usec)*time.Microsecond
	sys := time.Duration(ru.Stime.Sec)*time.Second + time.Duration(ru.Stime.Usec)*time.Microsecond
	return user + sys, true
}

func readProcessRSSBytes() uint64 {
	var ru syscall.Rusage
	if err := syscall.Getrusage(syscall.RUSAGE_SELF, &ru); err != nil || ru.Maxrss <= 0 {
		return 0
	}
	// On Darwin, ru.Maxrss is reported in bytes.
	return uint64(ru.Maxrss)
}

func readNetDevCounters() (map[string]netCounters, bool) {
	return nil, false
}
