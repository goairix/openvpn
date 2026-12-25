//go:build linux

package sysmetrics

import (
	"bufio"
	"bytes"
	"os"
	"strconv"
	"strings"
	"syscall"
	"time"

	obsmodel "github.com/goairix/openvpn/internal/domain/observability/model"
)

func readOSMeta() (osName, kernel string, uptimeSec int64) {
	osName = "Linux"
	if raw, err := os.ReadFile("/etc/os-release"); err == nil {
		var pretty, name, ver string
		sc := bufio.NewScanner(bytes.NewReader(raw))
		for sc.Scan() {
			line := strings.TrimSpace(sc.Text())
			if k, v, ok := strings.Cut(line, "="); ok {
				v = strings.Trim(v, `"'`)
				switch k {
				case "PRETTY_NAME":
					pretty = v
				case "NAME":
					name = v
				case "VERSION":
					ver = v
				}
			}
		}
		switch {
		case pretty != "":
			osName = pretty
		case name != "" && ver != "":
			osName = name + " " + ver
		case name != "":
			osName = name
		}
	}

	var u syscall.Utsname
	if err := syscall.Uname(&u); err == nil {
		sysname := utsCharsToString(u.Sysname[:])
		release := utsCharsToString(u.Release[:])
		if sysname != "" && release != "" {
			kernel = sysname + " " + release
		} else {
			kernel = release
		}
	}

	if raw, err := os.ReadFile("/proc/uptime"); err == nil {
		fields := strings.Fields(string(raw))
		if len(fields) > 0 {
			if f, pErr := strconv.ParseFloat(fields[0], 64); pErr == nil && f >= 0 {
				uptimeSec = int64(f)
			}
		}
	}
	return osName, kernel, uptimeSec
}

func utsCharsToString[T ~int8 | ~uint8](buf []T) string {
	out := make([]byte, 0, len(buf))
	for _, b := range buf {
		if b == 0 {
			break
		}
		out = append(out, byte(b))
	}
	return strings.TrimSpace(string(out))
}

func readHostCPUTicks() cpuTicks {
	raw, err := os.ReadFile("/proc/stat")
	if err != nil {
		return cpuTicks{}
	}
	line, _, _ := strings.Cut(string(raw), "\n")
	fields := strings.Fields(line)
	if len(fields) < 5 || fields[0] != "cpu" {
		return cpuTicks{}
	}
	var total, idle uint64
	for i := 1; i < len(fields); i++ {
		v, pErr := strconv.ParseUint(fields[i], 10, 64)
		if pErr != nil {
			continue
		}
		total += v
		if i == 4 || i == 5 { // idle + iowait
			idle += v
		}
	}
	return cpuTicks{total: total, idle: idle, ok: total > 0}
}

func readLoadAvg() (l1, l5, l15 float64, ok bool) {
	raw, err := os.ReadFile("/proc/loadavg")
	if err != nil {
		return 0, 0, 0, false
	}
	fields := strings.Fields(string(raw))
	if len(fields) < 3 {
		return 0, 0, 0, false
	}
	v1, e1 := strconv.ParseFloat(fields[0], 64)
	v5, e5 := strconv.ParseFloat(fields[1], 64)
	v15, e15 := strconv.ParseFloat(fields[2], 64)
	if e1 != nil || e5 != nil || e15 != nil {
		return 0, 0, 0, false
	}
	return round1(v1*10) / 10, round1(v5*10) / 10, round1(v15*10) / 10, true
}

func readMemoryOverview() obsmodel.MemoryOverview {
	raw, err := os.ReadFile("/proc/meminfo")
	if err != nil {
		return obsmodel.MemoryOverview{}
	}
	vals := map[string]uint64{}
	sc := bufio.NewScanner(bytes.NewReader(raw))
	for sc.Scan() {
		fields := strings.Fields(sc.Text())
		if len(fields) < 2 {
			continue
		}
		key := strings.TrimSuffix(fields[0], ":")
		v, pErr := strconv.ParseUint(fields[1], 10, 64)
		if pErr == nil {
			vals[key] = v * 1024 // kB -> bytes
		}
	}
	total := vals["MemTotal"]
	if total == 0 {
		return obsmodel.MemoryOverview{}
	}
	avail, hasAvail := vals["MemAvailable"]
	if !hasAvail {
		avail = vals["MemFree"] + vals["Buffers"] + vals["Cached"]
	}
	if avail > total {
		avail = total
	}
	used := total - avail
	swapTotal := vals["SwapTotal"]
	swapFree := vals["SwapFree"]
	var swapUsed uint64
	if swapTotal > swapFree {
		swapUsed = swapTotal - swapFree
	}
	return obsmodel.MemoryOverview{
		Available:      true,
		UsedBytes:      used,
		TotalBytes:     total,
		AvailableBytes: avail,
		UsagePercent:   clampPercent(float64(used) / float64(total) * 100),
		SwapEnabled:    swapTotal > 0,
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
	raw, err := os.ReadFile("/proc/self/status")
	if err != nil {
		return 0
	}
	sc := bufio.NewScanner(bytes.NewReader(raw))
	for sc.Scan() {
		line := sc.Text()
		if strings.HasPrefix(line, "VmRSS:") {
			fields := strings.Fields(line)
			if len(fields) >= 2 {
				if kb, pErr := strconv.ParseUint(fields[1], 10, 64); pErr == nil {
					return kb * 1024
				}
			}
			break
		}
	}
	return 0
}

func readNetDevCounters() (map[string]netCounters, bool) {
	raw, err := os.ReadFile("/proc/net/dev")
	if err != nil {
		return nil, false
	}
	out := make(map[string]netCounters)
	sc := bufio.NewScanner(bytes.NewReader(raw))
	lineNo := 0
	for sc.Scan() {
		lineNo++
		if lineNo <= 2 {
			continue
		}
		name, rest, ok := strings.Cut(sc.Text(), ":")
		if !ok {
			continue
		}
		name = strings.TrimSpace(name)
		fields := strings.Fields(rest)
		if len(fields) < 9 {
			continue
		}
		rx, e1 := strconv.ParseUint(fields[0], 10, 64)
		tx, e2 := strconv.ParseUint(fields[8], 10, 64)
		if e1 != nil || e2 != nil {
			continue
		}
		out[name] = netCounters{rxBytes: rx, txBytes: tx}
	}
	return out, len(out) > 0
}
