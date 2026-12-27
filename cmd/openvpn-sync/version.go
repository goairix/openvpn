package main

import (
	"fmt"
	"strconv"
	"strings"
)

type semVer struct {
	major int
	minor int
	patch int
	pre   string
}

func parseSemVer(raw string) (semVer, bool) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return semVer{}, false
	}
	s = strings.TrimPrefix(strings.TrimPrefix(s, "v"), "V")
	if idx := strings.IndexByte(s, '+'); idx >= 0 {
		s = s[:idx]
	}
	var pre string
	if idx := strings.IndexByte(s, '-'); idx >= 0 {
		pre = s[idx+1:]
		s = s[:idx]
	}
	parts := strings.Split(s, ".")
	if len(parts) != 3 {
		return semVer{}, false
	}
	maj, err1 := strconv.Atoi(parts[0])
	min, err2 := strconv.Atoi(parts[1])
	pat, err3 := strconv.Atoi(parts[2])
	if err1 != nil || err2 != nil || err3 != nil || maj < 0 || min < 0 || pat < 0 {
		return semVer{}, false
	}
	return semVer{major: maj, minor: min, patch: pat, pre: pre}, true
}

// compareSemVer compares two SemVer strings (accepting optional "v" prefix).
// Returns -1 if a < b, 0 if a == b, +1 if a > b, and ok=false if either is not valid SemVer.
func compareSemVer(a, b string) (int, bool) {
	va, okA := parseSemVer(a)
	vb, okB := parseSemVer(b)
	if !okA || !okB {
		return 0, false
	}
	if va.major != vb.major {
		if va.major < vb.major {
			return -1, true
		}
		return 1, true
	}
	if va.minor != vb.minor {
		if va.minor < vb.minor {
			return -1, true
		}
		return 1, true
	}
	if va.patch != vb.patch {
		if va.patch < vb.patch {
			return -1, true
		}
		return 1, true
	}
	switch {
	case va.pre == vb.pre:
		return 0, true
	case va.pre == "":
		return 1, true
	case vb.pre == "":
		return -1, true
	case va.pre < vb.pre:
		return -1, true
	default:
		return 1, true
	}
}

// isVersionOutdated reports whether current is a valid SemVer strictly older than target.
func isVersionOutdated(current, target string) bool {
	cmp, ok := compareSemVer(current, target)
	return ok && cmp < 0
}

func normalizeTag(v string) string {
	v = strings.TrimSpace(v)
	if v == "" {
		return ""
	}
	if strings.HasPrefix(v, "v") || strings.HasPrefix(v, "V") {
		return "v" + v[1:]
	}
	return "v" + v
}

func expectedArchiveName(tag, goos, goarch string) string {
	ext := "tar.gz"
	if goos == "windows" {
		ext = "zip"
	}
	return fmt.Sprintf("openvpn-sync-%s-%s-%s.%s", normalizeTag(tag), goos, goarch, ext)
}
