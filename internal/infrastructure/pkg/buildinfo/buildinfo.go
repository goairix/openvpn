// Package buildinfo exposes compile-time and runtime VCS metadata for observability views.
package buildinfo

import (
	"fmt"
	"runtime"
	"runtime/debug"
	"strings"
	"time"
)

// Build-time metadata optionally overridden via -ldflags "-X ...".
var (
	Version   = "1.1.0"
	Commit    = ""
	BuildTime = ""
)

// StartedAt records when the current process started in UTC.
var StartedAt = time.Now().UTC()

// Info holds resolved version, commit, build timestamp, Go toolchain, platform, and start time.
type Info struct {
	Version   string
	Commit    string
	BuildTime string
	GoVersion string
	Platform  string
	StartedAt time.Time
}

// Snapshot returns resolved build metadata, falling back to Go runtime/debug VCS settings.
func Snapshot() Info {
	ver := strings.TrimSpace(Version)
	if ver == "" {
		ver = "dev"
	}
	commit := strings.TrimSpace(Commit)
	built := strings.TrimSpace(BuildTime)

	if bi, ok := debug.ReadBuildInfo(); ok && bi != nil {
		if ver == "dev" && bi.Main.Version != "" && bi.Main.Version != "(devel)" {
			ver = bi.Main.Version
		}
		for _, s := range bi.Settings {
			switch s.Key {
			case "vcs.revision":
				if commit == "" && s.Value != "" {
					commit = s.Value
				}
			case "vcs.time":
				if built == "" && s.Value != "" {
					built = s.Value
				}
			}
		}
	}
	if len(commit) > 7 {
		commit = commit[:7]
	}
	return Info{
		Version:   ver,
		Commit:    commit,
		BuildTime: built,
		GoVersion: runtime.Version(),
		Platform:  runtime.GOOS + "/" + runtime.GOARCH,
		StartedAt: StartedAt,
	}
}

// FormatLine formats a single-line human-readable version summary for CLI output.
func FormatLine(binaryName string) string {
	info := Snapshot()
	ver := info.Version
	if ver != "" && !strings.HasPrefix(ver, "v") && ver != "dev" {
		ver = "v" + ver
	}
	commit := info.Commit
	if commit == "" {
		commit = "unknown"
	}
	built := info.BuildTime
	if built == "" {
		built = "unknown"
	}
	return fmt.Sprintf("%s %s (commit=%s, built=%s, go=%s, platform=%s)",
		binaryName, ver, commit, built, info.GoVersion, info.Platform)
}
