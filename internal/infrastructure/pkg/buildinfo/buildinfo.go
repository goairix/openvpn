// Package buildinfo exposes compile-time and runtime VCS metadata for observability views.
package buildinfo

import (
	"runtime/debug"
	"strings"
	"time"
)

// Build-time metadata optionally overridden via -ldflags "-X ...".
var (
	Version   = "1.4.0"
	Commit    = ""
	BuildTime = ""
)

// StartedAt records when the current process started in UTC.
var StartedAt = time.Now().UTC()

// Info holds resolved version, commit, build timestamp, and process start time.
type Info struct {
	Version   string
	Commit    string
	BuildTime string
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
		StartedAt: StartedAt,
	}
}
