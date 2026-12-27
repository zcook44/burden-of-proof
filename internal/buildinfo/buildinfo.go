// Package buildinfo reports which source a binary was built from.
package buildinfo

import (
	"fmt"
	"runtime/debug"
)

// Release scripts set both with -ldflags -X.
var (
	Version = "dev"
	Commit  = ""
)

// String names the program, its version, and its source commit.
func String(program string) string {
	commit := Commit
	if commit == "" {
		commit = vcsCommit()
	}
	return fmt.Sprintf("%s %s (commit %s)", program, Version, commit)
}

func vcsCommit() string {
	info, ok := debug.ReadBuildInfo()
	if !ok {
		return "unknown"
	}
	commit, dirty := "unknown", ""
	for _, s := range info.Settings {
		switch {
		case s.Key == "vcs.revision":
			commit = s.Value
		case s.Key == "vcs.modified" && s.Value == "true":
			dirty = "-dirty"
		}
	}
	return commit + dirty
}
