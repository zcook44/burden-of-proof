// Package earlyterm keeps terminals that cannot run the editor from stalling it.
//
// Bubble Tea asks the terminal for its background color while packages
// initialize and waits five seconds for a reply. This package imports only os
// and Bubble Tea depends on golang.org/x, so Go's import-path initialization
// order runs this first.
package earlyterm

import "os"

func init() {
	if !Usable(os.Getenv("TERM")) {
		os.Setenv("CI", "1") // termenv sends no query when CI is set.
	}
}

// Usable reports whether a TERM value names a terminal with cursor control.
func Usable(term string) bool { return term != "" && term != "dumb" }
