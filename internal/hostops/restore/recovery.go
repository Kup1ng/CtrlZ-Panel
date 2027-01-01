package restore

import (
	"fmt"
	"strings"
	"time"
)

// Recovery names the settings of step 5 (9.6): the target and the timeline, and a restore_command that asks the host for each file.
type Recovery struct {
	Target   time.Time // zero: to the end of the WAL
	Timeline int
	// Immediate stops recovery where the base becomes consistent: the point restore of a base whose later WAL is gone (Plan.Point).
	Immediate bool
	// FetchPath is the script of the container that asks the feeder (FetchScript), as the container sees it.
	FetchPath string
}

// DefaultFetchPath is where the recovery container finds fetch.sh.
const DefaultFetchPath = "/walfeed/fetch.sh"

// AutoConf is the text appended to postgresql.auto.conf. recovery_target_inclusive is true: the target second itself is restored. A point
// restore names no time: recovery to a time fails when the WAL holds no commit after it, and the base's own WAL holds none past the end of
// the backup. The action is promote, so a restore that reaches its target ends in a server that accepts writes on a new timeline.
func (r Recovery) AutoConf() string {
	var b strings.Builder
	fp := r.FetchPath
	if fp == "" {
		fp = DefaultFetchPath
	}
	fmt.Fprintf(&b, "restore_command = '%s %%f %%p'\n", fp)
	fmt.Fprintf(&b, "recovery_target_timeline = '%d'\n", r.Timeline)
	switch {
	case r.Immediate:
		b.WriteString("recovery_target = 'immediate'\n")
	case !r.Target.IsZero():
		fmt.Fprintf(&b, "recovery_target_time = '%s'\n", r.Target.UTC().Format("2006-01-02 15:04:05+00"))
		b.WriteString("recovery_target_inclusive = on\n")
	}
	b.WriteString("recovery_target_action = 'promote'\n")
	return b.String()
}
